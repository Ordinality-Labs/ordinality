//! Layered agent guardrail policy resolution and `ord agent policy` reporting.

use std::fmt::Write as _;
use std::time::Duration;

use clap::Args;

use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::prefs::{
    parse_agent_hours, parse_agent_pattern_list, validate_agent_profile_name, AgentDuration,
    AgentProfileField, LayeredPreferences, PrefKey, RemoteActionsPolicy, ScopeViolationAction,
    DEFAULT_AGENT_NAME, DEFAULT_AGENT_SCOPE,
};
use crate::repo::Repo;

use super::metadata::MAX_RUN_MESSAGE_BYTES;
use super::scope::normalize_scope_pattern;
use super::AgentArgs;

mod active;
#[cfg(test)]
mod tests;

use active::{
    evaluate_static_paths, run_active_agent_policy, write_path_checks_json, write_path_checks_text,
};

/// Arguments of `ord agent policy`.
#[derive(Debug, Args)]
pub struct AgentPolicyArgs {
    /// Resolve guardrails with this named profile active.
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,
    /// Check whether one or more candidate repository-relative paths are permitted by the effective policy (read-only).
    #[arg(long = "check-path", value_name = "PATH")]
    pub check_path: Vec<String>,
}

/// Checks `ord agent`'s arguments before touching the repository
/// (Requirement 13.3; design.md, "CLI: agent runs").
pub(super) fn check_args(args: &AgentArgs) -> Result<(), CliError> {
    if args.hours.is_some() && args.ttl.is_some() {
        return Err(CliError::BadAgentArgs(
            "--hours and --ttl cannot be used together",
        ));
    }
    if let Some(hours) = args.hours
        && !(1..=168).contains(&hours)
    {
        return Err(CliError::BadAgentArgs("--hours must be from 1 to 168"));
    }
    let min_duration = AgentDuration::effective_min();
    if let Some(ttl) = args.ttl
        && !(min_duration..=AgentDuration::MAX).contains(&ttl)
    {
        return Err(CliError::BadAgentArgs("--ttl must be from 1s to 168h"));
    }
    if let Some(timeout) = args.timeout
        && !(min_duration..=AgentDuration::MAX).contains(&timeout)
    {
        return Err(CliError::BadAgentArgs("--timeout must be from 1s to 168h"));
    }
    if let Some(name) = args.name.as_deref()
        && (name.is_empty() || name.len() > 64 || !name.bytes().all(|b| (0x20..=0x7e).contains(&b)))
    {
        return Err(CliError::BadAgentArgs(
            "--name must be 1 to 64 printable ASCII bytes",
        ));
    }
    if let Some(profile) = args.profile.as_deref() {
        validate_agent_profile_name(profile)?;
    }
    if let Some(message) = args.message.as_deref()
        && (message.is_empty() || message.len() > MAX_RUN_MESSAGE_BYTES)
    {
        return Err(CliError::BadAgentArgs(
            "--message must be 1 to 4096 UTF-8 bytes",
        ));
    }
    if !args.isolated && (args.workspace.is_some() || args.base.is_some()) {
        return Err(CliError::BadAgentArgs(
            "--workspace and --base require --isolated",
        ));
    }
    if let Some(workspace) = args.workspace.as_deref() {
        if workspace == "default" {
            return Err(CliError::BadAgentArgs(
                "--workspace cannot be the primary workspace 'default'",
            ));
        }
        Repo::validate_workspace_name(workspace)?;
    }
    if args.command.is_empty() {
        return Err(CliError::BadAgentArgs("the command is empty"));
    }
    for pattern in &args.scope {
        normalize_scope_pattern(pattern)?;
    }
    for pattern in &args.deny_path {
        normalize_scope_pattern(pattern)?;
    }
    Ok(())
}

/// Source layer for an effective agent guardrail value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PolicySource {
    Default,
    Global,
    Conditional(String),
    Local,
    GlobalProfile(String),
    ConditionalProfile(String, String),
    LocalProfile(String),
    Cli,
}

impl PolicySource {
    fn label(&self) -> String {
        match self {
            Self::Default => "default".to_owned(),
            Self::Global => "global".to_owned(),
            Self::Conditional(cond) => cond.clone(),
            Self::Local => "local".to_owned(),
            Self::GlobalProfile(name) => format!("profile:{name} (global)"),
            Self::ConditionalProfile(name, cond) => format!("profile:{name} ({cond})"),
            Self::LocalProfile(name) => format!("profile:{name} (local)"),
            Self::Cli => "cli".to_owned(),
        }
    }
}

/// One effective deny pattern together with the first layer that introduced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedDenyRule {
    pub(super) pattern: String,
    pub(super) source: PolicySource,
}

/// Resolved effective agent guardrails and the source layer for each value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedAgentPolicy {
    pub(super) profile: Option<String>,
    pub(super) name: String,
    pub(super) name_source: PolicySource,
    pub(super) hours: u64,
    pub(super) hours_source: PolicySource,
    pub(super) ttl: Duration,
    pub(super) ttl_source: PolicySource,
    pub(super) timeout: Option<Duration>,
    pub(super) timeout_source: PolicySource,
    pub(super) on_scope_violation: ScopeViolationAction,
    pub(super) on_scope_violation_source: PolicySource,
    pub(super) remote_actions: RemoteActionsPolicy,
    pub(super) remote_actions_source: PolicySource,
    pub(super) scope: Vec<String>,
    pub(super) scope_source: PolicySource,
    pub(super) deny_rules: Vec<ResolvedDenyRule>,
    pub(super) profiles: Vec<String>,
}

/// CLI-layer guardrail overrides passed to [`resolve_agent_policy`].
#[derive(Debug, Default)]
pub(super) struct CliPolicyOverrides<'a> {
    pub(super) profile: Option<&'a str>,
    pub(super) name: Option<&'a str>,
    pub(super) hours: Option<u64>,
    pub(super) ttl: Option<Duration>,
    pub(super) timeout: Option<Duration>,
    pub(super) on_scope_violation: Option<ScopeViolationAction>,
    pub(super) scope: &'a [String],
    pub(super) deny_path: &'a [String],
    pub(super) no_default_deny: bool,
}

impl<'a> CliPolicyOverrides<'a> {
    pub(super) fn from_args(args: &'a AgentArgs) -> Self {
        Self {
            profile: args.profile.as_deref(),
            name: args.name.as_deref(),
            hours: args.hours,
            ttl: args.ttl,
            timeout: args.timeout,
            on_scope_violation: args.on_scope_violation.map(Into::into),
            scope: &args.scope,
            deny_path: &args.deny_path,
            no_default_deny: args.no_default_deny,
        }
    }
}

impl ResolvedAgentPolicy {
    pub(super) fn deny_paths(&self) -> Vec<String> {
        self.deny_rules.iter().map(|r| r.pattern.clone()).collect()
    }
}

/// Resolves effective agent guardrails across built-in defaults, user-global
/// preferences, repository-local preferences, an optional named profile, and
/// explicit CLI flags.
pub(super) fn resolve_agent_policy(
    layered: &LayeredPreferences,
    overrides: &CliPolicyOverrides<'_>,
) -> Result<ResolvedAgentPolicy, CliError> {
    let profile = if let Some(raw_name) = overrides.profile {
        validate_agent_profile_name(raw_name)?;
        if !layered.has_agent_profile(raw_name) {
            return Err(CliError::UnknownAgentProfile(raw_name.to_owned()));
        }
        Some(raw_name.to_owned())
    } else {
        None
    };

    // 1. Resolve name: default < global < conditional < local < global profile < conditional profile < local profile < CLI.
    let mut name = DEFAULT_AGENT_NAME.to_owned();
    let mut name_source = PolicySource::Default;
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultName) {
        name = val.to_owned();
        name_source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(&PrefKey::AgentDefaultName) {
            name = val.to_owned();
            name_source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultName) {
        name = val.to_owned();
        name_source = PolicySource::Local;
    }
    if let Some(ref prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::Name,
        };
        if let Some(val) = layered.global().get(&prof_key) {
            name = val.to_owned();
            name_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                name = val.to_owned();
                name_source =
                    PolicySource::ConditionalProfile(prof_name.clone(), block.condition().label());
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            name = val.to_owned();
            name_source = PolicySource::LocalProfile(prof_name.clone());
        }
    }
    if let Some(val) = overrides.name {
        name = val.to_owned();
        name_source = PolicySource::Cli;
    }

    // 2. Resolve TTL (and backward-compatible hours): default < global < conditional < local < profiles < CLI.
    //    Within each layer, `ttl` overrides `hours`.
    let mut ttl = AgentDuration::DEFAULT_TTL;
    let mut ttl_source = PolicySource::Default;
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultHours) {
        let h = parse_agent_hours("agent.default_hours", val)?;
        ttl = Duration::from_secs(h.saturating_mul(3_600));
        ttl_source = PolicySource::Global;
    }
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultTtl) {
        ttl = AgentDuration::parse_ttl("agent.default_ttl", val)?;
        ttl_source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        let cond_label = block.condition().label();
        if let Some(val) = block.get(&PrefKey::AgentDefaultHours) {
            let h = parse_agent_hours("agent.default_hours", val)?;
            ttl = Duration::from_secs(h.saturating_mul(3_600));
            ttl_source = PolicySource::Conditional(cond_label.clone());
        }
        if let Some(val) = block.get(&PrefKey::AgentDefaultTtl) {
            ttl = AgentDuration::parse_ttl("agent.default_ttl", val)?;
            ttl_source = PolicySource::Conditional(cond_label);
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultHours) {
        let h = parse_agent_hours("agent.default_hours", val)?;
        ttl = Duration::from_secs(h.saturating_mul(3_600));
        ttl_source = PolicySource::Local;
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultTtl) {
        ttl = AgentDuration::parse_ttl("agent.default_ttl", val)?;
        ttl_source = PolicySource::Local;
    }
    if let Some(ref prof_name) = profile {
        let hours_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::Hours,
        };
        let ttl_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::Ttl,
        };
        if let Some(val) = layered.global().get(&hours_key) {
            let h = parse_agent_hours(&hours_key.as_key_string(), val)?;
            ttl = Duration::from_secs(h.saturating_mul(3_600));
            ttl_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        if let Some(val) = layered.global().get(&ttl_key) {
            ttl = AgentDuration::parse_ttl(&ttl_key.as_key_string(), val)?;
            ttl_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        for block in layered.matching_conditionals() {
            let cond_label = block.condition().label();
            if let Some(val) = block.get(&hours_key) {
                let h = parse_agent_hours(&hours_key.as_key_string(), val)?;
                ttl = Duration::from_secs(h.saturating_mul(3_600));
                ttl_source =
                    PolicySource::ConditionalProfile(prof_name.clone(), cond_label.clone());
            }
            if let Some(val) = block.get(&ttl_key) {
                ttl = AgentDuration::parse_ttl(&ttl_key.as_key_string(), val)?;
                ttl_source = PolicySource::ConditionalProfile(prof_name.clone(), cond_label);
            }
        }
        if let Some(val) = layered.local().get(&hours_key) {
            let h = parse_agent_hours(&hours_key.as_key_string(), val)?;
            ttl = Duration::from_secs(h.saturating_mul(3_600));
            ttl_source = PolicySource::LocalProfile(prof_name.clone());
        }
        if let Some(val) = layered.local().get(&ttl_key) {
            ttl = AgentDuration::parse_ttl(&ttl_key.as_key_string(), val)?;
            ttl_source = PolicySource::LocalProfile(prof_name.clone());
        }
    }
    if let Some(h) = overrides.hours {
        ttl = Duration::from_secs(h.saturating_mul(3_600));
        ttl_source = PolicySource::Cli;
    }
    if let Some(val) = overrides.ttl {
        ttl = val;
        ttl_source = PolicySource::Cli;
    }
    let hours = ttl.as_secs() / 3_600;
    let hours_source = ttl_source.clone();

    // 3. Resolve wall-clock timeout: default (none) < global < conditional < local < profiles < CLI.
    let mut timeout: Option<Duration> = None;
    let mut timeout_source = PolicySource::Default;
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultTimeout) {
        timeout = Some(AgentDuration::parse_timeout("agent.default_timeout", val)?);
        timeout_source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(&PrefKey::AgentDefaultTimeout) {
            timeout = Some(AgentDuration::parse_timeout("agent.default_timeout", val)?);
            timeout_source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultTimeout) {
        timeout = Some(AgentDuration::parse_timeout("agent.default_timeout", val)?);
        timeout_source = PolicySource::Local;
    }
    if let Some(ref prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::Timeout,
        };
        let key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            timeout = Some(AgentDuration::parse_timeout(&key_str, val)?);
            timeout_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                timeout = Some(AgentDuration::parse_timeout(&key_str, val)?);
                timeout_source =
                    PolicySource::ConditionalProfile(prof_name.clone(), block.condition().label());
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            timeout = Some(AgentDuration::parse_timeout(&key_str, val)?);
            timeout_source = PolicySource::LocalProfile(prof_name.clone());
        }
    }
    if let Some(val) = overrides.timeout {
        timeout = Some(val);
        timeout_source = PolicySource::Cli;
    }

    // 4. Resolve on_scope_violation: default (revert) < global < conditional < local < profiles < CLI.
    let mut on_scope_violation = ScopeViolationAction::DEFAULT;
    let mut on_scope_violation_source = PolicySource::Default;
    if let Some(val) = layered.global().get(&PrefKey::AgentOnScopeViolation) {
        on_scope_violation = ScopeViolationAction::parse_pref("agent.on_scope_violation", val)?;
        on_scope_violation_source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(&PrefKey::AgentOnScopeViolation) {
            on_scope_violation = ScopeViolationAction::parse_pref("agent.on_scope_violation", val)?;
            on_scope_violation_source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentOnScopeViolation) {
        on_scope_violation = ScopeViolationAction::parse_pref("agent.on_scope_violation", val)?;
        on_scope_violation_source = PolicySource::Local;
    }
    if let Some(ref prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::OnScopeViolation,
        };
        let key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            on_scope_violation = ScopeViolationAction::parse_pref(&key_str, val)?;
            on_scope_violation_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                on_scope_violation = ScopeViolationAction::parse_pref(&key_str, val)?;
                on_scope_violation_source =
                    PolicySource::ConditionalProfile(prof_name.clone(), block.condition().label());
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            on_scope_violation = ScopeViolationAction::parse_pref(&key_str, val)?;
            on_scope_violation_source = PolicySource::LocalProfile(prof_name.clone());
        }
    }
    if let Some(val) = overrides.on_scope_violation {
        on_scope_violation = val;
        on_scope_violation_source = PolicySource::Cli;
    }

    // 4b. Resolve remote_actions: default (prompt) < global < conditional < local < profiles.
    let mut remote_actions = RemoteActionsPolicy::DEFAULT;
    let mut remote_actions_source = PolicySource::Default;
    if let Some(val) = layered.global().get(&PrefKey::AgentRemoteActions) {
        remote_actions = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
        remote_actions_source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(&PrefKey::AgentRemoteActions) {
            remote_actions = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
            remote_actions_source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentRemoteActions) {
        remote_actions = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
        remote_actions_source = PolicySource::Local;
    }
    if let Some(ref prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::RemoteActions,
        };
        let key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            remote_actions = RemoteActionsPolicy::parse_pref(&key_str, val)?;
            remote_actions_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                remote_actions = RemoteActionsPolicy::parse_pref(&key_str, val)?;
                remote_actions_source =
                    PolicySource::ConditionalProfile(prof_name.clone(), block.condition().label());
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            remote_actions = RemoteActionsPolicy::parse_pref(&key_str, val)?;
            remote_actions_source = PolicySource::LocalProfile(prof_name.clone());
        }
    }

    // 5. Resolve scope: default < global < conditional < local < profiles < CLI.
    let mut scope = vec![DEFAULT_AGENT_SCOPE.to_owned()];
    let mut scope_source = PolicySource::Default;
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultScope) {
        scope = parse_agent_pattern_list("agent.default_scope", val)?;
        scope_source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(&PrefKey::AgentDefaultScope) {
            scope = parse_agent_pattern_list("agent.default_scope", val)?;
            scope_source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultScope) {
        scope = parse_agent_pattern_list("agent.default_scope", val)?;
        scope_source = PolicySource::Local;
    }
    if let Some(ref prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.clone(),
            field: AgentProfileField::Scope,
        };
        let key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            scope = parse_agent_pattern_list(&key_str, val)?;
            scope_source = PolicySource::GlobalProfile(prof_name.clone());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                scope = parse_agent_pattern_list(&key_str, val)?;
                scope_source =
                    PolicySource::ConditionalProfile(prof_name.clone(), block.condition().label());
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            scope = parse_agent_pattern_list(&key_str, val)?;
            scope_source = PolicySource::LocalProfile(prof_name.clone());
        }
    }
    if !overrides.scope.is_empty() {
        let mut normalized = Vec::new();
        for raw in overrides.scope {
            let pat_bytes = normalize_scope_pattern(raw)?;
            let pat = String::from_utf8(pat_bytes)
                .map_err(|_| CliError::BadAgentArgs("path scope pattern must be valid UTF-8"))?;
            if !normalized.contains(&pat) {
                normalized.push(pat);
            }
        }
        scope = normalized;
        scope_source = PolicySource::Cli;
    }

    // 6. Resolve deny_paths additively across global, local, profile, and CLI
    //    unless `--no-default-deny` clears inherited preference rules.
    let mut deny_rules: Vec<ResolvedDenyRule> = Vec::new();
    let mut push_deny = |pattern: String, source: PolicySource| {
        if !deny_rules.iter().any(|r| r.pattern == pattern) {
            deny_rules.push(ResolvedDenyRule { pattern, source });
        }
    };

    if !overrides.no_default_deny {
        if let Some(val) = layered.global().get(&PrefKey::AgentDenyPaths) {
            for pat in parse_agent_pattern_list("agent.deny_paths", val)? {
                push_deny(pat, PolicySource::Global);
            }
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&PrefKey::AgentDenyPaths) {
                let cond_label = block.condition().label();
                for pat in parse_agent_pattern_list("agent.deny_paths", val)? {
                    push_deny(pat, PolicySource::Conditional(cond_label.clone()));
                }
            }
        }
        if let Some(val) = layered.local().get(&PrefKey::AgentDenyPaths) {
            for pat in parse_agent_pattern_list("agent.deny_paths", val)? {
                push_deny(pat, PolicySource::Local);
            }
        }
        if let Some(ref prof_name) = profile {
            let prof_key = PrefKey::AgentProfile {
                name: prof_name.clone(),
                field: AgentProfileField::DenyPaths,
            };
            let key_str = prof_key.as_key_string();
            if let Some(val) = layered.global().get(&prof_key) {
                for pat in parse_agent_pattern_list(&key_str, val)? {
                    push_deny(pat, PolicySource::GlobalProfile(prof_name.clone()));
                }
            }
            for block in layered.matching_conditionals() {
                if let Some(val) = block.get(&prof_key) {
                    let cond_label = block.condition().label();
                    for pat in parse_agent_pattern_list(&key_str, val)? {
                        push_deny(
                            pat,
                            PolicySource::ConditionalProfile(prof_name.clone(), cond_label.clone()),
                        );
                    }
                }
            }
            if let Some(val) = layered.local().get(&prof_key) {
                for pat in parse_agent_pattern_list(&key_str, val)? {
                    push_deny(pat, PolicySource::LocalProfile(prof_name.clone()));
                }
            }
        }
    }
    for raw in overrides.deny_path {
        let pat_bytes = normalize_scope_pattern(raw)?;
        let pat = String::from_utf8(pat_bytes)
            .map_err(|_| CliError::BadAgentArgs("path scope pattern must be valid UTF-8"))?;
        push_deny(pat, PolicySource::Cli);
    }

    Ok(ResolvedAgentPolicy {
        profile,
        name,
        name_source,
        hours,
        hours_source,
        ttl,
        ttl_source,
        timeout,
        timeout_source,
        on_scope_violation,
        on_scope_violation_source,
        remote_actions,
        remote_actions_source,
        scope,
        scope_source,
        deny_rules,
        profiles: layered.agent_profile_names(),
    })
}

/// Prints the resolved effective agent guardrails and their source layers
/// without mutating repository state. Inside an active delegated run (when
/// `--profile` is omitted), reports the live signed `DelegationRecord`
/// guardrails instead of static preferences.
pub(super) fn agent_policy(args: &AgentPolicyArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.profile.is_none() && ctx.in_agent_run() {
        return run_active_agent_policy(&args.check_path, ctx);
    }

    let repo_dir = Repo::discover_dir(ctx.repo_dir())?;
    let layered = LayeredPreferences::load(repo_dir.as_deref())?;
    let policy = resolve_agent_policy(
        &layered,
        &CliPolicyOverrides {
            profile: args.profile.as_deref(),
            ..CliPolicyOverrides::default()
        },
    )?;
    let path_checks = evaluate_static_paths(&policy, &args.check_path)?;

    if ctx.is_json() {
        let name = crate::display::escape_cow(policy.name.as_bytes());
        let ttl_str = AgentDuration::format(policy.ttl);
        let ttl_ms = u64::try_from(policy.ttl.as_millis()).unwrap_or(u64::MAX);
        let timeout_str = policy.timeout.map(AgentDuration::format);
        let timeout_ms = policy
            .timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        return json::print_success_stream(ctx, "agent policy", |w| {
            w.object(|obj| {
                obj.field_opt_str("profile", policy.profile.as_deref());
                obj.field_str("name", &name);
                obj.field_str("name_source", &policy.name_source.label());
                obj.field_u64("hours", policy.hours);
                obj.field_str("hours_source", &policy.hours_source.label());
                obj.field_str("ttl", &ttl_str);
                obj.field_u64("ttl_ms", ttl_ms);
                obj.field_str("ttl_source", &policy.ttl_source.label());
                obj.field_opt_str("timeout", timeout_str.as_deref());
                obj.field_opt_u64("timeout_ms", timeout_ms);
                obj.field_str("timeout_source", &policy.timeout_source.label());
                obj.field_str("on_scope_violation", policy.on_scope_violation.as_str());
                obj.field_str(
                    "on_scope_violation_source",
                    &policy.on_scope_violation_source.label(),
                );
                obj.field_str("remote_actions", policy.remote_actions.as_str());
                obj.field_str(
                    "remote_actions_source",
                    &policy.remote_actions_source.label(),
                );
                obj.field_array("scope", |arr| {
                    for p in &policy.scope {
                        let p_esc = crate::display::escape_cow(p.as_bytes());
                        arr.str(&p_esc);
                    }
                });
                obj.field_str("scope_source", &policy.scope_source.label());
                obj.field_array("deny_paths", |arr| {
                    for r in &policy.deny_rules {
                        let pat = crate::display::escape_cow(r.pattern.as_bytes());
                        arr.str(&pat);
                    }
                });
                obj.field_array("deny_path_sources", |arr| {
                    for r in &policy.deny_rules {
                        let pat = crate::display::escape_cow(r.pattern.as_bytes());
                        arr.object(|item| {
                            item.field_str("pattern", &pat);
                            item.field_str("source", &r.source.label());
                        });
                    }
                });
                obj.field_array("profiles", |arr| {
                    for p in &policy.profiles {
                        arr.str(p);
                    }
                });
                write_path_checks_json(obj, &path_checks);
            });
        });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let profile_text = policy
        .profile
        .as_deref()
        .map_or_else(|| style.dim("(none)"), |p| p.to_owned());
    let _ = writeln!(out, "{}    {profile_text}", style.header("profile:"));
    let _ = writeln!(
        out,
        "{}       {}  {}",
        style.header("name:"),
        escape(policy.name.as_bytes()),
        style.dim(&format!("({})", policy.name_source.label())),
    );
    let _ = writeln!(
        out,
        "{}      {}  {}",
        style.header("hours:"),
        policy.hours,
        style.dim(&format!("({})", policy.hours_source.label())),
    );
    let _ = writeln!(
        out,
        "{}        {}  {}",
        style.header("ttl:"),
        AgentDuration::format(policy.ttl),
        style.dim(&format!("({})", policy.ttl_source.label())),
    );
    let timeout_text = policy
        .timeout
        .map_or_else(|| style.dim("(none)"), AgentDuration::format);
    let _ = writeln!(
        out,
        "{}    {timeout_text}  {}",
        style.header("timeout:"),
        style.dim(&format!("({})", policy.timeout_source.label())),
    );
    let _ = writeln!(
        out,
        "{}  {}  {}",
        style.header("on_scope_violation:"),
        policy.on_scope_violation.as_str(),
        style.dim(&format!("({})", policy.on_scope_violation_source.label())),
    );
    let _ = writeln!(
        out,
        "{}  {}  {}",
        style.header("remote_actions:"),
        policy.remote_actions.as_str(),
        style.dim(&format!("({})", policy.remote_actions_source.label())),
    );
    let scope_text = policy
        .scope
        .iter()
        .map(|p| escape(p.as_bytes()))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        out,
        "{}      {scope_text}  {}",
        style.header("scope:"),
        style.dim(&format!("({})", policy.scope_source.label())),
    );
    if policy.deny_rules.is_empty() {
        let _ = writeln!(
            out,
            "{}       {}  {}",
            style.header("deny:"),
            style.dim("(none)"),
            style.dim("(default)"),
        );
    } else {
        let deny_text = policy
            .deny_rules
            .iter()
            .map(|r| {
                format!(
                    "{} {}",
                    escape(r.pattern.as_bytes()),
                    style.dim(&format!("({})", r.source.label()))
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "{}       {deny_text}", style.header("deny:"));
    }
    write_path_checks_text(&mut out, &path_checks, style);
    crate::commands::log::print(&out, ctx)
}
