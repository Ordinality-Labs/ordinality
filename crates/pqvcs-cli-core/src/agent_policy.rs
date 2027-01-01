//! Layered agent guardrail policy resolution shared across CLI crates.
//!
//! Precedence from lowest to highest:
//! built-in defaults < user-global preferences < matching conditional blocks <
//! repository-local preferences < optional named profile < explicit CLI flags.

use std::time::Duration;

use crate::error::CliError;
use crate::prefs::agent::{
    parse_agent_budget_limit, parse_agent_hours, parse_agent_pattern_list, AgentProfileField,
    DEFAULT_AGENT_NAME, DEFAULT_AGENT_SCOPE,
};
use crate::prefs::{
    normalize_scope_pattern, validate_agent_profile_name, AgentDuration, BlastRadiusBudget,
    LayeredPreferences, NetworkPolicy, PrefKey, RemoteActionsPolicy, SandboxMode,
    ScopeViolationAction,
};

mod sandbox;

pub use sandbox::ResolvedSandboxPolicy;

/// Source layer for an effective agent guardrail value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySource {
    /// Built-in default value.
    Default,
    /// User-global preferences file.
    Global,
    /// Matching conditional block (`[includeIf ...]`) in user-global preferences.
    Conditional(String),
    /// Repository-local preferences file.
    Local,
    /// Named profile entry in user-global preferences.
    GlobalProfile(String),
    /// Named profile entry in a matching conditional block.
    ConditionalProfile(String, String),
    /// Named profile entry in repository-local preferences.
    LocalProfile(String),
    /// Explicit CLI flag override.
    Cli,
}

impl PolicySource {
    /// Renders a concise human-readable source layer label.
    #[must_use]
    pub fn label(&self) -> String {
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
pub struct ResolvedDenyRule {
    /// Normalized repository-relative glob pattern.
    pub pattern: String,
    /// First preference or CLI layer that introduced this rule.
    pub source: PolicySource,
}

/// Resolved effective agent guardrails and the source layer for each value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAgentPolicy {
    /// Active named profile, if any.
    pub profile: Option<String>,
    /// Effective agent name.
    pub name: String,
    /// Source layer for `name`.
    pub name_source: PolicySource,
    /// Effective delegation TTL rounded down to whole hours.
    pub hours: u64,
    /// Source layer for `hours`.
    pub hours_source: PolicySource,
    /// Effective delegation TTL.
    pub ttl: Duration,
    /// Source layer for `ttl`.
    pub ttl_source: PolicySource,
    /// Optional wall-clock execution timeout.
    pub timeout: Option<Duration>,
    /// Source layer for `timeout`.
    pub timeout_source: PolicySource,
    /// Action taken when an agent edits outside its allowed scope.
    pub on_scope_violation: ScopeViolationAction,
    /// Source layer for `on_scope_violation`.
    pub on_scope_violation_source: PolicySource,
    /// Policy governing remote network/git actions.
    pub remote_actions: RemoteActionsPolicy,
    /// Source layer for `remote_actions`.
    pub remote_actions_source: PolicySource,
    /// Optional maximum changed file count blast-radius cap.
    pub max_files: Option<u64>,
    /// Source layer for `max_files`.
    pub max_files_source: PolicySource,
    /// Optional maximum changed line count blast-radius cap.
    pub max_lines: Option<u64>,
    /// Source layer for `max_lines`.
    pub max_lines_source: PolicySource,
    /// Optional maximum changed byte count blast-radius cap.
    pub max_bytes: Option<u64>,
    /// Source layer for `max_bytes`.
    pub max_bytes_source: PolicySource,
    /// Effective allowed repository-relative scope patterns.
    pub scope: Vec<String>,
    /// Source layer for `scope`.
    pub scope_source: PolicySource,
    /// Effective additive deny patterns with their provenance.
    pub deny_rules: Vec<ResolvedDenyRule>,
    /// Resolved OS sandbox, network, path, and environment allowlist policy.
    pub sandbox_policy: ResolvedSandboxPolicy,
    /// All configured agent profile names visible in the layered preferences.
    pub profiles: Vec<String>,
}

/// CLI-layer guardrail overrides passed to [`resolve_agent_policy`].
#[derive(Debug, Default)]
pub struct CliPolicyOverrides<'a> {
    /// Named agent profile override (`--profile`).
    pub profile: Option<&'a str>,
    /// Agent name override (`--name`).
    pub name: Option<&'a str>,
    /// Delegation duration override in hours (`--hours`).
    pub hours: Option<u64>,
    /// Delegation TTL override (`--ttl`).
    pub ttl: Option<Duration>,
    /// Wall-clock timeout override (`--timeout`).
    pub timeout: Option<Duration>,
    /// Scope violation handling override (`--on-scope-violation`).
    pub on_scope_violation: Option<ScopeViolationAction>,
    /// Blast-radius file cap override (`--max-files`).
    pub max_files: Option<u64>,
    /// Blast-radius line cap override (`--max-lines`).
    pub max_lines: Option<u64>,
    /// Blast-radius byte cap override (`--max-bytes`).
    pub max_bytes: Option<u64>,
    /// Explicit allowed scope patterns (`--scope`).
    pub scope: &'a [String],
    /// Explicit denied path patterns (`--deny-path`).
    pub deny_path: &'a [String],
    /// Whether to skip inherited deny rules (`--no-default-deny`).
    pub no_default_deny: bool,
    /// OS sandbox mode override (`--sandbox`).
    pub sandbox: Option<SandboxMode>,
    /// Outbound network policy override (`--network`).
    pub network: Option<NetworkPolicy>,
    /// Additional allowed outbound hosts (`--allow-host`).
    pub allow_host: &'a [String],
    /// Additional readable host paths (`--allow-read`).
    pub allow_read: &'a [String],
    /// Additional writable host paths (`--allow-write`).
    pub allow_write: &'a [String],
    /// Additional allowed environment variables (`--allow-env`).
    pub allow_env: &'a [String],
}

impl ResolvedAgentPolicy {
    /// Returns the effective list of denied path patterns.
    #[must_use]
    pub fn deny_paths(&self) -> Vec<String> {
        self.deny_rules.iter().map(|r| r.pattern.clone()).collect()
    }

    /// Returns the resolved blast-radius budget caps.
    #[must_use]
    pub fn budget(&self) -> BlastRadiusBudget {
        BlastRadiusBudget {
            max_files: self.max_files,
            max_lines: self.max_lines,
            max_bytes: self.max_bytes,
        }
    }
}

fn resolve_layered_field<T, F>(
    layered: &LayeredPreferences,
    profile: Option<&str>,
    default_key: &PrefKey,
    profile_field: AgentProfileField,
    initial: T,
    mut parse: F,
) -> Result<(T, PolicySource), CliError>
where
    F: FnMut(&str, &str) -> Result<T, CliError>,
{
    let mut value = initial;
    let mut source = PolicySource::Default;
    let default_key_str = default_key.as_key_string();
    if let Some(val) = layered.global().get(default_key) {
        value = parse(&default_key_str, val)?;
        source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(default_key) {
            value = parse(&default_key_str, val)?;
            source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(default_key) {
        value = parse(&default_key_str, val)?;
        source = PolicySource::Local;
    }
    if let Some(prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.to_owned(),
            field: profile_field,
        };
        let key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            value = parse(&key_str, val)?;
            source = PolicySource::GlobalProfile(prof_name.to_owned());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                value = parse(&key_str, val)?;
                source = PolicySource::ConditionalProfile(
                    prof_name.to_owned(),
                    block.condition().label(),
                );
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            value = parse(&key_str, val)?;
            source = PolicySource::LocalProfile(prof_name.to_owned());
        }
    }
    Ok((value, source))
}

fn resolve_budget_limit(
    layered: &LayeredPreferences,
    profile: Option<&str>,
    default_key: &PrefKey,
    profile_field: AgentProfileField,
    label: &str,
    cli_override: Option<u64>,
) -> Result<(Option<u64>, PolicySource), CliError> {
    let (mut limit, mut source) = resolve_layered_field(
        layered,
        profile,
        default_key,
        profile_field,
        None,
        |key, val| parse_agent_budget_limit(key, val, label).map(Some),
    )?;
    if let Some(val) = cli_override {
        limit = Some(val);
        source = PolicySource::Cli;
    }
    Ok((limit, source))
}

/// Resolves effective agent guardrails across built-in defaults, user-global
/// preferences, matching conditional blocks, repository-local preferences,
/// an optional named profile, and explicit CLI flags.
pub fn resolve_agent_policy(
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

    // 1. Resolve name: default < global < conditional < local < profiles < CLI.
    let (mut name, mut name_source) = resolve_layered_field(
        layered,
        profile.as_deref(),
        &PrefKey::AgentDefaultName,
        AgentProfileField::Name,
        DEFAULT_AGENT_NAME.to_owned(),
        |_, val| Ok(val.to_owned()),
    )?;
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
    let hours = ttl.as_secs().checked_div(3_600).unwrap_or(0);
    let hours_source = ttl_source.clone();

    // 3. Resolve wall-clock timeout: default (none) < global < conditional < local < profiles < CLI.
    let (mut timeout, mut timeout_source) = resolve_layered_field(
        layered,
        profile.as_deref(),
        &PrefKey::AgentDefaultTimeout,
        AgentProfileField::Timeout,
        None,
        |key, val| AgentDuration::parse_timeout(key, val).map(Some),
    )?;
    if let Some(val) = overrides.timeout {
        timeout = Some(val);
        timeout_source = PolicySource::Cli;
    }

    // 4. Resolve on_scope_violation: default (revert) < global < conditional < local < profiles < CLI.
    let (mut on_scope_violation, mut on_scope_violation_source) = resolve_layered_field(
        layered,
        profile.as_deref(),
        &PrefKey::AgentOnScopeViolation,
        AgentProfileField::OnScopeViolation,
        ScopeViolationAction::DEFAULT,
        ScopeViolationAction::parse_pref,
    )?;
    if let Some(val) = overrides.on_scope_violation {
        on_scope_violation = val;
        on_scope_violation_source = PolicySource::Cli;
    }

    // 4b. Resolve remote_actions: default (prompt) < global < conditional < local < profiles.
    let (remote_actions, remote_actions_source) = resolve_layered_field(
        layered,
        profile.as_deref(),
        &PrefKey::AgentRemoteActions,
        AgentProfileField::RemoteActions,
        RemoteActionsPolicy::DEFAULT,
        RemoteActionsPolicy::parse_pref,
    )?;

    // 4c. Resolve blast-radius budgets: default (unbounded) < global < conditional < local < profiles < CLI.
    let (max_files, max_files_source) = resolve_budget_limit(
        layered,
        profile.as_deref(),
        &PrefKey::AgentDefaultMaxFiles,
        AgentProfileField::MaxFiles,
        "max_files",
        overrides.max_files,
    )?;
    let (max_lines, max_lines_source) = resolve_budget_limit(
        layered,
        profile.as_deref(),
        &PrefKey::AgentDefaultMaxLines,
        AgentProfileField::MaxLines,
        "max_lines",
        overrides.max_lines,
    )?;
    let (max_bytes, max_bytes_source) = resolve_budget_limit(
        layered,
        profile.as_deref(),
        &PrefKey::AgentDefaultMaxBytes,
        AgentProfileField::MaxBytes,
        "max_bytes",
        overrides.max_bytes,
    )?;

    // 5. Resolve scope: default < global < conditional < local < profiles < CLI.
    let (mut scope, mut scope_source) = resolve_layered_field(
        layered,
        profile.as_deref(),
        &PrefKey::AgentDefaultScope,
        AgentProfileField::Scope,
        vec![DEFAULT_AGENT_SCOPE.to_owned()],
        parse_agent_pattern_list,
    )?;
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

    let sandbox_policy = sandbox::resolve_sandbox_policy(layered, profile.as_deref(), overrides)?;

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
        max_files,
        max_files_source,
        max_lines,
        max_lines_source,
        max_bytes,
        max_bytes_source,
        scope,
        scope_source,
        deny_rules,
        sandbox_policy,
        profiles: layered.agent_profile_names(),
    })
}
