//! Layered agent guardrail policy resolution and `ord agent policy` reporting.

use std::fmt::Write as _;

pub(super) use pqvcs_cli_core::agent_policy::{
    resolve_agent_policy, CliPolicyOverrides, ResolvedAgentPolicy,
};

use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::prefs::{validate_agent_profile_name, AgentDuration, LayeredPreferences};
use crate::repo::Repo;

use super::metadata::MAX_RUN_MESSAGE_BYTES;
use super::scope::normalize_scope_pattern;
use super::AgentArgs;

mod active;
mod budget;
mod sandbox;
#[cfg(test)]
mod tests;

use active::{
    evaluate_static_paths, run_active_agent_policy, write_path_checks_json, write_path_checks_text,
};
use budget::write_budget_text;
use sandbox::{validate_sandbox_cli_args, write_sandbox_policy_json, write_sandbox_policy_text};

/// Arguments of `ord agent policy`.
#[derive(Debug)]
pub struct AgentPolicyArgs {
    /// Resolve guardrails with this named profile active.
    pub profile: Option<String>,
    /// Check whether one or more candidate repository-relative paths are permitted by the effective policy (read-only).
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
    if args.max_files == Some(0) {
        return Err(CliError::BadAgentArgs(
            "--max-files must be a positive integer",
        ));
    }
    if args.max_lines == Some(0) {
        return Err(CliError::BadAgentArgs(
            "--max-lines must be a positive integer",
        ));
    }
    if args.max_bytes == Some(0) {
        return Err(CliError::BadAgentArgs(
            "--max-bytes must be a positive integer",
        ));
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
    validate_sandbox_cli_args(
        &args.allow_host,
        &args.allow_read,
        &args.allow_write,
        &args.allow_env,
    )?;
    Ok(())
}

pub(super) fn cli_policy_overrides(args: &AgentArgs) -> CliPolicyOverrides<'_> {
    CliPolicyOverrides {
        profile: args.profile.as_deref(),
        name: args.name.as_deref(),
        hours: args.hours,
        ttl: args.ttl,
        timeout: args.timeout,
        on_scope_violation: args.on_scope_violation.map(Into::into),
        max_files: args.max_files,
        max_lines: args.max_lines,
        max_bytes: args.max_bytes,
        scope: &args.scope,
        deny_path: &args.deny_path,
        no_default_deny: args.no_default_deny,
        sandbox: args.sandbox.map(Into::into),
        network: args.network.map(Into::into),
        allow_host: &args.allow_host,
        allow_read: &args.allow_read,
        allow_write: &args.allow_write,
        allow_env: &args.allow_env,
    }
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
                obj.field_opt_u64("max_files", policy.max_files);
                obj.field_str("max_files_source", &policy.max_files_source.label());
                obj.field_opt_u64("max_lines", policy.max_lines);
                obj.field_str("max_lines_source", &policy.max_lines_source.label());
                obj.field_opt_u64("max_bytes", policy.max_bytes);
                obj.field_str("max_bytes_source", &policy.max_bytes_source.label());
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
                write_sandbox_policy_json(obj, &policy.sandbox_policy);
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
    write_budget_text(&mut out, &policy, style);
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
    write_sandbox_policy_text(&mut out, &policy.sandbox_policy, style);
    write_path_checks_text(&mut out, &path_checks, style);
    crate::commands::log::print(&out, ctx)
}

mod cli_args;
