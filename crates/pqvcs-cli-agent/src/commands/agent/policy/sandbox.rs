//! Layered resolution and formatting for `ord agent` OS sandbox, network, path,
//! and environment allowlist guardrails.

use std::fmt::Write as _;

use crate::display::escape;
use crate::error::CliError;
use crate::json::{JsonObject, JsonSink};
use crate::term::Style;
use pqvcs_cli_core::prefs::{
    parse_agent_env_list, parse_agent_host_list, parse_agent_path_list, validate_env_var_name,
    validate_network_host_entry, validate_sandbox_path_entry, AgentProfileField,
    LayeredPreferences, NetworkPolicy, PrefKey, SandboxMode,
};

use super::{CliPolicyOverrides, PolicySource};

/// Resolved native OS sandbox, network, filesystem allowlist, and environment
/// allowlist policy together with the source layer for each setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands::agent) struct ResolvedSandboxPolicy {
    pub(in crate::commands::agent) sandbox: SandboxMode,
    pub(in crate::commands::agent) sandbox_source: PolicySource,
    pub(in crate::commands::agent) sandbox_backend: &'static str,
    pub(in crate::commands::agent) network: NetworkPolicy,
    pub(in crate::commands::agent) network_source: PolicySource,
    pub(in crate::commands::agent) network_allowlist: Vec<String>,
    pub(in crate::commands::agent) network_allowlist_source: PolicySource,
    pub(in crate::commands::agent) allow_read: Vec<String>,
    pub(in crate::commands::agent) allow_read_source: PolicySource,
    pub(in crate::commands::agent) allow_write: Vec<String>,
    pub(in crate::commands::agent) allow_write_source: PolicySource,
    pub(in crate::commands::agent) allow_env: Vec<String>,
    pub(in crate::commands::agent) allow_env_source: PolicySource,
}

/// Validates CLI-supplied sandbox allowlist flags before mutating repository state.
pub(super) fn validate_sandbox_cli_args(
    allow_host: &[String],
    allow_read: &[String],
    allow_write: &[String],
    allow_env: &[String],
) -> Result<(), CliError> {
    for host in allow_host {
        validate_network_host_entry("--allow-host", host)?;
    }
    for path in allow_read {
        validate_sandbox_path_entry("--allow-read", path)?;
    }
    for path in allow_write {
        validate_sandbox_path_entry("--allow-write", path)?;
    }
    for var in allow_env {
        validate_env_var_name("--allow-env", var)?;
    }
    Ok(())
}

/// Resolves sandbox, network, and allowlist settings across
/// `default < global < local < global profile < local profile < CLI`.
pub(super) fn resolve_sandbox_policy(
    layered: &LayeredPreferences,
    profile: Option<&str>,
    overrides: &CliPolicyOverrides<'_>,
) -> Result<ResolvedSandboxPolicy, CliError> {
    let (sandbox, sandbox_source) = resolve_scalar(
        layered,
        profile,
        PrefKey::AgentSandbox,
        AgentProfileField::Sandbox,
        SandboxMode::DEFAULT,
        overrides.sandbox,
        SandboxMode::parse_pref,
    )?;

    let (network, network_source) = resolve_scalar(
        layered,
        profile,
        PrefKey::AgentNetwork,
        AgentProfileField::Network,
        NetworkPolicy::DEFAULT,
        overrides.network,
        NetworkPolicy::parse_pref,
    )?;

    let (mut network_allowlist, mut network_allowlist_source) = resolve_list(
        layered,
        profile,
        PrefKey::AgentNetworkAllowlist,
        AgentProfileField::NetworkAllowlist,
        parse_agent_host_list,
    )?;
    if !overrides.allow_host.is_empty() {
        for raw in overrides.allow_host {
            validate_network_host_entry("--allow-host", raw)?;
            let normalized = raw.trim().to_ascii_lowercase();
            if !network_allowlist.contains(&normalized) {
                network_allowlist.push(normalized);
            }
        }
        network_allowlist_source = PolicySource::Cli;
    }

    let (mut allow_read, mut allow_read_source) = resolve_list(
        layered,
        profile,
        PrefKey::AgentAllowRead,
        AgentProfileField::AllowRead,
        parse_agent_path_list,
    )?;
    if !overrides.allow_read.is_empty() {
        for raw in overrides.allow_read {
            validate_sandbox_path_entry("--allow-read", raw)?;
            let trimmed = raw.trim().to_owned();
            if !allow_read.contains(&trimmed) {
                allow_read.push(trimmed);
            }
        }
        allow_read_source = PolicySource::Cli;
    }

    let (mut allow_write, mut allow_write_source) = resolve_list(
        layered,
        profile,
        PrefKey::AgentAllowWrite,
        AgentProfileField::AllowWrite,
        parse_agent_path_list,
    )?;
    if !overrides.allow_write.is_empty() {
        for raw in overrides.allow_write {
            validate_sandbox_path_entry("--allow-write", raw)?;
            let trimmed = raw.trim().to_owned();
            if !allow_write.contains(&trimmed) {
                allow_write.push(trimmed);
            }
        }
        allow_write_source = PolicySource::Cli;
    }

    let (mut allow_env, mut allow_env_source) = resolve_list(
        layered,
        profile,
        PrefKey::AgentAllowEnv,
        AgentProfileField::AllowEnv,
        parse_agent_env_list,
    )?;
    if !overrides.allow_env.is_empty() {
        for raw in overrides.allow_env {
            validate_env_var_name("--allow-env", raw)?;
            let trimmed = raw.trim().to_owned();
            if !allow_env.contains(&trimmed) {
                allow_env.push(trimmed);
            }
        }
        allow_env_source = PolicySource::Cli;
    }

    let sandbox_backend = crate::sandbox::describe_sandbox_backend(sandbox, network);

    Ok(ResolvedSandboxPolicy {
        sandbox,
        sandbox_source,
        sandbox_backend,
        network,
        network_source,
        network_allowlist,
        network_allowlist_source,
        allow_read,
        allow_read_source,
        allow_write,
        allow_write_source,
        allow_env,
        allow_env_source,
    })
}

fn resolve_scalar<T>(
    layered: &LayeredPreferences,
    profile: Option<&str>,
    pref_key: PrefKey,
    field: AgentProfileField,
    default: T,
    cli_override: Option<T>,
    parse: fn(&str, &str) -> Result<T, CliError>,
) -> Result<(T, PolicySource), CliError> {
    let key_name = pref_key.as_key_string();
    let mut value = default;
    let mut source = PolicySource::Default;
    if let Some(val) = layered.global().get(&pref_key) {
        value = parse(&key_name, val)?;
        source = PolicySource::Global;
    }
    if let Some(val) = layered.local().get(&pref_key) {
        value = parse(&key_name, val)?;
        source = PolicySource::Local;
    }
    if let Some(prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.to_owned(),
            field,
        };
        let prof_key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            value = parse(&prof_key_str, val)?;
            source = PolicySource::GlobalProfile(prof_name.to_owned());
        }
        if let Some(val) = layered.local().get(&prof_key) {
            value = parse(&prof_key_str, val)?;
            source = PolicySource::LocalProfile(prof_name.to_owned());
        }
    }
    if let Some(val) = cli_override {
        value = val;
        source = PolicySource::Cli;
    }
    Ok((value, source))
}

fn resolve_list(
    layered: &LayeredPreferences,
    profile: Option<&str>,
    pref_key: PrefKey,
    field: AgentProfileField,
    parse: fn(&str, &str) -> Result<Vec<String>, CliError>,
) -> Result<(Vec<String>, PolicySource), CliError> {
    let key_name = pref_key.as_key_string();
    let mut list = Vec::new();
    let mut source = PolicySource::Default;
    if let Some(val) = layered.global().get(&pref_key) {
        list = parse(&key_name, val)?;
        source = PolicySource::Global;
    }
    if let Some(val) = layered.local().get(&pref_key) {
        list = parse(&key_name, val)?;
        source = PolicySource::Local;
    }
    if let Some(prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.to_owned(),
            field,
        };
        let prof_key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            list = parse(&prof_key_str, val)?;
            source = PolicySource::GlobalProfile(prof_name.to_owned());
        }
        if let Some(val) = layered.local().get(&prof_key) {
            list = parse(&prof_key_str, val)?;
            source = PolicySource::LocalProfile(prof_name.to_owned());
        }
    }
    Ok((list, source))
}

/// Writes sandbox, network, path, and environment allowlist fields to `ord agent policy --json`.
pub(super) fn write_sandbox_policy_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    sb: &ResolvedSandboxPolicy,
) {
    obj.field_str("sandbox", sb.sandbox.as_str());
    obj.field_str("sandbox_source", &sb.sandbox_source.label());
    obj.field_str("sandbox_backend", sb.sandbox_backend);
    obj.field_str("network", sb.network.as_str());
    obj.field_str("network_source", &sb.network_source.label());
    obj.field_array("network_allowlist", |arr| {
        for host in &sb.network_allowlist {
            arr.str(host);
        }
    });
    obj.field_str(
        "network_allowlist_source",
        &sb.network_allowlist_source.label(),
    );
    obj.field_array("allow_read", |arr| {
        for path in &sb.allow_read {
            let esc = crate::display::escape_cow(path.as_bytes());
            arr.str(&esc);
        }
    });
    obj.field_str("allow_read_source", &sb.allow_read_source.label());
    obj.field_array("allow_write", |arr| {
        for path in &sb.allow_write {
            let esc = crate::display::escape_cow(path.as_bytes());
            arr.str(&esc);
        }
    });
    obj.field_str("allow_write_source", &sb.allow_write_source.label());
    obj.field_array("allow_env", |arr| {
        for var in &sb.allow_env {
            arr.str(var);
        }
    });
    obj.field_str("allow_env_source", &sb.allow_env_source.label());
}

/// Writes sandbox, network, path, and environment allowlist lines to `ord agent policy` text output.
pub(super) fn write_sandbox_policy_text(
    out: &mut String,
    sb: &ResolvedSandboxPolicy,
    style: Style,
) {
    let _ = writeln!(
        out,
        "{}    {}  {}",
        style.header("sandbox:"),
        sb.sandbox.as_str(),
        style.dim(&format!("({})", sb.sandbox_source.label())),
    );
    let _ = writeln!(
        out,
        "{}  {}",
        style.header("sandbox_backend:"),
        sb.sandbox_backend,
    );
    let _ = writeln!(
        out,
        "{}    {}  {}",
        style.header("network:"),
        sb.network.as_str(),
        style.dim(&format!("({})", sb.network_source.label())),
    );
    write_list_line(
        out,
        "network_allowlist:",
        &sb.network_allowlist,
        &sb.network_allowlist_source,
        style,
    );
    write_list_line(
        out,
        "allow_read:",
        &sb.allow_read,
        &sb.allow_read_source,
        style,
    );
    write_list_line(
        out,
        "allow_write:",
        &sb.allow_write,
        &sb.allow_write_source,
        style,
    );
    write_list_line(
        out,
        "allow_env:",
        &sb.allow_env,
        &sb.allow_env_source,
        style,
    );
}

fn write_list_line(
    out: &mut String,
    label: &str,
    items: &[String],
    source: &PolicySource,
    style: Style,
) {
    let rendered = if items.is_empty() {
        style.dim("(none)")
    } else {
        items
            .iter()
            .map(|item| escape(item.as_bytes()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(
        out,
        "{}  {rendered}  {}",
        style.header(label),
        style.dim(&format!("({})", source.label())),
    );
}
