//! Layered resolution for `ord agent` OS sandbox, network, path, and
//! environment allowlist guardrails.

use crate::error::CliError;
use crate::prefs::agent::AgentProfileField;
use crate::prefs::sandbox::{parse_agent_env_list, parse_agent_host_list, parse_agent_path_list};
use crate::prefs::{
    validate_env_var_name, validate_network_host_entry, validate_sandbox_path_entry,
    LayeredPreferences, NetworkPolicy, PrefKey, SandboxMode,
};

use super::{CliPolicyOverrides, PolicySource};

/// Resolved native OS sandbox, network, filesystem allowlist, and environment
/// allowlist policy together with the source layer for each setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSandboxPolicy {
    /// Effective sandbox mode (`strict`, `workspace`, or `off`).
    pub sandbox: SandboxMode,
    /// Source layer for `sandbox`.
    pub sandbox_source: PolicySource,
    /// Effective outbound network policy (`off`, `allowlist`, or `host`).
    pub network: NetworkPolicy,
    /// Source layer for `network`.
    pub network_source: PolicySource,
    /// Normalized allowed outbound hosts (`host` or `host:port`).
    pub network_allowlist: Vec<String>,
    /// Source layer for `network_allowlist`.
    pub network_allowlist_source: PolicySource,
    /// Additional host paths permitted for reading.
    pub allow_read: Vec<String>,
    /// Source layer for `allow_read`.
    pub allow_read_source: PolicySource,
    /// Additional host paths permitted for writing.
    pub allow_write: Vec<String>,
    /// Source layer for `allow_write`.
    pub allow_write_source: PolicySource,
    /// Additional host environment variable names permitted in the child.
    pub allow_env: Vec<String>,
    /// Source layer for `allow_env`.
    pub allow_env_source: PolicySource,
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

    Ok(ResolvedSandboxPolicy {
        sandbox,
        sandbox_source,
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
