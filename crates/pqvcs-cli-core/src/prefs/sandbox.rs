//! Sandbox mode, network policy, and allowlist preference parsers for `ord agent`.

use crate::error::CliError;
use crate::repo::bad;

/// OS process/filesystem sandboxing mode for `ord agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// Strict OS sandbox: workspace-only writes, minimal host read allowlist,
    /// blocked device key store and concrete `--deny-path` targets, scrubbed env.
    Strict,
    /// Workspace OS sandbox (default): workspace-only writes, host system reads
    /// allowed except blocked device key store and concrete `--deny-path` targets,
    /// scrubbed env.
    Workspace,
    /// Unconfined execution without OS sandboxing or environment scrubbing.
    Off,
}

impl SandboxMode {
    /// Built-in default sandbox mode (`workspace`).
    pub const DEFAULT: Self = Self::Workspace;

    /// Parses `"strict"`, `"workspace"`, or `"off"`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "workspace" => Some(Self::Workspace),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Parses and validates a preference value (`strict`, `workspace`, or `off`).
    pub fn parse_pref(key: &str, raw: &str) -> Result<Self, CliError> {
        Self::parse(raw)
            .ok_or_else(|| bad(key, "sandbox mode must be 'strict', 'workspace', or 'off'"))
    }

    /// Canonical lowercase string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Workspace => "workspace",
            Self::Off => "off",
        }
    }

    /// Whether OS sandboxing is enabled.
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// String form of [`SandboxMode::DEFAULT`].
pub(super) const DEFAULT_AGENT_SANDBOX_STR: &str = "workspace";

/// Outbound network policy for sandboxed `ord agent` child processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Disable outbound network access (default).
    Off,
    /// Permit outbound connections only to explicitly allowlisted hosts.
    Allowlist,
    /// Permit unrestricted host network access.
    Host,
}

impl NetworkPolicy {
    /// Built-in default network policy (`off`).
    pub const DEFAULT: Self = Self::Off;

    /// Parses `"off"`, `"allowlist"`, or `"host"`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "allowlist" => Some(Self::Allowlist),
            "host" => Some(Self::Host),
            _ => None,
        }
    }

    /// Parses and validates a preference value (`off`, `allowlist`, or `host`).
    pub fn parse_pref(key: &str, raw: &str) -> Result<Self, CliError> {
        Self::parse(raw)
            .ok_or_else(|| bad(key, "network policy must be 'off', 'allowlist', or 'host'"))
    }

    /// Canonical lowercase string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Allowlist => "allowlist",
            Self::Host => "host",
        }
    }
}

/// String form of [`NetworkPolicy::DEFAULT`].
pub(super) const DEFAULT_AGENT_NETWORK_STR: &str = "off";

/// Validates a single environment variable name for `--allow-env` / `agent.allow_env`.
pub fn validate_env_var_name(key: &str, name: &str) -> Result<(), CliError> {
    if name.is_empty() || name.len() > 256 {
        return Err(bad(key, "environment variable name must be 1 to 256 bytes"));
    }
    if name
        .bytes()
        .any(|b| b == b'=' || b == 0 || b == b'\n' || b == b'\r')
    {
        return Err(bad(
            key,
            "environment variable name must not contain '=', NUL, or newlines",
        ));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(bad(
            key,
            "environment variable name must contain only ASCII letters, digits, or '_'",
        ));
    }
    Ok(())
}

/// Parses a comma-separated list of environment variable names, preserving order
/// without duplicates.
pub fn parse_agent_env_list(key: &str, raw: &str) -> Result<Vec<String>, CliError> {
    let mut names = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        validate_env_var_name(key, trimmed)?;
        if !names.iter().any(|existing| existing == trimmed) {
            names.push(trimmed.to_owned());
        }
    }
    if names.is_empty() {
        return Err(bad(key, "environment variable list must not be empty"));
    }
    Ok(names)
}

/// Validates a single filesystem path entry for `--allow-read` / `--allow-write`.
pub fn validate_sandbox_path_entry(key: &str, raw: &str) -> Result<(), CliError> {
    if raw.is_empty() {
        return Err(bad(key, "sandbox path must not be empty"));
    }
    if raw.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(bad(
            key,
            "sandbox path must not contain NUL bytes or newlines",
        ));
    }
    Ok(())
}

/// Parses a comma-separated list of filesystem paths for `agent.allow_read` /
/// `agent.allow_write`, preserving order without duplicates.
pub fn parse_agent_path_list(key: &str, raw: &str) -> Result<Vec<String>, CliError> {
    let mut paths = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        validate_sandbox_path_entry(key, trimmed)?;
        if !paths.iter().any(|existing| existing == trimmed) {
            paths.push(trimmed.to_owned());
        }
    }
    if paths.is_empty() {
        return Err(bad(key, "sandbox path list must not be empty"));
    }
    Ok(paths)
}

/// Validates a single host or `host:port` entry for `--allow-host` /
/// `agent.network_allowlist`.
pub fn validate_network_host_entry(key: &str, raw: &str) -> Result<(), CliError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(bad(key, "network allowlist host must be 1 to 255 bytes"));
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, 0 | b'/' | b'\\'))
    {
        return Err(bad(
            key,
            "network allowlist host must be a hostname or host:port without whitespace or slashes",
        ));
    }
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && !raw.starts_with('[')
    {
        if host.is_empty() {
            return Err(bad(key, "network allowlist host cannot be empty"));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            bad(
                key,
                "network allowlist port must be a valid TCP/UDP port (1..=65535)",
            )
        })?;
        if port == 0 {
            return Err(bad(key, "network allowlist port must be 1..=65535"));
        }
    }
    Ok(())
}

/// Parses a comma-separated list of allowed network hosts (`host` or `host:port`).
pub fn parse_agent_host_list(key: &str, raw: &str) -> Result<Vec<String>, CliError> {
    let mut hosts = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        validate_network_host_entry(key, trimmed)?;
        let normalized = trimmed.to_ascii_lowercase();
        if !hosts.contains(&normalized) {
            hosts.push(normalized);
        }
    }
    if hosts.is_empty() {
        return Err(bad(key, "network allowlist must not be empty"));
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests;
