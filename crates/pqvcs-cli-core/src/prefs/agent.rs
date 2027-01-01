//! Agent guardrail preference validation, parsing, and additive deny-path
//! merging helpers for [`crate::prefs`].

use std::time::Duration;

use crate::error::CliError;
use crate::repo::bad;

use super::{is_valid_alias_ident, PrefKey};

/// Supported fields under `agent.profile.<name>.<field>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentProfileField {
    /// Agent workload name (`name`).
    Name,
    /// Delegation duration in hours (`hours`).
    Hours,
    /// Delegation TTL duration (`ttl`, e.g. `15m`, `2h`).
    Ttl,
    /// Wall-clock command timeout (`timeout`, e.g. `30s`, `15m`).
    Timeout,
    /// Action on out-of-scope edits (`on_scope_violation`: `revert`, `keep`, or `prompt`).
    OnScopeViolation,
    /// Policy for remote push and pull request actions (`remote_actions`: `deny`, `prompt`, or `allow`).
    RemoteActions,
    /// Comma-separated allowed repository-relative path globs (`scope`).
    Scope,
    /// Comma-separated denied repository-relative path globs (`deny_paths`).
    DenyPaths,
    /// OS sandboxing mode (`sandbox`: `strict`, `workspace`, or `off`).
    Sandbox,
    /// Outbound network policy (`network`: `off`, `allowlist`, or `host`).
    Network,
    /// Comma-separated allowed outbound hosts (`network_allowlist`).
    NetworkAllowlist,
    /// Comma-separated extra readable host paths (`allow_read`).
    AllowRead,
    /// Comma-separated extra writable host paths (`allow_write`).
    AllowWrite,
    /// Comma-separated extra inherited environment variable names (`allow_env`).
    AllowEnv,
    /// Maximum changed files allowed in a run (`max_files`).
    MaxFiles,
    /// Maximum added + deleted lines across regular files allowed in a run (`max_lines`).
    MaxLines,
    /// Maximum total diff byte size allowed in a run (`max_bytes`).
    MaxBytes,
}

impl AgentProfileField {
    /// Parses a profile field suffix.
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "name" => Some(Self::Name),
            "hours" => Some(Self::Hours),
            "ttl" => Some(Self::Ttl),
            "timeout" => Some(Self::Timeout),
            "on_scope_violation" => Some(Self::OnScopeViolation),
            "remote_actions" => Some(Self::RemoteActions),
            "scope" => Some(Self::Scope),
            "deny_paths" => Some(Self::DenyPaths),
            "sandbox" => Some(Self::Sandbox),
            "network" => Some(Self::Network),
            "network_allowlist" => Some(Self::NetworkAllowlist),
            "allow_read" => Some(Self::AllowRead),
            "allow_write" => Some(Self::AllowWrite),
            "allow_env" => Some(Self::AllowEnv),
            "max_files" => Some(Self::MaxFiles),
            "max_lines" => Some(Self::MaxLines),
            "max_bytes" => Some(Self::MaxBytes),
            _ => None,
        }
    }

    /// Canonical string form of this profile field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Hours => "hours",
            Self::Ttl => "ttl",
            Self::Timeout => "timeout",
            Self::OnScopeViolation => "on_scope_violation",
            Self::RemoteActions => "remote_actions",
            Self::Scope => "scope",
            Self::DenyPaths => "deny_paths",
            Self::Sandbox => "sandbox",
            Self::Network => "network",
            Self::NetworkAllowlist => "network_allowlist",
            Self::AllowRead => "allow_read",
            Self::AllowWrite => "allow_write",
            Self::AllowEnv => "allow_env",
            Self::MaxFiles => "max_files",
            Self::MaxLines => "max_lines",
            Self::MaxBytes => "max_bytes",
        }
    }
}

/// Optional blast-radius caps enforced at agent run close.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlastRadiusBudget {
    /// Maximum number of changed files permitted in a run (`None` = unbounded).
    pub max_files: Option<u64>,
    /// Maximum total added + deleted lines across regular files (`None` = unbounded).
    pub max_lines: Option<u64>,
    /// Maximum total diff byte size permitted in a run (`None` = unbounded).
    pub max_bytes: Option<u64>,
}

impl BlastRadiusBudget {
    /// Returns `true` when no file, line, or byte limit is configured.
    pub fn is_unbounded(self) -> bool {
        self.max_files.is_none() && self.max_lines.is_none() && self.max_bytes.is_none()
    }
}

/// Built-in default agent workload name when neither `--name` nor preferences
/// configure one.
pub const DEFAULT_AGENT_NAME: &str = "agent";

/// Built-in default agent delegation duration in hours when neither `--hours`
/// nor preferences configure one.
const DEFAULT_AGENT_HOURS: u64 = 8;

/// String form of [`DEFAULT_AGENT_HOURS`].
pub const DEFAULT_AGENT_HOURS_STR: &str = "8";

/// String form of [`AgentDuration::DEFAULT_TTL`].
pub(super) const DEFAULT_AGENT_TTL_STR: &str = "8h";

/// Built-in default agent allowed path glob when neither `--scope` nor
/// preferences configure one.
pub const DEFAULT_AGENT_SCOPE: &str = "**";

/// Action taken by `ord agent` when the run ends with out-of-scope edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeViolationAction {
    /// Automatically revert rejected out-of-scope paths on disk to the pre-run tree.
    Revert,
    /// Preserve rejected out-of-scope paths on disk and print the `ord restore` hint.
    Keep,
    /// Prompt on an interactive terminal to approve under the local device key, revert, or keep on disk; falls back to `Revert` when non-interactive.
    Prompt,
}

impl ScopeViolationAction {
    /// Built-in default action when an agent run violates its path scope.
    pub const DEFAULT: Self = Self::Revert;

    /// Parses `"revert"`, `"keep"`, or `"prompt"`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "revert" => Some(Self::Revert),
            "keep" => Some(Self::Keep),
            "prompt" => Some(Self::Prompt),
            _ => None,
        }
    }

    /// Parses and validates a preference value (`revert`, `keep`, or `prompt`).
    pub fn parse_pref(key: &str, raw: &str) -> Result<Self, CliError> {
        Self::parse(raw).ok_or_else(|| {
            bad(
                key,
                "on_scope_violation must be 'revert', 'keep', or 'prompt'",
            )
        })
    }

    /// Canonical lowercase string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revert => "revert",
            Self::Keep => "keep",
            Self::Prompt => "prompt",
        }
    }
}

/// String form of [`ScopeViolationAction::DEFAULT`].
pub(super) const DEFAULT_AGENT_ON_SCOPE_VIOLATION_STR: &str = "revert";

/// Policy controlling remote push and pull request mutations inside delegated agent runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteActionsPolicy {
    /// Block remote push and pull request mutations inside delegated agent runs.
    Deny,
    /// Require interactive operator confirmation on a terminal; fail closed when non-interactive.
    Prompt,
    /// Permit remote push and pull request mutations without prompting.
    Allow,
}

impl RemoteActionsPolicy {
    /// Built-in default remote-action policy for delegated agent runs.
    pub const DEFAULT: Self = Self::Prompt;

    /// Parses `"deny"`, `"prompt"`, or `"allow"`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "deny" => Some(Self::Deny),
            "prompt" => Some(Self::Prompt),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }

    /// Parses and validates a preference value (`deny`, `prompt`, or `allow`).
    pub fn parse_pref(key: &str, raw: &str) -> Result<Self, CliError> {
        Self::parse(raw)
            .ok_or_else(|| bad(key, "remote_actions must be 'deny', 'prompt', or 'allow'"))
    }

    /// Canonical lowercase string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Prompt => "prompt",
            Self::Allow => "allow",
        }
    }
}

/// String form of [`RemoteActionsPolicy::DEFAULT`].
pub(super) const DEFAULT_AGENT_REMOTE_ACTIONS_STR: &str = "prompt";

/// The environment variable that holds the active run's maximum changed-files budget.
pub const AGENT_MAX_FILES_VAR: &str = "ORD_AGENT_MAX_FILES";
/// The environment variable that holds the active run's maximum line-churn budget.
pub const AGENT_MAX_LINES_VAR: &str = "ORD_AGENT_MAX_LINES";
/// The environment variable that holds the active run's maximum diff-byte budget.
pub const AGENT_MAX_BYTES_VAR: &str = "ORD_AGENT_MAX_BYTES";

/// Test-only: minimum allowed agent TTL / timeout in milliseconds, below [`AgentDuration::MIN`].
pub const AGENT_MIN_DURATION_ENV: &str = "ORD_TEST_AGENT_MIN_DURATION_MS";

/// Test-only: finalization reserve before delegation expiry in milliseconds,
/// overriding the default `min(2s, ttl / 4)` reserve so short-TTL tests can
/// terminate promptly while keeping ample headroom for signing `RUN_END`.
pub const AGENT_FINALIZATION_RESERVE_ENV: &str = "ORD_TEST_AGENT_FINALIZATION_RESERVE_MS";

/// Parsing and formatting helpers for sub-hour agent delegation TTLs and timeouts.
#[derive(Debug, Clone, Copy)]
pub struct AgentDuration;

impl AgentDuration {
    /// Built-in default agent delegation TTL (`8h`).
    pub const DEFAULT_TTL: Duration =
        Duration::from_secs(DEFAULT_AGENT_HOURS.saturating_mul(3_600));

    /// Minimum allowed agent delegation TTL / timeout (`1s`).
    pub const MIN: Duration = Duration::from_secs(1);

    /// Maximum allowed agent delegation TTL / timeout (`168h`, 7 days).
    pub const MAX: Duration = Duration::from_secs(168 * 3_600);

    /// Effective minimum allowed agent delegation TTL / timeout.
    ///
    /// Returns [`Self::MIN`] (`1s`) by default, or a sub-second floor when
    /// [`AGENT_MIN_DURATION_ENV`] is set to a positive integer in `1..=1000`.
    pub fn effective_min() -> Duration {
        resolve_min_duration(crate::env::var(AGENT_MIN_DURATION_ENV).ok().as_deref())
    }

    /// Parses a CLI `--ttl` argument (`1s..=168h`).
    pub fn parse_ttl_arg(raw: &str) -> Result<Duration, String> {
        parse_agent_duration_str(raw, Self::effective_min(), Self::MAX, "ttl")
    }

    /// Parses a CLI `--timeout` argument (`1s..=168h`).
    pub fn parse_timeout_arg(raw: &str) -> Result<Duration, String> {
        parse_agent_duration_str(raw, Self::effective_min(), Self::MAX, "timeout")
    }

    /// Parses and validates an agent delegation TTL preference (`1s..=168h`).
    pub fn parse_ttl(key: &str, raw: &str) -> Result<Duration, CliError> {
        Self::parse_ttl_arg(raw).map_err(|msg| bad(key, &msg))
    }

    /// Parses and validates an agent wall-clock timeout preference (`1s..=168h`).
    pub fn parse_timeout(key: &str, raw: &str) -> Result<Duration, CliError> {
        Self::parse_timeout_arg(raw).map_err(|msg| bad(key, &msg))
    }

    /// Formats an agent duration concisely with the largest exact unit (`h`, `m`, `s`, or `ms`).
    pub fn format(duration: Duration) -> String {
        if duration.subsec_nanos() == 0 {
            let secs = duration.as_secs();
            if secs > 0 && secs.checked_rem(3_600) == Some(0) {
                return format!("{}h", secs.checked_div(3_600).unwrap_or(0));
            }
            if secs > 0 && secs.checked_rem(60) == Some(0) {
                return format!("{}m", secs.checked_div(60).unwrap_or(0));
            }
            return format!("{secs}s");
        }
        format!("{}ms", duration.as_millis())
    }
}

/// Resolves the effective minimum agent duration from an optional millisecond
/// override string ([`AGENT_MIN_DURATION_ENV`]).
///
/// Accepts positive integers in `1..=1000` (clamped at [`AgentDuration::MIN`]);
/// falls back to [`AgentDuration::MIN`] for unset, zero, non-numeric, or
/// out-of-range values.
pub(super) fn resolve_min_duration(raw: Option<&str>) -> Duration {
    const MIN_MS: u64 = 1_000;
    if let Some(ms) = raw
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| (1..=MIN_MS).contains(&ms))
    {
        return Duration::from_millis(ms);
    }
    AgentDuration::MIN
}

/// Validates an agent profile name: 1..=64 ASCII letters, digits, `-`, or `_`
/// starting with a letter or digit.
pub fn validate_agent_profile_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("agent.profile.{name}"),
            "profile name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    Ok(())
}

/// Validates an agent workload name: 1..=64 printable ASCII bytes and not
/// whitespace-only.
pub fn validate_agent_name(key: &str, name: &str) -> Result<(), CliError> {
    if name.is_empty()
        || name.len() > 64
        || name.trim().is_empty()
        || !name.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(bad(key, "agent name must be 1 to 64 printable ASCII bytes"));
    }
    Ok(())
}

/// Parses and validates an agent delegation duration in hours (`1..=168`).
pub fn parse_agent_hours(key: &str, raw: &str) -> Result<u64, CliError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(key, "hours must be an integer from 1 to 168"));
    }
    let hours = raw
        .parse::<u64>()
        .map_err(|_| bad(key, "hours must be an integer from 1 to 168"))?;
    if !(1..=168).contains(&hours) {
        return Err(bad(key, "hours must be an integer from 1 to 168"));
    }
    Ok(hours)
}

/// Parses and validates a positive integer blast-radius limit (`>= 1`).
pub fn parse_agent_budget_limit(key: &str, raw: &str, label: &str) -> Result<u64, CliError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(key, &format!("{label} must be a positive integer")));
    }
    let value = raw
        .parse::<u64>()
        .map_err(|_| bad(key, &format!("{label} is too large")))?;
    if value == 0 {
        return Err(bad(key, &format!("{label} must be a positive integer")));
    }
    Ok(value)
}

/// Parses a positive duration string supporting `s`, `m`, and `h` units
/// (plus `ms` for sub-second values when allowed by `min`).
fn parse_agent_duration_str(
    raw: &str,
    min: Duration,
    max: Duration,
    label: &str,
) -> Result<Duration, String> {
    if raw.is_empty() {
        return Err(format!("{label} cannot be empty"));
    }
    let duration = if let Some(ms_str) = raw.strip_suffix("ms") {
        let ms = parse_duration_digits(ms_str, raw, label)?;
        Duration::from_millis(ms)
    } else if let Some(sec_str) = raw.strip_suffix('s') {
        let secs = parse_duration_digits(sec_str, raw, label)?;
        Duration::from_secs(secs)
    } else if let Some(min_str) = raw.strip_suffix('m') {
        let mins = parse_duration_digits(min_str, raw, label)?;
        let secs = mins
            .checked_mul(60)
            .ok_or_else(|| format!("{label} '{raw}' is too large"))?;
        Duration::from_secs(secs)
    } else if let Some(hour_str) = raw.strip_suffix('h') {
        let hours = parse_duration_digits(hour_str, raw, label)?;
        let secs = hours
            .checked_mul(3_600)
            .ok_or_else(|| format!("{label} '{raw}' is too large"))?;
        Duration::from_secs(secs)
    } else {
        return Err(format!(
            "invalid {label} '{raw}': expected a duration with unit s, m, or h (for example 30s, 15m, or 2h)"
        ));
    };
    if duration < min || duration > max {
        return Err(format!(
            "{label} '{raw}' must be between {} and {}",
            AgentDuration::format(min),
            AgentDuration::format(max),
        ));
    }
    Ok(duration)
}

fn parse_duration_digits(digits: &str, raw: &str, label: &str) -> Result<u64, String> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid {label} '{raw}': expected a duration with unit s, m, or h (for example 30s, 15m, or 2h)"
        ));
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("{label} '{raw}' is too large"))
}

/// Validates and normalizes a repository-relative path glob passed to `--scope`
/// or `--deny-path`. Rejects empty patterns, NUL bytes, leading `!`, absolute
/// paths, backslashes, empty segments, and `..` segments.
pub fn normalize_scope_pattern(raw: &str) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not contain NUL bytes",
        ));
    }
    if raw.starts_with('!') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not start with '!' (use --deny-path instead)",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || has_windows_drive_prefix(raw) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must be repository-relative, not absolute",
        ));
    }
    if raw.contains('\\') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must use '/' separators",
        ));
    }
    let mut normalized = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain empty segments or trailing '/'",
            ));
        }
        if segment == ".." {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain '..'",
            ));
        }
        if segment == "." {
            continue;
        }
        normalized.push(segment);
    }
    if normalized.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    Ok(normalized.join("/").into_bytes())
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic())
}

/// Parses and validates a comma-separated list of repository-relative glob
/// patterns using `normalize_scope_pattern`, preserving order without
/// duplicates.
pub fn parse_agent_pattern_list(key: &str, raw: &str) -> Result<Vec<String>, CliError> {
    let mut patterns = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        let normalized_bytes = normalize_scope_pattern(trimmed).map_err(|err| match err {
            CliError::BadAgentArgs(msg) => bad(key, msg),
            other => other,
        })?;
        let normalized = String::from_utf8(normalized_bytes)
            .map_err(|_| bad(key, "path scope pattern must be valid UTF-8"))?;
        if !patterns.contains(&normalized) {
            patterns.push(normalized);
        }
    }
    if patterns.is_empty() {
        return Err(bad(key, "path scope pattern must not be empty"));
    }
    Ok(patterns)
}

/// Validates the value for any `agent.*` preference key. Non-agent keys are
/// accepted as a no-op here so callers can compose this with other key
/// validators.
pub fn validate_agent_pref_value(key: &PrefKey, value: &str) -> Result<(), CliError> {
    let key_str = key.as_key_string();
    match key {
        PrefKey::AgentDefaultName
        | PrefKey::AgentProfile {
            field: AgentProfileField::Name,
            ..
        } => validate_agent_name(&key_str, value),
        PrefKey::AgentDefaultHours
        | PrefKey::AgentProfile {
            field: AgentProfileField::Hours,
            ..
        } => {
            let _ = parse_agent_hours(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentDefaultTtl
        | PrefKey::AgentProfile {
            field: AgentProfileField::Ttl,
            ..
        } => {
            let _ = AgentDuration::parse_ttl(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentDefaultTimeout
        | PrefKey::AgentProfile {
            field: AgentProfileField::Timeout,
            ..
        } => {
            let _ = AgentDuration::parse_timeout(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentOnScopeViolation
        | PrefKey::AgentProfile {
            field: AgentProfileField::OnScopeViolation,
            ..
        } => {
            let _ = ScopeViolationAction::parse_pref(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentRemoteActions
        | PrefKey::AgentProfile {
            field: AgentProfileField::RemoteActions,
            ..
        } => {
            let _ = RemoteActionsPolicy::parse_pref(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentDefaultScope
        | PrefKey::AgentDenyPaths
        | PrefKey::AgentProfile {
            field: AgentProfileField::Scope | AgentProfileField::DenyPaths,
            ..
        } => {
            let _ = parse_agent_pattern_list(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentSandbox
        | PrefKey::AgentProfile {
            field: AgentProfileField::Sandbox,
            ..
        } => {
            let _ = super::SandboxMode::parse_pref(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentNetwork
        | PrefKey::AgentProfile {
            field: AgentProfileField::Network,
            ..
        } => {
            let _ = super::NetworkPolicy::parse_pref(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentNetworkAllowlist
        | PrefKey::AgentProfile {
            field: AgentProfileField::NetworkAllowlist,
            ..
        } => {
            let _ = super::sandbox::parse_agent_host_list(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentAllowRead
        | PrefKey::AgentAllowWrite
        | PrefKey::AgentProfile {
            field: AgentProfileField::AllowRead | AgentProfileField::AllowWrite,
            ..
        } => {
            let _ = super::sandbox::parse_agent_path_list(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentAllowEnv
        | PrefKey::AgentProfile {
            field: AgentProfileField::AllowEnv,
            ..
        } => {
            let _ = super::sandbox::parse_agent_env_list(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentDefaultMaxFiles
        | PrefKey::AgentProfile {
            field: AgentProfileField::MaxFiles,
            ..
        } => {
            let _ = parse_agent_budget_limit(&key_str, value, "max_files")?;
            Ok(())
        }
        PrefKey::AgentDefaultMaxLines
        | PrefKey::AgentProfile {
            field: AgentProfileField::MaxLines,
            ..
        } => {
            let _ = parse_agent_budget_limit(&key_str, value, "max_lines")?;
            Ok(())
        }
        PrefKey::AgentDefaultMaxBytes
        | PrefKey::AgentProfile {
            field: AgentProfileField::MaxBytes,
            ..
        } => {
            let _ = parse_agent_budget_limit(&key_str, value, "max_bytes")?;
            Ok(())
        }
        PrefKey::CoreEditor
        | PrefKey::CommitTemplate
        | PrefKey::UserName
        | PrefKey::UserEmail
        | PrefKey::KeyDir
        | PrefKey::UiColor
        | PrefKey::UiPager
        | PrefKey::UiTime
        | PrefKey::DiffContext
        | PrefKey::DiffLayout
        | PrefKey::DiffSideBySideOverflow
        | PrefKey::DiffSyntax
        | PrefKey::DiffTool
        | PrefKey::DiffToolCmd
        | PrefKey::MergeTool
        | PrefKey::MergeToolCmd
        | PrefKey::MergeReuseResolutions
        | PrefKey::RebaseAutoSquash
        | PrefKey::GitAutoSyncLfs
        | PrefKey::GitAutoSyncSubmodules
        | PrefKey::LogDefaultRevset
        | PrefKey::LogTemplate
        | PrefKey::BlameIgnoreRevsFile
        | PrefKey::RevsetTrunk
        | PrefKey::RevsetImmutableHeads
        | PrefKey::FixDefaultRevset
        | PrefKey::FixTool { .. }
        | PrefKey::Alias(_)
        | PrefKey::RevsetAlias(_)
        | PrefKey::TemplateAlias(_) => Ok(()),
    }
}

/// Combines global and local additive deny-path values, normalizing and
/// deduplicating patterns while preserving precedence order.
pub(super) fn merge_additive_deny(key: &PrefKey, global: &str, local: &str) -> String {
    let key_str = key.as_key_string();
    let Ok(mut merged) = parse_agent_pattern_list(&key_str, global) else {
        return format!("{global},{local}");
    };
    if let Ok(local_patterns) = parse_agent_pattern_list(&key_str, local) {
        for pat in local_patterns {
            if !merged.contains(&pat) {
                merged.push(pat);
            }
        }
    }
    merged.join(",")
}

#[cfg(test)]
mod budget_tests;
