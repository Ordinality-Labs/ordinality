//! Formatter tool preference validation, parsing, and resolution helpers for
//! `ord fix` (`fix.tool.<name>.<command|patterns|enabled>` and
//! `fix.default_revset`).

use crate::error::CliError;
use crate::repo::bad;

use super::agent::parse_agent_pattern_list;
use super::{is_valid_alias_ident, tokenize_alias_value, LayeredPreferences, PrefKey};

/// Supported fields under `fix.tool.<name>.<field>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FixToolField {
    /// Formatter command line (`command`), executed as a stdin-to-stdout pipe.
    Command,
    /// Comma-separated repository-relative path globs (`patterns`).
    Patterns,
    /// Whether this formatter tool is enabled (`enabled`: `true` or `false`).
    Enabled,
}

impl FixToolField {
    /// Parses a formatter tool field suffix.
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "command" => Some(Self::Command),
            "patterns" => Some(Self::Patterns),
            "enabled" => Some(Self::Enabled),
            _ => None,
        }
    }

    /// Canonical string form of this formatter tool field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Patterns => "patterns",
            Self::Enabled => "enabled",
        }
    }
}

/// Resolved configuration for a single named formatter tool across global and
/// repository-local preference layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixToolConfig {
    /// Validated tool name (`fix.tool.<name>.*`).
    pub name: String,
    /// Tokenized command and arguments (non-empty when enabled and valid).
    pub command: Vec<String>,
    /// Normalized repository-relative glob patterns as UTF-8 bytes.
    pub patterns: Vec<Vec<u8>>,
    /// Whether the tool is enabled (defaults to `true` when omitted).
    pub enabled: bool,
}

/// Validates a formatter tool name: 1..=64 ASCII letters, digits, `-`, or `_`
/// starting with a letter or digit.
pub(super) fn validate_fix_tool_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("fix.tool.{name}"),
            "tool name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    Ok(())
}

/// Parses a boolean value (`true` or `false`) for `fix.tool.<name>.enabled`.
pub(super) fn parse_fix_bool(key: &str, raw: &str) -> Result<bool, CliError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(bad(key, "expected 'true' or 'false'")),
    }
}

/// Validates the value for any `fix.*` preference key. Non-fix keys are
/// accepted as a no-op so callers can compose this with other key validators.
pub fn validate_fix_pref_value(key: &PrefKey, value: &str) -> Result<(), CliError> {
    let key_str = key.as_key_string();
    match key {
        PrefKey::FixDefaultRevset => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "revset cannot be empty"));
            }
            Ok(())
        }
        PrefKey::FixTool {
            field: FixToolField::Command,
            ..
        } => {
            let tokens = tokenize_alias_value(value).map_err(|err| match err {
                CliError::Config { value: reason, .. } => bad(&key_str, &reason),
                other => other,
            })?;
            if tokens.first().is_none_or(|first| first.trim().is_empty()) {
                return Err(bad(&key_str, "formatter command cannot be empty"));
            }
            Ok(())
        }
        PrefKey::FixTool {
            field: FixToolField::Patterns,
            ..
        } => {
            let _ = parse_agent_pattern_list(&key_str, value)?;
            Ok(())
        }
        PrefKey::FixTool {
            field: FixToolField::Enabled,
            ..
        } => {
            let _ = parse_fix_bool(&key_str, value)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Resolves all configured formatter tools from `prefs` in deterministic sorted
/// tool-name order, applying Local > Global precedence per field.
pub(super) fn resolve_fix_tools_impl(
    prefs: &LayeredPreferences,
) -> Result<Vec<FixToolConfig>, CliError> {
    let names = prefs.fix_tool_names();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let enabled_key = PrefKey::FixTool {
            name: name.clone(),
            field: FixToolField::Enabled,
        };
        let enabled = match prefs.configured_get(&enabled_key) {
            Some((raw, _)) => parse_fix_bool(&enabled_key.as_key_string(), raw)?,
            None => true,
        };

        let cmd_key = PrefKey::FixTool {
            name: name.clone(),
            field: FixToolField::Command,
        };
        let command = match prefs.configured_get(&cmd_key) {
            Some((raw, _)) => tokenize_alias_value(raw).map_err(|err| match err {
                CliError::Config { value: reason, .. } => bad(&cmd_key.as_key_string(), &reason),
                other => other,
            })?,
            None => Vec::new(),
        };

        let pat_key = PrefKey::FixTool {
            name: name.clone(),
            field: FixToolField::Patterns,
        };
        let patterns = match prefs.configured_get(&pat_key) {
            Some((raw, _)) => parse_agent_pattern_list(&pat_key.as_key_string(), raw)?
                .into_iter()
                .map(String::into_bytes)
                .collect(),
            None => Vec::new(),
        };

        out.push(FixToolConfig {
            name,
            command,
            patterns,
            enabled,
        });
    }
    Ok(out)
}
