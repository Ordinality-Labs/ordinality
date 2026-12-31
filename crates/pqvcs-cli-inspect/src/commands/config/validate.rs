//! Validation for user preference values set via `ord config set`.

use pqvcs_cli_core::prefs::{
    parse_diff_context, parse_diff_layout, parse_diff_side_by_side_overflow, parse_diff_syntax,
    tokenize_alias_value, validate_agent_pref_value, validate_fix_pref_value, validate_raw_value,
    LogTemplate, PrefKey,
};
use pqvcs_cli_engine::commands::{difftool, mergetool};
use pqvcs_cli_runtime::term::{validate_pager_command, ColorChoice, TimePref};

use crate::commands::editor;
use crate::error::CliError;
use crate::repo::bad;

pub(super) fn validate_pref_value(
    key: &PrefKey,
    value: &str,
    existing_tool_cmd: Option<&str>,
) -> Result<(), CliError> {
    let key_str = key.as_key_string();
    validate_raw_value(&key_str, value)?;
    match key {
        PrefKey::CoreEditor => editor::validate_editor_value(value),
        PrefKey::UserName | PrefKey::UserEmail => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "value cannot be empty or whitespace-only"));
            }
            Ok(())
        }
        PrefKey::UiColor => {
            if ColorChoice::parse(value).is_none() {
                return Err(bad("ui.color", "expected 'auto', 'always', or 'never'"));
            }
            Ok(())
        }
        PrefKey::UiPager => validate_pager_command(value),
        PrefKey::UiTime => {
            if TimePref::parse(value).is_none() {
                return Err(bad("ui.time", "expected 'auto', 'relative', or 'utc'"));
            }
            Ok(())
        }
        PrefKey::DiffContext => {
            let _ = parse_diff_context(value)?;
            Ok(())
        }
        PrefKey::DiffLayout => {
            let _ = parse_diff_layout(value)?;
            Ok(())
        }
        PrefKey::DiffSideBySideOverflow => {
            let _ = parse_diff_side_by_side_overflow(value)?;
            Ok(())
        }
        PrefKey::DiffSyntax => {
            let _ = parse_diff_syntax(value)?;
            Ok(())
        }
        PrefKey::DiffTool => difftool::validate_tool(value, existing_tool_cmd),
        PrefKey::DiffToolCmd => difftool::validate_tool_cmd(value),
        PrefKey::MergeTool => mergetool::validate_tool(value, existing_tool_cmd),
        PrefKey::MergeToolCmd => mergetool::validate_tool_cmd(value),
        PrefKey::MergeReuseResolutions
        | PrefKey::RebaseAutoSquash
        | PrefKey::GitAutoSyncLfs
        | PrefKey::GitAutoSyncSubmodules => {
            if pqvcs_cli_core::repo::parse_bool_setting(value).is_none() {
                return Err(bad(&key_str, "expected true or false"));
            }
            Ok(())
        }
        PrefKey::LogDefaultRevset | PrefKey::RevsetTrunk | PrefKey::RevsetImmutableHeads => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "revset cannot be empty"));
            }
            Ok(())
        }
        PrefKey::LogTemplate => {
            let _ = LogTemplate::parse(value)?;
            Ok(())
        }
        PrefKey::CommitTemplate | PrefKey::BlameIgnoreRevsFile | PrefKey::KeyDir => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "path cannot be empty or whitespace-only"));
            }
            Ok(())
        }
        PrefKey::AgentDefaultName
        | PrefKey::AgentDefaultHours
        | PrefKey::AgentDefaultTtl
        | PrefKey::AgentDefaultTimeout
        | PrefKey::AgentOnScopeViolation
        | PrefKey::AgentRemoteActions
        | PrefKey::AgentDefaultScope
        | PrefKey::AgentDenyPaths
        | PrefKey::AgentSandbox
        | PrefKey::AgentNetwork
        | PrefKey::AgentNetworkAllowlist
        | PrefKey::AgentAllowRead
        | PrefKey::AgentAllowWrite
        | PrefKey::AgentAllowEnv
        | PrefKey::AgentDefaultMaxFiles
        | PrefKey::AgentDefaultMaxLines
        | PrefKey::AgentDefaultMaxBytes
        | PrefKey::AgentProfile { .. } => validate_agent_pref_value(key, value),
        PrefKey::FixDefaultRevset | PrefKey::FixTool { .. } => validate_fix_pref_value(key, value),
        PrefKey::Alias(_) => {
            let _ = tokenize_alias_value(value)?;
            Ok(())
        }
        PrefKey::RevsetAlias(_) => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "revset alias target cannot be empty"));
            }
            Ok(())
        }
        PrefKey::TemplateAlias(_) => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "template alias target cannot be empty"));
            }
            LogTemplate::parse(value).map_err(|err| match err {
                CliError::Config { value: diag, .. } => CliError::Config {
                    key: key_str.clone(),
                    value: diag,
                },
                other => other,
            })?;
            Ok(())
        }
    }
}
