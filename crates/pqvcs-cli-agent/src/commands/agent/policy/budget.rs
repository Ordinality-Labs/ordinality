//! Blast-radius budget resolution and formatting helpers for `ord agent policy`.

use std::fmt::Write as _;

use crate::error::CliError;
use crate::prefs::{parse_agent_budget_limit, AgentProfileField, LayeredPreferences, PrefKey};
use crate::term::Style;

use super::{PolicySource, ResolvedAgentPolicy};

pub(super) fn resolve_budget_limit(
    layered: &LayeredPreferences,
    profile: Option<&str>,
    default_key: &PrefKey,
    profile_field: AgentProfileField,
    label: &str,
    cli_override: Option<u64>,
) -> Result<(Option<u64>, PolicySource), CliError> {
    let mut limit: Option<u64> = None;
    let mut source = PolicySource::Default;
    let default_key_str = default_key.as_key_string();
    if let Some(val) = layered.global().get(default_key) {
        limit = Some(parse_agent_budget_limit(&default_key_str, val, label)?);
        source = PolicySource::Global;
    }
    for block in layered.matching_conditionals() {
        if let Some(val) = block.get(default_key) {
            limit = Some(parse_agent_budget_limit(&default_key_str, val, label)?);
            source = PolicySource::Conditional(block.condition().label());
        }
    }
    if let Some(val) = layered.local().get(default_key) {
        limit = Some(parse_agent_budget_limit(&default_key_str, val, label)?);
        source = PolicySource::Local;
    }
    if let Some(prof_name) = profile {
        let prof_key = PrefKey::AgentProfile {
            name: prof_name.to_owned(),
            field: profile_field,
        };
        let key_str = prof_key.as_key_string();
        if let Some(val) = layered.global().get(&prof_key) {
            limit = Some(parse_agent_budget_limit(&key_str, val, label)?);
            source = PolicySource::GlobalProfile(prof_name.to_owned());
        }
        for block in layered.matching_conditionals() {
            if let Some(val) = block.get(&prof_key) {
                limit = Some(parse_agent_budget_limit(&key_str, val, label)?);
                source = PolicySource::ConditionalProfile(
                    prof_name.to_owned(),
                    block.condition().label(),
                );
            }
        }
        if let Some(val) = layered.local().get(&prof_key) {
            limit = Some(parse_agent_budget_limit(&key_str, val, label)?);
            source = PolicySource::LocalProfile(prof_name.to_owned());
        }
    }
    if let Some(val) = cli_override {
        limit = Some(val);
        source = PolicySource::Cli;
    }
    Ok((limit, source))
}

pub(super) fn write_budget_text(out: &mut String, policy: &ResolvedAgentPolicy, style: Style) {
    for (label, value, source) in [
        ("max_files:", policy.max_files, &policy.max_files_source),
        ("max_lines:", policy.max_lines, &policy.max_lines_source),
        ("max_bytes:", policy.max_bytes, &policy.max_bytes_source),
    ] {
        let text = value.map_or_else(|| style.dim("(unbounded)"), |n| n.to_string());
        let _ = writeln!(
            out,
            "{}  {text}  {}",
            style.header(label),
            style.dim(&format!("({})", source.label())),
        );
    }
}
