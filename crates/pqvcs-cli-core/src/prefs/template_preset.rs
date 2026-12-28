//! Built-in `ord log` template presets and cycle-checked template alias resolution.

use std::collections::{BTreeMap, BTreeSet};

use crate::diag::format_span_diagnostic;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::bad;

use super::{is_valid_alias_ident, LayeredPreferences, PrefKey};

impl LayeredPreferences {
    /// Effective log template aliases (`name -> value`) with local overriding global.
    pub fn template_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.global.iter() {
            if let PrefKey::TemplateAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        for (key, value) in self.local.iter() {
            if let PrefKey::TemplateAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }
}

/// Maximum template alias expansion depth before failing cleanly.
pub(crate) const MAX_TEMPLATE_ALIAS_DEPTH: usize = 16;

/// Metadata and template definition for a built-in `ord log` template preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinLogTemplate {
    /// Preset name accepted by `ord log -T <name>` and `log.template`.
    pub name: &'static str,
    /// Short human-readable summary for help output and shell completion.
    pub description: &'static str,
    /// Underlying template string using standard placeholders and combinators.
    pub template: &'static str,
}

/// Built-in named `ord log` template presets.
pub const BUILTIN_LOG_TEMPLATES: &[BuiltinLogTemplate] = &[
    BuiltinLogTemplate {
        name: "oneline",
        description: "single-line change ID, branches/tags, and first-line description",
        template: r#"separate(" ", working_copy, change_id_short, branches, tags, description_first_line)"#,
    },
    BuiltinLogTemplate {
        name: "compact",
        description: "short change ID, revision, timestamp, branches/tags, status, and first-line description",
        template: r#"separate(" ", working_copy, change_id_short, revision_short, time, branches, tags, conflict, empty, description_first_line)"#,
    },
    BuiltinLogTemplate {
        name: "detailed",
        description: "change ID, revision, timestamp, signer, branches/tags, status, and full description",
        template: r#"separate(" ", working_copy, change_id_short, revision_short, time, signer, branches, tags, op_tag, conflict, empty, immutable) ++ if(description, "\n" ++ description)"#,
    },
    BuiltinLogTemplate {
        name: "full",
        description: "full change and revision IDs, parents, timestamp, signer, metadata, and full description",
        template: r#"separate(" ", working_copy, change_id, revision, time, signer, branches, tags, workspaces, git, op_tag, conflict, empty, immutable) ++ if(parents, "\nparents: " ++ parents) ++ if(git_author, "\ngit-author: " ++ git_author) ++ if(description, "\n" ++ description)"#,
    },
];

/// Looks up a built-in `ord log` template preset by exact name.
pub(crate) fn builtin_log_template(name: &str) -> Option<&'static BuiltinLogTemplate> {
    BUILTIN_LOG_TEMPLATES
        .iter()
        .find(|preset| preset.name == name)
}

/// Returns `true` when `name` matches a built-in `ord log` template preset.
pub(crate) fn is_builtin_log_template(name: &str) -> bool {
    builtin_log_template(name).is_some()
}

/// Validates a template alias name: non-empty ASCII identifier that does not
/// shadow built-in log template presets.
pub(crate) fn validate_template_alias_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("template-alias.{name}"),
            "template alias name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    if is_builtin_log_template(name) {
        return Err(bad(
            &format!("template-alias.{name}"),
            "cannot shadow a built-in log template preset",
        ));
    }
    Ok(())
}

/// Resolves a bare built-in preset name or layered `template-alias.<name>` chain
/// into the final template source string to be parsed.
///
/// Built-in presets take precedence over aliases. Cycles and chains exceeding
/// [`MAX_TEMPLATE_ALIAS_DEPTH`] return a formatted diagnostic string. Bare words
/// matching neither a preset nor a configured alias are returned unchanged so
/// literal template text fallback is preserved.
pub(super) fn resolve_template_source<'a>(
    input: &'a str,
    aliases: &'a BTreeMap<String, String>,
) -> Result<&'a str, String> {
    let mut current = input;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut depth: usize = 0;

    loop {
        if let Some(preset) = builtin_log_template(current) {
            return Ok(preset.template);
        }
        let Some(next) = aliases.get(current) else {
            return Ok(current);
        };
        if !seen.insert(current.to_owned()) {
            return Err(format_span_diagnostic(
                input,
                0,
                input.len(),
                &format!(
                    "recursive template alias cycle at '{}'",
                    escape(current.as_bytes())
                ),
                Some("check 'template-alias.<name>' definitions for cyclic references"),
            ));
        }
        if depth >= MAX_TEMPLATE_ALIAS_DEPTH {
            return Err(format_span_diagnostic(
                input,
                0,
                input.len(),
                &format!(
                    "template alias expansion exceeded maximum depth ({MAX_TEMPLATE_ALIAS_DEPTH})"
                ),
                Some("simplify chained 'template-alias.<name>' definitions"),
            ));
        }
        depth = depth.saturating_add(1);
        current = next.as_str();
    }
}

#[cfg(test)]
mod tests;
