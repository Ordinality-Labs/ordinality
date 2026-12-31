//! On-demand preference resolution for `ord log`.
//!
//! Defers reading global and repo-local preference files until default
//! revsets, revset aliases, or log templates/template aliases actually need
//! them.

use std::collections::BTreeMap;
use std::path::Path;

use super::{LogArgs, RunContext};
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, LogTemplate, PrefKey, BUILTIN_LOG_TEMPLATES};

/// Resolved preference-backed inputs for a single `ord log` revision query.
pub(super) struct ResolvedLogPrefs {
    pub(super) configured_revset: Option<String>,
    pub(super) revset_aliases: Option<BTreeMap<String, String>>,
    pub(super) template: Option<LogTemplate>,
}

/// Resolves `log.default_revset`, `revset-alias.*`, `log.template`, and
/// `template-alias.*` on demand, loading layered preferences at most once and
/// skipping disk I/O altogether when the CLI arguments do not require them.
pub(super) fn resolve_log_prefs(
    args: &LogArgs,
    ctx: &RunContext,
    repo_dir: &Path,
) -> Result<ResolvedLogPrefs, CliError> {
    let mut prefs = LazyPrefs::new(ctx, repo_dir);
    let configured_revset = if args.revision.is_none() && !args.all {
        prefs
            .get()?
            .configured_get(&PrefKey::LogDefaultRevset)
            .map(|(v, _)| v.to_owned())
    } else {
        None
    };
    let effective_revision = match args.revision.as_deref() {
        Some(rev) => Some(rev),
        None if !args.all => configured_revset.as_deref(),
        None => None,
    };
    let revset_aliases = match effective_revision {
        Some(rev) if !is_pure_working_copy_revset(rev) => Some(prefs.get()?.revset_aliases()),
        _ => None,
    };
    let template = if ctx.is_json() {
        None
    } else if let Some(raw) = args.template.as_deref() {
        if cli_template_may_use_alias(raw) {
            Some(LogTemplate::resolve_cli(
                raw,
                &prefs.get()?.template_aliases(),
            )?)
        } else {
            Some(LogTemplate::resolve_cli(raw, &BTreeMap::new())?)
        }
    } else {
        let loaded = prefs.get()?;
        if let Some((raw, _)) = loaded.configured_get(&PrefKey::LogTemplate) {
            Some(LogTemplate::resolve_config(
                raw,
                &loaded.template_aliases(),
            )?)
        } else {
            None
        }
    };

    Ok(ResolvedLogPrefs {
        configured_revset,
        revset_aliases,
        template,
    })
}

struct LazyPrefs<'a> {
    ctx: &'a RunContext,
    repo_dir: &'a Path,
    loaded: Option<LayeredPreferences>,
}

impl<'a> LazyPrefs<'a> {
    fn new(ctx: &'a RunContext, repo_dir: &'a Path) -> Self {
        Self {
            ctx,
            repo_dir,
            loaded: None,
        }
    }

    fn get(&mut self) -> Result<&LayeredPreferences, CliError> {
        if self.loaded.is_none() {
            self.loaded = Some(self.ctx.layered_preferences(Some(self.repo_dir))?);
        }
        match self.loaded.as_ref() {
            Some(prefs) => Ok(prefs),
            None => unreachable!(),
        }
    }
}

/// Returns `true` when `expr` is strictly `@` with zero or more valid
/// parent-offset suffixes (`-`, `~N`, `^`, `^N`), so it can never reference
/// a `revset-alias.<name>` entry.
pub(super) fn is_pure_working_copy_revset(expr: &str) -> bool {
    let Some(mut rest) = expr.trim().strip_prefix('@') else {
        return false;
    };
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix('-') {
            rest = next;
        } else if let Some(after_tilde) = rest.strip_prefix('~') {
            let digits = after_tilde.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 || after_tilde[..digits].parse::<usize>().is_err() {
                return false;
            }
            rest = &after_tilde[digits..];
        } else if let Some(after_caret) = rest.strip_prefix('^') {
            let digits = after_caret.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && after_caret[..digits].parse::<usize>().is_err() {
                return false;
            }
            rest = &after_caret[digits..];
        } else {
            return false;
        }
    }
    true
}

/// Returns `true` when a CLI `-T` / `--template` argument could match a
/// configured `template-alias.<name>` entry rather than a built-in preset or
/// inline template syntax.
pub(super) fn cli_template_may_use_alias(raw: &str) -> bool {
    if BUILTIN_LOG_TEMPLATES
        .iter()
        .any(|preset| preset.name == raw)
    {
        return false;
    }
    if raw.contains(['{', '(', '\\']) {
        return false;
    }
    let mut bytes = raw.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    raw.len() <= 64
        && first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
