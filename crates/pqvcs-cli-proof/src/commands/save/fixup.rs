//! Target resolution and subject formatting for `ord save --fixup <REV>` and `--squash <REV>`.

use pqvcs_cli_engine::commands::integrate::{load_change, resolve_single, rev_prefix};
use pqvcs_cli_engine::commands::message;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;

use super::SaveArgs;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Requested fixup/squash commit prefix for `ord save`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FixupKind {
    Fixup,
    Squash,
}

impl FixupKind {
    pub(super) fn flag(self) -> &'static str {
        match self {
            Self::Fixup => "--fixup",
            Self::Squash => "--squash",
        }
    }

    pub(super) fn prefix(self) -> &'static str {
        match self {
            Self::Fixup => "fixup!",
            Self::Squash => "squash!",
        }
    }
}

/// Validates `--fixup` / `--squash` flag interactions and returns the selected
/// `(kind, target_rev_expr)` if either flag was passed.
pub(super) fn validate_fixup_args(args: &SaveArgs) -> Result<Option<(FixupKind, &str)>, CliError> {
    if args.fixup.is_some() && args.squash.is_some() {
        return Err(CliError::Editor(
            "cannot combine --fixup and --squash; nothing was saved; pass only one of --fixup <REV> or --squash <REV>"
                .to_owned(),
        ));
    }
    if args.amend && (args.fixup.is_some() || args.squash.is_some()) {
        return Err(CliError::Editor(
            "cannot combine --amend with --fixup or --squash; nothing was saved; omit --amend to create a targeted fixup/squash revision"
                .to_owned(),
        ));
    }
    if let Some(rev) = args.fixup.as_deref() {
        return Ok(Some((FixupKind::Fixup, rev)));
    }
    if let Some(rev) = args.squash.as_deref() {
        return Ok(Some((FixupKind::Squash, rev)));
    }
    Ok(None)
}

/// Resolves `rev_expr` against `view`, extracts its trimmed first-line subject,
/// and returns `<prefix> <subject>` (`fixup! <subject>` or `squash! <subject>`).
pub(super) fn resolve_target_header(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    kind: FixupKind,
    rev_expr: &str,
) -> Result<String, CliError> {
    let target_rev = resolve_single(repo, store, idx, view, rev_expr)?;
    let target_change = load_change(store, &target_rev)?;
    let desc_text = String::from_utf8_lossy(&target_change.description);
    let subject = desc_text.lines().next().unwrap_or_default().trim();
    if subject.is_empty() {
        return Err(CliError::Editor(format!(
            "cannot create {} commit for {}: target revision has an empty subject line; nothing was saved; describe the target revision first or choose another revision",
            kind.flag(),
            rev_prefix(&target_rev),
        )));
    }
    Ok(format!("{} {subject}", kind.prefix()))
}

/// Composes a `fixup! <subject>` or `squash! <subject>` commit message with
/// optional body text (`-m`/`-F`) and trailers (`-s`/`--trailer`).
pub(super) fn compose_fixup_message(
    header: &str,
    extra_body: Option<&str>,
    trailers: &[String],
) -> String {
    let base = match extra_body {
        Some(body) if !body.trim().is_empty() => format!("{header}\n\n{body}"),
        _ => header.to_owned(),
    };
    message::compose_message(&base, trailers)
}
