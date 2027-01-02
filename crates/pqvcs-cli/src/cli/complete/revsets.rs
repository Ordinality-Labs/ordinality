//! Flat revset function and `revset-alias.<name>` completion candidates.

use std::path::Path;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_core::prefs::LayeredPreferences;

/// Built-in revset function completion candidates covering all 24 names in
/// [`pqvcs_cli_engine::revset::REVSET_FUNCTIONS`].
///
/// Zero-argument functions use `name()` syntax; functions accepting one or
/// more (required or optional) arguments use `name(` syntax.
pub(in crate::cli) const REVSET_FUNCTION_COMPLETIONS: &[(&str, &str)] = &[
    ("all()", "all reachable revisions"),
    ("heads(", "heads([x]): heads of revset or all()"),
    ("roots(", "roots(x): roots of revset"),
    ("ancestors(", "ancestors(x): x and its ancestors"),
    ("descendants(", "descendants(x): x and its descendants"),
    ("children(", "children(x): direct children of x"),
    ("parents(", "parents(x): direct parents of x"),
    ("fork_point(", "fork_point(x): common ancestor head(s)"),
    (
        "working_copies()",
        "working-copy revisions across workspaces",
    ),
    ("trunk()", "default trunk branch"),
    ("mutable()", "revisions not in immutable()"),
    ("immutable()", "ancestors of trunk, tags, and remotes"),
    ("bookmarks(", "bookmarks([pattern]): local branch revisions"),
    ("conflicts()", "revisions with tree conflicts"),
    ("files(", "files(path): revisions touching path"),
    (
        "diff_contains(",
        "diff_contains(p[,f]): revisions matching diff regex",
    ),
    ("empty()", "revisions with no tree changes"),
    ("merges()", "revisions with two or more parents"),
    (
        "description(",
        "description(text): revisions matching description",
    ),
    (
        "author(",
        "author(text): revisions matching author or signer",
    ),
    ("agent(", "agent([text]): revisions from agent runs"),
    ("mine()", "revisions signed by local device key"),
    ("after(", "after(date): revisions at or after date"),
    ("before(", "before(date): revisions at or before date"),
];

/// Appends prefix-matched `revset-alias.<name>` entries and built-in revset
/// functions to `out`.
///
/// Loads repository-local and global preferences when `repo_dir` is `Some`,
/// falling back to global preferences when `repo_dir` is `None` or unreadable.
/// Never blocks on `.ord/lock` or writes to stderr.
pub(super) fn append_revset_candidates(
    repo_dir: Option<&Path>,
    prefix: &str,
    out: &mut Vec<CompletionCandidate>,
) {
    let prefs = load_preferences_read_only(repo_dir);
    for (name, target) in prefs.revset_aliases() {
        if !name.starts_with(prefix) {
            continue;
        }
        let escaped = crate::display::escape(target.as_bytes());
        out.push(
            CompletionCandidate::new(name).help(Some(format!("revset alias: {escaped}").into())),
        );
    }

    for &(candidate, help) in REVSET_FUNCTION_COMPLETIONS {
        if candidate.starts_with(prefix) {
            out.push(CompletionCandidate::new(candidate).help(Some(help.into())));
        }
    }
}

fn load_preferences_read_only(repo_dir: Option<&Path>) -> LayeredPreferences {
    if let Some(dir) = repo_dir
        && let Ok(prefs) = LayeredPreferences::load(Some(dir))
    {
        return prefs;
    }
    LayeredPreferences::load(None).unwrap_or_default()
}
