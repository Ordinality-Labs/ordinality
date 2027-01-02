//! Revset token splitting, function completions, and `revset-alias.<name>`
//! completion candidates.

use std::path::Path;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_core::prefs::LayeredPreferences;
use pqvcs_kernel::history::View;

/// Built-in revset functions whose arguments are free-form strings, patterns,
/// paths, or dates rather than revision expressions.
const STRING_ARG_FUNCTIONS: &[&str] = &[
    "files",
    "description",
    "author",
    "diff_contains",
    "after",
    "before",
    "bookmarks",
    "agent",
];

/// Result of splitting a revset completion token at its rightmost revset
/// delimiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum RevsetSplit<'a> {
    /// Complete revision/revset candidates against `leaf` and prepend `prefix`.
    Complete { prefix: &'a str, leaf: &'a str },
    /// Suppress revision completion because the cursor is inside an unclosed
    /// string quote or an unclosed string-argument function call.
    Suppress,
}

/// Splits `input` into a preserved leading prefix and an active leaf suffix at
/// the rightmost revset boundary (`..`, `::`, `(`, `|`, `&`, whitespace inside
/// quoted shell tokens, and non-offset `~`).
///
/// Preserves `~N` parent offsets (where ASCII digits follow `~` after a symbol)
/// and branch tokens containing `::` when `matches_colon_branch` reports a
/// matching `::`-containing branch. Returns [`RevsetSplit::Suppress`] when the
/// cursor sits inside an unclosed string quote (`"` or `'`) or an unclosed
/// string-argument function call.
pub(in crate::cli) fn split_revset_token<'a>(
    input: &'a str,
    matches_colon_branch: impl Fn(&str) -> bool,
) -> RevsetSplit<'a> {
    let bytes = input.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut paren_stack: Vec<bool> = Vec::new();
    let mut last_split: usize = 0;
    let mut word_start: usize = 0;
    let mut i: usize = 0;

    while let Some(&b) = bytes.get(i) {
        if let Some(quote) = in_quote {
            if b == b'\\' {
                let next = i.saturating_add(1);
                if let Some(ch) = input.get(next..).and_then(|s| s.chars().next()) {
                    i = next.saturating_add(ch.len_utf8());
                } else {
                    i = next;
                }
                continue;
            }
            if b == quote {
                in_quote = None;
            }
            i = i.saturating_add(1);
            continue;
        }

        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i = i.saturating_add(1);
            continue;
        }

        if b == b'(' {
            let word = input.get(word_start..i).unwrap_or("");
            let is_string_fn = STRING_ARG_FUNCTIONS.contains(&word);
            paren_stack.push(is_string_fn);
            let next = i.saturating_add(1);
            last_split = next;
            word_start = next;
            i = next;
            continue;
        }

        if b == b')' {
            let _ = paren_stack.pop();
            let next = i.saturating_add(1);
            word_start = next;
            i = next;
            continue;
        }

        if paren_stack.iter().any(|&is_str| is_str) {
            let step = input
                .get(i..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            i = i.saturating_add(step);
            continue;
        }

        if b == b'|' || b == b'&' {
            let next = i.saturating_add(1);
            last_split = next;
            word_start = next;
            i = next;
            continue;
        }

        if bytes.get(i..i.saturating_add(2)) == Some(b"..") {
            let next = i.saturating_add(2);
            last_split = next;
            word_start = next;
            i = next;
            continue;
        }

        if bytes.get(i..i.saturating_add(2)) == Some(b"::") {
            let seg = extract_colon_segment(input, last_split);
            let next = i.saturating_add(2);
            if !matches_colon_branch(seg) {
                last_split = next;
                word_start = next;
            }
            i = next;
            continue;
        }

        if b == b'~' {
            if let Some(after_offset) = parent_offset_end(bytes, i, word_start) {
                i = after_offset;
            } else {
                let next = i.saturating_add(1);
                last_split = next;
                word_start = next;
                i = next;
            }
            continue;
        }

        let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let next = i.saturating_add(ch.len_utf8());
        if ch.is_whitespace() {
            last_split = next;
            word_start = next;
        }
        i = next;
    }

    if in_quote.is_some() || paren_stack.iter().any(|&is_str| is_str) {
        return RevsetSplit::Suppress;
    }

    let prefix = input.get(..last_split).unwrap_or("");
    let leaf = input.get(last_split..).unwrap_or("");
    RevsetSplit::Complete { prefix, leaf }
}

/// Extracts the token starting at `start` up to the next non-`::` revset
/// delimiter so `::` branch matching inspects only the active segment.
fn extract_colon_segment(input: &str, start: usize) -> &str {
    let rest = input.get(start..).unwrap_or("");
    let bytes = rest.as_bytes();
    let mut i: usize = 0;
    while let Some(ch) = rest.get(i..).and_then(|s| s.chars().next()) {
        if ch.is_whitespace() || matches!(ch, '(' | ')' | '|' | '&' | '"' | '\'') {
            break;
        }
        if bytes.get(i..i.saturating_add(2)) == Some(b"..") {
            break;
        }
        if ch == '~' && parent_offset_end(bytes, i, 0).is_none() {
            break;
        }
        i = i.saturating_add(ch.len_utf8());
    }
    rest.get(..i).unwrap_or(rest)
}

/// If `bytes[tilde_pos]` begins a `~N` parent offset (digits following `~`
/// after a non-empty symbol, terminated by end-of-word or a revset delimiter),
/// returns the byte index immediately after the digits.
fn parent_offset_end(bytes: &[u8], tilde_pos: usize, word_start: usize) -> Option<usize> {
    if tilde_pos <= word_start {
        return None;
    }
    let mut j = tilde_pos.saturating_add(1);
    let mut has_digit = false;
    while let Some(&d) = bytes.get(j) {
        if d.is_ascii_digit() {
            has_digit = true;
            j = j.saturating_add(1);
        } else {
            break;
        }
    }
    if !has_digit {
        return None;
    }
    let valid_terminator = match bytes.get(j) {
        None => true,
        Some(b'-' | b'~' | b'^' | b'|' | b'&' | b')' | b'(' | b' ' | b'\t' | b'\n' | b'\r') => true,
        Some(_) => {
            bytes.get(j..j.saturating_add(2)) == Some(b"..")
                || bytes.get(j..j.saturating_add(2)) == Some(b"::")
        }
    };
    valid_terminator.then_some(j)
}

/// Returns `true` if `view` contains a local branch with `::` in its name that
/// starts with `segment` or matches `segment` before a parent offset suffix.
pub(super) fn matches_colon_branch_in_view(view: &View, segment: &str) -> bool {
    if !segment.contains("::") {
        return false;
    }
    view.branches().iter().any(|(name_bytes, _)| {
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            return false;
        };
        if !name.contains("::") {
            return false;
        }
        if name.starts_with(segment) {
            return true;
        }
        let Some(tail) = segment.strip_prefix(name) else {
            return false;
        };
        is_parent_offset_tail(tail)
    })
}

fn is_parent_offset_tail(tail: &str) -> bool {
    if tail.is_empty() {
        return true;
    }
    let bytes = tail.as_bytes();
    let mut i: usize = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'-' | b'^' => i = i.saturating_add(1),
            b'~' => {
                let mut j = i.saturating_add(1);
                let mut has_digit = false;
                while let Some(&d) = bytes.get(j) {
                    if d.is_ascii_digit() {
                        has_digit = true;
                        j = j.saturating_add(1);
                    } else {
                        break;
                    }
                }
                if !has_digit {
                    return false;
                }
                i = j;
            }
            _ => return false,
        }
    }
    true
}

/// Splits an optional leading `..=` or `..` operation-range prefix from `raw`.
pub(super) fn split_op_range_prefix(raw: &str) -> (&str, &str) {
    if let Some(rest) = raw.strip_prefix("..=") {
        ("..=", rest)
    } else if let Some(rest) = raw.strip_prefix("..") {
        ("..", rest)
    } else {
        ("", raw)
    }
}

/// Prepends `prefix` to every candidate value while preserving help text.
pub(super) fn prepend_candidate_prefix(
    prefix: &str,
    candidates: Vec<CompletionCandidate>,
) -> Vec<CompletionCandidate> {
    if prefix.is_empty() {
        return candidates;
    }
    candidates
        .into_iter()
        .map(|cand| {
            let help = cand.get_help().cloned();
            let val = cand.get_value().to_string_lossy();
            let mut combined = String::with_capacity(prefix.len().saturating_add(val.len()));
            combined.push_str(prefix);
            combined.push_str(&val);
            CompletionCandidate::new(combined).help(help)
        })
        .collect()
}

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
