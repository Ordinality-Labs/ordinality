//! Stat, unified patch, word-diff, JSON, and path-filter rendering for `ord diff`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::json::Json;
use crate::term::Style;
use crate::wc::portable::fold_key;

use super::{entry_kind_str, DiffChangeKind, FileDiff};

fn stat_markers(entry: &FileDiff) -> Vec<String> {
    let mut markers = Vec::new();
    if entry.binary {
        markers.push("binary".to_owned());
    }
    match (entry.before_kind, entry.after_kind) {
        (Some(EntryKind::File), Some(EntryKind::Executable)) => {
            markers.push("mode 100644 -> 100755".to_owned());
        }
        (Some(EntryKind::Executable), Some(EntryKind::File)) => {
            markers.push("mode 100755 -> 100644".to_owned());
        }
        (None, Some(EntryKind::Executable)) | (Some(EntryKind::Executable), None) => {
            markers.push("executable".to_owned());
        }
        _ => {}
    }
    if entry.before_kind == Some(EntryKind::Symlink) || entry.after_kind == Some(EntryKind::Symlink)
    {
        markers.push("symlink".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Conflict)
        || entry.after_kind == Some(EntryKind::Conflict)
    {
        markers.push("conflict".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Directory)
        || entry.after_kind == Some(EntryKind::Directory)
    {
        markers.push("directory".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Submodule)
        || entry.after_kind == Some(EntryKind::Submodule)
    {
        markers.push("submodule".to_owned());
    }
    markers
}

/// Renders plain `--stat` lines (used by `ord agent diff` and `ord agent show`).
pub(crate) fn render_stat_entries(out: &mut String, diffs: &[FileDiff], indent: &str) {
    render_stat_entries_styled(out, diffs, indent, Style::plain());
}

/// Renders `--stat` lines styled with [`Style`] after escaping repository paths.
pub(crate) fn render_stat_entries_styled(
    out: &mut String,
    diffs: &[FileDiff],
    indent: &str,
    style: Style,
) {
    for entry in diffs {
        let code = entry.change.code().to_string();
        let styled_code = match entry.change {
            DiffChangeKind::Added => style.added(&code),
            DiffChangeKind::Deleted => style.deleted(&code),
            DiffChangeKind::Modified => style.modified(&code),
            DiffChangeKind::Renamed | DiffChangeKind::Copied => style.kind_changed(&code),
        };
        let mut details = Vec::new();
        if let (Some(ins), Some(del)) = (entry.insertions, entry.deletions) {
            let ins_str = style.added(&format!("+{ins}"));
            let del_str = style.deleted(&format!("-{del}"));
            details.push(format!("{ins_str} {del_str}"));
        }
        if let Some(sim) = entry.similarity {
            details.push(style.dim(&format!("[{sim}%]")));
        }
        for marker in stat_markers(entry) {
            let bracketed = format!("[{marker}]");
            if marker == "conflict" {
                details.push(style.conflict(&bracketed));
            } else {
                details.push(style.dim(&bracketed));
            }
        }
        let display_path = match &entry.old_path {
            Some(old) => format!("{} -> {}", escape(old), escape(&entry.path)),
            None => escape(&entry.path),
        };
        if details.is_empty() {
            let _ = writeln!(out, "{indent}{styled_code} {display_path}");
        } else {
            let _ = writeln!(
                out,
                "{indent}{styled_code} {display_path}  {}",
                details.join(" "),
            );
        }
    }
}

/// Renders a plain `--stat` summary line (used by `ord agent diff` and `ord agent show`).
pub(crate) fn render_stat_summary(out: &mut String, diffs: &[FileDiff]) {
    render_stat_summary_styled(out, diffs, Style::plain());
}

/// Renders a `--stat` summary line styled with [`Style`].
pub(crate) fn render_stat_summary_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    let files = diffs.len();
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    let file_word = if files == 1 { "file" } else { "files" };
    let ins_word = if total_ins == 1 {
        "insertion"
    } else {
        "insertions"
    };
    let del_word = if total_del == 1 {
        "deletion"
    } else {
        "deletions"
    };
    let ins_part = style.added(&format!("{total_ins} {ins_word}(+)"));
    let del_part = style.deleted(&format!("{total_del} {del_word}(-)"));
    let _ = writeln!(out, "{files} {file_word} changed, {ins_part}, {del_part}");
}

/// Renders raw unified patches (used by `ord agent diff` and `ord agent show`).
pub(crate) fn render_patches(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        if let Some(patch) = &entry.patch {
            out.push_str(patch);
        }
    }
}

/// Renders unified patches for human-readable terminal output, escaping all
/// untrusted content bytes via [`escape`] before applying semantic [`Style`].
pub(crate) fn render_patches_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    render_patches_styled_with_options(out, diffs, style, false);
}

/// Renders unified or word-level patches for human-readable terminal output.
pub(crate) fn render_patches_styled_with_options(
    out: &mut String,
    diffs: &[FileDiff],
    style: Style,
    word_diff: bool,
) {
    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let mut in_hunk = false;
        for line in patch.lines() {
            if !in_hunk {
                if line.starts_with("@@ ") {
                    in_hunk = true;
                    let _ = writeln!(out, "{}", style.branch_badge(line));
                } else if line.starts_with("diff --ord ")
                    || line.starts_with("--- ")
                    || line.starts_with("+++ ")
                {
                    let _ = writeln!(out, "{}", style.header(line));
                } else if line.starts_with("new file mode ")
                    || line.starts_with("deleted file mode ")
                    || line.starts_with("old mode ")
                    || line.starts_with("new mode ")
                    || line.starts_with("Binary files ")
                    || line.starts_with("similarity index ")
                {
                    let _ = writeln!(out, "{}", style.dim(line));
                } else if line.starts_with("rename from ")
                    || line.starts_with("rename to ")
                    || line.starts_with("copy from ")
                    || line.starts_with("copy to ")
                {
                    let _ = writeln!(out, "{}", style.kind_changed(line));
                } else if line.starts_with("conflict entry: ") {
                    let _ = writeln!(out, "{}", style.conflict(line));
                } else if line.starts_with("symlink ")
                    || line.starts_with("type changed: ")
                    || line.starts_with("old symlink target: ")
                    || line.starts_with("new symlink target: ")
                {
                    let _ = writeln!(out, "{}", style.kind_changed(line));
                } else {
                    let _ = writeln!(out, "{}", escape(line.as_bytes()));
                }
            } else if line.starts_with("@@ ") {
                let _ = writeln!(out, "{}", style.branch_badge(line));
            } else if line.starts_with("\\ ") {
                let _ = writeln!(out, "{}", style.dim(line));
            } else if word_diff {
                render_word_diff_line_styled(out, line, style);
            } else if let Some(rest) = line.strip_prefix('+') {
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, "{}", style.added(&format!("+{escaped}")));
            } else if let Some(rest) = line.strip_prefix('-') {
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, "{}", style.deleted(&format!("-{escaped}")));
            } else if let Some(rest) = line.strip_prefix(' ') {
                let escaped = escape(rest.as_bytes());
                let _ = writeln!(out, " {escaped}");
            } else {
                let _ = writeln!(out, "{}", escape(line.as_bytes()));
            }
        }
    }
}

fn render_word_diff_line_styled(out: &mut String, line: &str, style: Style) {
    let mut rest = line;
    while !rest.is_empty() {
        let next_del = rest.find("[-");
        let next_add = rest.find("{+");
        match (next_del, next_add) {
            (Some(d), Some(a)) if d <= a => {
                if let Some(prefix) = rest.get(..d) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(d.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("-]") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(d..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (Some(d), None) => {
                if let Some(prefix) = rest.get(..d) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(d.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("-]") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(d..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (_, Some(a)) => {
                if let Some(prefix) = rest.get(..a) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(a.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("+}") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.added(&format!("{{+{escaped}+}}")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(a..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (None, None) => {
                out.push_str(&escape(rest.as_bytes()));
                break;
            }
        }
    }
    out.push('\n');
}

/// Serializes changed file diffs into the `files` JSON array.
pub(crate) fn diff_files_json(diffs: &[FileDiff], include_patch: bool) -> Json {
    let items = diffs
        .iter()
        .map(|entry| {
            let mut fields = vec![
                ("path", Json::text(escape(&entry.path))),
                ("change", Json::text(entry.change.as_str())),
                (
                    "before_kind",
                    entry
                        .before_kind
                        .map_or(Json::Null, |kind| Json::text(entry_kind_str(kind))),
                ),
                (
                    "after_kind",
                    entry
                        .after_kind
                        .map_or(Json::Null, |kind| Json::text(entry_kind_str(kind))),
                ),
                ("binary", Json::Bool(entry.binary)),
                (
                    "insertions",
                    entry.insertions.map_or(Json::Null, |n| {
                        Json::Number(u64::try_from(n).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "deletions",
                    entry.deletions.map_or(Json::Null, |n| {
                        Json::Number(u64::try_from(n).unwrap_or(u64::MAX))
                    }),
                ),
            ];
            if let Some(old_path) = &entry.old_path {
                fields.push(("old_path", Json::text(escape(old_path))));
            }
            if let Some(similarity) = entry.similarity {
                fields.push(("similarity", Json::Number(u64::from(similarity))));
            }
            if include_patch {
                fields.push((
                    "patch",
                    entry
                        .patch
                        .as_ref()
                        .map_or(Json::Null, |patch| Json::text(patch.clone())),
                ));
            }
            Json::Object(fields)
        })
        .collect();
    Json::Array(items)
}

/// Serializes aggregate file/insertion/deletion counts into the `summary` JSON object.
pub(crate) fn diff_summary_json(diffs: &[FileDiff]) -> Json {
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    Json::Object(vec![
        (
            "files",
            Json::Number(u64::try_from(diffs.len()).unwrap_or(u64::MAX)),
        ),
        (
            "insertions",
            Json::Number(u64::try_from(total_ins).unwrap_or(u64::MAX)),
        ),
        (
            "deletions",
            Json::Number(u64::try_from(total_del).unwrap_or(u64::MAX)),
        ),
    ])
}

pub(crate) fn collect_matching_paths(
    changed: &BTreeSet<Vec<u8>>,
    prefix: &[u8],
    out: &mut BTreeSet<Vec<u8>>,
) {
    if prefix.is_empty() {
        out.extend(changed.iter().cloned());
        return;
    }
    for path in changed {
        if path_matches_prefix(path, prefix) {
            out.insert(path.clone());
        }
    }
}

fn path_matches_prefix(path: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
}

enum PathComponentMatcher {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl PathComponentMatcher {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Resolves a user-supplied filter path against `changed`, preferring exact
/// matches and falling back to unambiguous case-folded matches when
/// `case_insensitive` is enabled.
pub(crate) fn resolve_changed_filter(
    changed: &BTreeSet<Vec<u8>>,
    filter: &[u8],
    case_insensitive: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    if filter.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if changed.iter().any(|path| path_matches_prefix(path, filter)) {
        return Ok(Some(filter.to_vec()));
    }
    if !case_insensitive {
        return Ok(None);
    }

    let wanted = build_changed_matchers(changed, filter);
    let mut spellings = BTreeSet::new();
    for path in changed {
        if let Some(spelling) = folded_changed_prefix(path, &wanted) {
            spellings.insert(spelling.to_vec());
        }
    }
    match spellings.len() {
        0 => Ok(None),
        1 => Ok(spellings.into_iter().next()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn build_changed_matchers(changed: &BTreeSet<Vec<u8>>, filter: &[u8]) -> Vec<PathComponentMatcher> {
    let mut out = Vec::new();
    for comp in filter.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_changed_sibling_case_variant(changed, &out, comp, &key);
        out.push(if pinned {
            PathComponentMatcher::Exact(comp.to_vec())
        } else {
            PathComponentMatcher::Folded(key)
        });
    }
    out
}

fn has_changed_sibling_case_variant(
    changed: &BTreeSet<Vec<u8>>,
    parents: &[PathComponentMatcher],
    comp: &[u8],
    key: &[u8],
) -> bool {
    let mut seen: BTreeMap<&[u8], (bool, bool)> = BTreeMap::new();
    for path in changed {
        let Some((prefix, found)) = changed_component_after(path, parents) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && fold_key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

fn changed_component_after<'a>(
    path: &'a [u8],
    parents: &[PathComponentMatcher],
) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn folded_changed_prefix<'a>(path: &'a [u8], wanted: &[PathComponentMatcher]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = path.get(start..end)?;
        if !want.matches(comp) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return path.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}
