use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::EntryKind;

use super::*;
use crate::commands::log;

/// Shows unified diffs or file stats for one agent run under a shared read lock.
pub(super) fn agent_diff(args: &AgentDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let run_id = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| args.run.clone());
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let mut tree_cache = TreeCache::new(repo.store());
    let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
    let selected = filter_changed_paths(
        &changed,
        &include,
        &[],
        repo.config().case_insensitive,
        &args.run,
    )?;

    let include_patch = !args.stat;
    let diffs = compute_run_diffs(
        repo.store(),
        start,
        end,
        &selected,
        &mut tree_cache,
        include_patch,
    )?;

    if args.json {
        return log::print(&json::success(
            "agent diff",
            Json::Object(vec![
                ("run_id", Json::text(run_id)),
                ("files", diff_files_json(&diffs, include_patch)),
                ("summary", diff_summary_json(&diffs)),
            ]),
        ));
    }

    let mut out = String::new();
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries(&mut out, &diffs, "");
            render_stat_summary(&mut out, &diffs);
        }
    } else {
        render_patches(&mut out, &diffs);
    }
    log::print(&out)
}

/// High-level change classification for one path between before-run and after-run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffChangeKind {
    Added,
    Deleted,
    Modified,
}

impl DiffChangeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
        }
    }

    fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Deleted => 'D',
            Self::Modified => 'M',
        }
    }
}

/// Computed stat and optional unified patch for one path changed by an agent run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileDiff {
    path: Vec<u8>,
    change: DiffChangeKind,
    before_kind: Option<EntryKind>,
    after_kind: Option<EntryKind>,
    binary: bool,
    insertions: Option<usize>,
    deletions: Option<usize>,
    patch: Option<String>,
}

fn entry_kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn entry_mode_str(kind: EntryKind) -> Option<&'static str> {
    match kind {
        EntryKind::File => Some("100644"),
        EntryKind::Executable => Some("100755"),
        EntryKind::Symlink => Some("120000"),
        EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => None,
    }
}

fn is_regular_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

pub(super) fn compute_run_diffs(
    store: &dyn ObjectStore,
    start: &IndexedOp,
    end: &IndexedOp,
    paths: &BTreeSet<Vec<u8>>,
    tree_cache: &mut TreeCache<'_>,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let before_view_id = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_view = View::decode(&store.get(before_view_id)?).map_err(KernelError::from)?;
    let after_view = View::decode(&store.get(&end.output_view)?).map_err(KernelError::from)?;
    let changed_ws = after_view.workspaces().iter().find_map(|(ws, after_rev)| {
        (before_view.workspace(ws) != Some(after_rev)).then_some(ws.as_slice())
    });
    let before_rev = changed_ws
        .and_then(|ws| before_view.workspace(ws))
        .or_else(|| before_view.default_working_copy())
        .ok_or(KernelError::InvalidParams("workspace not found in view"))?;
    let after_rev = changed_ws
        .and_then(|ws| after_view.workspace(ws))
        .or_else(|| after_view.default_working_copy())
        .ok_or(KernelError::InvalidParams("workspace not found in view"))?;
    let before_tree = Change::decode(&store.get(before_rev)?)
        .map_err(KernelError::from)?
        .tree;
    let after_tree = Change::decode(&store.get(after_rev)?)
        .map_err(KernelError::from)?
        .tree;

    let mut out = Vec::new();
    for path in paths {
        let before = tree_cache.flat_entry_at(&before_tree, path)?;
        let after = tree_cache.flat_entry_at(&after_tree, path)?;
        if before == after {
            continue;
        }
        out.push(diff_path_entries(
            store,
            path,
            before.as_ref(),
            after.as_ref(),
            include_patch,
        )?);
    }
    Ok(out)
}

fn diff_path_entries(
    store: &dyn ObjectStore,
    path: &[u8],
    before: Option<&Entry>,
    after: Option<&Entry>,
    include_patch: bool,
) -> Result<FileDiff, CliError> {
    let change = match (before, after) {
        (None, Some(_)) => DiffChangeKind::Added,
        (Some(_), None) => DiffChangeKind::Deleted,
        _ => DiffChangeKind::Modified,
    };
    let before_kind = before.map(|entry| entry.kind);
    let after_kind = after.map(|entry| entry.kind);
    let escaped = escape(path);

    let both_regular = before.is_none_or(|entry| is_regular_file(entry.kind))
        && after.is_none_or(|entry| is_regular_file(entry.kind));

    if both_regular {
        let before_bytes = match before {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let after_bytes = match after {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let is_text = before_bytes.as_deref().is_none_or(is_utf8_text)
            && after_bytes.as_deref().is_none_or(is_utf8_text);

        if is_text {
            let old_slice = before_bytes.as_deref().unwrap_or(&[]);
            let new_slice = after_bytes.as_deref().unwrap_or(&[]);
            let text_diff = diff_text_lines(old_slice, new_slice, DEFAULT_CONTEXT_LINES);
            let patch = if include_patch {
                let mut text = String::new();
                let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
                write_mode_headers(&mut text, before_kind, after_kind);
                if old_slice != new_slice || before.is_none() || after.is_none() {
                    if before.is_none() {
                        let _ = writeln!(text, "--- /dev/null");
                    } else {
                        let _ = writeln!(text, "--- a/{escaped}");
                    }
                    if after.is_none() {
                        let _ = writeln!(text, "+++ /dev/null");
                    } else {
                        let _ = writeln!(text, "+++ b/{escaped}");
                    }
                    text.push_str(&text_diff.hunks);
                }
                Some(text)
            } else {
                None
            };
            return Ok(FileDiff {
                path: path.to_vec(),
                change,
                before_kind,
                after_kind,
                binary: false,
                insertions: Some(text_diff.insertions),
                deletions: Some(text_diff.deletions),
                patch,
            });
        }

        let patch = if include_patch {
            let mut text = String::new();
            let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
            write_mode_headers(&mut text, before_kind, after_kind);
            let old_label = if before.is_none() {
                "/dev/null".to_owned()
            } else {
                format!("a/{escaped}")
            };
            let new_label = if after.is_none() {
                "/dev/null".to_owned()
            } else {
                format!("b/{escaped}")
            };
            let _ = writeln!(text, "Binary files {old_label} and {new_label} differ");
            Some(text)
        } else {
            None
        };
        return Ok(FileDiff {
            path: path.to_vec(),
            change,
            before_kind,
            after_kind,
            binary: true,
            insertions: None,
            deletions: None,
            patch,
        });
    }

    let patch = if include_patch {
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
        match (before, after) {
            (None, Some(entry)) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "new file mode 120000");
                let _ = writeln!(text, "symlink added: -> {}", escape(&target));
            }
            (Some(entry), None) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "deleted file mode 120000");
                let _ = writeln!(text, "symlink deleted: -> {}", escape(&target));
            }
            (Some(old_entry), Some(new_entry))
                if old_entry.kind == EntryKind::Symlink && new_entry.kind == EntryKind::Symlink =>
            {
                let old_target = read_file(store, &old_entry.target)?;
                let new_target = read_file(store, &new_entry.target)?;
                let _ = writeln!(
                    text,
                    "symlink changed: {} -> {}",
                    escape(&old_target),
                    escape(&new_target),
                );
            }
            (old_opt, new_opt)
                if old_opt.is_some_and(|e| e.kind == EntryKind::Conflict)
                    || new_opt.is_some_and(|e| e.kind == EntryKind::Conflict) =>
            {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "conflict entry: {before_label} -> {after_label}");
            }
            _ => {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "type changed: {before_label} -> {after_label}");
                if let Some(entry) = before.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "old symlink target: {}", escape(&target));
                }
                if let Some(entry) = after.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "new symlink target: {}", escape(&target));
                }
            }
        }
        Some(text)
    } else {
        None
    };

    Ok(FileDiff {
        path: path.to_vec(),
        change,
        before_kind,
        after_kind,
        binary: false,
        insertions: None,
        deletions: None,
        patch,
    })
}

fn write_mode_headers(
    out: &mut String,
    before_kind: Option<EntryKind>,
    after_kind: Option<EntryKind>,
) {
    match (before_kind, after_kind) {
        (None, Some(after)) => {
            if let Some(mode) = entry_mode_str(after) {
                let _ = writeln!(out, "new file mode {mode}");
            }
        }
        (Some(before), None) => {
            if let Some(mode) = entry_mode_str(before) {
                let _ = writeln!(out, "deleted file mode {mode}");
            }
        }
        (Some(before), Some(after)) if before != after => {
            if let (Some(old_mode), Some(new_mode)) =
                (entry_mode_str(before), entry_mode_str(after))
            {
                let _ = writeln!(out, "old mode {old_mode}");
                let _ = writeln!(out, "new mode {new_mode}");
            }
        }
        _ => {}
    }
}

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

pub(super) fn render_stat_entries(out: &mut String, diffs: &[FileDiff], indent: &str) {
    for entry in diffs {
        let mut details = Vec::new();
        if let (Some(ins), Some(del)) = (entry.insertions, entry.deletions) {
            details.push(format!("+{ins} -{del}"));
        }
        for marker in stat_markers(entry) {
            details.push(format!("[{marker}]"));
        }
        if details.is_empty() {
            let _ = writeln!(
                out,
                "{indent}{} {}",
                entry.change.code(),
                escape(&entry.path)
            );
        } else {
            let _ = writeln!(
                out,
                "{indent}{} {}  {}",
                entry.change.code(),
                escape(&entry.path),
                details.join(" "),
            );
        }
    }
}

pub(super) fn render_stat_summary(out: &mut String, diffs: &[FileDiff]) {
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
    let _ = writeln!(
        out,
        "{files} {file_word} changed, {total_ins} {ins_word}(+), {total_del} {del_word}(-)",
    );
}

pub(super) fn render_patches(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        if let Some(patch) = &entry.patch {
            out.push_str(patch);
        }
    }
}

pub(super) fn diff_files_json(diffs: &[FileDiff], include_patch: bool) -> Json {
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

pub(super) fn diff_summary_json(diffs: &[FileDiff]) -> Json {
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

/// Filters `changed` (the paths touched by an agent run) by optional `include`
/// and `exclude` repository-relative path prefixes, matching both files and
/// directories and respecting `case_insensitive` repositories consistently
/// with `ord restore`.
pub(crate) fn filter_changed_paths(
    changed: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
    run_label: &str,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() && exclude.is_empty() {
        return Ok(changed.clone());
    }

    let mut selected = if include.is_empty() {
        changed.clone()
    } else {
        let mut matched = BTreeSet::new();
        for filter in include {
            let resolved = resolve_changed_filter(changed, filter, case_insensitive)?;
            let Some(prefix) = resolved else {
                return Err(CliError::PathNotChangedByRun {
                    path: filter.clone(),
                    run: run_label.to_owned(),
                });
            };
            collect_matching_paths(changed, &prefix, &mut matched);
        }
        matched
    };

    for filter in exclude {
        if let Some(prefix) = resolve_changed_filter(changed, filter, case_insensitive)? {
            let mut to_remove = BTreeSet::new();
            collect_matching_paths(&selected, &prefix, &mut to_remove);
            for path in to_remove {
                selected.remove(&path);
            }
        }
    }

    Ok(selected)
}

fn collect_matching_paths(changed: &BTreeSet<Vec<u8>>, prefix: &[u8], out: &mut BTreeSet<Vec<u8>>) {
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
fn resolve_changed_filter(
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
