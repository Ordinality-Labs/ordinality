//! Local resolution cache recording, listing (`--cache-list`), and clearing
//! (`--cache-clear`) for `ord resolve`.

use std::collections::BTreeMap;

use pqvcs_cli_wc::wc::resolution_cache::{CachedEntryInfo, CachedResolution, ResolutionCache};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{EntryKind, MultiConflict, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, Presentation, Style};
use crate::wc::file_kind::ConflictSideKinds;
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs};

use super::super::save::write_stdout;
use super::super::RunContext;
use super::RESOLVE_JSON_SCHEMA;

/// A pending resolution cache record collected during `apply_resolution` and
/// flushed to `.ord/resolution-cache/` only after the rewrite transaction commits.
pub(super) struct PendingCacheEntry {
    pub(super) conflict: MultiConflict,
    pub(super) path: Vec<u8>,
    pub(super) resolution: CachedResolution,
}

/// Derives the [`CachedResolution`] for `path` from the updated `target_flat`
/// map after `--take` or `--mark-resolved` has been applied.
pub(super) fn extract_cached_resolution(
    store: &dyn ObjectStore,
    target_flat: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
) -> Result<CachedResolution, CliError> {
    if let Some(entry) = target_flat.get(path) {
        return Ok(CachedResolution::Entry(entry.clone()));
    }
    let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
    prefix.extend_from_slice(path);
    prefix.push(b'/');
    let mut sub_flat = BTreeMap::new();
    for (candidate, entry) in target_flat {
        if let Some(rel) = candidate.strip_prefix(prefix.as_slice())
            && !rel.is_empty()
        {
            sub_flat.insert(rel.to_vec(), entry.clone());
        }
    }
    if !sub_flat.is_empty() {
        let dir_id = build_tree(store, &sub_flat)?;
        return Ok(CachedResolution::Entry(Entry {
            kind: EntryKind::Directory,
            target: dir_id,
        }));
    }
    Ok(CachedResolution::Absent)
}

/// Best-effort recording of committed resolutions into `.ord/resolution-cache/`.
pub(super) fn record_entries_best_effort(repo: &Repo, entries: &[PendingCacheEntry]) {
    if entries.is_empty() {
        return;
    }
    let cache = ResolutionCache::open(repo.dir());
    let now = SystemClock.now();
    for item in entries {
        let _ = cache.record(&item.conflict, Some(&item.path), &item.resolution, now);
    }
}

/// Formats `--cache-list` human-readable output with styled keys, timestamps,
/// escaped paths, and kind badges.
pub(super) fn format_cache_list(
    entries: &[CachedEntryInfo],
    presentation: Presentation,
    now_ms: u64,
) -> String {
    let style = presentation.style();
    if entries.is_empty() {
        return format!("{}\n", style.dim("no cached resolutions"));
    }

    let mut out = String::new();
    for item in entries {
        let key_short: String = item.key.chars().take(12).collect();
        let ts = format_timestamp(item.created_at, presentation.time, now_ms);
        let path_part = match item.path_hint.as_deref() {
            Some(path) => format!(" {}", style.path(&escape(path))),
            None => String::new(),
        };
        let kind_badge = style.dim(&format!("[{}]", item.resolution.kind_label()));
        let target_part = match item.resolution.target() {
            Some(target) => format!(" -> {}", target.render()),
            None => String::new(),
        };
        out.push_str(&format!(
            "{} {}{path_part} {kind_badge}{target_part}\n",
            style.revision_id_unique(&key_short),
            style.timestamp(&ts),
        ));
    }
    out
}

/// Formats `--cache-clear` human-readable output.
pub(super) fn format_cache_clear(removed: usize, style: Style) -> String {
    if removed == 0 {
        format!("{}\n", style.dim("resolution cache is already empty"))
    } else if removed == 1 {
        format!("{} 1 cached resolution\n", style.ok("cleared"))
    } else {
        format!("{} {removed} cached resolutions\n", style.ok("cleared"))
    }
}

/// Lists all valid entries in `.ord/resolution-cache/`.
pub(super) fn list_cache(ctx: &RunContext, as_json: bool) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let cache = ResolutionCache::open(repo.dir());
    let now = SystemClock.now();
    let entries = cache.list(now);

    if as_json {
        let out = json::success_stream(
            "resolve",
            256usize.saturating_add(entries.len().saturating_mul(192)),
            |w| {
                w.object(|obj| {
                    obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                    obj.field_str("mode", "cache_list");
                    obj.field_u64("count", entries.len() as u64);
                    obj.field_array("entries", |arr| {
                        for item in &entries {
                            arr.object(|e| {
                                e.field_str("key", &item.key);
                                e.field_u64("created_at", item.created_at);
                                e.field_str("kind", item.resolution.kind_label());
                                match item.resolution.target() {
                                    Some(target) => e.field_str("target", &target.render()),
                                    None => e.field_null("target"),
                                }
                                match item.path_hint.as_deref() {
                                    Some(path) => {
                                        e.field_str("path", &String::from_utf8_lossy(path))
                                    }
                                    None => e.field_null("path"),
                                }
                            });
                        }
                    });
                });
            },
        );
        return write_stdout(ctx, &out);
    }

    let presentation = ctx.presentation();
    let out = format_cache_list(&entries, presentation, now);
    write_stdout(ctx, &out)
}

/// Clears all entries in `.ord/resolution-cache/`.
pub(super) fn clear_cache(ctx: &RunContext, as_json: bool) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let cache = ResolutionCache::open(repo.dir());
    let removed = cache.clear()?;

    if as_json {
        let out = json::success_stream("resolve", 192, |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", "cache_clear");
                obj.field_u64("removed", removed as u64);
            });
        });
        return write_stdout(ctx, &out);
    }

    let style = ctx.presentation().style();
    let text = format_cache_clear(removed, style);
    write_stdout(ctx, &text)
}

#[derive(Default)]
pub(super) struct ConflictDirSides {
    sides: Vec<BTreeMap<Vec<u8>, Entry>>,
}

impl ConflictDirSides {
    pub(super) fn side_kinds(&self, path: &[u8]) -> ConflictSideKinds {
        ConflictSideKinds::from_kinds(self.sides.iter().map(|tree| tree.get(path).map(|e| e.kind)))
    }
}

fn flatten_conflict_dir_side(
    store: &dyn ObjectStore,
    prefix: &[u8],
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let mut out = BTreeMap::new();
    if let (Some(EntryKind::Directory), Some(tree_id)) = (side.kind, &side.target) {
        let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
        let mut rel_map = BTreeMap::new();
        flatten(store, &tree, &mut rel_map, None, EmptyDirs::Omit)?;
        for (rel, entry) in rel_map {
            out.insert(join(prefix, &rel), entry);
        }
    }
    Ok(out)
}

pub(super) fn flatten_conflict_dir_sides(
    store: &dyn ObjectStore,
    prefix: &[u8],
    conflict: &MultiConflict,
) -> Result<ConflictDirSides, CliError> {
    let mut sides = Vec::with_capacity(conflict.adds.len().saturating_add(conflict.bases.len()));
    for side in conflict.adds.iter().chain(conflict.bases.iter()) {
        sides.push(flatten_conflict_dir_side(store, prefix, side)?);
    }
    Ok(ConflictDirSides { sides })
}
