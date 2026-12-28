//! Pre-export baseline capture and verification for settling `.ord/git/ref-state-cache`.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::super::refs::RefUpdate;
use super::{
    cache_path, capture_cache_first_pass, capture_config_and_dirs, join_safe_rel_path,
    refresh_after_write_with_settled, settle_cache_if_needed, stat_optional, write_cache,
    RefStateCache, StatFingerprint, MANAGED_REF_ROOTS, MAX_REF_STATE_CACHE_BYTES,
};

/// Pre-export metadata baseline for `.git/config`, `packed-refs`, and all
/// managed ref directories, captured or loaded before
/// `apply_refs_and_head_with_barrier` runs.
#[derive(Debug, Clone)]
pub(crate) struct PreExportBaseline {
    object_format: ObjectFormat,
    git_dir: Vec<u8>,
    common_dir: Vec<u8>,
    config_stat: StatFingerprint,
    packed_refs: Option<StatFingerprint>,
    dirs: Vec<(Vec<u8>, Option<StatFingerprint>)>,
}

/// How [`refresh_after_export`] determines whether the post-export
/// `.ord/git/ref-state-cache` may be written as settled.
pub(crate) enum ExportRefreshMode<'a> {
    /// Post-export state came from a full ref scan without interference.
    Scanned,
    /// Post-export state was derived from `observed + updates` without scanning
    /// unrelated loose refs; requires verifying untouched entries against the
    /// pre-export baseline before settling.
    Derived {
        baseline: Option<&'a PreExportBaseline>,
        updates: &'a [RefUpdate],
    },
    /// Concurrent interference was detected; record an unsettled cache
    /// (`written_ns = 0`) so the next read scans refs safely.
    Unsettled,
}

/// Captures or loads the pre-export fingerprints for `.git/config`,
/// `packed-refs`, and all managed ref directories before
/// `apply_refs_and_head_with_barrier` runs.
///
/// Prefers loading from an already-settled `.ord/git/ref-state-cache` matching
/// the current pre-export sync point (checking that directories about to be
/// touched by `updates` still match on disk), and falls back to capturing from
/// disk when no settled cache is present.
pub(crate) fn capture_or_load_pre_export_baseline(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: &Path,
    common_dir: &Path,
    object_format: ObjectFormat,
    updates: &[RefUpdate],
) -> Option<PreExportBaseline> {
    if repo.lock_mode() != LockMode::Write {
        return None;
    }

    let git_dir_bytes = git_dir.as_os_str().as_encoded_bytes();
    let common_dir_bytes = common_dir.as_os_str().as_encoded_bytes();

    // Fast path: reuse a settled cache from the current pre-export sync point.
    if let Some((_, prev_sync_id)) = idx.git_sync_entries().last()
        && let Ok(BoundedFile::Bytes(bytes)) =
            read_bounded(&cache_path(repo), MAX_REF_STATE_CACHE_BYTES)
        && let Some(cache) = super::codec::decode_cache(repo, &bytes)
        && cache.object_format == object_format
        && cache.sync_id == *prev_sync_id
        && cache.git_dir == git_dir_bytes
        && cache.common_dir == common_dir_bytes
        && cache.all_entries_settled()
    {
        // Confirm directories we are about to mutate have not already changed
        // externally between the cache-hit import and `apply_refs_and_head_with_barrier`.
        let touched = touched_managed_dirs(updates);
        if !touched_dirs_match_disk(common_dir, &cache.dirs, &touched) {
            return None;
        }
        return Some(PreExportBaseline {
            object_format: cache.object_format,
            git_dir: cache.git_dir,
            common_dir: cache.common_dir,
            config_stat: cache.config_stat,
            packed_refs: cache.packed_refs,
            dirs: cache.dirs,
        });
    }

    // Fallback: capture directly from disk (e.g. first export or after a full ref scan).
    let (config_stat, packed_refs, dirs) = capture_config_and_dirs(common_dir)?;
    Some(PreExportBaseline {
        object_format,
        git_dir: git_dir_bytes.to_vec(),
        common_dir: common_dir_bytes.to_vec(),
        config_stat,
        packed_refs,
        dirs,
    })
}

/// Refreshes `.ord/git/ref-state-cache` after a colocated Git export completes.
///
/// For [`ExportRefreshMode::Derived`], verifies that `.git/config`,
/// `packed-refs`, and every managed ref directory untouched by `updates` still
/// match their pre-export baseline fingerprints before running the bounded
/// settle wait and writing a settled cache. Any mismatch or missing baseline
/// fails closed with `written_ns = 0`.
pub(crate) fn refresh_after_export(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: &Path,
    common_dir: &Path,
    object_format: ObjectFormat,
    mode: ExportRefreshMode<'_>,
) {
    match mode {
        ExportRefreshMode::Scanned => {
            refresh_after_write_with_settled(repo, idx, git_dir, common_dir, object_format, true);
        }
        ExportRefreshMode::Unsettled => {
            refresh_after_write_with_settled(repo, idx, git_dir, common_dir, object_format, false);
        }
        ExportRefreshMode::Derived { baseline, updates } => {
            if repo.lock_mode() != LockMode::Write {
                return;
            }
            let Some((_, latest_sync_id)) = idx.git_sync_entries().last() else {
                return;
            };
            let Some(baseline) = baseline else {
                refresh_after_write_with_settled(
                    repo,
                    idx,
                    git_dir,
                    common_dir,
                    object_format,
                    false,
                );
                return;
            };

            #[cfg(debug_assertions)]
            super::run_pre_export_refresh_hook();

            let Some(mut post_cache) =
                capture_cache_first_pass(latest_sync_id, object_format, git_dir, common_dir, true)
            else {
                let _ = fs::remove_file(cache_path(repo));
                return;
            };

            let touched = touched_managed_dirs(updates);
            if baseline_matches_untouched(baseline, &post_cache, &touched) {
                settle_cache_if_needed(&mut post_cache, git_dir, common_dir);
            } else {
                post_cache.written_ns = 0;
            }

            write_cache(repo, &post_cache);
        }
    }
}

/// Computes the set of managed ref directories (relative to `common_dir`) that
/// may be modified, created, or pruned when applying `updates`.
fn touched_managed_dirs(updates: &[RefUpdate]) -> BTreeSet<Vec<u8>> {
    let mut touched = BTreeSet::new();
    for update in updates {
        let mut cur = update.name.as_slice();
        while let Some(pos) = cur.iter().rposition(|&b| b == b'/') {
            let parent = match cur.get(..pos) {
                Some(p) => p,
                None => break,
            };
            if is_managed_dir_rel(parent) {
                touched.insert(parent.to_vec());
            } else {
                break;
            }
            cur = parent;
        }
    }
    touched
}

fn is_managed_dir_rel(rel: &[u8]) -> bool {
    MANAGED_REF_ROOTS
        .iter()
        .any(|&root| rel == root || (rel.starts_with(root) && rel.get(root.len()) == Some(&b'/')))
}

fn touched_dirs_match_disk(
    common_dir: &Path,
    baseline_dirs: &[(Vec<u8>, Option<StatFingerprint>)],
    touched: &BTreeSet<Vec<u8>>,
) -> bool {
    for rel in touched {
        let Some(path) = join_safe_rel_path(common_dir, rel) else {
            return false;
        };
        let expected = baseline_dirs
            .binary_search_by(|(k, _)| k.as_slice().cmp(rel.as_slice()))
            .ok()
            .and_then(|i| baseline_dirs.get(i))
            .and_then(|(_, stat)| *stat);
        match stat_optional(&path, true) {
            Some(actual) if actual == expected => {}
            _ => return false,
        }
    }
    true
}

/// Returns `true` when `.git/config`, `packed-refs`, and every managed ref
/// directory outside `touched` still have identical fingerprints to `baseline`.
fn baseline_matches_untouched(
    baseline: &PreExportBaseline,
    post: &RefStateCache,
    touched: &BTreeSet<Vec<u8>>,
) -> bool {
    if post.object_format != baseline.object_format
        || post.git_dir != baseline.git_dir
        || post.common_dir != baseline.common_dir
        || post.config_stat != baseline.config_stat
        || post.packed_refs != baseline.packed_refs
    {
        return false;
    }

    let mut bi = 0usize;
    let mut pi = 0usize;
    while let (Some((b_rel, b_stat)), Some((p_rel, p_stat))) =
        (baseline.dirs.get(bi), post.dirs.get(pi))
    {
        match b_rel.cmp(p_rel) {
            Ordering::Equal => {
                if !touched.contains(b_rel) && b_stat != p_stat {
                    return false;
                }
                bi = bi.saturating_add(1);
                pi = pi.saturating_add(1);
            }
            Ordering::Less => {
                if !touched.contains(b_rel) {
                    return false;
                }
                bi = bi.saturating_add(1);
            }
            Ordering::Greater => {
                if !touched.contains(p_rel) {
                    return false;
                }
                pi = pi.saturating_add(1);
            }
        }
    }
    while let Some((b_rel, _)) = baseline.dirs.get(bi) {
        if !touched.contains(b_rel) {
            return false;
        }
        bi = bi.saturating_add(1);
    }
    while let Some((p_rel, _)) = post.dirs.get(pi) {
        if !touched.contains(p_rel) {
            return false;
        }
        pi = pi.saturating_add(1);
    }
    true
}
