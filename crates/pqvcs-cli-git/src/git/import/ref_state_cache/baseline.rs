//! Pre-export baseline capture and verification for settling `.ord/git/ref-state-cache`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::super::refs::{parse_git_id, GitState, HeadLink, RefUpdate};
use super::{
    cache_path, capture_cache_first_pass_with_head, capture_config_and_dirs, is_managed_ref_name,
    join_safe_rel_path, refresh_after_write_with_settled, settle_cache_if_needed, stat_optional,
    stat_present, write_cache, RefStateCache, StatFingerprint, MANAGED_REF_ROOTS,
    MAX_REF_STATE_CACHE_BYTES,
};

/// Maximum size in bytes of a loose ref file read during touched-directory
/// verification (64-hex SHA-256 OID + `\r\n` is 66 bytes).
const MAX_LOOSE_REF_BYTES: u64 = 128;

/// Pre-export metadata baseline for `.git/config`, `packed-refs`, all managed
/// ref directories, and the loose ref files present inside directories touched
/// by the export, captured or loaded before `apply_refs_and_head_with_barrier`
/// runs.
#[derive(Debug, Clone)]
pub(crate) struct PreExportBaseline {
    written_ns: u64,
    object_format: ObjectFormat,
    git_dir: Vec<u8>,
    common_dir: Vec<u8>,
    config_stat: StatFingerprint,
    packed_refs: Option<StatFingerprint>,
    dirs: Vec<(Vec<u8>, Option<StatFingerprint>)>,
    touched_pre_loose_refs: BTreeSet<Vec<u8>>,
}

/// How [`refresh_after_export`] determines whether the post-export
/// `.ord/git/ref-state-cache` may be written as settled.
pub(crate) enum ExportRefreshMode<'a> {
    /// Post-export state came from a full ref scan without interference.
    Scanned,
    /// Post-export state was derived from `observed + updates` without scanning
    /// unrelated loose refs; requires verifying `HEAD`, untouched entries
    /// against the pre-export baseline, and all loose refs in touched
    /// directories against `actual_state` before settling.
    Derived {
        baseline: Option<&'a PreExportBaseline>,
        updates: &'a [RefUpdate],
        actual_state: &'a GitState,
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
    let touched = touched_managed_dirs(updates);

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
        if !touched_dirs_match_disk(common_dir, &cache.dirs, &touched) {
            return None;
        }
        let touched_pre_loose_refs = collect_touched_loose_refs(common_dir, &touched)?;
        return Some(PreExportBaseline {
            written_ns: cache.written_ns,
            object_format: cache.object_format,
            git_dir: cache.git_dir,
            common_dir: cache.common_dir,
            config_stat: cache.config_stat,
            packed_refs: cache.packed_refs,
            dirs: cache.dirs,
            touched_pre_loose_refs,
        });
    }

    // Fallback: capture directly from disk (e.g. first export or after a full ref scan).
    let (config_stat, packed_refs, dirs) = capture_config_and_dirs(common_dir)?;
    let touched_pre_loose_refs = collect_touched_loose_refs(common_dir, &touched)?;
    Some(PreExportBaseline {
        written_ns: 0,
        object_format,
        git_dir: git_dir_bytes.to_vec(),
        common_dir: common_dir_bytes.to_vec(),
        config_stat,
        packed_refs,
        dirs,
        touched_pre_loose_refs,
    })
}

/// Refreshes `.ord/git/ref-state-cache` after a colocated Git export completes.
///
/// For [`ExportRefreshMode::Derived`], verifies that `HEAD` matches
/// `actual_state`, that `.git/config`, `packed-refs`, and every managed ref
/// directory untouched by `updates` still match their pre-export baseline
/// fingerprints, and that every loose ref inside directories touched by
/// `updates` matches `actual_state` (catching concurrent sibling mutations,
/// creations, and deletions) before running the bounded settle wait and writing
/// a settled cache. Any mismatch or missing baseline fails closed with
/// `written_ns = 0`.
pub(crate) fn refresh_after_export(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: &Path,
    common_dir: &Path,
    object_format: ObjectFormat,
    raw_tag_oids: &BTreeMap<Vec<u8>, GitId>,
    mode: ExportRefreshMode<'_>,
) {
    match mode {
        ExportRefreshMode::Scanned => {
            refresh_after_write_with_settled(
                repo,
                idx,
                git_dir,
                common_dir,
                object_format,
                Some(raw_tag_oids),
                true,
            );
        }
        ExportRefreshMode::Unsettled => {
            refresh_after_write_with_settled(
                repo,
                idx,
                git_dir,
                common_dir,
                object_format,
                Some(raw_tag_oids),
                false,
            );
        }
        ExportRefreshMode::Derived {
            baseline,
            updates,
            actual_state,
        } => {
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
                    Some(&actual_state.raw_tag_oids),
                    false,
                );
                return;
            };

            #[cfg(debug_assertions)]
            super::run_pre_export_refresh_hook();

            let Some((mut post_cache, post_head_link)) = capture_cache_first_pass_with_head(
                latest_sync_id,
                object_format,
                git_dir,
                common_dir,
                &actual_state.raw_tag_oids,
                true,
            ) else {
                let _ = fs::remove_file(cache_path(repo));
                return;
            };

            let touched = touched_managed_dirs(updates);
            if head_matches_actual_state(&post_head_link, &actual_state.head)
                && baseline_matches_untouched(baseline, &post_cache, &touched)
                && touched_dirs_match_actual_state(
                    common_dir,
                    object_format,
                    baseline,
                    updates,
                    actual_state,
                    &touched,
                )
            {
                settle_cache_if_needed(&mut post_cache, git_dir, common_dir);
            } else {
                post_cache.written_ns = 0;
            }

            write_cache(repo, &post_cache);
        }
    }
}

fn head_matches_actual_state(observed: &HeadLink, expected: &HeadState) -> bool {
    match (observed, expected) {
        (HeadLink::Symbolic(obs), HeadState::Attached(exp) | HeadState::Unborn(exp)) => obs == exp,
        (HeadLink::Detached(obs), HeadState::Detached(exp)) => obs == exp,
        _ => false,
    }
}

/// Lists direct regular-file loose ref names under each managed directory in
/// `touched`. Returns `None` if any directory contains symlinks, `.lock` files,
/// non-regular files, invalid names, or fails to read.
fn collect_touched_loose_refs(
    common_dir: &Path,
    touched: &BTreeSet<Vec<u8>>,
) -> Option<BTreeSet<Vec<u8>>> {
    let mut loose_refs = BTreeSet::new();
    for dir_rel in touched {
        let dir_path = join_safe_rel_path(common_dir, dir_rel)?;
        let read_dir = match fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.kind() == io::ErrorKind::NotADirectory =>
            {
                continue;
            }
            Err(_) => return None,
        };
        for entry in read_dir {
            let entry = entry.ok()?;
            let is_file = classify_direct_entry(&entry)?;
            if !is_file {
                continue;
            }
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            if !is_valid_loose_ref_leaf(name_bytes) {
                return None;
            }
            loose_refs.insert(join_ref_name(dir_rel, name_bytes));
        }
    }
    Some(loose_refs)
}

/// Verifies that every loose ref directly inside `touched` directories matches
/// `actual_state`, that no unexpected loose refs or `.lock` files exist, and
/// that no pre-existing loose ref was deleted outside `updates`.
fn touched_dirs_match_actual_state(
    common_dir: &Path,
    object_format: ObjectFormat,
    baseline: &PreExportBaseline,
    updates: &[RefUpdate],
    actual_state: &GitState,
    touched: &BTreeSet<Vec<u8>>,
) -> bool {
    let updated_names: BTreeSet<&[u8]> = updates.iter().map(|u| u.name.as_slice()).collect();
    let deleted_names: BTreeSet<&[u8]> = updates
        .iter()
        .filter(|u| u.new.is_none())
        .map(|u| u.name.as_slice())
        .collect();
    let mut seen_post_loose_refs = BTreeSet::new();

    for dir_rel in touched {
        let Some(dir_path) = join_safe_rel_path(common_dir, dir_rel) else {
            return false;
        };
        let read_dir = match fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.kind() == io::ErrorKind::NotADirectory =>
            {
                continue;
            }
            Err(_) => return false,
        };
        for entry in read_dir {
            let Ok(entry) = entry else {
                return false;
            };
            let Some(is_file) = classify_direct_entry(&entry) else {
                return false;
            };
            if !is_file {
                continue;
            }
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            if !is_valid_loose_ref_leaf(name_bytes) {
                return false;
            }
            let ref_name = join_ref_name(dir_rel, name_bytes);
            let Some(expected_oid) = actual_state.raw_ref_oid(&ref_name) else {
                return false;
            };

            let entry_path = entry.path();
            let must_read =
                if updated_names.contains(ref_name.as_slice()) || baseline.written_ns == 0 {
                    true
                } else {
                    let Some(file_stat) = stat_present(&entry_path, false) else {
                        return false;
                    };
                    !file_stat.is_settled(baseline.written_ns)
                };

            if must_read {
                let Some(actual_oid) = read_loose_ref_oid(&entry_path, object_format) else {
                    return false;
                };
                if &actual_oid != expected_oid {
                    return false;
                }
            }
            seen_post_loose_refs.insert(ref_name);
        }
    }

    // Fail closed if any pre-existing loose ref in a touched directory vanished
    // without being deleted by `updates`.
    for pre_ref in &baseline.touched_pre_loose_refs {
        if !seen_post_loose_refs.contains(pre_ref) && !deleted_names.contains(pre_ref.as_slice()) {
            return false;
        }
    }

    // Fail closed if any managed ref created/updated by `updates` is missing on disk.
    for update in updates {
        if update.new.is_some()
            && is_managed_ref_name(&update.name)
            && !seen_post_loose_refs.contains(&update.name)
        {
            return false;
        }
    }

    true
}

/// Returns `Some(true)` for a regular file, `Some(false)` for a directory, and
/// `None` for symlinks, other special files, or metadata errors.
fn classify_direct_entry(entry: &fs::DirEntry) -> Option<bool> {
    let file_type = entry.file_type().ok()?;
    if file_type.is_symlink() {
        return None;
    }
    if file_type.is_file() {
        return Some(true);
    }
    if file_type.is_dir() {
        return Some(false);
    }
    let meta = fs::symlink_metadata(entry.path()).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.is_file() {
        Some(true)
    } else if meta.is_dir() {
        Some(false)
    } else {
        None
    }
}

fn is_valid_loose_ref_leaf(name_bytes: &[u8]) -> bool {
    !name_bytes.is_empty()
        && name_bytes != b"."
        && name_bytes != b".."
        && !name_bytes.ends_with(b".lock")
        && !name_bytes.contains(&b'/')
        && !name_bytes.contains(&b'\\')
        && !name_bytes.contains(&0)
}

fn join_ref_name(dir_rel: &[u8], leaf: &[u8]) -> Vec<u8> {
    let mut ref_name =
        Vec::with_capacity(dir_rel.len().saturating_add(1).saturating_add(leaf.len()));
    ref_name.extend_from_slice(dir_rel);
    ref_name.push(b'/');
    ref_name.extend_from_slice(leaf);
    ref_name
}

fn read_loose_ref_oid(path: &Path, format: ObjectFormat) -> Option<GitId> {
    let BoundedFile::Bytes(bytes) = read_bounded(path, MAX_LOOSE_REF_BYTES).ok()? else {
        return None;
    };
    let line = bytes
        .strip_suffix(b"\n")
        .unwrap_or(&bytes)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| bytes.strip_suffix(b"\n").unwrap_or(&bytes));
    parse_git_id(format, line)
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
