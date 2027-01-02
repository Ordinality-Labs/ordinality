use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{CachedTrees, TreeCache};

use super::ctx_commit::run_with_coalesced;
use super::fault::{self, Point};
use super::path_helpers::{depth, dirs_of, is_below, random_hex};
use super::plan::working_copy_tree;
use super::{reason, CheckoutReport, Ctx, Mode, MARKER};

/// The path of `.ord/checkout-pending` for this workspace.
pub fn marker_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join(MARKER)
}

/// Which stage of checkout `.ord/checkout-pending` represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MarkerDirty {
    /// Legacy marker written before planned dirty directories were persisted.
    Legacy,
    /// Marker written by [`begin`] before Step 4 mutated the working copy.
    Pending,
    /// Step 4 planned (and may have started) mutating these working-copy
    /// relative parent directories (`b""` is the working-copy root).
    Planned(BTreeSet<Vec<u8>>),
}

/// The decoded `.ord/checkout-pending` marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Marker {
    pub(super) from: ObjectId,
    pub(super) to: ObjectId,
    /// Per-checkout random token embedded in staged temp names, so recovery
    /// removes only temp files owned by this interrupted checkout.
    pub(super) nonce: Option<String>,
    /// Working-copy parent directories planned to be mutated by Step 4.
    pub(super) dirty: MarkerDirty,
}

pub(super) fn format_marker(marker: &Marker) -> String {
    let mut text = format!(
        "from = {}\nto = {}\n",
        marker.from.render(),
        marker.to.render()
    );
    if let Some(nonce) = &marker.nonce {
        text.push_str(&format!("nonce = {nonce}\n"));
    }
    match &marker.dirty {
        MarkerDirty::Legacy => {}
        MarkerDirty::Pending => text.push_str("dirty = pending\n"),
        MarkerDirty::Planned(dirs) => {
            text.push_str("dirty = planned\n");
            for dir in dirs {
                if dir.is_empty() {
                    text.push_str("dir = .\n");
                } else {
                    text.push_str(&format!("dir = {}\n", hex::encode(dir)));
                }
            }
        }
    }
    text
}

pub(super) fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    let text = format_marker(marker);
    let dir = repo.workspace_dir();
    let target = marker_path(repo);
    let (temp, mut f) = pqvcs_cli_core::temp_name::create_prefixed_temp_file(
        dir,
        pqvcs_cli_core::temp_name::CHECKOUT_PENDING_TEMP_PREFIX,
    )
    .map_err(|(path, e)| CliError::io(path, e))?;
    let written = f
        .write_all(text.as_bytes())
        .and_then(|()| crate::wc::sync_policy::wc_sync_file_all(&f));
    drop(f);
    let renamed =
        written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
    if let Err(e) = renamed {
        // Best effort: the temporary file is ours and useless now.
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(target.as_path(), e));
    }
    flush_dir(dir)
}

/// Writes `.ord/checkout-pending` naming the source and target Trees, flushed,
/// before the command appends its Operation (Requirement 9.7).
///
/// The text is `from = <Object_ID>`, `to = <Object_ID>`, `nonce = <hex>`, and
/// `dirty = pending` (updated to `dirty = planned` with planned parent
/// directories before Step 4 mutates the working copy), one per line, with LF
/// endings. It is written to a temporary file and renamed into place.
pub fn begin(repo: &Repo, from: &ObjectId, to: &ObjectId) -> Result<(), CliError> {
    let marker = Marker {
        from: from.clone(),
        to: to.clone(),
        nonce: Some(random_hex()?),
        dirty: MarkerDirty::Pending,
    };
    write_marker(repo, &marker)?;
    fault::hit(Point::MarkerWritten)
}

/// Validates `.ord/checkout-pending` read-only (`Ok(false)` absent, `Ok(true)` valid).
pub fn validate_marker(repo: &Repo) -> Result<bool, CliError> {
    read_marker(repo).map(|m| m.is_some())
}
pub(super) fn read_marker(repo: &Repo) -> Result<Option<Marker>, CliError> {
    let path = marker_path(repo);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    parse_marker(&bytes)
        .map(Some)
        .ok_or_else(|| CliError::corrupt_local_metadata(&path, "corrupt checkout-pending"))
}

pub(super) fn valid_marker_dir(rel: &[u8]) -> bool {
    rel.split(|&b| b == b'/')
        .all(|c| !c.is_empty() && c != b"." && c != b".." && !c.contains(&b'\0'))
}

pub(super) fn parse_marker(bytes: &[u8]) -> Option<Marker> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let mut lines = text.split('\n').peekable();
    let from = ObjectId::parse(lines.next()?.strip_prefix("from = ")?).ok()?;
    let to = ObjectId::parse(lines.next()?.strip_prefix("to = ")?).ok()?;
    let nonce = if let Some(line) = lines.peek().copied() {
        if let Some(hex) = line.strip_prefix("nonce = ") {
            lines.next();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(hex.to_string())
        } else {
            None
        }
    } else {
        None
    };
    let dirty = match lines.next() {
        None => MarkerDirty::Legacy,
        Some("dirty = pending") => {
            if lines.next().is_some() {
                return None;
            }
            MarkerDirty::Pending
        }
        Some("dirty = planned") => {
            let mut dirs = BTreeSet::new();
            for line in lines {
                let spec = line.strip_prefix("dir = ")?;
                let dir = if spec == "." {
                    Vec::new()
                } else {
                    if spec.is_empty() {
                        return None;
                    }
                    let decoded = hex::decode(spec).ok()?;
                    if !valid_marker_dir(&decoded) {
                        return None;
                    }
                    decoded
                };
                dirs.insert(dir);
            }
            MarkerDirty::Planned(dirs)
        }
        Some(_) => return None,
    };
    Some(Marker {
        from,
        to,
        nonce,
        dirty,
    })
}

pub(super) fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => flush_dir(repo.workspace_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

/// Moves the Working_Copy from the Tree `from` to the Tree `to` (design.md,
/// "CLI: checkout"), then updates WC_State and removes the marker.
///
/// The command has already called [`begin`] and appended its Operation.
/// Rescue Operations are signed by `signer`; a Rescue_Revision's parent is
/// the Working_Copy_Change's Revision before that Operation.
pub fn checkout(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    from: &ObjectId,
    to: &ObjectId,
) -> Result<CheckoutReport, CliError> {
    checkout_with_state(repo, idx, signer, from, to, None, None).map(|(report, _, _)| report)
}

/// Same as [`checkout`], reusing optional preloaded [`WcState`] and
/// [`CachedTrees`] and returning the updated [`WcState`] and [`CachedTrees`]
/// alongside [`CheckoutReport`] so callers can thread working-copy state and
/// decoded trees across `prepare`, checkout, and `finish`.
pub fn checkout_with_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    from: &ObjectId,
    to: &ObjectId,
    wc_state: Option<WcState>,
    cached_trees: Option<CachedTrees>,
) -> Result<(CheckoutReport, WcState, CachedTrees), CliError> {
    fault::hit(Point::Started)?;
    let marker = read_marker(repo)?;
    run_with_coalesced(
        repo,
        idx,
        signer.resolve()?,
        from,
        to,
        Mode::Normal,
        marker,
        wc_state,
        cached_trees,
        None,
    )
}

/// Finishes or discards a Checkout that a crash interrupted (Requirement
/// 9.8). With no marker, does nothing. See [`resume_report`].
pub fn resume(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_report(repo, idx, signer).map(|_| ())
}

/// [`resume`], returning what the finished Checkout did, or `None` when
/// there was no marker or it was removed.
///
/// When the last Operation's View has the marker's target Tree, the
/// Operation was recorded, so the Checkout resumes: a path whose disk holds
/// its target entry is done, a path whose disk holds its source entry is
/// written after the same rescue pre-pass, and anything else is left for the
/// following Snapshot. Otherwise the Operation never was appended, no file
/// was changed, and the marker is removed.
pub fn resume_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<CheckoutReport>, CliError> {
    let Some(marker) = read_marker(repo)? else {
        return Ok(None);
    };
    let recorded = match idx.current_view().cloned() {
        Some(view) => working_copy_tree(repo, &view)? == marker.to,
        None => false,
    };
    if !recorded {
        remove_marker(repo)?;
        return Ok(None);
    }
    let from = marker.from.clone();
    let to = marker.to.clone();
    let signer = signer.resolve()?;
    run_with_coalesced(
        repo,
        idx,
        signer,
        &from,
        &to,
        Mode::Resume,
        Some(marker),
        None,
        None,
        None,
    )
    .map(|(report, _, _)| Some(report))
}

/// Tries each Pending_Path once more, before the command's Snapshot
/// (Requirement 9.6). A path whose disk content changed since it became
/// pending is the user's edit and is left to the Snapshot.
pub fn retry_pending(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    retry_pending_report(repo, idx, signer).map(|_| ())
}

/// [`retry_pending`], returning what it did.
pub fn retry_pending_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<CheckoutReport, CliError> {
    retry_pending_with_state(repo, idx, signer).map(|(report, _)| report)
}

#[cfg(test)]
std::thread_local! {
    static RETRY_PENDING_RECORD_SCAN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_retry_pending_record_scan_count() {
    RETRY_PENDING_RECORD_SCAN_COUNT.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn retry_pending_record_scan_count() -> usize {
    RETRY_PENDING_RECORD_SCAN_COUNT.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_retry_pending_record_scan() {
    RETRY_PENDING_RECORD_SCAN_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// [`retry_pending_report`], also returning the effective [`WcState`] so the
/// caller can pass it to the following scan without decoding `.ord/wc-state`
/// a second time.
pub fn retry_pending_with_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(CheckoutReport, Option<WcState>), CliError> {
    let Some(old) = WcState::load_optional(repo)? else {
        return Ok((CheckoutReport::default(), None));
    };
    if !old.has_pending() {
        return Ok((CheckoutReport::default(), Some(old)));
    }
    #[cfg(test)]
    note_retry_pending_record_scan();
    let mut pending_removals: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    let mut pending_writes: Vec<(Vec<u8>, Entry, ObjectId)> = Vec::new();
    for (p, r) in &old.records {
        if let PathState::Pending { wanted, disk, .. } = &r.state {
            match wanted {
                None => pending_removals.push((p.to_vec(), disk.clone())),
                Some(entry) => pending_writes.push((p.to_vec(), entry.clone(), disk.clone())),
            }
        }
    }
    let Some(view) = idx.current_view().cloned() else {
        return Ok((CheckoutReport::default(), Some(old)));
    };
    if pending_removals.is_empty() && pending_writes.is_empty() {
        return Ok((CheckoutReport::default(), Some(old)));
    }
    let signer = signer.resolve()?;
    pending_removals.sort_by(|a, b| depth(&b.0).cmp(&depth(&a.0)).then_with(|| b.0.cmp(&a.0)));
    pending_writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));

    let store = repo.store();
    let decoded_view = View::decode(&store.get(&view)?).map_err(KernelError::from)?;
    let parent = repo.workspace_working_copy(&decoded_view)?.clone();
    let tree = working_copy_tree(repo, &view)?;
    let to_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.to_vec())
        .collect();
    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    let mut ctx = Ctx::new(
        repo, idx, signer, old, parent, &tree, &tree, to_unmat, cache, false, None,
    )?;

    let mut removed_pending: Vec<Vec<u8>> = Vec::new();
    for (path, disk_id) in pending_removals {
        let disk = ctx.inspect(&path, true)?;
        let other_case = !disk.is_absent() && ctx.actual_disk_path(&path)?.is_some();
        if disk.is_absent() || other_case {
            ctx.next_remove(&path);
            removed_pending.push(path);
            continue;
        }
        if disk.content() != Some(&disk_id) {
            continue;
        }
        ctx.known.insert(path.clone(), disk_id);
        ctx.remove(&path)?;
        if !matches!(
            ctx.next_record(&path).map(|r| &r.state),
            Some(PathState::Pending { .. })
        ) {
            removed_pending.push(path);
        }
    }

    if !removed_pending.is_empty() {
        let mut empty_dirs: Vec<Vec<u8>> = Vec::new();
        for d in dirs_of(removed_pending.iter()) {
            if !ctx.has_materialized_to_dir(&d)? {
                empty_dirs.push(d);
            }
        }
        empty_dirs.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
        for dir in &empty_dirs {
            if ctx.remove_empty_dir(dir)? {
                ctx.note_listing(dir, false);
            }
        }
    }

    for (path, entry, disk_id) in pending_writes {
        let disk = ctx.inspect(&path, true)?;
        let other_case = !disk.is_absent() && ctx.actual_disk_path(&path)?.is_some();
        let unchanged = !other_case && disk.content() == Some(&disk_id);
        if unchanged {
            ctx.known.insert(path.clone(), disk_id);
        } else if !disk.is_absent() {
            continue;
        }
        ctx.write(&path, &entry)?;
    }

    if !removed_pending.is_empty() {
        let mut revisit: Vec<(Vec<u8>, Entry)> = ctx
            .next_records_iter()
            .filter_map(|(p, r)| match &r.state {
                PathState::Unmaterialized { entry, reason }
                    if (reason == reason::PATH_IN_THE_WAY
                        || reason == reason::DIRECTORY_IN_THE_WAY)
                        && removed_pending
                            .iter()
                            .any(|rem| is_below(p, rem) || is_below(rem, p)) =>
                {
                    Some((p.to_vec(), entry.clone()))
                }
                _ => None,
            })
            .collect();
        revisit.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));
        for (path, entry) in revisit {
            let disk = ctx.inspect(&path, true)?;
            if let Some(id) = disk.content()
                && ctx.is_stored(&path, id)
            {
                ctx.known.insert(path.clone(), id.clone());
            }
            ctx.write(&path, &entry)?;
        }
    }

    let bind = (ctx.old.base_tree.as_ref() == Some(&tree)).then_some(&tree);
    ctx.cache.persist_local_stats(repo);
    let (report, mut next, delta, _, _) = ctx.into_report_and_state(bind, false);
    if delta.is_some() || !next.has_on_disk_base() {
        next.save_with_delta(repo, delta.as_ref())?;
    }
    Ok((report, Some(next)))
}
