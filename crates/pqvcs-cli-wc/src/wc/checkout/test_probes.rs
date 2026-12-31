use std::collections::BTreeMap;
use std::io;
use std::ops::Bound::{Excluded, Included};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::state::{Entry, WcRecord, WcRecords};
use crate::wc::tree::{flatten, EmptyDirs};

use super::path_helpers::{
    ancestors, descendant_bounds, note_key_probe, note_key_scan, random_hex, temp_path_with,
};

pub(super) fn load_flat(
    store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<(Tree, BTreeMap<Vec<u8>, Entry>), CliError> {
    let root = Tree::decode(&store.get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Omit)?;
    Ok((root, flat))
}

/// Puts `entry` at `path`, removing entries below it and leaf entries above it.
pub(super) fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: Vec<u8>, entry: Entry) {
    let (start, end) = descendant_bounds(&path);
    let below: Vec<Vec<u8>> = map
        .range((Included(start), Excluded(end)))
        .map(|(k, _)| k.clone())
        .collect();
    for k in below {
        map.remove(&k);
    }
    for a in ancestors(&path) {
        map.remove(a);
    }
    map.insert(path, entry);
}

pub(super) fn drop_records(records: &mut WcRecords, path: &[u8]) {
    if legacy_drop::enabled() {
        legacy_drop::drop_records(records, path);
        return;
    }
    note_key_probe();
    records.remove(path);
    let (start, end) = descendant_bounds(path);
    let range = records.range_indices((Included(start.as_slice()), Excluded(end.as_slice())));
    for _ in range.clone() {
        note_key_scan();
        note_key_probe();
    }
    if !range.is_empty() {
        records.drain_indices(range);
    }
    for a in ancestors(path) {
        note_key_probe();
        records.remove(a);
    }
}

pub(super) fn drop_records_keeping(
    records: &mut WcRecords,
    path: &[u8],
    keep: impl Fn(&WcRecord) -> bool,
) {
    if legacy_drop::enabled() {
        legacy_drop::drop_records_keeping(records, path, keep);
        return;
    }
    note_key_probe();
    records.remove(path);
    let (start, end) = descendant_bounds(path);
    let range = records.range_indices((Included(start.as_slice()), Excluded(end.as_slice())));
    records.retain_in_indices(range, |_, r| {
        note_key_scan();
        let kept = keep(r);
        if !kept {
            note_key_probe();
        }
        kept
    });
    for a in ancestors(path) {
        note_key_probe();
        if records.get(a).is_some_and(|r| !keep(r)) {
            records.remove(a);
        }
    }
}

#[inline]
pub(super) fn note_conflict_render() {
    conflict_render_probe::note_render();
}

pub(super) mod conflict_render_probe {
    use std::cell::Cell;

    thread_local! {
        static RENDERS: Cell<u64> = const { Cell::new(0) };
    }

    pub(in super::super) fn reset() {
        RENDERS.with(|r| r.set(0));
    }

    pub(in super::super) fn note_render() {
        RENDERS.with(|r| r.set(r.get().saturating_add(1)));
    }

    pub(in super::super) fn count() -> u64 {
        RENDERS.with(Cell::get)
    }
}

pub(super) mod drop_probe {
    use std::cell::Cell;

    thread_local! {
        static SCANNED: Cell<u64> = const { Cell::new(0) };
        static PROBES: Cell<u64> = const { Cell::new(0) };
    }

    pub(in super::super) fn reset() {
        SCANNED.with(|c| c.set(0));
        PROBES.with(|c| c.set(0));
    }

    pub(in super::super) fn note_scan() {
        SCANNED.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in super::super) fn note_probe() {
        PROBES.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in super::super) fn counts() -> (u64, u64) {
        (SCANNED.with(Cell::get), PROBES.with(Cell::get))
    }
}

pub(super) mod legacy_drop {
    use std::cell::Cell;

    use crate::wc::state::{WcRecord, WcRecords};

    use super::super::{ancestors, is_below};

    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
    }

    pub(in super::super) fn set(enabled: bool) {
        ENABLED.with(|e| e.set(enabled));
    }

    pub(in super::super) fn enabled() -> bool {
        ENABLED.with(Cell::get)
    }

    pub(in super::super) fn drop_records(records: &mut WcRecords, path: &[u8]) {
        let below: Vec<Vec<u8>> = records
            .keys()
            .filter(|k| {
                super::super::note_key_scan();
                *k == path || is_below(k, path)
            })
            .map(<[u8]>::to_vec)
            .collect();
        for k in below {
            super::super::note_key_probe();
            records.remove(&k);
        }
        for a in ancestors(path) {
            super::super::note_key_probe();
            records.remove(a);
        }
    }

    pub(in super::super) fn drop_records_keeping(
        records: &mut WcRecords,
        path: &[u8],
        keep: impl Fn(&WcRecord) -> bool,
    ) {
        let below: Vec<Vec<u8>> = records
            .iter()
            .filter(|(k, r)| {
                super::super::note_key_scan();
                *k == path || (is_below(k, path) && !keep(r))
            })
            .map(|(k, _)| k.to_vec())
            .collect();
        for k in below {
            super::super::note_key_probe();
            records.remove(&k);
        }
        for a in ancestors(path) {
            super::super::note_key_probe();
            if records.get(a).is_some_and(|r| !keep(r)) {
                records.remove(a);
            }
        }
    }
}

pub(super) fn temp_path(abs: &Path) -> io::Result<PathBuf> {
    let nonce = random_hex().map_err(io::Error::other)?;
    Ok(temp_path_with(abs, &nonce, 1))
}
