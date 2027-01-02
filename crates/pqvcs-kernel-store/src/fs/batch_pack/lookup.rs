//! Read-your-writes lookup helpers for [`super::super::batch::FsStoreBatch`].

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use super::super::super::pack::{self, LookupHit, VerifiedPackFile};
use super::super::super::pack_cache::PackReadSnapshot;
use super::super::batch::BatchState;
#[cfg(debug_assertions)]
use super::super::batch_get_hook;
use super::super::{loose, read_object, FsStore};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{verified, ObjectStore};

/// Read-your-writes lookup result for a staged object in [`super::super::batch::FsStoreBatch`].
pub(in crate::fs) enum StagedLookup {
    InMemory(Arc<[u8]>),
    Loose(PathBuf),
    Packed(Arc<VerifiedPackFile>, LookupHit),
    None,
}

/// Reads an object from in-memory staging, loose staging, in-progress direct
/// packfile, or `store`.
pub(in crate::fs) fn read_staged_or_store_lookup(
    store: &FsStore,
    id: &ObjectId,
    lookup: StagedLookup,
    snapshot: Option<&PackReadSnapshot<'_>>,
) -> Result<Vec<u8>, KernelError> {
    let read_store = || match snapshot {
        Some(snap) => store.get_with_snapshot(id, snap),
        None => store.get(id),
    };
    match lookup {
        StagedLookup::InMemory(bytes) => Ok(bytes.to_vec()),
        StagedLookup::Loose(temp) => {
            #[cfg(debug_assertions)]
            batch_get_hook::run();
            let bytes = match read_object(&temp) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return read_store(),
                Err(e) => return Err(e.into()),
            };
            let canonical = loose::decode_loose_bytes(id, bytes)?;
            verified(id, canonical)
        }
        StagedLookup::Packed(pack, hit) => pack::read_pack_entry_from_file(&pack, id, hit, None),
        StagedLookup::None => read_store(),
    }
}

/// Resolves a single `StagedLookup` under `state` (flushing the pack writer if needed).
pub(in crate::fs) fn lookup_in_state(
    state: &mut BatchState,
    id: &ObjectId,
) -> Result<StagedLookup, KernelError> {
    if let Some(bytes) = state.lookup_in_memory(id) {
        return Ok(StagedLookup::InMemory(bytes));
    }
    if let Some(temp) = state.staged_paths.get(id) {
        return Ok(StagedLookup::Loose(temp.clone()));
    }
    if let Some(pw) = state.pack_writer.as_mut()
        && let Some((pack, hit)) = pw.read_handle_for(id)?
    {
        return Ok(StagedLookup::Packed(pack, hit));
    }
    Ok(StagedLookup::None)
}
