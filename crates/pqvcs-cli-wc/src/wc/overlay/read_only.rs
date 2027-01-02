//! Immutable, lock-free `Sync` read-only view over a [`DetachedOverlay`] and
//! a `Sync` backing [`ObjectStore`].

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{verified, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

use super::{DetachedOverlay, ReadOnlyOverlayStore, SpillDir, StagedObject};

pub(super) fn read_staged_entry(
    spill_dir: Option<&SpillDir>,
    id: &ObjectId,
    staged: &StagedObject,
) -> Result<Vec<u8>, KernelError> {
    match staged {
        StagedObject::InMemory(prepared) => Ok(prepared.as_bytes().to_vec()),
        StagedObject::Spilled { seq, .. } => {
            let Some(dir) = spill_dir else {
                return Err(KernelError::NotFound(id.clone()));
            };
            let bytes = fs::read(dir.object_path(*seq)).map_err(KernelError::Io)?;
            verified(id, bytes)
        }
    }
}

impl<S: ObjectStore + Sync> ReadOnlyOverlayStore<S> {
    /// Wraps a frozen [`DetachedOverlay`] and a `Sync` backing store in a
    /// lock-free read-only overlay view.
    pub(crate) fn new(overlay: DetachedOverlay, backing: S) -> Self {
        Self { overlay, backing }
    }

    fn get_batch_inner(
        &self,
        ids: &[&ObjectId],
        total_bytes: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }

        enum Slot {
            Hit(Vec<u8>),
            Miss(usize),
        }

        let mut slots: Vec<Slot> = Vec::with_capacity(ids.len());
        let mut misses: Vec<&ObjectId> = Vec::new();
        let mut miss_index: HashMap<&ObjectId, usize> = HashMap::new();
        let mut miss_uses: Vec<usize> = Vec::new();

        for &id in ids {
            if let Some(staged) = self.overlay.written.get(id) {
                slots.push(Slot::Hit(read_staged_entry(
                    self.overlay.spill_dir.as_ref(),
                    id,
                    staged,
                )?));
            } else if let Some(&idx) = miss_index.get(id) {
                if let Some(count) = miss_uses.get_mut(idx) {
                    *count = count.saturating_add(1);
                }
                slots.push(Slot::Miss(idx));
            } else {
                let idx = misses.len();
                miss_index.insert(id, idx);
                misses.push(id);
                miss_uses.push(1);
                slots.push(Slot::Miss(idx));
            }
        }

        let mut fetched: Vec<Option<Vec<u8>>> = if misses.is_empty() {
            Vec::new()
        } else {
            let fetched = match total_bytes {
                Some(bytes) => self.backing.get_batch_with_bytes(&misses, bytes)?,
                None => self.backing.get_batch(&misses)?,
            };
            if fetched.len() != misses.len() {
                return Err(KernelError::Io(io::Error::other(
                    "backing store get_batch returned mismatched payload count",
                )));
            }
            fetched.into_iter().map(Some).collect()
        };

        let mut out = Vec::with_capacity(ids.len());
        for slot in slots {
            match slot {
                Slot::Hit(bytes) => out.push(bytes),
                Slot::Miss(idx) => {
                    let remaining = miss_uses.get_mut(idx).ok_or_else(|| {
                        KernelError::Io(io::Error::other("missing batch miss count"))
                    })?;
                    let entry = fetched.get_mut(idx).ok_or_else(|| {
                        KernelError::Io(io::Error::other("missing batch payload"))
                    })?;
                    let bytes = if *remaining <= 1 {
                        *remaining = 0;
                        entry.take()
                    } else {
                        *remaining = remaining.saturating_sub(1);
                        entry.clone()
                    }
                    .ok_or_else(|| KernelError::Io(io::Error::other("missing batch payload")))?;
                    out.push(bytes);
                }
            }
        }
        Ok(out)
    }
}

impl<S> fmt::Debug for ReadOnlyOverlayStore<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOnlyOverlayStore")
            .field("written", &self.overlay.written.len())
            .field("spilled", &self.overlay.spill_dir.is_some())
            .finish_non_exhaustive()
    }
}

fn read_only_write_err() -> KernelError {
    KernelError::InvalidParams("read-only overlay store does not accept writes")
}

impl<S: ObjectStore + Sync> ObjectStore for ReadOnlyOverlayStore<S> {
    fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
        Err(read_only_write_err())
    }

    fn put_batch(&self, _encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        Err(read_only_write_err())
    }

    fn put_prepared_batch(
        &self,
        _objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        Err(read_only_write_err())
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if let Some(staged) = self.overlay.written.get(id) {
            return read_staged_entry(self.overlay.spill_dir.as_ref(), id, staged);
        }
        self.backing.get(id)
    }

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        if let Some(staged) = self.overlay.written.get(id) {
            return match staged {
                StagedObject::InMemory(prepared) => Ok(prepared
                    .as_bytes()
                    .starts_with(prefix)
                    .then(|| prepared.as_bytes().to_vec())),
                StagedObject::Spilled { .. } => {
                    let bytes = read_staged_entry(self.overlay.spill_dir.as_ref(), id, staged)?;
                    Ok(bytes.starts_with(prefix).then_some(bytes))
                }
            };
        }
        self.backing
            .get_if_prefix(id, prefix, max_uncompressed_len_hint)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.get_batch_inner(ids, None)
    }

    fn get_batch_with_bytes(
        &self,
        ids: &[&ObjectId],
        total_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        self.get_batch_inner(ids, Some(total_bytes))
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.overlay.written.contains_key(id) {
            return Ok(true);
        }
        self.backing.contains(id)
    }

    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.contains(single)?]),
            _ => {}
        }
        let mut misses: Vec<&ObjectId> = Vec::new();
        let mut miss_index: HashMap<&ObjectId, usize> = HashMap::new();
        let mut slots: Vec<Option<usize>> = Vec::with_capacity(ids.len());
        for &id in ids {
            if self.overlay.written.contains_key(id) {
                slots.push(None);
            } else if let Some(&idx) = miss_index.get(id) {
                slots.push(Some(idx));
            } else {
                let idx = misses.len();
                miss_index.insert(id, idx);
                misses.push(id);
                slots.push(Some(idx));
            }
        }
        let backed = if misses.is_empty() {
            Vec::new()
        } else {
            let present = self.backing.contains_batch(&misses)?;
            if present.len() != misses.len() {
                return Err(KernelError::Io(io::Error::other(
                    "backing store contains_batch returned mismatched result count",
                )));
            }
            present
        };
        let mut out = Vec::with_capacity(ids.len());
        for slot in slots {
            match slot {
                None => out.push(true),
                Some(idx) => {
                    let present = backed.get(idx).copied().ok_or_else(|| {
                        KernelError::Io(io::Error::other("missing contains_batch result"))
                    })?;
                    out.push(present);
                }
            }
        }
        Ok(out)
    }
}
