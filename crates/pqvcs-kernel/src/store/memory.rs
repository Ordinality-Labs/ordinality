//! In-memory object store.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::fmt;
use std::sync::{PoisonError, RwLock};

use super::{
    try_map_parallel_with_bytes, verified, verify_bytes, ObjectStore, PreparedObject,
    PARALLEL_MIN_BYTES,
};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;

/// An object store held in memory. IDs are computed with the store's hash algorithm.
pub struct MemoryStore {
    alg: HashAlgorithm,
    objects: RwLock<HashMap<ObjectId, Vec<u8>>>,
}

impl MemoryStore {
    /// An empty store that names objects with `alg`.
    pub fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            objects: RwLock::new(HashMap::new()),
        }
    }

    /// The hash algorithm used for new Object_IDs.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .objects
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("MemoryStore")
            .field("alg", &self.alg)
            .field("objects", &count)
            .finish()
    }
}

// The map is only ever inserted into, and every insert is a whole entry, so a
// panic in another thread can't leave it half-written. A poisoned lock is
// therefore still consistent and is used as is.
impl ObjectStore for MemoryStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.alg, encoded);
        self.objects
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.clone())
            .or_insert_with(|| encoded.to_vec());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let bytes = self
            .objects
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
            .ok_or_else(|| KernelError::NotFound(id.clone()))?;
        verified(id, bytes)
    }

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        _max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let maybe_bytes = {
            let guard = self.objects.read().unwrap_or_else(PoisonError::into_inner);
            let Some(bytes) = guard.get(id) else {
                return Err(KernelError::NotFound(id.clone()));
            };
            bytes.starts_with(prefix).then(|| bytes.clone())
        };
        match maybe_bytes {
            Some(bytes) => verified(id, bytes).map(Some),
            None => Ok(None),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self
            .objects
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(id))
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        match encoded {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.put(single)?]),
            _ => {}
        }
        let total_bytes = encoded
            .iter()
            .fold(0usize, |acc, bytes| acc.saturating_add(bytes.len()));
        let ids = try_map_parallel_with_bytes(encoded, total_bytes, |bytes| {
            check_object(bytes)?;
            Ok(ObjectId::of_encoded(self.alg, bytes))
        })?;
        let mut objects = self.objects.write().unwrap_or_else(PoisonError::into_inner);
        for (id, bytes) in ids.iter().zip(encoded.iter()) {
            objects
                .entry(id.clone())
                .or_insert_with(|| (*bytes).to_vec());
        }
        Ok(ids)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        let (ids, _reclaimed) = self.put_prepared_batch_reclaim(objects)?;
        Ok(ids)
    }

    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        if objects.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        for obj in &objects {
            if obj.id().alg() != self.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
        }
        let mut ids = Vec::with_capacity(objects.len());
        let mut reclaimed = Vec::new();
        let mut store = self.objects.write().unwrap_or_else(PoisonError::into_inner);
        for obj in objects {
            let (id, mut bytes) = obj.into_parts();
            match store.entry(id.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(bytes);
                }
                Entry::Occupied(_) => {
                    bytes.clear();
                    reclaimed.push(bytes);
                }
            }
            ids.push(id);
        }
        Ok((ids, reclaimed))
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }
        let mut total_bytes: usize = 0;
        let raw_bytes = {
            let objects = self.objects.read().unwrap_or_else(PoisonError::into_inner);
            let mut entries = Vec::with_capacity(ids.len());
            for id in ids {
                let bytes = objects
                    .get(*id)
                    .cloned()
                    .ok_or_else(|| KernelError::NotFound((*id).clone()))?;
                total_bytes = total_bytes.saturating_add(bytes.len());
                entries.push(bytes);
            }
            entries
        };
        if total_bytes < PARALLEL_MIN_BYTES {
            for (id, bytes) in ids.iter().zip(raw_bytes.iter()) {
                verify_bytes(id, bytes)?;
            }
        } else {
            let pairs: Vec<(&ObjectId, &[u8])> = ids
                .iter()
                .copied()
                .zip(raw_bytes.iter().map(Vec::as_slice))
                .collect();
            try_map_parallel_with_bytes(&pairs, total_bytes, |(id, bytes)| {
                verify_bytes(id, bytes)
            })?;
        }
        Ok(raw_bytes)
    }
}
