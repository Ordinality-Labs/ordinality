//! Borrowed content-addressed object lookup for proof evaluation and witness replay.

use std::collections::BTreeMap;

/// Read-only content-addressed object lookup returning borrowed payload slices.
///
/// Implementations supply exact object bytes keyed by their SHA-384 object ID
/// without requiring callers to clone payloads into an owned
/// `BTreeMap<Vec<u8>, Vec<u8>>`.
pub trait ObjectLookup {
    /// Returns the exact payload bytes for `object_id`, if present.
    fn get_object(&self, object_id: &[u8]) -> Option<&[u8]>;

    /// Returns whether `object_id` is present in this lookup.
    fn contains_object(&self, object_id: &[u8]) -> bool {
        self.get_object(object_id).is_some()
    }
}

impl ObjectLookup for BTreeMap<Vec<u8>, Vec<u8>> {
    fn get_object(&self, object_id: &[u8]) -> Option<&[u8]> {
        self.get(object_id).map(Vec::as_slice)
    }

    fn contains_object(&self, object_id: &[u8]) -> bool {
        self.contains_key(object_id)
    }
}

impl ObjectLookup for BTreeMap<[u8; 48], &[u8]> {
    fn get_object(&self, object_id: &[u8]) -> Option<&[u8]> {
        let key: [u8; 48] = object_id.try_into().ok()?;
        self.get(&key).copied()
    }

    fn contains_object(&self, object_id: &[u8]) -> bool {
        let Ok(key): Result<[u8; 48], _> = object_id.try_into() else {
            return false;
        };
        self.contains_key(&key)
    }
}

impl ObjectLookup for BTreeMap<&[u8], &[u8]> {
    fn get_object(&self, object_id: &[u8]) -> Option<&[u8]> {
        self.get(object_id).copied()
    }

    fn contains_object(&self, object_id: &[u8]) -> bool {
        self.contains_key(object_id)
    }
}

impl<T: ObjectLookup + ?Sized> ObjectLookup for &T {
    fn get_object(&self, object_id: &[u8]) -> Option<&[u8]> {
        (**self).get_object(object_id)
    }

    fn contains_object(&self, object_id: &[u8]) -> bool {
        (**self).contains_object(object_id)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct EmptyObjectLookup;

impl ObjectLookup for EmptyObjectLookup {
    fn get_object(&self, _object_id: &[u8]) -> Option<&[u8]> {
        None
    }

    fn contains_object(&self, _object_id: &[u8]) -> bool {
        false
    }
}
