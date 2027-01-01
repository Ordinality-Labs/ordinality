//! Borrowed object-lookup resolution helpers for protected v2 witness evidence.

use std::collections::BTreeMap;

use crate::change_proof::ObjectLookup;
use pqvcs_wire::digest::sha384;

use super::{ProtectedEvidenceError, WitnessEvidenceDescriptor, MAX_EVIDENCE_OBJECT_BYTES};

impl WitnessEvidenceDescriptor {
    /// Resolves exact evidence bytes as borrowed slices from inline entries and
    /// a borrowed content-addressed object lookup without cloning payloads.
    pub fn resolve_with_lookup<'a>(
        &'a self,
        objects: &'a dyn ObjectLookup,
    ) -> Result<BTreeMap<(u64, u64), &'a [u8]>, ProtectedEvidenceError> {
        let mut resolved = BTreeMap::new();
        for entry in &self.entries {
            let bytes = if entry.inline.is_empty() {
                let object = objects
                    .get_object(entry.content_id.as_slice())
                    .ok_or(ProtectedEvidenceError::MissingObject)?;
                if object.len() > MAX_EVIDENCE_OBJECT_BYTES || sha384(object) != entry.content_id {
                    return Err(ProtectedEvidenceError::ObjectDigestMismatch);
                }
                object
            } else {
                if sha384(&entry.inline) != entry.content_id {
                    return Err(ProtectedEvidenceError::ObjectDigestMismatch);
                }
                entry.inline.as_slice()
            };
            resolved.insert((entry.kind.as_u64(), entry.index), bytes);
        }
        Ok(resolved)
    }
}

pub(super) fn slices_eq(owned: &[Vec<u8>], borrowed: &[&[u8]]) -> bool {
    owned.len() == borrowed.len()
        && owned
            .iter()
            .zip(borrowed.iter())
            .all(|(left, right)| left.as_slice() == *right)
}
