//! Batched materialization helpers for [`super::ClosureBackupStore::restore_backup`].

use std::collections::BTreeSet;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::storage::{CreateExclusiveOutcome, StorageFs, StoragePath};
use pqvcs_server_proofs_core::proof_preimage::PreimageForm;

use super::{invalid_input, ClosureBackupError, ClosureBackupStore, VerifiedBackup};

impl<S: StorageFs> ClosureBackupStore<S> {
    pub(super) fn encode_materialized_items(
        &self,
        bundle: &TypedId,
        verified: &VerifiedBackup,
    ) -> Result<Vec<(StoragePath, Vec<u8>)>, ClosureBackupError> {
        let cap = verified
            .dictionary
            .objects
            .len()
            .saturating_add(verified.receipt_count);
        let mut items = Vec::with_capacity(cap);
        for object in &verified.dictionary.objects {
            let encoded = object
                .encode()
                .map_err(|_| invalid_input("object.encode"))?;
            items.push((self.paths.object_path(bundle, &object.original)?, encoded));
        }
        for item in &verified.dictionary.preimages {
            if item.form == PreimageForm::NonTargetReceipt {
                let encoded = item.encode().map_err(ClosureBackupError::Preimage)?;
                items.push((self.paths.receipt_path(bundle, &item.key())?, encoded));
            }
        }
        Ok(items)
    }

    pub(super) fn materialize_and_verify_items(
        &mut self,
        bundle: &TypedId,
        verified: &VerifiedBackup,
    ) -> Result<(), ClosureBackupError> {
        let materialized = self.encode_materialized_items(bundle, verified)?;
        let outcomes = if materialized.is_empty() {
            Vec::new()
        } else {
            let batch: Vec<_> = materialized
                .iter()
                .map(|(path, bytes)| (path, bytes.as_slice()))
                .collect();
            let outcomes = self
                .storage
                .create_exclusive_batch(&batch)
                .map_err(ClosureBackupError::Storage)?;
            if outcomes.len() != materialized.len() {
                let err = BackendError::new(BackendErrorKind::ProtocolViolation);
                return Err(ClosureBackupError::Storage(StorageFailure::Backend(err)));
            }
            outcomes
        };
        let mut dirs: BTreeSet<_> = materialized.iter().map(|(p, _)| p.parent()).collect();
        dirs.insert(self.paths.object_directory.clone());
        dirs.insert(self.paths.receipt_directory.clone());
        let sync_paths: Vec<_> = dirs.iter().collect();
        self.storage
            .sync_dirs(&sync_paths)
            .map_err(ClosureBackupError::Storage)?;
        for ((path, encoded), outcome) in materialized.iter().zip(outcomes) {
            if outcome == CreateExclusiveOutcome::AlreadyExists {
                self.verify_exact_object(path, encoded)?;
            }
        }
        Ok(())
    }
}
