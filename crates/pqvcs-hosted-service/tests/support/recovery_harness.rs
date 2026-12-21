use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
use pqvcs_hosted_store::recovery::{
    recovery_genesis, CustodyReceipt, IndependentRecoveryCustodian, ReadyRestore, RecoveryError,
    RecoveryJournalHead, RecoveryKeyCustody, RecoveryManifestAuthenticator, RecoveryStore,
    RestoreAccessControl, SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry,
    SealedSnapshot, SignedSafetyFloors, WrappedRecoveryKey,
};
use pqvcs_server_core::change_proof::sha384;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_incident::{
    ChecklistItemStatus, EvidenceState, ForwardRecoveryFacts, IncidentRole, RecoveryApproval,
    RecoveryChecklistItem, RecoveryChecklistStep, RolloutControlFacts,
};

#[allow(dead_code)]
pub(crate) struct TestKeys {
    pub(crate) active: RefCell<u64>,
    pub(crate) revoked: RefCell<Vec<u64>>,
    pub(crate) keys: HashMap<u64, [u8; 32]>,
}

#[allow(dead_code)]
impl TestKeys {
    pub(crate) fn new() -> Self {
        Self {
            active: RefCell::new(1),
            revoked: RefCell::new(Vec::new()),
            keys: HashMap::from([(1, [7; 32])]),
        }
    }

    pub(crate) fn available_for(&self, version: u64) -> Option<&[u8; 32]> {
        if self.revoked.borrow().contains(&version) {
            None
        } else {
            self.keys.get(&version)
        }
    }
}

impl RecoveryKeyCustody for TestKeys {
    fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
        Ok(*self.active.borrow())
    }

    fn key_available(&self, _scope: &[u8; 48], version: u64) -> bool {
        self.available_for(version).is_some()
    }

    fn encrypt(
        &self,
        _scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        let key_bytes = self
            .available_for(version)
            .ok_or(RecoveryError::KeyUnavailable)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut in_out = plaintext.to_vec();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut out = nonce.as_ref().to_vec();
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn decrypt(
        &self,
        _scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
            return Err(RecoveryError::Malformed("aead ciphertext"));
        }
        let key_bytes = self
            .available_for(version)
            .ok_or(RecoveryError::KeyUnavailable)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let nonce = Nonce::try_assume_unique_for_key(&ciphertext[..12])
            .map_err(|_| RecoveryError::Malformed("aead nonce"))?;
        let mut in_out = ciphertext[12..].to_vec();
        let opened = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::KeyUnavailable)?;
        Ok(opened.to_vec())
    }

    fn rotate_key(
        &self,
        scope: &[u8; 48],
        previous_version: u64,
        next_version: u64,
    ) -> Result<WrappedRecoveryKey, RecoveryError> {
        if previous_version != *self.active.borrow()
            || next_version != previous_version + 1
            || !self.key_available(scope, previous_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        *self.active.borrow_mut() = next_version;
        Ok(WrappedRecoveryKey {
            scope: *scope,
            previous_version,
            version: next_version,
            wrapped_key: sha384(b"wrapped").to_vec(),
            custody_receipt: b"custody-receipt".to_vec(),
        })
    }
}

#[allow(dead_code)]
pub(crate) struct TestManifestAuth;

impl RecoveryManifestAuthenticator for TestManifestAuth {
    fn sign(&self, scope: &[u8; 48], manifest: &[u8]) -> Result<Vec<u8>, RecoveryError> {
        let mut bytes = b"manifest-auth".to_vec();
        bytes.extend_from_slice(scope);
        bytes.extend_from_slice(manifest);
        Ok(sha384(&bytes).to_vec())
    }

    fn verify(&self, scope: &[u8; 48], manifest: &[u8], signature: &[u8]) -> bool {
        self.sign(scope, manifest)
            .map(|expected| expected == signature)
            .unwrap_or(false)
    }
}

#[allow(dead_code)]
pub(crate) struct TestFloorAuth;

impl SafetyFloorAuthenticator for TestFloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        let mut bytes = b"floor-auth".to_vec();
        bytes.extend_from_slice(signing_bytes);
        sha384(&bytes).as_slice() == signature
    }
}

#[allow(dead_code)]
pub(crate) fn sign_floors(scope: [u8; 48], floors: SafetyFloors) -> SignedSafetyFloors {
    let mut statement = SignedSafetyFloors {
        scope,
        floors,
        signature: Vec::new(),
    };
    let mut bytes = b"floor-auth".to_vec();
    bytes.extend_from_slice(&statement.signing_bytes());
    statement.signature = sha384(&bytes).to_vec();
    statement
}

#[allow(dead_code)]
#[derive(Default)]
pub(crate) struct MemoryCustodian {
    pub(crate) snapshots: RefCell<HashMap<[u8; 48], SealedSnapshot>>,
    pub(crate) entries: RefCell<BTreeMap<u64, SealedJournalEntry>>,
    pub(crate) head: RefCell<Option<RecoveryJournalHead>>,
    pub(crate) floors: RefCell<Option<SignedSafetyFloors>>,
}

#[allow(dead_code)]
impl MemoryCustodian {
    pub(crate) fn set_floors(&self, floors: SignedSafetyFloors) {
        *self.floors.borrow_mut() = Some(floors);
    }

    pub(crate) fn corrupt_snapshot(&self, snapshot_id: &[u8; 48]) {
        let mut snapshots = self.snapshots.borrow_mut();
        let snapshot = snapshots.get_mut(snapshot_id).unwrap();
        snapshot.ciphertext[0] ^= 1;
    }
}

impl IndependentRecoveryCustodian for MemoryCustodian {
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError> {
        self.snapshots
            .borrow_mut()
            .insert(snapshot.manifest.id(), snapshot.clone());
        CustodyReceipt::new(b"snapshot-custody".to_vec())
    }

    fn read_snapshot(
        &self,
        _scope: &[u8; 48],
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError> {
        Ok(self.snapshots.borrow().get(snapshot_id).cloned())
    }

    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError> {
        let current = (*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(&entry.scope),
        });
        if entry.sequence != current.sequence + 1 || entry.previous_hash != current.hash {
            return Err(RecoveryError::JournalConflict {
                sequence: entry.sequence,
            });
        }
        self.entries
            .borrow_mut()
            .insert(entry.sequence, entry.clone());
        *self.head.borrow_mut() = Some(RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        });
        CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes())
    }

    fn read_journal(
        &self,
        _scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError> {
        Ok(self
            .entries
            .borrow()
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError> {
        Ok((*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(scope),
        }))
    }

    fn safety_floors(&self, _scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError> {
        self.floors
            .borrow()
            .clone()
            .ok_or(RecoveryError::CustodyUnavailable)
    }
}

#[allow(dead_code)]
pub(crate) struct RestoreRow {
    pub(crate) snapshot_id: [u8; 48],
    pub(crate) fence: u64,
    pub(crate) status: u8,
    pub(crate) sequence: Option<u64>,
    pub(crate) key_version: Option<u64>,
    pub(crate) evidence: Option<[u8; 48]>,
}

#[allow(dead_code)]
pub(crate) struct MemoryRecoveryStore {
    pub(crate) scope: [u8; 48],
    pub(crate) head: RecoveryJournalHead,
    pub(crate) entries: BTreeMap<u64, SealedJournalEntry>,
    pub(crate) snapshots: HashMap<[u8; 48], SealedSnapshot>,
    pub(crate) restores: HashMap<Vec<u8>, RestoreRow>,
    pub(crate) next_fence: u64,
    pub(crate) writer_fence: u64,
}

#[allow(dead_code)]
impl MemoryRecoveryStore {
    pub(crate) fn new(scope: [u8; 48]) -> Self {
        Self {
            scope,
            head: RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(&scope),
            },
            entries: BTreeMap::new(),
            snapshots: HashMap::new(),
            restores: HashMap::new(),
            next_fence: 100,
            writer_fence: 100,
        }
    }

    pub(crate) fn write_with_fence(&mut self, fence: u64) -> Result<(), StorageFailure> {
        if fence != self.writer_fence {
            return Err(StorageFailure::FenceMismatch {
                expected: self.writer_fence,
                actual: fence,
            });
        }
        Ok(())
    }

    pub(crate) fn corrupt_snapshot(&mut self, snapshot_id: &[u8; 48]) {
        let snapshot = self.snapshots.get_mut(snapshot_id).unwrap();
        snapshot.ciphertext[0] ^= 1;
    }
}

impl RecoveryStore for MemoryRecoveryStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        Ok(self.head)
    }

    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        _receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        if entry.scope != self.scope {
            return Err(StorageFailure::PermissionDenied);
        }
        if entry.sequence != self.head.sequence + 1 || entry.previous_hash != self.head.hash {
            return Err(StorageFailure::GenerationMismatch {
                expected: self.head.sequence + 1,
                actual: entry.sequence,
            });
        }
        self.entries.insert(entry.sequence, entry.clone());
        self.head = RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        };
        Ok(self.head)
    }

    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        _receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        if snapshot.manifest.scope != self.scope
            || snapshot.manifest.sequence != self.head.sequence
            || snapshot.manifest.journal_head != self.head.hash
        {
            return Err(StorageFailure::Corrupted);
        }
        let id = snapshot.manifest.id();
        self.snapshots.insert(id, snapshot.clone());
        Ok(id)
    }

    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        Ok(self.snapshots.get(snapshot_id).cloned())
    }

    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        Ok(self
            .entries
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        if key.scope == self.scope {
            Ok(())
        } else {
            Err(StorageFailure::PermissionDenied)
        }
    }

    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        if let Some(row) = self.restores.get(restore_id) {
            if row.snapshot_id == *snapshot_id {
                return Ok(row.fence);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        self.next_fence += 1;
        self.writer_fence = self.next_fence;
        self.restores.insert(
            restore_id.to_vec(),
            RestoreRow {
                snapshot_id: *snapshot_id,
                fence: self.next_fence,
                status: 0,
                sequence: None,
                key_version: None,
                evidence: None,
            },
        );
        Ok(self.next_fence)
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        let row = self
            .restores
            .get_mut(ready.restore_id())
            .ok_or(StorageFailure::NotFound)?;
        if row.snapshot_id != *ready.snapshot_id() {
            return Err(StorageFailure::AlreadyExists);
        }
        if row.status == 1 {
            return Ok(());
        }
        if row.fence != ready.fence() || self.writer_fence != ready.fence() {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence(),
                actual: self.writer_fence,
            });
        }
        row.status = 1;
        row.sequence = Some(ready.sequence());
        row.key_version = Some(ready.key_version());
        row.evidence = Some(*ready.evidence_digest());
        Ok(())
    }
}

#[allow(dead_code)]
pub(crate) struct AllowAccess;

impl RestoreAccessControl for AllowAccess {
    fn restore_allowed(&self, _scope: &[u8; 48], _restore_id: &[u8]) -> bool {
        true
    }
}

#[allow(dead_code)]
pub(crate) fn rollout_facts(base_byte: u8) -> RolloutControlFacts {
    RolloutControlFacts {
        readers_first: EvidenceState::Present,
        negotiated_capabilities: EvidenceState::Present,
        schema_floor: EvidenceState::Present,
        verified_backup: EvidenceState::Present,
        backup_digest: [base_byte; 48],
        shadow_reads: EvidenceState::Present,
        synthetic_canary: EvidenceState::Present,
        canary_evidence_digest: [base_byte + 1; 48],
        control_comparison: EvidenceState::Present,
        exit_rehearsal: EvidenceState::Present,
        exit_rehearsal_digest: [base_byte + 2; 48],
        qualification_window: EvidenceState::Present,
        target_met: EvidenceState::Present,
        integrity_failure: false,
        active_alert: None,
    }
}

#[allow(dead_code)]
pub(crate) fn forward_facts(base_byte: u8) -> ForwardRecoveryFacts {
    ForwardRecoveryFacts {
        legacy_writers_fenced: true,
        compatible_reader_writer: true,
        data_and_fences_retained: true,
        new_authorized_pin_digest: [base_byte; 48],
        writer_fence_digest: [base_byte + 1; 48],
    }
}

#[allow(dead_code)]
pub(crate) fn checklist(base_byte: u8) -> Vec<RecoveryChecklistItem> {
    RecoveryChecklistStep::all()
        .iter()
        .enumerate()
        .map(|(index, step)| RecoveryChecklistItem {
            step: *step,
            status: ChecklistItemStatus::Complete,
            completed_ms: 1_000 + index as u64,
            evidence_digest: [base_byte + index as u8; 48],
        })
        .collect()
}

#[allow(dead_code)]
pub(crate) fn approval(
    role: IncidentRole,
    seed: u8,
    incident_digest: [u8; 48],
    scope_digest: [u8; 48],
    recovery_plan_digest: [u8; 48],
    approval_digest_byte: u8,
) -> RecoveryApproval {
    RecoveryApproval {
        incident_digest,
        scope_digest,
        recovery_plan_digest,
        actor_alias: [seed; 16],
        role,
        approval_digest: [approval_digest_byte; 48],
        not_before_ms: 500,
        approved_at_ms: 1_000,
        expires_at_ms: 10_000,
        revoked: false,
    }
}
