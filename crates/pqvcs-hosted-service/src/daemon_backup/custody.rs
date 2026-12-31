use std::fmt;
use std::sync::Arc;

use aws_lc_rs::hmac;
use pqvcs_hosted_net::{
    HostedRequest, HostedScope as WireScope, PeerRole, ServiceHandler, TransportError,
};
use pqvcs_hosted_store::custody::{
    CoverageArtifact, CoverageCustodian, CoverageReceiptVerifier, CoverageStatement,
};
use pqvcs_hosted_store::recovery::{
    recovery_genesis, CustodyReceipt, IndependentRecoveryCustodian, RecoveryError,
    RecoveryJournalHead, SafetyFloors, SealedJournalEntry, SealedSnapshot, SignedSafetyFloors,
};
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_wire::sha384;

use crate::ingress::canonical_scope_digest;

use super::{
    encode_bytes_field, encode_key_field, encode_request, encode_u64_field, rejected,
    BackupCustodyDaemon, BackupCustodyService, ACTION_APPEND_JOURNAL, ACTION_JOURNAL_HEAD,
    ACTION_PUT_SNAPSHOT, ACTION_READ_FLOORS, ACTION_READ_JOURNAL, BACKUP_RESPONSE_TAG,
};

const SIGNED_FLOORS_TAG: &[u8] = b"pqvcs/m8/backup-signed-floors/v1\0";

/// Encodes a [`SignedSafetyFloors`] payload for `ACTION_PUT_FLOORS`.
pub fn encode_signed_safety_floors(signed: &SignedSafetyFloors) -> Vec<u8> {
    let mut out = Vec::from(SIGNED_FLOORS_TAG);
    let _ = put_b(&mut out, &signed.scope);
    for floor in [
        signed.floors.policy,
        signed.floors.roster,
        signed.floors.publication,
        signed.floors.writer_fence,
        signed.floors.deletion,
        signed.floors.revocation,
        signed.floors.cancellation,
    ] {
        put_u64(&mut out, floor.revision);
        let _ = put_b(&mut out, &floor.digest);
    }
    let _ = put_b(&mut out, &signed.signature);
    out
}

fn decode_signed_safety_floors(bytes: &[u8]) -> Result<SignedSafetyFloors, RecoveryError> {
    use pqvcs_hosted_store::recovery::SafetyFloor;
    let mut reader = Reader::new(bytes);
    reader
        .tag(SIGNED_FLOORS_TAG)
        .map_err(|_| RecoveryError::Malformed("signed floors tag"))?;
    let scope = reader
        .k()
        .map_err(|_| RecoveryError::Malformed("signed floors scope"))?;
    let mut rf = || -> Result<SafetyFloor, RecoveryError> {
        Ok(SafetyFloor {
            revision: reader
                .u64()
                .map_err(|_| RecoveryError::Malformed("signed floor revision"))?,
            digest: reader
                .k()
                .map_err(|_| RecoveryError::Malformed("signed floor digest"))?,
        })
    };
    let floors = SafetyFloors {
        policy: rf()?,
        roster: rf()?,
        publication: rf()?,
        writer_fence: rf()?,
        deletion: rf()?,
        revocation: rf()?,
        cancellation: rf()?,
    };
    let signature = reader
        .b()
        .map_err(|_| RecoveryError::Malformed("signed floors signature"))?
        .bytes
        .to_vec();
    if reader.pos() != bytes.len() {
        return Err(RecoveryError::Malformed("signed floors trailing"));
    }
    Ok(SignedSafetyFloors {
        scope,
        floors,
        signature,
    })
}

/// Verifies HMAC-SHA384 coverage receipts emitted by [`BackupCustodyDaemon`].
pub struct BackupCustodyReceiptVerifier {
    receipt_key: hmac::Key,
}

impl fmt::Debug for BackupCustodyReceiptVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupCustodyReceiptVerifier")
            .finish_non_exhaustive()
    }
}

impl BackupCustodyReceiptVerifier {
    /// Creates a verifier pinned to the backup custodian's receipt secret.
    pub fn new(receipt_secret: &[u8]) -> Result<Self, TransportError> {
        if receipt_secret.len() < 32 || receipt_secret.len() > 256 {
            return Err(rejected("ERR_M8_BACKUP_RECEIPT_KEY"));
        }
        Ok(Self {
            receipt_key: hmac::Key::new(hmac::HMAC_SHA384, receipt_secret),
        })
    }
}

impl CoverageReceiptVerifier for BackupCustodyReceiptVerifier {
    fn verify_coverage_receipt(&self, statement: &[u8], receipt: &[u8]) -> bool {
        if receipt.len() != 48 {
            return false;
        }
        let preimage = BackupCustodyDaemon::receipt_preimage(ACTION_APPEND_JOURNAL, statement);
        hmac::verify(&self.receipt_key, &preimage, receipt).is_ok()
    }
}

/// Minimal production [`CoverageCustodian`] adapter over the existing
/// [`BackupCustodyService`] journal, snapshot and safety-floor APIs.
#[derive(Clone)]
pub struct BackupCustodyCoverageCustodian {
    service: Arc<BackupCustodyService>,
    wire_scope: WireScope,
    actor: String,
}

impl fmt::Debug for BackupCustodyCoverageCustodian {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupCustodyCoverageCustodian")
            .field("wire_scope", &self.wire_scope)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

impl BackupCustodyCoverageCustodian {
    /// Wraps an existing [`BackupCustodyService`] for the given wire scope.
    pub fn new(service: Arc<BackupCustodyService>, wire_scope: WireScope, actor: String) -> Self {
        Self {
            service,
            wire_scope,
            actor,
        }
    }

    fn daemon_scope(&self) -> [u8; 48] {
        canonical_scope_digest(&self.wire_scope)
    }

    fn dispatch_action(
        &self,
        operation: &str,
        expected_action: u64,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, RecoveryError> {
        let mut request_id = Vec::with_capacity(48);
        request_id.extend_from_slice(b"custody-v2-");
        request_id.extend_from_slice(&expected_action.to_be_bytes()[4..]);
        request_id.push(b'-');
        request_id.extend_from_slice(&sha384(&payload)[..32]);
        let request = HostedRequest {
            scope: self.wire_scope.clone(),
            operation: operation.to_owned(),
            request_id,
            expected_revision: 0,
            payload,
        };
        let response = self
            .service
            .handle_authenticated(PeerRole::Client, &self.actor, request)
            .map_err(|_| RecoveryError::CustodyUnavailable)?;
        if !matches!(
            response.outcome.as_str(),
            "host-accepted" | "host-inert-retry"
        ) {
            return Err(RecoveryError::CustodyUnavailable);
        }
        let mut reader = Reader::new(&response.result);
        reader
            .tag(BACKUP_RESPONSE_TAG)
            .map_err(|_| RecoveryError::Malformed("backup response tag"))?;
        let action = reader
            .u64()
            .map_err(|_| RecoveryError::Malformed("backup response action"))?;
        if action != expected_action {
            return Err(RecoveryError::Malformed("backup response action"));
        }
        Ok(response.result[reader.pos()..].to_vec())
    }
}

impl IndependentRecoveryCustodian for BackupCustodyCoverageCustodian {
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError> {
        let id = snapshot.manifest.id();
        let daemon_scope = self.daemon_scope();
        let payload = encode_request(ACTION_PUT_SNAPSHOT, |out| {
            encode_key_field(out, &daemon_scope);
            encode_key_field(out, &id);
            encode_u64_field(out, snapshot.manifest.key_version);
            encode_u64_field(out, snapshot.manifest.sequence);
            encode_bytes_field(out, &snapshot.ciphertext);
        });
        let rest = self.dispatch_action("archive", ACTION_PUT_SNAPSHOT, payload)?;
        let mut reader = Reader::new(&rest);
        let receipt = reader
            .b()
            .map_err(|_| RecoveryError::Malformed("snapshot receipt"))?
            .bytes
            .to_vec();
        CustodyReceipt::new(receipt)
    }

    fn read_snapshot(
        &self,
        _scope: &[u8; 48],
        _snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError> {
        // BackupCustodyDaemon does not expose a read-snapshot action; fail closed.
        Err(RecoveryError::CustodyUnavailable)
    }

    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError> {
        let encoded = entry.canonical_bytes();
        let daemon_previous_hash =
            if entry.sequence == 1 && entry.previous_hash == recovery_genesis(&entry.scope) {
                [0; 48]
            } else {
                entry.previous_hash
            };
        let daemon_scope = self.daemon_scope();
        let payload = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &daemon_scope);
            encode_u64_field(out, entry.sequence);
            encode_key_field(out, &daemon_previous_hash);
            encode_bytes_field(out, &encoded);
        });
        let rest = self.dispatch_action("archive", ACTION_APPEND_JOURNAL, payload)?;
        let mut reader = Reader::new(&rest);
        let receipt = reader
            .b()
            .map_err(|_| RecoveryError::Malformed("journal receipt"))?
            .bytes
            .to_vec();
        CustodyReceipt::new(receipt)
    }

    fn read_journal(
        &self,
        scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError> {
        if first == 0 || last < first {
            return Err(RecoveryError::Malformed("journal range"));
        }
        let daemon_scope = self.daemon_scope();
        let mut entries = Vec::new();
        for sequence in first..=last {
            let payload = encode_request(ACTION_READ_JOURNAL, |out| {
                encode_key_field(out, &daemon_scope);
                encode_u64_field(out, sequence);
            });
            let rest = self.dispatch_action("restore", ACTION_READ_JOURNAL, payload)?;
            let mut reader = Reader::new(&rest);
            let digest = reader
                .k()
                .map_err(|_| RecoveryError::Malformed("journal digest"))?;
            let bytes = reader
                .b()
                .map_err(|_| RecoveryError::Malformed("journal entry bytes"))?
                .bytes;
            if reader.pos() != rest.len() || sha384(bytes) != digest {
                return Err(RecoveryError::Malformed("journal digest"));
            }
            let entry = SealedJournalEntry::decode(bytes)?;
            if entry.scope != *scope || entry.sequence != sequence || entry.entry_hash != digest {
                return Err(RecoveryError::Malformed("journal entry"));
            }
            entries.push(entry);
        }
        Ok(entries)
    }

    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError> {
        let daemon_scope = self.daemon_scope();
        let payload = encode_request(ACTION_JOURNAL_HEAD, |out| {
            encode_key_field(out, &daemon_scope);
        });
        let rest = self.dispatch_action("status", ACTION_JOURNAL_HEAD, payload)?;
        let mut reader = Reader::new(&rest);
        let sequence = reader
            .u64()
            .map_err(|_| RecoveryError::Malformed("journal head sequence"))?;
        let hash = reader
            .k()
            .map_err(|_| RecoveryError::Malformed("journal head digest"))?;
        let count = reader
            .u64()
            .map_err(|_| RecoveryError::Malformed("journal head count"))?;
        if reader.pos() != rest.len() {
            return Err(RecoveryError::Malformed("journal head trailing"));
        }
        if sequence == 0 && hash == [0; 48] && count == 0 {
            return Ok(RecoveryJournalHead {
                sequence,
                hash: recovery_genesis(scope),
            });
        }
        Ok(RecoveryJournalHead { sequence, hash })
    }

    fn safety_floors(&self, scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError> {
        let daemon_scope = self.daemon_scope();
        let payload = encode_request(ACTION_READ_FLOORS, |out| {
            encode_key_field(out, &daemon_scope);
        });
        let rest = self.dispatch_action("status", ACTION_READ_FLOORS, payload)?;
        let mut reader = Reader::new(&rest);
        let record = reader
            .b()
            .map_err(|_| RecoveryError::Malformed("floors record"))?
            .bytes;
        if reader.pos() != rest.len() {
            return Err(RecoveryError::Malformed("floors response trailing"));
        }
        let mut inner = Reader::new(record);
        inner
            .tag(b"pqvcs/m8/backup-floors/v1\0")
            .map_err(|_| RecoveryError::Malformed("floors tag"))?;
        let _revision = inner
            .u64()
            .map_err(|_| RecoveryError::Malformed("floors revision"))?;
        let signed_bytes = inner
            .b()
            .map_err(|_| RecoveryError::Malformed("floors payload"))?
            .bytes;
        if inner.pos() != record.len() {
            return Err(RecoveryError::Malformed("floors record trailing"));
        }
        let signed = decode_signed_safety_floors(signed_bytes)?;
        if signed.scope != *scope {
            return Err(RecoveryError::ScopeMismatch);
        }
        Ok(signed)
    }
}

impl CoverageCustodian for BackupCustodyCoverageCustodian {
    fn attest_coverage(
        &self,
        statement: &CoverageStatement,
    ) -> Result<CustodyReceipt, RecoveryError> {
        if statement.scope == [0; 48] || statement.sequence == 0 {
            return Err(RecoveryError::Malformed("coverage statement"));
        }
        if statement.artifact == CoverageArtifact::JournalEntry {
            let head = self.journal_head(&statement.scope)?;
            if head.sequence != statement.sequence || head.hash != statement.journal_head {
                return Err(RecoveryError::CustodyUnavailable);
            }
        }
        let receipt = self
            .service
            .attest_coverage_statement(&statement.canonical_bytes())
            .map_err(|_| RecoveryError::CustodyUnavailable)?;
        CustodyReceipt::new(receipt.to_vec())
    }
}
