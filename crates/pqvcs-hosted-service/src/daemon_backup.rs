//! Durable backup-custody daemon implementation.
//!
//! The service stores sealed snapshots, ordered journal segments, safety-floor
//! bytes and independently held scoped key versions as immutable local files.
//! Reads re-check object digests; journal writes enforce contiguous sequence
//! and predecessor linkage. Exact retries return the original durable outcome,
//! while conflicting bytes for the same identity are refused. Objects are
//! opaque ciphertext/metadata to this daemon and are never emitted to logs or
//! telemetry.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::hmac;
use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, ServiceHandler,
    TransportError,
};
use pqvcs_hosted_store::custody::{
    CoverageArtifact, CoverageCustodian, CoverageReceiptVerifier, CoverageStatement,
};
use pqvcs_hosted_store::recovery::{
    recovery_genesis, CustodyReceipt, IndependentRecoveryCustodian, RecoveryError,
    RecoveryJournalHead, SafetyFloors, SealedJournalEntry, SealedSnapshot, SignedSafetyFloors,
};
use pqvcs_server_core::rec_codec::{put_b, put_u64, Reader};
use std::sync::Arc;

use crate::daemon_config::{
    create_private_dir_all, hex_encode, read_bounded, write_immutable, write_private_atomic,
};
use crate::ingress::canonical_scope_digest;

/// Daemon discriminator accepted in `daemon`.
pub const BACKUP_DAEMON_KIND: &str = "backup-custody";
/// Canonical backup-custody request tag.
pub const BACKUP_REQUEST_TAG: &[u8] = b"pqvcs/m8/backup-custody-request/v1\0";
/// Canonical backup-custody response tag.
pub const BACKUP_RESPONSE_TAG: &[u8] = b"pqvcs/m8/backup-custody-response/v1\0";
/// Maximum opaque snapshot bytes carried in one hosted frame.
pub const MAX_SNAPSHOT_BYTES: usize = 768 * 1024;
/// Maximum opaque journal-entry bytes.
pub const MAX_JOURNAL_BYTES: usize = 384 * 1024;
/// Maximum opaque safety-floor bytes.
pub const MAX_FLOOR_BYTES: usize = 64 * 1024;
/// Maximum scoped key bytes.
pub const MAX_KEY_BYTES: usize = 128;
const MAX_READ_BYTES: u64 = 1024 * 1024;
const RETRY_TAG: &[u8] = b"pqvcs/m8/backup-retry/v1\0";
const RETRY_KEY_TAG: &[u8] = b"pqvcs/m8/backup-retry-key/v1\0";
const HEAD_TAG: &[u8] = b"pqvcs/m8/backup-journal-head/v1\0";

pub const ACTION_PUT_KEY: u64 = 1;
pub const ACTION_PUT_SNAPSHOT: u64 = 2;
pub const ACTION_APPEND_JOURNAL: u64 = 3;
pub const ACTION_JOURNAL_HEAD: u64 = 4;
pub const ACTION_READ_JOURNAL: u64 = 5;
pub const ACTION_PUT_FLOORS: u64 = 6;
pub const ACTION_READ_FLOORS: u64 = 7;
pub const ACTION_RESTORE_VERIFY: u64 = 8;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let value = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(value.as_ref());
    out
}
fn malformed(field: &'static str) -> TransportError {
    TransportError::MalformedFrame(field)
}
fn rejected(code: &'static str) -> TransportError {
    TransportError::Rejected(code.to_owned())
}
fn pb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    put_b(out, bytes).map_err(|_| malformed("bytes"))
}
fn rb(reader: &mut Reader<'_>, field: &'static str) -> Result<Vec<u8>, TransportError> {
    Ok(reader.b().map_err(|_| malformed(field))?.bytes.to_vec())
}
fn ru(reader: &mut Reader<'_>, field: &'static str) -> Result<u64, TransportError> {
    reader.u64().map_err(|_| malformed(field))
}
fn rk(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 48], TransportError> {
    reader.k().map_err(|_| malformed(field))
}
fn finish(reader: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if reader.pos() == len {
        Ok(())
    } else {
        Err(malformed("trailing"))
    }
}

fn response_start(action: u64) -> Vec<u8> {
    let mut out = Vec::from(BACKUP_RESPONSE_TAG);
    put_u64(&mut out, action);
    out
}

/// Encodes a backup-custody request for use by the hosted-service adapter or
/// focused integration tests.
pub fn encode_request(action: u64, encode_fields: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::from(BACKUP_REQUEST_TAG);
    put_u64(&mut out, action);
    encode_fields(&mut out);
    out
}

/// Encodes one fixed 48-byte digest field into a request.
pub fn encode_key_field(out: &mut Vec<u8>, digest: &[u8; 48]) {
    let _ = put_b(out, digest);
}
/// Encodes one bounded byte field into a request.
pub fn encode_bytes_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let _ = put_b(out, bytes);
}
/// Encodes one integer field into a request.
pub fn encode_u64_field(out: &mut Vec<u8>, value: u64) {
    put_u64(out, value);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalHead {
    sequence: u64,
    digest: [u8; 48],
    count: u64,
}
impl JournalHead {
    fn encode(self) -> Vec<u8> {
        let mut out = Vec::from(HEAD_TAG);
        put_u64(&mut out, self.sequence);
        let _ = put_b(&mut out, &self.digest);
        put_u64(&mut out, self.count);
        out
    }
    fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut reader = Reader::new(bytes);
        reader.tag(HEAD_TAG).map_err(|_| malformed("head"))?;
        let sequence = ru(&mut reader, "sequence")?;
        let digest = rk(&mut reader, "digest")?;
        let count = ru(&mut reader, "count")?;
        finish(&reader, bytes.len())?;
        Ok(Self {
            sequence,
            digest,
            count,
        })
    }
}

/// File-backed backup custody service state. The outer service serializes it;
/// no wall clock or external service is consulted.
pub struct BackupCustodyDaemon {
    storage_dir: PathBuf,
    receipt_key: hmac::Key,
}

impl fmt::Debug for BackupCustodyDaemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupCustodyDaemon")
            .field("storage_dir", &self.storage_dir)
            .finish_non_exhaustive()
    }
}

impl BackupCustodyDaemon {
    /// Creates/opens the durable custody root.
    pub fn new(storage_dir: PathBuf, receipt_secret: &[u8]) -> Result<Self, TransportError> {
        if receipt_secret.len() < 32 || receipt_secret.len() > 256 {
            return Err(rejected("ERR_M8_BACKUP_RECEIPT_KEY"));
        }
        create_private_dir_all(&storage_dir)
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        Ok(Self {
            storage_dir,
            receipt_key: hmac::Key::new(hmac::HMAC_SHA384, receipt_secret),
        })
    }

    fn scope_hex(scope: &[u8; 48]) -> String {
        hex_encode(scope)
    }
    fn key_path(&self, scope: &[u8; 48], version: u64) -> PathBuf {
        self.storage_dir
            .join("keys")
            .join(Self::scope_hex(scope))
            .join(format!("{version:016x}.key"))
    }
    fn snapshot_path(&self, scope: &[u8; 48], id: &[u8; 48]) -> PathBuf {
        self.storage_dir
            .join("snapshots")
            .join(Self::scope_hex(scope))
            .join(hex_encode(id))
    }
    fn journal_dir(&self, scope: &[u8; 48]) -> PathBuf {
        self.storage_dir
            .join("journal")
            .join(Self::scope_hex(scope))
    }
    fn journal_path(&self, scope: &[u8; 48], sequence: u64) -> PathBuf {
        self.journal_dir(scope)
            .join(format!("{sequence:016x}.entry"))
    }
    fn journal_head_path(&self, scope: &[u8; 48]) -> PathBuf {
        self.journal_dir(scope).join("head")
    }
    fn floors_path(&self, scope: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("floors").join(Self::scope_hex(scope))
    }
    fn retry_key(identity: &str, expected_scope: &[u8; 48], request_id: &[u8]) -> [u8; 48] {
        let mut preimage = Vec::from(RETRY_KEY_TAG);
        let _ = put_b(&mut preimage, identity.as_bytes());
        let _ = put_b(&mut preimage, expected_scope);
        let _ = put_b(&mut preimage, request_id);
        sha384(&preimage)
    }
    fn retry_path(&self, retry_key: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("retries").join(hex_encode(retry_key))
    }

    fn receipt_preimage(action: u64, fields: &[u8]) -> Vec<u8> {
        let mut statement = Vec::from(b"pqvcs/m8/backup-coverage-receipt/v1\0".as_slice());
        put_u64(&mut statement, action);
        let _ = put_b(&mut statement, fields);
        statement
    }

    fn receipt(&self, action: u64, fields: &[u8]) -> [u8; 48] {
        let statement = Self::receipt_preimage(action, fields);
        let tag = hmac::sign(&self.receipt_key, &statement);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Computes an HMAC-SHA384 coverage attestation over a canonical statement.
    pub fn attest_coverage_statement(&self, statement: &[u8]) -> [u8; 48] {
        self.receipt(ACTION_APPEND_JOURNAL, statement)
    }

    fn read_optional_bounded(
        path: &Path,
        maximum: u64,
        err_code: &'static str,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(rejected(err_code)),
            Ok(_) => read_bounded(path, maximum)
                .map(Some)
                .map_err(|_| rejected(err_code)),
        }
    }

    fn read_retry(
        &self,
        retry_key: &[u8; 48],
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let path = self.retry_path(retry_key);
        let Some(bytes) =
            Self::read_optional_bounded(&path, MAX_READ_BYTES, "ERR_M8_BACKUP_RETRY_CORRUPT")?
        else {
            return Ok(None);
        };
        let mut reader = Reader::new(&bytes);
        reader
            .tag(RETRY_TAG)
            .map_err(|_| rejected("ERR_M8_BACKUP_RETRY_CORRUPT"))?;
        let payload_hash = rk(&mut reader, "payloadHash")?;
        let response = rb(&mut reader, "response")?;
        finish(&reader, bytes.len())?;
        if payload_hash != sha384(payload) {
            return Err(rejected("ERR_M8_BACKUP_REQUEST_CONFLICT"));
        }
        Ok(Some(response))
    }
    fn write_retry(
        &self,
        retry_key: &[u8; 48],
        payload: &[u8],
        response: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::from(RETRY_TAG);
        pb(&mut record, &sha384(payload))?;
        pb(&mut record, response)?;
        write_immutable(&self.retry_path(retry_key), &record, true)
            .map_err(|_| rejected("ERR_M8_BACKUP_RETRY_STORE_UNAVAILABLE"))?;
        Ok(())
    }

    fn write_object(
        &self,
        path: &Path,
        bytes: &[u8],
        private: bool,
    ) -> Result<bool, TransportError> {
        let created = write_immutable(path, bytes, private)
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        if created {
            let digest_path = path.with_extension("sha384");
            write_immutable(&digest_path, &sha384(bytes), false)
                .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
            return Ok(true);
        }
        let existing = read_bounded(path, MAX_READ_BYTES)
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        if existing != bytes {
            return Err(rejected("ERR_M8_BACKUP_OBJECT_CONFLICT"));
        }
        Ok(false)
    }

    fn read_object(&self, path: &Path) -> Result<Vec<u8>, TransportError> {
        let bytes = read_bounded(path, MAX_READ_BYTES)
            .map_err(|_| rejected("ERR_M8_BACKUP_OBJECT_ABSENT"))?;
        let digest_path = path.with_extension("sha384");
        let expected = read_bounded(&digest_path, 48)
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        if expected.len() != 48 || sha384(&bytes).as_slice() != expected.as_slice() {
            return Err(rejected("ERR_M8_BACKUP_OBJECT_CORRUPT"));
        }
        Ok(bytes)
    }

    fn read_head(&self, scope: &[u8; 48]) -> Result<Option<JournalHead>, TransportError> {
        let Some(bytes) = Self::read_optional_bounded(
            &self.journal_head_path(scope),
            256,
            "ERR_M8_BACKUP_HEAD_CORRUPT",
        )?
        else {
            return Ok(None);
        };
        JournalHead::decode(&bytes).map(Some)
    }

    fn check_payload_scope(
        payload: &[u8],
        expected_scope: &[u8; 48],
    ) -> Result<(), TransportError> {
        let mut reader = Reader::new(payload);
        if reader.tag(BACKUP_REQUEST_TAG).is_err() {
            return Ok(());
        }
        let Ok(action) = reader.u64() else {
            return Ok(());
        };
        if matches!(
            action,
            ACTION_PUT_KEY
                | ACTION_PUT_SNAPSHOT
                | ACTION_APPEND_JOURNAL
                | ACTION_JOURNAL_HEAD
                | ACTION_READ_JOURNAL
                | ACTION_PUT_FLOORS
                | ACTION_READ_FLOORS
                | ACTION_RESTORE_VERIFY
        ) {
            if let Ok(scope) = reader.k() {
                if scope != *expected_scope {
                    return Err(TransportError::ScopeDenied);
                }
            }
        }
        Ok(())
    }

    fn put_key(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let version = ru(reader, "version")?;
        let key = rb(reader, "key")?;
        if scope == [0; 48] || version == 0 || key.is_empty() || key.len() > MAX_KEY_BYTES {
            return Err(malformed("putKey"));
        }
        let path = self.key_path(&scope, version);
        let duplicate = !self.write_object(&path, &key, true)?;
        let mut fields = Vec::new();
        pb(&mut fields, &scope)?;
        put_u64(&mut fields, version);
        pb(&mut fields, &sha384(&key))?;
        let mut out = response_start(ACTION_PUT_KEY);
        pb(&mut out, &self.receipt(ACTION_PUT_KEY, &fields))?;
        put_u64(&mut out, u64::from(duplicate));
        Ok(out)
    }

    fn put_snapshot(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let id = rk(reader, "snapshot")?;
        let key_version = ru(reader, "keyVersion")?;
        let sequence = ru(reader, "sequence")?;
        let bytes = rb(reader, "snapshotBytes")?;
        if scope == [0; 48]
            || id == [0; 48]
            || key_version == 0
            || bytes.is_empty()
            || bytes.len() > MAX_SNAPSHOT_BYTES
        {
            return Err(malformed("putSnapshot"));
        }
        if read_bounded(&self.key_path(&scope, key_version), MAX_READ_BYTES).is_err() {
            return Err(rejected("ERR_M8_BACKUP_KEY_ABSENT"));
        }
        let duplicate = !self.write_object(&self.snapshot_path(&scope, &id), &bytes, false)?;
        let mut fields = Vec::new();
        pb(&mut fields, &scope)?;
        pb(&mut fields, &id)?;
        put_u64(&mut fields, key_version);
        put_u64(&mut fields, sequence);
        pb(&mut fields, &sha384(&bytes))?;
        let mut out = response_start(ACTION_PUT_SNAPSHOT);
        pb(&mut out, &self.receipt(ACTION_PUT_SNAPSHOT, &fields))?;
        put_u64(&mut out, u64::from(duplicate));
        Ok(out)
    }

    fn append_journal(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let sequence = ru(reader, "sequence")?;
        let prior = rk(reader, "priorDigest")?;
        let bytes = rb(reader, "entry")?;
        if scope == [0; 48] || sequence == 0 || bytes.is_empty() || bytes.len() > MAX_JOURNAL_BYTES
        {
            return Err(malformed("appendJournal"));
        }
        let entry_digest = sha384(&bytes);
        let head = self.read_head(&scope)?;
        if let Some(head) = head {
            if sequence <= head.sequence {
                let existing = self.read_object(&self.journal_path(&scope, sequence))?;
                if existing != bytes {
                    return Err(rejected("ERR_M8_BACKUP_JOURNAL_FORK"));
                }
                let mut out = response_start(ACTION_APPEND_JOURNAL);
                pb(&mut out, &entry_digest)?;
                put_u64(&mut out, 1);
                return Ok(out);
            }
            if sequence != head.sequence.saturating_add(1) {
                return Err(rejected("ERR_M8_BACKUP_JOURNAL_GAP"));
            }
            if prior != head.digest {
                return Err(rejected("ERR_M8_BACKUP_JOURNAL_LINK_CONFLICT"));
            }
        } else if sequence != 1 || prior != [0; 48] {
            return Err(rejected("ERR_M8_BACKUP_JOURNAL_GENESIS"));
        }
        self.write_object(&self.journal_path(&scope, sequence), &bytes, false)?;
        let head = JournalHead {
            sequence,
            digest: entry_digest,
            count: head.map_or(1, |head| head.count.saturating_add(1)),
        };
        write_private_atomic(&self.journal_head_path(&scope), &head.encode())
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        let mut fields = Vec::new();
        pb(&mut fields, &scope)?;
        put_u64(&mut fields, sequence);
        pb(&mut fields, &entry_digest)?;
        let mut out = response_start(ACTION_APPEND_JOURNAL);
        pb(&mut out, &self.receipt(ACTION_APPEND_JOURNAL, &fields))?;
        put_u64(&mut out, 0);
        Ok(out)
    }

    fn journal_head_response(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let head = self.read_head(&scope)?.unwrap_or(JournalHead {
            sequence: 0,
            digest: [0; 48],
            count: 0,
        });
        let mut out = response_start(ACTION_JOURNAL_HEAD);
        put_u64(&mut out, head.sequence);
        pb(&mut out, &head.digest)?;
        put_u64(&mut out, head.count);
        Ok(out)
    }

    fn read_journal_response(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let sequence = ru(reader, "sequence")?;
        let bytes = self.read_object(&self.journal_path(&scope, sequence))?;
        let mut out = response_start(ACTION_READ_JOURNAL);
        pb(&mut out, &sha384(&bytes))?;
        pb(&mut out, &bytes)?;
        Ok(out)
    }

    fn put_floors(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let revision = ru(reader, "revision")?;
        let bytes = rb(reader, "floors")?;
        if scope == [0; 48] || revision == 0 || bytes.is_empty() || bytes.len() > MAX_FLOOR_BYTES {
            return Err(malformed("putFloors"));
        }
        let path = self.floors_path(&scope);
        if let Some(existing) =
            Self::read_optional_bounded(&path, MAX_READ_BYTES, "ERR_M8_BACKUP_FLOORS_CORRUPT")?
        {
            let mut existing_reader = Reader::new(&existing);
            existing_reader
                .tag(b"pqvcs/m8/backup-floors/v1\0")
                .map_err(|_| rejected("ERR_M8_BACKUP_FLOORS_CORRUPT"))?;
            let old_revision = ru(&mut existing_reader, "revision")?;
            let old_bytes = rb(&mut existing_reader, "floors")?;
            finish(&existing_reader, existing.len())?;
            if revision < old_revision {
                return Err(rejected("ERR_M8_BACKUP_FLOOR_REGRESSION"));
            }
            if revision == old_revision && old_bytes != bytes {
                return Err(rejected("ERR_M8_BACKUP_FLOOR_CONFLICT"));
            }
        }
        let mut record = Vec::from(b"pqvcs/m8/backup-floors/v1\0".as_slice());
        put_u64(&mut record, revision);
        pb(&mut record, &bytes)?;
        write_private_atomic(&path, &record)
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        let mut out = response_start(ACTION_PUT_FLOORS);
        pb(&mut out, &sha384(&record))?;
        Ok(out)
    }

    fn read_floors(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let record = read_bounded(&self.floors_path(&scope), MAX_READ_BYTES)
            .map_err(|_| rejected("ERR_M8_BACKUP_FLOORS_ABSENT"))?;
        let mut out = response_start(ACTION_READ_FLOORS);
        pb(&mut out, &record)?;
        Ok(out)
    }

    fn restore_verify(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let snapshot = rk(reader, "snapshot")?;
        let through_sequence = ru(reader, "throughSequence")?;
        if scope == [0; 48] || snapshot == [0; 48] || through_sequence == 0 {
            return Err(malformed("restoreVerify"));
        }
        let snapshot_bytes = self.read_object(&self.snapshot_path(&scope, &snapshot))?;
        let head = self
            .read_head(&scope)?
            .ok_or_else(|| rejected("ERR_M8_BACKUP_JOURNAL_ABSENT"))?;
        if head.sequence < through_sequence {
            return Err(rejected("ERR_M8_BACKUP_RESTORE_INCOMPLETE"));
        }
        let mut chain_input = Vec::new();
        for sequence in 1..=through_sequence {
            let bytes = self.read_object(&self.journal_path(&scope, sequence))?;
            chain_input.extend_from_slice(&sha384(&bytes));
        }
        let floors = read_bounded(&self.floors_path(&scope), MAX_READ_BYTES)
            .map_err(|_| rejected("ERR_M8_BACKUP_FLOORS_ABSENT"))?;
        let mut fields = Vec::new();
        pb(&mut fields, &scope)?;
        pb(&mut fields, &snapshot)?;
        pb(&mut fields, &sha384(&snapshot_bytes))?;
        pb(&mut fields, &sha384(&chain_input))?;
        pb(&mut fields, &sha384(&floors))?;
        put_u64(&mut fields, through_sequence);
        let mut out = response_start(ACTION_RESTORE_VERIFY);
        pb(&mut out, &self.receipt(ACTION_RESTORE_VERIFY, &fields))?;
        put_u64(&mut out, through_sequence);
        Ok(out)
    }

    fn dispatch(
        &self,
        payload: &[u8],
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(BACKUP_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        let action = ru(&mut reader, "action")?;
        let result = match action {
            ACTION_PUT_KEY => self.put_key(&mut reader, expected_scope),
            ACTION_PUT_SNAPSHOT => self.put_snapshot(&mut reader, expected_scope),
            ACTION_APPEND_JOURNAL => self.append_journal(&mut reader, expected_scope),
            ACTION_JOURNAL_HEAD => self.journal_head_response(&mut reader, expected_scope),
            ACTION_READ_JOURNAL => self.read_journal_response(&mut reader, expected_scope),
            ACTION_PUT_FLOORS => self.put_floors(&mut reader, expected_scope),
            ACTION_READ_FLOORS => self.read_floors(&mut reader, expected_scope),
            ACTION_RESTORE_VERIFY => self.restore_verify(&mut reader, expected_scope),
            _ => Err(malformed("action")),
        }?;
        finish(&reader, payload.len())?;
        Ok(result)
    }

    fn peek_action(payload: &[u8]) -> Result<u64, TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(BACKUP_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        ru(&mut reader, "action")
    }

    fn is_read_only_action(action: u64) -> bool {
        matches!(
            action,
            ACTION_JOURNAL_HEAD | ACTION_READ_JOURNAL | ACTION_READ_FLOORS
        )
    }

    fn handle_request(
        &self,
        identity: &str,
        request: &HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let expected_scope = canonical_scope_digest(&request.scope);
        Self::check_payload_scope(&request.payload, &expected_scope)?;
        let read_only = Self::peek_action(&request.payload)
            .map(Self::is_read_only_action)
            .unwrap_or(false);
        let retry_key = Self::retry_key(identity, &expected_scope, &request.request_id);
        if !read_only {
            if let Some(response) = self.read_retry(&retry_key, &request.payload)? {
                return HostedResponse::new(
                    request.request_id.clone(),
                    "host-inert-retry",
                    response,
                );
            }
        }
        let response = self.dispatch(&request.payload, &expected_scope)?;
        if !read_only {
            self.write_retry(&retry_key, &request.payload, &response)?;
        }
        HostedResponse::accepted(request.request_id.clone(), response)
    }
}

/// Mutex-serialized backup-custody service.
pub struct BackupCustodyService(std::sync::Mutex<BackupCustodyDaemon>);
impl BackupCustodyService {
    /// Creates a serialized service.
    pub fn new(daemon: BackupCustodyDaemon) -> Self {
        Self(std::sync::Mutex::new(daemon))
    }

    /// Computes an HMAC-SHA384 coverage attestation over a canonical statement
    /// using the daemon's receipt key.
    pub fn attest_coverage_statement(&self, statement: &[u8]) -> Result<[u8; 48], TransportError> {
        Ok(self
            .0
            .lock()
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?
            .attest_coverage_statement(statement))
    }
}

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
impl ServiceHandler for BackupCustodyService {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }
    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if role != PeerRole::Client {
            return Err(TransportError::ScopeDenied);
        }
        match request.operation.as_str() {
            "archive" | "restore" | "status" => self
                .0
                .lock()
                .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?
                .handle_request(identity, &request),
            _ => Err(TransportError::UnknownFrame),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pqvcs-backup-{name}-{}", std::process::id()))
    }

    #[test]
    fn journal_chain_is_contiguous_and_exact_retry_is_inert() {
        let dir = root("journal");
        let _ = fs::remove_dir_all(&dir);
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let wire_scope =
            pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
                .unwrap();
        let scope = canonical_scope_digest(&wire_scope);
        let first_payload = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_key_field(out, &[0; 48]);
            encode_bytes_field(out, b"entry-one");
        });
        let request = HostedRequest {
            scope: wire_scope,
            operation: "archive".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: first_payload.clone(),
        };
        let first = daemon.handle_request("tenant-a", &request).unwrap();
        assert_eq!(first.outcome, "host-accepted");
        let retry = daemon.handle_request("tenant-a", &request).unwrap();
        assert_eq!(retry.outcome, "host-inert-retry");
        assert_eq!(retry.result, first.result);

        let gap_payload = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 3);
            encode_key_field(out, &sha384(b"entry-one"));
            encode_bytes_field(out, b"entry-three");
        });
        assert!(daemon.dispatch(&gap_payload, &scope).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn immutable_object_conflict_is_refused_and_digest_readback_passes() {
        let dir = root("object");
        let _ = fs::remove_dir_all(&dir);
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let scope = [2; 48];
        let key_payload = encode_request(ACTION_PUT_KEY, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_bytes_field(out, &[9; 32]);
        });
        daemon.dispatch(&key_payload, &scope).unwrap();
        let id = [3; 48];
        let snapshot = |bytes: &[u8]| {
            encode_request(ACTION_PUT_SNAPSHOT, |out| {
                encode_key_field(out, &scope);
                encode_key_field(out, &id);
                encode_u64_field(out, 1);
                encode_u64_field(out, 1);
                encode_bytes_field(out, bytes);
            })
        };
        daemon.dispatch(&snapshot(b"cipher"), &scope).unwrap();
        assert!(daemon.dispatch(&snapshot(b"different"), &scope).is_err());
        assert!(daemon.dispatch(&snapshot(b"cipher"), &scope).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mismatched_payload_scope_is_denied_across_all_actions_before_storage_or_retry() {
        let dir = root("scope-binding");
        let _ = fs::remove_dir_all(&dir);
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let scope_a =
            pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "scope-a")
                .unwrap();
        let scope_b =
            pqvcs_hosted_net::HostedScope::new([2; 16], [2; 16], [2; 16], [2; 16], "scope-b")
                .unwrap();
        let digest_a = canonical_scope_digest(&scope_a);
        let digest_b = canonical_scope_digest(&scope_b);
        assert_ne!(digest_a, digest_b);

        // Seed Scope B with valid objects as tenant-b.
        let put_key_b = encode_request(ACTION_PUT_KEY, |out| {
            encode_key_field(out, &digest_b);
            encode_u64_field(out, 1);
            encode_bytes_field(out, &[5; 32]);
        });
        let put_journal_b = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &digest_b);
            encode_u64_field(out, 1);
            encode_key_field(out, &[0; 48]);
            encode_bytes_field(out, b"secret-b-journal");
        });
        let put_floors_b = encode_request(ACTION_PUT_FLOORS, |out| {
            encode_key_field(out, &digest_b);
            encode_u64_field(out, 1);
            encode_bytes_field(out, b"floors-b");
        });
        for (req_id, payload) in [
            (b"b-key".as_slice(), put_key_b),
            (b"b-journal".as_slice(), put_journal_b),
            (b"b-floors".as_slice(), put_floors_b),
        ] {
            let resp = daemon
                .handle_request(
                    "tenant-b",
                    &HostedRequest {
                        scope: scope_b.clone(),
                        operation: "archive".into(),
                        request_id: req_id.to_vec(),
                        expected_revision: 0,
                        payload,
                    },
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }

        // Seed one valid request on Scope A so we can also test same-request-id scope mismatch.
        let put_key_a = encode_request(ACTION_PUT_KEY, |out| {
            encode_key_field(out, &digest_a);
            encode_u64_field(out, 1);
            encode_bytes_field(out, &[6; 32]);
        });
        let ok_a = daemon
            .handle_request(
                "tenant-a",
                &HostedRequest {
                    scope: scope_a.clone(),
                    operation: "archive".into(),
                    request_id: b"shared-req-id".to_vec(),
                    expected_revision: 0,
                    payload: put_key_a,
                },
            )
            .unwrap();
        assert_eq!(ok_a.outcome, "host-accepted");

        // Every one of the eight scoped actions with Scope B's digest under Scope A must fail with ScopeDenied.
        let mismatched_payloads = [
            (
                "archive",
                encode_request(ACTION_PUT_KEY, |out| {
                    encode_key_field(out, &digest_b);
                    encode_u64_field(out, 2);
                    encode_bytes_field(out, &[8; 32]);
                }),
            ),
            (
                "archive",
                encode_request(ACTION_PUT_SNAPSHOT, |out| {
                    encode_key_field(out, &digest_b);
                    encode_key_field(out, &[9; 48]);
                    encode_u64_field(out, 1);
                    encode_u64_field(out, 1);
                    encode_bytes_field(out, b"snap");
                }),
            ),
            (
                "archive",
                encode_request(ACTION_APPEND_JOURNAL, |out| {
                    encode_key_field(out, &digest_b);
                    encode_u64_field(out, 2);
                    encode_key_field(out, &sha384(b"secret-b-journal"));
                    encode_bytes_field(out, b"forged");
                }),
            ),
            (
                "status",
                encode_request(ACTION_JOURNAL_HEAD, |out| {
                    encode_key_field(out, &digest_b);
                }),
            ),
            (
                "restore",
                encode_request(ACTION_READ_JOURNAL, |out| {
                    encode_key_field(out, &digest_b);
                    encode_u64_field(out, 1);
                }),
            ),
            (
                "archive",
                encode_request(ACTION_PUT_FLOORS, |out| {
                    encode_key_field(out, &digest_b);
                    encode_u64_field(out, 2);
                    encode_bytes_field(out, b"forged-floors");
                }),
            ),
            (
                "status",
                encode_request(ACTION_READ_FLOORS, |out| {
                    encode_key_field(out, &digest_b);
                }),
            ),
            (
                "restore",
                encode_request(ACTION_RESTORE_VERIFY, |out| {
                    encode_key_field(out, &digest_b);
                    encode_key_field(out, &[9; 48]);
                    encode_u64_field(out, 1);
                }),
            ),
        ];

        for (index, (op, payload)) in mismatched_payloads.into_iter().enumerate() {
            // Fresh request_id: must return ScopeDenied without writing a retry record.
            let fresh_id = format!("mismatch-{index}").into_bytes();
            let err = daemon
                .handle_request(
                    "tenant-a",
                    &HostedRequest {
                        scope: scope_a.clone(),
                        operation: op.into(),
                        request_id: fresh_id.clone(),
                        expected_revision: 0,
                        payload: payload.clone(),
                    },
                )
                .unwrap_err();
            assert_eq!(err, TransportError::ScopeDenied, "action index {index}");
            assert!(
                !daemon
                    .retry_path(&BackupCustodyDaemon::retry_key(
                        "tenant-a", &digest_a, &fresh_id
                    ))
                    .exists(),
                "mismatched request must not write retry cache"
            );

            // Reusing an existing request_id from tenant-a must STILL return ScopeDenied before retry lookup.
            let err_reused = daemon
                .handle_request(
                    "tenant-a",
                    &HostedRequest {
                        scope: scope_a.clone(),
                        operation: op.into(),
                        request_id: b"shared-req-id".to_vec(),
                        expected_revision: 0,
                        payload,
                    },
                )
                .unwrap_err();
            assert_eq!(err_reused, TransportError::ScopeDenied);
        }

        // Retry keys are namespaced by (identity, expected_scope, request_id):
        // tenant-b using the same request_id ("shared-req-id") on Scope B succeeds without colliding with tenant-a.
        let put_key_b2 = encode_request(ACTION_PUT_KEY, |out| {
            encode_key_field(out, &digest_b);
            encode_u64_field(out, 2);
            encode_bytes_field(out, &[4; 32]);
        });
        let ok_b = daemon
            .handle_request(
                "tenant-b",
                &HostedRequest {
                    scope: scope_b,
                    operation: "archive".into(),
                    request_id: b"shared-req-id".to_vec(),
                    expected_revision: 0,
                    payload: put_key_b2,
                },
            )
            .unwrap();
        assert_eq!(ok_b.outcome, "host-accepted");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn oversized_head_retry_and_floors_files_fail_closed() {
        let dir = root("fail-closed-reads");
        let _ = fs::remove_dir_all(&dir);
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let wire = pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
            .unwrap();
        let scope = canonical_scope_digest(&wire);

        // Replace journal/<scope>/head with >256 bytes; ACTION_JOURNAL_HEAD must fail closed.
        let head_path = daemon.journal_head_path(&scope);
        fs::create_dir_all(head_path.parent().unwrap()).unwrap();
        fs::write(&head_path, vec![0xABu8; 300]).unwrap();
        let head_payload = encode_request(ACTION_JOURNAL_HEAD, |out| {
            encode_key_field(out, &scope);
        });
        let head_err = daemon
            .handle_request(
                "peer-a",
                &HostedRequest {
                    scope: wire.clone(),
                    operation: "status".into(),
                    request_id: b"head-check".to_vec(),
                    expected_revision: 0,
                    payload: head_payload,
                },
            )
            .expect_err("oversized head file must fail closed");
        assert!(matches!(head_err, TransportError::Rejected(_)));

        // Replace retries/<retry_key> with >MAX_READ_BYTES; mutating request must fail closed.
        let retry_req_id = b"oversized-retry-req";
        let retry_key = BackupCustodyDaemon::retry_key("peer-a", &scope, retry_req_id);
        let retry_path = daemon.retry_path(&retry_key);
        fs::create_dir_all(retry_path.parent().unwrap()).unwrap();
        fs::write(&retry_path, vec![0xCDu8; (MAX_READ_BYTES as usize) + 1]).unwrap();
        let put_key_payload = encode_request(ACTION_PUT_KEY, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_bytes_field(out, &[9; 32]);
        });
        let retry_err = daemon
            .handle_request(
                "peer-a",
                &HostedRequest {
                    scope: wire.clone(),
                    operation: "archive".into(),
                    request_id: retry_req_id.to_vec(),
                    expected_revision: 0,
                    payload: put_key_payload,
                },
            )
            .expect_err("oversized retry file must fail closed");
        assert!(matches!(retry_err, TransportError::Rejected(_)));

        // Replace floors/<scope> with >MAX_READ_BYTES; ACTION_PUT_FLOORS must fail closed.
        let floors_path = daemon.floors_path(&scope);
        fs::create_dir_all(floors_path.parent().unwrap()).unwrap();
        fs::write(&floors_path, vec![0xEFu8; (MAX_READ_BYTES as usize) + 1]).unwrap();
        let put_floors_payload = encode_request(ACTION_PUT_FLOORS, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_bytes_field(out, b"floors-bytes");
        });
        let floors_err = daemon
            .handle_request(
                "peer-a",
                &HostedRequest {
                    scope: wire,
                    operation: "archive".into(),
                    request_id: b"put-floors-corrupt".to_vec(),
                    expected_revision: 0,
                    payload: put_floors_payload,
                },
            )
            .expect_err("oversized floors file must fail closed");
        assert!(matches!(floors_err, TransportError::Rejected(_)));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn journal_head_read_is_live_and_never_serves_stale_retry_cache() {
        let dir = root("live-head");
        let _ = fs::remove_dir_all(&dir);
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let wire = pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
            .unwrap();
        let scope = canonical_scope_digest(&wire);

        let head_payload = encode_request(ACTION_JOURNAL_HEAD, |out| {
            encode_key_field(out, &scope);
        });
        let head_req = HostedRequest {
            scope: wire.clone(),
            operation: "status".into(),
            request_id: b"same-read-id".to_vec(),
            expected_revision: 0,
            payload: head_payload,
        };
        let before = daemon.handle_request("peer-a", &head_req).unwrap();
        assert_eq!(before.outcome, "host-accepted");

        let append_payload = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_key_field(out, &[0; 48]);
            encode_bytes_field(out, b"entry-one");
        });
        daemon
            .handle_request(
                "peer-a",
                &HostedRequest {
                    scope: wire,
                    operation: "archive".into(),
                    request_id: b"append-1".to_vec(),
                    expected_revision: 0,
                    payload: append_payload,
                },
            )
            .unwrap();

        // Reusing the same request_id for ACTION_JOURNAL_HEAD must return live seq=1, not stale seq=0.
        let after = daemon.handle_request("peer-a", &head_req).unwrap();
        assert_eq!(after.outcome, "host-accepted");
        assert_ne!(after.result, before.result);
        let _ = fs::remove_dir_all(dir);
    }

    fn retry_file_count(dir: &Path) -> usize {
        let retries_dir = dir.join("retries");
        if !retries_dir.exists() {
            return 0;
        }
        fs::read_dir(retries_dir).unwrap().count()
    }

    struct TestRecoveryStore {
        scope: [u8; 48],
        head: RecoveryJournalHead,
        entries: std::collections::BTreeMap<u64, SealedJournalEntry>,
    }

    impl TestRecoveryStore {
        fn new(scope: [u8; 48]) -> Self {
            Self {
                scope,
                head: RecoveryJournalHead {
                    sequence: 0,
                    hash: recovery_genesis(&scope),
                },
                entries: std::collections::BTreeMap::new(),
            }
        }
    }

    impl pqvcs_hosted_store::recovery::RecoveryStore for TestRecoveryStore {
        fn recovery_journal_head(
            &mut self,
        ) -> Result<RecoveryJournalHead, pqvcs_server_core::error::StorageFailure> {
            Ok(self.head)
        }

        fn append_recovery_journal(
            &mut self,
            entry: &SealedJournalEntry,
            _receipt: &CustodyReceipt,
        ) -> Result<RecoveryJournalHead, pqvcs_server_core::error::StorageFailure> {
            if entry.scope != self.scope {
                return Err(pqvcs_server_core::error::StorageFailure::PermissionDenied);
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
        ) -> Result<[u8; 48], pqvcs_server_core::error::StorageFailure> {
            Ok(snapshot.manifest.id())
        }

        fn load_recovery_snapshot(
            &mut self,
            _snapshot_id: &[u8; 48],
        ) -> Result<Option<SealedSnapshot>, pqvcs_server_core::error::StorageFailure> {
            Ok(None)
        }

        fn read_recovery_journal(
            &mut self,
            first: u64,
            last: u64,
        ) -> Result<Vec<SealedJournalEntry>, pqvcs_server_core::error::StorageFailure> {
            Ok(self
                .entries
                .range(first..=last)
                .map(|(_, entry)| entry.clone())
                .collect())
        }

        fn record_recovery_key_rotation(
            &mut self,
            _key: &pqvcs_hosted_store::recovery::WrappedRecoveryKey,
        ) -> Result<(), pqvcs_server_core::error::StorageFailure> {
            Ok(())
        }

        fn begin_quarantine_restore(
            &mut self,
            _restore_id: &[u8],
            _snapshot_id: &[u8; 48],
        ) -> Result<u64, pqvcs_server_core::error::StorageFailure> {
            Ok(1)
        }

        fn mark_quarantine_restore_checked(
            &mut self,
            _ready: &pqvcs_hosted_store::recovery::ReadyRestore,
        ) -> Result<(), pqvcs_server_core::error::StorageFailure> {
            Ok(())
        }
    }

    struct TestRecoveryKeys {
        scope: [u8; 48],
    }

    impl pqvcs_hosted_store::recovery::RecoveryKeyCustody for TestRecoveryKeys {
        fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
            Ok(1)
        }

        fn key_available(&self, scope: &[u8; 48], version: u64) -> bool {
            *scope == self.scope && version == 1
        }

        fn encrypt(
            &self,
            _scope: &[u8; 48],
            _version: u64,
            _aad: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, RecoveryError> {
            Ok(plaintext.to_vec())
        }

        fn decrypt(
            &self,
            _scope: &[u8; 48],
            _version: u64,
            _aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, RecoveryError> {
            Ok(ciphertext.to_vec())
        }

        fn rotate_key(
            &self,
            _scope: &[u8; 48],
            _previous_version: u64,
            _next_version: u64,
        ) -> Result<pqvcs_hosted_store::recovery::WrappedRecoveryKey, RecoveryError> {
            Err(RecoveryError::KeyUnavailable)
        }
    }

    struct TestFloorAuth;

    impl pqvcs_hosted_store::recovery::SafetyFloorAuthenticator for TestFloorAuth {
        fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
            let mut bytes = b"test-floor-auth".to_vec();
            bytes.extend_from_slice(signing_bytes);
            sha384(&bytes).as_slice() == signature
        }
    }

    fn test_signed_floors(scope: [u8; 48], revision: u64) -> SignedSafetyFloors {
        use pqvcs_hosted_store::recovery::SafetyFloor;
        let floor = |seed: u8| SafetyFloor {
            revision,
            digest: [seed; 48],
        };
        let mut signed = SignedSafetyFloors {
            scope,
            floors: SafetyFloors {
                policy: floor(1),
                roster: floor(2),
                publication: floor(3),
                writer_fence: floor(4),
                deletion: floor(5),
                revocation: floor(6),
                cancellation: floor(7),
            },
            signature: Vec::new(),
        };
        let mut bytes = b"test-floor-auth".to_vec();
        bytes.extend_from_slice(&signed.signing_bytes());
        signed.signature = sha384(&bytes).to_vec();
        signed
    }

    fn test_separation() -> pqvcs_hosted_store::custody::CustodyOperatorSeparation {
        use pqvcs_hosted_store::custody::{CustodyOperator, CustodyOperatorSeparation};
        let op = |seed: u8| CustodyOperator {
            operator: [seed; 16],
            administration_domain: [seed + 10; 16],
            access_domain: [seed + 20; 16],
            failure_domain: [seed + 30; 16],
        };
        CustodyOperatorSeparation::new(op(1), op(2), op(3), op(4), op(5), op(6)).unwrap()
    }

    #[test]
    fn read_only_queries_create_zero_retry_files_via_daemon_and_custodian() {
        let dir = root("readonly-zero-retries");
        let _ = fs::remove_dir_all(&dir);
        let receipt_secret = [7u8; 32];
        let wire = pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
            .unwrap();
        let scope = canonical_scope_digest(&wire);

        let daemon = BackupCustodyDaemon::new(dir.clone(), &receipt_secret).unwrap();
        let signed_floors = test_signed_floors(scope, 1);
        let put_floors_payload = encode_request(ACTION_PUT_FLOORS, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_bytes_field(out, &encode_signed_safety_floors(&signed_floors));
        });
        daemon
            .handle_request(
                "actor",
                &HostedRequest {
                    scope: wire.clone(),
                    operation: "archive".into(),
                    request_id: b"seed-floors".to_vec(),
                    expected_revision: 0,
                    payload: put_floors_payload,
                },
            )
            .unwrap();
        assert_eq!(retry_file_count(&dir), 1);

        let service = Arc::new(BackupCustodyService::new(daemon));
        let custodian =
            BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire.clone(), "actor".into());
        let verifier = BackupCustodyReceiptVerifier::new(&receipt_secret).unwrap();
        let keys = TestRecoveryKeys { scope };
        let separation = test_separation();
        let mut store = TestRecoveryStore::new(scope);

        // cover_journal_entry_before_ack issues 1 mutating append + 5 read-only calls;
        // only the single ACTION_APPEND_JOURNAL mutation may create a retry file.
        let entry = SealedJournalEntry::seal(
            scope,
            1,
            recovery_genesis(&scope),
            1,
            signed_floors.floors,
            b"committed-1",
            &keys,
        )
        .unwrap();
        pqvcs_hosted_store::custody::cover_journal_entry_before_ack(
            &mut store,
            &custodian,
            &TestFloorAuth,
            &keys,
            &verifier,
            &separation,
            &entry,
        )
        .unwrap();
        assert_eq!(
            retry_file_count(&dir),
            2,
            "only seed ACTION_PUT_FLOORS and ACTION_APPEND_JOURNAL may persist retry files"
        );

        // Remove existing retry files so we can assert strictly 0 files created by read-only calls.
        let _ = fs::remove_dir_all(dir.join("retries"));
        assert_eq!(retry_file_count(&dir), 0);

        // Exercise read-only queries via BackupCustodyCoverageCustodian.
        let head = custodian.journal_head(&scope).unwrap();
        assert_eq!(head.sequence, 1);
        let entries = custodian.read_journal(&scope, 1, 1).unwrap();
        assert_eq!(entries.len(), 1);
        let floors = custodian.safety_floors(&scope).unwrap();
        assert_eq!(floors.scope, scope);
        assert_eq!(
            retry_file_count(&dir),
            0,
            "BackupCustodyCoverageCustodian read-only methods must create 0 retry files"
        );

        // Exercise read-only queries directly via BackupCustodyDaemon::handle_request
        // with both fresh and repeated request IDs.
        let daemon_direct = BackupCustodyDaemon::new(dir.clone(), &receipt_secret).unwrap();
        let read_cases = [
            (
                "status",
                b"ro-head".as_slice(),
                encode_request(ACTION_JOURNAL_HEAD, |out| encode_key_field(out, &scope)),
            ),
            (
                "restore",
                b"ro-journal".as_slice(),
                encode_request(ACTION_READ_JOURNAL, |out| {
                    encode_key_field(out, &scope);
                    encode_u64_field(out, 1);
                }),
            ),
            (
                "status",
                b"ro-floors".as_slice(),
                encode_request(ACTION_READ_FLOORS, |out| encode_key_field(out, &scope)),
            ),
        ];
        for (op, req_id, payload) in read_cases {
            let req = HostedRequest {
                scope: wire.clone(),
                operation: op.into(),
                request_id: req_id.to_vec(),
                expected_revision: 0,
                payload,
            };
            let first = daemon_direct.handle_request("actor", &req).unwrap();
            assert_eq!(first.outcome, "host-accepted");
            let second = daemon_direct.handle_request("actor", &req).unwrap();
            assert_eq!(second.outcome, "host-accepted");
            assert_eq!(second.result, first.result);
        }
        assert_eq!(
            retry_file_count(&dir),
            0,
            "direct read-only handle_request calls must create 0 retry files"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mutating_actions_and_restore_verify_persist_retries_and_reject_conflicts() {
        let dir = root("mutating-and-restore-verify-retries");
        let _ = fs::remove_dir_all(&dir);
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let wire = pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
            .unwrap();
        let scope = canonical_scope_digest(&wire);
        let snapshot_id = [9u8; 48];

        let mut expected_retries = 0usize;
        let mut assert_retry_contract =
            |op: &str, req_id: &[u8], payload: Vec<u8>, conflicting_payload: Vec<u8>| {
                let req = HostedRequest {
                    scope: wire.clone(),
                    operation: op.into(),
                    request_id: req_id.to_vec(),
                    expected_revision: 0,
                    payload,
                };
                let first = daemon.handle_request("actor", &req).unwrap();
                assert_eq!(first.outcome, "host-accepted");
                expected_retries += 1;
                assert_eq!(retry_file_count(&dir), expected_retries);

                let retry = daemon.handle_request("actor", &req).unwrap();
                assert_eq!(retry.outcome, "host-inert-retry");
                assert_eq!(retry.result, first.result);
                assert_eq!(retry_file_count(&dir), expected_retries);

                let conflict = HostedRequest {
                    scope: wire.clone(),
                    operation: op.into(),
                    request_id: req_id.to_vec(),
                    expected_revision: 0,
                    payload: conflicting_payload,
                };
                let err = daemon
                    .handle_request("actor", &conflict)
                    .expect_err("conflicting payload for same request_id must fail");
                assert_eq!(
                    err,
                    TransportError::Rejected("ERR_M8_BACKUP_REQUEST_CONFLICT".to_owned())
                );
                assert_eq!(retry_file_count(&dir), expected_retries);
            };

        // 1. ACTION_PUT_KEY
        assert_retry_contract(
            "archive",
            b"req-put-key",
            encode_request(ACTION_PUT_KEY, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_bytes_field(out, &[0x11; 32]);
            }),
            encode_request(ACTION_PUT_KEY, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_bytes_field(out, &[0x22; 32]);
            }),
        );

        // 2. ACTION_PUT_SNAPSHOT
        assert_retry_contract(
            "archive",
            b"req-put-snapshot",
            encode_request(ACTION_PUT_SNAPSHOT, |out| {
                encode_key_field(out, &scope);
                encode_key_field(out, &snapshot_id);
                encode_u64_field(out, 1);
                encode_u64_field(out, 1);
                encode_bytes_field(out, b"snapshot-ciphertext");
            }),
            encode_request(ACTION_PUT_SNAPSHOT, |out| {
                encode_key_field(out, &scope);
                encode_key_field(out, &snapshot_id);
                encode_u64_field(out, 1);
                encode_u64_field(out, 1);
                encode_bytes_field(out, b"snapshot-conflict");
            }),
        );

        // 3. ACTION_APPEND_JOURNAL
        assert_retry_contract(
            "archive",
            b"req-append-journal",
            encode_request(ACTION_APPEND_JOURNAL, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_key_field(out, &[0; 48]);
                encode_bytes_field(out, b"journal-entry-1");
            }),
            encode_request(ACTION_APPEND_JOURNAL, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_key_field(out, &[0; 48]);
                encode_bytes_field(out, b"journal-entry-conflict");
            }),
        );

        // 4. ACTION_PUT_FLOORS
        assert_retry_contract(
            "archive",
            b"req-put-floors",
            encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_bytes_field(out, b"floors-v1");
            }),
            encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_bytes_field(out, b"floors-conflict");
            }),
        );

        // 5. ACTION_RESTORE_VERIFY must remain outside the read-only bypass.
        assert_retry_contract(
            "restore",
            b"req-restore-verify",
            encode_request(ACTION_RESTORE_VERIFY, |out| {
                encode_key_field(out, &scope);
                encode_key_field(out, &snapshot_id);
                encode_u64_field(out, 1);
            }),
            encode_request(ACTION_RESTORE_VERIFY, |out| {
                encode_key_field(out, &scope);
                encode_key_field(out, &snapshot_id);
                encode_u64_field(out, 2);
            }),
        );

        // Malformed headers and unknown actions fall through to read_retry:
        // reusing a mutating request_id returns ERR_M8_BACKUP_REQUEST_CONFLICT,
        // while a fresh request_id fails before write_retry.
        let malformed_reuse = daemon
            .handle_request(
                "actor",
                &HostedRequest {
                    scope: wire.clone(),
                    operation: "archive".into(),
                    request_id: b"req-put-key".to_vec(),
                    expected_revision: 0,
                    payload: b"not-a-valid-backup-request".to_vec(),
                },
            )
            .expect_err("malformed payload reusing mutating request_id must hit conflict check");
        assert_eq!(
            malformed_reuse,
            TransportError::Rejected("ERR_M8_BACKUP_REQUEST_CONFLICT".to_owned())
        );

        let unknown_action = daemon
            .handle_request(
                "actor",
                &HostedRequest {
                    scope: wire,
                    operation: "archive".into(),
                    request_id: b"req-unknown-action".to_vec(),
                    expected_revision: 0,
                    payload: encode_request(999, |_| {}),
                },
            )
            .expect_err("unknown action must fail");
        assert!(matches!(unknown_action, TransportError::MalformedFrame(_)));
        assert_eq!(retry_file_count(&dir), expected_retries);

        let _ = fs::remove_dir_all(dir);
    }
}
