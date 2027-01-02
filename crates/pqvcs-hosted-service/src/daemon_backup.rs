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

use aws_lc_rs::{digest, hmac};
use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, ServiceHandler, TransportError};
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_wire::sha384;

mod custody;

pub use custody::{
    encode_signed_safety_floors, BackupCustodyCoverageCustodian, BackupCustodyReceiptVerifier,
};

use crate::daemon_config::{
    create_private_dir_all, hex_encode, read_bounded, write_immutable, write_private_atomic,
    ScopeLockTable,
};
use crate::daemon_wire::{finish, malformed, pb, rb, rejected, rk, ru};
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
#[doc(hidden)]
pub const MAX_READ_BYTES: u64 = 1024 * 1024;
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

struct RestoreVerifyPlan {
    scope: [u8; 48],
    snapshot: [u8; 48],
    through_sequence: u64,
    head: Result<Option<JournalHead>, TransportError>,
    floors: Result<Vec<u8>, TransportError>,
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
    #[doc(hidden)]
    pub fn journal_head_path(&self, scope: &[u8; 48]) -> PathBuf {
        self.journal_dir(scope).join("head")
    }
    #[doc(hidden)]
    pub fn floors_path(&self, scope: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("floors").join(Self::scope_hex(scope))
    }
    #[doc(hidden)]
    pub fn retry_key(identity: &str, expected_scope: &[u8; 48], request_id: &[u8]) -> [u8; 48] {
        let mut preimage = Vec::from(RETRY_KEY_TAG);
        let _ = put_b(&mut preimage, identity.as_bytes());
        let _ = put_b(&mut preimage, expected_scope);
        let _ = put_b(&mut preimage, request_id);
        sha384(&preimage)
    }
    #[doc(hidden)]
    pub fn retry_path(&self, retry_key: &[u8; 48]) -> PathBuf {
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
        let created = write_immutable(&self.retry_path(retry_key), &record, true)
            .map_err(|_| rejected("ERR_M8_BACKUP_RETRY_STORE_UNAVAILABLE"))?;
        if !created && self.read_retry(retry_key, payload)?.as_deref() != Some(response) {
            return Err(rejected("ERR_M8_BACKUP_REQUEST_CONFLICT"));
        }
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

    fn read_object_with_digest(&self, path: &Path) -> Result<(Vec<u8>, [u8; 48]), TransportError> {
        let bytes = read_bounded(path, MAX_READ_BYTES)
            .map_err(|_| rejected("ERR_M8_BACKUP_OBJECT_ABSENT"))?;
        let digest_path = path.with_extension("sha384");
        let expected = read_bounded(&digest_path, 48)
            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
        let actual = sha384(&bytes);
        if expected.len() != 48 || actual.as_slice() != expected.as_slice() {
            return Err(rejected("ERR_M8_BACKUP_OBJECT_CORRUPT"));
        }
        Ok((bytes, actual))
    }

    fn read_object(&self, path: &Path) -> Result<Vec<u8>, TransportError> {
        self.read_object_with_digest(path).map(|(bytes, _)| bytes)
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
        ) && let Ok(scope) = reader.k()
            && scope != *expected_scope
        {
            return Err(TransportError::ScopeDenied);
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
        let (bytes, entry_digest) =
            self.read_object_with_digest(&self.journal_path(&scope, sequence))?;
        let mut out = response_start(ACTION_READ_JOURNAL);
        pb(&mut out, &entry_digest)?;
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

    fn prepare_restore_verify(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<RestoreVerifyPlan, TransportError> {
        let scope = rk(reader, "scope")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let snapshot = rk(reader, "snapshot")?;
        let through_sequence = ru(reader, "throughSequence")?;
        if scope == [0; 48] || snapshot == [0; 48] || through_sequence == 0 {
            return Err(malformed("restoreVerify"));
        }
        Ok(RestoreVerifyPlan {
            scope,
            snapshot,
            through_sequence,
            head: self.read_head(&scope),
            floors: read_bounded(&self.floors_path(&scope), MAX_READ_BYTES)
                .map_err(|_| rejected("ERR_M8_BACKUP_FLOORS_ABSENT")),
        })
    }

    fn execute_restore_verify(&self, plan: RestoreVerifyPlan) -> Result<Vec<u8>, TransportError> {
        let (_, snapshot_digest) =
            self.read_object_with_digest(&self.snapshot_path(&plan.scope, &plan.snapshot))?;
        let head = plan
            .head?
            .ok_or_else(|| rejected("ERR_M8_BACKUP_JOURNAL_ABSENT"))?;
        if head.sequence < plan.through_sequence {
            return Err(rejected("ERR_M8_BACKUP_RESTORE_INCOMPLETE"));
        }
        let mut chain_hasher = digest::Context::new(&digest::SHA384);
        for sequence in 1..=plan.through_sequence {
            let (_, entry_digest) =
                self.read_object_with_digest(&self.journal_path(&plan.scope, sequence))?;
            chain_hasher.update(&entry_digest);
        }
        let chain_digest = chain_hasher.finish();
        let floors = plan.floors?;
        let mut fields = Vec::new();
        pb(&mut fields, &plan.scope)?;
        pb(&mut fields, &plan.snapshot)?;
        pb(&mut fields, &snapshot_digest)?;
        pb(&mut fields, chain_digest.as_ref())?;
        pb(&mut fields, &sha384(&floors))?;
        put_u64(&mut fields, plan.through_sequence);
        let mut out = response_start(ACTION_RESTORE_VERIFY);
        pb(&mut out, &self.receipt(ACTION_RESTORE_VERIFY, &fields))?;
        put_u64(&mut out, plan.through_sequence);
        Ok(out)
    }

    #[doc(hidden)]
    pub fn dispatch(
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
            ACTION_RESTORE_VERIFY => self
                .prepare_restore_verify(&mut reader, expected_scope)
                .and_then(|plan| self.execute_restore_verify(plan)),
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

    #[doc(hidden)]
    pub fn handle_request(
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
        if !read_only && let Some(response) = self.read_retry(&retry_key, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let response = self.dispatch(&request.payload, &expected_scope)?;
        if !read_only {
            self.write_retry(&retry_key, &request.payload, &response)?;
        }
        HostedResponse::accepted(request.request_id.clone(), response)
    }
}

/// Scoped lock-striped backup-custody service.
pub struct BackupCustodyService {
    daemon: BackupCustodyDaemon,
    scope_locks: ScopeLockTable,
}
impl BackupCustodyService {
    /// Creates a scoped lock-striped service.
    pub fn new(daemon: BackupCustodyDaemon) -> Self {
        Self {
            daemon,
            scope_locks: ScopeLockTable::new(),
        }
    }

    /// Computes an HMAC-SHA384 coverage attestation over a canonical statement
    /// using the daemon's receipt key without locking.
    pub fn attest_coverage_statement(&self, statement: &[u8]) -> Result<[u8; 48], TransportError> {
        Ok(self.daemon.attest_coverage_statement(statement))
    }

    fn handle_restore_verify(
        &self,
        identity: &str,
        expected_scope: &[u8; 48],
        request: &HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        BackupCustodyDaemon::check_payload_scope(&request.payload, expected_scope)?;
        let retry_key =
            BackupCustodyDaemon::retry_key(identity, expected_scope, &request.request_id);
        let plan = {
            let _guard = self
                .scope_locks
                .read(expected_scope)
                .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
            if let Some(response) = self.daemon.read_retry(&retry_key, &request.payload)? {
                return HostedResponse::new(
                    request.request_id.clone(),
                    "host-inert-retry",
                    response,
                );
            }
            let mut reader = Reader::new(&request.payload);
            reader
                .tag(BACKUP_REQUEST_TAG)
                .map_err(|_| malformed("tag"))?;
            let action = ru(&mut reader, "action")?;
            debug_assert_eq!(action, ACTION_RESTORE_VERIFY);
            let plan = self
                .daemon
                .prepare_restore_verify(&mut reader, expected_scope)?;
            finish(&reader, request.payload.len())?;
            plan
        };
        let response = self.daemon.execute_restore_verify(plan)?;
        self.daemon
            .write_retry(&retry_key, &request.payload, &response)?;
        HostedResponse::accepted(request.request_id.clone(), response)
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
            "archive" | "restore" | "status" => {
                let expected_scope = canonical_scope_digest(&request.scope);
                match BackupCustodyDaemon::peek_action(&request.payload).ok() {
                    Some(ACTION_JOURNAL_HEAD | ACTION_READ_JOURNAL | ACTION_READ_FLOORS) => {
                        let _guard = self
                            .scope_locks
                            .read(&expected_scope)
                            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
                        self.daemon.handle_request(identity, &request)
                    }
                    Some(ACTION_RESTORE_VERIFY) => {
                        self.handle_restore_verify(identity, &expected_scope, &request)
                    }
                    _ => {
                        let _guard = self
                            .scope_locks
                            .write(&expected_scope)
                            .map_err(|_| rejected("ERR_M8_BACKUP_STORE_UNAVAILABLE"))?;
                        self.daemon.handle_request(identity, &request)
                    }
                }
            }
            _ => Err(TransportError::UnknownFrame),
        }
    }
}
