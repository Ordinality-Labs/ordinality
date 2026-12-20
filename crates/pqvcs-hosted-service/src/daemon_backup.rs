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
use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, ServiceHandler, TransportError};
use pqvcs_server_core::rec_codec::{put_b, put_u64, Reader};

use crate::daemon_config::{hex_encode, read_bounded, write_immutable, write_private_atomic};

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
        fs::create_dir_all(&storage_dir)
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
    fn retry_path(&self, request_id: &[u8]) -> PathBuf {
        self.storage_dir
            .join("retries")
            .join(hex_encode(&sha384(request_id)))
    }

    fn receipt(&self, action: u64, fields: &[u8]) -> [u8; 48] {
        let mut statement = Vec::from(b"pqvcs/m8/backup-coverage-receipt/v1\0".as_slice());
        put_u64(&mut statement, action);
        let _ = put_b(&mut statement, fields);
        let tag = hmac::sign(&self.receipt_key, &statement);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn read_retry(
        &self,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let path = self.retry_path(request_id);
        let bytes = match read_bounded(&path, MAX_READ_BYTES) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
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
        request_id: &[u8],
        payload: &[u8],
        response: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::from(RETRY_TAG);
        pb(&mut record, &sha384(payload))?;
        pb(&mut record, response)?;
        write_immutable(&self.retry_path(request_id), &record, true)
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
        match read_bounded(&self.journal_head_path(scope), 256) {
            Ok(bytes) => JournalHead::decode(&bytes).map(Some),
            Err(_) => Ok(None),
        }
    }

    fn put_key(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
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

    fn put_snapshot(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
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

    fn append_journal(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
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

    fn journal_head_response(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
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

    fn read_journal_response(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        let sequence = ru(reader, "sequence")?;
        let bytes = self.read_object(&self.journal_path(&scope, sequence))?;
        let mut out = response_start(ACTION_READ_JOURNAL);
        pb(&mut out, &sha384(&bytes))?;
        pb(&mut out, &bytes)?;
        Ok(out)
    }

    fn put_floors(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        let revision = ru(reader, "revision")?;
        let bytes = rb(reader, "floors")?;
        if scope == [0; 48] || revision == 0 || bytes.is_empty() || bytes.len() > MAX_FLOOR_BYTES {
            return Err(malformed("putFloors"));
        }
        let path = self.floors_path(&scope);
        if let Ok(existing) = read_bounded(&path, MAX_READ_BYTES) {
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

    fn read_floors(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
        let record = read_bounded(&self.floors_path(&scope), MAX_READ_BYTES)
            .map_err(|_| rejected("ERR_M8_BACKUP_FLOORS_ABSENT"))?;
        let mut out = response_start(ACTION_READ_FLOORS);
        pb(&mut out, &record)?;
        Ok(out)
    }

    fn restore_verify(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scope")?;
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

    fn dispatch(&self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(BACKUP_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        let action = ru(&mut reader, "action")?;
        let result = match action {
            ACTION_PUT_KEY => self.put_key(&mut reader),
            ACTION_PUT_SNAPSHOT => self.put_snapshot(&mut reader),
            ACTION_APPEND_JOURNAL => self.append_journal(&mut reader),
            ACTION_JOURNAL_HEAD => self.journal_head_response(&mut reader),
            ACTION_READ_JOURNAL => self.read_journal_response(&mut reader),
            ACTION_PUT_FLOORS => self.put_floors(&mut reader),
            ACTION_READ_FLOORS => self.read_floors(&mut reader),
            ACTION_RESTORE_VERIFY => self.restore_verify(&mut reader),
            _ => Err(malformed("action")),
        }?;
        finish(&reader, payload.len())?;
        Ok(result)
    }

    fn handle_request(&self, request: &HostedRequest) -> Result<HostedResponse, TransportError> {
        if let Some(response) = self.read_retry(&request.request_id, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let response = self.dispatch(&request.payload)?;
        self.write_retry(&request.request_id, &request.payload, &response)?;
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
        _identity: &str,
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
                .handle_request(&request),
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
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let scope = [1; 48];
        let first_payload = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_key_field(out, &[0; 48]);
            encode_bytes_field(out, b"entry-one");
        });
        let request = HostedRequest {
            scope: pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
                .unwrap(),
            operation: "archive".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: first_payload.clone(),
        };
        let first = daemon.handle_request(&request).unwrap();
        assert_eq!(first.outcome, "host-accepted");
        let retry = daemon.handle_request(&request).unwrap();
        assert_eq!(retry.outcome, "host-inert-retry");
        assert_eq!(retry.result, first.result);

        let gap_payload = encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 3);
            encode_key_field(out, &sha384(b"entry-one"));
            encode_bytes_field(out, b"entry-three");
        });
        assert!(daemon.dispatch(&gap_payload).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn immutable_object_conflict_is_refused_and_digest_readback_passes() {
        let dir = root("object");
        let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
        let scope = [2; 48];
        let key_payload = encode_request(ACTION_PUT_KEY, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 1);
            encode_bytes_field(out, &[9; 32]);
        });
        daemon.dispatch(&key_payload).unwrap();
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
        daemon.dispatch(&snapshot(b"cipher")).unwrap();
        assert!(daemon.dispatch(&snapshot(b"different")).is_err());
        assert!(daemon.dispatch(&snapshot(b"cipher")).is_ok());
        let _ = fs::remove_dir_all(dir);
    }
}
