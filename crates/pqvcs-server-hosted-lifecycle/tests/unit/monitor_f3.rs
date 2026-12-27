use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg, RecordErrorKind, SignedHeader, TypedId};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_hosted_lifecycle::monitor_f3::{
    native_id, AlertEntry, DurableState, F3Ack, F3Alert, F3AlertStatus, IndependentMonitorF3,
    MonitorF3Error, MonitorF3Paths, MonitorF3Pin, ALERT_TAG, F3_ACK_CONTEXT,
};
use pqvcs_wire_test_support::rec_codec as e;

fn header(fill: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![[fill; 48]],
        profile_offset: F3_ACK_CONTEXT.len() + 4,
    }
}

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

#[derive(Debug)]
struct MemoryFile {
    bytes: Vec<u8>,
    generation: u64,
    fence: pqvcs_server_foundation::storage::FenceToken,
}

#[derive(Debug, Default)]
struct MemoryStorage {
    files: std::collections::BTreeMap<StoragePath, MemoryFile>,
    sync_failures: usize,
}

impl StorageFs for MemoryStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let Some(file) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > file.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let count = file.bytes.len().saturating_sub(start).min(buf.len());
        let end = start.checked_add(count).ok_or(StorageFailure::OutOfRange)?;
        buf[..count].copy_from_slice(&file.bytes[start..end]);
        Ok(count)
    }

    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        let Some(file) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(pqvcs_server_foundation::storage::StorageObjectMetadata {
            generation: file.generation,
            fence: file.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.files.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.files.insert(
            path.clone(),
            MemoryFile {
                bytes: bytes.to_vec(),
                generation: 0,
                fence: pqvcs_server_foundation::storage::FenceToken::new(0),
            },
        );
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        match mode {
            PublishMode::NoReplace => {
                if self.files.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                let receipt = PublishReceipt {
                    generation: 0,
                    fence: pqvcs_server_foundation::storage::FenceToken::new(0),
                };
                self.files.insert(
                    path.clone(),
                    MemoryFile {
                        bytes: bytes.to_vec(),
                        generation: receipt.generation,
                        fence: receipt.fence,
                    },
                );
                Ok(receipt)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some(file) = self.files.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if file.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: file.generation,
                    });
                }
                if file.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: file.fence.get(),
                    });
                }
                let receipt = PublishReceipt {
                    generation: generation.saturating_add(1),
                    fence: pqvcs_server_foundation::storage::FenceToken::new(
                        generation.saturating_add(1),
                    ),
                };
                self.files.insert(
                    path.clone(),
                    MemoryFile {
                        bytes: bytes.to_vec(),
                        generation: receipt.generation,
                        fence: receipt.fence,
                    },
                );
                Ok(receipt)
            }
        }
    }

    fn sync_dir(&mut self, _: &StoragePath) -> Result<(), StorageFailure> {
        if self.sync_failures > 0 {
            self.sync_failures = self.sync_failures.saturating_sub(1);
            return Err(StorageFailure::Cancelled);
        }
        Ok(())
    }
}

fn test_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let algorithm = match algorithm {
        b"sha384" => &aws_lc_rs::digest::SHA384,
        b"sha512" => &aws_lc_rs::digest::SHA512,
        _ => return None,
    };
    Some(
        aws_lc_rs::digest::digest(algorithm, bytes)
            .as_ref()
            .to_vec(),
    )
}

fn test_paths() -> MonitorF3Paths {
    let parse = |path: &str| StoragePath::parse(path.as_bytes()).expect("test path");
    MonitorF3Paths::new(
        parse("m4-unit/state.bin"),
        parse("m4-unit/alerts"),
        parse("m4-unit/clearances"),
        parse("m4-unit/forks"),
    )
    .expect("test paths")
}

fn test_pin() -> MonitorF3Pin {
    MonitorF3Pin {
        domain: [1; 16],
        operator: [2; 16],
        roster_epoch: 0,
        native_hash: HashAlg::Sha384,
        monitor_header: header(9),
        trusted_ack_headers: vec![header(8)],
    }
}

fn test_alert(pin: &MonitorF3Pin, fill: u8) -> F3Alert {
    let evidence = vec![fill; 64];
    F3Alert {
        domain: pin.domain,
        account: [3; 16],
        operator: pin.operator,
        roster_epoch: pin.roster_epoch,
        subject: native_id(&test_digest, pin.native_hash, &evidence).expect("subject id"),
        unexpected_key: [fill; 48],
        algorithm: b"ML-DSA-87".to_vec(),
        expected_keys: id(fill.wrapping_add(1)),
        evidence,
    }
}

#[test]
fn reopen_rejects_retained_ack_that_names_a_different_alert() {
    let pin = test_pin();
    let paths = test_paths();
    let mut storage = MemoryStorage::default();
    let alert = test_alert(&pin, 0x42);
    let alert_bytes = alert.encode().expect("alert bytes");
    let alert_id = native_id(&test_digest, pin.native_hash, &alert_bytes).expect("alert id");
    storage
        .create_exclusive(&paths.alert(&alert_id).expect("alert path"), &alert_bytes)
        .expect("write alert");

    let other_alert = id(0x77);
    let ack = F3Ack {
        header: header(8),
        domain: pin.domain,
        alert: other_alert,
        unexpected_key: [0x43; 48],
    };
    let ack_bytes = ack.encode_signed(b"signature").expect("signed ack");
    let ack_id = native_id(&test_digest, pin.native_hash, &ack_bytes).expect("ack id");
    storage
        .create_exclusive(
            &paths.clearance(&ack_id).expect("clearance path"),
            &ack_bytes,
        )
        .expect("write acknowledgement");

    let state = DurableState {
        pin: pin.clone(),
        stale_cutoff_ms: 0,
        fork: None,
        entries: vec![AlertEntry {
            alert: alert_id,
            status: F3AlertStatus::ClearedByAck,
            clearance: Some(ack_id),
        }],
    };
    storage
        .publish(
            paths.state(),
            &state.encode().expect("state bytes"),
            PublishMode::NoReplace,
        )
        .expect("write state");

    assert!(matches!(
        IndependentMonitorF3::open(storage, paths, pin, &ProfileSet::all(), &test_digest,),
        Err(MonitorF3Error::Conflict("clearance"))
    ));
}

#[test]
fn exact_pending_retry_rejects_same_receipt_with_different_state_bytes() {
    let pin = test_pin();
    let paths = test_paths();
    let mut monitor = IndependentMonitorF3::bootstrap(
        MemoryStorage::default(),
        paths.clone(),
        pin,
        &ProfileSet::all(),
    )
    .expect("bootstrap monitor");
    let initial_bytes = monitor
        .storage_mut()
        .files
        .get(paths.state())
        .expect("initial state")
        .bytes
        .clone();

    monitor.storage_mut().sync_failures = 1;
    assert!(matches!(
        monitor.advance_stale_cutoff(100),
        Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
    ));
    assert_eq!(monitor.stale_cutoff_ms(), 0);
    let pending_bytes = monitor
        .storage_mut()
        .files
        .get(paths.state())
        .expect("pending state")
        .bytes
        .clone();
    assert_ne!(pending_bytes, initial_bytes);

    {
        let file = monitor
            .storage_mut()
            .files
            .get_mut(paths.state())
            .expect("state file");
        file.bytes = initial_bytes;
    }
    assert!(matches!(
        monitor.advance_stale_cutoff(100),
        Err(MonitorF3Error::Conflict("pendingState"))
    ));
    assert_eq!(monitor.stale_cutoff_ms(), 0);

    {
        let file = monitor
            .storage_mut()
            .files
            .get_mut(paths.state())
            .expect("state file");
        file.bytes = pending_bytes;
    }
    monitor
        .advance_stale_cutoff(100)
        .expect("exact retry with matching bytes completes the pending sync");
    assert_eq!(monitor.stale_cutoff_ms(), 100);
}

#[test]
fn f3_ack_roundtrips_and_rejects_wrong_package_algorithm() {
    let ack = F3Ack {
        header: header(1),
        domain: [2; 16],
        alert: id(3),
        unexpected_key: [4; 48],
    };
    let signed = ack.encode_signed(b"signature").unwrap();
    let decoded = F3Ack::decode_signed(&signed).unwrap();
    assert_eq!(decoded.payload, ack);
    assert_eq!(decoded.signature, b"signature");

    let payload = ack.encode().unwrap();
    let mut mismatched = Vec::new();
    put_b(&mut mismatched, &payload).unwrap();
    put_b(&mut mismatched, b"other").unwrap();
    put_b(&mut mismatched, b"signature").unwrap();
    assert!(F3Ack::decode_signed(&mismatched).is_err());
}

#[test]
fn f3_ack_profile_mutant_fails_at_exact_profile_byte() {
    let ack = F3Ack {
        header: header(1),
        domain: [2; 16],
        alert: id(3),
        unexpected_key: [4; 48],
    };
    let mut bytes = ack.encode().unwrap();
    let at = ack.header.profile_offset;
    assert_eq!(at, F3_ACK_CONTEXT.len() + 4);
    bytes[at] = b'X';
    let err = F3Ack::decode(&bytes).unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::InvalidValue);
    assert_eq!(err.offset, at);
}

#[test]
fn f3_alert_roundtrips_byte_for_byte() {
    let alert = F3Alert {
        domain: [1; 16],
        account: [2; 16],
        operator: [3; 16],
        roster_epoch: 4,
        subject: id(5),
        unexpected_key: [6; 48],
        algorithm: b"ML-DSA-87".to_vec(),
        expected_keys: id(7),
        evidence: b"signed evidence".to_vec(),
    };
    let bytes = alert.encode().unwrap();
    assert_eq!(F3Alert::decode(&bytes).unwrap(), alert);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        F3Alert::decode(&trailing).unwrap_err().kind,
        RecordErrorKind::TrailingBytes
    );
}

#[test]
fn state_codec_rejects_monitor_self_ack_pin() {
    let pin = MonitorF3Pin {
        domain: [1; 16],
        operator: [2; 16],
        roster_epoch: 0,
        native_hash: HashAlg::Sha384,
        monitor_header: header(9),
        trusted_ack_headers: vec![header(9)],
    };
    assert!(matches!(
        pin.validate(&ProfileSet::all()),
        Err(MonitorF3Error::InvalidConfig("monitorKeyCannotAck"))
    ));
}

#[test]
fn independent_encoder_is_not_confused_with_alert_bytes() {
    let alert = F3Alert {
        domain: [1; 16],
        account: [2; 16],
        operator: [3; 16],
        roster_epoch: 0,
        subject: id(4),
        unexpected_key: [5; 48],
        algorithm: b"ML-DSA-87".to_vec(),
        expected_keys: id(6),
        evidence: e::b(b"not the production encoder"),
    };
    assert!(alert.encode().unwrap().starts_with(ALERT_TAG));
}
