use pqvcs_hosted_net::{HostedRequest, TransportError};
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_hosted_store::recovery::{
    recovery_genesis, CustodyReceipt, IndependentRecoveryCustodian, RecoveryError,
    RecoveryJournalHead, SafetyFloors, SealedJournalEntry, SealedSnapshot, SignedSafetyFloors,
};
use pqvcs_wire::sha384;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request, encode_signed_safety_floors,
    encode_u64_field, BackupCustodyCoverageCustodian, BackupCustodyDaemon,
    BackupCustodyReceiptVerifier, BackupCustodyService, ACTION_APPEND_JOURNAL, ACTION_JOURNAL_HEAD,
    ACTION_PUT_FLOORS, ACTION_PUT_KEY, ACTION_PUT_SNAPSHOT, ACTION_READ_FLOORS,
    ACTION_READ_JOURNAL, ACTION_RESTORE_VERIFY, MAX_READ_BYTES,
};

fn root(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("pqvcs-backup-{name}-{}", std::process::id()))
}

#[test]
fn journal_chain_is_contiguous_and_exact_retry_is_inert() {
    let dir = root("journal");
    let _ = fs::remove_dir_all(&dir);
    let daemon = BackupCustodyDaemon::new(dir.clone(), &[7; 32]).unwrap();
    let wire_scope =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target").unwrap();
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
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "scope-a").unwrap();
    let scope_b =
        pqvcs_hosted_net::HostedScope::new([2; 16], [2; 16], [2; 16], [2; 16], "scope-b").unwrap();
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
    let wire =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target").unwrap();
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
    let wire =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target").unwrap();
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
    ) -> Result<RecoveryJournalHead, pqvcs_server_error::StorageFailure> {
        Ok(self.head)
    }

    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        _receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, pqvcs_server_error::StorageFailure> {
        if entry.scope != self.scope {
            return Err(pqvcs_server_error::StorageFailure::PermissionDenied);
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
    ) -> Result<[u8; 48], pqvcs_server_error::StorageFailure> {
        Ok(snapshot.manifest.id())
    }

    fn load_recovery_snapshot(
        &mut self,
        _snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, pqvcs_server_error::StorageFailure> {
        Ok(None)
    }

    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, pqvcs_server_error::StorageFailure> {
        Ok(self
            .entries
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn record_recovery_key_rotation(
        &mut self,
        _key: &pqvcs_hosted_store::recovery::WrappedRecoveryKey,
    ) -> Result<(), pqvcs_server_error::StorageFailure> {
        Ok(())
    }

    fn begin_quarantine_restore(
        &mut self,
        _restore_id: &[u8],
        _snapshot_id: &[u8; 48],
    ) -> Result<u64, pqvcs_server_error::StorageFailure> {
        Ok(1)
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        _ready: &pqvcs_hosted_store::recovery::ReadyRestore,
    ) -> Result<(), pqvcs_server_error::StorageFailure> {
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
    let wire =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target").unwrap();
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
    let wire =
        pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target").unwrap();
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
