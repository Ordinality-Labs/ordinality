//! Focused tests for streaming backup journal hashing and narrowed scope locking
//! in `BackupCustodyService` / `BackupCustodyDaemon`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use aws_lc_rs::hmac;
use pqvcs_hosted_net::{HostedRequest, HostedScope, PeerRole, ServiceHandler, TransportError};
use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request, encode_u64_field, BackupCustodyDaemon,
    BackupCustodyService, ACTION_APPEND_JOURNAL, ACTION_PUT_FLOORS, ACTION_PUT_KEY,
    ACTION_PUT_SNAPSHOT, ACTION_RESTORE_VERIFY, BACKUP_RESPONSE_TAG,
};
use pqvcs_hosted_service::daemon_config::hex_encode;
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_wire::sha384;

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-backup-restore-verify-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn restore_verify_streaming_digest_matches_canonical_reference_and_detects_tampering() {
    let dir = test_dir("streaming-digest");
    let secret = [0x42u8; 32];
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).unwrap();
    let wire = HostedScope::new([3; 16], [3; 16], [3; 16], [3; 16], "target").unwrap();
    let scope = canonical_scope_digest(&wire);
    let snapshot_id = [0x55u8; 48];
    let snapshot_bytes = b"sealed-snapshot-payload-v1".to_vec();
    let journal_entries: Vec<Vec<u8>> = (1u64..=5)
        .map(|seq| format!("sealed-journal-entry-{seq}-payload").into_bytes())
        .collect();
    let floors_bytes = b"safety-floors-payload-v1".to_vec();

    daemon
        .dispatch(
            &encode_request(ACTION_PUT_KEY, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_bytes_field(out, &[0x11; 32]);
            }),
            &scope,
        )
        .unwrap();
    daemon
        .dispatch(
            &encode_request(ACTION_PUT_SNAPSHOT, |out| {
                encode_key_field(out, &scope);
                encode_key_field(out, &snapshot_id);
                encode_u64_field(out, 1);
                encode_u64_field(out, 1);
                encode_bytes_field(out, &snapshot_bytes);
            }),
            &scope,
        )
        .unwrap();
    let mut prior = [0u8; 48];
    for (idx, entry) in journal_entries.iter().enumerate() {
        let seq = (idx as u64) + 1;
        daemon
            .dispatch(
                &encode_request(ACTION_APPEND_JOURNAL, |out| {
                    encode_key_field(out, &scope);
                    encode_u64_field(out, seq);
                    encode_key_field(out, &prior);
                    encode_bytes_field(out, entry);
                }),
                &scope,
            )
            .unwrap();
        prior = sha384(entry);
    }
    daemon
        .dispatch(
            &encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &scope);
                encode_u64_field(out, 1);
                encode_bytes_field(out, &floors_bytes);
            }),
            &scope,
        )
        .unwrap();

    let floors_record = fs::read(daemon.floors_path(&scope)).unwrap();
    let expected_receipt = |through_sequence: u64| -> [u8; 48] {
        let mut chain_input = Vec::new();
        for entry in journal_entries.iter().take(through_sequence as usize) {
            chain_input.extend_from_slice(&sha384(entry));
        }
        let mut fields = Vec::new();
        let _ = put_b(&mut fields, &scope);
        let _ = put_b(&mut fields, &snapshot_id);
        let _ = put_b(&mut fields, &sha384(&snapshot_bytes));
        let _ = put_b(&mut fields, &sha384(&chain_input));
        let _ = put_b(&mut fields, &sha384(&floors_record));
        put_u64(&mut fields, through_sequence);
        let mut statement = Vec::from(b"pqvcs/m8/backup-coverage-receipt/v1\0".as_slice());
        put_u64(&mut statement, ACTION_RESTORE_VERIFY);
        let _ = put_b(&mut statement, &fields);
        let key = hmac::Key::new(hmac::HMAC_SHA384, &secret);
        let tag = hmac::sign(&key, &statement);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    };

    let service = BackupCustodyService::new(daemon);

    for through_sequence in [5u64, 3u64] {
        let payload = encode_request(ACTION_RESTORE_VERIFY, |out| {
            encode_key_field(out, &scope);
            encode_key_field(out, &snapshot_id);
            encode_u64_field(out, through_sequence);
        });
        let resp = service
            .handle_authenticated(
                PeerRole::Client,
                "actor",
                HostedRequest {
                    scope: wire.clone(),
                    operation: "restore".into(),
                    request_id: format!("rv-{through_sequence}").into_bytes(),
                    expected_revision: 0,
                    payload,
                },
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        let mut reader = Reader::new(&resp.result);
        reader.tag(BACKUP_RESPONSE_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), ACTION_RESTORE_VERIFY);
        assert_eq!(reader.k().unwrap(), expected_receipt(through_sequence));
        assert_eq!(reader.u64().unwrap(), through_sequence);
    }

    let incomplete_err = service
        .handle_authenticated(
            PeerRole::Client,
            "actor",
            HostedRequest {
                scope: wire.clone(),
                operation: "restore".into(),
                request_id: b"rv-incomplete".to_vec(),
                expected_revision: 0,
                payload: encode_request(ACTION_RESTORE_VERIFY, |out| {
                    encode_key_field(out, &scope);
                    encode_key_field(out, &snapshot_id);
                    encode_u64_field(out, 6);
                }),
            },
        )
        .unwrap_err();
    assert_eq!(
        incomplete_err,
        TransportError::Rejected("ERR_M8_BACKUP_RESTORE_INCOMPLETE".to_owned())
    );

    let rv_5_payload = encode_request(ACTION_RESTORE_VERIFY, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snapshot_id);
        encode_u64_field(out, 5);
    });

    // Tampered journal entry file must fail with ERR_M8_BACKUP_OBJECT_CORRUPT.
    let entry_path = dir
        .join("journal")
        .join(hex_encode(&scope))
        .join(format!("{:016x}.entry", 3u64));
    let original_entry = fs::read(&entry_path).unwrap();
    let mut tampered_entry = original_entry.clone();
    tampered_entry[0] ^= 0xFF;
    fs::write(&entry_path, &tampered_entry).unwrap();
    let err = service
        .handle_authenticated(
            PeerRole::Client,
            "actor",
            HostedRequest {
                scope: wire.clone(),
                operation: "restore".into(),
                request_id: b"rv-tampered-journal".to_vec(),
                expected_revision: 0,
                payload: rv_5_payload.clone(),
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        TransportError::Rejected("ERR_M8_BACKUP_OBJECT_CORRUPT".to_owned())
    );
    fs::write(&entry_path, &original_entry).unwrap();

    // Tampered journal .sha384 sidecar must fail with ERR_M8_BACKUP_OBJECT_CORRUPT.
    let sidecar_path = entry_path.with_extension("sha384");
    let original_sidecar = fs::read(&sidecar_path).unwrap();
    let mut tampered_sidecar = original_sidecar.clone();
    tampered_sidecar[0] ^= 0xFF;
    fs::write(&sidecar_path, &tampered_sidecar).unwrap();
    let err = service
        .handle_authenticated(
            PeerRole::Client,
            "actor",
            HostedRequest {
                scope: wire.clone(),
                operation: "restore".into(),
                request_id: b"rv-tampered-sidecar".to_vec(),
                expected_revision: 0,
                payload: rv_5_payload.clone(),
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        TransportError::Rejected("ERR_M8_BACKUP_OBJECT_CORRUPT".to_owned())
    );
    fs::write(&sidecar_path, &original_sidecar).unwrap();

    // Tampered snapshot file must fail with ERR_M8_BACKUP_OBJECT_CORRUPT.
    let snap_path = dir
        .join("snapshots")
        .join(hex_encode(&scope))
        .join(hex_encode(&snapshot_id));
    let original_snap = fs::read(&snap_path).unwrap();
    let mut tampered_snap = original_snap.clone();
    tampered_snap[0] ^= 0xFF;
    fs::write(&snap_path, &tampered_snap).unwrap();
    let err = service
        .handle_authenticated(
            PeerRole::Client,
            "actor",
            HostedRequest {
                scope: wire.clone(),
                operation: "restore".into(),
                request_id: b"rv-tampered-snap".to_vec(),
                expected_revision: 0,
                payload: rv_5_payload.clone(),
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        TransportError::Rejected("ERR_M8_BACKUP_OBJECT_CORRUPT".to_owned())
    );
    fs::write(&snap_path, &original_snap).unwrap();

    // Missing floors file must fail with ERR_M8_BACKUP_FLOORS_ABSENT.
    let floors_path = dir.join("floors").join(hex_encode(&scope));
    fs::remove_file(&floors_path).unwrap();
    let err = service
        .handle_authenticated(
            PeerRole::Client,
            "actor",
            HostedRequest {
                scope: wire,
                operation: "restore".into(),
                request_id: b"rv-missing-floors".to_vec(),
                expected_revision: 0,
                payload: rv_5_payload,
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        TransportError::Rejected("ERR_M8_BACKUP_FLOORS_ABSENT".to_owned())
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn backup_restore_verify_allows_concurrent_same_scope_writes() {
    let dir = test_dir("same-scope-concurrency");
    let secret = [11u8; 32];
    let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).unwrap();
    let service = Arc::new(BackupCustodyService::new(daemon));

    let scope_a = HostedScope::new([7; 16], [7; 16], [7; 16], [7; 16], "scope-7").unwrap();
    let digest_a = canonical_scope_digest(&scope_a);
    let snap_id = [0x44u8; 48];
    let initial_journal_len = 96u64;

    service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"seed-key".to_vec(),
                expected_revision: 0,
                payload: encode_request(ACTION_PUT_KEY, |out| {
                    encode_key_field(out, &digest_a);
                    encode_u64_field(out, 1);
                    encode_bytes_field(out, &[5u8; 32]);
                }),
            },
        )
        .unwrap();
    service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"seed-snap".to_vec(),
                expected_revision: 0,
                payload: encode_request(ACTION_PUT_SNAPSHOT, |out| {
                    encode_key_field(out, &digest_a);
                    encode_key_field(out, &snap_id);
                    encode_u64_field(out, 1);
                    encode_u64_field(out, 1);
                    encode_bytes_field(out, &vec![0xBB; 16 * 1024]);
                }),
            },
        )
        .unwrap();
    let mut prior = [0u8; 48];
    for seq in 1..=initial_journal_len {
        let entry = vec![seq as u8; 16 * 1024];
        let next_prior = sha384(&entry);
        service
            .handle_authenticated(
                PeerRole::Client,
                "tenant-a",
                HostedRequest {
                    scope: scope_a.clone(),
                    operation: "archive".into(),
                    request_id: format!("seed-j-{seq}").into_bytes(),
                    expected_revision: 0,
                    payload: encode_request(ACTION_APPEND_JOURNAL, |out| {
                        encode_key_field(out, &digest_a);
                        encode_u64_field(out, seq);
                        encode_key_field(out, &prior);
                        encode_bytes_field(out, &entry);
                    }),
                },
            )
            .unwrap();
        prior = next_prior;
    }
    service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a.clone(),
                operation: "archive".into(),
                request_id: b"seed-floors".to_vec(),
                expected_revision: 0,
                payload: encode_request(ACTION_PUT_FLOORS, |out| {
                    encode_key_field(out, &digest_a);
                    encode_u64_field(out, 1);
                    encode_bytes_field(out, b"floors-v1");
                }),
            },
        )
        .unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let restore_done = Arc::new(AtomicBool::new(false));
    let same_scope_writes_while_restoring = Arc::new(AtomicUsize::new(0));

    let svc_r = Arc::clone(&service);
    let bar_r = Arc::clone(&barrier);
    let done_r = Arc::clone(&restore_done);
    let sc_r = scope_a.clone();
    let t_restore = thread::spawn(move || {
        bar_r.wait();
        for i in 0..8u64 {
            let resp = svc_r
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-a",
                    HostedRequest {
                        scope: sc_r.clone(),
                        operation: "restore".into(),
                        request_id: format!("same-scope-rv-{i}").into_bytes(),
                        expected_revision: 0,
                        payload: encode_request(ACTION_RESTORE_VERIFY, |out| {
                            encode_key_field(out, &digest_a);
                            encode_key_field(out, &snap_id);
                            encode_u64_field(out, initial_journal_len);
                        }),
                    },
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
            let mut reader = Reader::new(&resp.result);
            reader.tag(BACKUP_RESPONSE_TAG).unwrap();
            assert_eq!(reader.u64().unwrap(), ACTION_RESTORE_VERIFY);
            let _receipt = reader.k().unwrap();
            assert_eq!(reader.u64().unwrap(), initial_journal_len);
        }
        done_r.store(true, Ordering::Release);
    });

    let svc_w = Arc::clone(&service);
    let bar_w = Arc::clone(&barrier);
    let done_w = Arc::clone(&restore_done);
    let writes_w = Arc::clone(&same_scope_writes_while_restoring);
    let sc_w = scope_a.clone();
    let extra_writes = 8u64;
    let t_writer = thread::spawn(move || {
        bar_w.wait();
        let mut cur_prior = prior;
        for step in 1..=extra_writes {
            let seq = initial_journal_len + step;
            let entry = format!("concurrent-same-scope-entry-{seq}").into_bytes();
            let next_prior = sha384(&entry);
            let append_resp = svc_w
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-a",
                    HostedRequest {
                        scope: sc_w.clone(),
                        operation: "archive".into(),
                        request_id: format!("same-scope-append-{seq}").into_bytes(),
                        expected_revision: 0,
                        payload: encode_request(ACTION_APPEND_JOURNAL, |out| {
                            encode_key_field(out, &digest_a);
                            encode_u64_field(out, seq);
                            encode_key_field(out, &cur_prior);
                            encode_bytes_field(out, &entry);
                        }),
                    },
                )
                .unwrap();
            assert_eq!(append_resp.outcome, "host-accepted");
            cur_prior = next_prior;

            let floor_rev = 1 + step;
            let floor_resp = svc_w
                .handle_authenticated(
                    PeerRole::Client,
                    "tenant-a",
                    HostedRequest {
                        scope: sc_w.clone(),
                        operation: "archive".into(),
                        request_id: format!("same-scope-floors-{floor_rev}").into_bytes(),
                        expected_revision: 0,
                        payload: encode_request(ACTION_PUT_FLOORS, |out| {
                            encode_key_field(out, &digest_a);
                            encode_u64_field(out, floor_rev);
                            encode_bytes_field(out, format!("floors-v{floor_rev}").as_bytes());
                        }),
                    },
                )
                .unwrap();
            assert_eq!(floor_resp.outcome, "host-accepted");

            if !done_w.load(Ordering::Acquire) {
                writes_w.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    t_restore.join().unwrap();
    t_writer.join().unwrap();

    assert!(
        same_scope_writes_while_restoring.load(Ordering::Relaxed) > 0,
        "same-scope writes should make progress concurrently while restore_verify hashes immutable objects"
    );

    let final_seq = initial_journal_len + extra_writes;
    let final_rv = service
        .handle_authenticated(
            PeerRole::Client,
            "tenant-a",
            HostedRequest {
                scope: scope_a,
                operation: "restore".into(),
                request_id: b"same-scope-rv-final".to_vec(),
                expected_revision: 0,
                payload: encode_request(ACTION_RESTORE_VERIFY, |out| {
                    encode_key_field(out, &digest_a);
                    encode_key_field(out, &snap_id);
                    encode_u64_field(out, final_seq);
                }),
            },
        )
        .unwrap();
    assert_eq!(final_rv.outcome, "host-accepted");

    let _ = fs::remove_dir_all(dir);
}
