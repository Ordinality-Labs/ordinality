use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use aws_lc_rs::digest;
use pqvcs_server_admission::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstallOutcome, GroupInstaller, GroupPaths,
    JournalRootVerifier, Rfc9162FrontierVerifier,
};
use pqvcs_server_admission::object_transfer::{
    object_target_path, ObjectTransfer, ObjectTransferError, ObjectTransferRequest, SliceStream,
    TransferId, TransferLimits, TRANSFER_CAPABILITY_ALL,
};
use pqvcs_server_concealment::concealment_acl::{
    evaluate_concealment_acl, ConcealedScope, ConcealmentAclInput, ConcealmentKeyRoster,
};
use pqvcs_server_error::error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation_test_support::MockFloorFs;
use pqvcs_server_identity::hard_authorization::AcceptanceWindow;
use pqvcs_server_identity::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_identity::identity_replay::{ReplayedKey, PURPOSE_LAND};
use pqvcs_server_identity::identity_v2::PRINCIPAL_HUMAN;
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{crc32c, Descriptor, Hwm, StorageRole, Tuple};
use pqvcs_server_ops::log_bootstrap::header_bytes;
use pqvcs_wire::policy::{Policy, Rule, Voter};

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(payload.len())
        .expect("u32 len")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

fn group_paths() -> GroupPaths {
    GroupPaths::new(
        StoragePath::parse(b"log/journal.bin").unwrap(),
        StoragePath::parse(b"log/hwm.bin").unwrap(),
        StoragePath::parse(b"log/descriptors").unwrap(),
        StoragePath::parse(b"log/quarantine").unwrap(),
    )
    .unwrap()
}

fn bootstrap_mock_fs() -> MockFloorFs {
    let mut fs = MockFloorFs::new();
    let paths = group_paths();
    let header = header_bytes(StorageRole::A);
    let initial_hwm = Hwm {
        tuple: Tuple {
            count: 0,
            end: header.len() as u64,
            root: vec![0; 48],
        },
    }
    .encode(StorageRole::A, NativeHash::Sha384)
    .unwrap();
    fs.objects
        .insert(paths.journal().clone(), (header.to_vec(), 1, 1));
    fs.objects.insert(paths.hwm().clone(), (initial_hwm, 1, 1));
    fs
}

fn make_group_input() -> GroupInstallInput {
    let payload = b"sealed-frame-payload";
    let frame_bytes = frame(payload);
    let mut verifier = Rfc9162FrontierVerifier::new(NativeHash::Sha384);
    verifier.add_frame(0, payload);
    let old = Tuple {
        count: 0,
        end: header_bytes(StorageRole::A).len() as u64,
        root: vec![0; 48],
    };
    let new = Tuple {
        count: 1,
        end: old.end + frame_bytes.len() as u64,
        root: verifier.root().unwrap(),
    };
    GroupInstallInput::new(
        Descriptor {
            old,
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

mod tests {
    use super::*;

    #[test]
    fn group_install_batches_four_immutable_objects_and_deduplicates_sync_dirs() {
        let input = make_group_input();
        let mut installer = GroupInstaller::new(
            bootstrap_mock_fs(),
            group_paths(),
            StorageRole::A,
            NativeHash::Sha384,
            Rfc9162FrontierVerifier::new(NativeHash::Sha384),
        );
        let outcome = installer.install(&input).expect("fresh group install");
        let GroupInstallOutcome::Installed(report) = outcome else {
            panic!("expected Installed outcome");
        };
        assert!(report.descriptor_created);
        assert!(!report.tail_aborted);
        assert_eq!(report.journal_receipt.generation, 1);
        assert_eq!(installer.storage().create_single_calls, 0);
        assert_eq!(installer.storage().create_batch_calls, 1);
        assert_eq!(installer.storage().last_batch_len, 4);
        assert_eq!(installer.storage().sync_dirs_calls.len(), 1);
        let synced = &installer.storage().sync_dirs_calls[0];
        assert_eq!(synced.len(), 4);
        assert!(synced.windows(2).all(|w| w[0] < w[1]));
        let expected_parents: std::collections::BTreeSet<StoragePath> = installer
            .storage()
            .objects
            .keys()
            .filter(|p| *p != group_paths().journal() && *p != group_paths().hwm())
            .map(StoragePath::parent)
            .collect();
        let synced_set: std::collections::BTreeSet<StoragePath> = synced.iter().cloned().collect();
        assert_eq!(synced_set, expected_parents);

        // Mismatched outcomes.len() fails closed before HWM publish.
        let mut bad_fs = bootstrap_mock_fs();
        bad_fs.truncate_outcomes = true;
        let mut bad_installer = GroupInstaller::new(
            bad_fs,
            group_paths(),
            StorageRole::A,
            NativeHash::Sha384,
            Rfc9162FrontierVerifier::new(NativeHash::Sha384),
        );
        let err = bad_installer
            .install(&input)
            .expect_err("truncated outcomes must fail closed");
        assert!(matches!(
            err,
            GroupInstallError::Storage(StorageFailure::Backend(backend))
                if backend.kind() == BackendErrorKind::ProtocolViolation
        ));
    }

    #[derive(Clone)]
    struct CountingSha384Hasher {
        calls: Arc<AtomicUsize>,
    }

    impl ObjectHasher for CountingSha384Hasher {
        fn digest(&self, bytes: &[u8]) -> Digest48 {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let d = digest::digest(&digest::SHA384, bytes);
            let arr: [u8; 48] = d.as_ref().try_into().expect("sha384 48 bytes");
            Digest48::from_array(arr)
        }
    }

    struct SingleKeyRoster(ReplayedKey);

    impl ConcealmentKeyRoster for SingleKeyRoster {
        fn concealment_key_facts(&self, key: &[u8; 48]) -> Option<ReplayedKey> {
            if self.0.key == *key {
                Some(self.0)
            } else {
                None
            }
        }
    }

    #[test]
    fn object_transfer_upload_hashes_once_and_rejects_corrupt_winner() {
        let payload = b"object-transfer-payload-bytes";
        let expected_digest = {
            let d = digest::digest(&digest::SHA384, payload);
            Digest48::from_array(d.as_ref().try_into().unwrap())
        };
        let target = object_target_path(expected_digest);
        let mut storage_bytes = b"objects/".to_vec();
        storage_bytes.extend_from_slice(&target);
        let storage_path = StoragePath::parse(&storage_bytes).unwrap();

        let domain = [1u8; 16];
        let journal = [2u8; 16];
        let repo = [3u8; 16];
        let target_log = [4u8; 16];
        let account = [0x11u8; 16];
        let key = [0x30u8; 48];
        let scope = ConcealedScope {
            domain,
            journal,
            repo: Some(repo),
            target_log,
            policy_epoch: 7,
        };
        let request = HttpRequest {
            signed_header: SignedHeader {
                profile: Profile::Strict,
                algorithm: SignatureAlgorithm::MlDsa87,
                key_ids: vec![key],
            },
            ctx: Ctx {
                domain,
                journal,
                repo: Some(repo),
                target_log,
                policy_epoch: 7,
            },
            method: Method::Post,
            route: b"/v1/objects/transfer".to_vec(),
            body: BodyId {
                algorithm: HashAlgorithm::Sha384,
                digest: vec![6; 48],
            },
            token: [7; 16],
            nonce: [8; 16],
            expires_ms: 2_000,
        };
        let roster = SingleKeyRoster(ReplayedKey {
            account,
            key,
            generation: 1,
            principal_kind: PRINCIPAL_HUMAN,
            purposes: PURPOSE_LAND,
            not_after_ms: 9_000,
            active: true,
        });
        let voter = |seed: u8| {
            let mut typed_pk = Vec::new();
            typed_pk.extend_from_slice(&(9u32).to_be_bytes());
            typed_pk.extend_from_slice(b"ML-DSA-87");
            typed_pk.extend_from_slice(&(2_592u32).to_be_bytes());
            typed_pk.extend_from_slice(&vec![seed; 2_592]);
            Voter {
                account: [seed; 16],
                typed_pk,
                role: 1,
            }
        };
        let policy = Policy {
            domain,
            repo: Some(repo),
            epoch: 7,
            previous: vec![0x77; 48],
            proposer_account: [0x10; 16],
            proposer_key: [0x10; 48],
            update_threshold: 2,
            voters: vec![voter(0x21), voter(0x22)],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules: vec![
                Rule::Grant {
                    purpose: PURPOSE_LAND,
                    account,
                    pattern: b"sha384/**".to_vec(),
                    effect: 1,
                },
                Rule::Merge {
                    pattern: b"**".to_vec(),
                    mode: 1,
                },
            ],
        };

        let make_permit = || {
            evaluate_concealment_acl(ConcealmentAclInput {
                request: &request,
                roster: &roster,
                policy: &policy,
                scope,
                target_path: &target,
                storage_path: storage_path.clone(),
                purpose: PURPOSE_LAND,
                window: AcceptanceWindow {
                    lower_ms: 10,
                    upper_ms: 20,
                },
            })
            .expect("authorized permit")
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let mut transfer = ObjectTransfer::new(
            MockFloorFs::new(),
            CountingSha384Hasher {
                calls: Arc::clone(&calls),
            },
            TransferLimits::interface_default(),
            TRANSFER_CAPABILITY_ALL,
        )
        .expect("transfer");

        let req = ObjectTransferRequest {
            id: TransferId::from_u64(1),
            target_path: target.clone(),
            announced_len: payload.len() as u64,
            expected_digest,
        };
        let mut stream = SliceStream::new(payload);
        let receipt = transfer
            .upload(make_permit(), req.clone(), &mut stream)
            .expect("upload succeeds");
        assert_eq!(receipt.digest, expected_digest);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Corrupt readback winner must still be rejected with CorruptWinner.
        let mut corrupt_fs = MockFloorFs::new();
        corrupt_fs.corrupt_path = Some(storage_path.clone());
        let mut corrupt_transfer = ObjectTransfer::new(
            corrupt_fs,
            CountingSha384Hasher {
                calls: Arc::new(AtomicUsize::new(0)),
            },
            TransferLimits::interface_default(),
            TRANSFER_CAPABILITY_ALL,
        )
        .expect("transfer");
        let mut stream = SliceStream::new(payload);
        let err = corrupt_transfer
            .upload(make_permit(), req, &mut stream)
            .expect_err("corrupt winner must fail");
        assert_eq!(err, ObjectTransferError::CorruptWinner);
    }
}
