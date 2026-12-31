use aws_lc_rs::digest;
use pqvcs_server_error::error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation_test_support::MockFloorFs;
use pqvcs_server_identity::checkpoint_v2::{CheckpointKind, CheckpointPin};
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_witness::publication_pair::{
    PublicationCadence, PublicationCause, PublicationCut, PublicationOutcome, PublicationPairError,
    PublicationPairInput, PublicationPairPublisher, PublicationPaths, PublicationPins,
};

const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const STRICT: &[u8] = b"pqvcs-profile-strict-v1";
const ALG_STRICT: &[u8] = b"ML-DSA-87";

struct ShaHasher;

impl NativeHasher for ShaHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

fn b(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("u32 len")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn sh() -> Vec<u8> {
    let mut out = b(STRICT);
    out.extend(b(ALG_STRICT));
    out.extend((1u32).to_be_bytes());
    out.extend(b(&[7; 48]));
    out
}

#[allow(clippy::too_many_arguments)]
fn checkpoint(
    log: [u8; 16],
    kind: u64,
    size: u64,
    root: u8,
    serial: u64,
    position: u64,
    anchor_index: u64,
    anchor_hash: &[u8],
    time_ms: u64,
) -> Vec<u8> {
    let id = |fill: u8| [b(b"sha384"), b(&[fill; 48])].concat();
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh(),
        b(&DOMAIN),
        b(&log),
        u64be(kind),
        b(STRICT),
        b(b"sha384"),
        b(&[0x20; 48]),
        u64be(0),
        u64be(size),
        id(root),
        u64be(40),
        id(0x31),
        u64be(7),
        id(0x32),
        u64be(serial),
        u64be(position),
        b(ORIGIN),
        u64be(anchor_index),
        b(anchor_hash),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

fn make_pair(serial: u64, anchor_pos: u64, time_ms: u64, root: u8) -> (Vec<u8>, Vec<u8>) {
    let anchor = checkpoint(
        IDENTITY_LOG,
        2,
        7,
        0x32,
        serial,
        anchor_pos,
        0,
        &[],
        time_ms,
    );
    let anchor_digest = sha384(&anchor);
    let dependent = checkpoint(
        JOURNAL_LOG,
        3,
        40,
        root,
        serial,
        anchor_pos + 1,
        anchor_pos,
        &anchor_digest,
        time_ms,
    );
    (anchor, dependent)
}

fn make_cut() -> PublicationCut {
    PublicationCut {
        identity_size: 7,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
        cut_size: 40,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
    }
}

fn make_publisher(fs: MockFloorFs) -> PublicationPairPublisher<MockFloorFs> {
    let paths = PublicationPaths::new(
        StoragePath::parse(b"pub/pair-state.bin").unwrap(),
        StoragePath::parse(b"pub/head.bin").unwrap(),
        StoragePath::parse(b"pub/leaves").unwrap(),
    )
    .unwrap();
    let pins = PublicationPins {
        identity: CheckpointPin {
            domain: DOMAIN,
            log: IDENTITY_LOG,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain: DOMAIN,
            log: JOURNAL_LOG,
            kind: CheckpointKind::AuthorityJournal,
        },
        origin: ORIGIN.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::all(),
    };
    PublicationPairPublisher::new(
        fs,
        paths,
        pins,
        PublicationCadence::default_delta().unwrap(),
        0,
    )
    .unwrap()
}

#[test]
fn publication_pair_batches_leaves_and_subtrees_with_deduplicated_sync_dirs() {
    let cut = make_cut();
    let (anchor, dependent) = make_pair(1, 0, 1_000, 0x31);
    let mut publisher = make_publisher(MockFloorFs::new());
    let outcome = publisher
        .publish_pair(
            1_000,
            PublicationCause::DependentActivity,
            PublicationPairInput {
                anchor_payload: &anchor,
                dependent_payload: &dependent,
                cut: &cut,
            },
            &ShaHasher,
        )
        .expect("fresh pair publish");
    assert!(matches!(outcome, PublicationOutcome::Published(_)));
    assert_eq!(publisher.storage().create_single_calls, 0);
    assert_eq!(publisher.storage().create_batch_calls, 1);
    // 2 leaves + 1 interior subtree node (width 2).
    assert_eq!(publisher.storage().last_batch_len, 3);
    assert_eq!(publisher.storage().sync_dirs_calls.len(), 1);
    assert_eq!(
        publisher.storage().sync_dirs_calls[0],
        vec![
            StoragePath::parse(b"pub/leaves").unwrap(),
            StoragePath::parse(b"pub/leaves/nodes").unwrap(),
        ]
    );

    // Second pair adds 2 leaves + 2 interior subtree nodes (width 2 and width 4) in one batch.
    let (anchor2, dependent2) = make_pair(2, 2, 2_000, 0x31);
    let outcome2 = publisher
        .publish_pair(
            2_000,
            PublicationCause::DependentActivity,
            PublicationPairInput {
                anchor_payload: &anchor2,
                dependent_payload: &dependent2,
                cut: &cut,
            },
            &ShaHasher,
        )
        .expect("second pair publish");
    assert!(matches!(outcome2, PublicationOutcome::Published(_)));
    assert_eq!(publisher.storage().create_single_calls, 0);
    assert_eq!(publisher.storage().create_batch_calls, 2);
    assert_eq!(publisher.storage().last_batch_len, 4);
    assert_eq!(publisher.storage().sync_dirs_calls.len(), 2);

    // Mismatched outcomes.len() fails closed with ProtocolViolation.
    let mut bad_fs = MockFloorFs::new();
    bad_fs.truncate_outcomes = true;
    let mut bad_pub = make_publisher(bad_fs);
    let err = bad_pub
        .publish_pair(
            1_000,
            PublicationCause::DependentActivity,
            PublicationPairInput {
                anchor_payload: &anchor,
                dependent_payload: &dependent,
                cut: &cut,
            },
            &ShaHasher,
        )
        .expect_err("truncated outcomes must fail closed");
    assert!(matches!(
        err,
        PublicationPairError::Storage(StorageFailure::Backend(backend))
            if backend.kind() == BackendErrorKind::ProtocolViolation
    ));

    // Corrupt leaf readback returns ForkHaltOccupiedLeaf.
    let paths = PublicationPaths::new(
        StoragePath::parse(b"pub/pair-state.bin").unwrap(),
        StoragePath::parse(b"pub/head.bin").unwrap(),
        StoragePath::parse(b"pub/leaves").unwrap(),
    )
    .unwrap();
    let mut corrupt_fs = MockFloorFs::new();
    corrupt_fs.corrupt_path = Some(paths.leaf_path(1).unwrap());
    let mut corrupt_pub = make_publisher(corrupt_fs);
    let err = corrupt_pub
        .publish_pair(
            1_000,
            PublicationCause::DependentActivity,
            PublicationPairInput {
                anchor_payload: &anchor,
                dependent_payload: &dependent,
                cut: &cut,
            },
            &ShaHasher,
        )
        .expect_err("corrupt leaf must halt");
    assert_eq!(
        err,
        PublicationPairError::ForkHaltOccupiedLeaf { position: 1 }
    );
}
