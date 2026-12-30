use pqvcs_cli_core::ops::test_support::TestDir;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::KernelError;

use super::{
    history_path, lookup_tracking_transitions, record_tracking_transitions, BranchTrackingConfig,
    BranchTrackingTransition, CliError, MAX_HISTORY_ENTRIES,
};

fn test_id(byte: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
}

#[test]
fn round_trip_single_and_multi_branch_transitions() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let op1 = test_id(1);
    assert_eq!(lookup_tracking_transitions(&repo, &op1).unwrap(), None);

    let t1 = vec![BranchTrackingTransition {
        branch: "main".to_owned(),
        before: BranchTrackingConfig::default(),
        after: BranchTrackingConfig {
            remote: Some("origin".to_owned()),
            merge: Some("refs/heads/main".to_owned()),
        },
    }];
    record_tracking_transitions(&repo, &op1, &t1).unwrap();
    assert_eq!(
        lookup_tracking_transitions(&repo, &op1).unwrap(),
        Some(t1.clone())
    );

    let op2 = test_id(2);
    let t2 = vec![
        BranchTrackingTransition {
            branch: "old/feat".to_owned(),
            before: BranchTrackingConfig {
                remote: Some("origin".to_owned()),
                merge: Some("refs/heads/old/feat".to_owned()),
            },
            after: BranchTrackingConfig::default(),
        },
        BranchTrackingTransition {
            branch: "new/feat".to_owned(),
            before: BranchTrackingConfig {
                remote: Some("upstream".to_owned()),
                merge: Some("refs/heads/new/feat".to_owned()),
            },
            after: BranchTrackingConfig {
                remote: Some("origin".to_owned()),
                merge: Some("refs/heads/old/feat".to_owned()),
            },
        },
    ];
    record_tracking_transitions(&repo, &op2, &t2).unwrap();
    assert_eq!(lookup_tracking_transitions(&repo, &op2).unwrap(), Some(t2));
    assert_eq!(lookup_tracking_transitions(&repo, &op1).unwrap(), Some(t1));
}

#[test]
fn history_is_bounded_to_max_entries() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    for i in 0..(MAX_HISTORY_ENTRIES + 10) {
        let op = test_id((i % 250) as u8);
        record_tracking_transitions(
            &repo,
            &op,
            &[BranchTrackingTransition {
                branch: format!("b/{i}"),
                before: BranchTrackingConfig::default(),
                after: BranchTrackingConfig {
                    remote: Some("origin".to_owned()),
                    merge: Some(format!("refs/heads/b/{i}")),
                },
            }],
        )
        .unwrap();
    }
    let entries = super::read_entries_lenient(&repo).unwrap();
    assert_eq!(entries.len(), MAX_HISTORY_ENTRIES);
    assert_eq!(
        lookup_tracking_transitions(&repo, &test_id(0)).unwrap(),
        None
    );
    assert!(
        lookup_tracking_transitions(&repo, &test_id(((MAX_HISTORY_ENTRIES + 9) % 250) as u8))
            .unwrap()
            .is_some()
    );
}

#[test]
fn write_requires_write_lock() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    drop(repo);
    let ro = Repo::open(&dir.0, LockMode::Read).unwrap();
    let err = record_tracking_transitions(
        &ro,
        &test_id(1),
        &[BranchTrackingTransition {
            branch: "main".to_owned(),
            before: BranchTrackingConfig::default(),
            after: BranchTrackingConfig::default(),
        }],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::Kernel(KernelError::InvalidParams(_))
    ));
}

#[test]
fn truncated_or_corrupt_history_skips_gracefully() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let op1 = test_id(1);
    let op2 = test_id(2);
    let t1 = vec![BranchTrackingTransition {
        branch: "main".to_owned(),
        before: BranchTrackingConfig::default(),
        after: BranchTrackingConfig {
            remote: Some("origin".to_owned()),
            merge: Some("refs/heads/main".to_owned()),
        },
    }];
    record_tracking_transitions(&repo, &op1, &t1).unwrap();

    // Append a truncated tail line; op1 remains readable and op2 returns None.
    let path = history_path(&repo);
    let mut raw = std::fs::read(&path).unwrap();
    raw.extend_from_slice(b"transition truncated-no-fields");
    std::fs::write(&path, &raw).unwrap();
    assert_eq!(lookup_tracking_transitions(&repo, &op1).unwrap(), Some(t1));
    assert_eq!(lookup_tracking_transitions(&repo, &op2).unwrap(), None);

    // Completely corrupt header returns None gracefully.
    std::fs::write(&path, b"garbage\n").unwrap();
    assert_eq!(lookup_tracking_transitions(&repo, &op1).unwrap(), None);
}
