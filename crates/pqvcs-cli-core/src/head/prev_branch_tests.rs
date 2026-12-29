use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;

use super::{previous_attached_branch, replace, write_transition, LocalHead};
use crate::ops::test_support::TestDir;
use crate::repo::Repo;

fn test_id(byte: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
}

#[test]
fn previous_attached_branch_returns_none_without_head_or_history() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let view = View::new(
        test_id(10),
        vec![
            (b"main".to_vec(), test_id(1)),
            (b"feat".to_vec(), test_id(2)),
        ],
    )
    .unwrap();

    assert_eq!(previous_attached_branch(&repo, &view).unwrap(), None);

    replace(&repo, &LocalHead::Attached(b"main".to_vec())).unwrap();
    assert_eq!(previous_attached_branch(&repo, &view).unwrap(), None);
}

#[test]
fn previous_attached_branch_toggles_and_skips_detached_and_deleted() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let view = View::new(
        test_id(10),
        vec![
            (b"main".to_vec(), test_id(1)),
            (b"feat".to_vec(), test_id(2)),
        ],
    )
    .unwrap();

    // First switch from implicit main (before = None) to feat.
    write_transition(
        &repo,
        &test_id(101),
        None,
        &LocalHead::Attached(b"feat".to_vec()),
    )
    .unwrap();
    assert_eq!(
        previous_attached_branch(&repo, &view).unwrap(),
        Some(b"main".to_vec())
    );

    // Switch to a branch that is later deleted, then detach, then back to feat.
    write_transition(
        &repo,
        &test_id(102),
        Some(LocalHead::Attached(b"feat".to_vec())),
        &LocalHead::Attached(b"gone".to_vec()),
    )
    .unwrap();
    write_transition(
        &repo,
        &test_id(103),
        Some(LocalHead::Attached(b"gone".to_vec())),
        &LocalHead::Detached,
    )
    .unwrap();
    // `gone` does not exist in `view`, so scanning skips it and finds `feat`.
    assert_eq!(
        previous_attached_branch(&repo, &view).unwrap(),
        Some(b"feat".to_vec())
    );

    // Switch back to `feat`: scanning skips `Detached`, `gone` (missing),
    // and `feat` (matches current), landing on implicit `main`.
    write_transition(
        &repo,
        &test_id(104),
        Some(LocalHead::Detached),
        &LocalHead::Attached(b"feat".to_vec()),
    )
    .unwrap();
    assert_eq!(
        previous_attached_branch(&repo, &view).unwrap(),
        Some(b"main".to_vec())
    );
}
