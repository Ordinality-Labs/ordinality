use super::{
    commit_on_ref, fs, marker_path, op_type, parse_marker, real_git, record, ObjectFormat, Scratch,
    View,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn recovery_after_recorded_export_imports_fast_forward_commit_without_parking() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);

    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    scratch.export().unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let exported_sync_id = marker
        .exported
        .clone()
        .expect("recorded export with locked index must set marker.exported");
    assert!(marker.index.is_some(), "the locked index stays pending");

    // Clean Git fast-forward commit B -> C on HEAD branch while index reset is pending.
    let commit_c = commit_on_ref(&scratch, "refs/heads/main", "post-export fast-forward C");

    // First retry imports C cleanly against post-export baseline B without parking.
    scratch.resume().unwrap();
    assert_eq!(scratch.main().as_deref(), Some(commit_c.as_str()));
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let parked_count = view
        .branches()
        .iter()
        .filter(|(name, _)| name.starts_with(b"parked:main:"))
        .count();
    assert_eq!(
        parked_count, 0,
        "clean post-export fast-forward commit must not be parked"
    );
    let parked_ref = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/ord/parked/main/1"],
    );
    assert!(
        !parked_ref.status.success(),
        "clean post-export fast-forward commit must not create a parked Git ref: {parked_ref:?}"
    );
    let reconciled_sync_id = scratch
        .fixture
        .idx
        .git_syncs()
        .last()
        .cloned()
        .expect("recovery import must record a new GitSyncRecord at C");
    assert_ne!(
        reconciled_sync_id, exported_sync_id,
        "recovery import must advance the latest GitSyncRecord past exported"
    );
    fs::remove_file(&lock).unwrap();
}

#[test]
fn recovery_after_recorded_export_reconciles_exported_branch_across_pending_retries() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    // Create branch `topic` at A and import it so the next export advances both
    // `main` and `topic` from A -> B while index reset stays pending on `main`.
    scratch.git(&["branch", "topic"]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    scratch.save_empty(2);
    // Advance `topic` to `main`'s new revision B in the View as well so the export
    // moves both `main` and `topic` from A -> B.
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let rev_b = view.branch(b"main").unwrap().clone();
    let updated_view = View::new(
        view.working_copy.clone(),
        vec![
            (b"main".to_vec(), rev_b.clone()),
            (b"topic".to_vec(), rev_b.clone()),
        ],
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &updated_view,
        &[rev_b, view.working_copy],
        None,
    )
    .unwrap();

    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    scratch.export().unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let exported_sync_id = marker
        .exported
        .clone()
        .expect("recorded export with locked index must set marker.exported");
    assert!(marker.index.is_some(), "the locked index stays pending");

    // Clean Git fast-forward commit B -> C on exported branch `topic` while index stays locked.
    let commit_c = commit_on_ref(&scratch, "refs/heads/topic", "post-export fast-forward C");

    // First retry while index.lock is still held: imports C cleanly without parking.
    scratch.resume().unwrap();
    assert!(
        marker_path(&scratch.fixture.repo).exists(),
        "index reset remains pending while index.lock is held"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        commit_c
    );
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        !view
            .branches()
            .iter()
            .any(|(name, _)| name.starts_with(b"parked:topic:")),
        "clean post-export fast-forward commit on topic must not be parked"
    );
    let reconciled_sync_id = scratch
        .fixture
        .idx
        .git_syncs()
        .last()
        .cloned()
        .expect("recovery import must record a new GitSyncRecord at C");
    assert_ne!(reconciled_sync_id, exported_sync_id);
    let _ = scratch.fixture.idx.take_git_recovery_interference();

    // Second retry while index.lock is still held and Git remains at C:
    // compares C against reconciled baseline C, reports zero interference, and
    // does not suppress future exports.
    scratch.resume().unwrap();
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert!(
        !scratch.fixture.idx.take_git_recovery_interference(),
        "second retry with no new Git edits must not flag interference"
    );
    assert_eq!(
        scratch.fixture.idx.git_syncs().last(),
        Some(&reconciled_sync_id),
        "second retry with no new Git edits must not record another import sync"
    );

    // Another clean commit C -> D on `topic`, then release lock and finish recovery.
    let commit_d = commit_on_ref(&scratch, "refs/heads/topic", "post-export fast-forward D");
    fs::remove_file(&lock).unwrap();
    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    let _ = scratch.fixture.idx.take_git_recovery_interference();

    // Verify `topic` stays at D unparked after exporting the recovered View.
    scratch.export().unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        commit_d
    );
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        !view
            .branches()
            .iter()
            .any(|(name, _)| name.starts_with(b"parked:topic:")),
        "no parked topic revisions should be created across pending retries"
    );

    // Verify a subsequent export is not suppressed.
    let main_before = scratch.main().unwrap();
    scratch.save_empty(3);
    scratch.export().unwrap();
    assert_ne!(
        scratch.main().as_deref(),
        Some(main_before.as_str()),
        "subsequent export must not be suppressed"
    );
}
