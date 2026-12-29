use super::{
    fault, interrupt_export_at, make_marker_legacy, marker_path, op_type, planned_main_commit,
    real_git, record, ObjectId, Scratch, View,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

fn setup_annotated_tag(scratch: &mut Scratch) {
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["tag", "-a", "v1.0", "-m", "annotated release"]);
    let raw_tag_oid = String::from_utf8(scratch.git(&["rev-parse", "refs/tags/v1.0"]))
        .unwrap()
        .trim()
        .to_owned();
    let peeled_oid = String::from_utf8(scratch.git(&["rev-parse", "refs/tags/v1.0^{commit}"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(raw_tag_oid, peeled_oid, "tag must be annotated");

    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
}

fn record_tag_view(scratch: &mut Scratch, tags: Vec<(Vec<u8>, ObjectId)>) {
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let current_view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let updated_view = View::new_with_workspaces(
        current_view.working_copy.clone(),
        current_view.branches().to_vec(),
        tags,
        Vec::new(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::TAG,
        &updated_view,
        &[],
        None,
    )
    .unwrap();
}

#[test]
fn recovery_updates_annotated_tag_using_raw_tag_oid() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);

    // Advance main and point the imported tag v1.0 at the new commit.
    scratch.save_empty(2);
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let current_view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let new_main_rev = current_view.branch(b"main").unwrap().clone();
    record_tag_view(&mut scratch, vec![(b"v1.0".to_vec(), new_main_rev)]);

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let expected = planned_main_commit(&scratch);

    scratch.resume().unwrap();

    let expected_hex = format!("{}\n", hex::encode(expected.bytes()));
    assert_eq!(
        scratch.git(&["rev-parse", "refs/tags/v1.0"]),
        expected_hex.as_bytes()
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_deletes_annotated_tag_using_raw_tag_oid() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);

    // Delete v1.0 from the Ordinality view.
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let current_view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(current_view.tag(b"v1.0").is_some());
    record_tag_view(&mut scratch, Vec::new());

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);

    scratch.resume().unwrap();

    let check = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/tags/v1.0"],
    );
    assert!(
        !check.status.success(),
        "annotated tag should be deleted after recovery"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_recovery_updates_annotated_tag_using_raw_tag_oid() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);

    scratch.save_empty(2);
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let current_view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let new_main_rev = current_view.branch(b"main").unwrap().clone();
    record_tag_view(&mut scratch, vec![(b"v1.0".to_vec(), new_main_rev)]);

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    let expected = planned_main_commit(&scratch);

    scratch.resume().unwrap();

    let expected_hex = format!("{}\n", hex::encode(expected.bytes()));
    assert_eq!(
        scratch.git(&["rev-parse", "refs/tags/v1.0"]),
        expected_hex.as_bytes()
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_recovery_deletes_annotated_tag_using_raw_tag_oid() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);

    let view_id = scratch.fixture.idx.current_view().unwrap();
    let current_view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(current_view.tag(b"v1.0").is_some());
    record_tag_view(&mut scratch, Vec::new());

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);

    scratch.resume().unwrap();

    let check = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/tags/v1.0"],
    );
    assert!(
        !check.status.success(),
        "annotated tag should be deleted after legacy recovery"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}
