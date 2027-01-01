use std::collections::BTreeMap;
use std::fs;

use super::{
    assert_marker_rejected, empty_marker, fault, interrupt_export_at, make_marker_legacy,
    marker_path, op_type, parse_marker, planned_main_commit, real_git, record, remove_marker_line,
    store, write_marker, GitId, GitSyncRecord, HeadState, Marker, ObjectFormat, ObjectId,
    PendingIndex, PendingStage, ResetTarget, Scratch, View,
};
use pqvcs_cli_git::git::import::{has_pending_import, import};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{git_object_id, GitObjectType};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;

pub(super) fn git_trimmed(scratch: &Scratch, args: &[&str]) -> String {
    String::from_utf8(scratch.git(args))
        .unwrap()
        .trim()
        .to_owned()
}

pub(super) fn current_view(scratch: &Scratch) -> View {
    let view_id = scratch.fixture.idx.current_view().unwrap();
    View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap()
}

pub(super) fn build_annotated_tag(
    scratch: &Scratch,
    tag_name: &str,
    target_rev: &ObjectId,
    target_commit_hex: &str,
    message: &str,
    signature: Option<&str>,
) -> (ObjectId, String) {
    let mut body = format!(
        "object {target_commit_hex}\ntype commit\ntag {tag_name}\ntagger Sync Test <sync@ord.invalid> 1700000000 +0000\n\n{message}"
    );
    if let Some(sig) = signature {
        body.push_str(sig);
    }
    let body_bytes = body.into_bytes();
    let raw_oid = git_object_id(ObjectFormat::Sha1, GitObjectType::Tag, &body_bytes);
    let tag = if signature.is_some() {
        let key_pair =
            pqvcs_kernel::crypto::KeyPair::generate(scratch.fixture.repo.config().profile).unwrap();
        Tag::sign(
            target_rev.clone(),
            b"Sync Test <sync@ord.invalid>".to_vec(),
            1_700_000_000_000,
            message.as_bytes().to_vec(),
            Some(body_bytes),
            &key_pair,
        )
        .unwrap()
    } else {
        Tag {
            target: target_rev.clone(),
            tagger: b"Sync Test <sync@ord.invalid>".to_vec(),
            time: 1_700_000_000_000,
            message: message.as_bytes().to_vec(),
            signature: None,
            git_tag_body: Some(body_bytes),
        }
    };
    let tag_obj_id = store(&scratch.fixture.repo, &tag).unwrap();
    (tag_obj_id, hex::encode(raw_oid.bytes()))
}

pub(super) fn record_tag_objects_view(
    scratch: &mut Scratch,
    tags: Vec<(Vec<u8>, ObjectId)>,
    tag_objects: Vec<(Vec<u8>, ObjectId)>,
) {
    let view = current_view(scratch);
    let updated_view = View::new_with_tag_objects(
        view.working_copy.clone(),
        view.branches().to_vec(),
        tags,
        view.workspaces().to_vec(),
        tag_objects,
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

pub(super) fn setup_annotated_tag(scratch: &mut Scratch) {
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

#[test]
fn marker_raw_tag_round_trip_legacy_and_validation() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let sync = ObjectId::of(
        repo.config().hash,
        &GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let commit_id = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let before_tag_id = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
    let planned_tag_id = GitId::new(ObjectFormat::Sha1, &[3; 20]).unwrap();
    let marker = Marker {
        workspace: Some(repo.workspace_name().to_owned()),
        before_head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
        before_head_commit: Some(Some(commit_id.clone())),
        before_refs: Some(BTreeMap::from([
            (b"refs/heads/main".to_vec(), Some(commit_id.clone())),
            (b"refs/tags/v1.0".to_vec(), Some(commit_id.clone())),
        ])),
        before_raw_tags: Some(BTreeMap::from([(
            b"refs/tags/v1.0".to_vec(),
            before_tag_id.clone(),
        )])),
        planned_raw_tags: Some(BTreeMap::from([(
            b"refs/tags/v1.0".to_vec(),
            planned_tag_id.clone(),
        )])),
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Commit(commit_id)),
            sparse: vec![],
            staged: None,
        }),
        ..empty_marker(sync)
    };
    write_marker(repo, &marker).unwrap();
    let path = marker_path(repo);
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.lines().any(|line| line == "index = pending"),
        "index = pending line must remain intact for status.rs"
    );
    assert!(text.contains("before-raw-tag = "));
    assert!(text.contains("planned-raw-tag = "));

    let parsed = parse_marker(repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(parsed.before_raw_tags, marker.before_raw_tags);
    assert_eq!(parsed.planned_raw_tags, marker.planned_raw_tags);

    // Legacy marker without raw tag lines still parses cleanly.
    let without_raw = remove_marker_line(
        &remove_marker_line(&text, "before-raw-tag = "),
        "planned-raw-tag = ",
    );
    fs::write(&path, &without_raw).unwrap();
    let legacy = parse_marker(repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(legacy.before_raw_tags, None);
    assert_eq!(legacy.planned_raw_tags, None);

    // Duplicate before-raw-tag and planned-raw-tag are rejected.
    let dup_before = format!(
        "{text}before-raw-tag = {} {}\n",
        hex::encode(b"refs/tags/v1.0"),
        hex::encode(before_tag_id.bytes())
    );
    assert_marker_rejected(
        repo,
        dup_before.as_bytes(),
        "repeated export marker raw tag",
    );
    let dup_planned = format!(
        "{text}planned-raw-tag = {} {}\n",
        hex::encode(b"refs/tags/v1.0"),
        hex::encode(planned_tag_id.bytes())
    );
    assert_marker_rejected(
        repo,
        dup_planned.as_bytes(),
        "repeated export marker raw tag",
    );

    // before-raw-tag without before-head is rejected.
    let without_head = remove_marker_line(
        &remove_marker_line(&text, "before-head = "),
        "before-ref = ",
    );
    assert_marker_rejected(
        repo,
        without_head.as_bytes(),
        "export marker has before-raw-tag without before-head",
    );
}

#[test]
fn recovery_preserves_new_annotated_tag_raw_oid_and_metadata() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let head_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let view = current_view(&scratch);
    let main_rev = view.branch(b"main").unwrap().clone();
    let sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-SIG\n-----END SSH SIGNATURE-----\n";
    let (tag_obj_id, expected_raw_oid) = build_annotated_tag(
        &scratch,
        "v1.0",
        &main_rev,
        &head_hex,
        "signed release v1.0\n",
        Some(sig),
    );
    record_tag_objects_view(
        &mut scratch,
        vec![(b"v1.0".to_vec(), main_rev)],
        vec![(b"v1.0".to_vec(), tag_obj_id.clone())],
    );

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.before_raw_tags, None);
    assert_eq!(
        marker
            .planned_raw_tags
            .as_ref()
            .and_then(|m| m.get(b"refs/tags/v1.0".as_slice()))
            .map(|id| hex::encode(id.bytes())),
        Some(expected_raw_oid.clone())
    );

    scratch.resume().unwrap();

    assert_eq!(
        git_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1.0"]),
        "tag"
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]),
        expected_raw_oid
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let after = current_view(&scratch);
    assert_eq!(after.tag_object(b"v1.0"), Some(&tag_obj_id));
    let decoded = Tag::decode(&scratch.fixture.repo.store().get(&tag_obj_id).unwrap()).unwrap();
    assert_eq!(decoded.message, b"signed release v1.0\n");
    assert!(
        decoded.signature.is_some(),
        "native tag signature must be preserved"
    );
    assert!(
        decoded
            .git_tag_body
            .as_deref()
            .is_some_and(|b| b.windows(sig.len()).any(|w| w == sig.as_bytes())),
        "Git tag signature block must be preserved"
    );
}

#[test]
fn recovery_preserves_moved_annotated_tag_raw_oid_and_metadata() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);
    let old_raw_oid = git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]);

    // Advance main and export so we know the new commit SHA, then move annotated tag v1.0.
    scratch.save_empty(2);
    scratch.export().unwrap();
    let new_head_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let view = current_view(&scratch);
    let new_main_rev = view.branch(b"main").unwrap().clone();
    let (new_tag_obj_id, expected_new_raw_oid) = build_annotated_tag(
        &scratch,
        "v1.0",
        &new_main_rev,
        &new_head_hex,
        "moved annotated v1.0\n",
        None,
    );
    assert_ne!(old_raw_oid, expected_new_raw_oid);
    record_tag_objects_view(
        &mut scratch,
        vec![(b"v1.0".to_vec(), new_main_rev)],
        vec![(b"v1.0".to_vec(), new_tag_obj_id.clone())],
    );

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    scratch.resume().unwrap();

    assert_eq!(
        git_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1.0"]),
        "tag"
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]),
        expected_new_raw_oid
    );
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(
        current_view(&scratch).tag_object(b"v1.0"),
        Some(&new_tag_obj_id)
    );
}

#[test]
fn recovery_applies_same_commit_annotated_tag_update() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);
    let old_raw_oid = git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]);
    let head_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let view = current_view(&scratch);
    let main_rev = view.branch(b"main").unwrap().clone();

    let (updated_tag_id, expected_new_raw_oid) = build_annotated_tag(
        &scratch,
        "v1.0",
        &main_rev,
        &head_hex,
        "updated message on same commit\n",
        None,
    );
    assert_ne!(old_raw_oid, expected_new_raw_oid);
    record_tag_objects_view(
        &mut scratch,
        vec![(b"v1.0".to_vec(), main_rev)],
        vec![(b"v1.0".to_vec(), updated_tag_id.clone())],
    );

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    scratch.resume().unwrap();

    assert_eq!(
        git_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1.0"]),
        "tag"
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]),
        expected_new_raw_oid
    );
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(
        current_view(&scratch).tag_object(b"v1.0"),
        Some(&updated_tag_id)
    );
}

#[test]
fn recovery_warns_and_does_not_demote_when_target_tag_object_is_missing() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let head_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let view = current_view(&scratch);
    let main_rev = view.branch(b"main").unwrap().clone();
    let (tag_obj_id, expected_raw_oid) = build_annotated_tag(
        &scratch,
        "v1.0",
        &main_rev,
        &head_hex,
        "tag whose loose object disappears\n",
        None,
    );
    record_tag_objects_view(
        &mut scratch,
        vec![(b"v1.0".to_vec(), main_rev)],
        vec![(b"v1.0".to_vec(), tag_obj_id)],
    );

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    // Prune the loose Git tag object before recovery runs.
    let (shard, rest) = expected_raw_oid.split_at(2);
    let loose_tag_path = scratch.git_dir().join("objects").join(shard).join(rest);
    assert!(loose_tag_path.is_file(), "loose tag object should exist");
    fs::remove_file(&loose_tag_path).unwrap();

    scratch.resume().unwrap();

    // Recovery must leave refs/tags/v1.0 absent rather than demoting it to the peeled commit OID.
    let check = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/tags/v1.0"],
    );
    assert!(
        !check.status.success(),
        "missing tag object must not demote refs/tags/v1.0 to lightweight commit ref"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}
