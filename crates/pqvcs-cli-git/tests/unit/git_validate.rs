use pqvcs_cli_git::git::mapping::Mapping;
use pqvcs_cli_git::git::validate::{
    validate_commit_record, validate_git_link, validate_sync_revisions, BridgeViolation,
};
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord, ObjectFormat,
    Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;
use std::collections::{HashMap, HashSet};

use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::hash::HashAlgorithm;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

fn oid(tag: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
}

fn make_change(tag: u8, parents: Vec<ObjectId>) -> Change {
    Change {
        id: ChangeId([tag; 16]),
        parents,
        predecessors: Vec::new(),
        tree: oid(200),
        description: b"msg\n".to_vec(),
        time: 0,
    }
}

fn make_body(
    format: ObjectFormat,
    parents: &[GitId],
    change_header: Option<ChangeId>,
    message: &str,
) -> Vec<u8> {
    let tree = git_object_id(format, GitObjectType::Tree, b"");
    let mut body = format!("tree {}\n", hex::encode(tree.bytes()));
    for parent in parents {
        body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
    }
    body.push_str(
        "author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n",
    );
    if let Some(id) = change_header {
        body.push_str(&format!("ord-change {}\n", id.render()));
    }
    body.push_str(&format!("\n{message}\n"));
    body.into_bytes()
}

#[test]
fn validates_boundary_parents_and_non_boundary_parent_order() {
    let mut mapping = Mapping::empty();
    let mut claims = HashMap::new();
    let mut format = Some(FORMAT);

    let p1_rev = oid(1);
    let p1_body = make_body(FORMAT, &[], None, "parent 1");
    let p1_git = git_object_id(FORMAT, GitObjectType::Commit, &p1_body);
    let p1_rec = GitCommitRecord::new(
        p1_git.clone(),
        p1_body,
        p1_rev.clone(),
        Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&oid(11), &p1_rec);
    claims.insert(p1_git.clone(), p1_rev.clone());

    let p2_rev = oid(2);
    let p2_body = make_body(FORMAT, &[], None, "parent 2");
    let p2_git = git_object_id(FORMAT, GitObjectType::Commit, &p2_body);
    let p2_rec = GitCommitRecord::new(
        p2_git.clone(),
        p2_body,
        p2_rev.clone(),
        Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&oid(12), &p2_rec);
    claims.insert(p2_git.clone(), p2_rev.clone());

    // Child has Git parents [p1, p2], with p2 marked as a boundary parent, so only p1 is in change.parents.
    let child_change = make_change(3, vec![p1_rev.clone()]);
    let child_rev = oid(3);
    let child_body = make_body(FORMAT, &[p1_git.clone(), p2_git.clone()], None, "child");
    let child_git = git_object_id(FORMAT, GitObjectType::Commit, &child_body);
    let child_rec = GitCommitRecord::with_boundary_parents(
        child_git,
        child_body,
        child_rev,
        Origin::Observed,
        vec![],
        vec![p2_git],
    )
    .unwrap();

    let validated = validate_commit_record(
        &oid(13),
        &child_rec,
        &mut format,
        Some(Origin::Observed),
        &child_change,
        &mapping,
        Some(&claims),
        None,
    )
    .unwrap();
    assert_eq!(validated.non_boundary_parents, vec![p1_git]);
}

#[test]
fn rejects_boundary_parent_absent_from_body() {
    let mapping = Mapping::empty();
    let claims = HashMap::new();
    let mut format = Some(FORMAT);
    let change = make_change(1, vec![]);
    let body = make_body(FORMAT, &[], None, "root");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let bogus_parent = GitId::new(FORMAT, &[0xaa; 20]).unwrap();
    let rec = GitCommitRecord::with_boundary_parents(
        git,
        body,
        oid(1),
        Origin::Observed,
        vec![],
        vec![bogus_parent],
    )
    .unwrap();

    let err = validate_commit_record(
        &oid(10),
        &rec,
        &mut format,
        Some(Origin::Observed),
        &change,
        &mapping,
        Some(&claims),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, BridgeViolation::InvalidBoundaryParent { .. }));
}

#[test]
fn enforces_change_header_on_new_exports_and_optional_on_reexports() {
    let mut mapping = Mapping::empty();
    let claims = HashMap::new();
    let mut format = Some(FORMAT);
    let change = make_change(7, vec![]);
    let rev = oid(7);

    let body_no_header = make_body(FORMAT, &[], None, "export");
    let git_no_header = git_object_id(FORMAT, GitObjectType::Commit, &body_no_header);
    let new_export = GitCommitRecord::new(
        git_no_header.clone(),
        body_no_header.clone(),
        rev.clone(),
        Origin::Exported,
        vec![],
    )
    .unwrap();
    let err = validate_commit_record(
        &oid(20),
        &new_export,
        &mut format,
        Some(Origin::Exported),
        &change,
        &mapping,
        Some(&claims),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, BridgeViolation::MissingChangeHeader { .. }));

    // Once the revision has an existing observed mapping, re-exporting without a header is allowed.
    let observed = GitCommitRecord::new(
        git_no_header,
        body_no_header,
        rev.clone(),
        Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&oid(21), &observed);
    validate_commit_record(
        &oid(20),
        &new_export,
        &mut format,
        Some(Origin::Exported),
        &change,
        &mapping,
        Some(&claims),
        None,
    )
    .unwrap();

    // A wrong header is always rejected.
    let body_wrong_header = make_body(FORMAT, &[], Some(ChangeId([99; 16])), "bad");
    let git_wrong_header = git_object_id(FORMAT, GitObjectType::Commit, &body_wrong_header);
    let bad_export = GitCommitRecord::new(
        git_wrong_header,
        body_wrong_header,
        rev,
        Origin::Exported,
        vec![],
    )
    .unwrap();
    let err = validate_commit_record(
        &oid(22),
        &bad_export,
        &mut format,
        Some(Origin::Exported),
        &change,
        &mapping,
        Some(&claims),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, BridgeViolation::ChangeHeaderMismatch { .. }));
}

#[test]
fn validates_sync_revisions_and_object_format_and_origin() {
    let mut format = Some(ObjectFormat::Sha1);
    let sha256_link = GitLink {
        id: GitId::new(ObjectFormat::Sha256, &[1; 32]).unwrap(),
    };
    assert!(matches!(
        validate_git_link(&oid(1), &sha256_link, &mut format),
        Err(BridgeViolation::FormatMismatch { .. })
    ));

    let body = make_body(FORMAT, &[], None, "sync");
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let rec = GitCommitRecord::new(git, body, oid(1), Origin::Observed, vec![]).unwrap();
    let import_sync_bad = GitSyncRecord::new(
        FORMAT,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![oid(10)],
        vec![],
    )
    .unwrap();
    assert!(matches!(
        validate_sync_revisions(
            op_type::GIT_IMPORT,
            &import_sync_bad,
            std::slice::from_ref(&rec)
        ),
        Err(BridgeViolation::InvalidSyncRevisions { .. })
    ));

    let export_sync_bad = GitSyncRecord::new(
        FORMAT,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![oid(1)],
    )
    .unwrap();
    assert!(matches!(
        validate_sync_revisions(op_type::GIT_EXPORT, &export_sync_bad, &[]),
        Err(BridgeViolation::InvalidSyncRevisions { .. })
    ));
}

#[test]
fn rejects_unmapped_non_boundary_parents_and_preserves_order_diagnostics() {
    let mut mapping = Mapping::empty();
    let mut claims = HashMap::new();
    let mut format = Some(FORMAT);

    let mapped_rev = oid(1);
    let mapped_body = make_body(FORMAT, &[], None, "mapped parent");
    let mapped_git = git_object_id(FORMAT, GitObjectType::Commit, &mapped_body);
    let mapped_rec = GitCommitRecord::new(
        mapped_git.clone(),
        mapped_body,
        mapped_rev.clone(),
        Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&oid(11), &mapped_rec);
    claims.insert(mapped_git.clone(), mapped_rev.clone());

    let unmapped_parent = GitId::new(FORMAT, &[0x42; 20]).unwrap();
    let in_sync_parent = GitId::new(FORMAT, &[0x43; 20]).unwrap();

    // 1. Sole unmapped non-boundary parent with sync_git_ids = None -> ParentMismatch.
    let root_change = make_change(2, vec![]);
    let forged_body = make_body(
        FORMAT,
        std::slice::from_ref(&unmapped_parent),
        None,
        "forged",
    );
    let forged_git = git_object_id(FORMAT, GitObjectType::Commit, &forged_body);
    let forged_rec = GitCommitRecord::new(
        forged_git.clone(),
        forged_body.clone(),
        oid(2),
        Origin::Observed,
        vec![],
    )
    .unwrap();
    let err = validate_commit_record(
        &oid(12),
        &forged_rec,
        &mut format,
        Some(Origin::Observed),
        &root_change,
        &mapping,
        Some(&claims),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

    // 2. Sole unmapped non-boundary parent absent from sync_git_ids -> ParentMismatch.
    let sync_git_ids: HashSet<GitId> = [forged_git, in_sync_parent.clone()].into_iter().collect();
    let err = validate_commit_record(
        &oid(12),
        &forged_rec,
        &mut format,
        Some(Origin::Observed),
        &root_change,
        &mapping,
        Some(&claims),
        Some(&sync_git_ids),
    )
    .unwrap_err();
    assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

    // 3. Same unmapped parent recorded in boundary_parents -> Ok.
    let boundary_rec = GitCommitRecord::with_boundary_parents(
        git_object_id(FORMAT, GitObjectType::Commit, &forged_body),
        forged_body,
        oid(2),
        Origin::Observed,
        vec![],
        vec![unmapped_parent.clone()],
    )
    .unwrap();
    let validated = validate_commit_record(
        &oid(13),
        &boundary_rec,
        &mut format,
        Some(Origin::Observed),
        &root_change,
        &mapping,
        Some(&claims),
        Some(&sync_git_ids),
    )
    .unwrap();
    assert!(validated.non_boundary_parents.is_empty());

    // 4. Unmapped parent present in sync_git_ids with empty change.parents -> ChildBeforeParent.
    let ooo_body = make_body(FORMAT, std::slice::from_ref(&in_sync_parent), None, "ooo");
    let ooo_git = git_object_id(FORMAT, GitObjectType::Commit, &ooo_body);
    let ooo_rec =
        GitCommitRecord::new(ooo_git, ooo_body, oid(3), Origin::Observed, vec![]).unwrap();
    let err = validate_commit_record(
        &oid(14),
        &ooo_rec,
        &mut format,
        Some(Origin::Observed),
        &root_change,
        &mapping,
        Some(&claims),
        Some(&sync_git_ids),
    )
    .unwrap_err();
    assert_eq!(err, BridgeViolation::ChildBeforeParent);

    // 5. Out-of-order sync record with non-empty change.parents -> ChildBeforeParent.
    let child_with_parent = make_change(3, vec![oid(99)]);
    let err = validate_commit_record(
        &oid(14),
        &ooo_rec,
        &mut format,
        Some(Origin::Observed),
        &child_with_parent,
        &mapping,
        Some(&claims),
        Some(&sync_git_ids),
    )
    .unwrap_err();
    assert_eq!(err, BridgeViolation::ChildBeforeParent);

    // 6. Valid mapped parent combined with an extra unmapped non-boundary parent -> ParentMismatch.
    let mixed_change = make_change(4, vec![mapped_rev]);
    let mixed_body = make_body(
        FORMAT,
        &[mapped_git.clone(), unmapped_parent],
        None,
        "mixed forged",
    );
    let mixed_git = git_object_id(FORMAT, GitObjectType::Commit, &mixed_body);
    let mixed_rec =
        GitCommitRecord::new(mixed_git, mixed_body, oid(4), Origin::Observed, vec![]).unwrap();
    let err = validate_commit_record(
        &oid(15),
        &mixed_rec,
        &mut format,
        Some(Origin::Observed),
        &mixed_change,
        &mapping,
        Some(&claims),
        Some(&sync_git_ids),
    )
    .unwrap_err();
    assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

    // 7. Valid mapped parent combined with an extra unmapped parent in sync_git_ids -> ChildBeforeParent.
    let mixed_ooo_body = make_body(FORMAT, &[mapped_git, in_sync_parent], None, "mixed ooo");
    let mixed_ooo_git = git_object_id(FORMAT, GitObjectType::Commit, &mixed_ooo_body);
    let mixed_ooo_rec = GitCommitRecord::new(
        mixed_ooo_git,
        mixed_ooo_body,
        oid(5),
        Origin::Observed,
        vec![],
    )
    .unwrap();
    let err = validate_commit_record(
        &oid(16),
        &mixed_ooo_rec,
        &mut format,
        Some(Origin::Observed),
        &mixed_change,
        &mapping,
        Some(&claims),
        Some(&sync_git_ids),
    )
    .unwrap_err();
    assert_eq!(err, BridgeViolation::ChildBeforeParent);
}

#[test]
fn bridge_violation_display_uses_plain_language_without_debug_tokens() {
    let format_msg = BridgeViolation::FormatMismatch {
        context: "git link".to_owned(),
        expected: ObjectFormat::Sha256,
        actual: ObjectFormat::Sha1,
    }
    .to_string();
    assert!(
        format_msg.contains("SHA-1 instead of SHA-256"),
        "{format_msg}"
    );
    assert!(!format_msg.contains("Sha1"), "{format_msg}");
    assert!(!format_msg.contains("Sha256"), "{format_msg}");

    let origin_msg = BridgeViolation::WrongOrigin {
        commit_id: oid(1),
        expected: Origin::Exported,
        actual: Origin::Observed,
    }
    .to_string();
    assert!(
        origin_msg.contains("origin observed instead of exported"),
        "{origin_msg}"
    );
    assert!(!origin_msg.contains("Observed"), "{origin_msg}");
    assert!(!origin_msg.contains("Exported"), "{origin_msg}");
}
