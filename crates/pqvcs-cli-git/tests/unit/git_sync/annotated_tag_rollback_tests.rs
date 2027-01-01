use super::annotated_tag_recovery_tests::{
    build_annotated_tag, current_view, git_trimmed, record_tag_objects_view, setup_annotated_tag,
};
use super::{fault, interrupt_export_at, marker_path, real_git, Scratch, View};
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_git::bridge_context::BridgeContext;
use pqvcs_cli_git::git::import::{has_pending_import, import};
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::sync::{try_stage_save_export, StagedSaveExportOutcome};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;

#[test]
fn uncommitted_coalesced_save_rollback_restores_annotated_tags() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let commit1_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let rev1 = current_view(&scratch).branch(b"main").unwrap().clone();

    scratch.save_empty(2);
    scratch.export().unwrap();
    let commit2_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let rev2 = current_view(&scratch).branch(b"main").unwrap().clone();

    // Create three annotated tags on commit1 and export them cleanly.
    let (v_move_obj, v_move_raw) = build_annotated_tag(
        &scratch,
        "v-move",
        &rev1,
        &commit1_hex,
        "move original\n",
        None,
    );
    let (v_del_obj, v_del_raw) = build_annotated_tag(
        &scratch,
        "v-del",
        &rev1,
        &commit1_hex,
        "delete original\n",
        None,
    );
    let (v_same_obj, v_same_raw) = build_annotated_tag(
        &scratch,
        "v-same",
        &rev1,
        &commit1_hex,
        "same-commit original\n",
        None,
    );
    record_tag_objects_view(
        &mut scratch,
        vec![
            (b"v-del".to_vec(), rev1.clone()),
            (b"v-move".to_vec(), rev1.clone()),
            (b"v-same".to_vec(), rev1.clone()),
        ],
        vec![
            (b"v-del".to_vec(), v_del_obj),
            (b"v-move".to_vec(), v_move_obj.clone()),
            (b"v-same".to_vec(), v_same_obj.clone()),
        ],
    );
    scratch.export().unwrap();
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-move"]),
        v_move_raw
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-del"]),
        v_del_raw
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-same"]),
        v_same_raw
    );

    // Record a pending tag deletion of v-del (not yet exported) so the
    // coalesced save export plans deleting refs/tags/v-del alongside moving
    // v-move and updating v-same in-place.
    record_tag_objects_view(
        &mut scratch,
        vec![
            (b"v-move".to_vec(), rev1.clone()),
            (b"v-same".to_vec(), rev1.clone()),
        ],
        vec![
            (b"v-move".to_vec(), v_move_obj.clone()),
            (b"v-same".to_vec(), v_same_obj.clone()),
        ],
    );

    // Prepare a staged coalesced save that moves v-move to rev2, deletes v-del,
    // and updates v-same in-place on rev1.
    let (v_move_new_obj, v_move_new_raw) = build_annotated_tag(
        &scratch,
        "v-move",
        &rev2,
        &commit2_hex,
        "moved to commit2\n",
        None,
    );
    let (v_same_new_obj, v_same_new_raw) = build_annotated_tag(
        &scratch,
        "v-same",
        &rev1,
        &commit1_hex,
        "same-commit updated\n",
        None,
    );
    let base_view = current_view(&scratch);
    let next_view = View::new_with_tag_objects(
        base_view.working_copy.clone(),
        base_view.branches().to_vec(),
        vec![
            (b"v-move".to_vec(), rev2.clone()),
            (b"v-same".to_vec(), rev1.clone()),
        ],
        base_view.workspaces().to_vec(),
        vec![
            (b"v-move".to_vec(), v_move_new_obj),
            (b"v-same".to_vec(), v_same_new_obj),
        ],
    )
    .unwrap();

    let batch = scratch.fixture.repo.store().batch();
    let wc_state = WcState::new(0);
    let mut bridge = BridgeContext::default();
    let outcome = try_stage_save_export(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &scratch.fixture.device,
        &batch,
        &next_view,
        &wc_state,
        &mut bridge,
    )
    .unwrap();
    let StagedSaveExportOutcome::Staged(mut staged) = outcome else {
        panic!("expected staged save export");
    };
    let uncommitted_cursor = scratch.fixture.idx.ops().len() + 1;
    staged
        .flush_with_batch_and_marker(&scratch.fixture.repo, batch, uncommitted_cursor)
        .unwrap();
    staged
        .apply_before_oplog_commit(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mut bridge,
        )
        .unwrap();
    // Drop staged without recording the oplog entry (simulating crash before oplog commit).
    drop(staged);

    // Confirm Git holds the uncommitted changes before rollback.
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-move"]),
        v_move_new_raw
    );
    assert!(!real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/tags/v-del"],
    )
    .status
    .success());
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-same"]),
        v_same_new_raw
    );

    // Resume must roll back all three tags to their original raw tag object OIDs.
    scratch.resume().unwrap();

    assert!(!marker_path(&scratch.fixture.repo).exists());
    for (name, expected_raw) in [
        ("refs/tags/v-move", &v_move_raw),
        ("refs/tags/v-del", &v_del_raw),
        ("refs/tags/v-same", &v_same_raw),
    ] {
        assert_eq!(git_trimmed(&scratch, &["cat-file", "-t", name]), "tag");
        assert_eq!(git_trimmed(&scratch, &["rev-parse", name]), *expected_raw);
    }

    // Export the pending deletion of v-del so View and Git match again, then
    // verify v-move and v-same still match tag_objects_match_state with zero drift.
    scratch.export().unwrap();
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());
    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let after = current_view(&scratch);
    assert_eq!(after.tag_object(b"v-move"), Some(&v_move_obj));
    assert_eq!(after.tag_object(b"v-same"), Some(&v_same_obj));
    assert_eq!(
        git_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v-move"]),
        "tag"
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-move"]),
        v_move_raw
    );
    assert_eq!(
        git_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v-same"]),
        "tag"
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v-same"]),
        v_same_raw
    );
    let _ = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
}

#[test]
fn same_commit_external_annotated_tag_replacement_is_reported_as_interference() {
    let mut scratch = Scratch::new();
    setup_annotated_tag(&mut scratch);
    let head_hex = git_trimmed(&scratch, &["rev-parse", "refs/heads/main"]);
    let view = current_view(&scratch);
    let main_rev = view.branch(b"main").unwrap().clone();

    let (planned_tag_id, _planned_raw_oid) = build_annotated_tag(
        &scratch,
        "v1.0",
        &main_rev,
        &head_hex,
        "ordinality planned update\n",
        None,
    );
    record_tag_objects_view(
        &mut scratch,
        vec![(b"v1.0".to_vec(), main_rev)],
        vec![(b"v1.0".to_vec(), planned_tag_id)],
    );

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);

    // Concurrent external Git process replaces v1.0 on the same commit.
    scratch.git(&["tag", "-f", "-a", "v1.0", "-m", "external replacement"]);
    let external_raw_oid = git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]);

    scratch.resume().unwrap();

    // Interference must leave the external Git tag untouched and import it into View.
    assert_eq!(
        git_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1.0"]),
        "tag"
    );
    assert_eq!(
        git_trimmed(&scratch, &["rev-parse", "refs/tags/v1.0"]),
        external_raw_oid
    );
    assert!(scratch.fixture.idx.has_git_recovery_interference());
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    let imported_view = current_view(&scratch);
    let imported_tag_id = imported_view
        .tag_object(b"v1.0")
        .expect("external annotated tag should be imported");
    let imported_tag =
        Tag::decode(&scratch.fixture.repo.store().get(imported_tag_id).unwrap()).unwrap();
    assert_eq!(imported_tag.message, b"external replacement\n");
}
