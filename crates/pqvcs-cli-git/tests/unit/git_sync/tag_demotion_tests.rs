use super::{op_type, record, store, Scratch, View};
use pqvcs_cli_git::git::import::{has_pending_import, import, stale_git_warning};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;

fn current_view(scratch: &Scratch) -> View {
    let view_id = scratch.fixture.idx.current_view().unwrap();
    View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap()
}

fn git_stdout_trimmed(scratch: &Scratch, args: &[&str]) -> String {
    String::from_utf8(scratch.git(args))
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn single_annotated_tag_demotion_on_same_commit_detected_and_preserved_across_export() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    // Create a single annotated tag on HEAD and import it into Ordinality.
    scratch.git(&["tag", "-a", "v1", "-m", "annotated v1"]);
    assert_eq!(
        git_stdout_trimmed(&scratch, &["cat-file", "-t", "v1"]),
        "tag"
    );

    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    assert!(current_view(&scratch).tag_object(b"v1").is_some());
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());
    assert_eq!(
        stale_git_warning(&scratch.fixture.repo, &scratch.fixture.idx),
        None
    );

    // Demote v1 to a lightweight tag on the same commit.
    // This leaves state.raw_tag_oids empty and exercises try_fast_import and state_is_stale.
    scratch.git(&["tag", "-f", "v1", "HEAD"]);
    let head_sha = git_stdout_trimmed(&scratch, &["rev-parse", "HEAD"]);
    assert_eq!(
        git_stdout_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1"]),
        "commit"
    );
    assert_eq!(
        git_stdout_trimmed(&scratch, &["rev-parse", "refs/tags/v1"]),
        head_sha
    );

    // Read-only drift checks must report the demotion.
    assert!(has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());
    assert!(stale_git_warning(&scratch.fixture.repo, &scratch.fixture.idx).is_some());

    // Running sync/import must not short-circuit and must clear the stale Tag object.
    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let synced_view = current_view(&scratch);
    assert!(synced_view.tag(b"v1").is_some());
    assert!(
        synced_view.tag_object(b"v1").is_none(),
        "demoted tag object must be removed from view"
    );
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    // Subsequent export must preserve v1 as a lightweight tag rather than reverting it.
    let main_rev = synced_view.branch(b"main").unwrap().clone();
    let mut branches = synced_view.branches().to_vec();
    branches.push((b"trigger-export".to_vec(), main_rev));
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    let updated_view = View::new_with_tag_objects(
        synced_view.working_copy.clone(),
        branches,
        synced_view.tags().to_vec(),
        synced_view.workspaces().to_vec(),
        synced_view.tag_objects().to_vec(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::BRANCH,
        &updated_view,
        &[],
        None,
    )
    .unwrap();
    scratch.export().unwrap();

    assert_eq!(
        git_stdout_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1"]),
        "commit",
        "export must not revert demoted lightweight tag back to annotated"
    );
    assert_eq!(
        git_stdout_trimmed(&scratch, &["rev-parse", "refs/tags/v1"]),
        head_sha
    );
}

#[test]
fn multi_tag_demotion_on_same_commit_detected_and_preserves_other_annotated_tag() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    // Create two annotated tags on HEAD so demoting one leaves raw_tag_oids non-empty
    // and exercises same_state_for_sync as well as state_is_stale.
    scratch.git(&["tag", "-a", "v1", "-m", "annotated v1"]);
    scratch.git(&["tag", "-a", "v2", "-m", "annotated v2"]);
    let v2_raw_oid = git_stdout_trimmed(&scratch, &["rev-parse", "refs/tags/v2"]);

    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let initial_view = current_view(&scratch);
    assert!(initial_view.tag_object(b"v1").is_some());
    assert!(initial_view.tag_object(b"v2").is_some());
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    // Demote only v1 to lightweight on the same commit.
    scratch.git(&["tag", "-f", "v1", "HEAD"]);
    let head_sha = git_stdout_trimmed(&scratch, &["rev-parse", "HEAD"]);

    assert!(has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    // Sync/import must remove v1's Tag object while keeping v2's Tag object intact.
    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let synced_view = current_view(&scratch);
    assert!(synced_view.tag(b"v1").is_some());
    assert!(
        synced_view.tag_object(b"v1").is_none(),
        "demoted v1 tag object must be removed"
    );
    assert!(synced_view.tag(b"v2").is_some());
    assert!(
        synced_view.tag_object(b"v2").is_some(),
        "remaining annotated v2 tag object must be preserved"
    );
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());

    // Export must keep v1 lightweight and v2 annotated with its original raw tag OID.
    scratch.export().unwrap();
    assert_eq!(
        git_stdout_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v1"]),
        "commit"
    );
    assert_eq!(
        git_stdout_trimmed(&scratch, &["rev-parse", "refs/tags/v1"]),
        head_sha
    );
    assert_eq!(
        git_stdout_trimmed(&scratch, &["cat-file", "-t", "refs/tags/v2"]),
        "tag"
    );
    assert_eq!(
        git_stdout_trimmed(&scratch, &["rev-parse", "refs/tags/v2"]),
        v2_raw_oid
    );
}

#[test]
fn native_tag_object_without_git_tag_body_is_not_flagged_as_stale() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    // Create a lightweight tag in Git and import it.
    scratch.git(&["tag", "v-native", "HEAD"]);
    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    // Attach a native Tag object with git_tag_body: None to the view.
    let view = current_view(&scratch);
    let target = view.tag(b"v-native").unwrap().clone();
    let native_tag_id = store(
        &scratch.fixture.repo,
        &Tag {
            target,
            tagger: b"Sync Test <sync@ord.invalid>".to_vec(),
            time: 1_700_000_000_000,
            message: b"native tag\n".to_vec(),
            signature: None,
            git_tag_body: None,
        },
    )
    .unwrap();
    let updated_view = View::new_with_tag_objects(
        view.working_copy.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
        view.workspaces().to_vec(),
        vec![(b"v-native".to_vec(), native_tag_id.clone())],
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

    // Invalidate ref-state-cache by touching refs/tags so fast_files_state_with_mapping runs.
    let cache_path = scratch
        .fixture
        .repo
        .dir()
        .join("git")
        .join("ref-state-cache");
    let _ = std::fs::remove_file(cache_path);

    // Must not report false-positive drift for git_tag_body: None.
    assert!(!has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());
    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(
        current_view(&scratch).tag_object(b"v-native"),
        Some(&native_tag_id)
    );
}

#[test]
fn missing_tag_object_in_store_is_treated_as_stale() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    scratch.git(&["tag", "v-corrupt", "HEAD"]);
    import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    let view = current_view(&scratch);
    let missing_id = ObjectId::from_digest(
        scratch.fixture.repo.config().hash,
        &vec![0xAA; scratch.fixture.repo.config().hash.len()],
    )
    .unwrap();
    let updated_view = View::new_with_tag_objects(
        view.working_copy.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
        view.workspaces().to_vec(),
        vec![(b"v-corrupt".to_vec(), missing_id)],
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

    let cache_path = scratch
        .fixture
        .repo
        .dir()
        .join("git")
        .join("ref-state-cache");
    let _ = std::fs::remove_file(cache_path);

    assert!(has_pending_import(&scratch.fixture.repo, &scratch.fixture.idx).unwrap());
}
