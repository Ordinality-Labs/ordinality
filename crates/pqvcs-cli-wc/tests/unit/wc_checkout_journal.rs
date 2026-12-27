use crate::test_support::{current_tree, file, go, root, setup, snap_changed as snap, write};
use crate::wc_checkout::{current_flat, tree_of, with};
use pqvcs_cli_wc::wc::checkout::retry_pending_with_state;
use pqvcs_cli_wc::wc::state::{self, PathState, WcState};
use std::collections::BTreeMap;
use std::fs;

fn seed_many_files(f: &mut pqvcs_cli_core::ops::test_support::Fixture, count: usize) {
    for i in 0..count {
        let name = format!("f{i:03}.txt");
        let body = format!("body-{i:03}\n");
        write(f, &name, body.as_bytes());
    }
    assert!(snap(f));
    // Ensure we start from a clean base `.ord/wc-state` with no journal.
    let base = WcState::load(&f.repo).unwrap();
    base.save(&f.repo).unwrap();
}

#[test]
fn small_checkout_appends_journal_delta_matching_full_save() {
    let mut f = setup();
    seed_many_files(&mut f, 60);

    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    let orig = current_flat(&f);
    let target = with(orig, "f000.txt", Some(file(&f, b"updated-content\n")));
    let target = with(target, "f001.txt", None);
    let to = tree_of(&f, &target);

    let _report = go(&mut f, &to);

    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "small checkout must not rewrite base .ord/wc-state"
    );
    assert!(
        jpath.exists(),
        "small checkout must append delta frame to .ord/wc-state.journal"
    );

    let reloaded = WcState::load(&f.repo).unwrap();
    let full_dir = f.repo.root().join(".full-save-check");
    fs::create_dir_all(&full_dir).unwrap();
    reloaded.save_to(&full_dir).unwrap();
    let from_full = WcState::load_from(&full_dir.join(state::FILE_NAME)).unwrap();
    assert_eq!(reloaded.written_ms, from_full.written_ms);
    assert_eq!(reloaded.records, from_full.records);
}

#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn retry_pending_with_state_appends_journal_delta_without_rewriting_base() {
    let mut f = setup();
    seed_many_files(&mut f, 60);

    let locked_path = root(&f).join("f000.txt");
    let mut perm = fs::metadata(&locked_path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&locked_path, perm.clone()).unwrap();

    let orig = current_flat(&f);
    let target = with(orig, "f000.txt", Some(file(&f, b"replacement\n")));
    let to = tree_of(&f, &target);
    let first = go(&mut f, &to);
    assert!(
        first.pending.iter().any(|p| p == b"f000.txt"),
        "expected f000.txt to be pending, got {:?}",
        first.pending
    );

    // Compact to a clean base snapshot holding the Pending record.
    let pending_state = WcState::load(&f.repo).unwrap();
    pending_state.save(&f.repo).unwrap();
    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    // Clear read-only bit and retry pending path.
    perm.set_readonly(false);
    fs::set_permissions(&locked_path, perm).unwrap();

    let (_report, next) = retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    let next = next.expect("retry_pending_with_state returns updated WcState");

    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "retry_pending_with_state must append journal delta instead of rewriting base"
    );
    assert!(
        jpath.exists(),
        "retry_pending_with_state must create journal"
    );

    let reloaded = WcState::load(&f.repo).unwrap();
    assert_eq!(reloaded.written_ms, next.written_ms);
    assert_eq!(reloaded.records, next.records);
    assert!(matches!(
        reloaded
            .records
            .get(b"f000.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
}

#[test]
fn noop_checkout_skips_writes_while_cold_start_creates_base() {
    let mut f = setup();
    seed_many_files(&mut f, 60);

    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    let base_mtime = fs::metadata(&base_path).unwrap().modified().unwrap();
    assert!(!jpath.exists());

    // No-op checkout against an existing on-disk base must not write base or journal.
    let same_tree = current_tree(&f);
    let _report = go(&mut f, &same_tree);
    assert!(!jpath.exists(), "no-op checkout must not create journal");
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes);
    assert_eq!(
        fs::metadata(&base_path).unwrap().modified().unwrap(),
        base_mtime,
        "no-op checkout must not rewrite base .ord/wc-state"
    );

    // Cold-start checkout with no on-disk `.ord/wc-state` must create the base file.
    fs::remove_file(&base_path).unwrap();
    assert!(!base_path.exists());
    let empty_tree = tree_of(&f, &BTreeMap::new());
    let orig_tree = current_tree(&f);
    let _ = empty_tree;
    let _report = go(&mut f, &orig_tree);
    assert!(
        base_path.exists(),
        "cold-start checkout must create base .ord/wc-state"
    );
    assert!(
        !jpath.exists(),
        "cold-start checkout must write base file, not a journal"
    );
    let loaded = WcState::load(&f.repo).unwrap();
    assert!(loaded.has_on_disk_base());
}
