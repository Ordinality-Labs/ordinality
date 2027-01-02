use super::{
    status_to_writer, status_to_writer_with_escalation_hook, CliError, ObjectId, Repo, StatusArgs,
};
use crate::commands::bisect::BisectState;
use crate::commands::RunContext;
use crate::ops::test_support::{fixture, init, TestDir};
use crate::repo::LockMode;
use crate::term::Presentation;
use pqvcs_cli_engine::wc::scan::{file_open_count, reset_file_open_count};
use pqvcs_kernel::record::op_type;

#[test]
fn default_status_on_clean_repo_succeeds_while_another_reader_holds_read_lock() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("clean.txt"), b"hello\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();

    // Release the fixture's write lock and settle wc-state so a subsequent clean
    // status does not need to persist freshness updates.
    drop(f.idx);
    drop(f.repo);
    std::thread::sleep(std::time::Duration::from_millis(5));
    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let mut warmup = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut warmup).unwrap();

    // Remove .ord/lock.info and hold a shared read lock. Default `ord status`
    // must complete on the read-only fast path without acquiring LockMode::Write.
    let lock_info = root.join(".ord").join("lock.info");
    let _ = std::fs::remove_file(&lock_info);
    let _reader = Repo::open(&root, LockMode::Read).unwrap();

    let loads_before = crate::ops::OpIndex::thread_full_index_load_count();
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("clean.txt"), "{rendered}");
    assert_eq!(
        crate::ops::OpIndex::thread_full_index_load_count(),
        loads_before,
        "clean --no-git default status must not hydrate LazyReadOnlyIndex::load_full"
    );
    assert!(
        !lock_info.exists(),
        "clean default status must not acquire LockMode::Write or create .ord/lock.info"
    );

    let json_ctx = ctx.with_json(true);
    let loads_before_json = crate::ops::OpIndex::thread_full_index_load_count();
    let mut json_out = Vec::new();
    status_to_writer(&StatusArgs::default(), &json_ctx, &mut json_out).unwrap();
    let rendered_json = String::from_utf8(json_out).unwrap();
    assert!(rendered_json.contains("clean.txt"), "{rendered_json}");
    assert_eq!(
        crate::ops::OpIndex::thread_full_index_load_count(),
        loads_before_json,
        "clean --no-git status --json must not hydrate LazyReadOnlyIndex::load_full"
    );
    assert!(
        !lock_info.exists(),
        "clean --no-git status --json must not acquire LockMode::Write or create .ord/lock.info"
    );

    let idx = crate::commands::open_index_read_only(&_reader).unwrap();
    assert_eq!(idx.ops().len(), ops_before);
}

#[test]
fn default_status_escalates_and_snapshots_dirty_working_copy() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("tracked.txt"), b"v1\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();
    drop(f.idx);
    drop(f.repo);

    // Dirty the working copy and run default `ord status`.
    std::fs::write(root.join("tracked.txt"), b"v2\n").unwrap();
    std::fs::write(root.join("added.txt"), b"new\n").unwrap();

    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    reset_file_open_count();
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert_eq!(
        file_open_count(),
        2,
        "dirty working-copy escalation must reuse the read-only scan instead of rescanning"
    );
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("tracked.txt"), "{rendered}");
    assert!(rendered.contains("added.txt"), "{rendered}");

    let reader = Repo::open(&root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert_eq!(
        idx.ops().len(),
        ops_before + 1,
        "dirty working copy must escalate to LockMode::Write and record a SNAPSHOT op"
    );
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::SNAPSHOT);
}

fn write_with_distinct_subsec_mtime(path: &std::path::Path, bytes: &[u8], prev_mtime: Option<u64>) {
    for _ in 0..20 {
        std::fs::write(path, bytes).unwrap();
        let meta = std::fs::symlink_metadata(path).unwrap();
        let mtime = crate::wc::state::mtime_ns(&meta);
        let distinct = prev_mtime.is_none_or(|prev| mtime != prev);
        let subsec = !mtime.is_multiple_of(1_000_000_000);
        if distinct && subsec {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn wait_past_racy_margin(path: &std::path::Path) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    let mtime = crate::wc::state::mtime_ns(&meta);
    let threshold_ns = match crate::wc::state::fingerprint_of_metadata(&meta) {
        Some(crate::wc::state::WcFingerprint::Unix { ctime_ns, .. }) => {
            crate::wc::state::unix_fingerprint_settled_threshold_ns(mtime, ctime_ns)
        }
        _ => mtime.checked_add(crate::wc::state::FAST_PATH_MARGIN_NS),
    };
    let Some(threshold_ns) = threshold_ns else {
        std::thread::sleep(std::time::Duration::from_millis(5));
        return;
    };
    loop {
        let now_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        if now_ms.saturating_mul(1_000_000) >= threshold_ns {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[test]
fn default_status_touched_file_persists_wc_state_in_single_scan() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    let tracked = root.join("tracked.txt");
    let untouched = root.join("untouched.txt");
    write_with_distinct_subsec_mtime(&tracked, b"v1\n", None);
    write_with_distinct_subsec_mtime(&untouched, b"keep\n", None);
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();
    drop(f.idx);
    drop(f.repo);

    // Settle wc-state so untouched.txt is fresh on disk.
    wait_past_racy_margin(&tracked);
    wait_past_racy_margin(&untouched);
    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let mut warmup = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut warmup).unwrap();

    // Rewrite tracked.txt with identical contents and a distinct mtime, then
    // settle past the racy margin before scanning so the single-pass status
    // scan persists a fresh wc-state entry for tracked.txt.
    let prev_mtime = crate::wc::state::mtime_ns(&std::fs::symlink_metadata(&tracked).unwrap());
    write_with_distinct_subsec_mtime(&tracked, b"v1\n", Some(prev_mtime));
    wait_past_racy_margin(&tracked);

    reset_file_open_count();
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert_eq!(
        file_open_count(),
        1,
        "touched clean file must persist wc-state in a single scan pass"
    );
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("tracked.txt"), "{rendered}");

    // No SNAPSHOT op was appended, and because tracked.txt was already past
    // the racy margin when persisted, a subsequent clean status stays on the
    // read-only fast path with zero file opens.
    let lock_info = root.join(".ord").join("lock.info");
    let _ = std::fs::remove_file(&lock_info);
    let reader = Repo::open(&root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert_eq!(idx.ops().len(), ops_before);

    reset_file_open_count();
    let mut clean_out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut clean_out).unwrap();
    assert_eq!(file_open_count(), 0);
    assert!(
        !lock_info.exists(),
        "settled clean status after touched refresh must stay read-only"
    );
}

#[test]
fn default_status_escalation_falls_back_when_concurrent_writer_advances_oplog() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("tracked.txt"), b"v1\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();
    drop(f.idx);
    drop(f.repo);

    std::fs::write(root.join("tracked.txt"), b"v2\n").unwrap();
    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);

    reset_file_open_count();
    let mut out = Vec::new();
    status_to_writer_with_escalation_hook(&StatusArgs::default(), &ctx, &mut out, || {
        // Simulate another `ord` command mutating the repo between LockMode::Read
        // and LockMode::Write.
        std::fs::write(root.join("concurrent.txt"), b"from-writer\n").unwrap();
        let writer = Repo::open(&root, LockMode::Write).unwrap();
        let (mut idx, _) = crate::ops::OpIndex::open(&writer).unwrap();
        let _ =
            crate::commands::prepare_for_status(&writer, &mut idx, &f.device, &verified).unwrap();
    })
    .unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("tracked.txt"), "{rendered}");
    assert!(rendered.contains("concurrent.txt"), "{rendered}");

    let reader = Repo::open(&root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert_eq!(idx.ops().len(), ops_before + 1);
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::SNAPSHOT);
}

#[test]
fn default_status_escalation_falls_back_when_wc_state_stamp_changes() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("tracked.txt"), b"v1\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();
    drop(f.idx);
    drop(f.repo);

    std::fs::write(root.join("tracked.txt"), b"v2\n").unwrap();
    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);

    reset_file_open_count();
    let mut out = Vec::new();
    status_to_writer_with_escalation_hook(&StatusArgs::default(), &ctx, &mut out, || {
        // Modify .ord/wc-state between LockMode::Read and LockMode::Write
        // without advancing the oplog.
        let _ = std::fs::remove_file(root.join(".ord").join("wc-state"));
        let _ = std::fs::remove_file(root.join(".ord").join("wc-state.journal"));
    })
    .unwrap();
    assert!(
        file_open_count() >= 2,
        "changing .ord/wc-state stamp between locks must invalidate the staged scan and rescan"
    );
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("tracked.txt"), "{rendered}");

    let reader = Repo::open(&root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert_eq!(idx.ops().len(), ops_before + 1);
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::SNAPSHOT);
}

#[test]
fn default_status_escalates_to_recover_torn_oplog_tail_and_checkout_marker() {
    use std::io::Write as _;

    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("a.txt"), b"hello\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let current_view_id = f.idx.current_view().unwrap().clone();
    let view = crate::helpers::load_view(f.repo.store(), &current_view_id).unwrap();
    let wc = crate::commands::integrate::load_change(
        f.repo.store(),
        f.repo.workspace_working_copy(&view).unwrap(),
    )
    .unwrap();
    let marker_path = pqvcs_cli_wc::wc::checkout::marker_path(&f.repo);
    drop(f.idx);
    drop(f.repo);

    // 1. Append an unacknowledged torn tail to `.ord/oplog`; default status
    //    must escalate to LockMode::Write and move it to a sidecar.
    let oplog_path = root.join(".ord").join("oplog");
    {
        let mut oplog = std::fs::OpenOptions::new()
            .append(true)
            .open(&oplog_path)
            .unwrap();
        oplog.write_all(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
        oplog.sync_all().unwrap();
    }

    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();

    let reader = Repo::open(&root, LockMode::Read).unwrap();
    let (_, report) = crate::ops::OpIndex::open_read_only(&reader).unwrap();
    assert_eq!(
        report.unrecovered_tail_bytes, 0,
        "torn oplog tail must be recovered by default status"
    );
    drop(reader);

    // 2. Plant an unrecorded checkout marker in `.ord/checkout-pending`;
    //    default status must escalate to LockMode::Write and clear it.
    let other_tree = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"unrecorded");
    std::fs::write(
        &marker_path,
        format!(
            "from = {}\nto = {}\n",
            wc.tree.render(),
            other_tree.render()
        ),
    )
    .unwrap();
    assert!(marker_path.exists());

    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert!(
        !marker_path.exists(),
        "stale checkout marker must be recovered by default status"
    );
}

#[test]
fn default_status_reports_active_bisect_under_read_lock_and_rejects_corrupt_bisect() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("file.txt"), b"content\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let view_id = f.idx.current_view().unwrap().clone();
    let view = crate::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let wc_rev = f.repo.workspace_working_copy(&view).unwrap().clone();
    let wc_change = crate::commands::integrate::load_change(f.repo.store(), &wc_rev).unwrap();

    let state = BisectState {
        original_revision: wc_rev.clone(),
        original_tree: wc_change.tree.clone(),
        checked_out_tree: wc_change.tree.clone(),
        bad: wc_rev.clone(),
        good: vec![],
        skipped: vec![],
        paths: vec![],
        current: Some(wc_rev),
        culprit: None,
        steps: vec![],
    };
    state.save(&f.repo).unwrap();
    let bisect_path = BisectState::path(&f.repo);
    drop(f.idx);
    drop(f.repo);

    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);

    // 1. Active bisect succeeds under LockMode::Read even while another reader
    //    holds LockMode::Read, and renders the bisect banner.
    let lock_info = root.join(".ord").join("lock.info");
    let _ = std::fs::remove_file(&lock_info);
    let _reader = Repo::open(&root, LockMode::Read).unwrap();

    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("bisect: in progress"), "{rendered}");
    assert!(
        !lock_info.exists(),
        "active bisect status must not acquire LockMode::Write"
    );

    // 2. Corrupt `.ord/bisect-state.json` fails immediately with
    //    CorruptLocalMetadata without acquiring LockMode::Write.
    std::fs::write(&bisect_path, b"{not valid json").unwrap();
    let mut out = Vec::new();
    let err = status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap_err();
    assert!(
        matches!(err, CliError::CorruptLocalMetadata { .. }),
        "expected CorruptLocalMetadata, got {err:?}"
    );
    assert!(
        !lock_info.exists(),
        "corrupt bisect state must fail without acquiring LockMode::Write"
    );
}

#[test]
fn default_status_escalates_for_uncheckpointed_incomplete_trailing_snapshot() {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, Tree, View};
    use pqvcs_kernel::store::ObjectStore;

    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("base.txt"), b"base\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let cache_path = root.join(".ord").join("opindex.cache");
    let prev_cache = std::fs::read(&cache_path).unwrap();

    std::fs::write(root.join("dirty.txt"), b"edited-before-crash\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let view = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let wc_rev = f.repo.workspace_working_copy(&view).unwrap();
    let change = Change::decode(&f.repo.store().get(wc_rev).unwrap()).unwrap();
    let tree = Tree::decode(&f.repo.store().get(&change.tree).unwrap()).unwrap();
    let blob_id = tree
        .entries()
        .iter()
        .find(|e| e.name == b"dirty.txt")
        .unwrap()
        .target
        .clone();
    let blob_path = f.repo.store().object_path(&blob_id);
    drop(f.idx);
    drop(f.repo);

    // Simulate a crash before opindex.cache was written and before the blob was flushed.
    std::fs::remove_file(&blob_path).unwrap();
    std::fs::write(&cache_path, &prev_cache).unwrap();

    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("dirty.txt"), "{rendered}");

    let sidecar_exists = std::fs::read_dir(root.join(".ord"))
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("oplog.discarded-")
        });
    assert!(
        sidecar_exists,
        "uncheckpointed incomplete trailing snapshot must escalate and write oplog.discarded-* sidecar"
    );
}

#[test]
fn select_status_lock_mode_uses_read_for_colocated_unless_pending_markers_exist() {
    let mut f = fixture();
    init(&mut f);
    let primary_root = f.repo.root().to_path_buf();
    let primary_dir = f.repo.dir().to_path_buf();
    let current_view_id = f.idx.current_view().unwrap().clone();
    let view = crate::helpers::load_view(f.repo.store(), &current_view_id).unwrap();
    let initial_rev = f.repo.workspace_working_copy(&view).unwrap().clone();
    drop(f.idx);
    drop(f.repo);

    // Mark the primary repository as colocated by creating `<primary_dir>/git/config`.
    let git_dir = primary_dir.join("git");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::write(git_dir.join("config"), b"object_format = sha1\n").unwrap();

    // Create a secondary workspace linked to the colocated primary repository.
    let ws_parent = TestDir::new();
    let ws_root = ws_parent.0.join("secondary-ws");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws = Repo::init_secondary_workspace(&ws_root, "sec-colocated", &primary_dir, &initial_rev)
        .unwrap();
    let ws_dir = ws.workspace_dir().to_path_buf();
    drop(ws);

    let select_status_mode = |primary: &std::path::Path, workspace: &std::path::Path| {
        let mut checked_non_colocated = false;
        super::snapshot::select_status_lock_mode(primary, workspace, &mut checked_non_colocated)
    };

    // 1. Primary colocated repo without pending markers selects LockMode::Read.
    let primary_ctx = RunContext::resolve_from(&primary_root, &[], None).unwrap();
    let primary_repo = primary_ctx
        .open_repo_with_mode_selector(select_status_mode)
        .unwrap();
    assert_eq!(primary_repo.lock_mode(), LockMode::Read);
    drop(primary_repo);

    // 2. Secondary workspace linked to colocated primary without pending markers
    //    also selects LockMode::Read.
    let ws_ctx = RunContext::resolve_from(&ws_root, &[], None).unwrap();
    let ws_repo = ws_ctx
        .open_repo_with_mode_selector(select_status_mode)
        .unwrap();
    assert_eq!(ws_repo.lock_mode(), LockMode::Read);
    assert_eq!(ws_repo.dir(), primary_dir.as_path());
    assert_eq!(ws_repo.workspace_dir(), ws_dir.as_path());
    drop(ws_repo);

    // 3. When `<workspace_dir>/git/export-pending` exists, select LockMode::Write
    //    up front.
    let ws_git_dir = ws_dir.join("git");
    std::fs::create_dir_all(&ws_git_dir).unwrap();
    std::fs::write(ws_git_dir.join("export-pending"), b"index = pending\n").unwrap();
    let ws_export_repo = ws_ctx
        .open_repo_with_mode_selector(select_status_mode)
        .unwrap();
    assert_eq!(ws_export_repo.lock_mode(), LockMode::Write);
    drop(ws_export_repo);

    // 4. When `<workspace_dir>/bisect-state.json` exists, the secondary workspace
    //    still selects LockMode::Read even when export-pending exists.
    std::fs::write(ws_dir.join("bisect-state.json"), b"{}").unwrap();
    let ws_bisect_repo = ws_ctx
        .open_repo_with_mode_selector(select_status_mode)
        .unwrap();
    assert_eq!(ws_bisect_repo.lock_mode(), LockMode::Read);
}

#[test]
fn dirty_status_reuses_repo_and_opindex_unless_concurrent_writer_intervenes() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    std::fs::write(root.join("tracked.txt"), b"v1\n").unwrap();
    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();
    drop(f.idx);
    drop(f.repo);

    // 1. Uncontended dirty working copy: `.ord/config` is parsed once and
    //    `OpIndex::open` is skipped completely by upgrading the read-mode index.
    std::fs::write(root.join("tracked.txt"), b"v2\n").unwrap();
    std::fs::write(root.join("added.txt"), b"new\n").unwrap();

    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let config_reads_before = Repo::thread_config_read_count();
    let ro_opens_before = crate::ops::OpIndex::thread_read_only_open_count();
    let rw_opens_before = crate::ops::OpIndex::thread_write_open_count();
    reset_file_open_count();
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();

    assert_eq!(
        Repo::thread_config_read_count() - config_reads_before,
        1,
        "dirty status must parse .ord/config only once across lock upgrade"
    );
    assert_eq!(
        crate::ops::OpIndex::thread_read_only_open_count() - ro_opens_before,
        1,
        "dirty status must open OpIndex read-only once"
    );
    assert_eq!(
        crate::ops::OpIndex::thread_write_open_count() - rw_opens_before,
        0,
        "uncontended dirty status must reuse the read-mode OpIndex instead of calling OpIndex::open"
    );
    assert_eq!(file_open_count(), 2);
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("tracked.txt"), "{rendered}");
    assert!(rendered.contains("added.txt"), "{rendered}");

    let reader = Repo::open(&root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert_eq!(idx.ops().len(), ops_before + 1);
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::SNAPSHOT);
    drop(idx);
    drop(reader);

    // 2. Contended dirty working copy: when a concurrent writer appends an
    //    operation between locks (on another thread so thread-local counters
    //    reflect only the `status` thread), `.ord/config` is still parsed once
    //    while `OpIndex::open` runs as fallback to observe the new operation.
    std::fs::write(root.join("tracked.txt"), b"v3\n").unwrap();
    let ctx2 = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let config_reads_before = Repo::thread_config_read_count();
    let ro_opens_before = crate::ops::OpIndex::thread_read_only_open_count();
    let rw_opens_before = crate::ops::OpIndex::thread_write_open_count();
    let mut out2 = Vec::new();
    let hook_root = root.clone();
    let hook_device = f.device;
    let hook_key_store_path = key_store_path.clone();
    status_to_writer_with_escalation_hook(&StatusArgs::default(), &ctx2, &mut out2, move || {
        std::thread::spawn(move || {
            let ks = pqvcs_keystore::KeyStore::file(hook_key_store_path);
            let verified_ks = crate::keys::ensure_key_store_outside_repo(&hook_root, &ks).unwrap();
            std::fs::write(hook_root.join("concurrent.txt"), b"from-writer\n").unwrap();
            let writer = Repo::open(&hook_root, LockMode::Write).unwrap();
            let (mut idx, _) = crate::ops::OpIndex::open(&writer).unwrap();
            let _ =
                crate::commands::prepare_for_status(&writer, &mut idx, &hook_device, &verified_ks)
                    .unwrap();
        })
        .join()
        .unwrap();
    })
    .unwrap();

    assert_eq!(
        Repo::thread_config_read_count() - config_reads_before,
        1,
        "contended dirty status must still parse .ord/config only once"
    );
    assert_eq!(
        crate::ops::OpIndex::thread_read_only_open_count() - ro_opens_before,
        1,
        "contended dirty status must open OpIndex read-only once"
    );
    assert_eq!(
        crate::ops::OpIndex::thread_write_open_count() - rw_opens_before,
        1,
        "contended dirty status must fall back to OpIndex::open when oplog changes between locks"
    );
    let rendered2 = String::from_utf8(out2).unwrap();
    assert!(rendered2.contains("tracked.txt"), "{rendered2}");
    assert!(rendered2.contains("concurrent.txt"), "{rendered2}");
}
