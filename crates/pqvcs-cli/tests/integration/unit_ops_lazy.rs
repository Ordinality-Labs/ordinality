//! Lazy read-only `OpIndex` checkpoint loading unit tests.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli_test_support::lib_fixture::{fixture, init, revision, snapshot, undo, view, Fixture};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

fn sync_record(f: &Fixture, revisions: Vec<ObjectId>) -> ObjectId {
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        revisions,
    )
    .unwrap();
    f.repo.store().put(&sync.encode().unwrap()).unwrap()
}

#[test]
fn lazy_read_only_fast_path_defers_full_index_and_matches_uncached_after_hydration() {
    let mut f = fixture();
    let wc = init(&mut f);
    let change = ChangeId([61; 16]);
    let (snap1_op, snap1_rev) = snapshot(&mut f, change, b"snap-1");
    let imported_rev = revision(&f.repo, ChangeId([62; 16]), None, b"import-1");
    let import_view = view(&snap1_rev, Some(&imported_rev));
    let sync1 = sync_record(&f, vec![imported_rev.clone()]);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::GIT_IMPORT,
        &import_view,
        std::slice::from_ref(&sync1),
        None,
    )
    .unwrap();
    let (snap2_op, _) = snapshot(&mut f, change, b"snap-2");
    let _ = undo(&mut f, &snap2_op);
    for i in 3..=8u8 {
        let _ = snapshot(&mut f, change, &[b's', i]);
    }

    let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
    assert!(uncached.is_full_index_loaded());

    // Fast-path queries must not hydrate the full IndexData OnceLock.
    let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro.is_full_index_loaded());
    assert_eq!(ro.current_view(), uncached.current_view());
    assert!(!ro.is_full_index_loaded());
    assert_eq!(ro.last_git_sync(), Some(&sync1));
    assert!(!ro.is_full_index_loaded());
    let expected_recent: Vec<_> = uncached.ops().iter().rev().take(5).cloned().collect();
    assert_eq!(ro.recent_ops(5), expected_recent);
    assert!(!ro.is_full_index_loaded());

    // Calling by_id() hydrates OnceLock once and matches uncached field-for-field.
    assert_eq!(ro.by_id(&snap1_op).map(|op| &op.op_id), Some(&snap1_op));
    assert!(ro.is_full_index_loaded());
    assert_eq!(ro.ops(), f.idx.ops());
    assert_eq!(ro.ops().len(), uncached.ops().len());
    for (a, b) in ro.ops().iter().zip(uncached.ops().iter()) {
        assert_eq!(a.position, b.position);
        assert_eq!(a.op_id, b.op_id);
        assert_eq!(a.signer, b.signer);
        assert_eq!(a.op_type, b.op_type);
        assert_eq!(a.run, b.run);
        assert_eq!(a.input_view, b.input_view);
        assert_eq!(a.second_input, b.second_input);
        assert_eq!(a.output_view, b.output_view);
        assert_eq!(a.client_time, b.client_time);
        assert_eq!(a.undone, b.undone);
        assert_eq!(
            ro.created_revisions(a.position),
            uncached.created_revisions(b.position)
        );
    }
    assert_eq!(ro.current_view(), uncached.current_view());
    assert_eq!(ro.last_git_sync(), uncached.last_git_sync());
    assert_eq!(ro.git_syncs(), uncached.git_syncs());
    assert_eq!(ro.git_sync_entries(), uncached.git_sync_entries());
    assert_eq!(ro.revisions(), uncached.revisions());
    assert_eq!(ro.undo_target(), uncached.undo_target());
    assert_eq!(ro.redo_target(), uncached.redo_target());
    assert_eq!(ro.creator(&wc), uncached.creator(&wc));
    assert_eq!(
        ro.read_all_records().unwrap(),
        uncached.read_all_records().unwrap()
    );

    // Calling ops() directly on a fresh lazy handle also hydrates once.
    let (ro2, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro2.is_full_index_loaded());
    assert_eq!(ro2.ops(), f.idx.ops());
    assert!(ro2.is_full_index_loaded());
}

#[test]
fn lazy_body_corruption_falls_back_to_held_oplog_handle_and_reports_double_corruption() {
    let mut f = fixture();
    init(&mut f);
    let change = ChangeId([63; 16]);
    for i in 1..=6u8 {
        let _ = snapshot(&mut f, change, &[b'b', i]);
    }
    let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
    let ckpt_path = f.repo.dir().join("opindex.cache");
    let valid_ckpt = std::fs::read(&ckpt_path).unwrap();

    // Corrupt the checkpoint body while keeping the fixed-size header intact.
    let mut corrupt_body = valid_ckpt.clone();
    let body_flip_idx = corrupt_body.len() - 64;
    corrupt_body[body_flip_idx] ^= 0xff;
    std::fs::write(&ckpt_path, &corrupt_body).unwrap();

    let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro.is_full_index_loaded());
    assert_eq!(ro.current_view(), uncached.current_view());
    assert!(!ro.is_full_index_loaded());

    // Even if opindex.cache is deleted before hydration, fallback replays the
    // held .ord/oplog handle from byte 0 transparently.
    std::fs::remove_file(&ckpt_path).unwrap();
    ro.ensure_full_index_loaded().unwrap();
    assert!(ro.is_full_index_loaded());
    assert_eq!(ro.ops(), uncached.ops());

    // If BOTH checkpoint body and .ord/oplog frame 1 are corrupt,
    // ensure_full_index_loaded() and record() surface KernelError::Corrupt { index: 1 }.
    std::fs::write(&ckpt_path, &corrupt_body).unwrap();
    let oplog_path = f.repo.dir().join("oplog");
    let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
    let frame1_start = usize::try_from(ro_log.frames()[1].offset).unwrap();
    drop(ro_log);
    let mut oplog_bytes = std::fs::read(&oplog_path).unwrap();
    for byte in &mut oplog_bytes[frame1_start + 16..frame1_start + 48] {
        *byte ^= 0xff;
    }
    std::fs::write(&oplog_path, &oplog_bytes).unwrap();

    let (ro_bad, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro_bad.is_full_index_loaded());
    assert!(matches!(
        ro_bad.ensure_full_index_loaded(),
        Err(CliError::Kernel(KernelError::Corrupt { index: 1 }))
    ));
    assert!(matches!(
        ro_bad.record(0),
        Err(KernelError::Corrupt { index: 1 })
    ));
}

#[test]
fn lazy_stale_checkpoint_tail_overlay_handles_normal_and_undo_tails() {
    let mut f = fixture();
    init(&mut f);
    let change = ChangeId([64; 16]);
    let (op1, _) = snapshot(&mut f, change, b"s1");
    let _ = snapshot(&mut f, change, b"s2");
    let _ = snapshot(&mut f, change, b"s3");

    let ckpt_path = f.repo.dir().join("opindex.cache");
    let stale_ckpt = std::fs::read(&ckpt_path).unwrap();

    // Append non-undo tail operations including a GIT_IMPORT, then restore stale cache.
    let (_, snap4_rev) = snapshot(&mut f, change, b"s4");
    let imported_rev = revision(&f.repo, ChangeId([65; 16]), None, b"tail-import");
    let import_view = view(&snap4_rev, Some(&imported_rev));
    let tail_sync = sync_record(&f, vec![imported_rev]);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::GIT_IMPORT,
        &import_view,
        std::slice::from_ref(&tail_sync),
        None,
    )
    .unwrap();
    std::fs::write(&ckpt_path, &stale_ckpt).unwrap();

    let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
    let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro.is_full_index_loaded());
    assert_eq!(ro.current_view(), uncached.current_view());
    assert_eq!(ro.last_git_sync(), Some(&tail_sync));
    let expected_recent: Vec<_> = uncached.ops().iter().rev().take(4).cloned().collect();
    assert_eq!(ro.recent_ops(4), expected_recent);
    assert!(
        !ro.is_full_index_loaded(),
        "non-undo tail must keep recent_ops on the lazy fast path"
    );

    // Append an UNDO targeting a checkpointed operation; recent_ops must
    // hydrate full index so undone flags on checkpointed ops are exact.
    let _ = undo(&mut f, &op1);
    std::fs::write(&ckpt_path, &stale_ckpt).unwrap();
    let (uncached_undo, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
    let (ro_undo, _) = OpIndex::open_read_only(&f.repo).unwrap();
    let expected_undo_recent: Vec<_> = uncached_undo.ops().iter().rev().take(6).cloned().collect();
    assert_eq!(ro_undo.recent_ops(6), expected_undo_recent);
    assert!(ro_undo.is_full_index_loaded());
}

#[test]
fn read_only_commands_and_git_mapping_and_revset_stay_lazy_in_non_git_and_colocated_repos() {
    use pqvcs_cli::git::mapping;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_cli::revset;
    use pqvcs_cli_test_support::{assert_ok, OrdHarness};

    let git_in = |dir: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // 1. Non-Git repository: log -n 1, status --no-snapshot, show, file list -r main
    let nongit = OrdHarness::shared("lazy-ro-non-git");
    assert_ok(
        &nongit.run_in_process(["init", "--no-git"]),
        "init --no-git",
    );
    for i in 1..=6 {
        std::fs::write(nongit.work().join("f.txt"), format!("non-git {i}\n")).unwrap();
        assert_ok(
            &nongit.run_in_process(["save", "-m", &format!("save {i}")]),
            "save",
        );
    }

    for args in [
        &["log", "-n", "1"][..],
        &["status", "--no-snapshot"][..],
        &["show"][..],
        &["file", "list", "-r", "main"][..],
    ] {
        let before = OpIndex::thread_full_index_load_count();
        assert_ok(&nongit.run_in_process(args), &format!("non-git {args:?}"));
        assert_eq!(
            OpIndex::thread_full_index_load_count(),
            before,
            "non-git `ord {}` must not hydrate full OpIndex",
            args.join(" ")
        );
    }

    // 2. Colocated Git repository with a remote-tracking branch `origin/main`
    let colocated = OrdHarness::shared("lazy-ro-colocated-git");
    let colocated_work = colocated.work();
    let remote_bare = colocated_work.parent().unwrap().join("origin.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    git_in(&remote_bare, &["init", "--bare"]);
    git_in(&colocated_work, &["init", "-b", "main"]);
    git_in(
        &colocated_work,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    std::fs::write(colocated_work.join("f.txt"), b"git commit 1\n").unwrap();
    git_in(&colocated_work, &["add", "f.txt"]);
    git_in(&colocated_work, &["commit", "-m", "git commit 1"]);
    git_in(&colocated_work, &["push", "-u", "origin", "main"]);

    assert_ok(&colocated.run_in_process(["init"]), "colocated init");
    for i in 1..=3 {
        std::fs::write(colocated.work().join("f.txt"), format!("ord save {i}\n")).unwrap();
        assert_ok(
            &colocated.run_in_process(["save", "-m", &format!("ord save {i}")]),
            "colocated save",
        );
    }
    // Warm mapping-cache to match the latest export sync point.
    assert_ok(&colocated.run_in_process(["status"]), "warm status");

    for args in [
        &["log", "-n", "1"][..],
        &["status", "--no-snapshot"][..],
        &["show"][..],
        &["file", "list", "-r", "main"][..],
    ] {
        let before = OpIndex::thread_full_index_load_count();
        assert_ok(
            &colocated.run_in_process(args),
            &format!("colocated {args:?}"),
        );
        assert_eq!(
            OpIndex::thread_full_index_load_count(),
            before,
            "colocated `ord {}` must not hydrate full OpIndex",
            args.join(" ")
        );
    }

    // 3. Direct regression checks for mapping cache header/reader and revset resolution.
    let repo = Repo::open(&colocated.work(), LockMode::Read).unwrap();
    let (ro, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro.is_full_index_loaded());
    assert!(ro.git_sync_count() >= 1);
    assert!(ro.last_git_sync().is_some());
    assert!(!ro.is_full_index_loaded());

    assert!(mapping::load_cached_sync_point(&repo, &ro)
        .unwrap()
        .is_some());
    assert!(
        !ro.is_full_index_loaded(),
        "load_cached_sync_point must not hydrate OpIndex"
    );
    assert!(mapping::open_cache_reader(&repo, &ro, None)
        .unwrap()
        .is_some());
    assert!(
        !ro.is_full_index_loaded(),
        "open_cache_reader must not hydrate OpIndex"
    );

    let at_id = revset::resolve(&repo, &ro, "@").unwrap();
    let main_id = revset::resolve(&repo, &ro, "main").unwrap();
    assert_ne!(at_id, main_id);
    assert!(
        !ro.is_full_index_loaded(),
        "local revset resolution must not hydrate OpIndex"
    );

    let explicit_remote = revset::resolve(&repo, &ro, "remote:origin/main").unwrap();
    let bare_remote = revset::resolve(&repo, &ro, "origin/main").unwrap();
    assert_eq!(explicit_remote, bare_remote);
    assert!(
        !ro.is_full_index_loaded(),
        "remote revset resolution with warm mapping-cache must not hydrate OpIndex"
    );

    // 4. Even if mapping-cache is deleted (so current_remote_branches would
    //    hydrate OpIndex), local revset lookups must defer remote loading and
    //    stay unhydrated, while explicit remote lookup still loads on demand.
    std::fs::remove_file(repo.dir().join("git").join("mapping-cache")).unwrap();
    let (ro_no_cache, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro_no_cache.is_full_index_loaded());
    assert_eq!(revset::resolve(&repo, &ro_no_cache, "@").unwrap(), at_id);
    assert_eq!(
        revset::resolve(&repo, &ro_no_cache, "main").unwrap(),
        main_id
    );
    assert!(
        !ro_no_cache.is_full_index_loaded(),
        "local revset resolution must defer current_remote_branches even without mapping-cache"
    );
    assert_eq!(
        revset::resolve(&repo, &ro_no_cache, "remote:origin/main").unwrap(),
        explicit_remote
    );
}

#[test]
fn lazy_recent_ops_window_and_created_revisions_for_op_stay_lazy_for_non_git_ops() {
    let mut f = fixture();
    init(&mut f);
    let change = ChangeId([66; 16]);
    let (_, snap_rev) = snapshot(&mut f, change, b"before-import");
    let imported_rev = revision(&f.repo, ChangeId([67; 16]), None, b"imported-rev");
    let import_view = view(&snap_rev, Some(&imported_rev));
    let sync_id = sync_record(&f, vec![imported_rev.clone()]);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::GIT_IMPORT,
        &import_view,
        std::slice::from_ref(&sync_id),
        None,
    )
    .unwrap();
    let mut last_snap_op = None;
    for i in 0..35u8 {
        let (op_id, _) = snapshot(&mut f, change, &[b'w', i]);
        last_snap_op = Some(op_id);
    }

    let (uncached, _) = OpIndex::open_read_only_uncached(&f.repo).unwrap();
    let total_ops = uncached.ops().len();
    assert!(total_ops > 32, "fixture must exceed 32-op tail window");
    assert_eq!(uncached.lazy_recent_ops_window(), None);

    let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro.is_full_index_loaded());
    assert_eq!(ro.lazy_recent_ops_window(), Some((32, total_ops)));

    let latest = ro.recent_ops(1).into_iter().next().unwrap();
    assert_eq!(Some(latest.op_id.clone()), last_snap_op);
    assert!(
        !ro.is_full_index_loaded(),
        "recent_ops(1) must stay on the lazy tail fast path"
    );

    assert_eq!(
        ro.created_revisions_for_op(&latest),
        uncached.created_revisions(latest.position)
    );
    assert!(
        !ro.is_full_index_loaded(),
        "created_revisions_for_op on non-Git-sync op must not hydrate full index"
    );

    // Git sync operation must hydrate on demand and return the imported revision.
    let git_import_op = uncached
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::GIT_IMPORT)
        .unwrap()
        .clone();
    assert_eq!(
        ro.created_revisions_for_op(&git_import_op),
        std::slice::from_ref(&imported_rev)
    );
    assert!(ro.is_full_index_loaded());
    assert_eq!(ro.lazy_recent_ops_window(), None);

    // Trailing UNDO in an uncheckpointed tail disables the lazy tail window.
    let ckpt_path = f.repo.dir().join("opindex.cache");
    let stale_ckpt = std::fs::read(&ckpt_path).unwrap();
    let _ = undo(&mut f, &last_snap_op.unwrap());
    std::fs::write(&ckpt_path, &stale_ckpt).unwrap();
    let (ro_undo, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert_eq!(ro_undo.lazy_recent_ops_window(), None);
}

#[test]
fn bounded_op_inspect_commands_stay_lazy_and_fall_back_with_exact_parity() {
    use pqvcs_cli_test_support::{assert_ok, OrdHarness};

    let h = OrdHarness::shared("lazy-op-inspect");
    assert_ok(&h.run_in_process(["init", "--no-git"]), "init --no-git");
    for i in 1..=20 {
        std::fs::write(h.work().join("f.txt"), format!("line {i}\n")).unwrap();
        assert_ok(
            &h.run_in_process(["save", "-m", &format!("save {i}")]),
            "save",
        );
    }

    let ckpt_path = h.work().join(".ord").join("opindex.cache");
    let saved_ckpt = std::fs::read(&ckpt_path).unwrap();

    let lazy_commands: &[&[&str]] = &[
        &["op", "log", "-n", "1"],
        &["op", "log", "-n", "1", "--json"],
        &["op", "log", "-n", "10", "--reverse", "--json"],
        &["log", "--ops", "-n", "5"],
        &["log", "--ops", "-n", "5", "--json"],
        &["op", "log", "-n", "3", "--format", "dot"],
        &["op", "show", "@"],
        &["op", "show", "@", "--json"],
        &["op", "log", "-n", "2", "--op-type", "save", "--json"],
    ];

    let mut lazy_outputs = Vec::with_capacity(lazy_commands.len());
    for args in lazy_commands {
        let before = OpIndex::thread_full_index_load_count();
        let out = h.run_in_process(*args);
        assert_ok(&out, &format!("lazy ord {}", args.join(" ")));
        assert_eq!(
            OpIndex::thread_full_index_load_count(),
            before,
            "`ord {}` must not hydrate full OpIndex on the lazy tail fast path",
            args.join(" ")
        );
        lazy_outputs.push(out.stdout);
    }

    // Fallback cases with checkpoint present: N > 32 and filter missing the 32-op tail window.
    let fallback_commands: &[&[&str]] = &[
        &["op", "log", "-n", "35", "--json"],
        &["op", "log", "-n", "1", "--op-type", "init", "--json"],
    ];
    let mut fallback_outputs = Vec::with_capacity(fallback_commands.len());
    for args in fallback_commands {
        let before = OpIndex::thread_full_index_load_count();
        let out = h.run_in_process(*args);
        assert_ok(&out, &format!("fallback ord {}", args.join(" ")));
        assert!(
            OpIndex::thread_full_index_load_count() > before,
            "`ord {}` must fall back to full OpIndex hydration",
            args.join(" ")
        );
        fallback_outputs.push(out.stdout);
    }

    // Remove opindex.cache to force eager byte-0 replay and verify byte-for-byte parity.
    std::fs::remove_file(&ckpt_path).unwrap();
    for (args, lazy_stdout) in lazy_commands.iter().zip(&lazy_outputs) {
        let eager = h.run_in_process(*args);
        assert_ok(&eager, &format!("eager ord {}", args.join(" ")));
        assert_eq!(
            lazy_stdout,
            &eager.stdout,
            "lazy output must match eager output for `ord {}`",
            args.join(" ")
        );
    }
    for (args, fallback_stdout) in fallback_commands.iter().zip(&fallback_outputs) {
        let eager = h.run_in_process(*args);
        assert_ok(&eager, &format!("eager fallback ord {}", args.join(" ")));
        assert_eq!(
            fallback_stdout,
            &eager.stdout,
            "fallback output must match eager output for `ord {}`",
            args.join(" ")
        );
    }

    // Trailing UNDO in uncheckpointed tail must hydrate and preserve exact undone flags.
    assert_ok(&h.run_in_process(["undo"]), "undo");
    std::fs::write(&ckpt_path, &saved_ckpt).unwrap();
    let before_undo = OpIndex::thread_full_index_load_count();
    let undo_lazy = h.run_in_process(["op", "log", "-n", "5", "--json"]);
    assert_ok(&undo_lazy, "op log with trailing undo");
    assert!(
        OpIndex::thread_full_index_load_count() > before_undo,
        "trailing UNDO in uncheckpointed tail must fall back to full hydration"
    );
    std::fs::remove_file(&ckpt_path).unwrap();
    let undo_eager = h.run_in_process(["op", "log", "-n", "5", "--json"]);
    assert_ok(&undo_eager, "eager op log with trailing undo");
    assert_eq!(undo_lazy.stdout, undo_eager.stdout);
}

#[test]
fn op_show_at_hydrates_created_revisions_for_git_import() {
    use pqvcs_cli_test_support::{assert_ok, OrdHarness};

    let h = OrdHarness::shared("lazy-op-show-git-import");
    let work = h.work();
    let git_in = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&work)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git_in(&["init", "-b", "main"]);
    std::fs::write(work.join("a.txt"), b"from git\n").unwrap();
    git_in(&["add", "a.txt"]);
    git_in(&["commit", "-m", "initial git commit"]);

    // `ord init` in an existing Git repo records INIT followed by GIT_IMPORT as `@`.
    assert_ok(&h.run_in_process(["init"]), "colocated init");

    let ckpt_path = work.join(".ord").join("opindex.cache");
    assert!(ckpt_path.exists());
    let lazy_show = h.run_in_process(["op", "show", "@", "--json"]);
    assert_ok(&lazy_show, "lazy op show @ on git import");
    let lazy_stdout = String::from_utf8_lossy(&lazy_show.stdout);
    assert!(
        lazy_stdout.contains("\"op_type\":\"git import\"")
            || lazy_stdout.contains("\"op_type\": \"git import\""),
        "expected git import as @, got: {lazy_stdout}"
    );
    assert!(
        lazy_stdout.contains("initial git commit"),
        "expected hydrated created_revisions for git import, got: {lazy_stdout}"
    );

    std::fs::remove_file(&ckpt_path).unwrap();
    let eager_show = h.run_in_process(["op", "show", "@", "--json"]);
    assert_ok(&eager_show, "eager op show @ on git import");
    assert_eq!(lazy_show.stdout, eager_show.stdout);
}
