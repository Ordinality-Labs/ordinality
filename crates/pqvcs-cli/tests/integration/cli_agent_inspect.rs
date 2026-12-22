//! CLI integration tests for `ord agent list` and `ord agent show`.

use std::fs::{self, File, OpenOptions};

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::Sor;

fn key_store(sor: &Sor) -> KeyStore {
    let dir = sor.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn init_repo(sor: &Sor) {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        &[revision],
        None,
    )
    .unwrap();
}

fn with_write_repo<T>(sor: &Sor, f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    let id = idx.current_view().unwrap();
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16], workload: &[u8]) -> Signer {
    let Signer::Device(device_key) = device else {
        panic!("fixture signer is not a device");
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

fn create_active_file(sor: &Sor, run: &[u8; 16], lock: bool) -> File {
    let dir = sor.work().join(".sor/runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    if lock {
        file.try_lock().unwrap();
    }
    file
}

fn snapshot_work(repo: &Repo, idx: &mut OpIndex, signer: &Signer) {
    let scan::RevisionScan { changed, state, .. } = scan::scan_revision(repo, idx, &[]).unwrap();
    if let Some((view, rev)) = changed {
        record(repo, idx, signer, op_type::SNAPSHOT, &view, &[rev], None).unwrap();
    }
    state.save(repo).unwrap();
}

#[test]
fn agent_list_classifies_active_ended_closed_and_dead_runs_read_only() {
    let sor = Sor::new("agent-list-statuses");
    init_repo(&sor);

    let ended_run = [0x11; 16];
    let closed_run = [0x22; 16];
    let dead_run = [0x33; 16];
    let active_run = [0x44; 16];

    with_write_repo(&sor, |repo, idx, device| {
        // 1. Ended run with 1 file change (3 ops: start, snapshot, end).
        let a1 = agent_signer(repo, device, ended_run, b"local:ended-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_START, &v, &[], None).unwrap();
        fs::write(sor.work().join("ended.txt"), b"hello\n").unwrap();
        snapshot_work(repo, idx, &a1);
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_END, &v, &[], None).unwrap();

        // 2. Closed run (2 ops: start, run_closed).
        let a2 = agent_signer(repo, device, closed_run, b"local:closed-bot");
        let v = current_view(repo, idx);
        let start2 = record(repo, idx, &a2, op_type::RUN_START, &v, &[], None).unwrap();
        let v = current_view(repo, idx);
        record(
            repo,
            idx,
            device,
            op_type::RUN_CLOSED,
            &v,
            &[],
            Some(&start2),
        )
        .unwrap();

        // 3. Dead run (open in log, unlocked active file).
        let a3 = agent_signer(repo, device, dead_run, b"local:dead-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a3, op_type::RUN_START, &v, &[], None).unwrap();
        drop(create_active_file(&sor, &dead_run, false));

        // 4. Active run (open in log, active lock held below).
        let a4 = agent_signer(repo, device, active_run, b"local:active-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a4, op_type::RUN_START, &v, &[], None).unwrap();
    });

    let _active_lock = create_active_file(&sor, &active_run, true);
    let oplog_path = sor.work().join(".sor/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Unfiltered list: newest first, all four statuses present.
    let list = sor.run(["agent", "list"]);
    assert_eq!(
        list.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let stdout = String::from_utf8(list.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{stdout}");
    assert!(
        lines[0].starts_with("44444444")
            && lines[0].contains("active")
            && lines[0].contains("local:active-bot"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("33333333")
            && lines[1].contains("dead")
            && lines[1].contains("local:dead-bot"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].starts_with("22222222")
            && lines[2].contains("closed")
            && lines[2].contains("local:closed-bot")
            && lines[2].contains("2 ops"),
        "{}",
        lines[2]
    );
    assert!(
        lines[3].starts_with("11111111")
            && lines[3].contains("ended")
            && lines[3].contains("local:ended-bot")
            && lines[3].contains("3 ops"),
        "{}",
        lines[3]
    );

    // Status filter + -n limit.
    for (status, prefix) in [
        ("active", "44444444"),
        ("dead", "33333333"),
        ("closed", "22222222"),
        ("ended", "11111111"),
    ] {
        let filtered = sor.run(["agent", "list", "--status", status]);
        assert_eq!(filtered.status.code(), Some(0));
        let text = String::from_utf8(filtered.stdout).unwrap();
        let filtered_lines: Vec<&str> = text.lines().collect();
        assert_eq!(filtered_lines.len(), 1, "status={status}: {text}");
        assert!(
            filtered_lines[0].starts_with(prefix),
            "status={status}: {text}"
        );
    }

    let limited = sor.run(["agent", "list", "-n", "2"]);
    assert_eq!(limited.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(limited.stdout).unwrap().lines().count(),
        2
    );

    // JSON output.
    let json = sor.run(["agent", "list", "--json"]);
    assert_eq!(
        json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert!(json.stderr.is_empty());
    let json_text = String::from_utf8(json.stdout).unwrap();
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent list\",\"ok\":true,\"data\":{\"runs\":["
        ),
        "{json_text}"
    );
    for needle in [
        "\"status\":\"active\"",
        "\"status\":\"dead\"",
        "\"status\":\"closed\"",
        "\"status\":\"ended\"",
        "\"workload\":\"local:ended-bot\"",
        "\"operations\":3",
    ] {
        assert!(json_text.contains(needle), "missing {needle}: {json_text}");
    }

    // Read-only guarantee: .sor/oplog is byte-identical.
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn agent_show_displays_metadata_changed_files_and_errors() {
    let sor = Sor::new("agent-show");
    init_repo(&sor);

    let run_a = [0xaa, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let run_b = [0xaa, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    with_write_repo(&sor, |repo, idx, device| {
        fs::write(sor.work().join("modified.txt"), b"before\n").unwrap();
        fs::write(sor.work().join("removed.txt"), b"bye\n").unwrap();
        snapshot_work(repo, idx, device);

        let a = agent_signer(repo, device, run_a, b"local:inspector");
        let v = current_view(repo, idx);
        record(repo, idx, &a, op_type::RUN_START, &v, &[], None).unwrap();

        fs::write(sor.work().join("modified.txt"), b"after\n").unwrap();
        fs::write(sor.work().join("added.txt"), b"new\n").unwrap();
        fs::remove_file(sor.work().join("removed.txt")).unwrap();
        snapshot_work(repo, idx, &a);

        // Interleaved device edit should NOT be attributed to run_a.
        fs::write(sor.work().join("device_only.txt"), b"device\n").unwrap();
        snapshot_work(repo, idx, device);

        let v = current_view(repo, idx);
        record(repo, idx, &a, op_type::RUN_END, &v, &[], None).unwrap();

        // Second run sharing prefix "aa" to test ambiguity.
        let b = agent_signer(repo, device, run_b, b"local:other");
        let v = current_view(repo, idx);
        record(repo, idx, &b, op_type::RUN_START, &v, &[], None).unwrap();
        let v = current_view(repo, idx);
        record(repo, idx, &b, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let oplog_path = sor.work().join(".sor/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Human output.
    let show = sor.run(["agent", "show", "aa01"]);
    assert_eq!(
        show.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let text = String::from_utf8(show.stdout).unwrap();
    assert!(text.contains(&hex::encode(run_a)), "{text}");
    assert!(text.contains("workload:   local:inspector"), "{text}");
    assert!(text.contains("status:     ended"), "{text}");
    assert!(text.contains("operations: 3"), "{text}");
    assert!(text.contains("  added.txt\n"), "{text}");
    assert!(text.contains("  modified.txt\n"), "{text}");
    assert!(text.contains("  removed.txt\n"), "{text}");
    assert!(!text.contains("device_only.txt"), "{text}");

    // JSON output.
    let json = sor.run(["agent", "show", "aa01", "--json"]);
    assert_eq!(
        json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert!(json.stderr.is_empty());
    let json_text = String::from_utf8(json.stdout).unwrap();
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent show\",\"ok\":true,\"data\":{"
        ),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"changed_paths\":[\"added.txt\",\"modified.txt\",\"removed.txt\"]"),
        "{json_text}"
    );

    // Unknown prefix (human + JSON).
    let unknown = sor.run(["agent", "show", "deadbeef"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown agent run deadbeef"));

    let unknown_json = sor.run(["agent", "show", "deadbeef", "--json"]);
    assert_eq!(unknown_json.status.code(), Some(1));
    assert!(unknown_json.stdout.is_empty());
    let err_text = String::from_utf8(unknown_json.stderr).unwrap();
    assert!(
        err_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent show\",\"ok\":false,\"error\":{\"kind\":\"unknown_run\","
        ),
        "{err_text}"
    );

    // Ambiguous prefix (human + JSON).
    let ambiguous = sor.run(["agent", "show", "aa"]);
    assert_eq!(ambiguous.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("ambiguous agent run prefix"));

    let ambiguous_json = sor.run(["agent", "show", "aa", "--json"]);
    assert_eq!(ambiguous_json.status.code(), Some(1));
    assert!(ambiguous_json.stdout.is_empty());
    let amb_err = String::from_utf8(ambiguous_json.stderr).unwrap();
    assert!(
        amb_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent show\",\"ok\":false,\"error\":{\"kind\":\"kernel_error\","
        ),
        "{amb_err}"
    );

    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn agent_list_and_show_escape_untrusted_workload_and_paths() {
    let sor = Sor::new("agent-escape");
    init_repo(&sor);

    let run = [0x55; 16];
    with_write_repo(&sor, |repo, idx, device| {
        let agent = agent_signer(repo, device, run, b"local:bad\x1b[31m\nname");
        let view = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();

        // Store a Tree containing a control-byte filename directly so this test
        // works identically on every OS filesystem.
        let blob = pqvcs_kernel::chunk::store_file(
            repo.store(),
            repo.config().hash,
            b"x",
            &pqvcs_kernel::chunk::ChunkerParams::default(),
        )
        .unwrap();
        let tree = Tree::new(vec![TreeEntry {
            name: b"evil\x1b[31m\nfile".to_vec(),
            kind: EntryKind::File,
            target: blob,
        }])
        .unwrap();
        let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
        let cur_change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let next_change = Change {
            id: cur_change.id,
            parents: cur_change.parents,
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: vec![],
            time: SystemClock.now(),
        };
        let rev = repo.store().put(&next_change.encode().unwrap()).unwrap();
        let next_view = View::new(rev.clone(), vec![]).unwrap();
        record(
            repo,
            idx,
            &agent,
            op_type::SNAPSHOT,
            &next_view,
            &[rev],
            None,
        )
        .unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &next_view, &[], None).unwrap();
    });

    let list = sor.run(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_text = String::from_utf8(list.stdout).unwrap();
    assert!(!list_text.contains('\x1b'), "{list_text}");
    assert!(
        list_text.contains(r"local:bad\x1b[31m\x0aname"),
        "{list_text}"
    );

    let show = sor.run(["agent", "show", "55555555"]);
    assert_eq!(show.status.code(), Some(0));
    let show_text = String::from_utf8(show.stdout).unwrap();
    assert!(!show_text.contains('\x1b'), "{show_text}");
    assert!(
        show_text.contains(r"local:bad\x1b[31m\x0aname"),
        "{show_text}"
    );
    assert!(show_text.contains(r"evil\x1b[31m\x0afile"), "{show_text}");
}

#[test]
fn agent_list_and_show_outside_repo_emit_json_error_envelope() {
    let sor = Sor::new("agent-no-repo-json");
    for (args, cmd) in [
        (&["agent", "list", "--json"][..], "agent list"),
        (&["agent", "show", "abcd", "--json"][..], "agent show"),
    ] {
        let out = sor.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            err.starts_with(&format!(
                "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{cmd}\",\"ok\":false,\"error\":{{\"kind\":\"no_repository\","
            )),
            "ord {args:?}: {err}"
        );
    }
}

#[test]
fn agent_wrapper_invocation_and_usage_errors_still_work() {
    let sor = Sor::new("agent-wrapper-regression");
    init_repo(&sor);

    // Usage errors must still exit 2.
    for bad in [
        &["agent"][..],
        &["agent", "--name", "test"][..],
        &["agent", "--name", "test", "list"][..],
        &["agent", "--hours", "2", "show", "abcd"][..],
    ] {
        let out = sor.run(bad);
        assert_eq!(out.status.code(), Some(2), "ord {bad:?}");
    }

    // Existing `ord agent --name test -- true` continues to work.
    #[cfg(unix)]
    {
        let out = sor.run(["agent", "--name", "test", "--", "true"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let list = sor.run(["agent", "list"]);
        assert_eq!(list.status.code(), Some(0));
        let text = String::from_utf8(list.stdout).unwrap();
        assert!(
            text.contains("local:test") && text.contains("ended"),
            "{text}"
        );
    }
}

#[test]
fn agent_diff_and_show_stat_patch_cover_text_binary_symlink_executable_and_conflict() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide};

    let sor = Sor::new("agent-diff-and-show");
    init_repo(&sor);

    let run_a = [0xc1, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let run_b = [0xc1, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    with_write_repo(&sor, |repo, idx, device| {
        let put_blob = |bytes: &[u8]| {
            store_file(
                repo.store(),
                repo.config().hash,
                bytes,
                &ChunkerParams::default(),
            )
            .unwrap()
        };

        // Baseline tree with text, deleted, binary, mode-change, and symlink entries.
        let before_src = Tree::new(vec![TreeEntry {
            name: b"app.rs".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"fn main() {\n    println!(\"v1\");\n}\n"),
        }])
        .unwrap();
        let before_src_id = repo.store().put(&before_src.encode().unwrap()).unwrap();

        let before_tree = Tree::new(vec![
            TreeEntry {
                name: b"bin.dat".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"\x00\x01\x02before"),
            },
            TreeEntry {
                name: b"old.txt".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"remove me\n"),
            },
            TreeEntry {
                name: b"script.sh".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"#!/bin/sh\necho hi\n"),
            },
            TreeEntry {
                name: b"src".to_vec(),
                kind: EntryKind::Directory,
                target: before_src_id,
            },
        ])
        .unwrap();
        let before_tree_id = repo.store().put(&before_tree.encode().unwrap()).unwrap();
        let init_view = current_view(repo, idx);
        let init_change =
            Change::decode(&repo.store().get(&init_view.working_copy).unwrap()).unwrap();
        let base_change = Change {
            id: init_change.id,
            parents: vec![init_view.working_copy.clone()],
            predecessors: vec![],
            tree: before_tree_id,
            description: b"baseline".to_vec(),
            time: SystemClock.now(),
        };
        let base_rev = repo.store().put(&base_change.encode().unwrap()).unwrap();
        let base_view =
            View::new(base_rev.clone(), vec![(b"main".to_vec(), base_rev.clone())]).unwrap();
        record(
            repo,
            idx,
            device,
            op_type::SNAPSHOT,
            &base_view,
            std::slice::from_ref(&base_rev),
            None,
        )
        .unwrap();

        let agent = agent_signer(repo, device, run_a, b"local:diff-bot");
        record(repo, idx, &agent, op_type::RUN_START, &base_view, &[], None).unwrap();

        // After-run tree: modified text, added text, deleted text, binary change,
        // executable mode change, added symlink, and conflict entry.
        let after_src = Tree::new(vec![
            TreeEntry {
                name: b"app.rs".to_vec(),
                kind: EntryKind::File,
                target: put_blob(
                    b"fn main() {\n    println!(\"v2\");\n    println!(\"extra\");\n}\n",
                ),
            },
            TreeEntry {
                name: b"new.rs".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"pub fn added() {}\n"),
            },
        ])
        .unwrap();
        let after_src_id = repo.store().put(&after_src.encode().unwrap()).unwrap();

        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::absent(),
            current: ConflictSide::entry(EntryKind::File, put_blob(b"cur\n")),
            other: ConflictSide::entry(EntryKind::File, put_blob(b"oth\n")),
        };
        let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();

        let after_tree = Tree::new(vec![
            TreeEntry {
                name: b"bin.dat".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"\x00\x01\x02after"),
            },
            TreeEntry {
                name: b"conflicted.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_id,
            },
            TreeEntry {
                name: b"link.txt".to_vec(),
                kind: EntryKind::Symlink,
                target: put_blob(b"src/app.rs"),
            },
            TreeEntry {
                name: b"script.sh".to_vec(),
                kind: EntryKind::Executable,
                target: put_blob(b"#!/bin/sh\necho hi\n"),
            },
            TreeEntry {
                name: b"src".to_vec(),
                kind: EntryKind::Directory,
                target: after_src_id,
            },
        ])
        .unwrap();
        let after_tree_id = repo.store().put(&after_tree.encode().unwrap()).unwrap();
        let after_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_rev],
            predecessors: vec![],
            tree: after_tree_id,
            description: b"agent work".to_vec(),
            time: SystemClock.now(),
        };
        let after_rev = repo.store().put(&after_change.encode().unwrap()).unwrap();
        let after_view = View::new(
            after_rev.clone(),
            vec![(b"main".to_vec(), after_rev.clone())],
        )
        .unwrap();
        record(
            repo,
            idx,
            &agent,
            op_type::SNAPSHOT,
            &after_view,
            &[after_rev],
            None,
        )
        .unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &after_view, &[], None).unwrap();

        // Second run sharing prefix c1 for ambiguity tests.
        let agent_b = agent_signer(repo, device, run_b, b"local:other");
        record(
            repo,
            idx,
            &agent_b,
            op_type::RUN_START,
            &after_view,
            &[],
            None,
        )
        .unwrap();
        record(
            repo,
            idx,
            &agent_b,
            op_type::RUN_END,
            &after_view,
            &[],
            None,
        )
        .unwrap();
    });

    let oplog_path = sor.work().join(".sor/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // 1. `ord agent diff c101 --stat`
    let stat = sor.run(["agent", "diff", "c101", "--stat"]);
    assert_eq!(
        stat.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stat.stderr)
    );
    let stat_text = String::from_utf8(stat.stdout).unwrap();
    assert!(stat_text.contains("M bin.dat  [binary]"), "{stat_text}");
    assert!(
        stat_text.contains("A conflicted.txt  [conflict]"),
        "{stat_text}"
    );
    assert!(stat_text.contains("A link.txt  [symlink]"), "{stat_text}");
    assert!(stat_text.contains("D old.txt  +0 -1"), "{stat_text}");
    assert!(
        stat_text.contains("M script.sh  +0 -0 [mode 100644 -> 100755]"),
        "{stat_text}"
    );
    assert!(stat_text.contains("M src/app.rs  +2 -1"), "{stat_text}");
    assert!(stat_text.contains("A src/new.rs  +1 -0"), "{stat_text}");
    assert!(
        stat_text.contains("7 files changed, 3 insertions(+), 2 deletions(-)"),
        "{stat_text}"
    );

    // 2. `ord agent diff c101` (full unified diff + non-text markers)
    let diff = sor.run(["agent", "diff", "c101"]);
    assert_eq!(
        diff.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_text = String::from_utf8(diff.stdout).unwrap();
    assert!(
        diff_text.contains("Binary files a/bin.dat and b/bin.dat differ"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("conflict entry: absent -> conflict"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("symlink added: -> src/app.rs"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("old mode 100644\nnew mode 100755"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains("--- a/src/app.rs\n+++ b/src/app.rs\n"),
        "{diff_text}"
    );
    assert!(
        diff_text.contains(
            "-    println!(\"v1\");\n+    println!(\"v2\");\n+    println!(\"extra\");\n"
        ),
        "{diff_text}"
    );
    assert!(
        diff_text
            .contains("--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1,1 @@\n+pub fn added() {}\n"),
        "{diff_text}"
    );

    // 3. Path-filtered `ord agent diff c101 src/app.rs` and directory prefix `src`
    let single = sor.run(["agent", "diff", "c101", "src/app.rs"]);
    assert_eq!(single.status.code(), Some(0));
    let single_text = String::from_utf8(single.stdout).unwrap();
    assert!(single_text.contains("src/app.rs"), "{single_text}");
    assert!(!single_text.contains("src/new.rs"), "{single_text}");
    assert!(!single_text.contains("bin.dat"), "{single_text}");

    let dir_json = sor.run(["agent", "diff", "c101", "--stat", "--json", "src"]);
    assert_eq!(
        dir_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dir_json.stderr)
    );
    let dir_json_text = String::from_utf8(dir_json.stdout).unwrap();
    assert!(
        dir_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent diff\",\"ok\":true,\"data\":{"
        ),
        "{dir_json_text}"
    );
    assert!(
        dir_json_text.contains("\"path\":\"src/app.rs\""),
        "{dir_json_text}"
    );
    assert!(
        dir_json_text.contains("\"path\":\"src/new.rs\""),
        "{dir_json_text}"
    );
    assert!(!dir_json_text.contains("bin.dat"), "{dir_json_text}");
    assert!(
        dir_json_text.contains("\"summary\":{\"files\":2,\"insertions\":3,\"deletions\":1}"),
        "{dir_json_text}"
    );

    // Untouched path returns a clear error (human + JSON).
    let missing = sor.run(["agent", "diff", "c101", "untouched.rs", "--json"]);
    assert_eq!(missing.status.code(), Some(1));
    let missing_err = String::from_utf8(missing.stderr).unwrap();
    assert!(
        missing_err.contains("\"command\":\"agent diff\"")
            && missing_err.contains("\"kind\":\"path_not_changed_by_run\""),
        "{missing_err}"
    );

    // 4. `ord agent show c101 --stat --patch` (human + JSON)
    let show = sor.run(["agent", "show", "c101", "--stat", "--patch"]);
    assert_eq!(
        show.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let show_text = String::from_utf8(show.stdout).unwrap();
    assert!(
        show_text.contains("workload:   local:diff-bot"),
        "{show_text}"
    );
    assert!(show_text.contains("  M src/app.rs  +2 -1"), "{show_text}");
    assert!(
        show_text.contains("diff --ord a/src/app.rs b/src/app.rs"),
        "{show_text}"
    );

    let show_json = sor.run(["agent", "show", "c101", "--stat", "--patch", "--json"]);
    assert_eq!(show_json.status.code(), Some(0));
    let show_json_text = String::from_utf8(show_json.stdout).unwrap();
    assert!(
        show_json_text.contains("\"command\":\"agent show\""),
        "{show_json_text}"
    );
    assert!(show_json_text.contains("\"files\":["), "{show_json_text}");
    assert!(
        show_json_text.contains("\"patch\":\"diff --ord"),
        "{show_json_text}"
    );
    assert!(
        show_json_text.contains("\"summary\":{\"files\":7,\"insertions\":3,\"deletions\":2}"),
        "{show_json_text}"
    );

    // 5. `run:<prefix>` revset works across `ord log` and `ord file` commands.
    let log_out = sor.run(["log", "-r", "run:c101"]);
    assert_eq!(
        log_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&log_out.stderr)
    );
    let log_text = String::from_utf8(log_out.stdout).unwrap();
    assert!(log_text.contains("agent work"), "{log_text}");

    let file_list = sor.run(["file", "list", "-r", "run:c101"]);
    assert_eq!(
        file_list.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&file_list.stderr)
    );
    let list_text = String::from_utf8(file_list.stdout).unwrap();
    assert!(list_text.contains("src/new.rs"), "{list_text}");
    assert!(!list_text.contains("old.txt"), "{list_text}");

    let file_before = sor.run(["file", "show", "-r", "run:c101:before", "old.txt"]);
    assert_eq!(
        file_before.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&file_before.stderr)
    );
    assert_eq!(
        String::from_utf8(file_before.stdout).unwrap(),
        "remove me\n"
    );

    let unknown_run = sor.run(["log", "-r", "run:deadbeef"]);
    assert_eq!(unknown_run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown_run.stderr).contains("unknown agent run deadbeef"));

    let amb_run = sor.run(["file", "list", "-r", "run:c1"]);
    assert_eq!(amb_run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&amb_run.stderr).contains("ambiguous agent run prefix"));

    // Read-only guarantee: .sor/oplog was never modified.
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}
