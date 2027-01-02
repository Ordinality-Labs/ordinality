//! Integration tests for unified `ord op restore` feedback (`--dry-run`,
//! `--stat`, `-p`, branch deltas, checkout notices, ANSI/escaping invariants)
//! and `ord op log` filtering (`--op-type`, `--author`, `--since`, `--until`,
//! `--reverse`) in both human and `--json` modes.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

fn inspect_ops(ord: &OrdHarness) -> Vec<pqvcs_cli::ops::IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

fn short_op_id(op: &pqvcs_cli::ops::IndexedOp) -> String {
    hex::encode(op.op_id.digest())[..12].to_owned()
}

fn collect_object_files(root: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let objects_dir = root.join(".ord").join("objects");
    if !objects_dir.exists() {
        return out;
    }
    let mut stack = vec![objects_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path.strip_prefix(&objects_dir).unwrap().to_path_buf());
            }
        }
    }
    out
}

#[test]
fn op_restore_dry_run_and_live_render_styled_feedback_deltas_stat_patch_and_respect_no_color() {
    let ord = OrdHarness::shared("op-restore-feedback");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let save_a = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save_a_id = short_op_id(&save_a);

    fs::write(ord.work().join("a.txt"), b"alpha v2\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "edit a add b"]), "save b");
    ok(
        ord.run_in_process(["branch", "create", "feat"]),
        "branch create feat",
    );

    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let objects_before = collect_object_files(&ord.work());

    // Dry-run plain vs colored with --stat and -p.
    let dry_plain = ok(
        ord.run_in_process([
            "--color",
            "never",
            "op",
            "restore",
            &save_a_id,
            "--dry-run",
            "--stat",
            "-p",
        ]),
        "op restore --dry-run --stat -p plain",
    );
    let dry_colored = ok(
        ord.run_in_process([
            "--color",
            "always",
            "op",
            "restore",
            &save_a_id,
            "--dry-run",
            "--stat",
            "-p",
        ]),
        "op restore --dry-run --stat -p colored",
    );
    assert!(!dry_plain.contains('\x1b'), "{dry_plain:?}");
    assert!(dry_colored.contains("\x1b["), "{dry_colored:?}");
    assert_eq!(strip_ansi(&dry_colored), dry_plain);
    assert!(dry_plain.contains("would restore operation"), "{dry_plain}");
    assert!(dry_plain.contains("revert a.txt"), "{dry_plain}");
    assert!(dry_plain.contains("remove b.txt"), "{dry_plain}");
    assert!(dry_plain.contains("branches (2):"), "{dry_plain}");
    assert!(dry_plain.contains("deleted feat"), "{dry_plain}");
    assert!(dry_plain.contains("moved   main:"), "{dry_plain}");
    assert!(dry_plain.contains("-alpha v2"), "{dry_plain}");
    assert!(dry_plain.contains("+alpha v1"), "{dry_plain}");

    // Dry-run branch deltas must actually carry ANSI styling in colored mode.
    let branch_line_colored = dry_colored
        .lines()
        .find(|l| strip_ansi(l).contains("deleted feat"))
        .expect("branch delta line missing");
    assert!(
        branch_line_colored.contains("\x1b["),
        "branch delta should be styled: {branch_line_colored:?}"
    );

    // NO_COLOR=1, TERM=dumb, and --json emit zero ANSI escape bytes.
    let dry_no_color = ord.run_in_process_with_env(
        &ord.work(),
        ["op", "restore", &save_a_id, "--dry-run", "--stat", "-p"],
        &[
            ("NO_COLOR", Some(OsStr::new("1"))),
            ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
            ("TERM", Some(OsStr::new("xterm-256color"))),
        ],
    );
    assert_eq!(dry_no_color.status.code(), Some(0));
    assert!(!dry_no_color.stdout.contains(&0x1b));

    let dry_dumb = ord.run_in_process_with_env(
        &ord.work(),
        ["op", "restore", &save_a_id, "--dry-run", "--stat", "-p"],
        &[
            ("NO_COLOR", None),
            ("CLICOLOR_FORCE", None),
            ("TERM", Some(OsStr::new("dumb"))),
        ],
    );
    assert_eq!(dry_dumb.status.code(), Some(0));
    assert!(!dry_dumb.stdout.contains(&0x1b));

    let dry_json = ord.run_in_process_with_env(
        &ord.work(),
        [
            "--color",
            "always",
            "--json",
            "op",
            "restore",
            &save_a_id,
            "--dry-run",
            "--stat",
            "-p",
        ],
        &[("CLICOLOR_FORCE", Some(OsStr::new("1")))],
    );
    assert_eq!(dry_json.status.code(), Some(0));
    assert!(!dry_json.stdout.contains(&0x1b));
    assert!(stdout(&dry_json).contains("\"command\":\"op restore\""));

    // Dry-run must leave .ord/oplog and .ord/objects strictly unchanged.
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(collect_object_files(&ord.work()), objects_before);

    // Live restore with --color always --stat -p emits styled header, path counts,
    // branch deltas, and diffstat/patch preview.
    let live_colored = ok(
        ord.run_in_process([
            "--color", "always", "op", "restore", &save_a_id, "--yes", "--stat", "-p",
        ]),
        "live op restore --stat -p colored",
    );
    assert!(live_colored.contains("\x1b["), "{live_colored:?}");
    let live_stripped = strip_ansi(&live_colored);
    assert!(
        live_stripped.contains("restored operation "),
        "{live_stripped}"
    );
    assert!(live_stripped.contains("written a.txt"), "{live_stripped}");
    assert!(live_stripped.contains("removed b.txt"), "{live_stripped}");
    assert!(
        live_stripped.contains("2 paths changed: 1 written, 1 removed"),
        "{live_stripped}"
    );
    assert!(live_stripped.contains("branches (2):"), "{live_stripped}");
    assert!(live_stripped.contains("deleted feat"), "{live_stripped}");
    assert!(live_stripped.contains("moved   main:"), "{live_stripped}");
    assert!(live_stripped.contains("-alpha v2"), "{live_stripped}");
    assert!(live_stripped.contains("+alpha v1"), "{live_stripped}");

    // Restore back to pre-restore state with --color never to verify plain output has zero ANSI
    // and strip_ansi parity.
    let branch_op = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::BRANCH)
        .unwrap();
    let branch_op_id = short_op_id(&branch_op);
    let live_plain = ok(
        ord.run_in_process([
            "--color",
            "never",
            "op",
            "restore",
            &branch_op_id,
            "--yes",
            "--stat",
        ]),
        "live op restore --stat plain",
    );
    assert!(!live_plain.contains('\x1b'), "{live_plain:?}");
    assert!(live_plain.contains("restored operation "), "{live_plain}");
    assert!(live_plain.contains("added   feat"), "{live_plain}");
}

#[test]
fn op_restore_escapes_control_bytes_in_paths_and_branch_names() {
    let ord = OrdHarness::shared("op-restore-escape");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let alg = default_composite_algorithm();
    let (secret, _) = KeyStore::file(ord.key_dir())
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    let device = Signer::Device(secret.key_pair().unwrap());
    let now = SystemClock.now();

    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let cid = ChangeId::random().unwrap();
    let rev0 = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![],
                tree: empty_tree,
                description: b"init".to_vec(),
                time: now.saturating_sub(2_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0 = View::new(rev0.clone(), vec![]).unwrap();
    let _op0 = record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&rev0),
        None,
    )
    .unwrap();

    // Second op introduces a malicious branch name and a path with an ESC byte.
    let blob = repo
        .store()
        .put(
            &Blob {
                content: b"payload\n".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let evil_tree = repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"evil\x1b[31m.txt".to_vec(),
                kind: EntryKind::File,
                target: blob,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let rev1 = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![rev0.clone()],
                predecessors: vec![],
                tree: evil_tree,
                description: b"evil".to_vec(),
                time: now.saturating_sub(1_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1 = View::new(
        rev1.clone(),
        vec![(b"bad\x1b[31mbranch".to_vec(), rev1.clone())],
    )
    .unwrap();
    let op1 = record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v1,
        &[rev1],
        None,
    )
    .unwrap();
    // Record a third op back to empty v0 so current disk (empty) matches current_view,
    // and restoring op1 introduces both the malicious path and malicious branch name.
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v0,
        &[rev0],
        None,
    )
    .unwrap();

    let op1_prefix = hex::encode(op1.digest())[..12].to_owned();
    drop(idx);
    drop(repo);
    let dry_plain = ok(
        ord.run_in_process([
            "--color",
            "never",
            "op",
            "restore",
            &op1_prefix,
            "--dry-run",
            "--stat",
        ]),
        "op restore --dry-run escape plain",
    );
    let dry_colored = ok(
        ord.run_in_process([
            "--color",
            "always",
            "op",
            "restore",
            &op1_prefix,
            "--dry-run",
            "--stat",
        ]),
        "op restore --dry-run escape colored",
    );
    assert!(!dry_plain.contains('\x1b'), "{dry_plain:?}");
    assert!(dry_plain.contains("evil\\x1b[31m.txt"), "{dry_plain}");
    assert!(dry_plain.contains("bad\\x1b[31mbranch"), "{dry_plain}");
    assert_eq!(strip_ansi(&dry_colored), dry_plain);
}

#[test]
fn op_log_filters_match_in_human_and_json_modes_and_stay_read_only() {
    let ord = OrdHarness::shared("op-log-filters");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let alg = default_composite_algorithm();
    let (secret, _) = KeyStore::file(ord.key_dir())
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    let device = Signer::Device(secret.key_pair().unwrap());

    let now = SystemClock.now();
    let old_time = 1_700_000_000_000u64; // 2023-11-14T22:13:20Z

    // Prepare an agent signer for author filtering.
    let run = [0x42; 16];
    let agent_kp = KeyPair::generate(Profile::Default).unwrap();
    let delegation_rec = DelegationRecord {
        delegator: device.key().key_id(),
        agent_public_key: agent_kp.public().clone(),
        workload: b"alice-bot".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(60_000),
        expiry: now.saturating_add(3_600_000),
    };
    let delegation = SignedRecord::sign(&delegation_rec, device.key(), Profile::Default).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    let run_dir = repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("delegation"),
        StoredRecord::from_signed(&delegation).encode().unwrap(),
    )
    .unwrap();
    let agent = Signer::Agent {
        key: agent_kp,
        delegation,
        delegation_id,
        run,
    };

    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let cid = ChangeId::random().unwrap();
    let rev = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![],
                tree: empty_tree,
                description: b"base".to_vec(),
                time: old_time,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();

    let op_init = record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    let op_save_old = record(
        &repo,
        &mut idx,
        &device,
        op_type::SAVE,
        &view,
        &[rev.clone(), rev.clone()],
        None,
    )
    .unwrap();
    let op_rebase_agent = record(
        &repo,
        &mut idx,
        &agent,
        op_type::REBASE,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    let op_save_new = record(
        &repo,
        &mut idx,
        &device,
        op_type::SAVE,
        &view,
        &[rev.clone(), rev],
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let objects_before = collect_object_files(&ord.work());

    // 1. --op-type + --author filter in both human and --json modes.
    let filtered_human = ok(
        ord.run_in_process([
            "--color",
            "never",
            "op",
            "log",
            "--op-type",
            "rebase",
            "--author",
            "alice-bot",
        ]),
        "op log --op-type rebase --author alice-bot",
    );
    let filtered_colored = ok(
        ord.run_in_process([
            "--color",
            "always",
            "op",
            "log",
            "--op-type",
            "rebase",
            "--author",
            "alice-bot",
        ]),
        "op log colored",
    );
    assert!(filtered_colored.contains("\x1b["), "{filtered_colored:?}");
    assert!(!filtered_human.contains('\x1b'), "{filtered_human:?}");
    assert_eq!(strip_ansi(&filtered_colored), filtered_human);
    assert_eq!(filtered_human.lines().count(), 1, "{filtered_human}");
    assert!(
        filtered_human.contains(&hex::encode(op_rebase_agent.digest())[..12]),
        "{filtered_human}"
    );

    let filtered_json = ok(
        ord.run_in_process([
            "--color",
            "always",
            "--json",
            "op",
            "log",
            "--op-type",
            "rebase",
            "--author",
            "alice-bot",
        ]),
        "op log --json filtered",
    );
    assert!(!filtered_json.contains('\x1b'), "{filtered_json:?}");
    assert!(
        filtered_json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op log\",\"ok\":true,\"data\":{\"operations\":["
        ),
        "{filtered_json}"
    );
    assert!(
        filtered_json.contains(&op_rebase_agent.render()),
        "{filtered_json}"
    );
    assert!(
        !filtered_json.contains(&op_save_old.render()),
        "{filtered_json}"
    );
    assert!(
        !filtered_json.contains(&op_save_new.render()),
        "{filtered_json}"
    );

    // 2. --since and --until date filters in both human and JSON modes.
    let since_past_json = ok(
        ord.run_in_process(["--json", "op", "log", "--since", "2000-01-01"]),
        "op log --since 2000-01-01 --json",
    );
    assert!(
        since_past_json.contains(&op_init.render()),
        "{since_past_json}"
    );
    assert!(
        since_past_json.contains(&op_save_new.render()),
        "{since_past_json}"
    );

    let since_rel_human = ok(
        ord.run_in_process(["--color", "never", "op", "log", "--since", "7d"]),
        "op log --since 7d",
    );
    assert_eq!(since_rel_human.lines().count(), 4, "{since_rel_human}");

    let until_past_json = ok(
        ord.run_in_process(["--json", "op", "log", "--until", "2000-01-01"]),
        "op log --until 2000-01-01 --json",
    );
    assert!(
        until_past_json.contains("\"operations\":[]"),
        "{until_past_json}"
    );

    let since_future_human = ok(
        ord.run_in_process(["--color", "never", "op", "log", "--since", "2099-01-01"]),
        "op log --since 2099-01-01",
    );
    assert!(since_future_human.is_empty(), "{since_future_human}");

    // 3. --op-type save --reverse puts older save before newer save in both human and JSON.
    let rev_human = ok(
        ord.run_in_process([
            "--color",
            "never",
            "op",
            "log",
            "--op-type",
            "save",
            "--reverse",
        ]),
        "op log --op-type save --reverse",
    );
    let rev_lines: Vec<&str> = rev_human.lines().collect();
    assert_eq!(rev_lines.len(), 2, "{rev_human}");
    assert!(
        rev_lines[0].contains(&hex::encode(op_save_old.digest())[..12]),
        "{rev_human}"
    );
    assert!(
        rev_lines[1].contains(&hex::encode(op_save_new.digest())[..12]),
        "{rev_human}"
    );

    let rev_json = ok(
        ord.run_in_process(["--json", "op", "log", "--op-type", "save", "--reverse"]),
        "op log --op-type save --reverse --json",
    );
    let pos_old = rev_json.find(&op_save_old.render()).unwrap();
    let pos_new = rev_json.find(&op_save_new.render()).unwrap();
    assert!(pos_old < pos_new, "expected oldest first: {rev_json}");

    // 4. NO_COLOR and TERM=dumb emit zero ANSI bytes.
    let no_color = ord.run_in_process_with_env(
        &ord.work(),
        ["op", "log", "--op-type", "save"],
        &[
            ("NO_COLOR", Some(OsStr::new("1"))),
            ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
            ("TERM", Some(OsStr::new("xterm-256color"))),
        ],
    );
    assert_eq!(no_color.status.code(), Some(0));
    assert!(!no_color.stdout.contains(&0x1b));

    let dumb = ord.run_in_process_with_env(
        &ord.work(),
        ["op", "log", "--op-type", "save"],
        &[
            ("NO_COLOR", None),
            ("CLICOLOR_FORCE", None),
            ("TERM", Some(OsStr::new("dumb"))),
        ],
    );
    assert_eq!(dumb.status.code(), Some(0));
    assert!(!dumb.stdout.contains(&0x1b));

    // 5. Read-only enforcement: .ord/oplog and .ord/objects unchanged.
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(collect_object_files(&ord.work()), objects_before);
}

#[test]
fn op_restore_dirty_workspace_snapshots_records_metadata_and_wraps_pre_record_errors() {
    let ord = OrdHarness::shared("op-restore-dirty-meta");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let save_a = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save_a_id = short_op_id(&save_a);

    fs::write(ord.work().join("a.txt"), b"alpha v2\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add b"]), "save b");

    // Leave uncommitted edits in the working copy, then fail target resolution.
    fs::write(ord.work().join("a.txt"), b"dirty edit\n").unwrap();
    fs::write(ord.work().join("dirty.txt"), b"uncommitted\n").unwrap();

    let bad_target = ord.run_in_process(["op", "restore", "deadbeefdead"]);
    assert_ne!(
        bad_target.status.code(),
        Some(0),
        "unknown target op must fail"
    );
    let ops_after_bad = inspect_ops(&ord);
    let snapshot_op = ops_after_bad
        .last()
        .expect("snapshot should be recorded before target resolution");
    assert_eq!(snapshot_op.op_type, op_type::SNAPSHOT);
    assert!(
        !ops_after_bad
            .iter()
            .any(|op| op.op_type == op_type::OP_RESTORE),
        "OP_RESTORE must not be recorded when target resolution fails"
    );
    let bad_stderr = stderr(&bad_target);
    assert!(
        bad_stderr.contains(&format!(
            "recorded operation sha384:{}",
            short_op_id(snapshot_op)
        )),
        "expected after_snapshot error mentioning snapshot op prefix, got:\n{bad_stderr}"
    );

    // Now restore save_a and verify OP_RESTORE metadata and working-copy files.
    ok(
        ord.run_in_process(["op", "restore", &save_a_id, "--yes"]),
        "op restore",
    );
    let ops_after_restore = inspect_ops(&ord);
    let restore_op = ops_after_restore
        .last()
        .expect("OP_RESTORE should be appended");
    assert_eq!(restore_op.op_type, op_type::OP_RESTORE);
    assert_eq!(restore_op.output_view, save_a.output_view);
    assert_eq!(restore_op.second_input.as_ref(), Some(&save_a.op_id));
    assert!(restore_op.created.is_empty());
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha v1\n");
    assert!(!ord.work().join("b.txt").exists());
    assert!(!ord.work().join("dirty.txt").exists());
    assert!(!ord.work().join(".ord/checkout-pending").exists());
}
