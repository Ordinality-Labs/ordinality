//! CLI integration tests for unified hunk (`-i`/`--interactive`, `--hunks`)
//! and path (`PATH`, `--exclude`) selection across `ord undo --revision`,
//! `ord undo --run`, and `ord undo --op <OP> --selective`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::io::{self, BufRead, Cursor, Read};
use std::path::PathBuf;

use pqvcs_cli::commands::RunContext;
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::wc::scan;
use pqvcs_cli_agent::commands::undo::{undo_with_terminal_and_input_for_test, UndoArgs};
use pqvcs_cli_test_support::fixture::ord_store_snapshot;
use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, inspect, load_change, load_view,
    ok_output as ok, read_work, with_write_repo, write_work as write, OrdHarness,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

fn run_ok(ord: &OrdHarness, args: &[&str]) -> String {
    let out = ord.run_in_process(args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn save_rev_and_op(ord: &OrdHarness, msg: &str) -> (ObjectId, ObjectId) {
    run_ok(ord, &["save", "-m", msg]);
    inspect(ord, |_, idx| {
        let save_op = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .expect("save op recorded");
        (save_op.created[0].clone(), save_op.op_id.clone())
    })
}

fn short_hex(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

fn undo_ctx(ord: &OrdHarness) -> (EnvGuard, RunContext) {
    let mut env = EnvGuard::new();
    env.set("ORD_KEY_DIR", ord.key_dir());
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    (env, ctx)
}

fn snapshot_work(repo: &Repo, idx: &mut OpIndex, signer: &Signer) {
    let scan::RevisionScan { changed, state, .. } = scan::scan_revision(repo, idx, &[]).unwrap();
    if let Some((view, rev)) = changed {
        record(repo, idx, signer, op_type::SNAPSHOT, &view, &[rev], None).unwrap();
    }
    state.save(repo).unwrap();
}

/// Multi-hunk file content with three well-separated sections so edits in
/// section 1, 2, and 3 produce distinct hunks and clean 3-way merges.
fn three_section_file(s1: &str, s2: &str, s3: &str) -> String {
    format!(
        "{s1}\nctx1\nctx2\nctx3\nctx4\nctx5\nctx6\nctx7\nctx8\n\
         {s2}\nctx9\nctx10\nctx11\nctx12\nctx13\nctx14\nctx15\nctx16\n\
         {s3}\n"
    )
}

/// Reader that verifies `LockMode::Write` is acquirable while prompting and
/// optionally mutates a working-copy file to simulate concurrent drift.
struct InteractiveProbeReader {
    inner: Cursor<Vec<u8>>,
    repo_root: PathBuf,
    verified_unlocked: bool,
    drift_path: Option<PathBuf>,
    drifted: bool,
}

impl InteractiveProbeReader {
    fn new(input: &[u8], repo_root: PathBuf, drift_path: Option<PathBuf>) -> Self {
        Self {
            inner: Cursor::new(input.to_vec()),
            repo_root,
            verified_unlocked: false,
            drift_path,
            drifted: false,
        }
    }
}

impl Read for InteractiveProbeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl BufRead for InteractiveProbeReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.verified_unlocked {
            self.verified_unlocked = true;
            // Must succeed because interactive prompting holds no repository lock.
            let write_repo = Repo::open(&self.repo_root, LockMode::Write)
                .expect("write lock must not be held during interactive undo prompting");
            drop(write_repo);
        }
        if !self.drifted
            && let Some(ref path) = self.drift_path
        {
            self.drifted = true;
            fs::write(path, b"concurrent external edit\n")?;
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

fn default_undo_args() -> UndoArgs {
    UndoArgs {
        op: None,
        selective: false,
        run: None,
        revision: None,
        parent: None,
        yes: true,
        force: false,
        dry_run: false,
        stat: false,
        patch: false,
        interactive: false,
        hunks: Vec::new(),
        exclude: Vec::new(),
        paths: Vec::new(),
    }
}

#[test]
fn undo_revision_hunks_dry_run_json_stat_patch_and_apply_preserves_unselected_and_later_edits() {
    let ord = OrdHarness::shared("undo-rev-hunks");
    run_ok(&ord, &["init", "--no-git"]);

    write(
        &ord,
        "app.rs",
        three_section_file("s1_base", "s2_base", "s3_base").as_bytes(),
    );
    save_rev_and_op(&ord, "base");

    // Target revision edits sections 1 & 2 and adds whole-file added.txt.
    write(
        &ord,
        "app.rs",
        three_section_file("s1_rev", "s2_rev", "s3_base").as_bytes(),
    );
    write(&ord, "added.txt", b"new file\n");
    let (target_rev, _) = save_rev_and_op(&ord, "target");
    let rev_prefix = short_hex(&target_rev);

    // Later revision edits section 3 independently.
    write(
        &ord,
        "app.rs",
        three_section_file("s1_rev", "s2_rev", "s3_later").as_bytes(),
    );
    save_rev_and_op(&ord, "later");

    // 1. Dry-run with --hunks + -p + --stat leaves repository untouched.
    let before_snap = ord_store_snapshot(&ord);
    let preview = run_ok(
        &ord,
        &[
            "undo",
            "--revision",
            &rev_prefix,
            "--hunks",
            "app.rs:1",
            "--dry-run",
            "--stat",
            "-p",
        ],
    );
    assert!(preview.contains("merge app.rs"), "preview:\n{preview}");
    assert!(
        preview.contains("-s1_rev"),
        "missing patch hunk:\n{preview}"
    );
    assert!(
        preview.contains("+s1_base"),
        "missing patch hunk:\n{preview}"
    );
    assert!(
        !preview.contains("s2_base"),
        "unselected hunk 2 must not be reverted in preview:\n{preview}"
    );
    assert_eq!(
        ord_store_snapshot(&ord),
        before_snap,
        "dry-run with --hunks must not mutate .ord/"
    );

    // 2. Dry-run with --hunks --json emits valid pqvcs/undo/v1 envelope.
    let dry_json = run_ok(
        &ord,
        &[
            "--json",
            "undo",
            "--revision",
            &rev_prefix,
            "--hunks",
            "app.rs:1",
            "--dry-run",
        ],
    );
    assert!(
        dry_json.contains("\"schema\":\"pqvcs/undo/v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"mode\":\"revision\""), "{dry_json}");
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"path\":\"app.rs\""), "{dry_json}");
    assert!(!dry_json.contains("added.txt"), "{dry_json}");
    assert_eq!(ord_store_snapshot(&ord), before_snap);

    // 3. Apply repeatable --hunks (text hunk :1 and whole-file :1) with --yes --json.
    let applied_json = run_ok(
        &ord,
        &[
            "--json",
            "undo",
            "--revision",
            &rev_prefix,
            "--hunks",
            "app.rs:1",
            "--hunks",
            "added.txt:1",
            "--yes",
        ],
    );
    assert!(
        applied_json.contains("\"schema\":\"pqvcs/undo/v1\""),
        "{applied_json}"
    );
    assert!(applied_json.contains("\"dry_run\":false"), "{applied_json}");

    assert_eq!(
        String::from_utf8(read_work(&ord, "app.rs")).unwrap(),
        three_section_file("s1_base", "s2_rev", "s3_later")
    );
    assert!(
        !ord.work().join("added.txt").exists(),
        "whole-file :1 selection must remove added.txt"
    );
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_run_hunks_and_whole_file_all_preserves_later_edits() {
    let ord = OrdHarness::shared("undo-run-hunks");
    run_ok(&ord, &["init", "--no-git"]);

    write(
        &ord,
        "service.rs",
        three_section_file("s1_base", "s2_base", "s3_base").as_bytes(),
    );
    save_rev_and_op(&ord, "base");

    let run_id = [0x42u8; 16];
    let run_prefix = "42424242";
    with_write_repo(&ord, |repo, idx, device| {
        let agent = build_agent_signer(repo, device, run_id, b"local:coder", true);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(
            &ord,
            "service.rs",
            three_section_file("s1_agent", "s2_agent", "s3_base").as_bytes(),
        );
        write(&ord, "temp.bin", &[0u8, 1, 2, 3, 255]);
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    // Later human edit on section 3.
    write(
        &ord,
        "service.rs",
        three_section_file("s1_agent", "s2_agent", "s3_human").as_bytes(),
    );
    save_rev_and_op(&ord, "human edit");

    let applied_json = run_ok(
        &ord,
        &[
            "--json",
            "undo",
            "--run",
            run_prefix,
            "--hunks",
            "service.rs:2",
            "--hunks",
            "temp.bin:all",
            "--yes",
        ],
    );
    assert!(
        applied_json.contains("\"schema\":\"pqvcs/undo/v1\""),
        "{applied_json}"
    );
    assert!(applied_json.contains("\"mode\":\"run\""), "{applied_json}");

    assert_eq!(
        String::from_utf8(read_work(&ord, "service.rs")).unwrap(),
        three_section_file("s1_agent", "s2_base", "s3_human")
    );
    assert!(
        !ord.work().join("temp.bin").exists(),
        "whole-file :all selection must remove binary temp.bin"
    );
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_selective_path_filters_exclude_missing_path_and_hunks() {
    let ord = OrdHarness::shared("undo-selective-paths-hunks");
    run_ok(&ord, &["init", "--no-git"]);

    write(
        &ord,
        "a.txt",
        three_section_file("s1_base", "s2_base", "s3_base").as_bytes(),
    );
    write(&ord, "b.txt", b"b_base\n");
    write(&ord, "c.txt", b"c_base\n");
    save_rev_and_op(&ord, "base");

    write(
        &ord,
        "a.txt",
        three_section_file("s1_op", "s2_op", "s3_base").as_bytes(),
    );
    write(&ord, "b.txt", b"b_op\n");
    write(&ord, "c.txt", b"c_op\n");
    let (_, target_op) = save_rev_and_op(&ord, "target op");
    let op_prefix = short_hex(&target_op);

    // Later op edits a.txt section 3 and c.txt.
    write(
        &ord,
        "a.txt",
        three_section_file("s1_op", "s2_op", "s3_later").as_bytes(),
    );
    write(&ord, "c.txt", b"c_later\n");
    save_rev_and_op(&ord, "later op");

    // Non-selective `ord undo --op` must still reject path filters and --exclude.
    let reject_path = ord.run_in_process(["undo", "--op", &op_prefix, "a.txt"]);
    assert_ne!(reject_path.status.code(), Some(0));
    let reject_excl = ord.run_in_process(["undo", "--op", &op_prefix, "--exclude", "a.txt"]);
    assert_ne!(reject_excl.status.code(), Some(0));

    // Missing path on `--op --selective` emits PathNotChangedByOperation.
    let missing = ord.run_in_process([
        "undo",
        "--op",
        &op_prefix,
        "--selective",
        "--dry-run",
        "untouched.txt",
    ]);
    assert_ne!(missing.status.code(), Some(0));
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("was not changed by operation"),
        "expected PathNotChangedByOperation error, got: {missing_err}"
    );

    // Selective --hunks + --exclude reverts only hunk 1 of a.txt.
    let out_json = run_ok(
        &ord,
        &[
            "--json",
            "undo",
            "--op",
            &op_prefix,
            "--selective",
            "--exclude",
            "b.txt",
            "--hunks",
            "a.txt:1",
            "--yes",
        ],
    );
    assert!(
        out_json.contains("\"schema\":\"pqvcs/undo/v1\""),
        "{out_json}"
    );
    assert!(out_json.contains("\"mode\":\"selective\""), "{out_json}");
    assert_eq!(
        String::from_utf8(read_work(&ord, "a.txt")).unwrap(),
        three_section_file("s1_base", "s2_op", "s3_later")
    );
    assert_eq!(read_work(&ord, "b.txt"), b"b_op\n");
    assert_eq!(read_work(&ord, "c.txt"), b"c_later\n");

    // Positional PATH filter on `--op --selective` reverts only b.txt.
    run_ok(
        &ord,
        &["undo", "--op", &op_prefix, "--selective", "--yes", "b.txt"],
    );
    assert_eq!(read_work(&ord, "b.txt"), b"b_base\n");
    assert_eq!(read_work(&ord, "c.txt"), b"c_later\n");
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_hunks_overlapping_later_edit_records_conflict_and_existing_conflict_refuses() {
    let ord = OrdHarness::shared("undo-hunks-conflict");
    run_ok(&ord, &["init", "--no-git"]);

    write(
        &ord,
        "conflict.rs",
        three_section_file("s1_base", "s2_base", "s3_base").as_bytes(),
    );
    save_rev_and_op(&ord, "base");

    write(
        &ord,
        "conflict.rs",
        three_section_file("s1_rev", "s2_rev", "s3_base").as_bytes(),
    );
    let (target_rev, _) = save_rev_and_op(&ord, "target");
    let rev_prefix = short_hex(&target_rev);

    // Later edit overlaps section 1.
    write(
        &ord,
        "conflict.rs",
        three_section_file("s1_overlap", "s2_rev", "s3_base").as_bytes(),
    );
    save_rev_and_op(&ord, "overlap");

    // Reverting hunk 1 produces a first-class pqvcs/conflict/v1 entry.
    let out = run_ok(
        &ord,
        &[
            "undo",
            "--revision",
            &rev_prefix,
            "--hunks",
            "conflict.rs:1",
            "--yes",
        ],
    );
    assert!(out.contains("conflict conflict.rs"), "{out}");

    inspect(&ord, |repo, idx| {
        let view = load_view(repo, idx.current_view().unwrap());
        let wc = load_change(repo, view.default_working_copy());
        let root = Tree::decode(&repo.store().get(&wc.tree).unwrap()).unwrap();
        let entry = root.get(b"conflict.rs").expect("conflict.rs in tree");
        assert_eq!(entry.kind, EntryKind::Conflict);
    });

    // Existing conflict must refuse a subsequent hunk undo without mutating.
    let ops_before = op_count(&ord);
    let refused = ord.run_in_process([
        "undo",
        "--revision",
        &rev_prefix,
        "--hunks",
        "conflict.rs:2",
        "--yes",
    ]);
    assert_ne!(refused.status.code(), Some(0));
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_err.contains("refused at conflict.rs"),
        "expected existing conflict refusal, got: {refused_err}"
    );
    assert_eq!(op_count(&ord), ops_before);
}

#[test]
fn undo_interactive_across_all_three_modes_is_lock_free_and_detects_drift() {
    let ord = OrdHarness::shared("undo-interactive-all-modes");
    run_ok(&ord, &["init", "--no-git"]);

    write(
        &ord,
        "rev.rs",
        three_section_file("r1_base", "r2_base", "r3_base").as_bytes(),
    );
    write(
        &ord,
        "op.rs",
        three_section_file("o1_base", "o2_base", "o3_base").as_bytes(),
    );
    write(
        &ord,
        "run.rs",
        three_section_file("a1_base", "a2_base", "a3_base").as_bytes(),
    );
    save_rev_and_op(&ord, "base");

    // 1. Target revision for `--revision -i`.
    write(
        &ord,
        "rev.rs",
        three_section_file("r1_edit", "r2_edit", "r3_base").as_bytes(),
    );
    let (target_rev, _) = save_rev_and_op(&ord, "rev edit");
    let rev_prefix = short_hex(&target_rev);

    // 2. Target operation for `--op --selective -i`.
    write(
        &ord,
        "op.rs",
        three_section_file("o1_edit", "o2_edit", "o3_base").as_bytes(),
    );
    let (_, target_op) = save_rev_and_op(&ord, "op edit");
    let op_prefix = short_hex(&target_op);

    // 3. Target agent run for `--run -i`.
    let run_id = [0x77u8; 16];
    let run_prefix = "77777777";
    with_write_repo(&ord, |repo, idx, device| {
        let agent = build_agent_signer(repo, device, run_id, b"local:coder", true);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(
            &ord,
            "run.rs",
            three_section_file("a1_edit", "a2_edit", "a3_base").as_bytes(),
        );
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    // Later edits on section 3 of all three files.
    write(
        &ord,
        "rev.rs",
        three_section_file("r1_edit", "r2_edit", "r3_later").as_bytes(),
    );
    write(
        &ord,
        "op.rs",
        three_section_file("o1_edit", "o2_edit", "o3_later").as_bytes(),
    );
    write(
        &ord,
        "run.rs",
        three_section_file("a1_edit", "a2_edit", "a3_later").as_bytes(),
    );
    save_rev_and_op(&ord, "later edits");

    // (a) Quit abort on `--revision -i` leaves oplog unchanged.
    let ops_before_quit = op_count(&ord);
    {
        let (_env, ctx) = undo_ctx(&ord);
        let mut args = default_undo_args();
        args.revision = Some(rev_prefix.clone());
        args.interactive = true;
        let mut reader = InteractiveProbeReader::new(b"q\n", ord.work(), None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
    }
    assert_eq!(op_count(&ord), ops_before_quit);

    // (b) Working-copy drift during `--revision -i` aborts cleanly without mutating oplog.
    let drift_file = ord.work().join("drift.txt");
    let ops_before_drift = op_count(&ord);
    {
        let (_env, ctx) = undo_ctx(&ord);
        let mut args = default_undo_args();
        args.revision = Some(rev_prefix.clone());
        args.interactive = true;
        let mut reader =
            InteractiveProbeReader::new(b"y\nn\n", ord.work(), Some(drift_file.clone()));
        let err = undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader)
            .expect_err("drift during interactive undo must abort");
        assert!(
            err.to_string().contains("changed during interactive undo"),
            "unexpected drift error: {err}"
        );
        assert!(reader.verified_unlocked);
    }
    assert_eq!(
        op_count(&ord),
        ops_before_drift,
        "drift must not append any operation to .ord/oplog"
    );
    assert_eq!(
        fs::read_to_string(&drift_file).unwrap(),
        "concurrent external edit\n"
    );
    fs::remove_file(&drift_file).unwrap();

    // (c) `--revision -i`: accept hunk 1, reject hunk 2.
    {
        let (_env, ctx) = undo_ctx(&ord);
        let mut args = default_undo_args();
        args.revision = Some(rev_prefix);
        args.interactive = true;
        let mut reader = InteractiveProbeReader::new(b"y\nn\n", ord.work(), None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
    }
    assert_eq!(
        String::from_utf8(read_work(&ord, "rev.rs")).unwrap(),
        three_section_file("r1_base", "r2_edit", "r3_later")
    );

    // (d) `--run -i`: reject hunk 1, accept hunk 2.
    {
        let (_env, ctx) = undo_ctx(&ord);
        let mut args = default_undo_args();
        args.run = Some(run_prefix.to_owned());
        args.interactive = true;
        let mut reader = InteractiveProbeReader::new(b"n\ny\n", ord.work(), None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
    }
    assert_eq!(
        String::from_utf8(read_work(&ord, "run.rs")).unwrap(),
        three_section_file("a1_edit", "a2_base", "a3_later")
    );

    // (e) `--op --selective -i`: accept hunk 1, reject hunk 2.
    {
        let (_env, ctx) = undo_ctx(&ord);
        let mut args = default_undo_args();
        args.op = Some(op_prefix);
        args.selective = true;
        args.interactive = true;
        let mut reader = InteractiveProbeReader::new(b"y\nn\n", ord.work(), None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
    }
    assert_eq!(
        String::from_utf8(read_work(&ord, "op.rs")).unwrap(),
        three_section_file("o1_base", "o2_edit", "o3_later")
    );

    ok(ord.run_in_process(["verify"]));
}
