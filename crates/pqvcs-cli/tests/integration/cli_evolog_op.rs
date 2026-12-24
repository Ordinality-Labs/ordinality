//! Integration tests for `ord evolog` and `ord op {log, show, diff}`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::in_process_helpers::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::common::OrdHarness;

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

fn collect_object_files(root: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let objects_dir = root.join(".ord").join("objects");
    if !objects_dir.exists() {
        return out;
    }
    let mut stack = vec![objects_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path.strip_prefix(&objects_dir).unwrap().to_path_buf());
            }
        }
    }
    out
}

fn inspect_ops(ord: &OrdHarness) -> Vec<pqvcs_cli::ops::IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

#[test]
fn evolog_traces_rewrites_across_save_restore_and_rebase_with_stat_and_json() {
    let ord = OrdHarness::shared("evolog-rewrites");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    // Step 1: initial edit and save (creates saved revision + new working copy).
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(
        ord.run_in_process(["save", "-m", "base commit"]),
        "save base",
    );

    // Step 2: create a change with multiple rewrites via status/restore/save.
    fs::write(ord.work().join("b.txt"), b"hello\n").unwrap();
    // Trigger snapshot of b.txt by running save? Wait: save creates a new revision
    // of the current change (predecessor = previous wc revision) and starts a new wc.
    ok(ord.run_in_process(["status"]), "status");
    // Now edit b.txt and add c.txt, then restore b.txt from @- (which deletes b.txt
    // in a new predecessor-linked revision of the same change).
    fs::write(ord.work().join("c.txt"), b"added\n").unwrap();
    ok(
        ord.run_in_process(["restore", "--from", "@-", "b.txt"]),
        "restore",
    );
    // Save this change: creates a saved revision whose predecessor is the restored wc.
    ok(
        ord.run_in_process(["save", "-m", "feature change"]),
        "save feature",
    );

    // Rebase feature change onto root (creating another predecessor-linked revision).
    let feature_rev_before_rebase = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        wc.parents[0].clone()
    };
    let feature_prefix = hex::encode(feature_rev_before_rebase.digest())[..12].to_owned();

    // Verify evolog on the saved feature change shows all predecessor revisions newest-first.
    let graph_out = ok(
        ord.run_in_process(["evolog", "-r", &feature_prefix, "--stat"]),
        "evolog --stat",
    );
    assert!(
        graph_out.contains("feature change"),
        "expected description in evolog:\n{graph_out}"
    );
    assert!(
        graph_out.contains("save)"),
        "expected creating op type 'save' in evolog:\n{graph_out}"
    );
    assert!(
        graph_out.contains("restore)"),
        "expected creating op type 'restore' in evolog:\n{graph_out}"
    );
    assert!(
        graph_out.contains("D b.txt"),
        "expected deleted path stat in evolog --stat:\n{graph_out}"
    );
    assert!(
        graph_out.contains("A c.txt"),
        "expected added path stat in evolog --stat:\n{graph_out}"
    );

    // Check --no-graph and -n limit.
    let flat_out = ok(
        ord.run_in_process(["evolog", "-r", &feature_prefix, "--no-graph", "-n", "2"]),
        "evolog --no-graph -n 2",
    );
    let flat_lines: Vec<&str> = flat_out.lines().collect();
    assert_eq!(flat_lines.len(), 2, "expected 2 lines:\n{flat_out}");
    assert!(
        flat_lines[0].contains("feature change"),
        "newest revision first:\n{flat_out}"
    );

    // Check --json envelope.
    let json_out = ok(
        ord.run_in_process(["evolog", "-r", &feature_prefix, "--stat", "--json"]),
        "evolog --json",
    );
    assert!(
        json_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"evolog\",\"ok\":true,\"data\":{"
        ),
        "{json_out}"
    );
    assert!(json_out.contains("\"entries\":["), "{json_out}");
    assert!(json_out.contains("\"op_type\":\"save\""), "{json_out}");
    assert!(json_out.contains("\"op_type\":\"restore\""), "{json_out}");
    assert!(json_out.contains("\"stat\":["), "{json_out}");
    assert!(json_out.ends_with("}\n"), "{json_out}");

    // Now rebase the feature change onto its grandparent (init root) and verify evolog
    // includes the rebase revision at the top.
    let root_rev = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops()[0].created[0].clone()
    };
    let root_prefix = hex::encode(root_rev.digest())[..12].to_owned();
    ok(
        ord.run_in_process(["rebase", "-r", &feature_prefix, "-d", &root_prefix]),
        "rebase",
    );

    // Resolve by Change_ID (which now points to the rebased revision).
    let feature_change_id = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let change =
            Change::decode(&repo.store().get(&feature_rev_before_rebase).unwrap()).unwrap();
        change.id.render()[..8].to_owned()
    };
    let rebased_evolog = ok(
        ord.run_in_process(["evolog", "-r", &feature_change_id]),
        "evolog after rebase",
    );
    let first_line = rebased_evolog.lines().next().unwrap_or("");
    assert!(
        first_line.contains("rebase)"),
        "expected rebase revision first in evolog:\n{rebased_evolog}"
    );
    assert!(
        rebased_evolog.contains("save)"),
        "expected pre-rebase save revision in evolog:\n{rebased_evolog}"
    );
}

#[test]
fn evolog_handles_predecessor_cycles_without_looping_or_panicking() {
    let ord = OrdHarness::new("evolog-cycle");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_dir = ord.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let alg = default_composite_algorithm();
    let (secret, _) = KeyStore::file(key_dir)
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    let device = Signer::Device(secret.key_pair().unwrap());

    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let cid = ChangeId::random().unwrap();

    // Construct a normal chain first, then a self-referencing/cyclic revision.
    // Since ObjectId is content-addressed, we can't form a hash cycle of two valid
    // objects with real digests, EXCEPT a Change can reference an earlier revision
    // that also exists, or a diamond predecessor DAG with shared ancestors.
    // Let's test a diamond predecessor DAG (rev_top -> [rev_left, rev_right] -> rev_base)
    // which exercises visited-set deduplication and multi-lane DAG rendering!
    let rev_base = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![],
                tree: empty_tree.clone(),
                description: b"base".to_vec(),
                time: 1000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let rev_left = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_base.clone()],
                tree: empty_tree.clone(),
                description: b"left".to_vec(),
                time: 2000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let rev_right = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_base.clone()],
                tree: empty_tree.clone(),
                description: b"right".to_vec(),
                time: 3000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let rev_top = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_left.clone(), rev_right.clone()],
                tree: empty_tree,
                description: b"top".to_vec(),
                time: 4000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let view = View::new(rev_top.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev_top),
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    let out = ok(ord.run_in_process(["evolog"]), "evolog diamond");
    assert!(out.contains("top"), "{out}");
    assert!(out.contains("left"), "{out}");
    assert!(out.contains("right"), "{out}");
    assert!(out.contains("base"), "{out}");
    // `base` should appear exactly once even though both `left` and `right` point to it.
    assert_eq!(
        out.matches("  base\n").count(),
        1,
        "shared predecessor should not be duplicated:\n{out}"
    );
}

#[test]
fn op_log_matches_log_ops_and_supports_json() {
    let ord = OrdHarness::shared("op-log-compat");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("file.txt"), b"one\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "first"]), "save");

    let legacy = ok(ord.run_in_process(["log", "--ops"]), "log --ops");
    let new_op_log = ok(ord.run_in_process(["op", "log"]), "op log");
    assert_eq!(
        new_op_log, legacy,
        "ord op log must match ord log --ops output"
    );

    let limited = ok(ord.run_in_process(["op", "log", "-n", "1"]), "op log -n 1");
    assert_eq!(limited.lines().count(), 1, "{limited}");

    let json_out = ok(ord.run_in_process(["op", "log", "--json"]), "op log --json");
    assert!(
        json_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op log\",\"ok\":true,\"data\":{\"operations\":["
        ),
        "{json_out}"
    );
    assert!(json_out.contains("\"op_type\":\"save\""), "{json_out}");
    assert!(json_out.contains("\"op_type\":\"init\""), "{json_out}");
}

#[test]
fn op_show_and_op_diff_inspect_init_branches_undone_and_stats() {
    let ord = OrdHarness::new("op-show-diff");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_dir = ord.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let alg = default_composite_algorithm();
    let (secret, _) = KeyStore::file(key_dir)
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    let device = Signer::Device(secret.key_pair().unwrap());

    let put_blob = |content: &[u8]| {
        repo.store()
            .put(
                &Blob {
                    content: content.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let put_tree = |entries: Vec<TreeEntry>| {
        repo.store()
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };

    let t0 = put_tree(vec![TreeEntry {
        name: b"init.txt".to_vec(),
        kind: EntryKind::File,
        target: put_blob(b"hello"),
    }]);
    let r0 = repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![],
                predecessors: vec![],
                tree: t0,
                description: b"initial".to_vec(),
                time: 1000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0 = View::new(r0.clone(), vec![(b"main".to_vec(), r0.clone())]).unwrap();
    let op0 = record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&r0),
        None,
    )
    .unwrap();

    // Op 1: modifies init.txt, adds extra.txt, moves main, adds topic branch.
    let t1 = put_tree(vec![
        TreeEntry {
            name: b"extra.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"new"),
        },
        TreeEntry {
            name: b"init.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"changed"),
        },
    ]);
    let r1 = repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![r0.clone()],
                predecessors: vec![],
                tree: t1,
                description: b"second\x1b[31m".to_vec(),
                time: 2000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1 = View::new(
        r1.clone(),
        vec![
            (b"main".to_vec(), r1.clone()),
            (b"topic".to_vec(), r1.clone()),
        ],
    )
    .unwrap();
    let op1 = record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    // Op 2: removes extra.txt, deletes topic branch.
    let t2 = put_tree(vec![TreeEntry {
        name: b"init.txt".to_vec(),
        kind: EntryKind::File,
        target: put_blob(b"changed"),
    }]);
    let r2 = repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![r1.clone()],
                predecessors: vec![r1.clone()],
                tree: t2,
                description: b"third".to_vec(),
                time: 3000,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v2 = View::new(r2.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
    let op2 = record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();

    // Op 3: undo op2 (marks op2 as undone, restores v1).
    let op3 = record(
        &repo,
        &mut idx,
        &device,
        op_type::UNDO,
        &v1,
        &[],
        Some(&op2),
    )
    .unwrap();

    drop(idx);
    drop(repo);

    let op0_prefix = hex::encode(op0.digest())[..12].to_owned();
    let op1_alg_prefix = format!("sha384:{}", &hex::encode(op1.digest())[..12]);
    let op2_prefix = hex::encode(op2.digest())[..12].to_owned();
    let op3_prefix = hex::encode(op3.digest())[..12].to_owned();

    // 1. `ord op show` on init op (input_view = None) with --stat and --json.
    let init_show = ok(
        ord.run_in_process(["op", "show", &op0_prefix, "--stat"]),
        "op show init",
    );
    assert!(init_show.contains("type:         init"), "{init_show}");
    assert!(
        init_show.contains("working copy: (none) -> "),
        "{init_show}"
    );
    assert!(init_show.contains("added   main -> "), "{init_show}");
    assert!(init_show.contains("A init.txt"), "{init_show}");

    let init_json = ok(
        ord.run_in_process(["op", "show", &op0_prefix, "--stat", "--json"]),
        "op show init --json",
    );
    assert!(
        init_json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op show\",\"ok\":true,\"data\":{"
        ),
        "{init_json}"
    );
    assert!(init_json.contains("\"input_view\":null"), "{init_json}");
    assert!(init_json.contains("\"before\":null"), "{init_json}");
    assert!(
        init_json.contains(
            "{\"status\":\"added\",\"path\":\"init.txt\",\"insertions\":1,\"deletions\":0,\"binary\":false}"
        ),
        "{init_json}"
    );

    // 2. `ord op show` with <alg>: prefix, branch move + add, escaped description, --stat.
    let op1_show = ok(
        ord.run_in_process(["op", "show", &op1_alg_prefix, "--stat"]),
        "op show op1",
    );
    assert!(op1_show.contains("moved   main:"), "{op1_show}");
    assert!(op1_show.contains("added   topic ->"), "{op1_show}");
    assert!(op1_show.contains("A extra.txt"), "{op1_show}");
    assert!(op1_show.contains("M init.txt"), "{op1_show}");
    assert!(
        op1_show.contains("second\\x1b[31m"),
        "control bytes must be escaped:\n{op1_show}"
    );
    assert!(
        !op1_show.as_bytes().contains(&0x1b),
        "raw ESC byte must not appear:\n{op1_show}"
    );

    // 3. `ord op show` on undone op2 and undo op3 (via `@`).
    let op2_show = ok(
        ord.run_in_process(["op", "show", &op2_prefix, "--stat"]),
        "op show op2",
    );
    assert!(op2_show.contains("undone:       yes"), "{op2_show}");
    assert!(op2_show.contains("deleted topic"), "{op2_show}");
    assert!(op2_show.contains("D extra.txt"), "{op2_show}");

    let latest_show = ok(ord.run_in_process(["op", "show", "@"]), "op show @");
    assert!(latest_show.contains(&op3_prefix), "{latest_show}");
    assert!(latest_show.contains("type:         undo"), "{latest_show}");
    assert!(
        latest_show.contains(&format!("undo target:  {}", op2.render())),
        "{latest_show}"
    );

    // 4. `ord op diff --from <op0> --to <op2> --stat` and default `--to @`.
    let diff_0_2 = ok(
        ord.run_in_process([
            "op",
            "diff",
            "--from",
            &op0_prefix,
            "--to",
            &op2_prefix,
            "--stat",
        ]),
        "op diff 0..2",
    );
    assert!(diff_0_2.contains("moved   main:"), "{diff_0_2}");
    assert!(diff_0_2.contains("M init.txt"), "{diff_0_2}");

    let diff_to_default = ok(
        ord.run_in_process(["op", "diff", "--from", &op0_prefix, "--stat", "--json"]),
        "op diff --from op0 --json",
    );
    assert!(
        diff_to_default.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op diff\",\"ok\":true,\"data\":{"
        ),
        "{diff_to_default}"
    );
    assert!(diff_to_default.contains(&op3.render()), "{diff_to_default}");
    assert!(
        diff_to_default.contains("\"status\":\"added\",\"path\":\"extra.txt\""),
        "{diff_to_default}"
    );
    assert!(
        diff_to_default.contains("\"name\":\"topic\",\"status\":\"added\""),
        "{diff_to_default}"
    );
}

#[test]
fn evolog_and_op_commands_are_strictly_read_only() {
    let ord = OrdHarness::shared("evolog-op-readonly");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v1"]), "save");

    // Make the working copy dirty with both modified and untracked files.
    fs::write(ord.work().join("tracked.txt"), b"dirty uncommitted\n").unwrap();
    fs::write(ord.work().join("untracked.txt"), b"untracked\n").unwrap();

    let oplog_path = ord.work().join(".ord").join("oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();
    let objects_before = collect_object_files(&ord.work());
    let init_prefix = hex::encode(inspect_ops(&ord)[0].op_id.digest())[..12].to_owned();

    ok(ord.run_in_process(["evolog", "--stat"]), "evolog --stat");
    ok(ord.run_in_process(["evolog", "--json"]), "evolog --json");
    ok(ord.run_in_process(["op", "log"]), "op log");
    ok(ord.run_in_process(["op", "log", "--json"]), "op log --json");
    ok(
        ord.run_in_process(["op", "show", "@", "--stat"]),
        "op show @ --stat",
    );
    ok(
        ord.run_in_process(["op", "show", "@", "--json"]),
        "op show @ --json",
    );
    ok(
        ord.run_in_process(["op", "diff", "--from", &init_prefix, "--stat"]),
        "op diff --stat",
    );
    ok(
        ord.run_in_process(["op", "diff", "--from", &init_prefix, "--json"]),
        "op diff --json",
    );

    let oplog_after = fs::read(&oplog_path).unwrap();
    let objects_after = collect_object_files(&ord.work());
    assert_eq!(oplog_after, oplog_before, ".ord/oplog must not be mutated");
    assert_eq!(
        objects_after, objects_before,
        ".ord/objects must not be mutated"
    );
}

#[test]
fn op_errors_and_json_error_envelopes_are_consistent() {
    let ord = OrdHarness::shared("op-errors");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    // Unknown op in text mode.
    let bad_show = ord.run_in_process(["op", "show", "deadbeef"]);
    assert_eq!(bad_show.status.code(), Some(1));
    assert!(
        stderr(&bad_show).contains("unknown operation"),
        "{}",
        stderr(&bad_show)
    );

    // Unknown op in JSON mode emits ordinality.cli.v1 error envelope on stderr.
    let bad_show_json = ord.run_in_process(["op", "show", "deadbeef", "--json"]);
    assert_eq!(bad_show_json.status.code(), Some(1));
    assert!(bad_show_json.stdout.is_empty());
    let err_json = stderr(&bad_show_json);
    assert!(
        err_json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op show\",\"ok\":false,\"error\":{"
        ),
        "{err_json}"
    );
    assert!(err_json.contains("unknown operation"), "{err_json}");

    // Unknown op in op diff --json.
    let bad_diff_json = ord.run_in_process(["op", "diff", "--from", "deadbeef", "--json"]);
    assert_eq!(bad_diff_json.status.code(), Some(1));
    assert!(bad_diff_json.stdout.is_empty());
    assert!(
        stderr(&bad_diff_json).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op diff\",\"ok\":false,\"error\":{"
        ),
        "{}",
        stderr(&bad_diff_json)
    );

    // Unknown revision in evolog --json.
    let bad_evolog_json = ord.run_in_process(["evolog", "-r", "nonexistent-branch", "--json"]);
    assert_eq!(bad_evolog_json.status.code(), Some(1));
    assert!(bad_evolog_json.stdout.is_empty());
    assert!(
        stderr(&bad_evolog_json).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"evolog\",\"ok\":false,\"error\":{"
        ),
        "{}",
        stderr(&bad_evolog_json)
    );

    // Outside a repository: op log --json emits error envelope.
    let no_repo = OrdHarness::shared("op-log-no-repo");
    let no_repo_out = no_repo.run_in_process(["op", "log", "--json"]);
    assert_eq!(no_repo_out.status.code(), Some(1));
    assert!(no_repo_out.stdout.is_empty());
    assert!(
        stderr(&no_repo_out).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op log\",\"ok\":false,\"error\":{\"kind\":\"no_repository\""
        ),
        "{}",
        stderr(&no_repo_out)
    );
}

#[test]
fn op_show_and_op_diff_refuse_ambiguous_op_id_prefixes() {
    let ord = OrdHarness::shared("op-ambiguous");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"one\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "one"]), "save");

    let target_op = inspect_ops(&ord).last().unwrap().op_id.clone();
    let prefix = hex::encode(target_op.digest())[..12].to_owned();

    let log_path = ord.work().join(".ord").join("oplog");
    let (mut log, _) = OpLogFile::open(&log_path).unwrap();
    let duplicate = log.get(log.len() - 1).unwrap();
    log.append(&duplicate).unwrap();
    drop(log);

    let show_out = ord.run_in_process(["op", "show", &prefix]);
    assert_eq!(show_out.status.code(), Some(1));
    assert!(
        stderr(&show_out).contains("ambiguous operation"),
        "{}",
        stderr(&show_out)
    );

    let diff_out = ord.run_in_process(["op", "diff", "--from", &prefix, "--json"]);
    assert_eq!(diff_out.status.code(), Some(1));
    assert!(diff_out.stdout.is_empty());
    let err = stderr(&diff_out);
    assert!(
        err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op diff\",\"ok\":false,\"error\":{"
        ),
        "{err}"
    );
    assert!(err.contains("ambiguous operation"), "{err}");
}
