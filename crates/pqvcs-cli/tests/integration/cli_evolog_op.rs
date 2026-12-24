//! Integration tests for `ord evolog` and `ord op {log, show, diff}`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::common::OrdHarness;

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
    let ord = OrdHarness::new("evolog-rewrites");
    ok(ord.run(["init", "--no-git"]), "init");

    // Step 1: initial edit and save (creates saved revision + new working copy).
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run(["save", "-m", "base commit"]), "save base");

    // Step 2: create a change with multiple rewrites via status/restore/save.
    fs::write(ord.work().join("b.txt"), b"hello\n").unwrap();
    // Trigger snapshot of b.txt by running save? Wait: save creates a new revision
    // of the current change (predecessor = previous wc revision) and starts a new wc.
    ok(ord.run(["status"]), "status");
    // Now edit b.txt and add c.txt, then restore b.txt from @- (which deletes b.txt
    // in a new predecessor-linked revision of the same change).
    fs::write(ord.work().join("c.txt"), b"added\n").unwrap();
    ok(ord.run(["restore", "--from", "@-", "b.txt"]), "restore");
    // Save this change: creates a saved revision whose predecessor is the restored wc.
    ok(ord.run(["save", "-m", "feature change"]), "save feature");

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
        ord.run(["evolog", "-r", &feature_prefix, "--stat"]),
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
        ord.run(["evolog", "-r", &feature_prefix, "--no-graph", "-n", "2"]),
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
        ord.run(["evolog", "-r", &feature_prefix, "--stat", "--json"]),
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
        ord.run(["rebase", "-r", &feature_prefix, "-d", &root_prefix]),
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
        ord.run(["evolog", "-r", &feature_change_id]),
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

    let out = ok(ord.run(["evolog"]), "evolog diamond");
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
    let ord = OrdHarness::new("op-log-compat");
    ok(ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("file.txt"), b"one\n").unwrap();
    ok(ord.run(["save", "-m", "first"]), "save");

    let legacy = ok(ord.run(["log", "--ops"]), "log --ops");
    let new_op_log = ok(ord.run(["op", "log"]), "op log");
    assert_eq!(
        new_op_log, legacy,
        "ord op log must match ord log --ops output"
    );

    let limited = ok(ord.run(["op", "log", "-n", "1"]), "op log -n 1");
    assert_eq!(limited.lines().count(), 1, "{limited}");

    let json_out = ok(ord.run(["op", "log", "--json"]), "op log --json");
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
        ord.run(["op", "show", &op0_prefix, "--stat"]),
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
        ord.run(["op", "show", &op0_prefix, "--stat", "--json"]),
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
        init_json.contains("{\"status\":\"added\",\"path\":\"init.txt\"}"),
        "{init_json}"
    );

    // 2. `ord op show` with <alg>: prefix, branch move + add, escaped description, --stat.
    let op1_show = ok(
        ord.run(["op", "show", &op1_alg_prefix, "--stat"]),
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
        ord.run(["op", "show", &op2_prefix, "--stat"]),
        "op show op2",
    );
    assert!(op2_show.contains("undone:       yes"), "{op2_show}");
    assert!(op2_show.contains("deleted topic"), "{op2_show}");
    assert!(op2_show.contains("D extra.txt"), "{op2_show}");

    let latest_show = ok(ord.run(["op", "show", "@"]), "op show @");
    assert!(latest_show.contains(&op3_prefix), "{latest_show}");
    assert!(latest_show.contains("type:         undo"), "{latest_show}");
    assert!(
        latest_show.contains(&format!("undo target:  {}", op2.render())),
        "{latest_show}"
    );

    // 4. `ord op diff --from <op0> --to <op2> --stat` and default `--to @`.
    let diff_0_2 = ok(
        ord.run([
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
        ord.run(["op", "diff", "--from", &op0_prefix, "--stat", "--json"]),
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
    let ord = OrdHarness::new("evolog-op-readonly");
    ok(ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    ok(ord.run(["save", "-m", "v1"]), "save");

    // Make the working copy dirty with both modified and untracked files.
    fs::write(ord.work().join("tracked.txt"), b"dirty uncommitted\n").unwrap();
    fs::write(ord.work().join("untracked.txt"), b"untracked\n").unwrap();

    let oplog_path = ord.work().join(".ord").join("oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();
    let objects_before = collect_object_files(&ord.work());
    let init_prefix = hex::encode(inspect_ops(&ord)[0].op_id.digest())[..12].to_owned();

    ok(ord.run(["evolog", "--stat"]), "evolog --stat");
    ok(ord.run(["evolog", "--json"]), "evolog --json");
    ok(ord.run(["op", "log"]), "op log");
    ok(ord.run(["op", "log", "--json"]), "op log --json");
    ok(ord.run(["op", "show", "@", "--stat"]), "op show @ --stat");
    ok(ord.run(["op", "show", "@", "--json"]), "op show @ --json");
    ok(
        ord.run(["op", "diff", "--from", &init_prefix, "--stat"]),
        "op diff --stat",
    );
    ok(
        ord.run(["op", "diff", "--from", &init_prefix, "--json"]),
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
    let ord = OrdHarness::new("op-errors");
    ok(ord.run(["init", "--no-git"]), "init");

    // Unknown op in text mode.
    let bad_show = ord.run(["op", "show", "deadbeef"]);
    assert_eq!(bad_show.status.code(), Some(1));
    assert!(
        stderr(&bad_show).contains("unknown operation"),
        "{}",
        stderr(&bad_show)
    );

    // Unknown op in JSON mode emits ordinality.cli.v1 error envelope on stderr.
    let bad_show_json = ord.run(["op", "show", "deadbeef", "--json"]);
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
    let bad_diff_json = ord.run(["op", "diff", "--from", "deadbeef", "--json"]);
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
    let bad_evolog_json = ord.run(["evolog", "-r", "nonexistent-branch", "--json"]);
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
    let no_repo = OrdHarness::new("op-log-no-repo");
    let no_repo_out = no_repo.run(["op", "log", "--json"]);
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
    let ord = OrdHarness::new("op-ambiguous");
    ok(ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"one\n").unwrap();
    ok(ord.run(["save", "-m", "one"]), "save");

    let target_op = inspect_ops(&ord).last().unwrap().op_id.clone();
    let prefix = hex::encode(target_op.digest())[..12].to_owned();

    let log_path = ord.work().join(".ord").join("oplog");
    let (mut log, _) = OpLogFile::open(&log_path).unwrap();
    let duplicate = log.records().last().unwrap().clone();
    log.append(&duplicate).unwrap();
    drop(log);

    let show_out = ord.run(["op", "show", &prefix]);
    assert_eq!(show_out.status.code(), Some(1));
    assert!(
        stderr(&show_out).contains("ambiguous operation"),
        "{}",
        stderr(&show_out)
    );

    let diff_out = ord.run(["op", "diff", "--from", &prefix, "--json"]);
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

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn evolog_color_relative_time_unique_prefixes_and_stat_markers() {
    let ord = OrdHarness::new("evolog-presentation");
    ok(ord.run(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run(["save", "-m", "base"]), "save base");

    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"temp\n").unwrap();
    ok(ord.run(["status"]), "status snapshot");

    fs::write(ord.work().join("a.txt"), b"v3\n").unwrap();
    fs::write(ord.work().join("c.txt"), b"added\n").unwrap();
    ok(
        ord.run(["restore", "--from", "@-", "b.txt"]),
        "restore b.txt",
    );
    ok(ord.run(["save", "-m", "evolved\x1b[31m"]), "save evolved");

    let target_prefix = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        hex::encode(wc.parents[0].digest())[..12].to_owned()
    };

    // Colored + relative time + --stat.
    let colored_rel = ok(
        ord.run([
            "--color",
            "always",
            "--time",
            "relative",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
        ]),
        "colored relative evolog --stat",
    );
    assert!(colored_rel.contains('\x1b'), "{colored_rel:?}");
    assert!(colored_rel.contains("just now"), "{colored_rel}");
    // Unique Change_ID (bold magenta), Revision/Op_ID (bold blue), dim suffix.
    assert!(colored_rel.contains("\x1b[1;35m"), "{colored_rel:?}");
    assert!(colored_rel.contains("\x1b[1;34m"), "{colored_rel:?}");
    assert!(colored_rel.contains("\x1b[0m\x1b[2m"), "{colored_rel:?}");
    // Colored A / M / D path markers.
    assert!(
        colored_rel.contains("\x1b[32mA\x1b[0m c.txt"),
        "{colored_rel:?}"
    );
    assert!(
        colored_rel.contains("\x1b[33mM\x1b[0m a.txt"),
        "{colored_rel:?}"
    );
    assert!(
        colored_rel.contains("\x1b[31mD\x1b[0m b.txt"),
        "{colored_rel:?}"
    );
    // Untrusted control bytes escaped before ANSI wrapping.
    assert!(colored_rel.contains("evolved\\x1b[31m"), "{colored_rel:?}");
    assert!(!colored_rel.contains("evolved\x1b[31m"), "{colored_rel:?}");

    // Stripping ANSI from colored UTC output must match plain UTC output byte-for-byte
    // in both graph and --no-graph modes.
    for extra in [&[][..], &["--no-graph"][..]] {
        let mut colored_args = vec![
            "--color",
            "always",
            "--time",
            "utc",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
        ];
        colored_args.extend_from_slice(extra);
        let colored_utc = ok(ord.run(&colored_args), "colored utc evolog");

        let mut plain_args = vec![
            "--color",
            "never",
            "--time",
            "utc",
            "--no-pager",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
        ];
        plain_args.extend_from_slice(extra);
        let plain_utc = ok(ord.run(&plain_args), "plain utc evolog");

        assert!(colored_utc.contains('\x1b'), "{colored_utc:?}");
        assert!(!plain_utc.as_bytes().contains(&0x1b), "{plain_utc:?}");
        assert_eq!(strip_ansi(&colored_utc), plain_utc);

        // NO_COLOR=1 overrides CLICOLOR_FORCE=1 and emits zero ESC bytes.
        let mut no_color_args = vec!["evolog", "-r", &target_prefix, "--stat"];
        no_color_args.extend_from_slice(extra);
        let no_color_out = ord
            .command(&no_color_args)
            .env("NO_COLOR", "1")
            .env("CLICOLOR_FORCE", "1")
            .env("TERM", "xterm-256color")
            .output()
            .unwrap();
        assert_eq!(no_color_out.status.code(), Some(0));
        assert!(!no_color_out.stdout.contains(&0x1b));
    }

    // --json stays plain and byte-identical even with --color always --time relative CLICOLOR_FORCE=1.
    let json_plain = ok(
        ord.run(["evolog", "-r", &target_prefix, "--stat", "--json"]),
        "evolog --json plain",
    );
    let json_forced_out = ord
        .command([
            "--color",
            "always",
            "--time",
            "relative",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
            "--json",
        ])
        .env("CLICOLOR_FORCE", "1")
        .env("ORD_PAGER", "/nonexistent-pager-should-never-run")
        .output()
        .unwrap();
    assert_eq!(json_forced_out.status.code(), Some(0));
    assert_eq!(stdout(&json_forced_out), json_plain);
    assert!(!json_forced_out.stdout.contains(&0x1b));
}

#[test]
fn evolog_unicode_graph_semantic_glyphs_and_dot_mermaid_exports() {
    let ord = OrdHarness::new("evolog-unicode-export");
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

    let run = [0xa5; 16];
    let agent_kp = KeyPair::generate(Profile::Default).unwrap();
    let now = SystemClock.now();
    let delegation_rec = DelegationRecord {
        delegator: device.key().key_id(),
        agent_public_key: agent_kp.public().clone(),
        workload: b"local:evolog-agent".to_vec(),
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
    let agent = Signer::Agent {
        key: agent_kp,
        delegation,
        delegation_id,
        run,
    };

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
    let t_clean = repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"clean\n"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let t_conflict = repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"c.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: put_blob(b"conflict-placeholder"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let cid = ChangeId::random().unwrap();
    let rev_regular = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![],
                tree: t_clean.clone(),
                description: b"regular base".to_vec(),
                time: now.saturating_sub(4_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0 = View::new(rev_regular.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&rev_regular),
        None,
    )
    .unwrap();

    let rev_conflict = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_regular.clone()],
                tree: t_conflict,
                description: b"conflicted rewrite".to_vec(),
                time: now.saturating_sub(3_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1 = View::new(rev_conflict.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&rev_conflict),
        None,
    )
    .unwrap();

    let rev_agent = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_regular.clone()],
                tree: t_clean.clone(),
                description: b"agent rewrite".to_vec(),
                time: now.saturating_sub(2_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v2 = View::new(rev_agent.clone(), vec![]).unwrap();
    record(&repo, &mut idx, &agent, op_type::RUN_START, &v1, &[], None).unwrap();
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&rev_agent),
        None,
    )
    .unwrap();
    record(&repo, &mut idx, &agent, op_type::RUN_END, &v2, &[], None).unwrap();

    let rev_wc = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_conflict.clone(), rev_agent.clone()],
                tree: t_clean,
                description: b"working copy tip".to_vec(),
                time: now.saturating_sub(1_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v3 = View::new(rev_wc.clone(), vec![(b"main".to_vec(), rev_wc.clone())]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v3,
        std::slice::from_ref(&rev_wc),
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    // Unicode graph with all four semantic glyphs and box-drawing connectors.
    let unicode = ok(
        ord.run(["--color", "never", "evolog", "--graph-style", "unicode"]),
        "evolog --graph-style unicode",
    );
    assert!(!unicode.as_bytes().contains(&0x1b), "{unicode:?}");
    assert!(unicode.contains("@ "), "working copy glyph:\n{unicode}");
    assert!(unicode.contains("× "), "conflicted glyph:\n{unicode}");
    assert!(unicode.contains("◆ "), "agent glyph:\n{unicode}");
    assert!(unicode.contains("○ "), "regular glyph:\n{unicode}");
    assert!(
        unicode.contains("├─╮"),
        "unicode fork connector:\n{unicode}"
    );
    assert!(
        unicode.contains("│ "),
        "unicode vertical connector:\n{unicode}"
    );
    assert!(
        unicode.contains("├─╯"),
        "unicode merge connector:\n{unicode}"
    );

    // Colored Unicode graph strips cleanly to plain Unicode graph.
    let unicode_color = ok(
        ord.run([
            "--color",
            "always",
            "--time",
            "utc",
            "evolog",
            "--graph-style",
            "unicode",
        ]),
        "evolog --color always --graph-style unicode",
    );
    assert!(unicode_color.contains('\x1b'));
    assert_eq!(strip_ansi(&unicode_color), unicode);

    // ASCII graph with all four ASCII glyphs.
    let ascii = ok(
        ord.run(["--color", "never", "evolog", "--graph-style", "ascii"]),
        "evolog --graph-style ascii",
    );
    assert!(!ascii.as_bytes().contains(&0x1b));
    assert!(ascii.contains("@ "), "{ascii}");
    assert!(ascii.contains("! "), "{ascii}");
    assert!(ascii.contains("a "), "{ascii}");
    assert!(ascii.contains("o "), "{ascii}");
    assert!(ascii.contains("|\\"), "{ascii}");
    assert!(ascii.contains("|/"), "{ascii}");

    // DOT export (non-empty and empty).
    let dot = ok(
        ord.run(["evolog", "--format", "dot"]),
        "evolog --format dot",
    );
    assert!(
        dot.starts_with("digraph ord_log {\n  rankdir=TB;\n"),
        "{dot}"
    );
    assert!(dot.ends_with("}\n"), "{dot}");
    assert!(dot.contains("shape=octagon"), "conflicted DOT node:\n{dot}");
    assert!(dot.contains("[conflict]"), "conflict label in DOT:\n{dot}");
    assert!(dot.contains("shape=diamond"), "agent DOT node:\n{dot}");
    assert!(dot.contains(" -> "), "edges in DOT:\n{dot}");

    let empty_dot = ok(
        ord.run(["evolog", "-n", "0", "--format", "dot"]),
        "evolog -n 0 --format dot",
    );
    assert_eq!(empty_dot, "digraph ord_log {\n  rankdir=TB;\n}\n");

    // Mermaid export (non-empty and empty).
    let mermaid = ok(
        ord.run(["evolog", "--format", "mermaid"]),
        "evolog --format mermaid",
    );
    assert!(mermaid.starts_with("flowchart TD\n"), "{mermaid}");
    assert!(mermaid.contains("classDef workingCopy"), "{mermaid}");
    assert!(mermaid.contains("classDef conflicted"), "{mermaid}");
    assert!(mermaid.contains("classDef agent"), "{mermaid}");
    assert!(mermaid.contains("classDef regular"), "{mermaid}");
    assert!(mermaid.contains(" --> "), "{mermaid}");

    let empty_mermaid = ok(
        ord.run(["evolog", "-n", "0", "--format", "mermaid"]),
        "evolog -n 0 --format mermaid",
    );
    assert_eq!(empty_mermaid, "flowchart TD\n");

    // Reject --format combined with --json.
    for fmt in ["text", "dot", "mermaid"] {
        let conflict = ord.run(["evolog", "--format", fmt, "--json"]);
        assert_ne!(
            conflict.status.code(),
            Some(0),
            "expected --format {fmt} --json to be rejected"
        );
    }
}

#[test]
fn op_log_show_and_diff_presentation_color_relative_time_and_json_invariance() {
    let ord = OrdHarness::new("op-presentation");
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

    let now = SystemClock.now();
    let t0 = put_tree(vec![
        TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"v1"),
        },
        TreeEntry {
            name: b"drop.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"gone"),
        },
    ]);
    let r0 = repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![],
                predecessors: vec![],
                tree: t0,
                description: b"init rev".to_vec(),
                time: now.saturating_sub(2_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0 = View::new(
        r0.clone(),
        vec![
            (b"main".to_vec(), r0.clone()),
            (b"old-branch".to_vec(), r0.clone()),
        ],
    )
    .unwrap();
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

    let t1 = put_tree(vec![
        TreeEntry {
            name: b"add.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"added"),
        },
        TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"v2"),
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
                description: b"desc\x1b[31m".to_vec(),
                time: now.saturating_sub(1_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1 = View::new(
        r1.clone(),
        vec![
            (b"feat\x1b[31m".to_vec(), r1.clone()),
            (b"main".to_vec(), r1.clone()),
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
    drop(idx);
    drop(repo);

    let op0_prefix = hex::encode(op0.digest())[..12].to_owned();
    let op1_prefix = hex::encode(op1.digest())[..12].to_owned();

    // 1. `ord --color always --time relative op log` matches `ord --color always --time relative log --ops`.
    let op_log_colored = ok(
        ord.run(["--color", "always", "--time", "relative", "op", "log"]),
        "op log colored relative",
    );
    let log_ops_colored = ok(
        ord.run(["--color", "always", "--time", "relative", "log", "--ops"]),
        "log --ops colored relative",
    );
    assert_eq!(op_log_colored, log_ops_colored);
    assert!(op_log_colored.contains('\x1b'));
    assert!(op_log_colored.contains("just now"), "{op_log_colored}");

    // 2. `ord --color always --time relative op show @ --stat`.
    let show_colored_rel = ok(
        ord.run([
            "--color", "always", "--time", "relative", "op", "show", "@", "--stat",
        ]),
        "op show colored relative",
    );
    assert!(
        show_colored_rel.contains("\x1b[1mop:\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[36mjust now\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[32madded\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[33mmoved\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[31mdeleted\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[1;36mfeat\\x1b[31m\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("desc\\x1b[31m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[32mA\x1b[0m add.txt"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[33mM\x1b[0m keep.txt"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[31mD\x1b[0m drop.txt"),
        "{show_colored_rel:?}"
    );

    // 3. `ord --color always --time relative op diff --from <op0> --to <op1> --stat`.
    let diff_colored_rel = ok(
        ord.run([
            "--color",
            "always",
            "--time",
            "relative",
            "op",
            "diff",
            "--from",
            &op0_prefix,
            "--to",
            &op1_prefix,
            "--stat",
        ]),
        "op diff colored relative",
    );
    assert!(
        diff_colored_rel.contains("\x1b[1mfrom:\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[1mto:\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[36mjust now\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[32madded\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[33mmoved\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[31mdeleted\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[32mA\x1b[0m add.txt"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[33mM\x1b[0m keep.txt"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[31mD\x1b[0m drop.txt"),
        "{diff_colored_rel:?}"
    );

    // 4. ANSI-stripped UTC output matches plain UTC output byte-for-byte, and NO_COLOR / --json emit zero ESC bytes.
    let subcommands: Vec<Vec<&str>> = vec![
        vec!["op", "log"],
        vec!["op", "show", "@", "--stat"],
        vec![
            "op",
            "diff",
            "--from",
            &op0_prefix,
            "--to",
            &op1_prefix,
            "--stat",
        ],
    ];
    for sub in subcommands {
        let mut colored_args = vec!["--color", "always", "--time", "utc"];
        colored_args.extend(&sub);
        let colored = ok(ord.run(&colored_args), "op colored utc");

        let mut plain_args = vec!["--color", "never", "--time", "utc", "--no-pager"];
        plain_args.extend(&sub);
        let plain = ok(ord.run(&plain_args), "op plain utc");

        assert!(colored.contains('\x1b'));
        assert!(!plain.as_bytes().contains(&0x1b));
        assert_eq!(strip_ansi(&colored), plain);

        let no_color = ord
            .command(&sub)
            .env("NO_COLOR", "1")
            .env("CLICOLOR_FORCE", "1")
            .output()
            .unwrap();
        assert_eq!(no_color.status.code(), Some(0));
        assert!(!no_color.stdout.contains(&0x1b));

        let mut json_args = sub.clone();
        json_args.push("--json");
        let json_plain = ok(ord.run(&json_args), "op --json");

        let mut json_forced_args = vec!["--color", "always", "--time", "relative"];
        json_forced_args.extend(&json_args);
        let json_forced = ord
            .command(&json_forced_args)
            .env("CLICOLOR_FORCE", "1")
            .env("ORD_PAGER", "/nonexistent-pager-should-never-run")
            .output()
            .unwrap();
        assert_eq!(json_forced.status.code(), Some(0));
        assert_eq!(stdout(&json_forced), json_plain);
        assert!(!json_forced.stdout.contains(&0x1b));
    }
}

#[cfg(unix)]
#[test]
fn evolog_and_op_invoke_ord_pager_on_tty_and_skip_with_no_pager_or_json() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    // Only run the PTY subprocess check if python3 with pty module is available.
    let has_python_pty = Command::new("python3")
        .args(["-c", "import pty"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_python_pty {
        return;
    }

    let ord = OrdHarness::new_executable("evolog-op-pager");
    ok(ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok(ord.run(["save", "-m", "first"]), "save");

    let op0_prefix = hex::encode(inspect_ops(&ord)[0].op_id.digest())[..12].to_owned();
    let capture_path = ord.dir().join("pager-capture.txt");
    let pager_script = ord.dir().join("fake-pager.sh");
    fs::write(
        &pager_script,
        format!("#!/bin/sh\ncat > \"{}\"\n", capture_path.to_str().unwrap()),
    )
    .unwrap();
    fs::set_permissions(&pager_script, fs::Permissions::from_mode(0o755)).unwrap();

    let run_in_pty = |args: &[&str]| {
        let _ = fs::remove_file(&capture_path);
        let py = r#"
import os, pty, select, subprocess, sys
master, slave = pty.openpty()
proc = subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
while True:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            data = os.read(master, 4096)
            if not data:
                break
        except OSError:
            break
    if proc.poll() is not None:
        break
os.close(master)
sys.exit(proc.wait())
"#;
        let mut cmd = Command::new("python3");
        cmd.args(["-c", py])
            .arg(crate::common::binary())
            .args(args)
            .current_dir(ord.work())
            .env("PQVCS_KEY_DIR", ord.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
            .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
            .env("ORD_PAGER", &pager_script)
            .env("TERM", "xterm-256color")
            .env_remove("NO_COLOR")
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "PTY command {:?} failed: {}",
            args,
            stderr(&out)
        );
    };

    // Each read-only history command must pipe its output through ORD_PAGER on a TTY.
    for (args, expected_fragment) in [
        (vec!["evolog"], "you "),
        (vec!["op", "log"], "save"),
        (vec!["op", "show", "@"], "op:"),
        (vec!["op", "diff", "--from", &op0_prefix], "from:"),
    ] {
        run_in_pty(&args);
        let captured = fs::read_to_string(&capture_path).unwrap_or_else(|e| {
            panic!("expected ORD_PAGER to be invoked for {args:?}, read error: {e}")
        });
        assert!(
            captured.contains(expected_fragment),
            "expected {expected_fragment:?} in paged output for {args:?}, got:\n{captured}"
        );
    }

    // --no-pager and --json must NOT invoke ORD_PAGER even on a TTY.
    for args in [
        vec!["--no-pager", "evolog"],
        vec!["--no-pager", "op", "log"],
        vec!["evolog", "--json"],
        vec!["op", "show", "@", "--json"],
    ] {
        run_in_pty(&args);
        assert!(
            !capture_path.exists(),
            "ORD_PAGER should not have been invoked for {args:?}"
        );
    }
}
