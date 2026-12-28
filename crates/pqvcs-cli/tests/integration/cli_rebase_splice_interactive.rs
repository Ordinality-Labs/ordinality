//! CLI integration tests for `ord rebase` splice placement (`--insert-after`,
//! `--insert-before`) and atomic interactive rebase (`-i` / `--interactive`).

use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
use pqvcs_cli::commands::rebase::{rebase_with_terminal_for_test, RebaseArgs};
#[cfg(unix)]
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
#[cfg(unix)]
use pqvcs_cli::test_env::EnvGuard;
#[cfg(unix)]
use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::Hist;
#[cfg(unix)]
use pqvcs_cli_test_support::TestDir;
use pqvcs_cli_test_support::{
    current_view, inspect_read_only, load_change as load_change_from_repo, read_work, text,
    write_work, OrdHarness,
};

fn init_repo(ord: &OrdHarness) {
    let mut hist = Hist::for_ord(ord);
    hist.init_wc();
    hist.close();
}

fn save_repo(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn load_view(ord: &OrdHarness) -> View {
    inspect_read_only(ord, current_view)
}

fn load_change(ord: &OrdHarness, id: &ObjectId) -> Change {
    inspect_read_only(ord, |repo, _| load_change_from_repo(repo, id))
}

fn rev_hex12(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn op_count(ord: &OrdHarness) -> usize {
    inspect_read_only(ord, |_, idx| idx.ops().len())
}

fn create_commit(
    ord: &OrdHarness,
    parents: Vec<ObjectId>,
    files: &[(&[u8], EntryKind, &[u8])],
    description: &str,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut flat = BTreeMap::new();
    for &(path, kind, content) in files {
        let target = store_file(
            repo.store(),
            repo.config().hash,
            content,
            &ChunkerParams::default(),
        )
        .unwrap();
        flat.insert(path.to_vec(), pqvcs_cli::wc::state::Entry { kind, target });
    }
    let tree = pqvcs_cli::wc::build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree,
        description: description.as_bytes().to_vec(),
        time: SystemClock.now(),
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

fn set_branch_and_wc(
    ord: &OrdHarness,
    branch_name: &[u8],
    tip: ObjectId,
    new_wc_parent: Option<ObjectId>,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let mut branches = view.branches().to_vec();
    branches.retain(|(n, _)| n.as_slice() != branch_name);
    branches.push((branch_name.to_vec(), tip));
    let (wc_id, created) = if let Some(parent_id) = new_wc_parent {
        let parent_change = Change::decode(&repo.store().get(&parent_id).unwrap()).unwrap();
        let wc = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent_id],
            predecessors: Vec::new(),
            tree: parent_change.tree,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    } else {
        let cur = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let wc = Change {
            id: cur.id,
            parents: cur.parents,
            predecessors: vec![view.working_copy.clone()],
            tree: cur.tree,
            description: cur.description,
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    };
    let next_view = View::new(wc_id.clone(), branches).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        &created,
        None,
    )
    .unwrap();
    let old_wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let new_wc = Change::decode(&repo.store().get(&wc_id).unwrap()).unwrap();
    if old_wc.tree != new_wc.tree {
        pqvcs_cli::wc::checkout::begin(&repo, &old_wc.tree, &new_wc.tree).unwrap();
        pqvcs_cli::wc::checkout::checkout(&repo, &mut idx, &signer, &old_wc.tree, &new_wc.tree)
            .unwrap();
    }
    wc_id
}

fn verify_ok(ord: &OrdHarness) {
    let out = ord.run_in_process(["verify"]);
    assert!(
        out.status.success(),
        "ord verify failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

#[test]
fn splice_single_rev_insert_after_keeps_stack_linear_updates_branches_and_undo() {
    let ord = OrdHarness::shared("splice-r-insert-after");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "a.txt", b"a\n");
    save_repo(&ord, "commit A");
    let a_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "b.txt", b"b\n");
    save_repo(&ord, "commit B");
    let b_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "c.txt", b"c\n");
    save_repo(&ord, "commit C");
    let c_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "d.txt", b"d\n");
    save_repo(&ord, "commit D");
    let d_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Pin branch `mid` at C and `feat` at D, keep `main` at base.
    set_branch_and_wc(&ord, b"main", main_id.clone(), None);
    set_branch_and_wc(&ord, b"mid", c_id.clone(), None);
    set_branch_and_wc(&ord, b"feat", d_id.clone(), Some(d_id.clone()));

    let ops_before = op_count(&ord);
    let view_before = load_view(&ord);

    // Splice D immediately after A: main -> A -> D' -> B' -> C' -> @'
    let out = ord.run_in_process([
        "rebase",
        "-r",
        &rev_hex12(&d_id),
        "--insert-after",
        &rev_hex12(&a_id),
    ]);
    assert!(
        out.status.success(),
        "splice --insert-after failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
    assert_eq!(
        op_count(&ord),
        ops_before + 1,
        "splice must record exactly one op_type::REBASE operation"
    );

    let view_after = load_view(&ord);
    let new_d = view_after.branch(b"feat").unwrap().clone();
    let new_c = view_after.branch(b"mid").unwrap().clone();
    let new_wc = view_after.working_copy.clone();

    let wc_change = load_change(&ord, &new_wc);
    assert_eq!(wc_change.parents, vec![new_c.clone()]);

    let c_change = load_change(&ord, &new_c);
    assert_eq!(c_change.description, b"commit C");
    assert_eq!(c_change.parents.len(), 1);
    let new_b = c_change.parents[0].clone();

    let b_change = load_change(&ord, &new_b);
    assert_eq!(b_change.description, b"commit B");
    assert_eq!(b_change.parents, vec![new_d.clone()]);

    let d_change = load_change(&ord, &new_d);
    assert_eq!(d_change.description, b"commit D");
    assert_eq!(d_change.parents, vec![a_id.clone()]);
    assert_eq!(d_change.predecessors, vec![d_id]);
    assert_eq!(b_change.predecessors, vec![b_id]);
    assert_eq!(c_change.predecessors, vec![c_id]);

    // Working copy still has all four files.
    assert_eq!(read_work(&ord, "a.txt"), b"a\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b\n");
    assert_eq!(read_work(&ord, "c.txt"), b"c\n");
    assert_eq!(read_work(&ord, "d.txt"), b"d\n");

    verify_ok(&ord);

    // One `ord undo` restores the prior View and branch tips cleanly.
    let undo_out = ord.run_in_process(["undo"]);
    assert!(
        undo_out.status.success(),
        "ord undo failed: {}",
        text(&undo_out.stderr)
    );
    let view_undone = load_view(&ord);
    assert_eq!(view_undone.working_copy, view_before.working_copy);
    assert_eq!(view_undone.branches(), view_before.branches());
    verify_ok(&ord);
}

#[test]
fn splice_single_rev_insert_before_single_and_multi_parent() {
    let ord = OrdHarness::shared("splice-r-insert-before");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    // 1. Single-parent linear stack: base -> A -> B -> C -> D, rebase -r D -B B.
    let a = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"a.txt", EntryKind::File, b"a\n"),
        ],
        "A",
    );
    let b = create_commit(
        &ord,
        vec![a.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"a.txt", EntryKind::File, b"a\n"),
            (b"b.txt", EntryKind::File, b"b\n"),
        ],
        "B",
    );
    let c = create_commit(
        &ord,
        vec![b.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"a.txt", EntryKind::File, b"a\n"),
            (b"b.txt", EntryKind::File, b"b\n"),
            (b"c.txt", EntryKind::File, b"c\n"),
        ],
        "C",
    );
    let d = create_commit(
        &ord,
        vec![c.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"a.txt", EntryKind::File, b"a\n"),
            (b"b.txt", EntryKind::File, b"b\n"),
            (b"c.txt", EntryKind::File, b"c\n"),
            (b"d.txt", EntryKind::File, b"d\n"),
        ],
        "D",
    );
    set_branch_and_wc(&ord, b"tip", c.clone(), None);
    set_branch_and_wc(&ord, b"moved", d.clone(), Some(d.clone()));

    let out = ord.run_in_process(["rebase", "-r", "moved", "-B", "tip-"]);
    assert!(
        out.status.success(),
        "rebase -r -B failed: {}",
        text(&out.stderr)
    );
    let v = load_view(&ord);
    let new_d = v.branch(b"moved").unwrap().clone();
    let new_c = v.branch(b"tip").unwrap().clone();
    let new_b = load_change(&ord, &new_c).parents[0].clone();
    assert_eq!(load_change(&ord, &new_b).parents, vec![new_d.clone()]);
    assert_eq!(load_change(&ord, &new_d).parents, vec![a]);

    // 2. Multi-parent anchor: M merges P1 and P2; X sits on M.
    //    `ord rebase -r X --insert-before M` gives X' parents [P1, P2] and M' parent [X'].
    let p1 = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"p1.txt", EntryKind::File, b"p1\n"),
        ],
        "P1",
    );
    let p2 = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"p2.txt", EntryKind::File, b"p2\n"),
        ],
        "P2",
    );
    let merge_b = create_commit(
        &ord,
        vec![p1.clone(), p2.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"p1.txt", EntryKind::File, b"p1\n"),
            (b"p2.txt", EntryKind::File, b"p2\n"),
            (b"m.txt", EntryKind::File, b"m\n"),
        ],
        "Merge B",
    );
    let x = create_commit(
        &ord,
        vec![merge_b.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"p1.txt", EntryKind::File, b"p1\n"),
            (b"p2.txt", EntryKind::File, b"p2\n"),
            (b"m.txt", EntryKind::File, b"m\n"),
            (b"x.txt", EntryKind::File, b"x\n"),
        ],
        "X",
    );
    set_branch_and_wc(&ord, b"merge_b", merge_b.clone(), None);
    set_branch_and_wc(&ord, b"x_br", x.clone(), Some(x.clone()));

    let out = ord.run_in_process(["rebase", "-r", "x_br", "--insert-before", "merge_b"]);
    assert!(
        out.status.success(),
        "multi-parent --insert-before failed: {}",
        text(&out.stderr)
    );
    let v2 = load_view(&ord);
    let new_x = v2.branch(b"x_br").unwrap().clone();
    let new_m = v2.branch(b"merge_b").unwrap().clone();
    assert_eq!(load_change(&ord, &new_x).parents, vec![p1, p2]);
    assert_eq!(load_change(&ord, &new_m).parents, vec![new_x]);
    verify_ok(&ord);
}

#[test]
fn splice_subtree_source_and_branch_and_move_later() {
    let ord = OrdHarness::shared("splice-subtree");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Stack 1: base -> X -> Y -> Z
    let x = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"x.txt", EntryKind::File, b"x\n"),
        ],
        "X",
    );
    let y = create_commit(
        &ord,
        vec![x.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"x.txt", EntryKind::File, b"x\n"),
            (b"y.txt", EntryKind::File, b"y\n"),
        ],
        "Y",
    );
    let z = create_commit(
        &ord,
        vec![y],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"x.txt", EntryKind::File, b"x\n"),
            (b"y.txt", EntryKind::File, b"y\n"),
            (b"z.txt", EntryKind::File, b"z\n"),
        ],
        "Z",
    );

    // Stack 2: base -> B -> C
    let b = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"b.txt", EntryKind::File, b"b\n"),
        ],
        "B",
    );
    let c = create_commit(
        &ord,
        vec![b.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"b.txt", EntryKind::File, b"b\n"),
            (b"c.txt", EntryKind::File, b"c\n"),
        ],
        "C",
    );

    set_branch_and_wc(&ord, b"side", c, None);
    set_branch_and_wc(&ord, b"stack", z.clone(), Some(z));

    // Splice subtree B..C immediately after X: base -> X -> B' -> C' -> Y' -> Z' -> @'
    let out = ord.run_in_process(["rebase", "-s", "side-", "--insert-after", "stack--"]);
    assert!(
        out.status.success(),
        "rebase -s --insert-after failed: {}",
        text(&out.stderr)
    );
    let v = load_view(&ord);
    let new_c = v.branch(b"side").unwrap().clone();
    let new_z = v.branch(b"stack").unwrap().clone();
    let new_y = load_change(&ord, &new_z).parents[0].clone();
    assert_eq!(load_change(&ord, &new_y).description, b"Y");
    assert_eq!(load_change(&ord, &new_y).parents, vec![new_c.clone()]);
    let new_b = load_change(&ord, &new_c).parents[0].clone();
    assert_eq!(load_change(&ord, &new_b).description, b"B");
    assert_eq!(load_change(&ord, &new_b).parents, vec![x.clone()]);

    // Now move X later (after Y') using `-r X --insert-after Y'`:
    // base -> B'' -> C'' -> Y'' -> X'' -> Z'' -> @''
    let out2 = ord.run_in_process(["rebase", "-r", "side--", "--insert-after", "stack-"]);
    assert!(
        out2.status.success(),
        "move-later splice failed: {}",
        text(&out2.stderr)
    );
    let v2 = load_view(&ord);
    let z2 = v2.branch(b"stack").unwrap().clone();
    let x2 = load_change(&ord, &z2).parents[0].clone();
    assert_eq!(load_change(&ord, &x2).description, b"X");
    let y2 = load_change(&ord, &x2).parents[0].clone();
    assert_eq!(load_change(&ord, &y2).description, b"Y");
    verify_ok(&ord);
}

#[test]
fn splice_rejects_invalid_targets_and_supports_dry_run_json() {
    let ord = OrdHarness::shared("splice-errors-dry-run");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"a\n");
    save_repo(&ord, "A");
    let a = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "b.txt", b"b\n");
    save_repo(&ord, "B");
    let b = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "c.txt", b"c\n");
    save_repo(&ord, "C");
    let c = load_view(&ord).branch(b"main").unwrap().clone();

    // Self-splice rejected.
    let self_err = ord.run_in_process([
        "rebase",
        "-r",
        &rev_hex12(&b),
        "--insert-after",
        &rev_hex12(&b),
    ]);
    assert!(!self_err.status.success());
    assert!(
        text(&self_err.stderr).contains("itself"),
        "expected self-splice error, got: {}",
        text(&self_err.stderr)
    );

    // Subtree splice onto descendant rejected.
    let desc_err = ord.run_in_process([
        "rebase",
        "-s",
        &rev_hex12(&a),
        "--insert-after",
        &rev_hex12(&c),
    ]);
    assert!(!desc_err.status.success());
    assert!(
        text(&desc_err.stderr).contains("descendant"),
        "expected descendant error, got: {}",
        text(&desc_err.stderr)
    );

    // Dry-run + JSON for --insert-after and --insert-before without mutating repo.
    let ops_before = op_count(&ord);
    let view_before = load_view(&ord);
    for flag in ["--insert-after", "--insert-before"] {
        let anchor = if flag == "--insert-after" { &a } else { &b };
        let dry = ord.run_in_process([
            "rebase",
            "-r",
            &rev_hex12(&c),
            flag,
            &rev_hex12(anchor),
            "--dry-run",
            "--json",
        ]);
        assert!(
            dry.status.success(),
            "dry-run {flag} failed: {}",
            text(&dry.stderr)
        );
        let stdout = text(&dry.stdout);
        assert!(
            stdout.contains("\"schema\":\"pqvcs/rebase/v1\""),
            "missing schema: {stdout}"
        );
        assert!(
            stdout.contains("\"dry_run\":true"),
            "missing dry_run:true: {stdout}"
        );
        assert!(
            stdout.contains("\"noop\":false"),
            "missing noop:false: {stdout}"
        );
    }
    assert_eq!(op_count(&ord), ops_before, "dry-run must not mutate oplog");
    assert_eq!(load_view(&ord), view_before, "dry-run must not mutate view");
}

#[test]
fn interactive_rebase_refuses_dry_run_merge_commits_and_non_tty_without_editor() {
    let ord = OrdHarness::shared("rebase-i-guardrails");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base = load_view(&ord).branch(b"main").unwrap().clone();

    // 1. Combining -i with --dry-run is rejected.
    let dry_err = ord.run_in_process(["rebase", "-i", "main", "--dry-run"]);
    assert!(!dry_err.status.success());

    // 2. Merge commit in range is rejected with clear diagnostic.
    let left = create_commit(
        &ord,
        vec![base.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"l.txt", EntryKind::File, b"l\n"),
        ],
        "left",
    );
    let right = create_commit(
        &ord,
        vec![base.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"r.txt", EntryKind::File, b"r\n"),
        ],
        "right",
    );
    let merge = create_commit(
        &ord,
        vec![left, right],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"l.txt", EntryKind::File, b"l\n"),
            (b"r.txt", EntryKind::File, b"r\n"),
        ],
        "merge commit",
    );
    set_branch_and_wc(&ord, b"feat", merge.clone(), Some(merge));

    #[cfg(unix)]
    {
        let helper_dir = TestDir::new("rebase-i-guard-helpers");
        let noop_editor = helper_dir.path().join("noop-editor.sh");
        fs::write(&noop_editor, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&noop_editor, fs::Permissions::from_mode(0o755)).unwrap();

        // 2a. Non-TTY is refused even when $EDITOR is configured.
        {
            let mut env = EnvGuard::new();
            env.remove("VISUAL");
            env.remove("EDITOR");
            env.remove("ORD_NON_INTERACTIVE");
            let err = ord.run_in_process(["rebase", "-i", &rev_hex12(&base)]);
            assert!(!err.status.success());
            let stderr = text(&err.stderr);
            assert!(
                stderr.contains("interactive terminal") || stderr.contains("editor"),
                "expected non-TTY refusal, got: {stderr}"
            );

            env.set("EDITOR", noop_editor.as_os_str());
            let err_with_editor =
                ord.run_in_process(["--non-interactive", "rebase", "-i", &rev_hex12(&base)]);
            assert!(!err_with_editor.status.success());
            let stderr = text(&err_with_editor.stderr);
            assert!(
                stderr.contains("non-interactive"),
                "expected --non-interactive refusal even with $EDITOR, got: {stderr}"
            );
        }

        // 2b. On an interactive TTY with editor configured, merge commit in range is refused.
        let err =
            run_atomic_interactive_rebase(&ord, &noop_editor, Some(rev_hex12(&base)), None, false)
                .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("merge commit"),
            "expected merge commit refusal, got: {msg}"
        );
    }
}

#[cfg(unix)]
fn run_atomic_interactive_rebase(
    ord: &OrdHarness,
    editor: &std::path::Path,
    base: Option<String>,
    source: Option<String>,
    json: bool,
) -> Result<String, pqvcs_cli::error::CliError> {
    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.remove("ORD_NON_INTERACTIVE");
    env.set("ORD_KEY_DIR", ord.key_dir().as_os_str());
    env.set("EDITOR", editor.as_os_str());
    let out_buf = OutputBuffer::new();
    let err_buf = OutputBuffer::new();
    let ctx = RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .without_agent_credentials()
        .with_json(json)
        .with_output_buffers(out_buf.clone(), err_buf);
    let args = RebaseArgs {
        revision: None,
        source,
        branch: None,
        destination: Vec::new(),
        insert_after: None,
        insert_before: None,
        interactive: true,
        base,
        exec: Vec::new(),
        continue_rebase: false,
        abort: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };
    rebase_with_terminal_for_test(&args, &ctx, true)?;
    Ok(String::from_utf8(out_buf.take_bytes()).unwrap())
}

#[cfg(unix)]
#[test]
fn interactive_rebase_reorder_reword_squash_fixup_drop_json_and_undo() {
    let ord = OrdHarness::new("rebase-i-full");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "a.txt", b"a\n");
    save_repo(&ord, "commit A");
    let a = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "b.txt", b"b\n");
    save_repo(&ord, "commit B");
    let b = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "c.txt", b"c\n");
    save_repo(&ord, "commit C");
    let c = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "d.txt", b"d\n");
    save_repo(&ord, "commit D");
    let d = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "e.txt", b"e\n");
    save_repo(&ord, "commit E");
    let e = load_view(&ord).branch(b"main").unwrap().clone();

    // Point `main` at base and `feat` at E.
    set_branch_and_wc(&ord, b"main", base_id.clone(), None);
    set_branch_and_wc(&ord, b"feat", e.clone(), Some(e.clone()));

    let helper_dir = TestDir::new("rebase-i-full-editor");
    let captured_todo = helper_dir.path().join("captured_todo.txt");
    let msg_counter = helper_dir.path().join("msg_count.txt");
    let editor_script = helper_dir.path().join("editor.sh");
    fs::write(
        &editor_script,
        format!(
            "#!/bin/sh\nset -e\n\
             case \"$1\" in\n\
               *ORD_REBASE_TODO)\n\
                 cp \"$1\" '{captured}'\n\
                 cat <<'EOF' > \"$1\"\n\
             reword {c} commit C\n\
             fixup {d} commit D\n\
             pick {a} commit A\n\
             squash {b} commit B\n\
             drop {e} commit E\n\
             EOF\n\
                 ;;\n\
               *ORD_EDITMSG)\n\
                 if [ ! -f '{counter}' ]; then\n\
                   echo 1 > '{counter}'\n\
                   printf 'reworded C\\n' > \"$1\"\n\
                 else\n\
                   printf 'combined A and B\\n' > \"$1\"\n\
                 fi\n\
                 ;;\n\
             esac\n",
            captured = captured_todo.display(),
            counter = msg_counter.display(),
            a = rev_hex12(&a),
            b = rev_hex12(&b),
            c = rev_hex12(&c),
            d = rev_hex12(&d),
            e = rev_hex12(&e),
        ),
    )
    .unwrap();
    fs::set_permissions(&editor_script, fs::Permissions::from_mode(0o755)).unwrap();

    let ops_before = op_count(&ord);
    let view_before = load_view(&ord);

    let stdout =
        run_atomic_interactive_rebase(&ord, &editor_script, Some("main".to_owned()), None, true)
            .expect("rebase -i failed");
    assert!(
        stdout.contains("\"schema\":\"pqvcs/rebase/v1\""),
        "expected pqvcs/rebase/v1 JSON, got: {stdout}"
    );
    assert!(stdout.contains("\"dry_run\":false"));
    assert!(stdout.contains("\"noop\":false"));

    // Verify todo template was oldest-first (A, B, C, D, E) and excluded empty `@`.
    let todo_lines: Vec<String> = fs::read_to_string(&captured_todo)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(todo_lines.len(), 5, "todo lines: {todo_lines:?}");
    assert!(todo_lines[0].contains(&rev_hex12(&a)));
    assert!(todo_lines[1].contains(&rev_hex12(&b)));
    assert!(todo_lines[2].contains(&rev_hex12(&c)));
    assert!(todo_lines[3].contains(&rev_hex12(&d)));
    assert!(todo_lines[4].contains(&rev_hex12(&e)));

    // Single atomic op_type::REBASE operation.
    assert_eq!(op_count(&ord), ops_before + 1);

    // Resulting stack: main -> CD' -> AB' -> @'
    let view_after = load_view(&ord);
    let wc_change = load_change(&ord, &view_after.working_copy);
    assert_eq!(wc_change.parents.len(), 1);
    let ab_id = wc_change.parents[0].clone();
    let ab_change = load_change(&ord, &ab_id);
    assert_eq!(ab_change.description, b"combined A and B");
    assert_eq!(ab_change.predecessors, vec![a, b]);
    assert_eq!(ab_change.parents.len(), 1);

    let cd_id = ab_change.parents[0].clone();
    let cd_change = load_change(&ord, &cd_id);
    assert_eq!(cd_change.description, b"reworded C");
    assert_eq!(cd_change.predecessors, vec![c, d]);
    assert_eq!(cd_change.parents, vec![base_id]);

    // Working copy has A, B, C, D and NOT E (dropped).
    assert_eq!(read_work(&ord, "a.txt"), b"a\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b\n");
    assert_eq!(read_work(&ord, "c.txt"), b"c\n");
    assert_eq!(read_work(&ord, "d.txt"), b"d\n");
    assert!(
        !ord.work().join("e.txt").exists(),
        "dropped E file should be removed"
    );
    verify_ok(&ord);

    // Single `ord undo` restores everything.
    let undo_out = ord.run_in_process(["undo"]);
    assert!(
        undo_out.status.success(),
        "ord undo failed: {}",
        text(&undo_out.stderr)
    );
    assert_eq!(load_view(&ord), view_before);
    assert_eq!(read_work(&ord, "e.txt"), b"e\n");
    verify_ok(&ord);
}

#[cfg(unix)]
#[test]
fn interactive_rebase_source_flag_preserves_conflicts_atomically() {
    let ord = OrdHarness::new("rebase-i-conflicts");
    init_repo(&ord);

    write_work(&ord, "shared.txt", b"line1\n");
    save_repo(&ord, "base");

    write_work(&ord, "shared.txt", b"line1\nfrom-first\n");
    save_repo(&ord, "first");
    let first = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "shared.txt", b"line1\nfrom-first\nfrom-second\n");
    save_repo(&ord, "second");
    let second = load_view(&ord).branch(b"main").unwrap().clone();

    // Swap `second` before `first` using `ord rebase --interactive -s <first>`.
    let helper_dir = TestDir::new("rebase-i-conflict-editor");
    let editor_script = helper_dir.path().join("swap.sh");
    fs::write(
        &editor_script,
        format!(
            "#!/bin/sh\nprintf 'pick {s} second\\npick {f} first\\n' > \"$1\"\n",
            s = rev_hex12(&second),
            f = rev_hex12(&first),
        ),
    )
    .unwrap();
    fs::set_permissions(&editor_script, fs::Permissions::from_mode(0o755)).unwrap();

    let stdout =
        run_atomic_interactive_rebase(&ord, &editor_script, None, Some(rev_hex12(&first)), false)
            .expect("conflict-preserving rebase -i failed");
    assert!(
        stdout.contains("conflicts:") && stdout.contains("ord resolve"),
        "expected conflict summary and ord resolve hint, got: {stdout}"
    );
    verify_ok(&ord);
}

#[cfg(unix)]
#[test]
fn interactive_rebase_aborts_cleanly_with_zero_mutations() {
    let ord = OrdHarness::new("rebase-i-abort");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "a.txt", b"a\n");
    save_repo(&ord, "A");
    let a = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "b.txt", b"b\n");
    save_repo(&ord, "B");
    let b = load_view(&ord).branch(b"main").unwrap().clone();

    set_branch_and_wc(&ord, b"main", base_id, None);
    set_branch_and_wc(&ord, b"feat", b.clone(), Some(b.clone()));

    let helper_dir = TestDir::new("rebase-i-abort-editors");
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "empty",
            "#!/bin/sh\nprintf '# all comments\\n' > \"$1\"\n".to_owned(),
            "empty plan",
        ),
        ("nonzero", "#!/bin/sh\nexit 1\n".to_owned(), "exit status 1"),
        (
            "unknown-action",
            format!("#!/bin/sh\nprintf 'edit {} A\\n' > \"$1\"\n", rev_hex12(&a)),
            "unknown or unsupported action",
        ),
        (
            "duplicate-rev",
            format!(
                "#!/bin/sh\nprintf 'pick {a} A\\npick {a} A\\n' > \"$1\"\n",
                a = rev_hex12(&a)
            ),
            "duplicate revision",
        ),
        (
            "invalid-rev",
            "#!/bin/sh\nprintf 'pick deadbeef1234 bad\\n' > \"$1\"\n".to_owned(),
            "unknown revision",
        ),
        (
            "first-line-squash",
            format!(
                "#!/bin/sh\nprintf 'squash {} A\\npick {} B\\n' > \"$1\"\n",
                rev_hex12(&a),
                rev_hex12(&b)
            ),
            "without a preceding pick or reword",
        ),
    ];

    let ops_before = op_count(&ord);
    let view_before = load_view(&ord);
    let obj_count_before = count_files(&ord.work().join(".ord/objects"));

    for (name, script, expected_err) in cases {
        let script_path = helper_dir.path().join(format!("{name}.sh"));
        fs::write(&script_path, script).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

        let err =
            run_atomic_interactive_rebase(&ord, &script_path, Some("main".to_owned()), None, false)
                .expect_err(&format!("case '{name}' unexpectedly succeeded"));
        let stderr = err.to_string();
        assert!(
            stderr.contains(expected_err),
            "case '{name}': expected '{expected_err}' in stderr, got: {stderr}"
        );
        assert_eq!(op_count(&ord), ops_before, "case '{name}' mutated oplog");
        assert_eq!(load_view(&ord), view_before, "case '{name}' mutated view");
        assert_eq!(
            count_files(&ord.work().join(".ord/objects")),
            obj_count_before,
            "case '{name}' wrote objects"
        );
        assert_eq!(read_work(&ord, "b.txt"), b"b\n");
    }
}

#[cfg(unix)]
fn count_files(dir: &std::path::Path) -> usize {
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                count += count_files(&path);
            } else {
                count += 1;
            }
        }
    }
    count
}
