//! Integration tests for `checkout::execute_transaction`, `checkout::checkout_with_state`,
//! and `CachedTrees` reuse across fast-forward pull, restore, workspace update-stale,
//! and interactive rebase `--exec`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::WcState;
use pqvcs_cli_test_support::git::{ok_ord_in_process, ok_ord_in_process_in, run_ord_in_process_in};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        stderr(&out)
    );
}

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    ord.run_in_process(args.iter().copied())
}

fn object_path(ord: &OrdHarness, id: &ObjectId) -> PathBuf {
    let hex = hex::encode(id.digest());
    let (prefix, rest) = hex.split_at(2);
    ord.work()
        .join(".ord")
        .join("objects")
        .join(id.alg().name())
        .join(prefix)
        .join(rest)
}

fn cloned_bare_remote_with_seed(label: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let ord = OrdHarness::shared(label);
    let base = ord.dir().join("remotes");
    let bare = base.join("origin.git");
    let seed = base.join("seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    git_in(&bare, &["init", "--bare", "-b", "main"]);
    git_in(&seed, &["init", "-b", "main"]);
    git_in(&seed, &["config", "user.name", "Seed User"]);
    git_in(&seed, &["config", "user.email", "seed@ordinality.dev"]);
    fs::write(seed.join("base.txt"), b"base\n").unwrap();
    git_in(&seed, &["add", "base.txt"]);
    git_in(&seed, &["commit", "-m", "initial"]);
    git_in(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git_in(&seed, &["push", "-u", "origin", "main"]);

    let dest = ord.work();
    if dest.exists() {
        fs::remove_dir_all(&dest).unwrap();
    }
    let out = Command::new(pqvcs_cli_test_support::binary())
        .args(["clone", bare.to_str().unwrap(), dest.to_str().unwrap()])
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .output()
        .unwrap();
    assert!(out.status.success(), "clone failed: {}", stderr(&out));
    (ord, bare, seed)
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[test]
fn fast_forward_pull_attached_detached_same_tree_noop_and_recorded_failure() {
    // 1. Attached fast-forward: tree-changing commit followed by empty (same-tree) commit.
    let (ord, _bare, seed) = cloned_bare_remote_with_seed("tx-pull-attached");
    fs::write(seed.join("remote.txt"), b"hello remote\n").unwrap();
    git_in(&seed, &["add", "remote.txt"]);
    git_in(&seed, &["commit", "-m", "add remote file"]);
    git_in(&seed, &["push", "origin", "main"]);

    let ff = run_ord(&ord, &["pull", "--ff-only"]);
    assert!(ff.status.success(), "{}", stderr(&ff));
    assert_eq!(
        fs::read_to_string(ord.work().join("remote.txt")).unwrap(),
        "hello remote\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // Same-tree empty commit on remote exercises `skip_checkout: true` in `execute_transaction`.
    git_in(&seed, &["commit", "--allow-empty", "-m", "empty upstream"]);
    git_in(&seed, &["push", "origin", "main"]);
    let noop_ff = run_ord(&ord, &["pull", "--ff-only", "--json"]);
    assert!(noop_ff.status.success(), "{}", stderr(&noop_ff));
    let noop_json = stdout(&noop_ff);
    assert!(
        noop_json.contains("\"action\":\"fast_forward\""),
        "{noop_json}"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
    let verify = run_ord(&ord, &["verify"]);
    assert!(verify.status.success(), "{}", stderr(&verify));

    // 2. Detached fast-forward: tree-changing commit followed by empty (same-tree) commit.
    let (ord_det, _bare_det, seed_det) = cloned_bare_remote_with_seed("tx-pull-detached");
    let detach = run_ord(&ord_det, &["switch", "--detach", "@-"]);
    assert!(detach.status.success(), "{}", stderr(&detach));
    assert_eq!(read_local_head(&ord_det), Some(LocalHead::Detached));

    fs::write(seed_det.join("det.txt"), b"detached update\n").unwrap();
    git_in(&seed_det, &["add", "det.txt"]);
    git_in(&seed_det, &["commit", "-m", "detached upstream"]);
    git_in(&seed_det, &["push", "origin", "main"]);

    let det_ff = run_ord(&ord_det, &["pull", "--ff-only", "origin", "main"]);
    assert!(det_ff.status.success(), "{}", stderr(&det_ff));
    assert_eq!(
        fs::read_to_string(ord_det.work().join("det.txt")).unwrap(),
        "detached update\n"
    );
    assert_eq!(read_local_head(&ord_det), Some(LocalHead::Detached));

    git_in(
        &seed_det,
        &["commit", "--allow-empty", "-m", "empty detached upstream"],
    );
    git_in(&seed_det, &["push", "origin", "main"]);
    let det_noop = run_ord(&ord_det, &["pull", "--ff-only", "--json", "origin", "main"]);
    assert!(det_noop.status.success(), "{}", stderr(&det_noop));
    let det_json = stdout(&det_noop);
    assert!(
        det_json.contains("\"action\":\"fast_forward\""),
        "{det_json}"
    );
    assert_eq!(read_local_head(&ord_det), Some(LocalHead::Detached));
    let verify_det = run_ord(&ord_det, &["verify"]);
    assert!(verify_det.status.success(), "{}", stderr(&verify_det));

    // 3. Post-record checkout failure on fast-forward pull wraps in `RecordedThenFailed`.
    let (ord_err, _bare_err, seed_err) = cloned_bare_remote_with_seed("tx-pull-recorded-fail");
    fs::write(seed_err.join("corrupt.txt"), b"missing blob payload\n").unwrap();
    git_in(&seed_err, &["add", "corrupt.txt"]);
    git_in(&seed_err, &["commit", "-m", "commit with blob to corrupt"]);
    git_in(&seed_err, &["push", "origin", "main"]);

    let fetch = run_ord(&ord_err, &["git", "fetch"]);
    assert!(fetch.status.success(), "{}", stderr(&fetch));

    let blob_id = {
        let repo = Repo::open(&ord_err.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let mapping = pqvcs_cli::git::mapping::load(&repo, &idx).unwrap();
        let upstream_rev = mapping
            .remote_branches()
            .get(b"origin/main".as_slice())
            .unwrap()
            .clone();
        let change = Change::decode(&repo.store().get(&upstream_rev).unwrap()).unwrap();
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        tree.entries()
            .iter()
            .find(|e| e.name == b"corrupt.txt" && e.kind == EntryKind::File)
            .map(|e| e.target.clone())
            .unwrap()
    };
    fs::remove_file(object_path(&ord_err, &blob_id)).unwrap();

    let failed = run_ord(&ord_err, &["pull", "--ff-only"]);
    assert!(!failed.status.success());
    let err_text = stderr(&failed);
    assert!(
        err_text.contains("recorded operation sha384:"),
        "expected RecordedThenFailed diagnostic, got: {err_text}"
    );
    assert!(
        err_text.contains("run 'ord undo' to take it back"),
        "expected undo hint, got: {err_text}"
    );
    let last_op_type = {
        let repo = Repo::open(&ord_err.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().last().unwrap().op_type
    };
    assert_eq!(last_op_type, op_type::SWITCH);
}

#[test]
fn restore_noop_skips_checkout_and_persists_updated_scan_wc_state() {
    let ord = OrdHarness::shared("tx-restore-noop-state");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    let file_path = ord.work().join("a.txt");
    fs::write(&file_path, b"same content\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    let initial_mtime = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let state = WcState::load(&repo).unwrap();
        state.records.get(b"a.txt".as_slice()).unwrap().mtime_ns
    };

    // Bump mtime while keeping identical content so snapshot scan updates
    // stat cache (`scan.save_state() == true`) without changing the tree.
    let future = SystemTime::now() + Duration::from_secs(120);
    fs::File::options()
        .write(true)
        .open(&file_path)
        .unwrap()
        .set_modified(future)
        .unwrap();

    // Path-scoped no-op restore exercises both `CachedTrees` threading and `skip_checkout`.
    let out = ok_ord_in_process(&ord, &["restore", "--json", "a.txt"]);
    let text = stdout(&out);
    assert!(text.contains("\"written\":0"), "{text}");
    assert!(text.contains("\"removed\":0"), "{text}");

    let updated_mtime = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let state = WcState::load(&repo).unwrap();
        state.records.get(b"a.txt".as_slice()).unwrap().mtime_ns
    };
    assert_ne!(
        updated_mtime, initial_mtime,
        "no-op restore must persist updated wc-state stat cache from scan"
    );
}

#[test]
fn workspace_update_stale_handles_same_tree_noop_and_tree_change() {
    let ord = OrdHarness::shared("tx-ws-update-stale");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let ws2 = ord.work().parent().unwrap().join("tx-ws-update-stale-2");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    );
    fs::write(ws2.join("ws2.txt"), b"feature\n").unwrap();
    ok_ord_in_process_in(&ord, &ws2, &["save", "-m", "ws2 feature"]);

    let ws2_wc_prefix = {
        let repo = Repo::open(&ws2, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let wc_rev = view.workspace(b"ws2").unwrap();
        hex::encode(wc_rev.digest().get(..8).unwrap())
    };

    // Rewriting ws2's working-copy description from default creates a new revision
    // with the exact same tree, making ws2 stale with `from_tree == to_tree`.
    ok_ord_in_process(
        &ord,
        &["describe", "-r", &ws2_wc_prefix, "-m", "same tree new rev"],
    );

    let stale_check = run_ord_in_process_in(&ord, &ws2, &["save", "-m", "blocked"]);
    assert!(!stale_check.status.success());
    assert!(stderr(&stale_check).contains("update-stale"));

    let noop_update = ok_ord_in_process_in(&ord, &ws2, &["workspace", "update-stale", "--json"]);
    let noop_json = stdout(&noop_update);
    assert!(noop_json.contains("\"updated\":true"), "{noop_json}");
    assert_eq!(
        fs::read_to_string(ws2.join("ws2.txt")).unwrap(),
        "feature\n"
    );
    assert!(!ws2.join(".ord").join("checkout-pending").exists());

    // Now advance default to v2 and rebase ws2's parent onto v2 so `from_tree != to_tree`.
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v2"]);
    let ws2_feature_prefix = {
        let repo = Repo::open(&ws2, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let wc_rev = view.workspace(b"ws2").unwrap();
        let wc_change = Change::decode(&repo.store().get(wc_rev).unwrap()).unwrap();
        let parent = wc_change.parents.first().unwrap();
        hex::encode(parent.digest().get(..8).unwrap())
    };
    ok_ord_in_process(&ord, &["rebase", "-s", &ws2_feature_prefix, "-d", "@-"]);

    let tree_update = ok_ord_in_process_in(&ord, &ws2, &["workspace", "update-stale", "--json"]);
    let tree_json = stdout(&tree_update);
    assert!(tree_json.contains("\"updated\":true"), "{tree_json}");
    assert_eq!(fs::read_to_string(ws2.join("file.txt")).unwrap(), "v2\n");
    assert_eq!(
        fs::read_to_string(ws2.join("ws2.txt")).unwrap(),
        "feature\n"
    );
}

#[cfg(unix)]
#[test]
fn interactive_rebase_exec_multi_step_reuses_trees_and_resumes_after_pause() {
    let ord = OrdHarness::shared("tx-rebase-exec-multi");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    fs::write(ord.work().join("step1.txt"), b"one\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "step 1"]);
    fs::write(ord.work().join("step2.txt"), b"two\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "step 2"]);
    fs::write(ord.work().join("step3.txt"), b"three\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "step 3"]);

    let log_file = ord.dir().join("exec-log.txt");
    let fail_once = ord.dir().join("fail-once.flag");
    fs::write(&fail_once, b"1").unwrap();

    // Exec command logs which step files exist at each commit and fails once on step2
    // so we exercise `materialize_tree_for_exec`, `pause_rebase`, and `finish_interactive_rebase`.
    let script = write_exec_script(
        ord.dir(),
        "check_step.sh",
        &format!(
            "#!/bin/sh\nset -e\nline=\"\"\n[ -f step1.txt ] && line=\"${{line}}1\"\n[ -f step2.txt ] && line=\"${{line}}2\"\n[ -f step3.txt ] && line=\"${{line}}3\"\necho \"$line\" >> \"{}\"\nif [ -f step2.txt ] && [ ! -f step3.txt ] && [ -f \"{}\" ]; then\n  rm -f \"{}\"\n  exit 1\nfi\n",
            log_file.display(),
            fail_once.display(),
            fail_once.display(),
        ),
    );
    let exec_cmd = script.to_str().unwrap().to_owned();

    let paused = run_ord(
        &ord,
        &["rebase", "-s", "@----", "-d", "@----", "--exec", &exec_cmd],
    );
    assert!(
        !paused.status.success(),
        "expected pause on step 2 exec failure: stdout={} stderr={}",
        stdout(&paused),
        stderr(&paused)
    );
    assert!(ord.work().join("step1.txt").exists());
    assert!(ord.work().join("step2.txt").exists());
    assert!(!ord.work().join("step3.txt").exists());

    let resumed = run_ord(&ord, &["rebase", "--continue"]);
    assert!(resumed.status.success(), "{}", stderr(&resumed));
    assert!(ord.work().join("step1.txt").exists());
    assert!(ord.work().join("step2.txt").exists());
    assert!(ord.work().join("step3.txt").exists());

    let logged = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(
        lines,
        vec!["", "1", "12", "123"],
        "exec steps log: {logged:?}"
    );

    let verify = run_ord(&ord, &["verify"]);
    assert!(verify.status.success(), "{}", stderr(&verify));
}
