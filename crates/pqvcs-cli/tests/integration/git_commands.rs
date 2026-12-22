use std::ffi::OsString;
use std::fs;
use std::process::{Command, Output};

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::common::{binary, OrdHarness};
use crate::git_common::{init_git, isolate_git};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    ord_command(ord, args).output().unwrap()
}

fn colocated_with_save(ord: &OrdHarness) {
    ok(ord_command(ord, &["init"]));
    fs::write(ord.work().join("note.txt"), b"one\n").unwrap();
    ok(ord_command(ord, &["save", "-m", "one"]));
}

fn merge_in_progress(ord: &OrdHarness) {
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();
}

fn assert_merge_refusal(out: &Output) {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Git merge is in progress"), "{stderr}");
    assert!(stderr.contains("--force"), "{stderr}");
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn restore_refuses_during_git_operation_unless_forced() {
    let ord = OrdHarness::new("git-restore-in-progress");
    colocated_with_save(&ord);
    merge_in_progress(&ord);
    let before = op_count(&ord);

    assert_merge_refusal(&run_ord(&ord, &["restore"]));
    assert_eq!(op_count(&ord), before);

    let forced = run_ord(&ord, &["restore", "--force"]);
    assert!(forced.status.success(), "{forced:?}");
}

#[test]
fn undo_refuses_during_git_operation_unless_forced() {
    let ord = OrdHarness::new("git-undo-in-progress");
    colocated_with_save(&ord);
    merge_in_progress(&ord);
    let before = op_count(&ord);

    assert_merge_refusal(&run_ord(&ord, &["undo"]));
    assert_eq!(op_count(&ord), before);

    let forced = run_ord(&ord, &["undo", "--force"]);
    assert!(forced.status.success(), "{forced:?}");
}

#[test]
fn undo_run_refuses_during_git_operation_unless_forced() {
    let ord = OrdHarness::new("git-undo-run-in-progress");
    colocated_with_save(&ord);
    merge_in_progress(&ord);
    let before = op_count(&ord);

    assert_merge_refusal(&run_ord(&ord, &["undo", "--run", "abcdef", "--yes"]));
    assert_eq!(op_count(&ord), before);

    let forced = run_ord(&ord, &["undo", "--run", "abcdef", "--yes", "--force"]);
    let stderr = String::from_utf8_lossy(&forced.stderr);
    assert!(!stderr.contains("Git merge is in progress"), "{stderr}");
    assert!(stderr.contains("unknown agent run"), "{stderr}");
}

#[test]
fn undo_in_a_noncolocated_repository_ignores_git_markers() {
    let ord = OrdHarness::new("git-undo-no-git");
    init_git(&ord, "false");
    ok(ord_command(&ord, &["init", "--no-git"]));
    assert!(!ord.work().join(".sor/git/config").exists());
    merge_in_progress(&ord);

    let out = run_ord(&ord, &["undo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("Git merge is in progress"), "{stderr}");
    assert!(stderr.contains("nothing to undo"), "{stderr}");
}

fn git_id(hex_text: &[u8]) -> GitId {
    let bytes = hex::decode(String::from_utf8_lossy(hex_text).trim()).unwrap();
    GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
}

fn add_attached_topic_sync_point(ord: &OrdHarness, first_git: GitId) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let parent = view.branch(b"main").unwrap().clone();
    let mut branches = view.branches().to_vec();
    branches.push((b"topic".to_vec(), parent));
    let imported = View::new(view.working_copy.clone(), branches).unwrap();
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Attached(b"refs/heads/topic".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), first_git.clone()),
            (b"refs/heads/topic".to_vec(), first_git),
        ],
        vec![],
        vec![],
    )
    .unwrap();
    let sync_id = repo.store().put(&sync.encode().unwrap()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::GIT_IMPORT,
        &imported,
        &[sync_id],
        None,
    )
    .unwrap();
}

#[test]
fn save_moves_the_attached_sync_point_branch_instead_of_main() {
    let ord = OrdHarness::new("git-save-attached-branch");
    colocated_with_save(&ord);
    let first = git_ok(&ord, &["rev-parse", "HEAD"]);
    git_ok(&ord, &["branch", "topic"]);
    git_ok(&ord, &["symbolic-ref", "HEAD", "refs/heads/topic"]);
    add_attached_topic_sync_point(&ord, git_id(&first));

    fs::write(ord.work().join("note.txt"), b"two\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "two"]));

    let main = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
    let topic = git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
    let head = git_ok(&ord, &["rev-parse", "HEAD"]);
    let symbolic = git_ok(&ord, &["symbolic-ref", "HEAD"]);
    assert_eq!(main, first);
    assert_ne!(topic, first);
    assert_eq!(head, topic);
    assert_eq!(symbolic, b"refs/heads/topic\n");
}

fn agent_command_for_helper(ord: &OrdHarness, helper: &str, exit_code: &str) -> Command {
    let helper_binary = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "idle", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper_binary.into_os_string());
    for arg in [helper, "--exact", "--ignored", "--nocapture"] {
        args.push(OsString::from(arg));
    }
    let mut command = ord.command(args);
    isolate_git(&mut command, ord);
    command
        .env("ORD_AGENT_CHILD_WORK", ord.work())
        .env("ORD_AGENT_CHILD_EXIT", exit_code);
    command
}

fn idle_agent_command(ord: &OrdHarness, exit_code: &str) -> Command {
    agent_command_for_helper(
        ord,
        "git_commands::agent_end_snapshot_child_helper",
        exit_code,
    )
}

#[test]
#[ignore]
fn agent_end_snapshot_child_helper() {
    if let Some(work) = std::env::var_os("ORD_AGENT_CHILD_WORK") {
        fs::write(
            std::path::Path::new(&work).join("agent-wc.txt"),
            b"edited\n",
        )
        .unwrap();
    }
    if let Ok(code) = std::env::var("ORD_AGENT_CHILD_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}

#[test]
fn colocated_agent_run_finalizes_and_preserves_child_status() {
    let ord = OrdHarness::new("git-agent-finalizes");
    ok(ord_command(&ord, &["init"]));

    let out = idle_agent_command(&ord, "7").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    let end = idx.ops().last().unwrap();
    assert_eq!(end.op_type, op_type::RUN_END);
    assert_eq!(end.signer, start.signer);
    assert_eq!(end.run, start.run);
    assert!(
        idx.ops().iter().any(|op| {
            op.op_type == op_type::SNAPSHOT
                && op.position > start.position
                && op.position < end.position
                && op.signer == start.signer
                && op.run == start.run
        }),
        "end snapshot should be recorded under the agent key"
    );
    assert!(
        idx.ops().iter().all(|op| op.op_type != op_type::RUN_CLOSED),
        "run should end under the agent key, not close as dead"
    );
}

#[test]
#[ignore]
fn agent_git_commit_child_helper() {
    let work = std::env::var_os("ORD_AGENT_CHILD_WORK").unwrap();
    let work = std::path::Path::new(&work);
    fs::write(work.join("agent-committed.txt"), b"committed\n").unwrap();
    for args in [
        &["add", "agent-committed.txt"][..],
        &["commit", "-q", "-m", "agent commit"][..],
    ] {
        let out = Command::new("git")
            .current_dir(work)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
}

#[test]
fn colocated_agent_git_commits_are_imported_as_the_agent_key() {
    let ord = OrdHarness::new("git-agent-import-warning");
    ok(ord_command(&ord, &["init"]));

    let out = agent_command_for_helper(&ord, "git_commands::agent_git_commit_child_helper", "0")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    assert!(
        idx.ops().iter().any(|op| {
            op.op_type == op_type::RUN_END
                && op.position > start.position
                && op.signer == start.signer
                && op.run == start.run
        }),
        "the agent run should end under the agent key"
    );
    let imports: Vec<_> = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::GIT_IMPORT && op.position > start.position)
        .collect();
    assert!(
        !imports.is_empty(),
        "a Git commit made during the agent run must be imported before the run ends"
    );
    assert!(
        imports
            .iter()
            .all(|op| op.signer == start.signer && op.run == start.run),
        "imports inside the run must be signed by its agent key: {imports:?}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Git import is unavailable"),
        "real import must not warn that it was skipped: {stderr}"
    );
}

#[test]
#[ignore]
fn agent_child_helper() {
    let work = std::env::var_os("ORD_AGENT_CHILD_WORK").unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&work)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    fs::write(std::path::Path::new(&work).join("agent-one.txt"), b"one\n").unwrap();
    git(&["add", "agent-one.txt"]);
    git(&["commit", "-q", "-m", "agent one"]);
    let sync = Command::new(binary())
        .current_dir(&work)
        .args(["git", "sync"])
        .output()
        .unwrap();
    assert!(sync.status.success(), "{sync:?}");
    fs::write(std::path::Path::new(&work).join("agent-two.txt"), b"two\n").unwrap();
    git(&["add", "agent-two.txt"]);
    git(&["commit", "-q", "-m", "agent two"]);
}

#[test]
fn agent_imports_git_work_inside_and_at_end_as_the_agent_key() {
    let ord = OrdHarness::new("git-agent-import");
    ok(ord_command(&ord, &["init"]));
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "git import", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper.into());
    args.push(OsString::from("git_commands::agent_child_helper"));
    args.extend(["--exact", "--ignored", "--nocapture"].map(OsString::from));
    let mut command = ord.command(args);
    isolate_git(&mut command, &ord);
    command.env("ORD_AGENT_CHILD_WORK", ord.work());
    let out = command.output().unwrap();
    assert!(out.status.success(), "{out:?}");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    let imports: Vec<_> = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::GIT_IMPORT && op.position > start.position)
        .collect();
    assert!(imports.len() >= 2, "{imports:?}");
    assert!(
        imports
            .iter()
            .all(|op| op.signer == start.signer && op.run == start.run),
        "{imports:?}"
    );
    assert_eq!(git_ok(&ord, &["show", "HEAD:agent-two.txt"]), b"two\n");
}

#[test]
fn status_rejects_leading_hyphen_symbolic_head_in_reftable_repo() {
    let version_out = Command::new("git").arg("version").output().unwrap();
    assert!(version_out.status.success(), "{version_out:?}");
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    let version = version_text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let major = parts.next().unwrap().parse::<u32>().unwrap();
    let minor = parts.next().unwrap().parse::<u32>().unwrap();
    if (major, minor) < (2, 45) {
        eprintln!("skipping reftable status test: installed git is older than 2.45");
        return;
    }

    let ord = OrdHarness::new("git-status-reftable-leading-hyphen");
    git_ok(
        &ord,
        &[
            "init",
            "--quiet",
            "--template=",
            "--ref-format=reftable",
            "-b",
            "main",
        ],
    );
    git_ok(&ord, &["config", "--local", "core.autocrlf", "false"]);
    git_ok(&ord, &["commit", "--allow-empty", "-q", "-m", "initial"]);
    ok(ord_command(&ord, &["init"]));

    let reftable_dir = ord.work().join(".git").join("reftable");
    let old_target = b"refs/heads/main";
    let new_target = b"--sort=bad/keys";
    assert_eq!(old_target.len(), new_target.len());
    let mut patched = false;
    for entry in fs::read_dir(&reftable_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("ref") {
            continue;
        }
        let mut data = fs::read(&path).unwrap();
        if let Some(pos) = data.windows(old_target.len()).position(|w| w == old_target) {
            data[pos..pos + old_target.len()].copy_from_slice(new_target);
            fs::write(&path, &data).unwrap();
            patched = true;
            break;
        }
    }
    assert!(patched, "failed to locate refs/heads/main in reftable");

    let out = run_ord(&ord, &["status"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid Git HEAD ref name"), "{stderr}");
    assert!(!stderr.contains("unknown field name"), "{stderr}");
}

fn git_supports_reftable() -> bool {
    let version_out = Command::new("git").arg("version").output().unwrap();
    assert!(version_out.status.success(), "{version_out:?}");
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    let version = version_text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let major = parts.next().unwrap().parse::<u32>().unwrap();
    let minor = parts.next().unwrap().parse::<u32>().unwrap();
    (major, minor) >= (2, 45)
}

fn init_colocated_with_backend(sor: &OrdHarness, ref_format: &str) {
    git_ok(
        sor,
        &[
            "init",
            "--quiet",
            "--template=",
            &format!("--ref-format={ref_format}"),
            "-b",
            "main",
        ],
    );
    git_ok(sor, &["config", "--local", "core.autocrlf", "false"]);
    fs::write(sor.work().join("note.txt"), b"one\n").unwrap();
    git_ok(sor, &["add", "note.txt"]);
    git_ok(sor, &["commit", "-q", "-m", "one"]);
    ok(ord_command(sor, &["init"]));
    ok(ord_command(sor, &["git", "sync"]));
}

fn current_working_copy_parents(sor: &OrdHarness) -> Vec<pqvcs_kernel::hash::ObjectId> {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let wc = pqvcs_kernel::history::Change::decode(&repo.store().get(&view.working_copy).unwrap())
        .unwrap();
    wc.parents
}

fn assert_orphan_branch_flow(name: &str, ref_format: &str) {
    let sor = OrdHarness::new(name);
    init_colocated_with_backend(&sor, ref_format);
    let main_before = git_ok(&sor, &["rev-parse", "refs/heads/main"]);

    git_ok(&sor, &["switch", "--orphan", "fresh"]);
    let status_out = ok(ord_command(&sor, &["status"]));
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("  branch: fresh (unborn)\n"),
        "expected unborn fresh branch in status:\n{status_text}"
    );
    assert!(
        status_text.contains("  HEAD: none\n"),
        "expected HEAD: none for unborn branch:\n{status_text}"
    );
    assert_eq!(
        git_ok(&sor, &["symbolic-ref", "HEAD"]),
        b"refs/heads/fresh\n"
    );
    assert!(
        current_working_copy_parents(&sor).is_empty(),
        "working copy parents should be empty on unborn branch"
    );

    fs::write(sor.work().join("fresh.txt"), b"hello fresh\n").unwrap();
    ok(ord_command(&sor, &["save", "-m", "first on fresh"]));

    assert_eq!(
        git_ok(&sor, &["symbolic-ref", "HEAD"]),
        b"refs/heads/fresh\n"
    );
    let fresh_commit = git_ok(&sor, &["rev-parse", "refs/heads/fresh"]);
    let head_commit = git_ok(&sor, &["rev-parse", "HEAD"]);
    assert_eq!(head_commit, fresh_commit);
    assert_ne!(fresh_commit, main_before);
    assert_eq!(git_ok(&sor, &["rev-parse", "refs/heads/main"]), main_before);
    ok(ord_command(&sor, &["verify"]));
}

fn assert_unmanaged_symbolic_head_flow(name: &str, ref_format: &str) {
    let sor = OrdHarness::new(name);
    init_colocated_with_backend(&sor, ref_format);
    let main_commit = git_ok(&sor, &["rev-parse", "refs/heads/main"]);

    // Create a commit on an unmanaged remote-tracking ref without advancing main.
    git_ok(&sor, &["checkout", "--detach", "-q", "refs/heads/main"]);
    fs::write(sor.work().join("feature.txt"), b"from feature\n").unwrap();
    git_ok(&sor, &["add", "feature.txt"]);
    git_ok(&sor, &["commit", "-q", "-m", "feature commit"]);
    let feature_commit = git_ok(&sor, &["rev-parse", "HEAD"]);
    let feature_hex = String::from_utf8_lossy(&feature_commit).trim().to_owned();
    git_ok(
        &sor,
        &["update-ref", "refs/remotes/origin/feature", &feature_hex],
    );
    git_ok(
        &sor,
        &["symbolic-ref", "HEAD", "refs/remotes/origin/feature"],
    );

    ok(ord_command(&sor, &["git", "sync"]));

    assert_eq!(
        git_ok(&sor, &["symbolic-ref", "HEAD"]),
        b"refs/remotes/origin/feature\n"
    );
    assert_eq!(git_ok(&sor, &["rev-parse", "refs/heads/main"]), main_commit);
    {
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let mapping = pqvcs_cli::git::mapping::load(&repo, &idx).unwrap();
        let mapped_rev = mapping
            .revision_for_git(&git_id(&feature_commit))
            .expect("unmanaged HEAD commit must be imported into mapping")
            .clone();
        assert_eq!(current_working_copy_parents(&sor), vec![mapped_rev]);
    }

    let ops_after_sync = op_count(&sor);
    let status_out = ok(ord_command(&sor, &["status"]));
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("  branch: refs/remotes/origin/feature\n"),
        "expected unmanaged ref name in status:\n{status_text}"
    );
    assert!(
        status_text.contains(&format!("  HEAD: {}\n", &feature_hex[..12])),
        "expected resolved HEAD commit in status:\n{status_text}"
    );
    assert_eq!(
        git_ok(&sor, &["symbolic-ref", "HEAD"]),
        b"refs/remotes/origin/feature\n"
    );
    assert_eq!(
        op_count(&sor),
        ops_after_sync,
        "repeated status on unchanged unmanaged symbolic HEAD should not record extra ops"
    );

    // Move the unmanaged ref in Git to a new commit and verify subsequent sync imports it.
    fs::write(sor.work().join("feature.txt"), b"from feature v2\n").unwrap();
    git_ok(&sor, &["add", "feature.txt"]);
    git_ok(&sor, &["commit", "-q", "-m", "feature commit 2"]);
    let feature_commit_2 = git_ok(&sor, &["rev-parse", "HEAD"]);
    assert_eq!(
        git_ok(&sor, &["rev-parse", "refs/remotes/origin/feature"]),
        feature_commit_2
    );

    ok(ord_command(&sor, &["git", "sync"]));
    assert_eq!(
        git_ok(&sor, &["symbolic-ref", "HEAD"]),
        b"refs/remotes/origin/feature\n"
    );
    {
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let mapping = pqvcs_cli::git::mapping::load(&repo, &idx).unwrap();
        let mapped_rev_2 = mapping
            .revision_for_git(&git_id(&feature_commit_2))
            .expect("updated unmanaged HEAD commit must be imported into mapping")
            .clone();
        assert_eq!(current_working_copy_parents(&sor), vec![mapped_rev_2]);
    }

    // Saving in Ordinality while on an unmanaged symbolic HEAD must detach HEAD
    // at the new exported commit without modifying refs/remotes/origin/feature.
    fs::write(sor.work().join("feature.txt"), b"saved via ord\n").unwrap();
    ok(ord_command(&sor, &["save", "-m", "save from unmanaged"]));

    let mut sym = Command::new("git");
    sym.current_dir(sor.work())
        .args(["symbolic-ref", "-q", "HEAD"]);
    isolate_git(&mut sym, &sor);
    let sym_out = sym.output().unwrap();
    assert!(
        !sym_out.status.success(),
        "HEAD must be detached after ord save from unmanaged symbolic HEAD"
    );
    let detached_head = git_ok(&sor, &["rev-parse", "HEAD"]);
    assert_ne!(detached_head, feature_commit_2);
    assert_eq!(
        git_ok(&sor, &["rev-parse", "refs/remotes/origin/feature"]),
        feature_commit_2,
        "unmanaged ref must never be modified by ord export"
    );
    ok(ord_command(&sor, &["verify"]));
}

#[test]
fn orphan_branch_status_and_save_preserves_head_in_files_repo() {
    assert_orphan_branch_flow("git-orphan-files", "files");
}

#[test]
fn orphan_branch_status_and_save_preserves_head_in_reftable_repo() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable orphan branch test: installed git is older than 2.45");
        return;
    }
    assert_orphan_branch_flow("git-orphan-reftable", "reftable");
}

#[test]
fn unmanaged_symbolic_head_sync_and_save_in_files_repo() {
    assert_unmanaged_symbolic_head_flow("git-unmanaged-head-files", "files");
}

#[test]
fn unmanaged_symbolic_head_sync_and_save_in_reftable_repo() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable unmanaged HEAD test: installed git is older than 2.45");
        return;
    }
    assert_unmanaged_symbolic_head_flow("git-unmanaged-head-reftable", "reftable");
}
