//! Multi-workspace mutation integration tests verifying that daily mutation
//! commands isolate the active secondary workspace, preserve all registered
//! workspaces, remap cross-workspace rewrites, and avoid direct
//! `View.working_copy` field access.

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::{
    colocated_repo, git_ok, ok_ord_in_process, ok_ord_in_process_in,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn current_view(ord: &OrdHarness) -> pqvcs_kernel::history::View {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    pqvcs_kernel::history::View::decode(&repo.store().get(view_id).unwrap()).unwrap()
}

fn assert_secondary_workspaces_present(view: &pqvcs_kernel::history::View, expected: &[&[u8]]) {
    let names: Vec<&[u8]> = view
        .workspaces()
        .iter()
        .map(|(n, _)| n.as_slice())
        .collect();
    assert_eq!(
        names, expected,
        "secondary workspace registrations changed unexpectedly"
    );
}

#[test]
fn secondary_workspace_reshape_and_duplicate_preserve_workspaces_and_isolate_default() {
    let ord = OrdHarness::shared("ws-reshape-all");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    let ws_observer = ord.work().parent().unwrap().join("ws-observer");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    );

    // Give default its own unique uncommitted file and snapshot via status.
    fs::write(ord.work().join("default_only.txt"), b"default data\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);
    let default_rev_before = current_view(&ord).default_working_copy().clone();
    let observer_rev_before = current_view(&ord).workspace(b"observer").unwrap().clone();

    // Create changes in worker across two files.
    fs::write(ws_worker.join("a.txt"), b"alpha\n").unwrap();
    fs::write(ws_worker.join("b.txt"), b"beta\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["status"]);

    // 1. describe in worker.
    ok_ord_in_process_in(&ord, &ws_worker, &["describe", "-m", "worker changes"]);
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));
    assert_eq!(
        fs::read_to_string(ord.work().join("default_only.txt")).unwrap(),
        "default data\n"
    );

    // 2. split in worker.
    ok_ord_in_process_in(&ord, &ws_worker, &["split", "-m", "first half", "a.txt"]);
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));
    assert!(ws_worker.join("a.txt").exists());
    assert!(ws_worker.join("b.txt").exists());

    // 3. squash in worker (squash @ into @-).
    ok_ord_in_process_in(&ord, &ws_worker, &["squash", "-m", "squashed"]);
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));

    // 4. duplicate in worker (duplicate @-).
    let dup_out = ok_ord_in_process_in(&ord, &ws_worker, &["duplicate", "@-"]);
    assert!(
        stdout(&dup_out).contains("duplicated"),
        "{}",
        stdout(&dup_out)
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));

    // 5. abandon in worker (abandon @).
    let worker_before_abandon = v.workspace(b"worker").unwrap().clone();
    ok_ord_in_process_in(&ord, &ws_worker, &["abandon"]);
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));
    assert_ne!(v.workspace(b"worker"), Some(&worker_before_abandon));
    assert_eq!(
        fs::read_to_string(ord.work().join("default_only.txt")).unwrap(),
        "default data\n"
    );
}

#[test]
fn secondary_workspace_shelve_stash_and_apply_isolate_default() {
    let ord = OrdHarness::shared("ws-shelve-stash-apply");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("shared.txt"), b"line1\nline2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    let ws_observer = ord.work().parent().unwrap().join("ws-observer");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    );

    // Dirty default working copy so any wrong-workspace checkout or predecessor shows up.
    fs::write(ord.work().join("default_dirty.txt"), b"stay untouched\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);
    let default_rev_before = current_view(&ord).default_working_copy().clone();

    // 1. shelve push & pop in worker.
    fs::write(ws_worker.join("worker_file.txt"), b"shelved\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["shelve", "push", "s1"]);
    assert!(!ws_worker.join("worker_file.txt").exists());
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("default_dirty.txt")).unwrap(),
        "stay untouched\n"
    );

    ok_ord_in_process_in(&ord, &ws_worker, &["shelve", "pop", "s1"]);
    assert_eq!(
        fs::read_to_string(ws_worker.join("worker_file.txt")).unwrap(),
        "shelved\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);

    // 2. stash push & pop in worker.
    ok_ord_in_process_in(&ord, &ws_worker, &["stash", "push", "-m", "wip"]);
    assert!(!ws_worker.join("worker_file.txt").exists());
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("default_dirty.txt")).unwrap(),
        "stay untouched\n"
    );

    ok_ord_in_process_in(&ord, &ws_worker, &["stash", "pop"]);
    assert_eq!(
        fs::read_to_string(ws_worker.join("worker_file.txt")).unwrap(),
        "shelved\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);

    // 3. apply (both plain and --save) in worker.
    let patch_path = ord.work().parent().unwrap().join("worker.patch");
    fs::write(
        &patch_path,
        "--- a/shared.txt\n+++ b/shared.txt\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-patched\n",
    )
    .unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["apply", patch_path.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(ws_worker.join("shared.txt")).unwrap(),
        "line1\nline2-patched\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\nline2\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);

    let patch2_path = ord.work().parent().unwrap().join("worker2.patch");
    fs::write(
        &patch2_path,
        "--- a/shared.txt\n+++ b/shared.txt\n@@ -1,2 +1,2 @@\n line1\n-line2-patched\n+line2-saved\n",
    )
    .unwrap();
    ok_ord_in_process_in(
        &ord,
        &ws_worker,
        &[
            "apply",
            "--save",
            "-m",
            "applied",
            patch2_path.to_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read_to_string(ws_worker.join("shared.txt")).unwrap(),
        "line1\nline2-saved\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\nline2\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
}

#[test]
fn secondary_workspace_merge_and_resolve_isolate_default() {
    let ord = OrdHarness::shared("ws-merge-resolve");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);
    ok_ord_in_process(&ord, &["branch", "create", "side"]);

    // Commit on side branch in default, then switch back to main.
    ok_ord_in_process(&ord, &["switch", "side"]);
    fs::write(ord.work().join("shared.txt"), b"side version\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "side commit"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    let ws_observer = ord.work().parent().unwrap().join("ws-observer");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    );

    // Snapshot default's untouched state.
    let default_rev_before = current_view(&ord).default_working_copy().clone();

    // Make a conflicting commit in worker.
    fs::write(ws_worker.join("shared.txt"), b"worker version\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "worker commit"]);

    // 1. merge side in worker -> conflict only in worker.
    ok_ord_in_process_in(&ord, &ws_worker, &["merge", "side", "-m", "merge side"]);
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "base\n"
    );

    // 2. resolve --take ours in worker -> resolves only worker.
    ok_ord_in_process_in(
        &ord,
        &ws_worker,
        &["resolve", "--take", "ours", "shared.txt"],
    );
    assert_eq!(
        fs::read_to_string(ws_worker.join("shared.txt")).unwrap(),
        "worker version\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "base\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
}

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        stdout(&out),
        stderr(&out)
    );
}

#[test]
fn secondary_workspace_pull_isolates_default_and_checks_worker_dirty_state() {
    let ord = colocated_repo("ws-pull-isolated");
    let root = ord.work().parent().unwrap().to_path_buf();
    let remote = root.join("remote.git");
    git_in(
        &root,
        &["init", "--bare", "-b", "main", remote.to_str().unwrap()],
    );

    fs::write(ord.work().join("README.md"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);
    git_ok(&ord, &["remote", "add", "origin", remote.to_str().unwrap()]);
    git_ok(&ord, &["push", "-u", "origin", "main"]);

    let ws_worker = root.join("ws-worker");
    let ws_observer = root.join("ws-observer");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    );

    // Attach worker to its own branch `feature` tracking `origin/feature`.
    ok_ord_in_process_in(&ord, &ws_worker, &["switch", "-c", "feature"]);
    git_in(&ws_worker, &["push", "-u", "origin", "feature"]);

    // Push a new upstream commit on `feature` from a separate clone.
    let other = root.join("other-clone");
    git_in(
        &root,
        &[
            "clone",
            "-b",
            "feature",
            remote.to_str().unwrap(),
            other.to_str().unwrap(),
        ],
    );
    git_in(&other, &["config", "user.name", "Upstream"]);
    git_in(&other, &["config", "user.email", "up@example.test"]);
    fs::write(other.join("README.md"), b"v2-upstream\n").unwrap();
    git_in(&other, &["add", "README.md"]);
    git_in(&other, &["commit", "-m", "upstream v2"]);
    git_in(&other, &["push", "origin", "feature"]);

    // Make default dirty! If `ord pull` in worker wrongly checked `view.working_copy`,
    // it would refuse to pull due to default's unsaved changes.
    fs::write(ord.work().join("default_dirty.txt"), b"uncommitted\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);
    let default_rev_before = current_view(&ord).default_working_copy().clone();

    ok_ord_in_process_in(&ord, &ws_worker, &["pull"]);
    assert_eq!(
        fs::read_to_string(ws_worker.join("README.md")).unwrap(),
        "v2-upstream\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("README.md")).unwrap(),
        "v1\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("default_dirty.txt")).unwrap(),
        "uncommitted\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
}

#[test]
fn cross_workspace_abandon_and_squash_remap_secondary_workspace() {
    let ord = OrdHarness::shared("ws-cross-remap");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );

    // Worker edits and snapshots a revision W1.
    fs::write(ws_worker.join("w1.txt"), b"from worker\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["status"]);
    let worker_rev_w1 = current_view(&ord).workspace(b"worker").unwrap().clone();

    // From default, abandon worker's current revision W1.
    ok_ord_in_process(&ord, &["abandon", &worker_rev_w1.render()]);
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"worker"]);
    let worker_after_abandon = v.workspace(b"worker").unwrap().clone();
    assert_ne!(
        worker_after_abandon, worker_rev_w1,
        "abandoning another workspace's revision must remap that workspace"
    );

    // Sync worker's stale wc-rev, create a commit + dirty working copy, then squash from default.
    ok_ord_in_process_in(&ord, &ws_worker, &["workspace", "update-stale"]);
    fs::write(ws_worker.join("p.txt"), b"parent\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "worker parent"]);
    let parent_rev = {
        let v = current_view(&ord);
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc = pqvcs_kernel::history::Change::decode(
            &repo.store().get(v.workspace(b"worker").unwrap()).unwrap(),
        )
        .unwrap();
        wc.parents[0].clone()
    };
    fs::write(ws_worker.join("s.txt"), b"source\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["status"]);
    let worker_source_rev = current_view(&ord).workspace(b"worker").unwrap().clone();

    // From default, squash worker's working-copy revision into its parent.
    ok_ord_in_process(
        &ord,
        &[
            "squash",
            "--from",
            &worker_source_rev.render(),
            "--into",
            &parent_rev.render(),
            "-m",
            "squashed from default",
        ],
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"worker"]);
    let worker_after_squash = v.workspace(b"worker").unwrap().clone();
    assert_ne!(
        worker_after_squash, worker_source_rev,
        "squashing another workspace's dropped source revision must remap that workspace"
    );
}

#[test]
fn mutation_commands_do_not_access_view_working_copy_field_directly() {
    // Non-View structs (e.g. StatusOutput, WorkingCopySnapshot, LazyRevsetStream,
    // LogDecorations, FormatInput, TemplateState) legitimately expose a
    // `.working_copy` field.
    const NON_VIEW_RECEIVERS: &[&str] = &[
        "status",
        "snapshot",
        "stream",
        "self",
        "decorations",
        "input",
        "state",
    ];
    const CLI_SRC_DIRS: &[&str] = &[
        "pqvcs-cli-mutate/src",
        "pqvcs-cli-git/src",
        "pqvcs-cli-inspect/src",
        "pqvcs-cli-agent/src",
        "pqvcs-cli-engine/src",
        "pqvcs-cli/src",
    ];

    fn visit(dir: &Path, hits: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, hits);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = fs::read_to_string(&path).unwrap();
                for (i, line) in text.lines().enumerate() {
                    if line.trim_start().starts_with("//") {
                        continue;
                    }
                    let has_view_field_access =
                        line.match_indices(".working_copy").any(|(idx, _)| {
                            let rest = line
                                .get(idx..)
                                .and_then(|s| s.strip_prefix(".working_copy"))
                                .unwrap_or("");
                            let is_field = !rest
                                .chars()
                                .next()
                                .is_some_and(|c| c == '(' || c == '_' || c.is_ascii_alphanumeric());
                            if !is_field {
                                return false;
                            }
                            let receiver = line[..idx]
                                .rsplit(|c: char| !(c == '_' || c.is_ascii_alphanumeric()))
                                .next()
                                .unwrap_or("");
                            !NON_VIEW_RECEIVERS.contains(&receiver)
                        });
                    if has_view_field_access {
                        hits.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
                    }
                }
            }
        }
    }
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut hits = Vec::new();
    for rel in CLI_SRC_DIRS {
        let dir = crates_dir.join(rel);
        assert!(dir.is_dir(), "expected CLI src directory {}", dir.display());
        visit(&dir, &mut hits);
    }
    assert!(
        hits.is_empty(),
        "direct `.working_copy` access in CLI crate src/ trees (use repo.workspace_working_copy(&view), view.all_working_copies(), or view.default_working_copy()):\n{}",
        hits.join("\n")
    );
}
