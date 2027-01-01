//! End-to-end integration tests for promisor-aware tree comparison and
//! target-tree sparse-checkout matching across `ord switch`, `ord pull`,
//! `ord status`, `ord diff`, and `ord save`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::in_process_runner::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::git::{git_executable, promisor_sparse_remote};
use pqvcs_cli_test_support::{stderr, stdout};

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new(git_executable())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_stdout(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(git_executable())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git_blob_missing(repo_dir: &Path, rev: &str, blob_oid: &str) -> bool {
    let out = git_stdout(repo_dir, &["rev-list", "--objects", "--missing=print", rev]);
    out.lines()
        .any(|line| line.starts_with('?') && line.contains(blob_oid))
}

fn extract_first_rev(json: &str) -> String {
    let marker = "\"revision\":\"";
    let start = json.find(marker).expect("revision field") + marker.len();
    let end = json[start..].find('"').expect("closing quote");
    json[start..start + end].to_owned()
}

#[test]
fn promisor_switch_hydrates_in_cone_and_falls_back_offline() {
    let (ord, _bare, seed) = promisor_sparse_remote("promisor-switch-offline");
    let dest = ord.work();
    let out_a_oid = git_stdout(&seed, &["rev-parse", "feature-a:dir-b/new-out-a.txt"])
        .trim()
        .to_owned();

    let fa_rev_before = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "feature-a", "--json"],
    ));

    // Switch to feature-a: hydrates in-cone files, skips new out-of-cone blob.
    ok_ord_in_process(&ord, &["switch", "feature-a"]);
    assert!(dest.join("dir-a/fa.txt").is_file());
    assert!(!dest.join("dir-b/new-out-a.txt").exists());
    assert!(
        dest.join(".ord/git/promisor-hydration").is_file(),
        "expected persisted promisor-hydration cache"
    );
    assert!(
        git_blob_missing(&dest, "feature-a", &out_a_oid),
        "new out-of-cone blob {out_a_oid} must not have been fetched from promisor remote"
    );

    // Status, diff --name-only, diff --name-status, and save must all see a clean WC.
    let status_json = stdout(&ok_ord_in_process(&ord, &["status", "--json"]));
    assert!(
        status_json.contains("\"changes\":[]"),
        "expected clean status after switch, got: {status_json}"
    );
    assert_eq!(
        stdout(&ok_ord_in_process(&ord, &["diff", "--name-only"])).trim(),
        ""
    );
    assert_eq!(
        stdout(&ok_ord_in_process(&ord, &["diff", "--name-status"])).trim(),
        ""
    );
    let save_noop = run_ord_in_process(&ord, &["save", "-m", "noop"]);
    assert!(
        !save_noop.status.success(),
        "save on unedited hydrated WC must return NothingToSave"
    );
    assert!(
        stderr(&save_noop)
            .to_ascii_lowercase()
            .contains("nothing to save"),
        "expected NothingToSave error, got: {}",
        stderr(&save_noop)
    );

    // Delete hydration cache AND break remote URL to verify local-only fallback
    // without any network fetches.
    fs::remove_file(dest.join(".ord/git/promisor-hydration")).unwrap();
    run_git(
        &dest,
        &[
            "remote",
            "set-url",
            "origin",
            "file:///nonexistent-offline-remote.git",
        ],
    );
    let status_fallback = stdout(&ok_ord_in_process(&ord, &["status", "--json"]));
    assert!(
        status_fallback.contains("\"changes\":[]"),
        "expected clean status via local fallback without cache, got: {status_fallback}"
    );
    assert_eq!(
        stdout(&ok_ord_in_process(&ord, &["diff", "--name-only"])).trim(),
        ""
    );
    let save_fallback = run_ord_in_process(&ord, &["save", "-m", "noop2"]);
    assert!(!save_fallback.status.success());

    // Existing commit ObjectIds and mappings remain identical before and after hydration.
    let fa_rev_after = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "feature-a", "--json"],
    ));
    assert_eq!(fa_rev_before, fa_rev_after);
}

#[test]
fn promisor_switch_between_branches_and_edit_save_keeps_revisions() {
    let (ord, _bare, seed) = promisor_sparse_remote("promisor-switch-edit-save");
    let dest = ord.work();
    let out_b_oid = git_stdout(&seed, &["rev-parse", "feature-b:dir-b/new-out-b.txt"])
        .trim()
        .to_owned();

    let fa_rev_before = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "feature-a", "--json"],
    ));
    let fb_rev_before = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "feature-b", "--json"],
    ));

    // Switch to feature-a and immediately switch to feature-b without --carry or --discard.
    ok_ord_in_process(&ord, &["switch", "feature-a"]);
    ok_ord_in_process(&ord, &["switch", "feature-b"]);
    assert_eq!(
        fs::read_to_string(dest.join("dir-a/a.txt")).unwrap(),
        "alpha-feature-b\n"
    );
    assert!(!dest.join("dir-b/new-out-b.txt").exists());
    assert!(
        git_blob_missing(&dest, "feature-b", &out_b_oid),
        "new out-of-cone blob {out_b_oid} must not have been fetched from promisor remote"
    );

    // Edit one hydrated file and verify status, diff, and save only report that file.
    fs::write(dest.join("dir-a/a.txt"), b"alpha-feature-b-edited\n").unwrap();
    assert_eq!(
        stdout(&ok_ord_in_process(&ord, &["diff", "--name-only"])).trim(),
        "dir-a/a.txt"
    );
    let save_one = stdout(&ok_ord_in_process(
        &ord,
        &["save", "-m", "edit one hydrated file"],
    ));
    assert!(
        save_one.contains("0 added, 1 modified, 0 deleted"),
        "expected only 1 modified file in save output, got: {save_one}"
    );

    // Existing commit ObjectIds and mappings remain identical before and after hydration.
    let fa_rev_after = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "feature-a", "--json"],
    ));
    assert_eq!(fa_rev_before, fa_rev_after);
    let fb_parent_after = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "feature-b-", "--json"],
    ));
    assert_eq!(
        extract_first_rev(&fb_rev_before),
        extract_first_rev(&fb_parent_after)
    );
}

#[test]
fn promisor_fast_forward_pull_respects_cone_sparse_rules() {
    let (ord, _bare, seed) = promisor_sparse_remote("promisor-pull-cone");
    let dest = ord.work();

    // Upstream commit adds both an in-cone file and a new out-of-cone file.
    fs::write(seed.join("dir-a/in-cone-2.txt"), b"in-cone-2\n").unwrap();
    fs::write(seed.join("dir-b/out-cone-2.txt"), b"out-cone-2\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "upstream cone update"]);
    let out_cone_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-b/out-cone-2.txt"])
        .trim()
        .to_owned();
    run_git(&seed, &["push", "-q", "origin", "main"]);

    // Fast-forward `ord pull` must hydrate in-cone only and keep WC clean.
    ok_ord_in_process(&ord, &["pull"]);
    assert!(dest.join("dir-a/in-cone-2.txt").is_file());
    assert!(!dest.join("dir-b/out-cone-2.txt").exists());
    assert!(
        git_blob_missing(&dest, "HEAD", &out_cone_oid),
        "new out-of-cone blob {out_cone_oid} must remain unfetched after pull"
    );
    let status_json = stdout(&ok_ord_in_process(&ord, &["status", "--json"]));
    assert!(
        status_json.contains("\"changes\":[]"),
        "expected clean status after fast-forward pull, got: {status_json}"
    );
    let save_noop = run_ord_in_process(&ord, &["save", "-m", "noop"]);
    assert!(!save_noop.status.success());
}

#[test]
fn promisor_fast_forward_pull_respects_non_cone_sparse_rules() {
    let (ord, _bare, seed) = promisor_sparse_remote("promisor-pull-non-cone");
    let dest = ord.work();

    // Switch to non-cone sparse checkout with an explicit negation inside dir-a.
    run_git(
        &dest,
        &[
            "sparse-checkout",
            "set",
            "--no-cone",
            "/*.md",
            "/dir-a/",
            "!/dir-a/excluded.txt",
        ],
    );
    ok_ord_in_process(&ord, &["git", "sync"]);

    fs::write(seed.join("dir-a/included-nc.txt"), b"included-nc\n").unwrap();
    fs::write(seed.join("dir-a/excluded.txt"), b"excluded-nc\n").unwrap();
    fs::write(seed.join("dir-b/out-nc.txt"), b"out-nc\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "upstream non-cone update"]);
    let excluded_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-a/excluded.txt"])
        .trim()
        .to_owned();
    let out_nc_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-b/out-nc.txt"])
        .trim()
        .to_owned();
    run_git(&seed, &["push", "-q", "origin", "main"]);

    ok_ord_in_process(&ord, &["pull"]);
    assert!(dest.join("dir-a/included-nc.txt").is_file());
    assert!(!dest.join("dir-a/excluded.txt").exists());
    assert!(!dest.join("dir-b/out-nc.txt").exists());
    assert!(
        git_blob_missing(&dest, "HEAD", &excluded_oid),
        "negated non-cone blob {excluded_oid} must not be fetched"
    );
    assert!(
        git_blob_missing(&dest, "HEAD", &out_nc_oid),
        "out-of-cone blob {out_nc_oid} must not be fetched"
    );
    let status_nc = stdout(&ok_ord_in_process(&ord, &["status", "--json"]));
    assert!(
        status_nc.contains("\"changes\":[]"),
        "expected clean status after non-cone pull, got: {status_nc}"
    );
}
