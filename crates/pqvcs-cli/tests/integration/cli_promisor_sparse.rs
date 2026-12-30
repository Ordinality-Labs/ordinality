//! End-to-end integration tests for promisor-aware tree comparison and
//! target-tree sparse-checkout matching across `ord switch`, `ord pull`,
//! `ord status`, `ord diff`, and `ord save`.

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli_test_support::git::{
    disable_git_maintenance_at, git_executable, ok_ord_in_process, run_ord_in_process,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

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

#[test]
fn promisor_switch_keeps_working_copy_clean_and_skips_new_out_of_cone_fetches() {
    let ord = OrdHarness::shared("promisor-switch-clean");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = scratch.join("upstream-switch.git");
    let seed = scratch.join("seed-switch");
    let dest = scratch.join("cloned-switch");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    run_git(
        &bare,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&bare);
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    run_git(&seed, &["init", "--quiet", "--template=", "-b", "main"]);
    disable_git_maintenance_at(&seed);
    run_git(&seed, &["config", "core.autocrlf", "false"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);

    fs::write(seed.join("README.md"), b"root\n").unwrap();
    fs::create_dir_all(seed.join("dir-a")).unwrap();
    fs::write(seed.join("dir-a/a.txt"), b"alpha-main\n").unwrap();
    fs::create_dir_all(seed.join("dir-b")).unwrap();
    fs::write(seed.join("dir-b/b.txt"), b"beta-main\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "main initial"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);

    // feature-a adds a new in-cone file and a brand-new out-of-cone file.
    run_git(&seed, &["checkout", "-q", "-b", "feature-a"]);
    fs::write(seed.join("dir-a/fa.txt"), b"alpha-feature-a\n").unwrap();
    fs::write(seed.join("dir-b/new-out-a.txt"), b"out-of-cone-a\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "feature-a commit"]);
    let out_a_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-b/new-out-a.txt"])
        .trim()
        .to_owned();
    run_git(&seed, &["push", "-q", "origin", "feature-a"]);

    // feature-b modifies an in-cone file and adds another new out-of-cone file.
    run_git(&seed, &["checkout", "-q", "-b", "feature-b", "main"]);
    fs::write(seed.join("dir-a/a.txt"), b"alpha-feature-b\n").unwrap();
    fs::write(seed.join("dir-b/new-out-b.txt"), b"out-of-cone-b\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "feature-b commit"]);
    let out_b_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-b/new-out-b.txt"])
        .trim()
        .to_owned();
    run_git(&seed, &["push", "-q", "origin", "feature-b"]);

    let remote_url = format!("file://{}", bare.display());
    ok_ord_in_process(
        &ord,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    let dest_str = dest.to_str().unwrap();

    ok_ord_in_process(&ord, &["-C", dest_str, "git", "sparse", "set", "dir-a"]);
    run_git(&dest, &["branch", "feature-a", "origin/feature-a"]);
    run_git(&dest, &["branch", "feature-b", "origin/feature-b"]);
    ok_ord_in_process(&ord, &["-C", dest_str, "git", "sync"]);

    let fa_rev_before = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "log", "-r", "feature-a", "--json"],
    ));
    let fb_rev_before = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "log", "-r", "feature-b", "--json"],
    ));

    // Switch to feature-a: hydrates in-cone files, skips new out-of-cone blob.
    ok_ord_in_process(&ord, &["-C", dest_str, "switch", "feature-a"]);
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
    let status_json = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "status", "--json"],
    ));
    assert!(
        status_json.contains("\"changes\":[]"),
        "expected clean status after switch, got: {status_json}"
    );
    assert_eq!(
        stdout(&ok_ord_in_process(
            &ord,
            &["-C", dest_str, "diff", "--name-only"]
        ))
        .trim(),
        ""
    );
    assert_eq!(
        stdout(&ok_ord_in_process(
            &ord,
            &["-C", dest_str, "diff", "--name-status"]
        ))
        .trim(),
        ""
    );
    let save_noop = run_ord_in_process(&ord, &["-C", dest_str, "save", "-m", "noop"]);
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
    // without any network fetches (Requirement 6).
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
    let status_fallback = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "status", "--json"],
    ));
    assert!(
        status_fallback.contains("\"changes\":[]"),
        "expected clean status via local fallback without cache, got: {status_fallback}"
    );
    assert_eq!(
        stdout(&ok_ord_in_process(
            &ord,
            &["-C", dest_str, "diff", "--name-only"]
        ))
        .trim(),
        ""
    );
    let save_fallback = run_ord_in_process(&ord, &["-C", dest_str, "save", "-m", "noop2"]);
    assert!(!save_fallback.status.success());

    // Restore remote URL and immediately switch to feature-b without --carry or --discard.
    run_git(&dest, &["remote", "set-url", "origin", &remote_url]);
    ok_ord_in_process(&ord, &["-C", dest_str, "switch", "feature-b"]);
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
        stdout(&ok_ord_in_process(
            &ord,
            &["-C", dest_str, "diff", "--name-only"]
        ))
        .trim(),
        "dir-a/a.txt"
    );
    let save_one = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "save", "-m", "edit one hydrated file"],
    ));
    assert!(
        save_one.contains("0 added, 1 modified, 0 deleted"),
        "expected only 1 modified file in save output, got: {save_one}"
    );

    // Existing commit ObjectIds and mappings remain identical before and after hydration.
    let fa_rev_after = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "log", "-r", "feature-a", "--json"],
    ));
    assert_eq!(fa_rev_before, fa_rev_after);
    let fb_parent_after = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "log", "-r", "feature-b-", "--json"],
    ));
    let extract_first_rev = |json: &str| -> String {
        let marker = "\"revision\":\"";
        let start = json.find(marker).expect("revision field") + marker.len();
        let end = json[start..].find('"').expect("closing quote");
        json[start..start + end].to_owned()
    };
    assert_eq!(
        extract_first_rev(&fb_rev_before),
        extract_first_rev(&fb_parent_after)
    );
}

#[test]
fn promisor_fast_forward_pull_respects_cone_and_non_cone_sparse_rules() {
    let ord = OrdHarness::shared("promisor-pull-sparse");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = scratch.join("upstream-pull.git");
    let seed = scratch.join("seed-pull");
    let dest = scratch.join("cloned-pull");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    run_git(
        &bare,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&bare);
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    run_git(&seed, &["init", "--quiet", "--template=", "-b", "main"]);
    disable_git_maintenance_at(&seed);
    run_git(&seed, &["config", "core.autocrlf", "false"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);

    fs::write(seed.join("README.md"), b"root\n").unwrap();
    fs::create_dir_all(seed.join("dir-a")).unwrap();
    fs::write(seed.join("dir-a/a.txt"), b"alpha-1\n").unwrap();
    fs::create_dir_all(seed.join("dir-b")).unwrap();
    fs::write(seed.join("dir-b/b.txt"), b"beta-1\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "initial"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);

    let remote_url = format!("file://{}", bare.display());
    ok_ord_in_process(
        &ord,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    let dest_str = dest.to_str().unwrap();
    ok_ord_in_process(&ord, &["-C", dest_str, "git", "sparse", "set", "dir-a"]);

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
    ok_ord_in_process(&ord, &["-C", dest_str, "pull"]);
    assert!(dest.join("dir-a/in-cone-2.txt").is_file());
    assert!(!dest.join("dir-b/out-cone-2.txt").exists());
    assert!(
        git_blob_missing(&dest, "HEAD", &out_cone_oid),
        "new out-of-cone blob {out_cone_oid} must remain unfetched after pull"
    );
    let status_json = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "status", "--json"],
    ));
    assert!(
        status_json.contains("\"changes\":[]"),
        "expected clean status after fast-forward pull, got: {status_json}"
    );
    let save_noop = run_ord_in_process(&ord, &["-C", dest_str, "save", "-m", "noop"]);
    assert!(!save_noop.status.success());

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
    ok_ord_in_process(&ord, &["-C", dest_str, "git", "sync"]);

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

    ok_ord_in_process(&ord, &["-C", dest_str, "pull"]);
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
    let status_nc = stdout(&ok_ord_in_process(
        &ord,
        &["-C", dest_str, "status", "--json"],
    ));
    assert!(
        status_nc.contains("\"changes\":[]"),
        "expected clean status after non-cone pull, got: {status_nc}"
    );
}
