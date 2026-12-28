//! Integration tests for partial/sparse clone (`ord clone --filter --sparse
//! --single-branch`), `ord sparse {init, set, add, list, disable}`, and
//! partial-clone promisor guardrails.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use pqvcs_cli_test_support::git::{
    disable_git_maintenance_at, git_executable, ok_ord_in_process, ord_command, run_ord_in_process,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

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

static BARE_FIXTURE_REPO: OnceLock<(TestDir, PathBuf)> = OnceLock::new();

fn cached_bare_fixture_repo() -> &'static Path {
    &BARE_FIXTURE_REPO
        .get_or_init(|| {
            let root_dir = TestDir::new("sparse-partial-bare-fixture");
            let root = root_dir.path();
            let bare = root.join("upstream.git");
            let seed = root.join("seed");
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
            run_git(&seed, &["config", "user.name", "Test"]);
            run_git(&seed, &["config", "user.email", "test@example.com"]);

            fs::write(seed.join("README.md"), b"root readme\n").unwrap();
            fs::create_dir_all(seed.join("dir-a")).unwrap();
            fs::write(seed.join("dir-a/a.txt"), b"alpha content\n").unwrap();
            fs::create_dir_all(seed.join("dir-b")).unwrap();
            fs::write(seed.join("dir-b/b.txt"), b"beta content\n").unwrap();

            run_git(&seed, &["add", "."]);
            run_git(&seed, &["commit", "-q", "-m", "initial tree"]);
            run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
            run_git(&seed, &["push", "-q", "-u", "origin", "main"]);

            // Add a second branch on the remote to verify --single-branch.
            run_git(&seed, &["checkout", "-q", "-b", "other-branch"]);
            fs::write(seed.join("other.txt"), b"other\n").unwrap();
            run_git(&seed, &["add", "other.txt"]);
            run_git(&seed, &["commit", "-q", "-m", "other branch"]);
            run_git(&seed, &["push", "-q", "origin", "other-branch"]);

            (root_dir, bare)
        })
        .1
}

#[test]
fn clone_partial_sparse_single_branch_and_sparse_commands() {
    let ord = OrdHarness::shared("clone-partial-sparse");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = cached_bare_fixture_repo();
    let dest = scratch.join("cloned");
    let remote_url = format!("file://{}", bare.display());

    // Clone with --filter=blob:none --sparse --single-branch --json.
    let clone_out = ok_ord_in_process(
        &ord,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            "--json",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    let clone_json = stdout(&clone_out);
    assert!(
        clone_json.contains("\"filter\":\"blob:none\""),
        "{clone_json}"
    );
    assert!(clone_json.contains("\"sparse\":true"), "{clone_json}");
    assert!(
        clone_json.contains("\"single_branch\":true"),
        "{clone_json}"
    );

    // Verify Git config recorded partial clone & sparse checkout.
    let git_cfg = fs::read_to_string(dest.join(".git/config")).unwrap();
    let worktree_cfg = fs::read_to_string(dest.join(".git/config.worktree")).unwrap_or_default();
    assert!(git_cfg.contains("promisor = true"), "{git_cfg}");
    assert!(
        git_cfg.contains("sparseCheckout = true") || worktree_cfg.contains("sparseCheckout = true"),
        "git_cfg={git_cfg}\nworktree_cfg={worktree_cfg}"
    );

    // Cone sparse clone initially materializes root files only, not dir-a or dir-b.
    assert!(dest.join("README.md").is_file());
    assert!(!dest.join("dir-a/a.txt").exists());
    assert!(!dest.join("dir-b/b.txt").exists());

    // `ord git sparse set dir-a` materializes dir-a only without deprecation warnings.
    let set_out = ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "git",
            "sparse",
            "set",
            "dir-a",
        ],
    );
    assert!(
        stdout(&set_out).contains("Updated sparse checkout"),
        "{}",
        stdout(&set_out)
    );
    assert!(
        !stderr(&set_out).contains("deprecated"),
        "canonical `ord git sparse` must not warn: {}",
        stderr(&set_out)
    );
    assert!(dest.join("dir-a/a.txt").is_file());
    assert!(!dest.join("dir-b/b.txt").exists());

    // `ord git sparse list --json` reports active sparse patterns.
    let list_json = stdout(&ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "git",
            "sparse",
            "list",
            "--json",
        ],
    ));
    assert!(
        list_json.contains("\"command\":\"git sparse list\""),
        "{list_json}"
    );
    assert!(
        list_json.contains("\"sparse_checkout\":true"),
        "{list_json}"
    );
    assert!(list_json.contains("\"dir-a\""), "{list_json}");

    // Deprecated top-level `ord sparse list --json` shim still works, emits
    // deprecation warning to stderr only, and keeps stdout valid JSON.
    let shim_out = ok_ord_in_process(
        &ord,
        &["-C", dest.to_str().unwrap(), "sparse", "list", "--json"],
    );
    let shim_stdout = stdout(&shim_out);
    let shim_stderr = stderr(&shim_out);
    assert!(
        shim_stderr.contains("deprecated") && shim_stderr.contains("ord git sparse"),
        "expected deprecation warning on stderr, got: {shim_stderr}"
    );
    assert!(
        !shim_stdout.contains("deprecated")
            && shim_stdout.starts_with('{')
            && shim_stdout.contains("\"sparse_checkout\":true"),
        "expected clean JSON on stdout, got: {shim_stdout}"
    );

    // `ord git sparse add dir-b` adds dir-b alongside dir-a.
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "git",
            "sparse",
            "add",
            "dir-b",
        ],
    );
    assert!(dest.join("dir-a/a.txt").is_file());
    assert!(dest.join("dir-b/b.txt").is_file());

    // `ord git sparse disable` disables sparse checkout and materializes everything.
    ok_ord_in_process(
        &ord,
        &["-C", dest.to_str().unwrap(), "git", "sparse", "disable"],
    );
    let list_after = stdout(&ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "git",
            "sparse",
            "list",
            "--json",
        ],
    ));
    assert!(
        list_after.contains("\"sparse_checkout\":false"),
        "{list_after}"
    );
    assert!(dest.join("dir-a/a.txt").is_file());
    assert!(dest.join("dir-b/b.txt").is_file());

    // `ord verify` passes on the colocated repo.
    ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "verify"]);
}

#[test]
fn git_sparse_rejects_native_non_colocated_repo() {
    let ord = OrdHarness::shared("git-sparse-native");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    let out = run_ord_in_process(&ord, &["git", "sparse", "list"]);
    assert!(!out.status.success(), "native repo must reject git sparse");
    let err = stderr(&out);
    assert!(
        err.contains("colocated") || err.contains("git colocate"),
        "expected NotColocated error, got: {err}"
    );
}

#[test]
fn clone_rejects_invalid_filter_spec() {
    let ord = OrdHarness::shared("clone-bad-filter");
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let unused_remote = scratch.join("unused.git");
    let dest = scratch.join("bad-cloned");
    let out = ord_command(
        &ord,
        &[
            "clone",
            "--filter=bogus:spec",
            unused_remote.to_str().unwrap(),
            dest.to_str().unwrap(),
        ],
    )
    .output()
    .unwrap();
    assert!(!out.status.success(), "invalid filter spec must fail");
    let err = stderr(&out);
    assert!(
        err.contains("filter") || err.contains("bogus"),
        "expected filter error, got: {err}"
    );
}
