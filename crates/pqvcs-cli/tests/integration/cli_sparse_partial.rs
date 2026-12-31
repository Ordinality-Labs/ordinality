//! Integration tests for partial/sparse clone (`ord clone --filter --sparse
//! --single-branch`), `ord sparse {init, set, add, list, disable}`, and
//! partial-clone promisor guardrails.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use pqvcs_cli_test_support::git::{
    disable_git_maintenance_at, git_executable, ok_ord_in_process, run_ord_in_process,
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
            run_git(&seed, &["config", "core.autocrlf", "false"]);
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
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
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
    let out = run_ord_in_process(
        &ord,
        &[
            "clone",
            "--filter=bogus:spec",
            unused_remote.to_str().unwrap(),
            dest.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success(), "invalid filter spec must fail");
    let err = stderr(&out);
    assert!(
        err.contains("filter") || err.contains("bogus"),
        "expected filter error, got: {err}"
    );
}

fn git_stdout(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(git_executable())
        .current_dir(dir)
        .env("GIT_NO_LAZY_FETCH", "1")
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
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn git_missing_oids(dir: &Path) -> std::collections::HashSet<String> {
    let out = git_stdout(dir, &["rev-list", "--objects", "--missing=print", "HEAD"]);
    out.lines()
        .filter_map(|line| line.strip_prefix('?'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn deferred_promisor_clone_zero_out_of_cone_fetch_and_export_preserves_oids() {
    let ord = OrdHarness::shared("deferred-promisor-e2e");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = cached_bare_fixture_repo();
    let dest = scratch.join("promisor-cloned");
    let remote_url = format!("file://{}", bare.display());

    ok_ord_in_process(
        &ord,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);

    let oid_a = git_stdout(&dest, &["rev-parse", "HEAD:dir-a/a.txt"]);
    let oid_b = git_stdout(&dest, &["rev-parse", "HEAD:dir-b/b.txt"]);
    let missing_after_clone = git_missing_oids(&dest);
    assert!(
        missing_after_clone.contains(&oid_a),
        "out-of-cone dir-a/a.txt must NOT be fetched during clone/import; missing={missing_after_clone:?}"
    );
    assert!(
        missing_after_clone.contains(&oid_b),
        "out-of-cone dir-b/b.txt must NOT be fetched during clone/import; missing={missing_after_clone:?}"
    );

    // `ord verify` passes and reports deferred git promisor refs.
    let verify_out = ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "verify"]);
    let verify_text = stdout(&verify_out);
    assert!(
        verify_text.contains("git promisor ref"),
        "expected verify output to mention git promisor ref(s), got: {verify_text}"
    );

    // `ord gc` and `ord bundle create/verify` pass without fetching omitted blobs.
    ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "gc"]);
    let bundle_path = scratch.join("promisor.ordb");
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "bundle",
            "create",
            "--output",
            bundle_path.to_str().unwrap(),
            "@-",
        ],
    );
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "bundle",
            "verify",
            bundle_path.to_str().unwrap(),
        ],
    );
    let missing_after_maint = git_missing_oids(&dest);
    assert!(missing_after_maint.contains(&oid_a));
    assert!(missing_after_maint.contains(&oid_b));

    // Edit an in-cone file and save: export must preserve exact Git blob OIDs
    // for untouched out-of-cone GitPromisorRef entries without fetching them.
    fs::write(dest.join("README.md"), b"updated root readme\n").unwrap();
    ok_ord_in_process(
        &ord,
        &["-C", dest.to_str().unwrap(), "save", "-m", "update readme"],
    );
    assert_eq!(git_stdout(&dest, &["rev-parse", "HEAD:dir-a/a.txt"]), oid_a);
    assert_eq!(git_stdout(&dest, &["rev-parse", "HEAD:dir-b/b.txt"]), oid_b);
    let missing_after_save = git_missing_oids(&dest);
    assert!(
        missing_after_save.contains(&oid_a) && missing_after_save.contains(&oid_b),
        "saving in-cone file must not fetch out-of-cone promisor blobs"
    );

    // `ord git sparse add dir-a` fetches ONLY dir-a and leaves dir-b deferred.
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "git",
            "sparse",
            "add",
            "dir-a",
        ],
    );
    assert!(dest.join("dir-a/a.txt").is_file());
    assert!(!dest.join("dir-b/b.txt").exists());
    let missing_after_add = git_missing_oids(&dest);
    assert!(
        !missing_after_add.contains(&oid_a),
        "dir-a/a.txt should be hydrated after sparse add"
    );
    assert!(
        missing_after_add.contains(&oid_b),
        "dir-b/b.txt should still be deferred after sparse add dir-a"
    );

    // `ord blame` and `ord file show` hydrate deferred out-of-cone file on demand when online.
    let blame_out = ok_ord_in_process(
        &ord,
        &["-C", dest.to_str().unwrap(), "blame", "dir-b/b.txt"],
    );
    assert!(
        stdout(&blame_out).contains("beta content"),
        "expected blame to show hydrated content, got: {}",
        stdout(&blame_out)
    );
    let show_out = ok_ord_in_process(
        &ord,
        &["-C", dest.to_str().unwrap(), "file", "show", "dir-b/b.txt"],
    );
    assert_eq!(stdout(&show_out), "beta content\n");
}

#[test]
fn deferred_promisor_offline_import_and_fail_fast_on_content_inspection() {
    let ord = OrdHarness::shared("deferred-promisor-offline");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = cached_bare_fixture_repo();
    let dest = scratch.join("offline-promisor");
    let remote_url = format!("file://{}", bare.display());

    // Plain git partial+sparse clone, then break remote URL to simulate offline.
    run_git(
        &scratch,
        &[
            "-c",
            "core.autocrlf=false",
            "clone",
            "--quiet",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    run_git(&dest, &["config", "core.autocrlf", "false"]);
    run_git(
        &dest,
        &[
            "remote",
            "set-url",
            "origin",
            "file:///nonexistent-offline-promisor-remote.git",
        ],
    );

    // Offline colocated import must succeed and record GitPromisorRef entries.
    ok_ord_in_process(&ord, &["init", dest.to_str().unwrap()]);
    ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "verify"]);
    ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "gc"]);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest.to_str().unwrap(),
            "diff",
            "--name-only",
            "-r",
            "@-",
        ],
    );

    // Content inspection of an omitted blob while offline must fail fast with
    // remote name and missing object count.
    let blame_err = run_ord_in_process(
        &ord,
        &["-C", dest.to_str().unwrap(), "blame", "dir-a/a.txt"],
    );
    assert!(
        !blame_err.status.success(),
        "offline blame on omitted blob must fail"
    );
    let msg = stderr(&blame_err);
    assert!(
        msg.contains("origin") && msg.contains("missing 1 promisor object"),
        "expected remote name and missing object count in error, got: {msg}"
    );
}

#[test]
fn monorepo_lfs_submodule_parity_and_opt_in_auto_sync() {
    let ord = OrdHarness::shared("monorepo-sync-parity");
    ok_ord_in_process(&ord, &["init"]);

    // Opt-in config keys default to false and validate booleans.
    let lfs_default = stdout(&ok_ord_in_process(
        &ord,
        &["config", "get", "git.auto_sync_lfs"],
    ));
    assert_eq!(lfs_default.trim(), "false");
    let sub_default = stdout(&ok_ord_in_process(
        &ord,
        &["config", "get", "git.auto_sync_submodules"],
    ));
    assert_eq!(sub_default.trim(), "false");

    let bad_val = run_ord_in_process(&ord, &["config", "set", "git.auto_sync_lfs", "maybe"]);
    assert!(!bad_val.status.success(), "invalid bool must be rejected");

    ok_ord_in_process(&ord, &["config", "set", "git.auto_sync_lfs", "true"]);
    ok_ord_in_process(&ord, &["config", "set", "git.auto_sync_submodules", "true"]);
    assert_eq!(
        stdout(&ok_ord_in_process(
            &ord,
            &["config", "get", "git.auto_sync_lfs"]
        ))
        .trim(),
        "true"
    );
    assert_eq!(
        stdout(&ok_ord_in_process(
            &ord,
            &["config", "get", "git.auto_sync_submodules"]
        ))
        .trim(),
        "true"
    );

    // Expanded `ord git lfs` and `ord git submodule` subcommands are registered.
    let lfs_help = stdout(&ok_ord_in_process(&ord, &["git", "lfs", "--help"]));
    for sub in ["track", "untrack", "ls-files", "migrate", "prune"] {
        assert!(
            lfs_help.contains(sub),
            "expected `ord git lfs --help` to list `{sub}`, got:\n{lfs_help}"
        );
    }
    let sub_help = stdout(&ok_ord_in_process(&ord, &["git", "submodule", "--help"]));
    for sub in ["deinit", "foreach", "set-url"] {
        assert!(
            sub_help.contains(sub),
            "expected `ord git submodule --help` to list `{sub}`, got:\n{sub_help}"
        );
    }
}

fn assert_wc_state_materialized(dest: &Path, paths: &[&[u8]]) {
    use pqvcs_cli_core::repo::{LockMode, Repo};
    use pqvcs_cli_core::wc::state::{PathState, WcState};
    use pqvcs_cli_git::git::promisor::try_load_promisor_ref;

    let repo = Repo::open(dest, LockMode::Read).expect("open colocated repo");
    let wc_state = WcState::load(&repo).expect("load WcState");
    for &path in paths {
        let rec = wc_state.records.get(path).unwrap_or_else(|| {
            panic!(
                "expected WcState record for {:?}",
                String::from_utf8_lossy(path)
            )
        });
        let PathState::Normal(entry) = &rec.state else {
            panic!(
                "expected PathState::Normal for {:?}, got {:?}",
                String::from_utf8_lossy(path),
                rec.state
            );
        };
        let promisor = try_load_promisor_ref(repo.store(), &entry.target)
            .expect("probe WcState target object");
        assert!(
            promisor.is_none(),
            "WcState target for {:?} must be materialized content, not GitPromisorRef",
            String::from_utf8_lossy(path)
        );
    }
}

fn build_nested_partial_fixture(root: &Path) -> PathBuf {
    let bare = root.join("nested-upstream.git");
    let seed = root.join("nested-seed");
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
    fs::create_dir_all(seed.join("a/b/c")).unwrap();
    fs::create_dir_all(seed.join("a/other")).unwrap();
    fs::create_dir_all(seed.join("x/y")).unwrap();
    fs::write(seed.join("a/a_immediate.txt"), b"a immediate\n").unwrap();
    fs::write(seed.join("a/b/b_immediate.txt"), b"b immediate\n").unwrap();
    fs::write(seed.join("a/b/c/c_deep.txt"), b"c deep\n").unwrap();
    fs::write(seed.join("a/other/skip.txt"), b"skip\n").unwrap();
    fs::write(seed.join("x/y/z.rs"), b"fn z() {}\n").unwrap();
    fs::write(seed.join("x/y/ignore.txt"), b"ignore\n").unwrap();
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = seed.join(OsStr::from_bytes(b"a/b/c/bad-\xff-name.txt"));
        fs::write(&non_utf8, b"non utf8 content\n").unwrap();
    }

    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "nested tree"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);
    bare
}

fn clone_partial_sparse(ord: &OrdHarness, bare: &Path, dest: &Path) {
    let remote_url = format!("file://{}", bare.display());
    ok_ord_in_process(
        ord,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(dest);
}

#[test]
fn sparse_set_add_non_cone_ignorecase_and_wc_state_hydration() {
    let ord = OrdHarness::shared("sparse-matcher-hydration");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = build_nested_partial_fixture(&scratch);

    // 1. Nested cone `set a/b/c`: prefetches immediate files in `a/` and `a/b/`,
    //    succeeds under GIT_NO_LAZY_FETCH=1, and stores materialized WcState targets
    //    (including non-UTF-8 Unix paths).
    let dest_set = scratch.join("clone-set");
    clone_partial_sparse(&ord, &bare, &dest_set);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_set.to_str().unwrap(),
            "git",
            "sparse",
            "set",
            "a/b/c",
        ],
    );
    assert!(dest_set.join("a/a_immediate.txt").is_file());
    assert!(dest_set.join("a/b/b_immediate.txt").is_file());
    assert!(dest_set.join("a/b/c/c_deep.txt").is_file());
    assert!(!dest_set.join("a/other/skip.txt").exists());
    assert_wc_state_materialized(
        &dest_set,
        &[
            b"a/a_immediate.txt",
            b"a/b/b_immediate.txt",
            b"a/b/c/c_deep.txt",
        ],
    );
    #[cfg(all(unix, not(target_os = "macos")))]
    assert_wc_state_materialized(&dest_set, &[b"a/b/c/bad-\xff-name.txt"]);

    // `disable` hydrates remaining deferred files with materialized WcState targets.
    ok_ord_in_process(
        &ord,
        &["-C", dest_set.to_str().unwrap(), "git", "sparse", "disable"],
    );
    assert!(dest_set.join("a/other/skip.txt").is_file());
    assert_wc_state_materialized(&dest_set, &[b"a/other/skip.txt", b"x/y/z.rs"]);

    // 2. Nested cone `add a/b/c` from root-only cone prefetches ancestor files.
    let dest_add = scratch.join("clone-add");
    clone_partial_sparse(&ord, &bare, &dest_add);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_add.to_str().unwrap(),
            "git",
            "sparse",
            "add",
            "a/b/c",
        ],
    );
    assert!(dest_add.join("a/a_immediate.txt").is_file());
    assert!(dest_add.join("a/b/b_immediate.txt").is_file());
    assert!(dest_add.join("a/b/c/c_deep.txt").is_file());
    assert_wc_state_materialized(
        &dest_add,
        &[
            b"a/a_immediate.txt",
            b"a/b/b_immediate.txt",
            b"a/b/c/c_deep.txt",
        ],
    );

    // 3. Non-cone `add '*.rs'` prefetches matching blobs across subdirectories.
    let dest_non_cone = scratch.join("clone-non-cone");
    clone_partial_sparse(&ord, &bare, &dest_non_cone);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_non_cone.to_str().unwrap(),
            "git",
            "sparse",
            "init",
            "--no-cone",
        ],
    );
    let oid_ignore = git_stdout(&dest_non_cone, &["rev-parse", "HEAD:x/y/ignore.txt"]);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_non_cone.to_str().unwrap(),
            "git",
            "sparse",
            "add",
            "*.rs",
        ],
    );
    assert!(dest_non_cone.join("x/y/z.rs").is_file());
    assert!(!dest_non_cone.join("x/y/ignore.txt").exists());
    assert!(
        git_missing_oids(&dest_non_cone).contains(&oid_ignore),
        "non-matching x/y/ignore.txt should stay deferred"
    );
    assert_wc_state_materialized(&dest_non_cone, &[b"x/y/z.rs"]);

    // 4. Case-insensitive `set A/B/C` under core.ignorecase=true prefetches and hydrates.
    let dest_icase = scratch.join("clone-icase");
    clone_partial_sparse(&ord, &bare, &dest_icase);
    run_git(&dest_icase, &["config", "core.ignorecase", "true"]);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_icase.to_str().unwrap(),
            "git",
            "sparse",
            "set",
            "A/B/C",
        ],
    );
    assert!(dest_icase.join("a/a_immediate.txt").is_file());
    assert!(dest_icase.join("a/b/b_immediate.txt").is_file());
    assert!(dest_icase.join("a/b/c/c_deep.txt").is_file());
    assert_wc_state_materialized(
        &dest_icase,
        &[
            b"a/a_immediate.txt",
            b"a/b/b_immediate.txt",
            b"a/b/c/c_deep.txt",
        ],
    );
}
