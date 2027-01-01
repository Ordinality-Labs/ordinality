//! Integration tests for partial/sparse clone (`ord clone --filter --sparse
//! --single-branch`), `ord sparse {init, set, add, list, disable}`, and
//! partial-clone promisor guardrails.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::{
    disable_git_maintenance_at, git_executable, ok_ord_in_process, ok_ord_in_process_in,
    rebase_config_cache_paths, run_ord_in_process, RepoTemplate,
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

fn file_remote_url(bare: &Path) -> String {
    let normalized = bare
        .to_str()
        .expect("bare remote path must be valid UTF-8")
        .replace('\\', "/");
    if normalized.starts_with('/') {
        format!("file://{normalized}")
    } else {
        format!("file:///{normalized}")
    }
}

fn rewrite_origin_url_value(repo_root: &Path, url: &str) {
    let config_path = repo_root.join(".git/config");
    let contents = fs::read_to_string(&config_path)
        .unwrap_or_else(|err| panic!("read {}: {err}", config_path.display()));
    let mut out = String::with_capacity(contents.len() + url.len());
    let mut in_origin = false;
    let mut replaced = false;
    for line in contents.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_origin = trimmed == "[remote \"origin\"]";
            out.push_str(line);
        } else if in_origin
            && (trimmed.starts_with("url =")
                || trimmed.starts_with("url=")
                || trimmed.starts_with("url\t="))
        {
            out.push_str("\turl = ");
            out.push_str(url);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    assert!(
        replaced,
        "failed to rewrite [remote \"origin\"] url in {}",
        config_path.display()
    );
    fs::write(&config_path, out)
        .unwrap_or_else(|err| panic!("write {}: {err}", config_path.display()));
}

fn rewrite_origin_file_url(repo_root: &Path, bare: &Path) {
    let url = file_remote_url(bare);
    rewrite_origin_url_value(repo_root, &url);
}

static BASE_PARTIAL_SPARSE_TEMPLATE: OnceLock<RepoTemplate> = OnceLock::new();

fn base_partial_sparse_template() -> &'static RepoTemplate {
    BASE_PARTIAL_SPARSE_TEMPLATE.get_or_init(|| {
        RepoTemplate::cached("cli-sparse-partial-base", |ord| {
            fs::write(
                ord.dir().join(".gitconfig"),
                "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
            )
            .unwrap();
            let bare = ord.dir().join("upstream.git");
            let seed = ord.dir().join("seed");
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
            let _ = fs::remove_dir_all(&seed);

            // Pre-clone a partial+sparse colocated worktree for post-clone tests.
            let work = ord.work();
            fs::remove_dir(&work).unwrap();
            let remote_url = file_remote_url(&bare);
            ok_ord_in_process_in(
                ord,
                ord.dir(),
                &[
                    "clone",
                    "--filter=blob:none",
                    "--sparse",
                    "--single-branch",
                    &remote_url,
                    work.to_str().unwrap(),
                ],
            );
            disable_git_maintenance_at(&work);
        })
    })
}

fn instantiate_base_bare_only(name: &str) -> (OrdHarness, PathBuf) {
    let template = base_partial_sparse_template();
    let ord = OrdHarness::shared(name);
    fs::copy(
        template.dir().join(".gitconfig"),
        ord.dir().join(".gitconfig"),
    )
    .unwrap();
    let bare = ord.dir().join("upstream.git");
    copy_dir_linking_objects(&template.dir().join("upstream.git"), &bare);
    (ord, bare)
}

fn refresh_rebased_config_cache(template: &RepoTemplate, ord: &OrdHarness) {
    let src_cache = template.work().join(".ord/git/config-cache");
    let dst_cache = ord.work().join(".ord/git/config-cache");
    if src_cache.is_file() {
        let _ = fs::copy(&src_cache, &dst_cache);
        rebase_config_cache_paths(&template.work(), &ord.work(), template.dir(), ord.dir());
    }
}

fn instantiate_base_partial_sparse(name: &str) -> (OrdHarness, PathBuf) {
    let template = base_partial_sparse_template();
    let ord = template.instantiate(name);
    fs::copy(
        template.dir().join(".gitconfig"),
        ord.dir().join(".gitconfig"),
    )
    .unwrap();
    let bare = ord.dir().join("upstream.git");
    copy_dir_linking_objects(&template.dir().join("upstream.git"), &bare);
    rewrite_origin_file_url(&ord.work(), &bare);
    refresh_rebased_config_cache(template, &ord);
    (ord, bare)
}

#[test]
fn clone_partial_sparse_single_branch() {
    let (ord, bare) = instantiate_base_bare_only("clone-partial-sparse");
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let dest = scratch.join("cloned");
    let remote_url = file_remote_url(&bare);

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
}

#[test]
fn sparse_commands_on_partial_sparse_clone() {
    let (ord, _bare) = instantiate_base_partial_sparse("sparse-commands-partial");
    let dest = ord.work();

    // `ord git sparse set dir-a` materializes dir-a only without deprecation warnings.
    let set_out = ok_ord_in_process(&ord, &["git", "sparse", "set", "dir-a"]);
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
        &["git", "sparse", "list", "--json"],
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
    let shim_out = ok_ord_in_process(&ord, &["sparse", "list", "--json"]);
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
    ok_ord_in_process(&ord, &["git", "sparse", "add", "dir-b"]);
    assert!(dest.join("dir-a/a.txt").is_file());
    assert!(dest.join("dir-b/b.txt").is_file());

    // `ord git sparse disable` disables sparse checkout and materializes everything.
    ok_ord_in_process(&ord, &["git", "sparse", "disable"]);
    let list_after = stdout(&ok_ord_in_process(
        &ord,
        &["git", "sparse", "list", "--json"],
    ));
    assert!(
        list_after.contains("\"sparse_checkout\":false"),
        "{list_after}"
    );
    assert!(dest.join("dir-a/a.txt").is_file());
    assert!(dest.join("dir-b/b.txt").is_file());

    // `ord verify` passes on the colocated repo.
    ok_ord_in_process(&ord, &["verify"]);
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
    let (ord, _bare) = instantiate_base_partial_sparse("deferred-promisor-e2e");
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let dest = ord.work();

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
    let verify_out = ok_ord_in_process(&ord, &["verify"]);
    let verify_text = stdout(&verify_out);
    assert!(
        verify_text.contains("git promisor ref"),
        "expected verify output to mention git promisor ref(s), got: {verify_text}"
    );

    // `ord gc` and `ord bundle create/verify` pass without fetching omitted blobs.
    ok_ord_in_process(&ord, &["gc"]);
    let bundle_path = scratch.join("promisor.ordb");
    ok_ord_in_process(
        &ord,
        &[
            "bundle",
            "create",
            "--output",
            bundle_path.to_str().unwrap(),
            "@-",
        ],
    );
    ok_ord_in_process(&ord, &["bundle", "verify", bundle_path.to_str().unwrap()]);
    let missing_after_maint = git_missing_oids(&dest);
    assert!(missing_after_maint.contains(&oid_a));
    assert!(missing_after_maint.contains(&oid_b));

    // Edit an in-cone file and save: export must preserve exact Git blob OIDs
    // for untouched out-of-cone GitPromisorRef entries without fetching them.
    fs::write(dest.join("README.md"), b"updated root readme\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "update readme"]);
    assert_eq!(git_stdout(&dest, &["rev-parse", "HEAD:dir-a/a.txt"]), oid_a);
    assert_eq!(git_stdout(&dest, &["rev-parse", "HEAD:dir-b/b.txt"]), oid_b);
    let missing_after_save = git_missing_oids(&dest);
    assert!(
        missing_after_save.contains(&oid_a) && missing_after_save.contains(&oid_b),
        "saving in-cone file must not fetch out-of-cone promisor blobs"
    );

    // `ord git sparse add dir-a` fetches ONLY dir-a and leaves dir-b deferred.
    ok_ord_in_process(&ord, &["git", "sparse", "add", "dir-a"]);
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
    let blame_out = ok_ord_in_process(&ord, &["blame", "dir-b/b.txt"]);
    assert!(
        stdout(&blame_out).contains("beta content"),
        "expected blame to show hydrated content, got: {}",
        stdout(&blame_out)
    );
    let show_out = ok_ord_in_process(&ord, &["file", "show", "dir-b/b.txt"]);
    assert_eq!(stdout(&show_out), "beta content\n");
}

#[test]
fn deferred_promisor_offline_import_and_fail_fast_on_content_inspection() {
    let (ord, _bare) = instantiate_base_partial_sparse("deferred-promisor-offline");
    let dest = ord.work();

    // Strip `.ord` to restore a plain git partial+sparse clone, then break
    // the remote URL to simulate an offline colocated import.
    fs::remove_dir_all(dest.join(".ord")).unwrap();
    rewrite_origin_url_value(&dest, "file:///nonexistent-offline-promisor-remote.git");

    // Offline colocated import must succeed and record GitPromisorRef entries.
    ok_ord_in_process(&ord, &["init", dest.to_str().unwrap()]);
    ok_ord_in_process(&ord, &["verify"]);
    ok_ord_in_process(&ord, &["gc"]);
    ok_ord_in_process(&ord, &["diff", "--name-only", "-r", "@-"]);

    // Content inspection of an omitted blob while offline must fail fast with
    // remote name and missing object count.
    let blame_err = run_ord_in_process(&ord, &["blame", "dir-a/a.txt"]);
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

static SHARED_OID_PARTIAL_SPARSE_TEMPLATE: OnceLock<RepoTemplate> = OnceLock::new();

fn instantiate_shared_oid_partial_sparse(name: &str) -> OrdHarness {
    let template = SHARED_OID_PARTIAL_SPARSE_TEMPLATE.get_or_init(|| {
        RepoTemplate::cached("cli-sparse-partial-shared-oid", |ord| {
            fs::write(
                ord.dir().join(".gitconfig"),
                "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n\teol = lf\n",
            )
            .unwrap();
            let bare = ord.dir().join("upstream.git");
            let seed = ord.dir().join("seed");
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
            run_git(&seed, &["config", "core.eol", "lf"]);
            run_git(&seed, &["config", "user.name", "Test"]);
            run_git(&seed, &["config", "user.email", "test@example.com"]);

            fs::write(
                seed.join(".gitattributes"),
                b"*.crlf text eol=crlf\n*.lf text eol=lf\n",
            )
            .unwrap();
            fs::write(seed.join("README.md"), b"root\n").unwrap();
            fs::create_dir_all(seed.join("dir-a")).unwrap();
            fs::create_dir_all(seed.join("dir-b")).unwrap();
            fs::write(seed.join("dir-a/file.crlf"), b"line1\nline2\n").unwrap();
            fs::write(seed.join("dir-a/file.lf"), b"line1\nline2\n").unwrap();
            fs::write(seed.join("dir-b/shared.crlf"), b"line1\nline2\n").unwrap();
            fs::write(seed.join("dir-b/shared.lf"), b"line1\nline2\n").unwrap();

            #[cfg(unix)]
            {
                fs::write(seed.join("dir-a/shared-file.crlf"), b"target-a\n").unwrap();
                std::os::unix::fs::symlink("target-a\n", seed.join("dir-a/shared-link.crlf"))
                    .unwrap();
            }

            run_git(&seed, &["add", "."]);
            run_git(&seed, &["commit", "-q", "-m", "commit 1"]);

            // Second commit updates dir-b files with identical Git blob OIDs so `ord diff`
            // and `ord blame` exercise both before/after trees and per-path .gitattributes.
            fs::write(seed.join("dir-b/shared.crlf"), b"line1\nline2\nline3\n").unwrap();
            fs::write(seed.join("dir-b/shared.lf"), b"line1\nline2\nline3\n").unwrap();
            run_git(&seed, &["add", "dir-b"]);
            run_git(&seed, &["commit", "-q", "-m", "commit 2"]);

            run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
            run_git(&seed, &["push", "-q", "-u", "origin", "main"]);
            let _ = fs::remove_dir_all(&seed);

            let work = ord.work();
            fs::remove_dir(&work).unwrap();
            let remote_url = file_remote_url(&bare);
            ok_ord_in_process_in(
                ord,
                ord.dir(),
                &[
                    "clone",
                    "--filter=blob:none",
                    "--sparse",
                    "--single-branch",
                    &remote_url,
                    work.to_str().unwrap(),
                ],
            );
            disable_git_maintenance_at(&work);
        })
    });

    let ord = template.instantiate(name);
    fs::copy(
        template.dir().join(".gitconfig"),
        ord.dir().join(".gitconfig"),
    )
    .unwrap();
    let bare = ord.dir().join("upstream.git");
    copy_dir_linking_objects(&template.dir().join("upstream.git"), &bare);
    rewrite_origin_file_url(&ord.work(), &bare);
    refresh_rebased_config_cache(template, &ord);
    ord
}

#[test]
fn deferred_promisor_shared_oid_attributes_and_read_only_inspection() {
    let ord = instantiate_shared_oid_partial_sparse("promisor-shared-oid-attrs");
    let dest = ord.work();

    // Verify dir-b/shared.crlf and dir-b/shared.lf share the same Git blob OID and start missing.
    let shared_oid_c2 = git_stdout(&dest, &["rev-parse", "HEAD:dir-b/shared.crlf"]);
    assert_eq!(
        git_stdout(&dest, &["rev-parse", "HEAD:dir-b/shared.lf"]),
        shared_oid_c2
    );
    assert!(git_missing_oids(&dest).contains(&shared_oid_c2));

    // Read-only `ord file show` must apply in-repo .gitattributes per path.
    let show_crlf = ok_ord_in_process(&ord, &["file", "show", "dir-b/shared.crlf"]);
    assert_eq!(show_crlf.stdout, b"line1\r\nline2\r\nline3\r\n");

    let show_lf = ok_ord_in_process(&ord, &["file", "show", "dir-b/shared.lf"]);
    assert_eq!(show_lf.stdout, b"line1\nline2\nline3\n");

    // Read-only `ord diff` between commit 1 and commit 2 across BOTH shared-OID
    // files in a single invocation must smudge each path according to its own
    // .gitattributes rule without OID-keying collision.
    let diff_both = ok_ord_in_process(&ord, &["diff", "-r", "@-"]);
    let crlf_section_start = diff_both
        .stdout
        .windows(b"dir-b/shared.crlf".len())
        .position(|w| w == b"dir-b/shared.crlf")
        .expect("diff should include dir-b/shared.crlf");
    let lf_section_start = diff_both
        .stdout
        .windows(b"dir-b/shared.lf".len())
        .position(|w| w == b"dir-b/shared.lf")
        .expect("diff should include dir-b/shared.lf");
    assert!(
        crlf_section_start < lf_section_start,
        "expected deterministic path ordering in diff output"
    );
    let crlf_section = diff_both
        .stdout
        .get(crlf_section_start..lf_section_start)
        .expect("crlf diff section");
    let lf_section = diff_both
        .stdout
        .get(lf_section_start..)
        .expect("lf diff section");
    assert!(
        crlf_section
            .windows(b"+line3\r\n".len())
            .any(|w| w == b"+line3\r\n"),
        "expected CRLF added line in diff for .crlf, got: {:?}",
        String::from_utf8_lossy(crlf_section)
    );
    assert!(
        lf_section
            .windows(b"+line3\n".len())
            .any(|w| w == b"+line3\n")
            && !lf_section
                .windows(b"+line3\r\n".len())
                .any(|w| w == b"+line3\r\n"),
        "expected LF added line in diff for .lf, got: {:?}",
        String::from_utf8_lossy(lf_section)
    );

    // Read-only `ord blame` hydrates deferred history against each revision's tree.
    let blame_crlf = ok_ord_in_process(&ord, &["blame", "dir-b/shared.crlf"]);
    let blame_text = stdout(&blame_crlf);
    assert!(
        blame_text.contains("line1") && blame_text.contains("line3"),
        "expected blame output for deferred file, got: {blame_text}"
    );

    // Materialize `dir-a` via `ord git sparse add dir-a` and verify per-path
    // smudging and symlink vs regular-file coexistence.
    ok_ord_in_process(&ord, &["git", "sparse", "add", "dir-a"]);
    assert_eq!(
        fs::read(dest.join("dir-a/file.crlf")).unwrap(),
        b"line1\r\nline2\r\n"
    );
    assert_eq!(
        fs::read(dest.join("dir-a/file.lf")).unwrap(),
        b"line1\nline2\n"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            fs::read(dest.join("dir-a/shared-file.crlf")).unwrap(),
            b"target-a\r\n"
        );
        let link_meta = fs::symlink_metadata(dest.join("dir-a/shared-link.crlf")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(dest.join("dir-a/shared-link.crlf")).unwrap(),
            Path::new("target-a\n")
        );
    }
    assert!(!dest.join("dir-b/shared.crlf").exists());
    ok_ord_in_process(&ord, &["verify"]);
}
