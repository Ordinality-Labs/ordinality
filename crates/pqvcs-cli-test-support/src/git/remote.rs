//! Cached bare-remote Git fixture templates for CLI integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::git::disk_cache::cached_repo_template;
use crate::git::{
    append_git_config, append_git_config_at, disable_git_maintenance_at, git_executable, git_ok,
    init_colocated_in_process, init_git_on_branch, isolate_git, ok_ord_in_process,
    ok_ord_in_process_in, rebase_config_cache, rebase_config_cache_paths, RepoTemplate,
};
use crate::OrdHarness;

static COLOCATED_WITH_README_REPO: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_BARE_ORIGIN: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_UNTRACKED_BARE_ORIGIN: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_UNTRACKED_BARE_ORIGIN_ALPHA_BETA: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_TWO_BRANCH_STACK_BARE_ORIGIN: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_THREE_BRANCH_STACK_BARE_ORIGIN: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_BARE_REMOTE: OnceLock<RepoTemplate> = OnceLock::new();
static BARE_REMOTE_WITH_SEED: OnceLock<RepoTemplate> = OnceLock::new();
static CLONED_BARE_REMOTE_WITH_SEED: OnceLock<RepoTemplate> = OnceLock::new();
static DIVERGED_CLONED_BARE_REMOTE_WITH_SEED: OnceLock<RepoTemplate> = OnceLock::new();
static PROMISOR_SPARSE_REMOTE: OnceLock<RepoTemplate> = OnceLock::new();
static SSH_SIGNING_FIXTURE: OnceLock<RepoTemplate> = OnceLock::new();
static TAG_FILES_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();
static TAG_REFTABLE_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();
#[cfg(not(windows))]
static COLOCATED_HOOKS_UNBORN: OnceLock<RepoTemplate> = OnceLock::new();
#[cfg(not(windows))]
static COLOCATED_HOOKS_SAVED: OnceLock<RepoTemplate> = OnceLock::new();

/// Runs Git in `dir` with `ord`'s isolated environment and asserts success.
pub fn git_in_dir(dir: &Path, ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    let mut command = Command::new(git_executable());
    command.current_dir(dir).args(args);
    isolate_git(&mut command, ord);
    let out = command.output().expect("run Git in directory");
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {out:?}",
        dir.display()
    );
    out.stdout
}

/// Initializes a bare Git repository on `main` at `bare` with an empty template
/// directory and automatic maintenance/GC disabled.
fn init_bare_remote_at(bare: &Path, ord: &OrdHarness) {
    fs::create_dir_all(bare).unwrap();
    git_in_dir(
        bare,
        ord,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(bare);
}

/// Formats `bare` as a `file://` Git remote URL with forward slashes.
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

/// Rewrites `remote.origin.url` in `<repo_root>/.git/config` to `url`,
/// preserving any other keys in `[remote "origin"]` (such as `promisor` and
/// `partialclonefilter`).
fn rewrite_origin_url_value(repo_root: &Path, url: &str) {
    let config_path = repo_root.join(".git/config");
    let contents = fs::read_to_string(&config_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", config_path.display()));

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
        .unwrap_or_else(|error| panic!("write {}: {error}", config_path.display()));
}

/// Rewrites `remote.origin.url` in `<repo_root>/.git/config` to point to
/// `bare`, preserving per-test isolation when instantiating cached remote
/// templates.
pub fn rewrite_origin_url(repo_root: &Path, bare: &Path) {
    let normalized = bare
        .to_str()
        .expect("bare remote path must be valid UTF-8")
        .replace('\\', "/");
    rewrite_origin_url_value(repo_root, &normalized);
}

/// Rewrites `remote.origin.url` in `<repo_root>/.git/config` to point to
/// `bare` with a `file://` prefix, keeping partial clone promisor remotes
/// isolated per test.
fn rewrite_origin_file_url(repo_root: &Path, bare: &Path) {
    let url = file_remote_url(bare);
    rewrite_origin_url_value(repo_root, &url);
}

/// Instantiates a fresh colocated repository with one baseline `ord save`
/// (`README.md = "hello\n"`, message `"initial"`) from a process-wide
/// [`RepoTemplate`] and configures `[remote "origin"]` to `remote_url` via
/// `.git/config` without spawning a `git remote add` subprocess.
pub fn colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
    let ord = COLOCATED_WITH_README_REPO
        .get_or_init(|| {
            cached_repo_template("shared-colocated-readme-repo", |ord| {
                init_colocated_in_process(ord);
                fs::write(ord.work().join("README.md"), "hello\n").unwrap();
                ok_ord_in_process(ord, &["save", "-m", "initial"]);
            })
        })
        .instantiate(name);
    let normalized = remote_url.replace('\\', "/");
    append_git_config(
        &ord,
        &format!(
            "\n[remote \"origin\"]\n\turl = {normalized}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        ),
    );
    ord
}

/// Instantiates a fresh colocated repository (`README.md = "hello\n"`, message
/// `"initial"`) paired with a bare `origin.git` remote with `main` pushed,
/// copied from a process-wide [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on both repositories, and
/// `remote.origin.url` is rewritten to the per-test `origin.git` path.
pub fn colocated_with_bare_origin(name: &str) -> (OrdHarness, PathBuf) {
    let template = COLOCATED_WITH_BARE_ORIGIN.get_or_init(|| {
        cached_repo_template("shared-colocated-bare-origin", |ord| {
            init_colocated_in_process(ord);
            fs::write(ord.work().join("README.md"), "hello\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "initial"]);

            let bare = ord.dir().join("origin.git");
            init_bare_remote_at(&bare, ord);
            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "-u", "origin", "main"]);
            ok_ord_in_process(ord, &["git", "sync"]);
        })
    });
    let ord = template.instantiate_raw(name);
    let bare = ord.dir().join("origin.git");
    template.copy_dir(&template.ord().dir().join("origin.git"), &bare);
    rewrite_origin_url(&ord.work(), &bare);
    rebase_config_cache(template.ord(), &ord);
    (ord, bare)
}

fn instantiate_bare_origin_template(template: &RepoTemplate, name: &str) -> (OrdHarness, PathBuf) {
    let ord = template.instantiate_raw(name);
    let bare = ord.dir().join("origin.git");
    template.copy_dir(&template.ord().dir().join("origin.git"), &bare);
    rewrite_origin_url(&ord.work(), &bare);
    rebase_config_cache(template.ord(), &ord);
    (ord, bare)
}

/// Instantiates a fresh colocated repository (`README.md = "hello\n"`, message
/// `"initial"`) paired with a bare `origin.git` remote with `main` pushed and
/// fetched (`origin/main` present) but **without** upstream tracking configured
/// on `main`, copied from a process-wide [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on both repositories,
/// `remote.origin.url` is rewritten to the per-test `origin.git` path, and
/// `.ord/git/config-cache` is rebased.
pub fn colocated_with_untracked_bare_origin(name: &str) -> (OrdHarness, PathBuf) {
    let template = COLOCATED_WITH_UNTRACKED_BARE_ORIGIN.get_or_init(|| {
        cached_repo_template("coloc-untracked", |ord| {
            init_colocated_in_process(ord);
            fs::write(ord.work().join("README.md"), "hello\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "initial"]);

            let bare = ord.dir().join("origin.git");
            init_bare_remote_at(&bare, ord);
            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "origin", "main"]);
            git_ok(ord, &["fetch", "-q", "origin"]);
        })
    });
    instantiate_bare_origin_template(template, name)
}

/// Instantiates a fresh colocated repository (`README.md = "hello\n"`, message
/// `"initial"`) paired with a bare `origin.git` remote with `main`, `alpha`,
/// and `beta` pushed and fetched (`origin/main`, `origin/alpha`, `origin/beta`
/// present) but **without** upstream tracking configured on `main`, copied from
/// a process-wide [`RepoTemplate`].
pub fn colocated_with_untracked_bare_origin_alpha_beta(name: &str) -> (OrdHarness, PathBuf) {
    let template = COLOCATED_WITH_UNTRACKED_BARE_ORIGIN_ALPHA_BETA.get_or_init(|| {
        cached_repo_template("coloc-untracked-ab", |ord| {
            init_colocated_in_process(ord);
            fs::write(ord.work().join("README.md"), "hello\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "initial"]);

            let bare = ord.dir().join("origin.git");
            init_bare_remote_at(&bare, ord);
            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "origin", "main"]);
            for branch in ["alpha", "beta"] {
                git_ok(
                    ord,
                    &["push", "-q", "origin", &format!("main:refs/heads/{branch}")],
                );
            }
            git_ok(ord, &["fetch", "-q", "origin"]);
        })
    });
    instantiate_bare_origin_template(template, name)
}

/// Instantiates a fresh colocated repository with a 2-branch pushed stack
/// (`main -> feat/base -> feat/top`, `base.txt = "base v1\n"`, `top.txt = "top v1\n"`,
/// checked out on `feat/top`) paired with an isolated bare `origin.git` remote,
/// copied from a process-wide [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on both repositories, and
/// `remote.origin.url` is rewritten to the per-test `origin.git` path.
pub fn colocated_with_two_branch_stack_bare_origin(name: &str) -> (OrdHarness, PathBuf) {
    let template = COLOCATED_WITH_TWO_BRANCH_STACK_BARE_ORIGIN.get_or_init(|| {
        cached_repo_template("shared-colocated-two-branch-stack-bare-origin", |ord| {
            init_colocated_in_process(ord);
            fs::write(ord.work().join("README.md"), "hello\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "initial"]);

            let bare = ord.dir().join("origin.git");
            init_bare_remote_at(&bare, ord);
            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "-u", "origin", "main"]);

            ok_ord_in_process(ord, &["switch", "-c", "feat/base"]);
            fs::write(ord.work().join("base.txt"), "base v1\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "Add base"]);

            ok_ord_in_process(ord, &["switch", "-c", "feat/top"]);
            fs::write(ord.work().join("top.txt"), "top v1\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "Add top"]);

            git_ok(ord, &["push", "-q", "origin", "feat/base", "feat/top"]);
            ok_ord_in_process(ord, &["git", "sync"]);
        })
    });
    instantiate_bare_origin_template(template, name)
}

/// Instantiates a fresh colocated repository with a 3-branch pushed stack
/// (`main -> feat/s1 -> feat/s2 -> feat/s3`, `s1.txt`/`s2.txt`/`s3.txt`,
/// commit messages `"Layer N\n\nBody N"`, checked out on `feat/s3`) paired
/// with an isolated bare `origin.git` remote, copied from a process-wide
/// [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on both repositories, and
/// `remote.origin.url` is rewritten to the per-test `origin.git` path.
pub fn colocated_with_three_branch_stack_bare_origin(name: &str) -> (OrdHarness, PathBuf) {
    let template = COLOCATED_WITH_THREE_BRANCH_STACK_BARE_ORIGIN.get_or_init(|| {
        cached_repo_template("shared-colocated-three-branch-stack-bare-origin", |ord| {
            init_colocated_in_process(ord);
            fs::write(ord.work().join("README.md"), "hello\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "initial"]);

            let bare = ord.dir().join("origin.git");
            init_bare_remote_at(&bare, ord);
            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "-u", "origin", "main"]);

            for (branch, file, msg) in [
                ("feat/s1", "s1.txt", "Layer 1\n\nBody 1"),
                ("feat/s2", "s2.txt", "Layer 2\n\nBody 2"),
                ("feat/s3", "s3.txt", "Layer 3\n\nBody 3"),
            ] {
                ok_ord_in_process(ord, &["switch", "-c", branch]);
                fs::write(ord.work().join(file), format!("{branch}\n")).unwrap();
                ok_ord_in_process(ord, &["save", "-m", msg]);
            }

            git_ok(
                ord,
                &["push", "-q", "origin", "feat/s1", "feat/s2", "feat/s3"],
            );
            ok_ord_in_process(ord, &["git", "sync"]);
        })
    });
    instantiate_bare_origin_template(template, name)
}

/// Instantiates a fresh colocated repository (with one baseline `ord save`
/// `note.txt = "first\n"`), a bare `origin` remote (`remote.git`), and a peer
/// clone (`peer`) from a process-wide [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on all three repositories,
/// and `remote.origin.url` is rewritten to the per-test `remote.git` path in
/// both the local worktree and the peer clone.
pub fn colocated_with_bare_remote(name: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let template = COLOCATED_WITH_BARE_REMOTE.get_or_init(|| {
        cached_repo_template("shared-colocated-bare-remote", |ord| {
            init_colocated_in_process(ord);
            fs::write(ord.work().join("note.txt"), b"first\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "first"]);

            let bare = ord.dir().join("remote.git");
            let peer = ord.dir().join("peer");
            init_bare_remote_at(&bare, ord);

            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "-u", "origin", "main"]);
            ok_ord_in_process(ord, &["git", "sync"]);

            git_in_dir(
                ord.dir(),
                ord,
                &[
                    "-c",
                    "maintenance.auto=false",
                    "-c",
                    "gc.auto=0",
                    "clone",
                    "--quiet",
                    "--template=",
                    bare.to_str().unwrap(),
                    peer.to_str().unwrap(),
                ],
            );
            disable_git_maintenance_at(&peer);
            append_git_config_at(
                &peer,
                "\n[user]\n\tname = Peer\n\temail = peer@example.com\n",
            );
        })
    });
    let ord = template.instantiate_raw(name);
    let bare = ord.dir().join("remote.git");
    let peer = ord.dir().join("peer");
    template.copy_dir(&template.ord().dir().join("remote.git"), &bare);
    template.copy_dir(&template.ord().dir().join("peer"), &peer);
    rewrite_origin_url(&ord.work(), &bare);
    rewrite_origin_url(&peer, &bare);
    rebase_config_cache(template.ord(), &ord);
    (ord, bare, peer)
}

/// Instantiates a fresh bare Git remote (`origin.git`) paired with a seeded
/// non-colocated Git clone (`ord.work()`) containing `readme.txt = "hello remote\n"`
/// on `main`, copied from a process-wide [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on both repositories, and
/// `remote.origin.url` in the seed clone is rewritten to the per-test
/// `origin.git` path.
pub fn bare_remote_with_seed(name: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let template = BARE_REMOTE_WITH_SEED.get_or_init(|| {
        cached_repo_template("shared-bare-remote-seed", |ord| {
            let bare = ord.dir().join("origin.git");
            let seed = ord.work();
            init_bare_remote_at(&bare, ord);

            init_git_on_branch(ord, "main");
            append_git_config_at(
                &seed,
                "\n[user]\n\tname = Remote Author\n\temail = remote@example.com\n",
            );
            fs::write(seed.join("readme.txt"), b"hello remote\n").unwrap();
            git_ok(ord, &["add", "readme.txt"]);
            git_ok(ord, &["commit", "-q", "-m", "initial remote commit"]);
            git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
            git_ok(ord, &["push", "-q", "-u", "origin", "main"]);
        })
    });
    let ord = template.instantiate(name);
    let bare = ord.dir().join("origin.git");
    let seed = ord.work();
    template.copy_dir(&template.ord().dir().join("origin.git"), &bare);
    rewrite_origin_url(&seed, &bare);
    (ord, bare, seed)
}

/// Instantiates a fresh pre-cloned colocated repository (`ord.work()`) paired
/// with a bare remote (`origin.git`) and a seeded non-colocated clone (`seed`)
/// containing `readme.txt = "hello remote\n"` on `main`, copied from a
/// cross-process disk-cached [`RepoTemplate`].
///
/// Automatic Git maintenance and GC are disabled on all three repositories,
/// `remote.origin.url` is rewritten in both `ord.work()` and `seed` to point
/// to the per-test `origin.git`, and `.ord/git/config-cache` is rebased.
pub fn cloned_bare_remote_with_seed(name: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let template = CLONED_BARE_REMOTE_WITH_SEED.get_or_init(|| {
        cached_repo_template("shared-cloned-bare-remote-seed", |ord| {
            let bare = ord.dir().join("origin.git");
            let seed = ord.dir().join("seed");
            init_bare_remote_at(&bare, ord);

            fs::create_dir_all(&seed).unwrap();
            git_in_dir(
                &seed,
                ord,
                &["init", "--quiet", "--template=", "-b", "main"],
            );
            disable_git_maintenance_at(&seed);
            append_git_config_at(
                &seed,
                "\n[core]\n\tautocrlf = false\n[user]\n\tname = Remote Author\n\temail = remote@example.com\n",
            );
            fs::write(seed.join("readme.txt"), b"hello remote\n").unwrap();
            git_in_dir(&seed, ord, &["add", "readme.txt"]);
            git_in_dir(&seed, ord, &["commit", "-q", "-m", "initial remote commit"]);
            git_in_dir(
                &seed,
                ord,
                &["remote", "add", "origin", bare.to_str().unwrap()],
            );
            git_in_dir(&seed, ord, &["push", "-q", "-u", "origin", "main"]);

            let work = ord.work();
            fs::remove_dir(&work).unwrap();
            ok_ord_in_process_in(
                ord,
                ord.dir(),
                &["clone", bare.to_str().unwrap(), work.to_str().unwrap()],
            );
            disable_git_maintenance_at(&work);
        })
    });
    let ord = template.instantiate_raw(name);
    let bare = ord.dir().join("origin.git");
    let seed = ord.dir().join("seed");
    template.copy_dir(&template.ord().dir().join("origin.git"), &bare);
    template.copy_dir(&template.ord().dir().join("seed"), &seed);
    rewrite_origin_url(&ord.work(), &bare);
    rewrite_origin_url(&seed, &bare);
    rebase_config_cache(template.ord(), &ord);
    (ord, bare, seed)
}

/// Instantiates a fresh promisor partial-clone sparse repository (`ord.work()`)
/// paired with a bare promisor remote (`upstream.git`) and a seeded clone
/// (`seed`) from a cross-process disk-cached [`RepoTemplate`].
///
/// The bare remote has `uploadpack.allowFilter` and
/// `uploadpack.allowAnySHA1InWant` enabled and contains:
/// - `main`: `README.md`, `dir-a/a.txt`, `dir-b/b.txt`
/// - `feature-a`: adds `dir-a/fa.txt` and `dir-b/new-out-a.txt`
/// - `feature-b`: modifies `dir-a/a.txt` and adds `dir-b/new-out-b.txt`
///
/// `seed` is checked out on `main`. `ord.work()` is cloned via
/// `ord clone --filter=blob:none --sparse file://...`, configured with sparse
/// cone `dir-a`, local branches `feature-a` and `feature-b` tracking
/// `origin/*`, and synced via `ord git sync`. Each instance rewrites
/// `remote.origin.url` to its isolated `file://` bare remote path and rebases
/// `.ord/git/config-cache`.
pub fn promisor_sparse_remote(name: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let template = PROMISOR_SPARSE_REMOTE.get_or_init(|| {
        cached_repo_template("shared-promisor-sparse-remote", |ord| {
            let bare = ord.dir().join("upstream.git");
            let seed = ord.dir().join("seed");
            init_bare_remote_at(&bare, ord);
            git_in_dir(&bare, ord, &["config", "uploadpack.allowFilter", "true"]);
            git_in_dir(
                &bare,
                ord,
                &["config", "uploadpack.allowAnySHA1InWant", "true"],
            );

            fs::create_dir_all(&seed).unwrap();
            git_in_dir(
                &seed,
                ord,
                &["init", "--quiet", "--template=", "-b", "main"],
            );
            disable_git_maintenance_at(&seed);
            append_git_config_at(
                &seed,
                "\n[core]\n\tautocrlf = false\n[user]\n\tname = Test\n\temail = test@example.com\n",
            );

            fs::write(seed.join("README.md"), b"root\n").unwrap();
            fs::create_dir_all(seed.join("dir-a")).unwrap();
            fs::write(seed.join("dir-a/a.txt"), b"alpha-main\n").unwrap();
            fs::create_dir_all(seed.join("dir-b")).unwrap();
            fs::write(seed.join("dir-b/b.txt"), b"beta-main\n").unwrap();
            git_in_dir(&seed, ord, &["add", "."]);
            git_in_dir(&seed, ord, &["commit", "-q", "-m", "main initial"]);
            git_in_dir(
                &seed,
                ord,
                &["remote", "add", "origin", bare.to_str().unwrap()],
            );
            git_in_dir(&seed, ord, &["push", "-q", "-u", "origin", "main"]);

            // feature-a adds a new in-cone file and a brand-new out-of-cone file.
            git_in_dir(&seed, ord, &["checkout", "-q", "-b", "feature-a"]);
            fs::write(seed.join("dir-a/fa.txt"), b"alpha-feature-a\n").unwrap();
            fs::write(seed.join("dir-b/new-out-a.txt"), b"out-of-cone-a\n").unwrap();
            git_in_dir(&seed, ord, &["add", "."]);
            git_in_dir(&seed, ord, &["commit", "-q", "-m", "feature-a commit"]);
            git_in_dir(&seed, ord, &["push", "-q", "origin", "feature-a"]);

            // feature-b modifies an in-cone file and adds another new out-of-cone file.
            git_in_dir(&seed, ord, &["checkout", "-q", "-b", "feature-b", "main"]);
            fs::write(seed.join("dir-a/a.txt"), b"alpha-feature-b\n").unwrap();
            fs::write(seed.join("dir-b/new-out-b.txt"), b"out-of-cone-b\n").unwrap();
            git_in_dir(&seed, ord, &["add", "."]);
            git_in_dir(&seed, ord, &["commit", "-q", "-m", "feature-b commit"]);
            git_in_dir(&seed, ord, &["push", "-q", "origin", "feature-b"]);

            // Return seed to main so fast-forward pull tests can commit directly on main.
            git_in_dir(&seed, ord, &["checkout", "-q", "main"]);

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
                    &remote_url,
                    work.to_str().unwrap(),
                ],
            );
            disable_git_maintenance_at(&work);
            append_git_config(ord, "\n[core]\n\tautocrlf = false\n");
            ok_ord_in_process(ord, &["git", "sparse", "set", "dir-a"]);
            git_ok(ord, &["branch", "feature-a", "origin/feature-a"]);
            git_ok(ord, &["branch", "feature-b", "origin/feature-b"]);
            ok_ord_in_process(ord, &["git", "sync"]);
        })
    });
    let ord = template.instantiate_raw(name);
    let bare = ord.dir().join("upstream.git");
    let seed = ord.dir().join("seed");
    template.copy_dir(&template.ord().dir().join("upstream.git"), &bare);
    template.copy_dir(&template.ord().dir().join("seed"), &seed);
    rewrite_origin_file_url(&ord.work(), &bare);
    rewrite_origin_url(&seed, &bare);
    rebase_config_cache(template.ord(), &ord);
    (ord, bare, seed)
}

/// Copies a cross-process disk-cached Ed25519 SSH signing keypair
/// (`id_ed25519`, `id_ed25519.pub`) and `allowed_signers` file for the default
/// test signing principal into `dest_dir`, returning
/// `(ssh_key, allowed_signers)`.
///
/// Copying into a per-test directory keeps every test isolated while allowing
/// `ord git setup-signing` to reuse the existing keypair and skip Ed25519 key
/// generation while still exercising Git signing config writes.
pub fn copy_cached_ssh_signing_fixture(dest_dir: &Path) -> (PathBuf, PathBuf) {
    let template = SSH_SIGNING_FIXTURE.get_or_init(|| {
        cached_repo_template("shared-ssh-signing-fixture", |ord| {
            init_colocated_in_process(ord);
            let fixture_dir = ord.sign_key_dir().join("ssh-fixture");
            let ssh_key = fixture_dir.join("id_ed25519");
            let allowed = fixture_dir.join("allowed_signers");
            ok_ord_in_process(
                ord,
                &[
                    "git",
                    "setup-signing",
                    "--format",
                    "ssh",
                    "--ssh-key",
                    ssh_key.to_str().unwrap(),
                    "--allowed-signers",
                    allowed.to_str().unwrap(),
                    "--program",
                    "ssh-keygen",
                    "--principal",
                    "alice@example.test",
                ],
            );
        })
    });
    let src_dir = template.sign_key_dir().join("ssh-fixture");
    fs::create_dir_all(dest_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for (file, mode) in [
        ("id_ed25519", 0o600u32),
        ("id_ed25519.pub", 0o644u32),
        ("allowed_signers", 0o644u32),
    ] {
        let dst = dest_dir.join(file);
        fs::copy(src_dir.join(file), &dst).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
    (
        dest_dir.join("id_ed25519"),
        dest_dir.join("allowed_signers"),
    )
}

/// Instantiates a fresh colocated repository initialized with Git
/// `--ref-format=<ref_format>` (`"files"` or `"reftable"`) and one initial
/// commit (`app.txt = "one\n"`) from a run-scoped cached [`RepoTemplate`].
pub fn colocated_with_backend(name: &str, ref_format: &str) -> OrdHarness {
    let cell = match ref_format {
        "files" => &TAG_FILES_BACKEND,
        "reftable" => &TAG_REFTABLE_BACKEND,
        other => panic!("unexpected ref_format: {other}"),
    };
    cell.get_or_init(|| {
        RepoTemplate::cached(&format!("shared-colocated-backend-{ref_format}"), |ord| {
            git_ok(
                ord,
                &[
                    "init",
                    "--quiet",
                    "--template=",
                    &format!("--ref-format={ref_format}"),
                    "-b",
                    "main",
                ],
            );
            append_git_config(
                ord,
                "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
            );
            fs::write(ord.work().join("app.txt"), b"one\n").unwrap();
            git_ok(ord, &["add", "app.txt"]);
            git_ok(ord, &["commit", "-q", "-m", "commit one"]);
            ok_ord_in_process(ord, &["init"]);
            ok_ord_in_process(ord, &["git", "sync"]);
        })
    })
    .instantiate(name)
}

/// Instantiates a fresh pre-cloned colocated repository (`ord.work()`) paired
/// with a bare remote (`origin.git`) and a seeded clone (`seed`) that have
/// already diverged (`seed` pushed `remote2.txt = "remote 2\n"` to `origin/main`
/// while `ord.work()` saved `local.txt = "local work\n"` locally), copied from
/// a run-scoped cached [`RepoTemplate`].
pub fn diverged_cloned_bare_remote_with_seed(name: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let template = DIVERGED_CLONED_BARE_REMOTE_WITH_SEED.get_or_init(|| {
        RepoTemplate::cached("shared-diverged-cloned-bare-remote-seed", |ord| {
            let bare = ord.dir().join("origin.git");
            let seed = ord.dir().join("seed");
            init_bare_remote_at(&bare, ord);

            fs::create_dir_all(&seed).unwrap();
            git_in_dir(
                &seed,
                ord,
                &["init", "--quiet", "--template=", "-b", "main"],
            );
            disable_git_maintenance_at(&seed);
            append_git_config_at(
                &seed,
                "\n[core]\n\tautocrlf = false\n[user]\n\tname = Remote Author\n\temail = remote@example.com\n",
            );
            fs::write(seed.join("readme.txt"), b"hello remote\n").unwrap();
            git_in_dir(&seed, ord, &["add", "readme.txt"]);
            git_in_dir(&seed, ord, &["commit", "-q", "-m", "initial remote commit"]);
            git_in_dir(
                &seed,
                ord,
                &["remote", "add", "origin", bare.to_str().unwrap()],
            );
            git_in_dir(&seed, ord, &["push", "-q", "-u", "origin", "main"]);

            let work = ord.work();
            fs::remove_dir(&work).unwrap();
            ok_ord_in_process_in(
                ord,
                ord.dir(),
                &["clone", bare.to_str().unwrap(), work.to_str().unwrap()],
            );
            disable_git_maintenance_at(&work);

            fs::write(seed.join("remote2.txt"), b"remote 2\n").unwrap();
            git_in_dir(&seed, ord, &["add", "remote2.txt"]);
            git_in_dir(&seed, ord, &["commit", "-q", "-m", "remote commit 2"]);
            git_in_dir(&seed, ord, &["push", "-q", "origin", "main"]);

            fs::write(work.join("local.txt"), b"local work\n").unwrap();
            ok_ord_in_process(ord, &["save", "-m", "local commit"]);
        })
    });
    let ord = template.instantiate_raw(name);
    let bare = ord.dir().join("origin.git");
    let seed = ord.dir().join("seed");
    template.copy_dir(&template.dir().join("origin.git"), &bare);
    template.copy_dir(&template.dir().join("seed"), &seed);
    rewrite_origin_url(&ord.work(), &bare);
    rewrite_origin_url(&seed, &bare);
    rebase_config_cache_paths(&template.work(), &ord.work(), template.dir(), ord.dir());
    (ord, bare, seed)
}

#[cfg(not(windows))]
fn write_executable_hook(path: &Path, script: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(not(windows))]
fn configure_colocated_hooks(ord: &OrdHarness) {
    init_colocated_in_process(ord);
    ok_ord_in_process(ord, &["config", "set", "git_hooks", "true"]);
    ok_ord_in_process(
        ord,
        &["config", "set", "allow_tracked_pre_save_hook", "true"],
    );
    ok_ord_in_process(
        ord,
        &[
            "config",
            "set",
            "pre_save_hook",
            "while IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/cfg-manifest.txt\"",
        ],
    );
    write_executable_hook(
        &ord.work().join(".ord").join("hooks").join("pre-save"),
        "#!/bin/sh\nset -e\nwhile IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/native-manifest.txt\"\n",
    );
    write_executable_hook(
        &ord.work().join(".git").join("hooks").join("pre-commit"),
        "#!/bin/sh\nset -e\nwhile IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/git-manifest.txt\"\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/staged-names.txt\"\ngit diff --cached > \"$ORD_REPO_ROOT/.git/staged-diff.txt\"\n",
    );
}

/// Instantiates a fresh unborn-HEAD colocated repository with `git_hooks`,
/// `allow_tracked_pre_save_hook`, `pre_save_hook`, `.ord/hooks/pre-save`, and
/// `.git/hooks/pre-commit` pre-configured from a run-scoped cached
/// [`RepoTemplate`].
#[cfg(not(windows))]
pub fn colocated_hooks_unborn(name: &str) -> OrdHarness {
    COLOCATED_HOOKS_UNBORN
        .get_or_init(|| {
            RepoTemplate::cached("shared-colocated-hooks-unborn", |ord| {
                configure_colocated_hooks(ord);
            })
        })
        .instantiate(name)
}

/// Instantiates a fresh colocated repository with hooks pre-configured (same
/// as [`colocated_hooks_unborn`]) and an initial baseline save containing
/// `alpha.txt` (`"hello unborn\n"`), `remove_me.txt` (`"bye soon\n"`), and
/// `notes.txt` (`"line 1\n..line 10\n"`) from a run-scoped cached
/// [`RepoTemplate`].
#[cfg(not(windows))]
pub fn colocated_hooks_saved(name: &str) -> OrdHarness {
    COLOCATED_HOOKS_SAVED
        .get_or_init(|| {
            RepoTemplate::cached("shared-colocated-hooks-saved", |ord| {
                configure_colocated_hooks(ord);
                fs::write(ord.work().join("alpha.txt"), b"hello unborn\n").unwrap();
                fs::write(ord.work().join("remove_me.txt"), b"bye soon\n").unwrap();
                let notes: String = (1..=10).map(|i| format!("line {i}\n")).collect();
                fs::write(ord.work().join("notes.txt"), notes.as_bytes()).unwrap();
                ok_ord_in_process(ord, &["save", "-m", "initial unborn save"]);
            })
        })
        .instantiate(name)
}
