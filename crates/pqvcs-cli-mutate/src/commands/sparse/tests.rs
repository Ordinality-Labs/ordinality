use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use pqvcs_cli_core::test_env::EnvGuard;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self as git_config, read_uncached, FoundGitConfig};
use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::commands::git::{clone_top, CloneArgs};
use crate::commands::init::{self, InitArgs};
use crate::commands::RunContext;
use crate::repo::{LockMode, Repo};
use crate::term::Presentation;
use crate::wc::state::WcState;

use super::{
    current_wc_tree, dir_may_match_cone_dirs, git_sparse, hydrate_in_cone_promisor_entries,
    path_matches_cone_dirs, SparseAddArgs, SparseCommand, SparseDisableArgs, SparseInitArgs,
    SparseListArgs, SparseSetArgs,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ord-sparse-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempRepo {
    root: PathBuf,
    repo_dir: PathBuf,
    key_store_dir: PathBuf,
}

impl TempRepo {
    fn new_colocated(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ord-sparse-cache-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let repo_dir = root.join("repo");
        let key_store_dir = root.join("keys");
        fs::create_dir_all(&repo_dir).unwrap();

        run_git(&repo_dir, &["init", "-q", "-b", "main"]);
        run_git(&repo_dir, &["config", "user.name", "Sparse Test"]);
        run_git(&repo_dir, &["config", "user.email", "sparse@example.test"]);
        run_git(&repo_dir, &["config", "core.autocrlf", "false"]);
        run_git(&repo_dir, &["config", "maintenance.auto", "false"]);
        run_git(&repo_dir, &["config", "gc.auto", "0"]);

        fs::write(repo_dir.join("README.md"), b"root readme\n").unwrap();
        fs::create_dir_all(repo_dir.join("dir-a")).unwrap();
        fs::write(repo_dir.join("dir-a/a.txt"), b"alpha\n").unwrap();
        fs::create_dir_all(repo_dir.join("dir-b")).unwrap();
        fs::write(repo_dir.join("dir-b/b.txt"), b"beta\n").unwrap();

        run_git(&repo_dir, &["add", "."]);
        run_git(&repo_dir, &["commit", "-q", "-m", "initial"]);

        let tmp = Self {
            root,
            repo_dir,
            key_store_dir,
        };
        let (ctx, _stdout, _stderr) = tmp.ctx(Presentation::plain());
        init::init(
            &InitArgs {
                git: true,
                no_git: false,
                strict: false,
                sha512: false,
                directory: None,
            },
            &ctx,
        )
        .expect("ord init colocated repo");
        tmp
    }

    fn ctx(&self, presentation: Presentation) -> (RunContext, OutputBuffer, OutputBuffer) {
        let stdout = OutputBuffer::default();
        let stderr = OutputBuffer::default();
        let ctx = RunContext::resolve_from(&self.repo_dir, &[], None)
            .unwrap()
            .with_key_store_dir(&self.key_store_dir)
            .with_presentation(presentation)
            .with_output_buffers(stdout.clone(), stderr.clone());
        (ctx, stdout, stderr)
    }

    fn config_cache_path(&self) -> PathBuf {
        self.repo_dir.join(".ord").join("git").join("config-cache")
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir).args(args);
    pqvcs_cli_core::env::apply_to_command(&mut cmd);
    let out = cmd.output().expect("git command should run");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
fn make_chunked_payload(seed: u64) -> Vec<u8> {
    let len = usize::try_from(CHUNK_THRESHOLD)
        .unwrap()
        .checked_add(128 * 1024)
        .unwrap();
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let byte = u8::try_from((state >> 56) & 0xff).unwrap();
        out.push(byte);
    }
    out
}

fn configure_test_env(root: &Path) -> EnvGuard {
    let key_dir = root.join("keys");
    let cfg_dir = root.join("config");
    let home_dir = root.join("home");
    let xdg_dir = root.join("xdg");
    fs::create_dir_all(&key_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&xdg_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    // `pqvcs_cli_git::git::binary::Git` scrubs `GIT_CONFIG_GLOBAL` and
    // `GIT_CONFIG_SYSTEM`, so isolate Git via `HOME`/`USERPROFILE`/
    // `XDG_CONFIG_HOME` plus `GIT_CONFIG_NOSYSTEM=1` (prevents Windows
    // runners' system `core.autocrlf=true` from rewriting test fixtures).
    fs::write(
        home_dir.join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();

    let mut env = EnvGuard::new();
    env.set("ORD_KEY_DIR", key_dir.to_str().unwrap());
    env.set("PQVCS_KEY_DIR", key_dir.to_str().unwrap());
    env.set("ORD_CONFIG_HOME", cfg_dir.to_str().unwrap());
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.set("HOME", &home_dir);
    env.set("USERPROFILE", &home_dir);
    env.set("XDG_CONFIG_HOME", &xdg_dir);
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    for variable in [
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
    ] {
        env.remove(variable);
    }
    env
}

fn create_bare_upstream(root: &Path, files: &[(&str, &[u8])]) -> PathBuf {
    let bare = root.join("upstream.git");
    let seed = root.join("seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    run_git(
        &bare,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    run_git(&seed, &["init", "--quiet", "--template=", "-b", "main"]);
    run_git(&seed, &["config", "core.autocrlf", "false"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);

    for (rel, content) in files {
        let dest = seed.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dest, content).unwrap();
    }

    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "initial tree"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);
    bare
}

fn clone_partial_sparse(root: &Path, bare: &Path, name: &str) -> PathBuf {
    let dest = root.join(name);
    let ctx = RunContext::resolve(std::slice::from_ref(&root.to_path_buf()), None).unwrap();
    let args = CloneArgs {
        url: format!("file://{}", bare.display()),
        directory: Some(dest.clone()),
        branch: None,
        depth: None,
        filter: Some("blob:none".to_owned()),
        sparse: true,
        single_branch: true,
        recursive: false,
    };
    clone_top(&args, &ctx).unwrap();
    run_git(&dest, &["config", "core.autocrlf", "false"]);
    dest
}

fn expected_object_id(repo: &Repo, content: &[u8]) -> (ObjectId, Vec<ObjectId>) {
    let mem = MemoryStore::new(repo.config().hash);
    let id = store_file(&mem, repo.config().hash, content, &ChunkerParams::default()).unwrap();
    let mut chunk_ids = Vec::new();
    if u64::try_from(content.len()).unwrap() >= CHUNK_THRESHOLD {
        let manifest = FileManifest::decode(&mem.get(&id).unwrap()).unwrap();
        assert!(
            manifest.chunks.len() > 1,
            "expected chunked fixture to split into multiple chunks"
        );
        for (chunk_id, _) in manifest.chunks {
            chunk_ids.push(chunk_id);
        }
    }
    (id, chunk_ids)
}

fn assert_no_temp_files_in_objects(repo: &Repo) {
    fn walk(dir: &Path) {
        if !dir.is_dir() {
            return;
        }
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(&path);
            } else {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                assert!(
                    !name.contains(".tmp") && !name.starts_with("tmp-"),
                    "unexpected temporary file left in .ord/objects: {}",
                    path.display()
                );
            }
        }
    }

    walk(&repo.root().join(".ord").join("objects"));
}

fn assert_hydrated_in_store_and_wc(repo: &Repo, rel_path: &str, content: &[u8]) {
    let (id, chunk_ids) = expected_object_id(repo, content);
    assert!(
        repo.store().contains(&id).unwrap(),
        "hydrated object {id} for {rel_path} should persist in .ord/objects"
    );
    for chunk_id in &chunk_ids {
        assert!(
            repo.store().contains(chunk_id).unwrap(),
            "hydrated chunk {chunk_id} for {rel_path} should persist in .ord/objects"
        );
    }
    let loaded = read_file(repo.store(), &id).unwrap();
    assert_eq!(
        loaded, content,
        "round-trip content mismatch for {rel_path}"
    );

    let wc_state = WcState::load(repo).unwrap();
    let rec = wc_state
        .records
        .get(rel_path.as_bytes())
        .unwrap_or_else(|| panic!("expected wc_state record for {rel_path}"));
    assert_eq!(rec.size, u64::try_from(content.len()).unwrap());
}

#[test]
fn dir_may_match_cone_dirs_includes_ancestors_targets_and_descendants_only() {
    let dirs = vec!["packages/app".to_owned(), "/libs/core/".to_owned()];

    // Ancestors of a cone target must be traversed.
    assert!(dir_may_match_cone_dirs(b"packages", &dirs));
    assert!(dir_may_match_cone_dirs(b"libs", &dirs));

    // Exact cone targets and their descendants must be traversed.
    assert!(dir_may_match_cone_dirs(b"packages/app", &dirs));
    assert!(dir_may_match_cone_dirs(b"packages/app/src", &dirs));
    assert!(dir_may_match_cone_dirs(b"libs/core", &dirs));
    assert!(dir_may_match_cone_dirs(b"libs/core/util", &dirs));

    // Out-of-cone siblings and prefix-colliding names must be pruned.
    assert!(!dir_may_match_cone_dirs(b"packages/other", &dirs));
    assert!(!dir_may_match_cone_dirs(b"packages/app2", &dirs));
    assert!(!dir_may_match_cone_dirs(b"package", &dirs));
    assert!(!dir_may_match_cone_dirs(b"docs", &dirs));

    // Root-only cone matches root files without descending into subdirectories.
    assert!(!dir_may_match_cone_dirs(b"packages", &[]));
    assert!(path_matches_cone_dirs(b"README.md", &[], true));
    assert!(!path_matches_cone_dirs(b"packages/a.rs", &[], true));

    // Empty/root cone directory matches everything.
    assert!(dir_may_match_cone_dirs(
        b"anything/here",
        &[String::from("/")]
    ));
}

#[test]
fn sparse_set_add_disable_hydrates_small_and_chunked_objects_in_batch() {
    let tmp = TempDirGuard::new("batch-hydrate");
    let _env = configure_test_env(tmp.path());

    let pkg_a_small = b"pkg-a small file\n".to_vec();
    let pkg_a_chunked = make_chunked_payload(0x1111);
    let pkg_b_small = b"pkg-b small file\n".to_vec();
    let pkg_b_chunked = make_chunked_payload(0x2222);
    let pkg_c_small = b"pkg-c small file\n".to_vec();
    let pkg_c_chunked = make_chunked_payload(0x3333);

    let bare = create_bare_upstream(
        tmp.path(),
        &[
            ("README.md", b"root readme\n"),
            ("pkg-a/small.txt", pkg_a_small.as_slice()),
            ("pkg-a/chunked.bin", pkg_a_chunked.as_slice()),
            ("pkg-b/small.txt", pkg_b_small.as_slice()),
            ("pkg-b/chunked.bin", pkg_b_chunked.as_slice()),
            ("pkg-c/small.txt", pkg_c_small.as_slice()),
            ("pkg-c/chunked.bin", pkg_c_chunked.as_slice()),
        ],
    );

    let dest = clone_partial_sparse(tmp.path(), &bare, "cloned");
    let ctx = RunContext::resolve(std::slice::from_ref(&dest), None).unwrap();

    // `ord git sparse set pkg-a` hydrates pkg-a small + chunked files.
    git_sparse(
        &SparseCommand::Set(SparseSetArgs {
            no_cone: false,
            paths: vec!["pkg-a".to_owned()],
        }),
        &ctx,
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("pkg-a/small.txt")).unwrap(), pkg_a_small);
    assert_eq!(
        fs::read(dest.join("pkg-a/chunked.bin")).unwrap(),
        pkg_a_chunked
    );
    assert!(!dest.join("pkg-b/small.txt").exists());
    assert!(!dest.join("pkg-c/small.txt").exists());
    {
        let repo = Repo::open(&dest, LockMode::Read).unwrap();
        assert_hydrated_in_store_and_wc(&repo, "pkg-a/small.txt", &pkg_a_small);
        assert_hydrated_in_store_and_wc(&repo, "pkg-a/chunked.bin", &pkg_a_chunked);
        assert_no_temp_files_in_objects(&repo);
    }

    // `ord git sparse add pkg-b` hydrates pkg-b small + chunked files.
    git_sparse(
        &SparseCommand::Add(SparseAddArgs {
            paths: vec!["pkg-b".to_owned()],
        }),
        &ctx,
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("pkg-b/small.txt")).unwrap(), pkg_b_small);
    assert_eq!(
        fs::read(dest.join("pkg-b/chunked.bin")).unwrap(),
        pkg_b_chunked
    );
    assert!(!dest.join("pkg-c/small.txt").exists());
    {
        let repo = Repo::open(&dest, LockMode::Read).unwrap();
        assert_hydrated_in_store_and_wc(&repo, "pkg-b/small.txt", &pkg_b_small);
        assert_hydrated_in_store_and_wc(&repo, "pkg-b/chunked.bin", &pkg_b_chunked);
        assert_no_temp_files_in_objects(&repo);
    }

    // `ord git sparse disable` hydrates remaining pkg-c small + chunked files.
    git_sparse(&SparseCommand::Disable(SparseDisableArgs {}), &ctx).unwrap();
    assert_eq!(fs::read(dest.join("pkg-c/small.txt")).unwrap(), pkg_c_small);
    assert_eq!(
        fs::read(dest.join("pkg-c/chunked.bin")).unwrap(),
        pkg_c_chunked
    );
    {
        let repo = Repo::open(&dest, LockMode::Read).unwrap();
        assert_hydrated_in_store_and_wc(&repo, "pkg-c/small.txt", &pkg_c_small);
        assert_hydrated_in_store_and_wc(&repo, "pkg-c/chunked.bin", &pkg_c_chunked);
        assert_no_temp_files_in_objects(&repo);
    }
}

#[test]
fn failed_sparse_hydration_discards_staged_batch_objects_and_skips_wc_state() {
    let tmp = TempDirGuard::new("batch-fail");
    let _env = configure_test_env(tmp.path());

    let staged_small = b"staged before smudge failure\n".to_vec();
    let staged_chunked = make_chunked_payload(0x4444);
    let broken_file = b"triggers failing smudge filter\n".to_vec();

    let bare = create_bare_upstream(
        tmp.path(),
        &[
            ("README.md", b"root readme\n"),
            (".gitattributes", b"pkg-fail/z-broken.txt filter=broken\n"),
            ("pkg-fail/a-small.txt", staged_small.as_slice()),
            ("pkg-fail/b-chunked.bin", staged_chunked.as_slice()),
            ("pkg-fail/z-broken.txt", broken_file.as_slice()),
        ],
    );

    let dest = clone_partial_sparse(tmp.path(), &bare, "cloned-fail");

    // Configure a smudge filter that always fails so hydrate_promisor_entries
    // stages a-small.txt and b-chunked.bin into the FsStoreBatch first and then
    // errors during pending_smudge for z-broken.txt.
    run_git(&dest, &["config", "filter.broken.smudge", "exit 1"]);
    run_git(&dest, &["config", "filter.broken.required", "true"]);

    let repo = Repo::open(&dest, LockMode::Write).unwrap();
    let git = Git::find(repo.root()).unwrap();
    let cfg = read_uncached(&git).unwrap();
    let tree_id = current_wc_tree(&repo).unwrap().unwrap();

    let (small_id, _) = expected_object_id(&repo, &staged_small);
    let (chunked_id, chunk_ids) = expected_object_id(&repo, &staged_chunked);
    assert!(!repo.store().contains(&small_id).unwrap());
    assert!(!repo.store().contains(&chunked_id).unwrap());

    let wc_before = WcState::load(&repo).unwrap();
    assert!(!wc_before
        .records
        .contains_key(b"pkg-fail/a-small.txt".as_slice()));

    let err = hydrate_in_cone_promisor_entries(&repo, &git, &cfg, Some(&tree_id), &[], |_| true)
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        !msg.is_empty(),
        "expected hydration error from failing smudge filter"
    );

    // Because hydration runs inside repo.with_store_batch, dropping the batch
    // on error must discard all staged objects and leave no temp files behind.
    assert!(
        !repo.store().contains(&small_id).unwrap(),
        "uncommitted small object should not persist after failed batch"
    );
    assert!(
        !repo.store().contains(&chunked_id).unwrap(),
        "uncommitted chunked manifest should not persist after failed batch"
    );
    for chunk_id in &chunk_ids {
        assert!(
            !repo.store().contains(chunk_id).unwrap(),
            "uncommitted chunk {chunk_id} should not persist after failed batch"
        );
    }
    assert_no_temp_files_in_objects(&repo);

    let wc_after = WcState::load(&repo).unwrap();
    assert_eq!(wc_after.records, wc_before.records);
}

#[test]
fn sparse_list_reuses_warm_config_cache_without_uncached_reads() {
    let tmp = TempRepo::new_colocated("list-warm");
    let cache_path = tmp.config_cache_path();
    assert!(
        cache_path.is_file(),
        "ord init should warm .ord/git/config-cache"
    );
    let cache_before = fs::read(&cache_path).unwrap();

    let (ctx_json, stdout_json, _stderr_json) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(&SparseCommand::List(SparseListArgs::default()), &ctx_json)
        .expect("ord git sparse list --json should succeed");
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "warm config-cache sparse list --json must perform 0 uncached Git config reads"
    );
    let json_text = String::from_utf8(stdout_json.take_bytes()).unwrap();
    assert!(
        json_text.contains("\"sparse_checkout\":false"),
        "expected disabled sparse_checkout JSON, got: {json_text}"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "read-only sparse list must not modify .ord/git/config-cache"
    );

    let (ctx_plain, stdout_plain, _stderr_plain) = tmp.ctx(Presentation::plain());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(&SparseCommand::List(SparseListArgs::default()), &ctx_plain)
        .expect("ord git sparse list should succeed");
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "warm config-cache sparse list must perform 0 uncached Git config reads"
    );
    assert_eq!(
        String::from_utf8(stdout_plain.take_bytes()).unwrap(),
        "Sparse checkout is disabled.\n"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "read-only sparse list must not modify .ord/git/config-cache"
    );
}

#[test]
fn sparse_mutations_refresh_config_cache_for_subsequent_list() {
    let tmp = TempRepo::new_colocated("mutations-warm");

    // 1. `ord git sparse set dir-a` enables sparse checkout and refreshes config-cache.
    let (ctx_set, stdout_set, _) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(
        &SparseCommand::Set(SparseSetArgs {
            no_cone: false,
            paths: vec!["dir-a".to_owned()],
        }),
        &ctx_set,
    )
    .expect("sparse set should succeed");
    #[cfg(debug_assertions)]
    assert!(
        git_config::read_uncached_count() <= 1,
        "sparse set should refresh config at most once, got {}",
        git_config::read_uncached_count()
    );
    let set_json = String::from_utf8(stdout_set.take_bytes()).unwrap();
    assert!(
        set_json.contains("\"sparse_checkout\":true") && set_json.contains("\"dir-a\""),
        "unexpected sparse set JSON: {set_json}"
    );
    assert!(tmp.repo_dir.join("dir-a/a.txt").is_file());
    assert!(!tmp.repo_dir.join("dir-b/b.txt").exists());

    // Subsequent `list` hits refreshed cache with 0 uncached reads and sees sparse_checkout=true.
    let (ctx_list1, stdout_list1, _) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(&SparseCommand::List(SparseListArgs::default()), &ctx_list1)
        .expect("sparse list after set should succeed");
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "sparse list after set must hit warm config-cache with 0 uncached reads"
    );
    let list1_json = String::from_utf8(stdout_list1.take_bytes()).unwrap();
    assert!(
        list1_json.contains("\"sparse_checkout\":true") && list1_json.contains("\"dir-a\""),
        "unexpected sparse list JSON after set: {list1_json}"
    );

    // 2. `ord git sparse add dir-b` keeps config-cache warm and consistent.
    let (ctx_add, stdout_add, _) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(
        &SparseCommand::Add(SparseAddArgs {
            paths: vec!["dir-b".to_owned()],
        }),
        &ctx_add,
    )
    .expect("sparse add should succeed");
    #[cfg(debug_assertions)]
    assert!(
        git_config::read_uncached_count() <= 1,
        "sparse add should refresh config at most once, got {}",
        git_config::read_uncached_count()
    );
    let add_json = String::from_utf8(stdout_add.take_bytes()).unwrap();
    assert!(
        add_json.contains("\"sparse_checkout\":true") && add_json.contains("\"dir-b\""),
        "unexpected sparse add JSON: {add_json}"
    );
    assert!(tmp.repo_dir.join("dir-a/a.txt").is_file());
    assert!(tmp.repo_dir.join("dir-b/b.txt").is_file());

    let (ctx_list2, stdout_list2, _) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(&SparseCommand::List(SparseListArgs::default()), &ctx_list2)
        .expect("sparse list after add should succeed");
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "sparse list after add must hit warm config-cache with 0 uncached reads"
    );
    let list2_json = String::from_utf8(stdout_list2.take_bytes()).unwrap();
    assert!(
        list2_json.contains("\"sparse_checkout\":true") && list2_json.contains("\"dir-b\""),
        "unexpected sparse list JSON after add: {list2_json}"
    );

    // 3. `ord git sparse disable` disables sparse checkout and refreshes config-cache.
    let (ctx_disable, stdout_disable, _) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(
        &SparseCommand::Disable(SparseDisableArgs::default()),
        &ctx_disable,
    )
    .expect("sparse disable should succeed");
    #[cfg(debug_assertions)]
    assert!(
        git_config::read_uncached_count() <= 1,
        "sparse disable should refresh config at most once, got {}",
        git_config::read_uncached_count()
    );
    let disable_json = String::from_utf8(stdout_disable.take_bytes()).unwrap();
    assert!(
        disable_json.contains("\"sparse_checkout\":false"),
        "unexpected sparse disable JSON: {disable_json}"
    );

    let (ctx_list3, stdout_list3, _) = tmp.ctx(Presentation::json());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    git_sparse(&SparseCommand::List(SparseListArgs::default()), &ctx_list3)
        .expect("sparse list after disable should succeed");
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "sparse list after disable must hit warm config-cache with 0 uncached reads"
    );
    let list3_json = String::from_utf8(stdout_list3.take_bytes()).unwrap();
    assert!(
        list3_json.contains("\"sparse_checkout\":false"),
        "unexpected sparse list JSON after disable: {list3_json}"
    );

    // 4. `ord git sparse init` also leaves config-cache warm with sparse_checkout=true.
    let (ctx_init, _, _) = tmp.ctx(Presentation::json());
    git_sparse(
        &SparseCommand::Init(SparseInitArgs {
            cone: true,
            no_cone: false,
        }),
        &ctx_init,
    )
    .expect("sparse init should succeed");
    let (ctx_check, _, _) = tmp.ctx(Presentation::plain());
    let repo = ctx_check.open_repo(LockMode::Read).unwrap();
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    let FoundGitConfig::Ready(_, cfg) = git_config::find_and_read_read_only(&repo).unwrap() else {
        panic!("expected Ready git config");
    };
    assert!(cfg.sparse_checkout, "cache should reflect sparse init");
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "find_and_read_read_only after sparse init must hit warm config-cache"
    );
}
