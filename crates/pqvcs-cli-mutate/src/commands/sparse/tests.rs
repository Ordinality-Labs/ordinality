use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::test_env::EnvGuard;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::read_uncached;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::commands::git::{clone_top, CloneArgs};
use crate::commands::RunContext;
use crate::repo::{LockMode, Repo};
use crate::wc::state::WcState;

use super::{
    current_wc_tree, dir_may_match_cone_dirs, git_sparse, hydrate_in_cone_promisor_entries,
    path_matches_cone_dirs, SparseAddArgs, SparseCommand, SparseDisableArgs, SparseSetArgs,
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

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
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
    fs::create_dir_all(&key_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let gitconfig = root.join("gitconfig");
    fs::write(
        &gitconfig,
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();

    let mut env = EnvGuard::new();
    env.set("ORD_KEY_DIR", key_dir.to_str().unwrap());
    env.set("PQVCS_KEY_DIR", key_dir.to_str().unwrap());
    env.set("ORD_CONFIG_HOME", cfg_dir.to_str().unwrap());
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.set("GIT_CONFIG_GLOBAL", gitconfig.to_str().unwrap());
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
