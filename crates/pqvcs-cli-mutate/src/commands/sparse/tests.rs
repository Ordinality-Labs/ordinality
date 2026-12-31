use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli_git::git::config::{self as git_config, FoundGitConfig};

use super::{
    dir_may_match_cone_dirs, git_sparse, path_matches_cone_dirs, SparseAddArgs, SparseCommand,
    SparseDisableArgs, SparseInitArgs, SparseListArgs, SparseSetArgs,
};
use crate::commands::init::{self, InitArgs};
use crate::commands::RunContext;
use crate::repo::LockMode;
use crate::term::Presentation;
use pqvcs_cli_runtime::OutputBuffer;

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
    let out = Command::new("git")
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
