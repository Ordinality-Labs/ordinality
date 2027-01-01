//! Unit tests for [`pqvcs_cli_test_support::git::SharedTemplateCache`].

use std::fs::{self, OpenOptions};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_git::git::config::{find_and_read, read_cache, FoundGitConfig};
use pqvcs_cli_test_support::git::{
    init_default_in_process, init_git, isolate_git_env, SharedTemplateCache,
};
use pqvcs_cli_test_support::TestDir;

#[test]
fn concurrent_lock_contention_builds_template_once() {
    let root = TestDir::new("tpl-cache-contention");
    let cache_root = root.path().join("cache");
    let build_count = Arc::new(AtomicUsize::new(0));
    let workers = 6usize;
    let barrier = Arc::new(Barrier::new(workers));

    let results: Vec<(String, String)> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            let cache_root = cache_root.clone();
            let build_count = Arc::clone(&build_count);
            let barrier = Arc::clone(&barrier);
            handles.push(scope.spawn(move || {
                let cache = SharedTemplateCache::open_at(cache_root, "run-contention").unwrap();
                barrier.wait();
                let (template, meta) = cache.get_or_init_with_metadata(
                    "shared-item",
                    None,
                    |ord| {
                        build_count.fetch_add(1, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(40));
                        fs::write(ord.work().join("marker.txt"), b"built-once\n").unwrap();
                        "meta-v1".to_owned()
                    },
                    |value| value.as_bytes().to_vec(),
                    |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
                );
                let case = template.instantiate("contention-case");
                let content = fs::read_to_string(case.work().join("marker.txt")).unwrap();
                (content, meta)
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });

    assert_eq!(
        build_count.load(Ordering::SeqCst),
        1,
        "concurrent callers must build the cached template exactly once"
    );
    for (content, meta) in results {
        assert_eq!(content, "built-once\n");
        assert_eq!(meta, "meta-v1");
    }
}

#[test]
fn staging_directory_is_cleaned_up_on_builder_panic_and_subsequent_build_succeeds() {
    let root = TestDir::new("tpl-cache-panic");
    let cache_root = root.path().join("cache");
    let cache = SharedTemplateCache::open_at(cache_root, "run-panic").unwrap();

    let panicked = catch_unwind(AssertUnwindSafe(|| {
        cache.get_or_init("panic-key", |ord| {
            fs::write(ord.work().join("partial.txt"), b"partial").unwrap();
            panic!("simulated template builder failure");
        });
    }));
    assert!(panicked.is_err(), "builder panic must propagate");

    let staging_entries: Vec<_> = fs::read_dir(cache.scope_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".staging-"))
        })
        .collect();
    assert!(
        staging_entries.is_empty(),
        "staging directories must be removed on panic: {staging_entries:?}"
    );
    assert!(
        !cache.scope_dir().join("panic-key.ready").exists(),
        "ready marker must not exist after builder panic"
    );
    assert!(
        !cache.scope_dir().join("panic-key").exists(),
        "target directory must not exist after builder panic"
    );

    let template = cache.get_or_init("panic-key", |ord| {
        fs::write(ord.work().join("ok.txt"), b"recovered\n").unwrap();
    });
    let case = template.instantiate("panic-recovery");
    assert_eq!(
        fs::read_to_string(case.work().join("ok.txt")).unwrap(),
        "recovered\n"
    );
}

#[test]
fn cached_template_rebases_warm_config_cache_across_directories() {
    let root = TestDir::new("tpl-cache-config-rebase");
    let cache_root = root.path().join("cache");
    let cache = SharedTemplateCache::open_at(cache_root, "run-rebase").unwrap();

    let template = cache.get_or_init("warm-colocated", |ord| {
        init_git(ord, "false");
        init_default_in_process(ord);
    });

    let cached_cache = read_cache(&template.work().join(".ord/git/config-cache"))
        .expect("published cached template should carry a warm config-cache");
    assert_eq!(
        cached_cache.git_dir,
        template.work().join(".git"),
        "published config-cache git_dir must point at published cache directory, not staging"
    );
    assert_eq!(
        cached_cache.home.as_deref(),
        Some(template.dir().as_os_str().as_encoded_bytes()),
        "published config-cache home must point at published cache root"
    );

    let case = template.instantiate("rebase-case");
    let rebased = read_cache(&case.work().join(".ord/git/config-cache"))
        .expect("instantiated case should carry a warm rebased config-cache");
    assert_eq!(rebased.git_dir, case.work().join(".git"));
    assert_eq!(
        rebased.home.as_deref(),
        Some(case.dir().as_os_str().as_encoded_bytes())
    );

    let _env = isolate_git_env(&case);
    let repo = Repo::open(&case.work(), LockMode::Read).unwrap();
    let found = find_and_read(&repo).unwrap();
    assert!(
        matches!(found, FoundGitConfig::Ready(..)),
        "rebased config-cache should load cleanly in the instantiated case"
    );
}

#[test]
fn stale_run_pruning_removes_unlocked_scopes_and_preserves_active_scopes() {
    let root = TestDir::new("tpl-cache-prune");
    let cache_root = root.path().join("cache");

    let stale_dir = cache_root.join("stale-run");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("leftover.txt"), b"stale").unwrap();
    fs::write(cache_root.join("stale-run.lock"), b"").unwrap();

    let active_dir = cache_root.join("active-run");
    fs::create_dir_all(&active_dir).unwrap();
    fs::write(active_dir.join("live.txt"), b"active").unwrap();
    let active_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cache_root.join("active-run.lock"))
        .unwrap();
    active_lock.lock_shared().unwrap();

    let _current = SharedTemplateCache::open_at(cache_root.clone(), "current-run").unwrap();

    assert!(
        !stale_dir.exists(),
        "unlocked stale run directory must be pruned"
    );
    assert!(
        active_dir.is_dir(),
        "active run directory with held shared lock must be preserved"
    );
    assert!(
        cache_root.join("current-run").is_dir(),
        "current run directory must be preserved"
    );

    drop(active_lock);

    let _next = SharedTemplateCache::open_at(cache_root.clone(), "next-run").unwrap();
    assert!(
        !active_dir.exists(),
        "previously active run directory must be pruned once its lock is released"
    );
}
