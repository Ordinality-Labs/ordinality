use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{
    local_preferences_path, write_preferences, LayeredPreferences, PrefKey, Preferences,
};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::error::CliError;
use crate::run_context::RunContext;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "ord-run-ctx-cache-{tag}-{}-{}",
            std::process::id(),
            pqvcs_kernel::clock::SystemClock.now()
        ));
        fs::create_dir_all(&base).unwrap();
        Self(base)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

use pqvcs_kernel::clock::Clock;

#[test]
fn caches_discovered_repo_and_opens_directly_from_nested_dir() {
    let dir = TempDir::new("discover");
    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let _init_repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    drop(_init_repo);

    let nested = repo_root.join("a").join("b").join("c");
    fs::create_dir_all(&nested).unwrap();

    let discovered = Repo::discover_repo(&nested)
        .unwrap()
        .expect("repo should be discovered");
    assert_eq!(discovered.root, repo_root);
    assert_eq!(discovered.workspace_dir, repo_root.join(".ord"));
    assert_eq!(discovered.repo_dir, repo_root.join(".ord"));

    let ctx = RunContext::resolve_from(&nested, &[], None)
        .unwrap()
        .with_discovered_repo(Some(discovered));
    assert_eq!(
        ctx.discover_repo_dir().unwrap().as_deref(),
        Some(repo_root.join(".ord").as_path())
    );

    let opened = ctx.open_repo(LockMode::Read).unwrap();
    assert_eq!(opened.root(), repo_root.as_path());
    assert_eq!(opened.dir(), repo_root.join(".ord").as_path());
    drop(opened);

    let opened_no_oplog = ctx.open_repo_without_oplog_check(LockMode::Read).unwrap();
    assert_eq!(opened_no_oplog.root(), repo_root.as_path());
}

#[test]
fn cached_none_discovery_returns_no_repository() {
    let dir = TempDir::new("none");
    let ctx = RunContext::resolve_from(&dir.0, &[], None)
        .unwrap()
        .with_discovered_repo(None);
    assert_eq!(ctx.discover_repo_dir().unwrap(), None);
    let err = ctx.open_repo(LockMode::Read).unwrap_err();
    assert!(matches!(err, CliError::NoRepository), "got {err}");
}

#[test]
fn lazy_loads_caches_and_invalidates_layered_preferences() {
    let dir = TempDir::new("prefs");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cfg_home, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    let local_path = local_preferences_path(&repo_dir);
    let mut prefs = Preferences::new();
    prefs.set(PrefKey::DiffContext, "5".to_owned()).unwrap();
    write_preferences(&local_path, &prefs).unwrap();

    let ctx = RunContext::resolve_from(&repo_root, &[], None).unwrap();
    let first = ctx.layered_preferences(Some(&repo_dir)).unwrap();
    assert_eq!(
        first.configured_get(&PrefKey::DiffContext).map(|(v, _)| v),
        Some("5")
    );

    // Mutate disk preferences; cached RunContext still returns cached value until invalidated.
    prefs.set(PrefKey::DiffContext, "9".to_owned()).unwrap();
    write_preferences(&local_path, &prefs).unwrap();
    let cached = ctx.layered_preferences(Some(&repo_dir)).unwrap();
    assert_eq!(
        cached.configured_get(&PrefKey::DiffContext).map(|(v, _)| v),
        Some("5")
    );

    ctx.invalidate_preferences();
    let reloaded = ctx.layered_preferences(Some(&repo_dir)).unwrap();
    assert_eq!(
        reloaded
            .configured_get(&PrefKey::DiffContext)
            .map(|(v, _)| v),
        Some("9")
    );

    // Preloaded preferences attached via builder are returned without disk reads.
    let mut preloaded_local = Preferences::new();
    preloaded_local
        .set(PrefKey::DiffContext, "11".to_owned())
        .unwrap();
    let preloaded = LayeredPreferences::from_layers(Preferences::new(), preloaded_local);
    let ctx_preloaded = RunContext::resolve_from(&repo_root, &[], None)
        .unwrap()
        .with_layered_preferences(Some(repo_dir.clone()), preloaded);
    assert_eq!(
        ctx_preloaded
            .layered_preferences(Some(&repo_dir))
            .unwrap()
            .configured_get(&PrefKey::DiffContext)
            .map(|(v, _)| v),
        Some("11")
    );

    ctx_preloaded.invalidate_repo_cache();
    assert_eq!(
        ctx_preloaded
            .layered_preferences(Some(&repo_dir))
            .unwrap()
            .configured_get(&PrefKey::DiffContext)
            .map(|(v, _)| v),
        Some("9")
    );
}
