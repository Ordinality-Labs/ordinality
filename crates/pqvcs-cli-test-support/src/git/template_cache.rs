//! Run-scoped, cross-process shared template cache for [`super::RepoTemplate`].
//!
//! Sharded property tests run each shard in a separate OS process under
//! `cargo nextest`. This module coordinates one-time template builds per run
//! scope using an exclusive file lock (`std::fs::File::lock`), atomic staging
//! publication, a completion marker written only after publication finishes,
//! and automatic pruning of stale run directories from finished runs.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use pqvcs_kernel::atomic_rename::{
    atomic_publish_file, is_busy_error, rename_with_retry, AtomicPublishOptions,
};
use pqvcs_kernel::hash::HashAlgorithm;

use super::config_cache::rebase_moved_config_cache_paths;
use super::{RepoTemplate, TemplateBacking};
use crate::OrdHarness;

const CACHE_SUBDIR: &str = "ord-tpl-cache";
const META_FILE: &str = "meta.bin";
const WINDOWS_RETRY_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 200];

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);
static GLOBAL_CACHE: OnceLock<SharedTemplateCache> = OnceLock::new();

/// A run-scoped, cross-process template cache rooted at `<cache_root>/<scope>`.
///
/// While alive, holds a shared lock on `<cache_root>/<scope>.lock` so
/// concurrent or later runs never prune this active run scope.
pub struct SharedTemplateCache {
    scope_dir: PathBuf,
    _scope_lock: File,
}

impl SharedTemplateCache {
    /// Returns the process-wide shared template cache rooted under
    /// [`pqvcs_cli_core::test_tmp::temp_root`], scoped by `NEXTEST_RUN_ID` or the
    /// current test executable fingerprint.
    pub fn global() -> &'static Self {
        GLOBAL_CACHE.get_or_init(|| {
            let scope = resolve_run_scope(
                std::env::var_os("NEXTEST_RUN_ID").as_deref(),
                std::env::current_exe().ok().as_deref(),
            );
            let preferred_root = pqvcs_cli_core::test_tmp::temp_root().join(CACHE_SUBDIR);
            Self::open_at(preferred_root, &scope).unwrap_or_else(|_| {
                let fallback_root = std::env::temp_dir().join(CACHE_SUBDIR);
                Self::open_at(fallback_root, &scope)
                    .expect("initialize shared template cache under temp_dir")
            })
        })
    }

    /// Opens or initializes a shared template cache at `cache_root` for `scope`,
    /// holding a shared liveness lock on `<cache_root>/<scope>.lock` and pruning
    /// stale unlocked sibling run scopes.
    pub fn open_at(cache_root: PathBuf, scope: &str) -> io::Result<Self> {
        validate_key("run scope", scope);
        crate::register_runtime_hooks();
        fs::create_dir_all(&cache_root)?;

        let lock_path = cache_root.join(format!("{scope}.lock"));
        let scope_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        scope_lock.lock_shared()?;

        let scope_dir = cache_root.join(scope);
        fs::create_dir_all(&scope_dir)?;
        prune_stale_run_scopes(&cache_root, scope);

        Ok(Self {
            scope_dir,
            _scope_lock: scope_lock,
        })
    }

    /// Directory holding published templates for this run scope.
    pub fn scope_dir(&self) -> &Path {
        &self.scope_dir
    }

    /// Returns a cached [`RepoTemplate`] for `key`, building and publishing it
    /// atomically under an exclusive sibling file lock if not yet ready.
    pub fn get_or_init(&self, key: &str, init: impl FnOnce(&OrdHarness)) -> RepoTemplate {
        self.get_or_init_inner(
            key,
            None,
            |ord| {
                init(ord);
            },
            |()| Vec::new(),
            |_| (),
        )
        .0
    }

    /// Returns a cached [`RepoTemplate`] and decoded metadata `M` for `key`,
    /// optionally seeding the staging directory's key directories from
    /// `keys_from` when building.
    pub fn get_or_init_with_metadata<M>(
        &self,
        key: &str,
        keys_from: Option<&RepoTemplate>,
        init: impl FnOnce(&OrdHarness) -> M,
        encode: impl FnOnce(&M) -> Vec<u8>,
        decode: impl FnOnce(&[u8]) -> M,
    ) -> (RepoTemplate, M) {
        let key_dirs = keys_from.map(|template| (template.key_dir(), template.sign_key_dir()));
        self.get_or_init_inner(
            key,
            key_dirs
                .as_ref()
                .map(|(dev, sign)| (dev.as_path(), sign.as_path())),
            init,
            encode,
            decode,
        )
    }

    fn get_or_init_inner<M>(
        &self,
        key: &str,
        keys_from: Option<(&Path, &Path)>,
        init: impl FnOnce(&OrdHarness) -> M,
        encode: impl FnOnce(&M) -> Vec<u8>,
        decode: impl FnOnce(&[u8]) -> M,
    ) -> (RepoTemplate, M) {
        validate_key("template key", key);

        let target_dir = self.scope_dir.join(key);
        let ready_path = self.scope_dir.join(format!("{key}.ready"));

        if is_published(&target_dir, &ready_path) {
            return load_published(&target_dir, decode);
        }

        let lock_path = self.scope_dir.join(format!("{key}.lock"));
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap_or_else(|err| panic!("open template lock {}: {err}", lock_path.display()));
        lock_file
            .lock()
            .unwrap_or_else(|err| panic!("lock template {}: {err}", lock_path.display()));

        if is_published(&target_dir, &ready_path) {
            drop(lock_file);
            return load_published(&target_dir, decode);
        }

        if target_dir.exists() {
            remove_dir_all_with_retry(&target_dir).unwrap_or_else(|err| {
                panic!(
                    "remove incomplete cached template {}: {err}",
                    target_dir.display()
                )
            });
        }
        if ready_path.exists() {
            let _ = fs::remove_file(&ready_path);
        }

        let staging_id = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let staging_dir = self.scope_dir.join(format!(
            ".staging-{key}-{}-{staging_id}",
            std::process::id()
        ));
        if staging_dir.exists() {
            let _ = remove_dir_all_with_retry(&staging_dir);
        }
        fs::create_dir_all(&staging_dir).unwrap_or_else(|err| {
            panic!("create staging dir {}: {err}", staging_dir.display());
        });
        let mut staging_guard = StagingGuard::new(staging_dir.clone());

        let ord = OrdHarness::in_existing_dir(staging_dir.clone());
        if let Some((src_dev, src_sign)) = keys_from {
            copy_key_dir(src_dev, &ord.key_dir());
            copy_key_dir(src_sign, &ord.sign_key_dir());
        }

        let metadata = init(&ord);
        let staging_work = ord.work();
        drop(ord);

        let meta_bytes = encode(&metadata);
        fs::write(staging_dir.join(META_FILE), &meta_bytes).unwrap_or_else(|err| {
            panic!(
                "write template metadata {}: {err}",
                staging_dir.join(META_FILE).display()
            )
        });

        rename_dir_with_retry(&staging_dir, &target_dir).unwrap_or_else(|err| {
            panic!(
                "publish template {} -> {}: {err}",
                staging_dir.display(),
                target_dir.display()
            )
        });
        staging_guard.disarm();

        let target_work = target_dir.join("work");
        rebase_moved_config_cache_paths(&staging_work, &target_work, &staging_dir, &target_dir);

        atomic_publish_file(
            &ready_path,
            b"ready\n",
            AtomicPublishOptions::default().with_sync_parent_dir(false),
        )
        .unwrap_or_else(|err| {
            panic!(
                "publish template ready marker {}: {err}",
                ready_path.display()
            )
        });

        drop(lock_file);
        (cached_repo_template(target_dir), metadata)
    }
}

/// Derives a path-safe run scope identifier from `nextest_run_id` when set and
/// non-empty, or from a fingerprint of `exe_path`'s path, byte length, and
/// modification time when absent.
pub(crate) fn resolve_run_scope(nextest_run_id: Option<&OsStr>, exe_path: Option<&Path>) -> String {
    if let Some(raw) = nextest_run_id {
        let trimmed = raw.to_string_lossy();
        let trimmed = trimmed.trim();
        if !trimmed.is_empty() {
            return format!(
                "nxt-{}",
                short_hash(&[b"nextest-run-v1:", trimmed.as_bytes()])
            );
        }
    }

    if let Some(exe) = exe_path
        && let Ok(meta) = fs::metadata(exe)
    {
        let len_bytes = meta.len().to_le_bytes();
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0u128, |d| d.as_nanos())
            .to_le_bytes();
        return format!(
            "exe-{}",
            short_hash(&[
                b"exe-v1:",
                exe.as_os_str().as_encoded_bytes(),
                &len_bytes,
                &mtime_ns,
            ])
        );
    }

    let pid_bytes = std::process::id().to_le_bytes();
    format!("pid-{}", short_hash(&[b"pid-v1:", &pid_bytes]))
}

fn short_hash(parts: &[&[u8]]) -> String {
    let mut buf = Vec::new();
    for part in parts {
        buf.extend_from_slice(part);
        buf.push(0);
    }
    let digest = HashAlgorithm::Sha384.digest(&buf);
    let mut full = hex::encode(digest);
    full.truncate(16);
    full
}

fn validate_key(kind: &str, key: &str) {
    assert!(
        !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid {kind} {key:?}: must be non-empty ASCII [A-Za-z0-9_-]"
    );
}

fn is_published(target_dir: &Path, ready_path: &Path) -> bool {
    ready_path.is_file() && target_dir.is_dir()
}

fn load_published<M>(target_dir: &Path, decode: impl FnOnce(&[u8]) -> M) -> (RepoTemplate, M) {
    let meta_path = target_dir.join(META_FILE);
    let bytes = fs::read(&meta_path)
        .unwrap_or_else(|err| panic!("read template metadata {}: {err}", meta_path.display()));
    let metadata = decode(&bytes);
    (cached_repo_template(target_dir.to_path_buf()), metadata)
}

fn cached_repo_template(root: PathBuf) -> RepoTemplate {
    let work = root.join("work");
    let key_dir = root.join("device-keys");
    let sign_key_dir = root.join("sign-keys");
    RepoTemplate::from_backing(TemplateBacking::Cached {
        root,
        work,
        key_dir,
        sign_key_dir,
    })
}

fn copy_key_dir(from: &Path, to: &Path) {
    if !from.is_dir() {
        return;
    }
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let src = entry.path();
        let dst = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_key_dir(&src, &dst);
        } else {
            fs::copy(&src, &dst).unwrap();
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(to, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn prune_stale_run_scopes(cache_root: &Path, current_scope: &str) {
    let Ok(entries) = fs::read_dir(cache_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == current_scope || name_str.ends_with(".lock") {
            continue;
        }
        let path = entry.path();
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let lock_path = cache_root.join(format!("{name_str}.lock"));
        let Ok(lock_file) = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
        else {
            continue;
        };
        match lock_file.try_lock() {
            Ok(()) => {
                let _ = remove_dir_all_with_retry(&path);
                drop(lock_file);
                let _ = fs::remove_file(&lock_path);
            }
            Err(TryLockError::WouldBlock) | Err(TryLockError::Error(_)) => {}
        }
    }
}

fn rename_dir_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    let mut waits = WINDOWS_RETRY_BACKOFF_MS.iter();
    loop {
        match rename_with_retry(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if is_busy_error(&err) => {
                if let Some(&ms) = waits.next() {
                    std::thread::sleep(Duration::from_millis(ms));
                    continue;
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    }
}

fn remove_dir_all_with_retry(path: &Path) -> io::Result<()> {
    let mut waits = WINDOWS_RETRY_BACKOFF_MS.iter();
    loop {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) if is_busy_error(&err) => {
                if let Some(&ms) = waits.next() {
                    std::thread::sleep(Duration::from_millis(ms));
                    continue;
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    }
}

struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_dir_all_with_retry(&self.path);
        }
    }
}
