//! Cross-process on-disk cache for pre-initialized Git [`RepoTemplate`]
//! fixtures.
//!
//! Under one-test-per-process runners such as `cargo nextest`, process-local
//! `OnceLock<RepoTemplate>` caches rebuild every template in every worker.
//! This module caches published templates under `pqvcs_cli_core::test_tmp::temp_root()`,
//! keyed by template name, schema version, current test executable metadata,
//! and resolved Git version. Concurrent workers coordinate via a
//! per-fingerprint lockfile and atomic directory publish, keeping published
//! templates strictly read-only.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_keystore::device_entry_name;

use super::config_cache::rebase_config_cache_in_place;
use super::{
    git_executable, git_version_text, init_colocated_in_process, init_git, save_message_in_process,
    RepoTemplate,
};
use crate::{key_store, shared_keys, OrdHarness};

/// Bump whenever the layout or initialization of any disk-cached template
/// changes so workers automatically miss older cached directories.
const TEMPLATE_SCHEMA_VERSION: &str = "v1";

/// Environment variable that disables cross-process disk caching of Git test
/// templates for debugging. Any non-empty trimmed value other than `"0"`
/// disables disk caching.
pub const DISABLE_TEMPLATE_CACHE_ENV: &str = "ORD_TEST_DISABLE_TEMPLATE_CACHE";

const READY_MARKER_FILE: &str = ".ready";
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);
const LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(60);
const STALE_LOCK_AGE: Duration = Duration::from_secs(60);

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

static PROCESS_FINGERPRINT_PREFIX: LazyLock<String> = LazyLock::new(|| {
    let mut parts = String::new();
    parts.push_str("schema=");
    parts.push_str(TEMPLATE_SCHEMA_VERSION);
    parts.push('\n');

    if let Ok(exe) = std::env::current_exe() {
        let exe_path = fs::canonicalize(&exe).unwrap_or(exe);
        parts.push_str("exe=");
        parts.push_str(&exe_path.to_string_lossy());
        parts.push('\n');
        if let Ok(meta) = fs::metadata(&exe_path) {
            parts.push_str(&format!("exe_len={}\n", meta.len()));
            if let Ok(modified) = meta.modified()
                && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
            {
                parts.push_str(&format!("exe_mtime_ns={}\n", dur.as_nanos()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                parts.push_str(&format!("exe_dev={}\nexe_ino={}\n", meta.dev(), meta.ino()));
            }
        }
    }

    parts.push_str("git_exe=");
    parts.push_str(&git_executable().to_string_lossy());
    parts.push('\n');
    parts.push_str("git_version=");
    parts.push_str(git_version_text());
    parts.push('\n');
    if let Some(path_env) = std::env::var_os("PATH") {
        parts.push_str("path=");
        parts.push_str(&path_env.to_string_lossy());
        parts.push('\n');
    }
    if let Some(ord_git) = std::env::var_os("ORD_GIT") {
        parts.push_str("ord_git=");
        parts.push_str(&ord_git.to_string_lossy());
        parts.push('\n');
    }
    parts
});

fn env_truthy(value: Option<&OsStr>) -> bool {
    value.is_some_and(|raw| {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

/// Returns `true` when cross-process on-disk template caching is disabled via
/// [`DISABLE_TEMPLATE_CACHE_ENV`].
pub(crate) fn disk_cache_disabled() -> bool {
    env_truthy(std::env::var_os(DISABLE_TEMPLATE_CACHE_ENV).as_deref())
}

/// Computes the deterministic cache fingerprint for `template_name`.
pub(crate) fn template_fingerprint(template_name: &str) -> String {
    let mut payload = String::with_capacity(
        PROCESS_FINGERPRINT_PREFIX
            .len()
            .saturating_add(template_name.len())
            .saturating_add(16),
    );
    payload.push_str("template=");
    payload.push_str(template_name);
    payload.push('\n');
    payload.push_str(&PROCESS_FINGERPRINT_PREFIX);

    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, payload.as_bytes());
    let digest = id.digest();
    let prefix = digest.get(..16).unwrap_or(digest);
    hex::encode(prefix)
}

fn cache_user_tag() -> String {
    let raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "default".to_owned());
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if sanitized.is_empty() {
        "default".to_owned()
    } else {
        sanitized
    }
}

/// Returns the root directory storing cross-process cached Git test templates.
pub(crate) fn cache_root() -> PathBuf {
    pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("pqvcs-cli-git-template-cache-{}", cache_user_tag()))
}

fn ready_marker_matches(dir: &Path, fingerprint: &str) -> bool {
    fs::read_to_string(dir.join(READY_MARKER_FILE))
        .is_ok_and(|contents| contents.trim() == fingerprint)
}

struct LockGuard(PathBuf);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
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
        if self.armed && self.path.exists() {
            let _ = set_tree_writable(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn try_remove_stale_lock(lock_path: &Path) {
    let Ok(meta) = fs::metadata(lock_path) else {
        return;
    };
    let Ok(modified) = meta.modified() else {
        return;
    };
    let Ok(age) = SystemTime::now().duration_since(modified) else {
        return;
    };
    if age >= STALE_LOCK_AGE {
        let _ = fs::remove_file(lock_path);
    }
}

fn acquire_lock_or_hit(lock_path: &Path, final_dir: &Path, fingerprint: &str) -> Option<LockGuard> {
    let deadline = Instant::now() + LOCK_ACQUIRE_TIMEOUT;
    loop {
        if ready_marker_matches(final_dir, fingerprint) {
            return None;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "pid={}", std::process::id());
                return Some(LockGuard(lock_path.to_path_buf()));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if ready_marker_matches(final_dir, fingerprint) {
                    return None;
                }
                try_remove_stale_lock(lock_path);
                if Instant::now() >= deadline {
                    // Recover from an abandoned lock rather than hanging forever.
                    let _ = fs::remove_file(lock_path);
                } else {
                    thread::sleep(LOCK_POLL_INTERVAL);
                }
            }
            Err(err) => {
                panic!(
                    "failed to create template cache lockfile {}: {err}",
                    lock_path.display()
                );
            }
        }
    }
}

fn set_tree_writable(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(root) {
            if meta.is_dir() {
                let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
            } else if meta.is_file() {
                let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(meta) = fs::symlink_metadata(root) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(root, perms);
            }
        }
    }
    if root.is_dir() {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                set_tree_writable(&path)?;
            } else if ft.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                }
                #[cfg(windows)]
                {
                    if let Ok(meta) = fs::metadata(&path) {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(&path, perms);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn set_dir_readonly(dir: &Path, private_keys: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = if private_keys { 0o500 } else { 0o555 };
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode))?;
    }
    #[cfg(not(unix))]
    let _ = (dir, private_keys);
    Ok(())
}

fn set_tree_readonly_contents(root: &Path, private_keys: bool) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let path = entry.path();
        let ft = entry.file_type()?;
        let is_key_subtree = private_keys || name == "device-keys" || name == "sign-keys";
        if ft.is_dir() {
            set_tree_readonly_contents(&path, is_key_subtree)?;
            set_dir_readonly(&path, is_key_subtree)?;
        } else if ft.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if is_key_subtree {
                    0o400
                } else {
                    let current = fs::metadata(&path)?.permissions().mode();
                    (current & !0o222) | 0o444
                };
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            }
            #[cfg(windows)]
            {
                let mut perms = fs::metadata(&path)?.permissions();
                perms.set_readonly(true);
                fs::set_permissions(&path, perms)?;
            }
        }
    }
    Ok(())
}

/// Loads or builds a cross-process disk-cached [`RepoTemplate`] identified by
/// `template_name`.
///
/// When [`DISABLE_TEMPLATE_CACHE_ENV`] is enabled, bypasses the disk cache and
/// builds a process-local [`RepoTemplate`] sharing [`shared_keys`].
pub(crate) fn cached_repo_template(
    template_name: &str,
    init: impl FnOnce(&OrdHarness),
) -> RepoTemplate {
    if disk_cache_disabled() {
        return RepoTemplate::sharing_keys(template_name, shared_keys(), init);
    }

    let fingerprint = template_fingerprint(template_name);
    let root = cache_root();
    let entry_name = format!("{template_name}-{fingerprint}");
    let final_dir = root.join(&entry_name);

    // Lock-free fast path on cache hit.
    if ready_marker_matches(&final_dir, &fingerprint) {
        return RepoTemplate::from_persistent_dir(final_dir);
    }

    fs::create_dir_all(&root)
        .unwrap_or_else(|err| panic!("create template cache root {}: {err}", root.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
    }

    let lock_path = root.join(format!("{entry_name}.lock"));
    let Some(_lock_guard) = acquire_lock_or_hit(&lock_path, &final_dir, &fingerprint) else {
        return RepoTemplate::from_persistent_dir(final_dir);
    };

    // Double-check after acquiring the lock.
    if ready_marker_matches(&final_dir, &fingerprint) {
        return RepoTemplate::from_persistent_dir(final_dir);
    }

    let n = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging_dir = root.join(format!("{entry_name}.staging-{}-{n}", std::process::id()));
    if staging_dir.exists() {
        let _ = set_tree_writable(&staging_dir);
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir)
        .unwrap_or_else(|err| panic!("create staging dir {}: {err}", staging_dir.display()));
    let mut staging_guard = StagingGuard::new(staging_dir.clone());

    let ord = OrdHarness::in_staging_dir(staging_dir.clone());
    // Pre-create the default device key inside the template's own device-keys
    // directory so every worker's instantiated harness shares valid read-only
    // signing keys with the cached `.ord` operation log.
    key_store(&ord)
        .load_or_create(
            device_entry_name(pqvcs_kernel::crypto::default_composite_algorithm()),
            Profile::Default,
        )
        .expect("create template device key");

    init(&ord);
    drop(ord);

    rebase_config_cache_in_place(&staging_dir, &final_dir);
    fs::write(
        staging_dir.join(READY_MARKER_FILE),
        format!("{fingerprint}\n"),
    )
    .unwrap_or_else(|err| {
        panic!(
            "write template ready marker in {}: {err}",
            staging_dir.display()
        )
    });
    // Mark all files and subdirectories read-only before atomic publication,
    // keeping `staging_dir` itself writable until after `rename_with_retry`:
    // on macOS (BSD/APFS), `rename(2)` on a directory without write permission
    // (`0o555`) fails with `EACCES`.
    set_tree_readonly_contents(&staging_dir, false).unwrap_or_else(|err| {
        panic!(
            "mark template staging contents read-only {}: {err}",
            staging_dir.display()
        )
    });

    match rename_with_retry(&staging_dir, &final_dir) {
        Ok(()) => {
            staging_guard.disarm();
            set_dir_readonly(&final_dir, false).unwrap_or_else(|err| {
                panic!(
                    "mark published template dir read-only {}: {err}",
                    final_dir.display()
                )
            });
            RepoTemplate::from_persistent_dir(final_dir)
        }
        Err(err) => {
            if ready_marker_matches(&final_dir, &fingerprint) {
                // Another worker published the same fingerprinted template first.
                RepoTemplate::from_persistent_dir(final_dir)
            } else {
                panic!(
                    "failed to publish template {} -> {}: {err}",
                    staging_dir.display(),
                    final_dir.display()
                );
            }
        }
    }
}

static BARE_GIT_REPO: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_REPO: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_SAVE_REPO: OnceLock<RepoTemplate> = OnceLock::new();

fn bare_git_template() -> &'static RepoTemplate {
    BARE_GIT_REPO.get_or_init(|| {
        cached_repo_template("shared-bare-git-repo", |ord| {
            init_git(ord, "false");
        })
    })
}

/// Instantiates a fresh non-colocated Git repository matching
/// `init_git(&ord, "false")` from a cross-process disk-cached [`RepoTemplate`].
pub fn git_repo(name: &str) -> OrdHarness {
    bare_git_template().instantiate(name)
}

/// Like [`git_repo`], rooted in an executable temp directory so child
/// processes can execute fixture hook scripts from the worktree.
pub fn git_repo_executable(name: &str) -> OrdHarness {
    bare_git_template().instantiate_executable(name)
}

/// Instantiates a fresh colocated repository (`init_git(..., "false")` +
/// in-process `ord init` equivalent) from a cross-process disk-cached
/// [`RepoTemplate`].
pub fn colocated_repo(name: &str) -> OrdHarness {
    COLOCATED_REPO
        .get_or_init(|| {
            cached_repo_template("shared-colocated-repo", |ord| {
                init_colocated_in_process(ord);
            })
        })
        .instantiate(name)
}

/// Instantiates a fresh colocated repository with one baseline `ord save`
/// (`note.txt = "first\n"`, message `"first"`) built in-process from a
/// cross-process disk-cached [`RepoTemplate`].
pub fn colocated_with_save_repo(name: &str) -> OrdHarness {
    COLOCATED_WITH_SAVE_REPO
        .get_or_init(|| {
            cached_repo_template("shared-colocated-saved-repo", |ord| {
                init_colocated_in_process(ord);
                fs::write(ord.work().join("note.txt"), b"first\n").unwrap();
                save_message_in_process(ord, "first", false);
            })
        })
        .instantiate(name)
}
