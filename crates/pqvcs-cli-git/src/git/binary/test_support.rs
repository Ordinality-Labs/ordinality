//! Isolated Git test helpers for unit tests across `pqvcs-cli*`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

pub use pqvcs_cli_core::env::EnvGuard;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Repository- and config-directing variables cleared for isolated test
/// Git invocations.
const ISOLATED_REMOVED_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_DEFAULT_HASH",
    "GIT_DEFAULT_REF_FORMAT",
    "GIT_TEMPLATE_DIR",
];

/// A temporary directory, removed on drop.
#[derive(Debug)]
pub struct TestDir(PathBuf);

impl TestDir {
    /// Makes a new empty disk-backed temporary directory for one test.
    ///
    /// Uses [`pqvcs_cli_core::test_tmp::executable_root`] so executable
    /// fixture scripts and hooks remain safe when Linux `/dev/shm` is
    /// mounted `noexec`.
    pub fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli_core::test_tmp::executable_root()
            .join(format!("pqvcs-git-test-{}-{n}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// Alias for [`Self::new`] expressing intent for executable fixture scripts.
    pub fn new_executable(name: &str) -> Self {
        Self::new(name)
    }

    /// The temporary directory's path.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes a fake Git script and returns its path.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn fake_git(dir: &Path, name: &str, _unix: &str, _windows: &str) -> PathBuf {
    #[cfg(windows)]
    let path = dir.join(format!("{name}.bat"));
    #[cfg(not(windows))]
    let path = dir.join(name);
    #[cfg(windows)]
    fs::write(&path, _windows).unwrap();
    #[cfg(not(windows))]
    {
        fs::write(&path, _unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

/// Points Git's user configuration at `home` and removes repository- and
/// config-directing variables inherited by this test process.
pub fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
    env.set("HOME", home);
    env.set("USERPROFILE", home);
    env.set("XDG_CONFIG_HOME", home.join(".config"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("GIT_AUTHOR_NAME", "Ord Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Ord Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in ISOLATED_REMOVED_VARS {
        env.remove(variable);
    }
}

/// Runs the real Git binary in a scratch repository, applying any active
/// thread-local environment overrides.
pub fn real_git(dir: &Path, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    pqvcs_cli_core::env::apply_to_command(&mut command);
    command.current_dir(dir).args(args).output().unwrap()
}

/// Single-quotes a path for a Unix shell script.
#[cfg(all(debug_assertions, not(windows)))]
#[doc(hidden)]
pub fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}
