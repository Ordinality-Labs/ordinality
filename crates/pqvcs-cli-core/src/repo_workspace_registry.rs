//! Unsigned local workspace path registry (`.ord/workspaces`), managed
//! workspace directory resolution, strict target-path verification, and active
//! agent run lock checks for [`Repo`].

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions, TryLockError};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{flush_dir, io_err, open_file_nofollow, LockMode, Repo, DEFAULT_WORKSPACE_NAME};
use crate::repo_workspace::{read_workspace_pointer_from_file, FileAccess, WORKSPACE_POINTER_FILE};

/// Local unsigned registry file inside the primary `.ord` directory mapping
/// secondary workspace names to their canonical disk paths.
const WORKSPACE_REGISTRY_FILE: &str = "workspaces";

/// Format header line for `.ord/workspaces`.
const WORKSPACE_REGISTRY_HEADER: &str = "ord/workspace-registry/v1";

/// Maximum bytes read from `.ord/workspaces` (256 KiB).
const MAX_REGISTRY_BYTES: u64 = 262_144;

/// Environment override for the base directory holding managed agent workspaces.
const WORKSPACES_DIR_ENV: &str = "ORD_WORKSPACES_DIR";

/// Magic headers for `.ord/runs/<run>/metadata` used when probing active runs.
const RUN_META_V1_MAGIC: &[u8] = b"ord/run-meta/v1\0";
const RUN_META_V2_MAGIC: &[u8] = b"ord/run-meta/v2\0";
const RUN_META_V3_MAGIC: &[u8] = b"ord/run-meta/v3\0";
const MAX_RUN_META_BYTES: u64 = 65_536;
const MAX_RUN_META_MESSAGE_BYTES: usize = 4_096;
const MAX_RUN_META_COMMAND_ARGS: usize = 1_024;
const MAX_RUN_META_WORKSPACE_BYTES: usize = 1_024;

impl Repo {
    /// Returns the primary repository root directory (the parent of the shared
    /// `.ord` directory).
    pub fn primary_root(&self) -> Result<PathBuf, CliError> {
        self.dir()
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| CliError::Workspace("primary .ord directory has no parent".to_owned()))
    }

    /// Reads the unsigned local workspace path registry from `.ord/workspaces`.
    /// Returns an empty map when the file does not exist yet.
    pub(crate) fn read_workspace_registry(&self) -> Result<BTreeMap<String, PathBuf>, CliError> {
        let path = self.dir().join(WORKSPACE_REGISTRY_FILE);
        let (file, _) = match open_file_nofollow(&path, FileAccess::Read) {
            Ok(opened) => opened,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(io_err(&path, e)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_REGISTRY_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| io_err(&path, e))?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_REGISTRY_BYTES) {
            return Err(CliError::corrupt_local_metadata(
                &path,
                ".ord/workspaces exceeds maximum size",
            ));
        }
        parse_workspace_registry(&path, &bytes)
    }

    /// Looks up the registered disk path for secondary workspace `name`.
    pub fn lookup_workspace_path(&self, name: &str) -> Result<Option<PathBuf>, CliError> {
        let registry = self.read_workspace_registry()?;
        Ok(registry.get(name).cloned())
    }

    /// Records the canonical disk path for secondary workspace `name` in the
    /// local unsigned `.ord/workspaces` registry.
    pub fn register_workspace_path(&self, name: &str, ws_root: &Path) -> Result<(), CliError> {
        Self::validate_workspace_name(name)?;
        let canonical = canonical_or_absolute(ws_root)?;
        let raw_path = canonical.to_str().ok_or_else(|| {
            CliError::Workspace("workspace path must be valid UTF-8 to register".to_owned())
        })?;
        if raw_path.is_empty() || raw_path.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
            return Err(CliError::Workspace(
                "workspace path contains invalid control characters".to_owned(),
            ));
        }
        let _guard = self.lock_oplog(LockMode::Write)?;
        let mut registry = self.read_workspace_registry()?;
        registry.insert(name.to_owned(), canonical);
        self.write_workspace_registry(&registry)
    }

    /// Removes `name` from the local unsigned `.ord/workspaces` registry,
    /// returning its previously registered path if present.
    pub fn unregister_workspace_path(&self, name: &str) -> Result<Option<PathBuf>, CliError> {
        let _guard = self.lock_oplog(LockMode::Write)?;
        let mut registry = self.read_workspace_registry()?;
        let removed = registry.remove(name);
        if removed.is_some() {
            self.write_workspace_registry(&registry)?;
        }
        Ok(removed)
    }

    fn write_workspace_registry(
        &self,
        registry: &BTreeMap<String, PathBuf>,
    ) -> Result<(), CliError> {
        let path = self.dir().join(WORKSPACE_REGISTRY_FILE);
        let rendered = render_workspace_registry(registry)?;
        atomic_publish_file(
            &path,
            rendered.as_bytes(),
            AtomicPublishOptions::default()
                .with_temp_prefix("workspaces.tmp")
                .with_sync_parent_dir(false),
        )
        .map_err(|err| CliError::Io {
            path: err.path,
            source: err.source,
        })?;
        flush_dir(self.dir())
    }

    /// Computes the managed directory path for an isolated or ephemeral agent
    /// workspace `name`, guaranteed to lie outside the primary working tree so
    /// nested `.ord` directories never pollute working-copy scans.
    pub fn managed_workspace_path(&self, name: &str) -> Result<PathBuf, CliError> {
        Self::validate_workspace_name(name)?;
        let primary_root = canonical_or_absolute(&self.primary_root()?)?;
        let repo_id = hex::encode(self.config().repository);
        let base = resolve_managed_workspaces_base();
        let candidate = base.join(&repo_id).join(name);
        let abs_candidate = std::path::absolute(&candidate).map_err(|e| io_err(&candidate, e))?;
        if abs_candidate == primary_root
            || abs_candidate.starts_with(&primary_root)
            || primary_root.starts_with(&abs_candidate)
        {
            let fallback = std::env::temp_dir()
                .join("ord-workspaces")
                .join(&repo_id)
                .join(name);
            return std::path::absolute(&fallback).map_err(|e| io_err(&fallback, e));
        }
        Ok(abs_candidate)
    }

    /// Strictly verifies that `ws_root` is a real directory (not a symlink)
    /// whose `.ord/workspace` pointer matches `name` and points to this
    /// repository's primary `.ord` directory, and is not the primary root or
    /// any ancestor of it. Returns the canonicalized workspace root path.
    pub fn verify_registered_workspace_path(
        &self,
        name: &str,
        ws_root: &Path,
    ) -> Result<PathBuf, CliError> {
        if name == DEFAULT_WORKSPACE_NAME {
            return Err(CliError::Workspace(
                "cannot delete the default workspace".to_owned(),
            ));
        }
        Self::validate_workspace_name(name)?;

        let meta = fs::symlink_metadata(ws_root).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                CliError::Workspace(format!(
                    "registered workspace path '{}' no longer exists (was it moved or removed?)",
                    ws_root.display()
                ))
            } else {
                io_err(ws_root, e)
            }
        })?;
        if !meta.file_type().is_dir() {
            return Err(CliError::Workspace(format!(
                "refusing to delete '{}': path is not a regular directory",
                ws_root.display()
            )));
        }

        let canon_ws_root = fs::canonicalize(ws_root).map_err(|e| io_err(ws_root, e))?;
        let canon_primary_dir = fs::canonicalize(self.dir()).map_err(|e| io_err(self.dir(), e))?;
        let primary_root = self.primary_root()?;
        let canon_primary_root =
            fs::canonicalize(&primary_root).map_err(|e| io_err(&primary_root, e))?;

        if canon_ws_root == canon_primary_root || canon_primary_root.starts_with(&canon_ws_root) {
            return Err(CliError::Workspace(format!(
                "refusing to delete '{}': path overlaps the primary repository",
                canon_ws_root.display()
            )));
        }

        let pointer_path = canon_ws_root.join(".ord").join(WORKSPACE_POINTER_FILE);
        let (pointer_file, _) =
            open_file_nofollow(&pointer_path, FileAccess::Read).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    CliError::Workspace(format!(
                        "refusing to delete '{}': missing .ord/workspace pointer",
                        canon_ws_root.display()
                    ))
                } else {
                    io_err(&pointer_path, e)
                }
            })?;
        let pointer = read_workspace_pointer_from_file(&pointer_path, pointer_file)?;
        if pointer.name != name {
            return Err(CliError::Workspace(format!(
                "refusing to delete '{}': .ord/workspace belongs to workspace '{}', expected '{name}'",
                canon_ws_root.display(),
                pointer.name
            )));
        }
        let canon_pointer_primary =
            fs::canonicalize(&pointer.primary).map_err(|_| {
                CliError::Workspace(format!(
                    "refusing to delete '{}': .ord/workspace points to an inaccessible primary repository",
                    canon_ws_root.display()
                ))
            })?;
        if canon_pointer_primary != canon_primary_dir {
            return Err(CliError::Workspace(format!(
                "refusing to delete '{}': .ord/workspace points to a different repository",
                canon_ws_root.display()
            )));
        }
        Ok(canon_ws_root)
    }

    /// Returns `true` if any open agent run in `idx` currently holds an active
    /// lock and targets workspace `name`.
    pub fn has_active_agent_run_in_workspace(
        &self,
        idx: &OpIndex,
        name: &str,
    ) -> Result<bool, CliError> {
        for op in idx.ops() {
            if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
                continue;
            }
            let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
                continue;
            };
            let run_dir = self.dir().join("runs").join(hex::encode(run));
            let active_path = run_dir.join("active");
            let file = match OpenOptions::new().read(true).write(true).open(&active_path) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(&active_path, e)),
            };
            let is_active = match file.try_lock() {
                Ok(()) => {
                    drop(file);
                    false
                }
                Err(TryLockError::WouldBlock) => true,
                Err(TryLockError::Error(e)) => return Err(io_err(&active_path, e)),
            };
            if !is_active {
                continue;
            }
            let meta_path = run_dir.join("metadata");
            let ws_name =
                match regular_file::read_bounded_following_symlinks(&meta_path, MAX_RUN_META_BYTES)
                {
                    Ok(BoundedFile::Bytes(bytes)) => decode_run_metadata_workspace(&bytes)
                        .unwrap_or_else(|| DEFAULT_WORKSPACE_NAME.to_owned()),
                    _ => DEFAULT_WORKSPACE_NAME.to_owned(),
                };
            if ws_name == name {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn canonical_or_absolute(path: &Path) -> Result<PathBuf, CliError> {
    match fs::canonicalize(path) {
        Ok(canon) => Ok(canon),
        Err(_) => std::path::absolute(path).map_err(|e| io_err(path, e)),
    }
}

fn non_empty_env(name: &str) -> Option<PathBuf> {
    let val = crate::env::var_os(name)?;
    if val.is_empty() {
        None
    } else {
        Some(PathBuf::from(val))
    }
}

fn resolve_managed_workspaces_base() -> PathBuf {
    if let Some(dir) = non_empty_env(WORKSPACES_DIR_ENV) {
        return dir;
    }
    #[cfg(windows)]
    {
        if let Some(local) = non_empty_env("LOCALAPPDATA") {
            return local.join("ord").join("workspaces");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_DATA_HOME") {
            return xdg.join("ord").join("workspaces");
        }
        if let Some(home) = non_empty_env("HOME") {
            return home
                .join(".local")
                .join("share")
                .join("ord")
                .join("workspaces");
        }
    }
    std::env::temp_dir().join("ord-workspaces")
}

fn render_workspace_registry(registry: &BTreeMap<String, PathBuf>) -> Result<String, CliError> {
    let mut out = String::new();
    out.push_str(WORKSPACE_REGISTRY_HEADER);
    out.push('\n');
    for (name, path) in registry {
        let Some(path_str) = path.to_str() else {
            return Err(CliError::Workspace(
                "workspace path must be valid UTF-8".to_owned(),
            ));
        };
        out.push_str(name);
        out.push('\t');
        out.push_str(path_str);
        out.push('\n');
    }
    Ok(out)
}

fn parse_workspace_registry(
    path: &Path,
    bytes: &[u8],
) -> Result<BTreeMap<String, PathBuf>, CliError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CliError::corrupt_local_metadata(path, "invalid UTF-8 in .ord/workspaces"))?;
    let mut lines = text.lines();
    let Some(first) = lines.next() else {
        return Ok(BTreeMap::new());
    };
    let header = first.strip_suffix('\r').unwrap_or(first);
    if header != WORKSPACE_REGISTRY_HEADER {
        return Err(CliError::corrupt_local_metadata(
            path,
            "unsupported header in .ord/workspaces",
        ));
    }
    let mut map = BTreeMap::new();
    for line in lines {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some((name, raw_path)) = line.split_once('\t') else {
            return Err(CliError::corrupt_local_metadata(
                path,
                "malformed entry in .ord/workspaces",
            ));
        };
        Repo::validate_workspace_name(name)?;
        if raw_path.is_empty() {
            return Err(CliError::corrupt_local_metadata(
                path,
                "empty path in .ord/workspaces",
            ));
        }
        map.insert(name.to_owned(), PathBuf::from(raw_path));
    }
    Ok(map)
}

/// Extracts the workspace name from encoded `ord/run-meta/v1`,
/// `ord/run-meta/v2`, or `ord/run-meta/v3` bytes without depending on
/// `pqvcs-cli-agent`.
fn decode_run_metadata_workspace(bytes: &[u8]) -> Option<String> {
    let max_len = usize::try_from(MAX_RUN_META_BYTES).ok()?;
    if bytes.len() > max_len {
        return None;
    }
    if bytes.starts_with(RUN_META_V1_MAGIC) || bytes.starts_with(RUN_META_V2_MAGIC) {
        return Some(DEFAULT_WORKSPACE_NAME.to_owned());
    }
    let mut rest = bytes.strip_prefix(RUN_META_V3_MAGIC)?;
    // description
    match take_u8(&mut rest)? {
        0 => {}
        1 => {
            let len = usize::try_from(take_u32(&mut rest)?).ok()?;
            if len > MAX_RUN_META_MESSAGE_BYTES {
                return None;
            }
            let _ = take_bytes(&mut rest, len)?;
        }
        _ => return None,
    }
    // command
    match take_u8(&mut rest)? {
        0 => {}
        1 => {
            let count = usize::try_from(take_u32(&mut rest)?).ok()?;
            if count > MAX_RUN_META_COMMAND_ARGS {
                return None;
            }
            for _ in 0..count {
                let len = usize::try_from(take_u32(&mut rest)?).ok()?;
                let _ = take_bytes(&mut rest, len)?;
            }
        }
        _ => return None,
    }
    // exit_code
    match take_u8(&mut rest)? {
        0 => {}
        1 => {
            let _ = take_bytes(&mut rest, 4)?;
        }
        _ => return None,
    }
    // timed_out
    match take_u8(&mut rest)? {
        0 | 1 => {}
        _ => return None,
    }
    // timeout_ms
    match take_u8(&mut rest)? {
        0 => {}
        1 => {
            let _ = take_bytes(&mut rest, 8)?;
        }
        _ => return None,
    }
    // workspace name
    let ws_len = usize::try_from(take_u32(&mut rest)?).ok()?;
    if ws_len == 0 || ws_len > MAX_RUN_META_WORKSPACE_BYTES {
        return None;
    }
    let ws_bytes = take_bytes(&mut rest, ws_len)?;
    if !rest.is_empty() {
        return None;
    }
    Some(std::str::from_utf8(ws_bytes).ok()?.to_owned())
}

fn take_u8(rest: &mut &[u8]) -> Option<u8> {
    let (&first, tail) = rest.split_first()?;
    *rest = tail;
    Some(first)
}

fn take_u32(rest: &mut &[u8]) -> Option<u32> {
    let raw = take_bytes(rest, 4)?;
    let arr: [u8; 4] = raw.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn take_bytes<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(len)?;
    *rest = tail;
    Some(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::test_support::TestDir;
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

    #[test]
    fn workspace_registry_round_trip_and_unregister() {
        let dir = TestDir::new();
        let root = dir.0.join("repo");
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

        assert!(repo.read_workspace_registry().unwrap().is_empty());
        assert_eq!(repo.lookup_workspace_path("worker").unwrap(), None);

        let ws1 = dir.0.join("ws-one");
        fs::create_dir_all(&ws1).unwrap();
        repo.register_workspace_path("worker", &ws1).unwrap();

        let expected = fs::canonicalize(&ws1).unwrap();
        assert_eq!(
            repo.lookup_workspace_path("worker").unwrap(),
            Some(expected.clone())
        );

        let removed = repo.unregister_workspace_path("worker").unwrap();
        assert_eq!(removed, Some(expected));
        assert_eq!(repo.lookup_workspace_path("worker").unwrap(), None);
    }

    #[test]
    fn managed_workspace_path_is_always_outside_primary_root() {
        let dir = TestDir::new();
        let root = dir.0.join("repo");
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

        let path = repo.managed_workspace_path("agent-12345678").unwrap();
        let canon_root = fs::canonicalize(&root).unwrap();
        assert!(
            !path.starts_with(&canon_root),
            "managed workspace path {} must not be inside primary root {}",
            path.display(),
            canon_root.display()
        );
    }

    #[test]
    fn verify_registered_workspace_path_rejects_moved_wrong_repo_and_default() {
        let dir = TestDir::new();
        let root_a = dir.0.join("repo-a");
        let root_b = dir.0.join("repo-b");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();
        let repo_a = Repo::init(&root_a, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let repo_b = Repo::init(&root_b, HashAlgorithm::Sha384, Profile::Default).unwrap();

        let dummy_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy");
        let ws_a = dir.0.join("ws-a");
        fs::create_dir_all(&ws_a).unwrap();
        let _ws_repo =
            Repo::init_secondary_workspace(&ws_a, "worker", repo_a.dir(), &dummy_rev).unwrap();

        // Valid pointer passes.
        assert!(repo_a
            .verify_registered_workspace_path("worker", &ws_a)
            .is_ok());

        // Wrong workspace name fails.
        assert!(repo_a
            .verify_registered_workspace_path("other", &ws_a)
            .is_err());

        // Wrong repository fails.
        assert!(repo_b
            .verify_registered_workspace_path("worker", &ws_a)
            .is_err());

        // Default workspace fails.
        assert!(repo_a
            .verify_registered_workspace_path("default", &root_a)
            .is_err());

        // Moved/missing path fails.
        let moved = dir.0.join("ws-a-moved");
        pqvcs_kernel::atomic_rename::rename_with_retry(&ws_a, &moved).unwrap();
        assert!(repo_a
            .verify_registered_workspace_path("worker", &ws_a)
            .is_err());
    }
}
