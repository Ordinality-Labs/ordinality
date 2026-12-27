//! Isolated scratch Git repositories and CLI command helpers for bridge
//! integration tests.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{LazyLock, OnceLock};

use pqvcs_cli::commands::{finish, BridgeContext};
use pqvcs_cli::git::colocate::colocate_with_preflight;
use pqvcs_cli::git::config::{AutoCrlf, Eol};
use pqvcs_cli::git::sync::import_before_snapshot_with_context;
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_cli::BridgeContextGitExt;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;

use super::{checked, checked_args, OrdHarness, TestDir};

/// Isolates Git configuration for a Git command or an ord command that runs Git.
pub fn isolate_git(command: &mut Command, ord: &OrdHarness) {
    command
        .env("HOME", ord.dir())
        .env("USERPROFILE", ord.dir())
        .env("XDG_CONFIG_HOME", ord.dir().join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Ord Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Ord Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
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
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_TEST_INDEX_RETRY_MS",
    ] {
        command.env_remove(variable);
    }
}

#[allow(unused_imports)]
pub use crate::git_in_process::git_sync_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::init_default_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::isolate_git_env;
#[allow(unused_imports)]
pub use crate::git_in_process::run_agent_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::save_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::save_message_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::status_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::status_output_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::try_git_sync_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::try_save_with_git_shim_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::try_status_with_git_shim_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::undo_in_process;
#[allow(unused_imports)]
pub use crate::git_in_process::undo_run_in_process;

/// Writes a loose Git commit object through [`pqvcs_cli::git::objects::LooseWriter`]
/// with the standard isolated test identity and returns its lowercase hex OID.
pub fn write_loose_commit(
    writer: &pqvcs_cli::git::objects::LooseWriter,
    tree: &str,
    parent: Option<&str>,
    message: &str,
) -> String {
    let mut body = format!("tree {tree}\n");
    if let Some(parent) = parent {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(
        "author Ord Test Author <author@ord.invalid> 1700000000 +0000\n\
         committer Ord Test Committer <committer@ord.invalid> 1700000000 +0000\n\n",
    );
    body.push_str(message);
    if !message.ends_with('\n') {
        body.push('\n');
    }
    let id = writer
        .write(pqvcs_kernel::git::GitObjectType::Commit, body.as_bytes())
        .unwrap();
    hex::encode(id.bytes())
}

/// Decodes a lowercase hex SHA-1 or SHA-256 Git object ID into a
/// [`pqvcs_kernel::git::GitId`].
pub fn git_id_from_hex(hex_id: &str) -> pqvcs_kernel::git::GitId {
    let bytes = hex::decode(hex_id).unwrap();
    let format = match bytes.len() {
        20 => pqvcs_kernel::git::ObjectFormat::Sha1,
        32 => pqvcs_kernel::git::ObjectFormat::Sha256,
        len => panic!("unexpected Git id length {len}"),
    };
    pqvcs_kernel::git::GitId::new(format, &bytes).unwrap()
}

/// The state of `.git/HEAD` read in-process from a Git directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitHeadState {
    /// `HEAD` is a symbolic ref pointing to a ref that resolves to `oid`.
    Attached { reference: String, oid: String },
    /// `HEAD` directly contains a commit `oid`.
    Detached { oid: String },
    /// `HEAD` is a symbolic ref whose target ref does not yet exist.
    Unborn { reference: String },
}

impl GitHeadState {
    /// Returns the commit OID that `HEAD` resolves to, or `None` if unborn.
    pub fn oid(&self) -> Option<&str> {
        match self {
            Self::Attached { oid, .. } | Self::Detached { oid } => Some(oid.as_str()),
            Self::Unborn { .. } => None,
        }
    }

    /// Returns the symbolic ref target if `HEAD` is attached or unborn, or `None` if detached.
    pub fn symbolic_ref(&self) -> Option<&str> {
        match self {
            Self::Attached { reference, .. } | Self::Unborn { reference } => {
                Some(reference.as_str())
            }
            Self::Detached { .. } => None,
        }
    }
}

/// One entry from a recursive Git commit tree listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitTreeListingEntry {
    /// The entry's Git file mode (e.g. `0o100644`, `0o100755`, `0o040000`).
    pub mode: u32,
    /// The Git object type implied by `mode`.
    pub kind: pqvcs_kernel::git::GitObjectType,
    /// The object ID referenced by the tree entry.
    pub id: pqvcs_kernel::git::GitId,
}

fn is_valid_oid_hex(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ref_path(git_dir: &Path, reference: &str) -> PathBuf {
    let mut path = git_dir.to_path_buf();
    for part in reference.split('/') {
        if !part.is_empty() {
            path.push(part);
        }
    }
    path
}

fn read_packed_refs_at(git_dir: &Path) -> BTreeMap<String, String> {
    let mut refs = BTreeMap::new();
    let packed_path = git_dir.join("packed-refs");
    let contents = match fs::read_to_string(&packed_path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return refs,
        Err(error) => panic!("read {}: {error}", packed_path.display()),
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        if let Some((oid, name)) = trimmed.split_once(' ')
            && name.starts_with("refs/")
            && is_valid_oid_hex(oid)
        {
            refs.insert(name.to_owned(), oid.to_ascii_lowercase());
        }
    }
    refs
}

fn resolve_ref_at(git_dir: &Path, reference: &str) -> Option<String> {
    let mut current = reference.to_owned();
    let mut packed: Option<BTreeMap<String, String>> = None;
    for _ in 0..8 {
        let path = ref_path(git_dir, &current);
        match fs::read_to_string(&path) {
            Ok(contents) => {
                let trimmed = contents.trim();
                if let Some(target) = trimmed.strip_prefix("ref: ") {
                    current = target.trim().to_owned();
                    continue;
                }
                return is_valid_oid_hex(trimmed).then(|| trimmed.to_ascii_lowercase());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let packed_map = packed.get_or_insert_with(|| read_packed_refs_at(git_dir));
                return packed_map.get(&current).cloned();
            }
            Err(error) => panic!("read loose ref {}: {error}", path.display()),
        }
    }
    None
}

/// Reads `.git/HEAD` from `git_dir` in-process, resolving attached, detached, and unborn states.
pub fn git_head_state_at(git_dir: &Path) -> GitHeadState {
    let head_path = git_dir.join("HEAD");
    let raw = fs::read_to_string(&head_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", head_path.display()));
    let trimmed = raw.trim();
    if let Some(reference) = trimmed.strip_prefix("ref: ") {
        let reference = reference.trim();
        match resolve_ref_at(git_dir, reference) {
            Some(oid) => GitHeadState::Attached {
                reference: reference.to_owned(),
                oid,
            },
            None => GitHeadState::Unborn {
                reference: reference.to_owned(),
            },
        }
    } else {
        assert!(
            is_valid_oid_hex(trimmed),
            "unexpected .git/HEAD content in {}: {trimmed:?}",
            head_path.display()
        );
        GitHeadState::Detached {
            oid: trimmed.to_ascii_lowercase(),
        }
    }
}

/// Reads `.git/HEAD` from `ord`'s scratch Git repository in-process.
pub fn git_head_state(ord: &OrdHarness) -> GitHeadState {
    git_head_state_at(&ord.work().join(".git"))
}

/// Returns the resolved commit OID for `HEAD` in `ord`, or `None` if `HEAD` is unborn.
pub fn git_head_oid(ord: &OrdHarness) -> Option<String> {
    git_head_state(ord).oid().map(str::to_owned)
}

fn collect_loose_refs(
    dir: &Path,
    prefix: &str,
    refs: &mut BTreeMap<String, String>,
    symrefs: &mut BTreeMap<String, String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("read_dir {}: {error}", dir.display()),
    };
    for entry in entries {
        let entry =
            entry.unwrap_or_else(|error| panic!("read_dir entry in {}: {error}", dir.display()));
        let file_type = entry
            .file_type()
            .unwrap_or_else(|error| panic!("file_type {}: {error}", entry.path().display()));
        let name = entry.file_name();
        let name = name
            .to_str()
            .unwrap_or_else(|| panic!("non-UTF-8 ref entry under {}", dir.display()));
        let full_ref = format!("{prefix}/{name}");
        if file_type.is_dir() {
            collect_loose_refs(&entry.path(), &full_ref, refs, symrefs);
        } else if file_type.is_file() {
            if name.ends_with(".lock") {
                continue;
            }
            let raw = fs::read_to_string(entry.path()).unwrap_or_else(|error| {
                panic!("read loose ref {}: {error}", entry.path().display())
            });
            let trimmed = raw.trim();
            if let Some(target) = trimmed.strip_prefix("ref: ") {
                refs.remove(&full_ref);
                symrefs.insert(full_ref, target.trim().to_owned());
            } else if is_valid_oid_hex(trimmed) {
                refs.insert(full_ref, trimmed.to_ascii_lowercase());
            }
        }
    }
}

/// Reads all refs under `refs/` from `git_dir` in-process by merging
/// `.git/packed-refs` with loose ref files under `.git/refs/`.
pub fn git_refs_at(git_dir: &Path) -> BTreeMap<String, String> {
    let mut refs = read_packed_refs_at(git_dir);
    let mut symrefs = BTreeMap::new();
    collect_loose_refs(&git_dir.join("refs"), "refs", &mut refs, &mut symrefs);
    for (name, initial_target) in &symrefs {
        let mut target = initial_target.as_str();
        for _ in 0..8 {
            if let Some(oid) = refs.get(target) {
                refs.insert(name.clone(), oid.clone());
                break;
            }
            if let Some(next) = symrefs.get(target) {
                target = next.as_str();
            } else {
                break;
            }
        }
    }
    refs
}

/// Reads all refs under `refs/` from `ord`'s Git repository in-process.
pub fn git_refs(ord: &OrdHarness) -> BTreeMap<String, String> {
    git_refs_at(&ord.work().join(".git"))
}

fn has_packfiles(git_dir: &Path) -> bool {
    let pack_dir = git_dir.join("objects").join("pack");
    let Ok(entries) = fs::read_dir(pack_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(".pack"))
    })
}

/// Computes the loose object path under `<git_dir>/objects/<xx>/<rest>` for a
/// SHA-1 (40-hex) or SHA-256 (64-hex) object ID.
pub fn loose_object_path(git_dir: &Path, oid_hex: &str) -> Result<PathBuf, String> {
    if !is_valid_oid_hex(oid_hex) {
        return Err(format!("invalid Git object ID: {oid_hex:?}"));
    }
    let normalized = oid_hex.to_ascii_lowercase();
    Ok(git_dir
        .join("objects")
        .join(&normalized[..2])
        .join(&normalized[2..]))
}

/// Returns `true` if `oid_hex` exists as a loose object file under `git_dir`.
pub fn loose_object_exists_at(git_dir: &Path, oid_hex: &str) -> bool {
    loose_object_path(git_dir, oid_hex).is_ok_and(|path| path.is_file())
}

/// Returns `true` if `oid_hex` exists in `ord`'s Git object store.
///
/// Checks `.git/objects/` directly in-process first, and falls back to
/// `git cat-file -e` only if packfiles are present under `.git/objects/pack`.
pub fn git_object_exists(ord: &OrdHarness, oid_hex: &str) -> bool {
    let git_dir = ord.work().join(".git");
    if loose_object_exists_at(&git_dir, oid_hex) {
        return true;
    }
    if has_packfiles(&git_dir) {
        return git(ord, ["cat-file", "-e", oid_hex]).status.success();
    }
    false
}

/// Reads and inflates a loose Git object from `<git_dir>/objects/` in-process.
pub fn read_loose_object_at(
    git_dir: &Path,
    oid_hex: &str,
) -> Result<(pqvcs_kernel::git::GitObjectType, Vec<u8>), String> {
    let path = loose_object_path(git_dir, oid_hex)?;
    pqvcs_cli::git::objects::zlib::read_loose_zlib(&path).map_err(|error| {
        format!(
            "read loose Git object {oid_hex} at {}: {error}",
            path.display()
        )
    })
}

/// Reads a Git object from `ord` in-process when loose, falling back to
/// `git cat-file --batch` if packfiles are present.
pub fn read_git_object(
    ord: &OrdHarness,
    oid_hex: &str,
) -> Result<(pqvcs_kernel::git::GitObjectType, Vec<u8>), String> {
    let git_dir = ord.work().join(".git");
    match read_loose_object_at(&git_dir, oid_hex) {
        Ok(object) => Ok(object),
        Err(loose_err) => {
            if !has_packfiles(&git_dir) {
                return Err(loose_err);
            }
            let mut batch = cat_file_batch(ord, [oid_hex])?;
            let (kind_str, body) = batch
                .remove(oid_hex)
                .ok_or_else(|| format!("packed Git object {oid_hex} missing from cat-file"))?;
            let kind = match kind_str.as_str() {
                "blob" => pqvcs_kernel::git::GitObjectType::Blob,
                "tree" => pqvcs_kernel::git::GitObjectType::Tree,
                "commit" => pqvcs_kernel::git::GitObjectType::Commit,
                "tag" => pqvcs_kernel::git::GitObjectType::Tag,
                other => {
                    return Err(format!(
                        "unexpected Git object type {other:?} for {oid_hex}"
                    ))
                }
            };
            Ok((kind, body))
        }
    }
}

/// Extracts the root tree hex OID from a raw Git commit object body.
pub fn parse_commit_tree_oid(commit_body: &[u8]) -> Result<String, String> {
    for line in commit_body.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix(b"tree ") {
            let text = std::str::from_utf8(rest)
                .map_err(|error| format!("non-UTF-8 tree header in commit: {error}"))?
                .trim();
            if is_valid_oid_hex(text) {
                return Ok(text.to_ascii_lowercase());
            }
            return Err(format!("invalid tree OID in commit header: {text:?}"));
        }
    }
    Err("commit object missing tree header".to_owned())
}

fn collect_commit_tree_entries(
    ord: &OrdHarness,
    format: pqvcs_kernel::git::ObjectFormat,
    tree_hex: &str,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, GitTreeListingEntry>,
) {
    let (kind, body) = read_git_object(ord, tree_hex)
        .unwrap_or_else(|error| panic!("read Git tree {tree_hex}: {error}"));
    assert_eq!(
        kind,
        pqvcs_kernel::git::GitObjectType::Tree,
        "expected Git tree object for {tree_hex}, got {kind:?}"
    );
    let parsed = pqvcs_cli::git::objects::parse_tree(format, &body)
        .unwrap_or_else(|error| panic!("parse Git tree {tree_hex}: {error}"));
    for entry in parsed {
        let path = super::join(prefix, &entry.name);
        let mode = u32::try_from(entry.mode)
            .unwrap_or_else(|_| panic!("tree entry mode out of u32 range: {:o}", entry.mode));
        let entry_kind = match mode {
            0o040000 => pqvcs_kernel::git::GitObjectType::Tree,
            0o160000 => pqvcs_kernel::git::GitObjectType::Commit,
            _ => pqvcs_kernel::git::GitObjectType::Blob,
        };
        let child_tree_hex = (entry_kind == pqvcs_kernel::git::GitObjectType::Tree)
            .then(|| hex::encode(entry.id.bytes()));
        out.insert(
            path.clone(),
            GitTreeListingEntry {
                mode,
                kind: entry_kind,
                id: entry.id,
            },
        );
        if let Some(child_hex) = child_tree_hex {
            collect_commit_tree_entries(ord, format, &child_hex, &path, out);
        }
    }
}

/// Recursively reads all tree and leaf entries for `commit_hex` in-process,
/// matching `git ls-tree -r -t -z <commit>`.
pub fn read_commit_tree_entries(
    ord: &OrdHarness,
    commit_hex: &str,
) -> BTreeMap<Vec<u8>, GitTreeListingEntry> {
    let (kind, body) = read_git_object(ord, commit_hex)
        .unwrap_or_else(|error| panic!("read Git commit {commit_hex}: {error}"));
    assert_eq!(
        kind,
        pqvcs_kernel::git::GitObjectType::Commit,
        "expected Git commit object for {commit_hex}, got {kind:?}"
    );
    let tree_hex = parse_commit_tree_oid(&body)
        .unwrap_or_else(|error| panic!("parse Git commit {commit_hex}: {error}"));
    let format = match tree_hex.len() {
        40 => pqvcs_kernel::git::ObjectFormat::Sha1,
        64 => pqvcs_kernel::git::ObjectFormat::Sha256,
        len => panic!("unexpected Git tree OID length {len}"),
    };
    let mut entries = BTreeMap::new();
    collect_commit_tree_entries(ord, format, &tree_hex, b"", &mut entries);
    entries
}

/// Returns sorted non-tree file paths in `commit_hex` in-process, matching
/// `git ls-tree -r --name-only -z <commit>`.
pub fn git_commit_file_paths(ord: &OrdHarness, commit_hex: &str) -> Vec<Vec<u8>> {
    read_commit_tree_entries(ord, commit_hex)
        .into_iter()
        .filter(|(_, entry)| entry.kind != pqvcs_kernel::git::GitObjectType::Tree)
        .map(|(path, _)| path)
        .collect()
}

static RESOLVED_GIT: LazyLock<PathBuf> = LazyLock::new(|| {
    let path = pqvcs_cli::git::binary::find_on_path().expect("Git executable not found on PATH");
    if path.is_absolute() {
        path
    } else {
        std::path::absolute(&path).unwrap_or(path)
    }
});
static GIT_VERSION_VERIFIED: LazyLock<()> = LazyLock::new(|| {
    let version = Command::new(git_executable())
        .arg("version")
        .env("LC_ALL", "C")
        .output()
        .expect("run Git version check");
    assert!(version.status.success(), "{version:?}");
    let text = String::from_utf8_lossy(&version.stdout);
    let mut parts = text
        .strip_prefix("git version ")
        .expect("Git version prefix")
        .split('.');
    let major: u32 = parts.next().expect("Git major version").parse().unwrap();
    let minor: u32 = parts.next().expect("Git minor version").parse().unwrap();
    assert!((major, minor) >= (2, 34), "Git 2.34 required: {text}");
});

/// Resolves the system Git executable on `PATH` once per test binary, reusing
/// `pqvcs_cli::git::binary::find_on_path` so Windows unwraps `Git\cmd\git.exe`.
pub fn git_executable() -> &'static Path {
    RESOLVED_GIT.as_path()
}

/// Verifies once per test binary that the resolved Git executable is at least
/// version 2.34.
pub fn verify_git_version() {
    LazyLock::force(&GIT_VERSION_VERIFIED);
}

/// Runs Git in the scratch work tree with isolated config and a fixed identity.
pub fn git(ord: &OrdHarness, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Output {
    let mut command = Command::new(git_executable());
    command.current_dir(ord.work()).args(args);
    isolate_git(&mut command, ord);
    command.output().expect("run Git in the scratch repository")
}

const DISABLE_AUTO_MAINTENANCE_AND_GC: &str = "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n";

/// Initializes the scratch Git repository on `branch` with an empty template
/// directory, disabling automatic maintenance and GC in `.git/config`.
pub fn init_git_on_branch(ord: &OrdHarness, branch: &str) {
    let args = ["init", "--quiet", "--template=", "-b", branch];
    let out = git(ord, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    disable_git_maintenance_at(&ord.work());
}

/// Appends `[maintenance] auto = false` and `[gc] auto = 0` directly to the
/// repository config under `root`, supporting both non-bare (`.git/config`)
/// and bare (`config`) repository layouts.
pub fn disable_git_maintenance_at(root: &Path) {
    use std::fs::OpenOptions;
    use std::io::Write;

    let non_bare = root.join(".git/config");
    let config_path = if non_bare.is_file() {
        non_bare
    } else {
        let bare = root.join("config");
        assert!(
            bare.is_file(),
            "expected .git/config or bare config under {}",
            root.display()
        );
        bare
    };
    OpenOptions::new()
        .append(true)
        .open(&config_path)
        .unwrap_or_else(|error| panic!("open {}: {error}", config_path.display()))
        .write_all(DISABLE_AUTO_MAINTENANCE_AND_GC.as_bytes())
        .unwrap_or_else(|error| panic!("append {}: {error}", config_path.display()));
}

/// Appends raw Git config text directly to `.git/config` under `root`.
pub fn append_git_config_at(root: &Path, config: &str) {
    use std::fs::OpenOptions;
    use std::io::Write;

    OpenOptions::new()
        .append(true)
        .open(root.join(".git/config"))
        .expect("open scratch .git/config")
        .write_all(config.as_bytes())
        .expect("append scratch .git/config");
}

/// Appends raw Git config text directly to `.git/config` in `ord.work()`.
pub fn append_git_config(ord: &OrdHarness, config: &str) {
    append_git_config_at(&ord.work(), config);
}

/// Initializes the scratch Git repository on `main` and sets its local
/// `core.autocrlf` without spawning a second `git config` subprocess.
pub fn init_git(ord: &OrdHarness, autocrlf: &str) {
    init_git_on_branch(ord, "main");
    append_git_config(ord, &format!("\n[core]\n\tautocrlf = {autocrlf}\n"));
}

/// A pre-initialized repository directory kept read-only after creation so
/// parallel cases within a shard can copy its worktree and share its key
/// directories instead of spawning per-case initialization subprocesses.
pub struct RepoTemplate {
    ord: OrdHarness,
}

impl RepoTemplate {
    /// Builds a clean template repository in a fresh isolated environment.
    pub fn new(name: &str, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::new(name);
        init(&ord);
        Self { ord }
    }

    /// Builds a clean template repository sharing `keys`'s key directories.
    pub fn sharing_keys(name: &str, keys: &OrdHarness, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::sharing_keys(name, keys);
        init(&ord);
        Self { ord }
    }

    /// The underlying read-only template environment.
    pub fn ord(&self) -> &OrdHarness {
        &self.ord
    }

    /// Instantiates a fresh case environment by copying the template worktree
    /// (hardlinking immutable object files when supported) and sharing the
    /// template's key directories.
    pub fn instantiate(&self, name: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, &self.ord);
        super::fixture::copy_dir_linking_objects(&self.ord.work(), &ord.work());
        ord
    }
}

/// Initializes a colocated `.ord` repository inside `ord.work()` in-process,
/// producing the same on-disk `.ord` and `.git` layout as `init_git(ord, "false")`
/// followed by `ord init`.
fn init_colocated_in_process(ord: &OrdHarness) {
    init_git(ord, "false");
    let mut env = isolate_git_env(ord);
    env.remove("ORD_TEST_FAULT");

    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = super::key_store(ord);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();

    let mut bridge = BridgeContext::default();
    let (_, git, config) = colocate_with_preflight(&repo, None).unwrap();
    if let Some(git) = git {
        bridge.set_git(git);
    }
    if let Some(config) = config {
        bridge.set_config(config);
    }
    import_before_snapshot_with_context(&repo, &mut idx, &signer, &mut bridge).unwrap();
    snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    finish(&repo, &mut idx, &signer).unwrap();
}

static COLOCATED_REPO: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_WITH_SAVE_REPO: OnceLock<RepoTemplate> = OnceLock::new();

/// Instantiates a fresh colocated repository (`init_git(..., "false")` +
/// in-process `ord init` equivalent) from a process-wide [`RepoTemplate`].
pub fn colocated_repo(name: &str) -> OrdHarness {
    COLOCATED_REPO
        .get_or_init(|| {
            RepoTemplate::sharing_keys("shared-colocated-repo", super::shared_keys(), |ord| {
                init_colocated_in_process(ord);
            })
        })
        .instantiate(name)
}

/// Instantiates a fresh colocated repository with one baseline `ord save`
/// (`note.txt = "first\n"`, message `"first"`) built in-process from a
/// process-wide [`RepoTemplate`].
pub fn colocated_with_save_repo(name: &str) -> OrdHarness {
    COLOCATED_WITH_SAVE_REPO
        .get_or_init(|| {
            RepoTemplate::sharing_keys("shared-colocated-saved-repo", super::shared_keys(), |ord| {
                init_colocated_in_process(ord);
                fs::write(ord.work().join("note.txt"), b"first\n").unwrap();
                ok_ord_in_process(ord, &["save", "-m", "first"]);
            })
        })
        .instantiate(name)
}

pub fn ord_command(ord: &OrdHarness, args: &[&str]) -> Command {
    let mut command = ord.command(args);
    isolate_git(&mut command, ord);
    command.env_remove("ORD_GIT");
    command
}

/// Runs `ord` in-process in `cwd` with the same Git isolation environment as
/// [`ord_command`] plus any caller-supplied overrides.
fn run_ord_in_process_with_env<I, S>(
    ord: &OrdHarness,
    cwd: &Path,
    args: I,
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let xdg_config = ord.dir().join(".config");
    let mut env_entries: Vec<(&str, Option<&OsStr>)> = vec![
        ("HOME", Some(ord.dir().as_os_str())),
        ("USERPROFILE", Some(ord.dir().as_os_str())),
        ("XDG_CONFIG_HOME", Some(xdg_config.as_os_str())),
        ("GIT_CONFIG_NOSYSTEM", Some(OsStr::new("1"))),
        ("GIT_ATTR_NOSYSTEM", Some(OsStr::new("1"))),
        ("LC_ALL", Some(OsStr::new("C"))),
        ("GIT_AUTHOR_NAME", Some(OsStr::new("Ord Test Author"))),
        ("GIT_AUTHOR_EMAIL", Some(OsStr::new("author@ord.invalid"))),
        ("GIT_COMMITTER_NAME", Some(OsStr::new("Ord Test Committer"))),
        (
            "GIT_COMMITTER_EMAIL",
            Some(OsStr::new("committer@ord.invalid")),
        ),
        ("GIT_DIR", None),
        ("GIT_WORK_TREE", None),
        ("GIT_COMMON_DIR", None),
        ("GIT_INDEX_FILE", None),
        ("GIT_OBJECT_DIRECTORY", None),
        ("GIT_ALTERNATE_OBJECT_DIRECTORIES", None),
        ("GIT_NAMESPACE", None),
        ("GIT_CEILING_DIRECTORIES", None),
        ("GIT_DISCOVERY_ACROSS_FILESYSTEM", None),
        ("GIT_REPLACE_REF_BASE", None),
        ("GIT_NO_REPLACE_OBJECTS", None),
        ("GIT_CONFIG", None),
        ("GIT_CONFIG_COUNT", None),
        ("GIT_CONFIG_PARAMETERS", None),
        ("GIT_CONFIG_GLOBAL", None),
        ("GIT_CONFIG_SYSTEM", None),
        ("GIT_DEFAULT_HASH", None),
        ("GIT_DEFAULT_REF_FORMAT", None),
        ("GIT_TEMPLATE_DIR", None),
        ("ORD_AGENT_KEY", None),
        ("ORD_AGENT_RUN", None),
        ("ORD_TEST_INDEX_RETRY_MS", None),
        ("ORD_GIT", None),
    ];
    env_entries.extend_from_slice(extra_env);
    ord.run_in_process_with_env(cwd, args, &env_entries)
}

/// Runs `ord` in-process in `ord.work()` with the same Git isolation
/// environment as [`ord_command`].
pub fn run_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process_with_env(ord, &ord.work(), args, &[])
}

/// Runs `ord` in-process with Git isolation and asserts success.
pub fn ok_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    let out = run_ord_in_process(ord, args);
    assert!(out.status.success(), "ord {args:?}: {out:?}");
    out
}

pub fn ok(mut command: Command) -> Output {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?}: {out:?}");
    out
}

pub fn git_ok(ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    checked(git(ord, args), "git", args)
}

pub fn git_sync_ids(index: &OpIndex) -> Vec<ObjectId> {
    index
        .ops()
        .iter()
        .zip(index.read_all_records().unwrap())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|(_, stored)| {
            stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap()
                .outputs
                .into_iter()
                .nth(1)
                .unwrap()
        })
        .collect()
}

static CACHED_PROBE_EXE: OnceLock<(TestDir, PathBuf)> = OnceLock::new();

fn cached_probe_exe() -> &'static Path {
    &CACHED_PROBE_EXE
        .get_or_init(|| {
            let exe_dir = TestDir::new_executable("git-probe");
            let bin = exe_dir.path().join("probe bin");
            fs::create_dir(&bin).unwrap();
            #[cfg(windows)]
            let exe = bin.join("git.exe");
            #[cfg(not(windows))]
            let exe = bin.join("git");
            let shim = test_git_shim("probe_git");
            if fs::hard_link(&shim, &exe).is_err() {
                fs::copy(&shim, &exe).unwrap();
            }
            (exe_dir, exe)
        })
        .1
}

pub struct GitProbe {
    pub exe: PathBuf,
    real_git: PathBuf,
    trace: PathBuf,
}

impl GitProbe {
    pub fn new(ord: &OrdHarness) -> Self {
        let real_git = git_executable().to_path_buf();
        let exe = cached_probe_exe().to_path_buf();
        let trace = ord.dir().join("git-starts");
        fs::write(&trace, "").unwrap();
        Self {
            exe,
            real_git,
            trace,
        }
    }

    pub fn command(&self, ord: &OrdHarness, args: &[&str]) -> Command {
        let mut command = ord_command(ord, args);
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        command
            .env("PATH", path)
            .env("ORD_GIT", &self.exe)
            .env("TEST_REAL_GIT", &self.real_git)
            .env("TEST_GIT_STARTS", &self.trace)
            .env_remove("TEST_GIT_MODE")
            .env_remove("TEST_GIT_READY")
            .env_remove("TEST_GIT_RELEASE");
        command
    }

    pub fn starts(&self) -> String {
        fs::read_to_string(&self.trace).unwrap()
    }

    pub fn clear(&self) {
        fs::write(&self.trace, "").unwrap();
    }

    fn configure_env(&self, env: &mut pqvcs_cli::test_env::EnvGuard) {
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        env.set("PATH", path);
        env.set("TEST_REAL_GIT", &self.real_git);
        env.set("TEST_GIT_STARTS", &self.trace);
        env.remove("TEST_GIT_MODE");
        env.remove("TEST_GIT_READY");
        env.remove("TEST_GIT_RELEASE");
    }

    /// Runs `ord status` in-process through this probe's Git shim.
    pub fn status_in_process(&self, ord: &OrdHarness) {
        try_status_with_git_shim_in_process(
            ord,
            &pqvcs_cli::commands::status::StatusArgs::default(),
            Some(&self.exe),
            |env| self.configure_env(env),
        )
        .unwrap_or_else(|error| panic!("in-process probed ord status failed: {error}"));
    }

    /// Runs `ord save` in-process through this probe's Git shim.
    pub fn save_in_process(&self, ord: &OrdHarness, args: &pqvcs_cli::commands::save::SaveArgs) {
        try_save_with_git_shim_in_process(ord, args, &self.exe, |env| self.configure_env(env))
            .unwrap_or_else(|error| panic!("in-process probed ord save failed: {error}"));
    }
}

/// Runs Git in the scratch work tree with isolated config and `input` piped to
/// standard input.
pub fn git_stdin<I, S>(ord: &OrdHarness, args: I, input: &[u8]) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(git_executable());
    command
        .current_dir(ord.work())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_git(&mut command, ord);
    let mut child = command.spawn().expect("spawn Git with piped input");
    child
        .stdin
        .take()
        .expect("Git stdin")
        .write_all(input)
        .expect("write Git stdin");
    child.wait_with_output().expect("wait for Git")
}

/// Parses raw stdout from `git cat-file --batch` or
/// `git cat-file --batch-all-objects --batch`.
///
/// When `expected_ids` is `Some`, each frame's object ID and the total frame
/// count must match `expected_ids` in order. Header lines accept both LF and
/// CRLF; object bodies are sliced by exact byte length and terminated by LF.
pub fn parse_cat_file_batch(
    output: &[u8],
    expected_ids: Option<&[&str]>,
) -> Result<HashMap<String, (String, Vec<u8>)>, String> {
    let mut cursor = 0usize;
    let mut out = HashMap::new();
    let mut expected_iter = expected_ids.map(|ids| ids.iter().copied());

    while cursor < output.len() {
        let end = output[cursor..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| cursor + offset)
            .ok_or_else(|| format!("incomplete cat-file header at byte {cursor}"))?;
        let raw_header = output[cursor..end]
            .strip_suffix(b"\r")
            .unwrap_or(&output[cursor..end]);
        let header = std::str::from_utf8(raw_header)
            .map_err(|error| format!("non-UTF8 cat-file header at byte {cursor}: {error}"))?;
        cursor = end + 1;

        let mut parts = header.split(' ');
        let id = parts
            .next()
            .filter(|part| !part.is_empty())
            .ok_or_else(|| format!("empty cat-file header: {header:?}"))?;
        if let Some(expected) = expected_iter.as_mut() {
            let want = expected.next().ok_or_else(|| {
                format!("unexpected extra cat-file frame for {id} at byte {cursor}")
            })?;
            if id != want {
                return Err(format!("cat-file ID mismatch: want {want}, got {id}"));
            }
        }
        let kind = parts
            .next()
            .ok_or_else(|| format!("missing cat-file object type in header: {header:?}"))?;
        if kind == "missing" {
            return Err(format!("Git object {id} is missing"));
        }
        let size_str = parts
            .next()
            .ok_or_else(|| format!("missing cat-file object size in header: {header:?}"))?;
        if parts.next().is_some() {
            return Err(format!(
                "unexpected extra fields in cat-file header: {header:?}"
            ));
        }
        let size: usize = size_str
            .parse()
            .map_err(|error| format!("invalid cat-file object size {size_str:?}: {error}"))?;
        let body_end = cursor
            .checked_add(size)
            .filter(|&end| end <= output.len())
            .ok_or_else(|| {
                format!(
                    "truncated cat-file body for {id}: need {size} bytes, have {}",
                    output.len().saturating_sub(cursor)
                )
            })?;
        let body = output[cursor..body_end].to_vec();
        cursor = body_end;
        if output.get(cursor) != Some(&b'\n') {
            return Err(format!("missing cat-file LF terminator after {id}"));
        }
        cursor += 1;

        if out.insert(id.to_owned(), (kind.to_owned(), body)).is_some() {
            return Err(format!("duplicate cat-file answer for {id}"));
        }
    }

    if let Some(mut expected) = expected_iter
        && let Some(missing) = expected.next()
    {
        return Err(format!("missing cat-file response for {missing}"));
    }

    Ok(out)
}

/// Fetches the requested object IDs in one `git cat-file --batch` subprocess.
/// Returns immediately without spawning Git when `ids` is empty.
pub fn cat_file_batch<I, S>(
    ord: &OrdHarness,
    ids: I,
) -> Result<HashMap<String, (String, Vec<u8>)>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let requested: Vec<String> = ids.into_iter().map(|id| id.as_ref().to_owned()).collect();
    if requested.is_empty() {
        return Ok(HashMap::new());
    }
    let mut input = Vec::with_capacity(requested.iter().map(|id| id.len() + 1).sum());
    for id in &requested {
        input.extend_from_slice(id.as_bytes());
        input.push(b'\n');
    }
    let output = git_stdin(ord, ["cat-file", "--batch"], &input);
    if !output.status.success() {
        return Err(format!(
            "git cat-file --batch failed ({:?}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let expected: Vec<&str> = requested.iter().map(String::as_str).collect();
    parse_cat_file_batch(&output.stdout, Some(&expected))
}

/// Fetches every object in the repository in one
/// `git cat-file --batch-all-objects --batch` subprocess.
pub fn cat_file_batch_all(ord: &OrdHarness) -> Result<HashMap<String, (String, Vec<u8>)>, String> {
    let output = git(ord, ["cat-file", "--batch-all-objects", "--batch"]);
    if !output.status.success() {
        return Err(format!(
            "git cat-file --batch-all-objects --batch failed ({:?}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    parse_cat_file_batch(&output.stdout, None)
}

/// Runs Git in the scratch work tree, asserts success, and returns trimmed UTF-8 stdout.
pub fn git_text(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args))
        .unwrap()
        .trim()
        .to_owned()
}

/// Runs `ord` with isolated Git environment and asserts success.
pub fn ord_ok(ord: &OrdHarness, args: &[&str]) {
    let mut command = ord_command(ord, args);
    checked_args(command.output().unwrap(), args);
}

/// Iterates over decoded [`GitSyncRecord`] outputs for all Git import/export
/// Operations in `index`.
pub fn sync_records<'a>(
    repo: &'a Repo,
    index: &'a OpIndex,
) -> impl Iterator<Item = GitSyncRecord> + 'a {
    index
        .ops()
        .iter()
        .zip(index.read_all_records().unwrap())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(move |(_, stored)| {
            let op = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            GitSyncRecord::decode(&repo.store().get(&op.outputs[1]).unwrap()).unwrap()
        })
}

#[derive(Clone, Copy, Debug)]
pub enum AutoCrlfSpec {
    False,
    True,
    Input,
}

impl AutoCrlfSpec {
    pub fn git(self) -> &'static str {
        match self {
            Self::False => "false",
            Self::True => "true",
            Self::Input => "input",
        }
    }

    pub fn convert(self) -> AutoCrlf {
        match self {
            Self::False => AutoCrlf::False,
            Self::True => AutoCrlf::True,
            Self::Input => AutoCrlf::Input,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum EolSpec {
    Native,
    Lf,
    Crlf,
}

impl EolSpec {
    pub fn git(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Lf => "lf",
            Self::Crlf => "crlf",
        }
    }

    pub fn convert(self) -> Eol {
        match self {
            Self::Native => Eol::Native,
            Self::Lf => Eol::Lf,
            Self::Crlf => Eol::Crlf,
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    if let Some(deps_dir) = exe.parent()
        && deps_dir.file_name().is_some_and(|name| name == "deps")
        && let Some(profile_dir) = deps_dir.parent()
    {
        return profile_dir.to_path_buf();
    }
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    workspace_root().join("target/debug")
}

/// Locates a helper binary from `pqvcs-test-git-shim` (e.g. `race_git`,
/// `fake_git`, or `filter_process`), building it on demand if invoked via a
/// single-package test run.
pub fn test_git_shim(name: &str) -> PathBuf {
    let nextest_var = format!("NEXTEST_BIN_EXE_{name}");
    let cargo_var = format!("CARGO_BIN_EXE_{name}");
    if let Some(path) = std::env::var_os(&nextest_var).or_else(|| std::env::var_os(&cargo_var)) {
        return PathBuf::from(path);
    }
    let filename = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let binary = target_profile_dir().join(filename);
    if !binary.is_file() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let status = Command::new(cargo)
            .args([
                "build",
                "--locked",
                "-p",
                "pqvcs-test-git-shim",
                "--bin",
                name,
            ])
            .current_dir(workspace_root())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "cargo build --locked -p pqvcs-test-git-shim --bin {name} failed"
        );
    }
    assert!(
        binary.is_file(),
        "{name} binary is missing at {}",
        binary.display()
    );
    binary
}

/// Formats a binary path for a Git config `filter.<name>.process` entry.
///
/// Converts backslashes to forward slashes and leaves the path unquoted unless
/// it contains whitespace or shell metacharacters, so Git invokes the binary
/// directly instead of wrapping it in `/bin/sh -c` or `sh.exe`.
pub fn format_git_filter_command(path: &Path) -> String {
    let raw = path
        .to_str()
        .expect("filter_process path is valid UTF-8")
        .replace('\\', "/");
    let needs_quoting = raw.is_empty()
        || raw.chars().any(|ch| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '|' | '&'
                        | ';'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '$'
                        | '`'
                        | '"'
                        | '\''
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '~'
                        | '='
                        | '#'
                        | '%'
                        | '!'
                        | '{'
                        | '}'
                )
        });
    if !needs_quoting {
        return raw;
    }
    let escaped = raw.replace('\'', "'\\\\''");
    format!("'{escaped}'")
}

/// Returns `true` when Git reports `core.ignorecase = true` for `ord`.
pub fn git_ignorecase(ord: &OrdHarness) -> bool {
    let out = git(ord, ["config", "--get", "core.ignorecase"]);
    out.status.success() && out.stdout.trim_ascii().eq_ignore_ascii_case(b"true")
}
