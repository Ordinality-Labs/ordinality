//! In-process `.git/` oracle readers for refs, `HEAD`, loose objects, and commit trees.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::{cat_file_batch, git};
use crate::OrdHarness;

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

fn git_head_state_at(git_dir: &Path) -> GitHeadState {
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

fn git_refs_at(git_dir: &Path) -> BTreeMap<String, String> {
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

fn loose_object_path(git_dir: &Path, oid_hex: &str) -> Result<PathBuf, String> {
    if !is_valid_oid_hex(oid_hex) {
        return Err(format!("invalid Git object ID: {oid_hex:?}"));
    }
    let normalized = oid_hex.to_ascii_lowercase();
    Ok(git_dir
        .join("objects")
        .join(&normalized[..2])
        .join(&normalized[2..]))
}

fn loose_object_exists_at(git_dir: &Path, oid_hex: &str) -> bool {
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

fn read_loose_object_at(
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

fn read_git_object(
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

fn parse_commit_tree_oid(commit_body: &[u8]) -> Result<String, String> {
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
        let path = crate::join(prefix, &entry.name);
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
