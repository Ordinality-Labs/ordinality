//! In-process Git ref readers for integration test assertions, with automatic
//! fallback to the `git` CLI on reftable repositories or non-standard refs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::is_lowercase_hex;
use crate::OrdHarness;

fn walk_loose_refs(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>) -> Option<()> {
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let file_type = entry.file_type().ok()?;
        if file_type.is_symlink() {
            return None;
        }
        let name = entry.file_name().into_string().ok()?;
        let full_name = format!("{prefix}/{name}");
        if file_type.is_dir() {
            walk_loose_refs(&entry.path(), &full_name, out)?;
        } else if file_type.is_file() {
            if name.ends_with(".lock") {
                return None;
            }
            let raw = fs::read_to_string(entry.path()).ok()?;
            let trimmed = raw.trim();
            if trimmed.starts_with("ref:")
                || !matches!(trimmed.len(), 40 | 64)
                || !is_lowercase_hex(trimmed)
            {
                return None;
            }
            out.insert(full_name, trimmed.to_owned());
        } else {
            return None;
        }
    }
    Some(())
}

fn resolve_git_dir(repo_dir: &Path) -> Option<PathBuf> {
    let dot_git = repo_dir.join(".git");
    if dot_git.is_dir() {
        Some(dot_git)
    } else if repo_dir.join("HEAD").is_file() {
        Some(repo_dir.to_path_buf())
    } else {
        None
    }
}

fn is_reftable_git_dir(git_dir: &Path) -> bool {
    git_dir.join("reftable").is_dir()
}

fn parse_packed_refs_into(path: &Path, out: &mut BTreeMap<String, String>) -> Option<()> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
        Err(_) => return None,
    };
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let (oid, name) = line.split_once(' ')?;
        if !matches!(oid.len(), 40 | 64) || !is_lowercase_hex(oid) || name.is_empty() {
            return None;
        }
        out.insert(name.to_owned(), oid.to_owned());
    }
    Some(())
}

/// Reads all refs under `<git_dir>/refs/` and `<git_dir>/packed-refs` in-process
/// (loose refs override packed refs).
///
/// Returns `None` if `<git_dir>` uses reftable, `<git_dir>/refs` is missing,
/// or any entry is a symbolic ref, symlink, lockfile, or malformed ref,
/// signalling the caller to fall back to `git for-each-ref`.
fn read_refs_files_in_process(git_dir: &Path) -> Option<BTreeMap<String, String>> {
    if is_reftable_git_dir(git_dir) {
        return None;
    }
    let refs_dir = git_dir.join("refs");
    if !refs_dir.is_dir() {
        return None;
    }
    let mut loose = BTreeMap::new();
    walk_loose_refs(&refs_dir, "refs", &mut loose)?;
    let mut refs = BTreeMap::new();
    parse_packed_refs_into(&git_dir.join("packed-refs"), &mut refs)?;
    refs.extend(loose);
    Some(refs)
}

/// Reads all refs under `refs/` in-process on `RefStorage::Files` (supporting
/// both loose refs and `packed-refs`), falling back to `git for-each-ref` on
/// reftable or symbolic/non-standard refs.
pub fn read_refs_in_process_or_git(ord: &OrdHarness) -> BTreeMap<String, String> {
    if let Some(refs) = read_refs_files_in_process(&ord.work().join(".git")) {
        return refs;
    }
    let lines = crate::git::git_ok(ord, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    String::from_utf8(lines)
        .unwrap()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(name, id)| (name.to_owned(), id.to_owned()))
        })
        .collect()
}

fn read_single_ref_in_process(git_dir: &Path, ref_name: &str) -> Option<Option<String>> {
    if is_reftable_git_dir(git_dir)
        || !ref_name.starts_with("refs/")
        || ref_name.contains("..")
        || ref_name.contains('^')
        || ref_name.contains('~')
        || ref_name.contains(':')
        || ref_name.contains('\\')
    {
        return None;
    }
    let mut loose_path = git_dir.to_path_buf();
    for seg in ref_name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        loose_path.push(seg);
    }
    match fs::symlink_metadata(&loose_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let raw = fs::read_to_string(&loose_path).ok()?;
            let trimmed = raw.trim();
            if let Some(sym) = trimmed.strip_prefix("ref:") {
                let target = sym.trim();
                return read_single_ref_in_process(git_dir, target);
            }
            if matches!(trimmed.len(), 40 | 64) && is_lowercase_hex(trimmed) {
                return Some(Some(trimmed.to_owned()));
            }
            return None;
        }
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let packed_path = git_dir.join("packed-refs");
    let content = match fs::read_to_string(&packed_path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let (oid, name) = line.split_once(' ')?;
        if !matches!(oid.len(), 40 | 64) || !is_lowercase_hex(oid) {
            return None;
        }
        if name == ref_name {
            return Some(Some(oid.to_owned()));
        }
    }
    Some(None)
}

fn read_symbolic_head_in_process(git_dir: &Path) -> Option<Option<String>> {
    if is_reftable_git_dir(git_dir) {
        return None;
    }
    let raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = raw.trim();
    if let Some(sym) = trimmed.strip_prefix("ref:") {
        let target = sym.trim();
        if target == "refs/heads/.invalid" || target.is_empty() {
            return None;
        }
        return Some(Some(target.to_owned()));
    }
    if matches!(trimmed.len(), 40 | 64) && is_lowercase_hex(trimmed) {
        return Some(None);
    }
    None
}

fn read_head_oid_in_process(git_dir: &Path) -> Option<String> {
    if is_reftable_git_dir(git_dir) {
        return None;
    }
    let raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = raw.trim();
    if let Some(sym) = trimmed.strip_prefix("ref:") {
        let target = sym.trim();
        if target == "refs/heads/.invalid" {
            return None;
        }
        return read_single_ref_in_process(git_dir, target).flatten();
    }
    if matches!(trimmed.len(), 40 | 64) && is_lowercase_hex(trimmed) {
        return Some(trimmed.to_owned());
    }
    None
}

/// Resolves `HEAD` in `dir` (non-bare worktree or bare repo) to its lowercase
/// hex commit OID in-process on `RefStorage::Files`, falling back to
/// `git rev-parse HEAD` on reftable or unreadable refs.
pub fn git_head_oid_in(dir: &Path, ord: &OrdHarness) -> String {
    if let Some(git_dir) = resolve_git_dir(dir)
        && let Some(oid) = read_head_oid_in_process(&git_dir)
    {
        return oid;
    }
    String::from_utf8(crate::git::git_in_dir(dir, ord, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned()
}

/// Resolves `HEAD` in `ord.work()` to its lowercase hex commit OID in-process
/// on `RefStorage::Files`, falling back to `git rev-parse HEAD` otherwise.
pub fn git_head_oid(ord: &OrdHarness) -> String {
    git_head_oid_in(&ord.work(), ord)
}

/// Resolves `ref_name` (e.g. `refs/heads/main`, `refs/tags/v1`) in `dir`
/// (non-bare or bare repo) to its lowercase hex OID in-process on
/// `RefStorage::Files`, falling back to `git rev-parse <ref_name>` otherwise.
pub fn git_ref_oid_in(dir: &Path, ord: &OrdHarness, ref_name: &str) -> String {
    if let Some(git_dir) = resolve_git_dir(dir)
        && let Some(Some(oid)) = read_single_ref_in_process(&git_dir, ref_name)
    {
        return oid;
    }
    String::from_utf8(crate::git::git_in_dir(dir, ord, &["rev-parse", ref_name]))
        .unwrap()
        .trim()
        .to_owned()
}

/// Resolves `ref_name` in `ord.work()` to its lowercase hex OID in-process on
/// `RefStorage::Files`, falling back to `git rev-parse <ref_name>` otherwise.
pub fn git_ref_oid(ord: &OrdHarness, ref_name: &str) -> String {
    git_ref_oid_in(&ord.work(), ord, ref_name)
}

/// Returns the symbolic target of `HEAD` (e.g. `Some("refs/heads/main")`) or
/// `None` when `HEAD` is detached, reading `<git_dir>/HEAD` in-process on
/// `RefStorage::Files` and falling back to `git symbolic-ref -q HEAD` otherwise.
pub fn git_symbolic_head(ord: &OrdHarness) -> Option<String> {
    if let Some(git_dir) = resolve_git_dir(&ord.work())
        && let Some(sym) = read_symbolic_head_in_process(&git_dir)
    {
        return sym;
    }
    let out = crate::git::git(ord, ["symbolic-ref", "-q", "HEAD"]);
    if out.status.success() {
        Some(String::from_utf8(out.stdout).unwrap().trim().to_owned())
    } else {
        None
    }
}

/// Returns `true` when `ref_name` exists in `dir` (non-bare or bare repo),
/// checking loose refs and `packed-refs` in-process on `RefStorage::Files` and
/// falling back to `git show-ref --verify --quiet <ref_name>` otherwise.
pub fn git_ref_exists_in(dir: &Path, ord: &OrdHarness, ref_name: &str) -> bool {
    if let Some(git_dir) = resolve_git_dir(dir)
        && let Some(found) = read_single_ref_in_process(&git_dir, ref_name)
    {
        return found.is_some();
    }
    let mut cmd = std::process::Command::new(crate::git::git_executable());
    cmd.current_dir(dir)
        .args(["show-ref", "--verify", "--quiet", ref_name]);
    crate::git::isolate_git(&mut cmd, ord);
    cmd.status().expect("run git show-ref").success()
}

/// Returns `true` when `ref_name` exists in `ord.work()`, checking loose refs
/// and `packed-refs` in-process on `RefStorage::Files` and falling back to
/// `git show-ref --verify --quiet <ref_name>` otherwise.
pub fn git_ref_exists(ord: &OrdHarness, ref_name: &str) -> bool {
    git_ref_exists_in(&ord.work(), ord, ref_name)
}
