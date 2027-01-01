//! In-process `RefStorage::Files` and local `.git/config` readers for
//! read-only remote, branch, and `HEAD` queries in [`super`].
//!
//! Each helper detects unsupported layouts (`RefStorage::Reftable`,
//! `include`/`includeIf` directives, `config.worktree`, legacy
//! `.git/remotes`/`branches`, symlinks, or unreadable refs) and returns `None`
//! so the caller falls back cleanly to the corresponding `git` subprocess.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::git::binary::Git;
use crate::git::refs::files_read::read_branch_ref_oids_fast;
use crate::git::refs::{valid_ref_name, MAX_REF_FILE_BYTES};

use super::BranchRefOids;

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((first, rest)) = data.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    while let Some((last, rest)) = data.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    data
}

fn is_hex_oid(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 40 | 64) && bytes.iter().all(u8::is_ascii_hexdigit)
}

/// Parsed subset of local `<common_dir>/config` needed by in-process remote
/// and ref helpers.
#[derive(Debug, Default)]
struct LocalGitConfig {
    object_format: Option<ObjectFormat>,
    ref_storage_reftable: bool,
    ignorecase: bool,
    worktree_config: bool,
    has_include: bool,
    branch_remotes: HashMap<String, String>,
    remotes: BTreeSet<String>,
}

/// Unescapes a Git config subsection name inside `[section "subsection"]`.
/// Returns `None` if the header is malformed or contains unsupported escapes.
fn parse_section_header(line: &str) -> Option<(String, Option<String>)> {
    let inner = line.strip_prefix('[')?;
    let sec_len = inner
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
        .count();
    if sec_len == 0 {
        return None;
    }
    let (sec_raw, rest) = inner.split_at(sec_len);
    let section = sec_raw.to_ascii_lowercase();
    if let Some(after) = rest.strip_prefix(']') {
        let trailing = after.trim();
        if trailing.is_empty() || trailing.starts_with('#') || trailing.starts_with(';') {
            return Some((section, None));
        }
        return None;
    }
    // Legacy `[section.subsection]` syntax (subsection is lowercased by Git).
    if let Some(dot_rest) = rest.strip_prefix('.') {
        let (sub_raw, trailing_raw) = dot_rest.split_once(']')?;
        let sub = sub_raw.to_ascii_lowercase();
        let trailing = trailing_raw.trim();
        if trailing.is_empty() || trailing.starts_with('#') || trailing.starts_with(';') {
            return Some((section, Some(sub)));
        }
        return None;
    }
    // Standard `[section "subsection"]` syntax.
    let ws_trimmed = rest.trim_start_matches([' ', '\t']);
    if ws_trimmed.len() == rest.len() {
        return None;
    }
    let quoted = ws_trimmed.strip_prefix('"')?;
    let mut sub = String::new();
    let mut chars = quoted.chars();
    let mut closed = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                closed = true;
                break;
            }
            '\\' => {
                let next = chars.next()?;
                sub.push(next);
            }
            '\n' | '\r' => return None,
            _ => sub.push(ch),
        }
    }
    if !closed {
        return None;
    }
    let after_quote = chars.as_str();
    let after_bracket = after_quote.strip_prefix(']')?;
    let trailing = after_bracket.trim();
    if trailing.is_empty() || trailing.starts_with('#') || trailing.starts_with(';') {
        Some((section, Some(sub)))
    } else {
        None
    }
}

/// Parses a single Git config value on one line (without line continuations).
/// Returns `None` if the line uses continuations or unclosed quotes so the
/// caller falls back to `git config`.
fn parse_config_value(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();
    let mut last_non_ws_len = 0usize;
    let mut started = false;

    while let Some(ch) = chars.next() {
        if !started && !in_quotes && matches!(ch, ' ' | '\t') {
            continue;
        }
        match ch {
            '"' => {
                started = true;
                in_quotes = !in_quotes;
                last_non_ws_len = out.len();
            }
            '\\' => {
                started = true;
                let Some(next) = chars.next() else {
                    // Trailing backslash line continuation: fall back to Git.
                    return None;
                };
                match next {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'b' => out.push('\x08'),
                    _ => return None,
                }
                last_non_ws_len = out.len();
            }
            '#' | ';' if !in_quotes => {
                break;
            }
            ' ' | '\t' if !in_quotes => {
                out.push(ch);
            }
            _ => {
                started = true;
                out.push(ch);
                last_non_ws_len = out.len();
            }
        }
    }
    if in_quotes {
        return None;
    }
    out.truncate(last_non_ws_len);
    Some(out)
}

fn parse_local_git_config(bytes: &[u8]) -> Option<LocalGitConfig> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut cfg = LocalGitConfig::default();
    let mut current_section: Option<(String, Option<String>)> = None;

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            let (section, subsection) = parse_section_header(trimmed)?;
            if section == "include" || section == "includeif" {
                cfg.has_include = true;
            }
            current_section = Some((section, subsection));
            continue;
        }
        let (section, subsection) = current_section.as_ref()?;
        let (key_raw, val_opt) = match trimmed.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => {
                let key_end = trimmed.find(['#', ';']).unwrap_or(trimmed.len());
                (trimmed.get(..key_end)?, None)
            }
        };
        let key = key_raw.trim().to_ascii_lowercase();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let value = match val_opt {
            Some(v) => Some(parse_config_value(v)?),
            None => None,
        };

        match (section.as_str(), subsection.as_deref(), key.as_str()) {
            ("extensions", None, "objectformat") => {
                if let Some(v) = value.as_deref() {
                    if v.eq_ignore_ascii_case("sha256") {
                        cfg.object_format = Some(ObjectFormat::Sha256);
                    } else if v.eq_ignore_ascii_case("sha1") {
                        cfg.object_format = Some(ObjectFormat::Sha1);
                    } else {
                        return None;
                    }
                }
            }
            ("extensions", None, "refstorage") => {
                if let Some(v) = value.as_deref() {
                    if v.eq_ignore_ascii_case("reftable") {
                        cfg.ref_storage_reftable = true;
                    } else if v.eq_ignore_ascii_case("files") {
                        cfg.ref_storage_reftable = false;
                    } else {
                        return None;
                    }
                }
            }
            ("extensions", None, "worktreeconfig") => {
                cfg.worktree_config = value
                    .as_deref()
                    .map(|v| {
                        !matches!(
                            v.to_ascii_lowercase().as_str(),
                            "false" | "no" | "off" | "0" | ""
                        )
                    })
                    .unwrap_or(true);
            }
            ("core", None, "ignorecase") => {
                cfg.ignorecase = value
                    .as_deref()
                    .map(|v| {
                        !matches!(
                            v.to_ascii_lowercase().as_str(),
                            "false" | "no" | "off" | "0" | ""
                        )
                    })
                    .unwrap_or(true);
            }
            ("branch", Some(branch), "remote") => {
                if let Some(v) = value {
                    cfg.branch_remotes.insert(branch.to_owned(), v);
                }
            }
            ("remote", Some(remote), _) => {
                cfg.remotes.insert(remote.to_owned());
            }
            _ => {}
        }
    }

    Some(cfg)
}

fn read_local_git_config(common_dir: &Path) -> Option<LocalGitConfig> {
    let Ok(BoundedFile::Bytes(bytes)) =
        read_bounded(&common_dir.join("config"), crate::git::MAX_GIT_CONFIG_BYTES)
    else {
        return None;
    };
    parse_local_git_config(&bytes)
}

/// Returns `true` when `common_dir` appears to use the reftable backend.
fn is_reftable_repo(common_dir: &Path, local_cfg: Option<&LocalGitConfig>) -> bool {
    if common_dir.join("reftable").is_dir() {
        return true;
    }
    local_cfg.is_some_and(|c| c.ref_storage_reftable)
}

fn has_non_empty_dir(path: &Path) -> bool {
    fs::read_dir(path)
        .ok()
        .is_some_and(|mut entries| entries.next().is_some())
}

/// Resolves `current_attached_branch` in-process from `<git_dir>/HEAD` on
/// `RefStorage::Files`.
///
/// Returns `Some(result)` when resolved unambiguously in-process, or `None` to
/// signal fallback to `git symbolic-ref --quiet HEAD`.
pub(super) fn read_current_attached_branch_in_process(git: &Git) -> Option<Option<String>> {
    if git.common_dir().join("reftable").is_dir() {
        return None;
    }
    let Ok(BoundedFile::Bytes(data)) =
        read_bounded(&git.git_dir().join("HEAD"), MAX_REF_FILE_BYTES)
    else {
        return None;
    };
    let trimmed = trim_ascii_whitespace(&data);
    if let Some(rest) = trimmed.strip_prefix(b"ref:") {
        let target = trim_ascii_whitespace(rest);
        // Reftable stub HEAD uses `ref: refs/heads/.invalid`.
        if target == b"refs/heads/.invalid" || !valid_ref_name(target) {
            return None;
        }
        let target_str = std::str::from_utf8(target).ok()?;
        return Some(target_str.strip_prefix("refs/heads/").map(str::to_owned));
    }
    if is_hex_oid(trimmed) {
        return Some(None);
    }
    None
}

fn is_safe_remote_name(remote: &str) -> bool {
    !remote.is_empty()
        && !remote.starts_with('/')
        && !remote.ends_with('/')
        && !remote.contains('\\')
        && !remote.contains('\0')
        && !remote
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn remote_head_path(common_dir: &Path, remote: &str) -> PathBuf {
    let mut path = common_dir.join("refs").join("remotes");
    for seg in remote.split('/') {
        path.push(seg);
    }
    path.push("HEAD");
    path
}

/// Resolves `refs/remotes/<remote>/HEAD` in-process on `RefStorage::Files`.
///
/// Returns `Some(result)` when resolved unambiguously in-process, or `None` to
/// signal fallback to `git symbolic-ref --quiet refs/remotes/<remote>/HEAD`.
pub(super) fn read_remote_trunk_in_process(git: &Git, remote: &str) -> Option<Option<String>> {
    if !is_safe_remote_name(remote) {
        return None;
    }
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    if !valid_ref_name(head_ref.as_bytes()) {
        return None;
    }
    let local_cfg = read_local_git_config(git.common_dir());
    if is_reftable_repo(git.common_dir(), local_cfg.as_ref()) {
        return None;
    }
    let path = remote_head_path(git.common_dir(), remote);
    match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            let trimmed = trim_ascii_whitespace(&data);
            if let Some(rest) = trimmed.strip_prefix(b"ref:") {
                let target = trim_ascii_whitespace(rest);
                if !valid_ref_name(target) {
                    return None;
                }
                let target_str = std::str::from_utf8(target).ok()?;
                let prefix = format!("refs/remotes/{remote}/");
                let branch = target_str
                    .strip_prefix(&prefix)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned);
                Some(branch)
            } else if is_hex_oid(trimmed) {
                Some(None)
            } else {
                None
            }
        }
        // `packed-refs` never stores symbolic refs on `RefStorage::Files`.
        Ok(BoundedFile::NotFound) => Some(None),
        _ => None,
    }
}

/// Resolves `resolve_push_remote` in-process from local `<common_dir>/config`
/// when no `include`/`includeIf` directive, `config.worktree`, or legacy
/// `.git/remotes`/`branches` entry is present.
///
/// Returns `Some(remote)` when resolved unambiguously in-process, or `None` to
/// signal fallback to `git config --get` / `git remote`.
pub(super) fn resolve_push_remote_in_process(
    git: &Git,
    current_branch: Option<&str>,
) -> Option<String> {
    if git.git_dir().join("config.worktree").exists() {
        return None;
    }
    let cfg = read_local_git_config(git.common_dir())?;
    if cfg.has_include || cfg.worktree_config {
        return None;
    }
    if has_non_empty_dir(&git.common_dir().join("remotes"))
        || has_non_empty_dir(&git.common_dir().join("branches"))
    {
        return None;
    }

    if let Some(branch) = current_branch
        && let Some(remote) = cfg.branch_remotes.get(branch)
    {
        let trimmed = remote.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    if cfg.remotes.contains("origin") {
        return Some("origin".to_owned());
    }
    if cfg.remotes.len() == 1 {
        return cfg.remotes.into_iter().next();
    }
    None
}

/// Resolves `collect_branch_ref_oids` in-process on `RefStorage::Files` using
/// the loose and packed ref readers in [`crate::git::refs::files_read`].
///
/// Returns `Some(oids)` on success, or `None` to fall back to `git for-each-ref`.
pub(super) fn collect_branch_ref_oids_in_process(
    git: &Git,
    remote: Option<&str>,
) -> Option<BranchRefOids> {
    if let Some(r) = remote
        && !is_safe_remote_name(r)
    {
        return None;
    }
    let local_cfg = read_local_git_config(git.common_dir())?;
    if is_reftable_repo(git.common_dir(), Some(&local_cfg)) {
        return None;
    }
    let format = local_cfg.object_format.unwrap_or(ObjectFormat::Sha1);
    let folding = NameFolding {
        case: local_cfg.ignorecase,
        ..NameFolding::default()
    };
    let (local, remote_map) =
        read_branch_ref_oids_fast(git.common_dir(), format, folding, remote).ok()??;
    Some(BranchRefOids {
        local,
        remote: remote_map,
    })
}

pub(super) fn parse_git_id_hex(hex_str: &str) -> Option<pqvcs_kernel::git::GitId> {
    let format = match hex_str.len() {
        40 => ObjectFormat::Sha1,
        64 => ObjectFormat::Sha256,
        _ => return None,
    };
    let bytes = hex::decode(hex_str).ok()?;
    pqvcs_kernel::git::GitId::new(format, &bytes).ok()
}

pub(super) fn is_ancestor_in_ordinality_graph(
    store: &dyn pqvcs_kernel::store::ObjectStore,
    mapping: &crate::git::mapping::Mapping,
    ancestor: &pqvcs_kernel::hash::ObjectId,
    descendant: &pqvcs_kernel::hash::ObjectId,
    cache: &mut HashMap<pqvcs_kernel::hash::ObjectId, pqvcs_kernel::history::Change>,
) -> Option<bool> {
    if ancestor == descendant {
        return Some(true);
    }
    let mut visited = std::collections::HashSet::new();
    let mut work = vec![descendant.clone()];
    let mut saw_observed_boundary = false;
    while let Some(id) = work.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let Ok(change) = super::load_change_cached(store, &id, cache) else {
            return None;
        };
        if change.parents.is_empty() && mapping.observed_records.contains_key(&id) {
            saw_observed_boundary = true;
            continue;
        }
        for parent in &change.parents {
            if parent == ancestor {
                return Some(true);
            }
            if !visited.contains(parent) {
                work.push(parent.clone());
            }
        }
    }
    if saw_observed_boundary {
        None
    } else {
        Some(false)
    }
}
