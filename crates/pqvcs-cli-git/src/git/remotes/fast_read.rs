//! In-process `RefStorage::Files` and local `.git/config` fast-path readers
//! for [`super::current_attached_branch`], [`super::resolve_remote_trunk`],
//! [`super::resolve_push_remote`], and [`super::collect_branch_ref_oids`].
//!
//! Every reader returns `None` whenever reftable storage, `include` /
//! `includeIf` directives, `extensions.worktreeConfig`, symlinks, non-regular
//! files, oversized files, symbolic branch refs, or entry budget limits are
//! encountered, allowing the caller to fall back to the `git` binary with
//! identical output semantics.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::os_bytes;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::git::binary::Git;
use crate::git::config::{parse_bool, RefStorage};
use crate::git::refs::{
    byte_lines, parse_git_id, parse_head_file, read_files_head_link, valid_ref_name, HeadLink,
    LooseRefBudget, MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES,
};

use super::BranchRefOids;

/// Parsed summary of `<common_dir>/config` when it uses only standard,
/// self-contained repository configuration (no `include`, `includeIf`, or
/// `extensions.worktreeConfig`).
struct LocalRepoConfig {
    ref_storage: RefStorage,
    object_format: ObjectFormat,
    ignorecase: bool,
    branch_remotes: HashMap<String, String>,
    remotes: Vec<String>,
}

/// Returns `true` when either `<common_dir>/reftable` or `<git_dir>/reftable`
/// exists on disk.
fn has_reftable_dir(git: &Git) -> bool {
    git.common_dir().join("reftable").exists() || git.git_dir().join("reftable").exists()
}

/// Reads and parses `<common_dir>/config` bounded by `MAX_GIT_CONFIG_BYTES`.
/// Returns `None` whenever the config is unreadable, oversized, uses
/// `include` / `includeIf` / `extensions.worktreeConfig`, or contains
/// non-standard syntax.
fn read_local_repo_config(common_dir: &Path) -> Option<LocalRepoConfig> {
    let config_path = common_dir.join("config");
    let data = match read_bounded(&config_path, crate::git::MAX_GIT_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        _ => return None,
    };
    parse_local_repo_config(&data)
}

/// Returns the parsed [`LocalRepoConfig`] only when the repository uses
/// `RefStorage::Files` and has no reftable directory.
fn read_files_storage_config(git: &Git) -> Option<LocalRepoConfig> {
    if has_reftable_dir(git) {
        return None;
    }
    let cfg = read_local_repo_config(git.common_dir())?;
    matches!(cfg.ref_storage, RefStorage::Files).then_some(cfg)
}

fn parse_local_repo_config(raw: &[u8]) -> Option<LocalRepoConfig> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut ref_storage = RefStorage::Files;
    let mut object_format = ObjectFormat::Sha1;
    let mut ignorecase = false;
    let mut branch_remotes: HashMap<String, String> = HashMap::new();
    let mut remotes: Vec<String> = Vec::new();
    let mut seen_remotes: HashSet<String> = HashSet::new();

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
                return None;
            }
            current_section = Some((section, subsection));
            continue;
        }

        // Bail out on line continuations so multi-line values fall back to git.
        if has_trailing_unescaped_backslash(trimmed) {
            return None;
        }

        let (section, subsection) = current_section.as_ref()?;
        let (key, value) = parse_key_value(trimmed)?;

        match (section.as_str(), subsection.as_deref()) {
            ("extensions", None) => match key.as_str() {
                "worktreeconfig" => return None,
                "refstorage" => {
                    let val = value?;
                    if val.eq_ignore_ascii_case("files") {
                        ref_storage = RefStorage::Files;
                    } else if val.eq_ignore_ascii_case("reftable") {
                        ref_storage = RefStorage::Reftable;
                    } else {
                        return None;
                    }
                }
                "objectformat" => {
                    let val = value?;
                    if val.eq_ignore_ascii_case("sha1") {
                        object_format = ObjectFormat::Sha1;
                    } else if val.eq_ignore_ascii_case("sha256") {
                        object_format = ObjectFormat::Sha256;
                    } else {
                        return None;
                    }
                }
                _ => {}
            },
            ("core", None) if key == "ignorecase" => {
                ignorecase = match value {
                    Some(val) => parse_bool(val.as_bytes()).ok()?,
                    None => true,
                };
            }
            ("branch", Some(branch_name)) if key == "remote" => {
                let val = value?;
                branch_remotes.insert(branch_name.to_owned(), val);
            }
            ("remote", Some(remote_name)) if seen_remotes.insert(remote_name.to_owned()) => {
                remotes.push(remote_name.to_owned());
            }
            _ => {}
        }
    }

    Some(LocalRepoConfig {
        ref_storage,
        object_format,
        ignorecase,
        branch_remotes,
        remotes,
    })
}

fn has_trailing_unescaped_backslash(line: &str) -> bool {
    let trailing = line.bytes().rev().take_while(|&b| b == b'\\').count();
    trailing & 1 == 1
}

/// Parses `[section]` or `[section "subsection"]`. Returns `None` for legacy
/// `[section.subsection]` syntax, malformed headers, or inline key-value pairs
/// on the same line as the section header.
fn parse_section_header(line: &str) -> Option<(String, Option<String>)> {
    let bytes = line.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut i = 1usize;
    let name_start = i;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b.is_ascii_alphanumeric() || b == b'-' {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    if i == name_start {
        return None;
    }
    let section = line.get(name_start..i)?.to_ascii_lowercase();

    let mut subsection = None;
    let next = *bytes.get(i)?;
    if next == b']' {
        i = i.saturating_add(1);
    } else if next == b' ' || next == b'\t' {
        while i < bytes.len() && matches!(bytes.get(i), Some(b' ' | b'\t')) {
            i = i.saturating_add(1);
        }
        if bytes.get(i) != Some(&b'"') {
            return None;
        }
        i = i.saturating_add(1);
        let mut sub = String::new();
        let mut closed = false;
        while i < bytes.len() {
            let ch = line.get(i..)?.chars().next()?;
            i = i.saturating_add(ch.len_utf8());
            match ch {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let esc = line.get(i..)?.chars().next()?;
                    i = i.saturating_add(esc.len_utf8());
                    match esc {
                        '\\' | '"' => sub.push(esc),
                        _ => return None,
                    }
                }
                _ => sub.push(ch),
            }
        }
        if !closed || bytes.get(i) != Some(&b']') {
            return None;
        }
        i = i.saturating_add(1);
        subsection = Some(sub);
    } else {
        // Legacy `[section.subsection]` or malformed header -> fall back to git.
        return None;
    }

    let trailing = line.get(i..)?.trim_start_matches([' ', '\t']);
    if !trailing.is_empty() && !trailing.starts_with('#') && !trailing.starts_with(';') {
        return None;
    }
    Some((section, subsection))
}

/// Parses `key = value` or `key` (implicit boolean `None`).
/// Returns `None` on malformed keys, unclosed quotes, or non-trivial escapes.
fn parse_key_value(line: &str) -> Option<(String, Option<String>)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b.is_ascii_alphanumeric() || b == b'-' {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    if i == 0 || !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    let key = line.get(..i)?.to_ascii_lowercase();
    let rest = line.get(i..)?.trim_start_matches([' ', '\t']);
    if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
        return Some((key, None));
    }
    let raw_val = rest.strip_prefix('=')?.trim_start_matches([' ', '\t']);
    let val = parse_config_value(raw_val)?;
    Some((key, Some(val)))
}

fn parse_config_value(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut chars = raw.chars();
    let mut last_non_ws_len = 0usize;

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => {
                    in_quotes = false;
                    last_non_ws_len = out.len();
                }
                '\\' => {
                    let esc = chars.next()?;
                    match esc {
                        '\\' | '"' => out.push(esc),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        _ => return None,
                    }
                    last_non_ws_len = out.len();
                }
                _ => {
                    out.push(ch);
                    last_non_ws_len = out.len();
                }
            }
        } else {
            match ch {
                '"' => {
                    in_quotes = true;
                    last_non_ws_len = out.len();
                }
                '#' | ';' => break,
                '\\' => {
                    let esc = chars.next()?;
                    match esc {
                        '\\' | '"' => out.push(esc),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        _ => return None,
                    }
                    last_non_ws_len = out.len();
                }
                ' ' | '\t' => {
                    out.push(ch);
                }
                _ => {
                    out.push(ch);
                    last_non_ws_len = out.len();
                }
            }
        }
    }
    if in_quotes {
        return None;
    }
    out.truncate(last_non_ws_len);
    Some(out)
}

fn join_ref_components(base: &Path, ref_suffix: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for part in ref_suffix.split('/') {
        path.push(part);
    }
    path
}

/// In-process `RefStorage::Files` fast path for [`super::current_attached_branch`].
///
/// Returns `Some(result)` when resolved in-process, or `None` when the caller
/// should fall back to `git symbolic-ref --quiet HEAD`.
pub(super) fn fast_current_attached_branch(git: &Git) -> Option<Option<String>> {
    let _cfg = read_files_storage_config(git)?;
    match read_files_head_link(git.git_dir()) {
        Ok(HeadLink::Detached(_)) => Some(None),
        Ok(HeadLink::Symbolic(target)) => {
            let target_str = std::str::from_utf8(&target).ok()?;
            let branch = target_str.strip_prefix("refs/heads/")?;
            if branch.is_empty() {
                return None;
            }
            // Guard against chained symbolic refs (`HEAD -> refs/heads/a -> refs/heads/b`):
            // `git symbolic-ref` resolves them recursively, so fall back if the target is a symref.
            let loose_branch_path =
                join_ref_components(&git.common_dir().join("refs").join("heads"), branch);
            if let Ok(BoundedFile::Bytes(data)) = read_bounded(&loose_branch_path, 8)
                && data.starts_with(b"ref:")
            {
                return None;
            }
            Some(Some(branch.to_owned()))
        }
        Err(_) => None,
    }
}

/// In-process `RefStorage::Files` fast path for [`super::resolve_remote_trunk`].
///
/// Returns `Some(result)` when resolved in-process, or `None` when the caller
/// should fall back to `git symbolic-ref --quiet refs/remotes/<remote>/HEAD`.
pub(super) fn fast_resolve_remote_trunk(git: &Git, remote: &str) -> Option<Option<String>> {
    let _cfg = read_files_storage_config(git)?;
    if remote.is_empty() || !valid_ref_name(format!("refs/remotes/{remote}/HEAD").as_bytes()) {
        return None;
    }
    let path =
        join_ref_components(&git.common_dir().join("refs").join("remotes"), remote).join("HEAD");
    match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => match parse_head_file(&data) {
            Ok(HeadLink::Symbolic(target)) => {
                let full = std::str::from_utf8(&target).ok()?;
                let prefix = format!("refs/remotes/{remote}/");
                let branch = full.strip_prefix(&prefix).filter(|name| !name.is_empty())?;
                Some(Some(branch.to_owned()))
            }
            Ok(HeadLink::Detached(_)) => Some(None),
            Err(_) => None,
        },
        // In `RefStorage::Files`, `packed-refs` never stores symbolic refs, and
        // `read_bounded` uses the same OS path lookup semantics as Git's files
        // backend. A missing loose `HEAD` therefore always means no remote
        // trunk symref exists, regardless of `core.ignorecase`.
        Ok(BoundedFile::NotFound) => Some(None),
        _ => None,
    }
}

/// In-process config fast path for [`super::resolve_push_remote`] (called only
/// when `explicit` is `None`).
///
/// Returns `Some(result)` when resolved from `<common_dir>/config`, or `None`
/// when the caller should fall back to `git config` / `git remote`.
pub(super) fn fast_resolve_push_remote(
    git: &Git,
    current_branch: Option<&str>,
) -> Option<Result<String, CliError>> {
    let cfg = read_local_repo_config(git.common_dir())?;
    // Legacy `.git/remotes/` and `.git/branches/` directories can define remotes
    // outside `.git/config`; fall back to `git remote` if either exists.
    if git.common_dir().join("remotes").exists() || git.common_dir().join("branches").exists() {
        return None;
    }
    if let Some(branch) = current_branch
        && let Some(remote) = cfg.branch_remotes.get(branch)
    {
        let trimmed = remote.trim();
        if !trimmed.is_empty() {
            return Some(Ok(trimmed.to_owned()));
        }
    }
    if cfg.remotes.iter().any(|remote| remote == "origin") {
        return Some(Ok("origin".to_owned()));
    }
    if let [only] = cfg.remotes.as_slice() {
        return Some(Ok(only.clone()));
    }
    Some(Err(CliError::Git {
        command: "push".to_owned(),
        status: None,
        stderr: "no default Git remote found; pass a remote name explicitly".to_owned(),
    }))
}

/// Scans a loose ref directory under `dir` (corresponding to `prefix`, e.g.
/// `b"refs/heads"` or `b"refs/remotes/origin"`), collecting direct OIDs into
/// `out` keyed by the ref name suffix after `<prefix>/`.
///
/// Mirrors the safety rules of `refs/files_read.rs`: rejects symlinks,
/// non-regular files, invalid ref names, oversized files, and entry/depth
/// budget overflows by returning `None` (triggering `git for-each-ref`
/// fallback). When `allow_remote_head_symref` is `true`, a symbolic
/// `<prefix>/HEAD` is captured into `remote_head_symref` instead of forcing
/// a fallback.
fn scan_loose_branch_dir(
    dir: &Path,
    prefix: &[u8],
    format: ObjectFormat,
    out: &mut HashMap<String, String>,
    allow_remote_head_symref: bool,
    remote_head_symref: &mut Option<String>,
    budget: &mut LooseRefBudget,
) -> Option<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.file_type().is_symlink() => return None,
        Ok(_) => return Some(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Some(());
        }
        Err(_) => return None,
    }

    let mut stack = vec![(dir.to_path_buf(), prefix.to_vec(), 0usize)];
    while let Some((current_dir, current_prefix, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        };
        for entry in entries {
            if !budget.take_entry() {
                return None;
            }
            let entry = entry.ok()?;
            let path = entry.path();
            let file_type = entry.file_type().ok()?;
            let os = entry.file_name();
            let name = os_bytes(&os)?;
            let mut ref_name = current_prefix.clone();
            ref_name.push(b'/');
            ref_name.extend_from_slice(&name);

            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if !budget.allows_depth(next_depth) {
                    return None;
                }
                stack.push((path, ref_name, next_depth));
            } else if file_type.is_file() {
                if !valid_ref_name(&ref_name) {
                    return None;
                }
                let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                    Ok(BoundedFile::Bytes(data)) => data,
                    _ => return None,
                };
                let ref_str = std::str::from_utf8(&ref_name).ok()?;
                let prefix_str = std::str::from_utf8(prefix).ok()?;
                let branch = ref_str.strip_prefix(prefix_str)?.strip_prefix('/')?;
                if branch.is_empty() {
                    continue;
                }
                if data.starts_with(b"ref:") {
                    if allow_remote_head_symref && branch == "HEAD" {
                        let HeadLink::Symbolic(target) = parse_head_file(&data).ok()? else {
                            return None;
                        };
                        let target_str = std::str::from_utf8(&target).ok()?;
                        *remote_head_symref = Some(target_str.to_owned());
                        continue;
                    }
                    return None;
                }
                let lines = byte_lines(&data);
                let [line] = lines.as_slice() else {
                    return None;
                };
                let id = parse_git_id(format, line)?;
                out.insert(branch.to_owned(), hex::encode(id.bytes()));
            } else {
                return None;
            }
        }
    }
    Some(())
}

/// Returns `true` when overlaying `loose` refs onto `packed` refs under
/// `core.ignorecase = true` could encounter case-folded shadowing or
/// non-ASCII normalization ambiguity, signalling a fallback to `git for-each-ref`.
fn has_case_folding_ambiguity(
    packed: &HashMap<String, String>,
    loose: &HashMap<String, String>,
) -> bool {
    if packed.is_empty() || loose.is_empty() {
        return false;
    }
    let mut packed_folded: HashMap<String, Option<&str>> = HashMap::with_capacity(packed.len());
    for name in packed.keys() {
        if !name.is_ascii() {
            return true;
        }
        let folded = name.to_ascii_uppercase();
        packed_folded
            .entry(folded)
            .and_modify(|existing| {
                if *existing != Some(name.as_str()) {
                    *existing = None;
                }
            })
            .or_insert(Some(name.as_str()));
    }
    for name in loose.keys() {
        if !name.is_ascii() {
            return true;
        }
        if let Some(packed_name) = packed_folded.get(&name.to_ascii_uppercase())
            && *packed_name != Some(name.as_str())
        {
            return true;
        }
    }
    false
}

/// In-process `RefStorage::Files` fast path for [`super::collect_branch_ref_oids`].
///
/// Scans loose refs before reading `packed-refs` so concurrent `git pack-refs`
/// cannot drop a ref. Returns `None` on reftable, symbolic branch refs,
/// symlinks, oversized `packed-refs`, or entry budget limits so the caller
/// falls back to `git for-each-ref`.
pub(super) fn fast_collect_branch_ref_oids(
    git: &Git,
    remote: Option<&str>,
) -> Option<BranchRefOids> {
    let cfg = read_files_storage_config(git)?;
    if let Some(r) = remote
        && (r.is_empty() || !valid_ref_name(format!("refs/remotes/{r}/x").as_bytes()))
    {
        return None;
    }

    let mut budget = LooseRefBudget::default();
    let mut loose_local = HashMap::new();
    let mut unused_symref = None;
    scan_loose_branch_dir(
        &git.common_dir().join("refs").join("heads"),
        b"refs/heads",
        cfg.object_format,
        &mut loose_local,
        false,
        &mut unused_symref,
        &mut budget,
    )?;

    let mut loose_remote = HashMap::new();
    let mut remote_head_symref = None;
    if let Some(r) = remote {
        let remote_dir = join_ref_components(&git.common_dir().join("refs").join("remotes"), r);
        let remote_prefix = format!("refs/remotes/{r}");
        scan_loose_branch_dir(
            &remote_dir,
            remote_prefix.as_bytes(),
            cfg.object_format,
            &mut loose_remote,
            true,
            &mut remote_head_symref,
            &mut budget,
        )?;
    }

    let mut result = BranchRefOids::default();
    let remote_prefix = remote.map(|r| format!("refs/remotes/{r}/"));

    let packed_path = git.common_dir().join("packed-refs");
    match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            for line in byte_lines(&data) {
                if line.starts_with(b"#") || line.starts_with(b"^") {
                    continue;
                }
                if line.is_empty() {
                    return None;
                }
                let mut fields = line.splitn(2, |&b| b == b' ');
                let hex_bytes = fields.next()?;
                let name_bytes = fields.next()?;
                if hex_bytes.is_empty() || name_bytes.is_empty() || !valid_ref_name(name_bytes) {
                    return None;
                }
                let id = parse_git_id(cfg.object_format, hex_bytes)?;
                let Ok(refname) = std::str::from_utf8(name_bytes) else {
                    continue;
                };
                if let Some(branch) = refname.strip_prefix("refs/heads/") {
                    if !branch.is_empty() {
                        result
                            .local
                            .insert(branch.to_owned(), hex::encode(id.bytes()));
                    }
                } else if let Some(prefix) = remote_prefix.as_deref()
                    && let Some(branch) = refname.strip_prefix(prefix)
                    && !branch.is_empty()
                {
                    result
                        .remote
                        .insert(branch.to_owned(), hex::encode(id.bytes()));
                }
            }
        }
        Ok(BoundedFile::NotFound) => {}
        _ => return None,
    }

    if cfg.ignorecase
        && (has_case_folding_ambiguity(&result.local, &loose_local)
            || has_case_folding_ambiguity(&result.remote, &loose_remote))
    {
        return None;
    }

    // Loose refs take precedence over packed-refs.
    result.local.extend(loose_local);
    result.remote.extend(loose_remote);

    if let Some(target) = remote_head_symref {
        let prefix = remote_prefix.as_deref()?;
        let trunk = target.strip_prefix(prefix)?;
        let oid = result.remote.get(trunk)?.clone();
        result.remote.insert("HEAD".to_owned(), oid);
    }

    Some(result)
}
