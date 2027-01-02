//! Serialization and parsing for `.ord/git/config-cache`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::display::escape_ascii;
use pqvcs_cli_core::wc::portable::Normalization;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::{
    is_filter_command_key, path_from_bytes, AutoCrlf, Cache, CandidateFile, Eol, FileKey,
    GitConfig, RefStorage, MAX_GIT_CONFIG_BYTES,
};

#[doc(hidden)]
pub fn read_cache(path: &Path) -> Option<Cache> {
    let BoundedFile::Bytes(bytes) = read_bounded(path, MAX_GIT_CONFIG_BYTES).ok()? else {
        return None;
    };
    parse_cache(&bytes)
}

/// Writes the cache deterministically as `key = value` lines.
#[doc(hidden)]
pub fn write_cache(path: &Path, cache: &Cache) -> Result<(), CliError> {
    // The cache is rebuildable from Git, so it does not pay for file and
    // directory fsyncs. The rename is still atomic to concurrent readers;
    // after a power loss a missing, zero-filled, or tail-truncated file fails
    // the trailing end marker check and falls back to `read_fresh`.
    atomic_write_with_retry(path, render_cache(cache).as_bytes(), WriteDurability::NONE)
}

/// Renders the cache. Arbitrary bytes use `display::escape_ascii`, so the text
/// is printable ASCII even when a path or identity is not.
#[doc(hidden)]
pub fn render_cache(cache: &Cache) -> String {
    let mut out = String::new();
    line(&mut out, "format", "14");
    line(
        &mut out,
        "version",
        &format!(
            "{}.{}.{}",
            cache.version.0, cache.version.1, cache.version.2
        ),
    );
    line(&mut out, "binary", &render_file_key(&cache.binary));
    line(
        &mut out,
        "git_dir",
        &escape_ascii(cache.git_dir.as_os_str().as_encoded_bytes()),
    );
    line(
        &mut out,
        "autocrlf",
        match cache.config.autocrlf {
            AutoCrlf::False => "false",
            AutoCrlf::True => "true",
            AutoCrlf::Input => "input",
        },
    );
    line(
        &mut out,
        "eol",
        match cache.config.eol {
            Eol::Native => "native",
            Eol::Lf => "lf",
            Eol::Crlf => "crlf",
        },
    );
    line(&mut out, "symlinks", bool_text(cache.config.symlinks));
    line(&mut out, "ignorecase", bool_text(cache.config.ignorecase));
    line(
        &mut out,
        "normalization",
        cache.config.normalization.as_str(),
    );
    line(&mut out, "name", &render_option_bytes(&cache.config.name));
    line(&mut out, "email", &render_option_bytes(&cache.config.email));
    line(
        &mut out,
        "editor",
        &render_option_bytes(&cache.config.editor),
    );
    line(
        &mut out,
        "commit_template",
        &render_option_path(&cache.config.commit_template),
    );
    line(
        &mut out,
        "excludes_file",
        &render_option_path(&cache.config.excludes_file),
    );
    line(
        &mut out,
        "attributes_file",
        &render_option_path(&cache.config.attributes_file),
    );
    line(
        &mut out,
        "attributes_file_exists",
        bool_text(cache.config.attributes_file_exists),
    );
    line(
        &mut out,
        "info_attributes_exists",
        bool_text(cache.config.info_attributes_exists),
    );
    line(
        &mut out,
        "object_format",
        match cache.config.object_format {
            ObjectFormat::Sha1 => "sha1",
            ObjectFormat::Sha256 => "sha256",
        },
    );
    line(
        &mut out,
        "ref_storage",
        match cache.config.ref_storage {
            RefStorage::Files => "files",
            RefStorage::Reftable => "reftable",
        },
    );
    line(
        &mut out,
        "sparse_checkout",
        bool_text(cache.config.sparse_checkout),
    );
    line(
        &mut out,
        "sparse_checkout_cone",
        render_option_bool(cache.config.sparse_checkout_cone),
    );
    line(
        &mut out,
        "partial_clone_remote",
        &render_option_bytes(&cache.config.partial_clone_remote),
    );
    line(
        &mut out,
        "partial_clone_filter",
        &render_option_bytes(&cache.config.partial_clone_filter),
    );
    line(
        &mut out,
        "worktree",
        &render_option_bytes(&cache.config.worktree),
    );
    line(&mut out, "bare", bool_text(cache.config.bare));
    line(
        &mut out,
        "lfs_storage",
        &render_option_path(&cache.config.lfs_storage),
    );
    line(
        &mut out,
        "hooks_path",
        &render_option_path(&cache.config.hooks_path),
    );
    for (key, command) in &cache.config.filters {
        line(
            &mut out,
            "filter",
            &format!("{}={}", escape_ascii(key), escape_ascii(command)),
        );
    }
    for driver in &cache.config.filter_required {
        line(&mut out, "filter_required", &escape_ascii(driver));
    }
    for driver in &cache.config.non_deterministic_filters {
        line(&mut out, "non_deterministic_filter", &escape_ascii(driver));
    }
    for (branch, remote) in &cache.config.branch_remotes {
        line(&mut out, "branch_remote", &render_pair(branch, remote));
    }
    for (branch, merge) in &cache.config.branch_merges {
        line(&mut out, "branch_merge", &render_pair(branch, merge));
    }
    for branch in &cache.config.local_tracking_branches {
        line(&mut out, "local_tracking_branch", &escape_ascii(branch));
    }
    for (remote, fetches) in &cache.config.remote_fetches {
        for refspec in fetches {
            line(&mut out, "remote_fetch", &render_pair(remote, refspec));
        }
    }
    for (remote, url) in &cache.config.remote_urls {
        line(&mut out, "remote_url", &render_pair(remote, url));
    }
    for (remote, url) in &cache.config.remote_push_urls {
        line(&mut out, "remote_push_url", &render_pair(remote, url));
    }
    line(
        &mut out,
        "has_url_rewrites",
        bool_text(cache.config.has_url_rewrites),
    );
    line(
        &mut out,
        "head_state",
        &render_option_bytes(&cache.head_state),
    );
    line(&mut out, "home", &render_option_bytes(&cache.home));
    line(
        &mut out,
        "xdg_config_home",
        &render_option_bytes(&cache.xdg_config_home),
    );
    line(
        &mut out,
        "git_config_nosystem",
        &render_option_bytes(&cache.git_config_nosystem),
    );
    line(
        &mut out,
        "userprofile",
        &render_option_bytes(&cache.userprofile),
    );
    line(&mut out, "ord_git", &render_option_bytes(&cache.ord_git));
    line(&mut out, "path", &render_option_bytes(&cache.path));
    line(&mut out, "pathext", &render_option_bytes(&cache.pathext));
    line(&mut out, "msystem", &render_option_bytes(&cache.msystem));
    for file in &cache.files {
        line(&mut out, "file", &render_file_key(file));
    }
    for candidate in &cache.candidates {
        line(&mut out, "candidate", &render_candidate(candidate));
    }
    line(&mut out, "end", "1");
    out
}

/// Appends one `key = value` line.
fn line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" = ");
    out.push_str(value);
    out.push('\n');
}

/// Renders a Boolean cache value.
fn bool_text(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

/// Renders optional raw bytes without ambiguity for an empty or `-` value.
fn render_option_bytes(value: &Option<Vec<u8>>) -> String {
    match value {
        Some(bytes) => format!("some {}", escape_ascii(bytes)),
        None => "none".to_owned(),
    }
}

/// Renders an optional path byte-wise.
fn render_option_path(value: &Option<PathBuf>) -> String {
    match value {
        Some(path) => format!("some {}", escape_ascii(path.as_os_str().as_encoded_bytes())),
        None => "none".to_owned(),
    }
}

/// Renders a file key in the design's `file = size mtime path` form.
fn render_file_key(file: &FileKey) -> String {
    format!(
        "{} {} {}",
        file.size,
        file.mtime_ns,
        escape_ascii(file.path.as_os_str().as_encoded_bytes())
    )
}

/// Renders one candidate file as `present <size> <mtime> <path>` or
/// `absent <path>`.
fn render_candidate(candidate: &CandidateFile) -> String {
    match &candidate.key {
        Some(key) => format!("present {}", render_file_key(key)),
        None => format!(
            "absent {}",
            escape_ascii(candidate.path.as_os_str().as_encoded_bytes())
        ),
    }
}

/// Renders one `<escaped_key_len> <escaped_key> <escaped_value>` pair.
fn render_pair(key: &[u8], value: &[u8]) -> String {
    let escaped_key = escape_ascii(key);
    let escaped_value = escape_ascii(value);
    format!("{} {} {}", escaped_key.len(), escaped_key, escaped_value)
}

/// Parses a cache file. Anything unexpected makes the whole cache invalid.
#[doc(hidden)]
pub fn parse_cache(bytes: &[u8]) -> Option<Cache> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n')?;
    let mut format = None;
    let mut version = None;
    let mut binary = None;
    let mut git_dir = None;
    let mut head_state = None;
    let mut autocrlf = None;
    let mut eol = None;
    let mut symlinks = None;
    let mut ignorecase = None;
    let mut normalization = None;
    let mut name = None;
    let mut email = None;
    let mut editor = None;
    let mut commit_template = None;
    let mut excludes_file = None;
    let mut attributes_file = None;
    let mut attributes_file_exists = None;
    let mut info_attributes_exists = None;
    let mut object_format = None;
    let mut ref_storage = None;
    let mut sparse_checkout = None;
    let mut sparse_checkout_cone = None;
    let mut partial_clone_remote = None;
    let mut partial_clone_filter = None;
    let mut worktree = None;
    let mut bare = None;
    let mut lfs_storage = None;
    let mut hooks_path = None;
    let mut home = None;
    let mut xdg_config_home = None;
    let mut git_config_nosystem = None;
    let mut userprofile = None;
    let mut ord_git = None;
    let mut path = None;
    let mut pathext = None;
    let mut msystem = None;
    let mut files = Vec::new();
    let mut candidates = Vec::new();
    let mut filters = BTreeMap::new();
    let mut filter_required = BTreeSet::new();
    let mut non_deterministic_filters = BTreeSet::new();
    let mut branch_remotes = BTreeMap::new();
    let mut branch_merges = BTreeMap::new();
    let mut local_tracking_branches = BTreeSet::new();
    let mut remote_fetches: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    let mut remote_urls = BTreeMap::new();
    let mut remote_push_urls = BTreeMap::new();
    let mut has_url_rewrites = None;
    let mut saw_end = false;

    for text_line in body.split('\n') {
        if saw_end {
            return None;
        }
        let (key, value) = text_line.split_once(" = ")?;
        match key {
            "format" => set_once(&mut format, parse_exact_bool_or_u64(value, "14")?)?,
            "version" => set_once(&mut version, parse_cache_version(value)?)?,
            "binary" => set_once(&mut binary, parse_file_key(value)?)?,
            "git_dir" => {
                let bytes = unescape(value.as_bytes())?;
                set_once(&mut git_dir, path_from_bytes(&bytes).ok()?)?
            }
            "autocrlf" => set_once(&mut autocrlf, parse_cache_autocrlf(value)?)?,
            "eol" => set_once(&mut eol, parse_cache_eol(value)?)?,
            "symlinks" => set_once(&mut symlinks, parse_cache_bool(value)?)?,
            "ignorecase" => set_once(&mut ignorecase, parse_cache_bool(value)?)?,
            "normalization" => set_once(&mut normalization, parse_cache_normalization(value)?)?,
            "name" => set_once(&mut name, parse_option_bytes(value)?)?,
            "email" => set_once(&mut email, parse_option_bytes(value)?)?,
            "editor" => set_once(&mut editor, parse_option_bytes(value)?)?,
            "commit_template" => set_once(&mut commit_template, parse_option_path(value)?)?,
            "excludes_file" => set_once(&mut excludes_file, parse_option_path(value)?)?,
            "attributes_file" => set_once(&mut attributes_file, parse_option_path(value)?)?,
            "attributes_file_exists" => {
                set_once(&mut attributes_file_exists, parse_cache_bool(value)?)?
            }
            "info_attributes_exists" => {
                set_once(&mut info_attributes_exists, parse_cache_bool(value)?)?
            }
            "object_format" => set_once(&mut object_format, parse_cache_object_format(value)?)?,
            "ref_storage" => set_once(&mut ref_storage, parse_cache_ref_storage(value)?)?,
            "sparse_checkout" => set_once(&mut sparse_checkout, parse_cache_bool(value)?)?,
            "sparse_checkout_cone" => {
                set_once(&mut sparse_checkout_cone, parse_option_bool(value)?)?
            }
            "partial_clone_remote" => {
                set_once(&mut partial_clone_remote, parse_option_bytes(value)?)?
            }
            "partial_clone_filter" => {
                set_once(&mut partial_clone_filter, parse_option_bytes(value)?)?
            }
            "worktree" => set_once(&mut worktree, parse_option_bytes(value)?)?,
            "bare" => set_once(&mut bare, parse_cache_bool(value)?)?,
            "lfs_storage" => set_once(&mut lfs_storage, parse_option_path(value)?)?,
            "hooks_path" => set_once(&mut hooks_path, parse_option_path(value)?)?,
            "head_state" => set_once(&mut head_state, parse_option_bytes(value)?)?,
            "home" => set_once(&mut home, parse_option_bytes(value)?)?,
            "xdg_config_home" => set_once(&mut xdg_config_home, parse_option_bytes(value)?)?,
            "git_config_nosystem" => {
                set_once(&mut git_config_nosystem, parse_option_bytes(value)?)?
            }
            "userprofile" => set_once(&mut userprofile, parse_option_bytes(value)?)?,
            "ord_git" => set_once(&mut ord_git, parse_option_bytes(value)?)?,
            "path" => set_once(&mut path, parse_option_bytes(value)?)?,
            "pathext" => set_once(&mut pathext, parse_option_bytes(value)?)?,
            "msystem" => set_once(&mut msystem, parse_option_bytes(value)?)?,
            "file" => files.push(parse_file_key(value)?),
            "candidate" => candidates.push(parse_candidate(value)?),
            "filter" => {
                let (filter_key, filter_cmd) = parse_filter_entry(value)?;
                filters.insert(filter_key, filter_cmd);
            }
            "filter_required" => {
                let driver = unescape(value.as_bytes())?;
                if driver.is_empty() {
                    return None;
                }
                filter_required.insert(driver);
            }
            "non_deterministic_filter" => {
                let driver = unescape(value.as_bytes())?;
                if driver.is_empty() {
                    return None;
                }
                non_deterministic_filters.insert(driver);
            }
            "branch_remote" => {
                let (branch, remote) = parse_pair(value)?;
                branch_remotes.insert(branch, remote);
            }
            "branch_merge" => {
                let (branch, merge) = parse_pair(value)?;
                branch_merges.insert(branch, merge);
            }
            "local_tracking_branch" => {
                let branch = unescape(value.as_bytes())?;
                if branch.is_empty() {
                    return None;
                }
                local_tracking_branches.insert(branch);
            }
            "remote_fetch" => {
                let (remote, refspec) = parse_pair(value)?;
                remote_fetches.entry(remote).or_default().push(refspec);
            }
            "remote_url" => {
                let (remote, url) = parse_pair(value)?;
                remote_urls.insert(remote, url);
            }
            "remote_push_url" => {
                let (remote, url) = parse_pair(value)?;
                remote_push_urls.insert(remote, url);
            }
            "has_url_rewrites" => set_once(&mut has_url_rewrites, parse_cache_bool(value)?)?,
            "end" => {
                if value != "1" {
                    return None;
                }
                saw_end = true;
            }
            _ => return None,
        }
    }
    if format != Some(1) || !saw_end {
        return None;
    }
    Some(Cache {
        version: version?,
        binary: binary?,
        git_dir: git_dir?,
        head_state: head_state?,
        files,
        candidates,
        home: home?,
        xdg_config_home: xdg_config_home?,
        git_config_nosystem: git_config_nosystem?,
        userprofile: userprofile?,
        ord_git: ord_git?,
        path: path?,
        pathext: pathext?,
        msystem: msystem?,
        config: GitConfig {
            autocrlf: autocrlf?,
            eol: eol?,
            symlinks: symlinks?,
            ignorecase: ignorecase?,
            normalization: normalization?,
            name: name?,
            email: email?,
            editor: editor?,
            commit_template: commit_template?,
            excludes_file: excludes_file?,
            attributes_file: attributes_file?,
            attributes_file_exists: attributes_file_exists?,
            info_attributes_exists: info_attributes_exists?,
            object_format: object_format?,
            ref_storage: ref_storage?,
            sparse_checkout: sparse_checkout?,
            sparse_checkout_cone: sparse_checkout_cone?,
            partial_clone_remote: partial_clone_remote.flatten(),
            partial_clone_filter: partial_clone_filter.flatten(),
            worktree: worktree?,
            bare: bare?,
            filters,
            filter_required,
            non_deterministic_filters,
            lfs_storage: lfs_storage?,
            hooks_path: hooks_path?,
            branch_remotes,
            branch_merges,
            local_tracking_branches,
            remote_fetches,
            remote_urls,
            remote_push_urls,
            has_url_rewrites: has_url_rewrites?,
        },
    })
}

/// Sets an optional cache field once.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.replace(value).is_some() {
        return None;
    }
    Some(())
}

/// Parses the cache format marker as either text `1` or nothing.
fn parse_exact_bool_or_u64(value: &str, expected: &str) -> Option<u64> {
    if value == expected {
        Some(1)
    } else {
        None
    }
}

/// Parses a cached version triplet.
fn parse_cache_version(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split('.');
    let major = parse_u32(parts.next()?)?;
    let minor = parse_u32(parts.next()?)?;
    let patch = parse_u32(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parses a decimal `u32` with digits only.
fn parse_u32(value: &str) -> Option<u32> {
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

/// Parses a strict cache Boolean.
fn parse_cache_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Renders an optional cache Boolean.
fn render_option_bool(value: Option<bool>) -> &'static str {
    match value {
        None => "none",
        Some(true) => "true",
        Some(false) => "false",
    }
}

/// Parses a strict optional cache Boolean.
fn parse_option_bool(value: &str) -> Option<Option<bool>> {
    match value {
        "none" => Some(None),
        "true" => Some(Some(true)),
        "false" => Some(Some(false)),
        _ => None,
    }
}

/// Parses a cached ref-volume normalization rule.
fn parse_cache_normalization(value: &str) -> Option<Normalization> {
    match value {
        "none" => Some(Normalization::None),
        "canonical" => Some(Normalization::Canonical),
        "hfs" => Some(Normalization::Hfs),
        _ => None,
    }
}

/// Parses a cached autocrlf value.
fn parse_cache_autocrlf(value: &str) -> Option<AutoCrlf> {
    match value {
        "false" => Some(AutoCrlf::False),
        "true" => Some(AutoCrlf::True),
        "input" => Some(AutoCrlf::Input),
        _ => None,
    }
}

/// Parses a cached EOL value.
fn parse_cache_eol(value: &str) -> Option<Eol> {
    match value {
        "native" => Some(Eol::Native),
        "lf" => Some(Eol::Lf),
        "crlf" => Some(Eol::Crlf),
        _ => None,
    }
}

/// Parses a cached object format.
fn parse_cache_object_format(value: &str) -> Option<ObjectFormat> {
    match value {
        "sha1" => Some(ObjectFormat::Sha1),
        "sha256" => Some(ObjectFormat::Sha256),
        _ => None,
    }
}

/// Parses a cached ref storage value.
fn parse_cache_ref_storage(value: &str) -> Option<RefStorage> {
    match value {
        "files" => Some(RefStorage::Files),
        "reftable" => Some(RefStorage::Reftable),
        _ => None,
    }
}

/// Parses optional escaped bytes.
fn parse_option_bytes(value: &str) -> Option<Option<Vec<u8>>> {
    if value == "none" {
        return Some(None);
    }
    let escaped = value.strip_prefix("some ")?;
    unescape(escaped.as_bytes()).map(Some)
}

/// Parses an optional escaped path.
fn parse_option_path(value: &str) -> Option<Option<PathBuf>> {
    match parse_option_bytes(value)? {
        Some(bytes) => path_from_bytes(&bytes).ok().map(Some),
        None => Some(None),
    }
}

/// Parses `<size> <mtime ns> <escaped path>`.
fn parse_file_key(value: &str) -> Option<FileKey> {
    let (size, rest) = value.split_once(' ')?;
    let (mtime_ns, escaped_path) = rest.split_once(' ')?;
    let bytes = unescape(escaped_path.as_bytes())?;
    Some(FileKey {
        path: path_from_bytes(&bytes).ok()?,
        size: size.parse().ok()?,
        mtime_ns: mtime_ns.parse().ok()?,
    })
}

/// Parses `present <size> <mtime ns> <escaped path>` or `absent <escaped path>`.
fn parse_candidate(value: &str) -> Option<CandidateFile> {
    if let Some(rest) = value.strip_prefix("present ") {
        let key = parse_file_key(rest)?;
        return Some(CandidateFile {
            path: key.path.clone(),
            key: Some(key),
        });
    }
    let escaped = value.strip_prefix("absent ")?;
    let bytes = unescape(escaped.as_bytes())?;
    Some(CandidateFile {
        path: path_from_bytes(&bytes).ok()?,
        key: None,
    })
}

/// Parses `<escaped_key_len> <escaped_key> <escaped_value>`.
fn parse_pair(value: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (len_str, rest) = value.split_once(' ')?;
    let key_len: usize = len_str.parse().ok()?;
    let (raw_key, tail) = rest.split_at_checked(key_len)?;
    let raw_val = tail.strip_prefix(' ')?;
    let key = unescape(raw_key.as_bytes())?;
    let val = unescape(raw_val.as_bytes())?;
    if key.is_empty() || val.is_empty() {
        return None;
    }
    Some((key, val))
}

/// Parses `<escaped filter key>=<escaped filter command>`.
fn parse_filter_entry(value: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (raw_key, raw_cmd) = value.split_once('=')?;
    let key = unescape(raw_key.as_bytes())?;
    let cmd = unescape(raw_cmd.as_bytes())?;
    if !is_filter_command_key(&key) || cmd.is_empty() {
        return None;
    }
    Some((key, cmd))
}

/// Decodes the exact escaping produced by `display::escape_ascii`.
fn unescape(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut input = bytes.iter().copied();
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match input.next()? {
            b'\\' => out.push(b'\\'),
            b'x' => {
                let high = input.next()?;
                let low = input.next()?;
                out.push(hex_pair(high, low)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Parses two hexadecimal digits as one byte.
fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let pair = [high, low];
    let text = std::str::from_utf8(&pair).ok()?;
    u8::from_str_radix(text, 16).ok()
}

/// Applies `extensions.partialclone`, `remote.<name>.promisor`, or
/// `remote.<name>.partialclonefilter` entries to `config`.
pub(super) fn apply_partial_clone_entry(
    config: &mut GitConfig,
    key: &[u8],
    entry: &super::ConfigEntry,
) -> Result<bool, CliError> {
    if key == b"extensions.partialclone" {
        if entry.has_value && !entry.value.is_empty() {
            config.partial_clone_remote = Some(entry.value.clone());
        }
        return Ok(true);
    }
    if let Some(rest) = key.strip_prefix(b"remote.") {
        if let Some(remote_name) = rest.strip_suffix(b".promisor")
            && !remote_name.is_empty()
            && super::parse_entry_bool(entry)?
            && config.partial_clone_remote.is_none()
        {
            config.partial_clone_remote = Some(remote_name.to_vec());
            return Ok(true);
        }
        if let Some(remote_name) = rest.strip_suffix(b".partialclonefilter")
            && !remote_name.is_empty()
            && entry.has_value
            && !entry.value.is_empty()
            && (config.partial_clone_remote.is_none()
                || config.partial_clone_remote.as_deref() == Some(remote_name))
        {
            config.partial_clone_filter = Some(entry.value.clone());
            return Ok(true);
        }
    }
    Ok(false)
}
