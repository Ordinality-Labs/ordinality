//! User-level and in-process Git binary version cache.
//!
//! Stores verified Git executable metadata and version outside `.ord/` under
//! the user's cache directory (`$XDG_CACHE_HOME/ord/git-version-cache` or
//! `$HOME/.cache/ord/git-version-cache` on Unix;
//! `%LOCALAPPDATA%\ord\git-version-cache` on Windows; `$ORD_CONFIG_HOME/git-version-cache`
//! when `ORD_CONFIG_HOME` is set for test isolation).
//!
//! All reads reject symlinks, non-regular files, oversized files, and corrupt
//! content without following symlinks, and all read/write failures fall back
//! gracefully to probing the binary directly.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use pqvcs_cli_core::display::escape_ascii;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::{effective_ord_git, resolved_path, select_executable, GitVersion, MINIMUM_VERSION};
use crate::git::atomic_write::{atomic_write_with_retry, WriteDurability};

/// Largest user-level Git version cache file read or written (64 KiB).
const MAX_VERSION_CACHE_BYTES: u64 = 64 * 1024;
/// Maximum number of recent environment entries retained in the user cache.
const MAX_VERSION_CACHE_ENTRIES: usize = 16;
const CACHE_FORMAT_VERSION: &str = "2";
const CACHE_FILE_NAME: &str = "git-version-cache";

/// Environment variables that determine which Git executable is selected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ExecutableEnvKey {
    ord_git: Option<OsString>,
    path: Option<OsString>,
    pathext: Option<OsString>,
    msystem: Option<OsString>,
}

impl ExecutableEnvKey {
    pub(super) fn current() -> Self {
        Self {
            ord_git: effective_ord_git(),
            path: pqvcs_cli_core::env::var_os("PATH"),
            pathext: pqvcs_cli_core::env::var_os("PATHEXT"),
            msystem: pqvcs_cli_core::env::var_os("MSYSTEM"),
        }
    }

    fn ord_git_bytes(&self) -> Option<&[u8]> {
        self.ord_git.as_deref().map(OsStr::as_encoded_bytes)
    }

    fn path_bytes(&self) -> Option<&[u8]> {
        self.path.as_deref().map(OsStr::as_encoded_bytes)
    }

    fn pathext_bytes(&self) -> Option<&[u8]> {
        self.pathext.as_deref().map(OsStr::as_encoded_bytes)
    }

    fn msystem_bytes(&self) -> Option<&[u8]> {
        self.msystem.as_deref().map(OsStr::as_encoded_bytes)
    }
}

#[derive(Debug, Clone)]
pub(super) struct CachedExecutable {
    pub(super) path: PathBuf,
    pub(super) persisted_in_user_cache: bool,
}

type VersionCache = BTreeMap<PathBuf, GitVersion>;
type ExecutableCache = BTreeMap<ExecutableEnvKey, CachedExecutable>;

/// Verified Git versions cached per resolved executable path for this process.
static VERIFIED_VERSIONS: Mutex<VersionCache> = Mutex::new(BTreeMap::new());
/// Resolved Git executable paths cached per environment key for this process.
static SELECTED_EXECUTABLES: Mutex<ExecutableCache> = Mutex::new(BTreeMap::new());

pub(super) fn cached_process_version(exe: &Path) -> Option<GitVersion> {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(exe)
        .copied()
}

pub(super) fn cache_process_version(exe: PathBuf, version: GitVersion) {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(exe, version);
}

pub(super) fn cached_selected_executable(key: &ExecutableEnvKey) -> Option<CachedExecutable> {
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(key)
        .cloned()
}

pub(super) fn cache_selected_executable_for_key(
    key: ExecutableEnvKey,
    exe: PathBuf,
    persisted_in_user_cache: bool,
) {
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            key,
            CachedExecutable {
                path: exe,
                persisted_in_user_cache,
            },
        );
}

fn mark_selected_executable_persisted(key: &ExecutableEnvKey, exe: &Path) {
    let mut cache = SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = cache.get_mut(key)
        && entry.path == exe
    {
        entry.persisted_in_user_cache = true;
    }
}

pub(super) fn cached_process_git(key: &ExecutableEnvKey) -> Option<(PathBuf, GitVersion)> {
    let cached = cached_selected_executable(key)?;
    let version = cached_process_version(&cached.path)?;
    Some((cached.path, version))
}

/// Seeds the in-process selected-executable cache for the current environment
/// selection key when warm `config-cache` validation confirms `exe`.
pub(crate) fn cache_selected_executable(exe: PathBuf) {
    cache_selected_executable_for_key(ExecutableEnvKey::current(), exe, true);
}

/// Records a verified `(env, exe, version)` mapping in the user-level version
/// cache on a best-effort basis without spawning `git version`.
pub(crate) fn store_verified_executable_best_effort(exe: &Path, version: GitVersion) {
    let key = ExecutableEnvKey::current();
    store_best_effort(&key, exe, version);
}

/// The Git executable the next lookup would use, resolved like [`super::Git::find`]
/// resolves it, without starting the executable. Positive results are cached
/// per environment selection key for this process.
#[doc(hidden)]
pub fn selected_executable() -> Option<PathBuf> {
    let key = ExecutableEnvKey::current();
    selected_executable_for_key(&key)
}

/// Like [`selected_executable`], also reporting whether the mapping still needs
/// to be persisted in the user-level executable cache.
pub(crate) fn selected_executable_with_source() -> Option<(PathBuf, bool)> {
    let key = ExecutableEnvKey::current();
    selected_executable_for_key_with_source(&key)
}

fn selected_executable_for_key(key: &ExecutableEnvKey) -> Option<PathBuf> {
    selected_executable_for_key_with_source(key).map(|(exe, _)| exe)
}

fn selected_executable_for_key_with_source(key: &ExecutableEnvKey) -> Option<(PathBuf, bool)> {
    if let Some(cached) = cached_selected_executable(key) {
        return Some((cached.path, !cached.persisted_in_user_cache));
    }
    if let Some((exe, version)) = lookup_verbatim(key)
        && cached_process_version(&exe).is_none_or(|cached| cached == version)
    {
        cache_process_version(exe.clone(), version);
        cache_selected_executable_for_key(key.clone(), exe.clone(), true);
        return Some((exe, false));
    }
    let resolved = select_executable().map(|path| resolved_path(&path))?;
    cache_selected_executable_for_key(key.clone(), resolved.clone(), false);
    Some((resolved, true))
}

pub(super) fn select_executable_for_key_without_user_cache(
    key: &ExecutableEnvKey,
) -> Option<PathBuf> {
    if let Some(cached) = cached_selected_executable(key) {
        return Some(cached.path);
    }
    let resolved = select_executable().map(|path| resolved_path(&path))?;
    cache_selected_executable_for_key(key.clone(), resolved.clone(), false);
    Some(resolved)
}

/// Clears in-process Git executable and version caches (debug/test builds only).
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn clear_process_caches() {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Resolves the user-level Git version cache file path.
///
/// Order:
/// 1. `$ORD_CONFIG_HOME/git-version-cache` (test/user config isolation)
/// 2. Windows: `%LOCALAPPDATA%\ord\git-version-cache`
/// 3. Unix: `$XDG_CACHE_HOME/ord/git-version-cache`, else `$HOME/.cache/ord/git-version-cache`
#[doc(hidden)]
pub fn user_version_cache_path() -> Option<PathBuf> {
    if let Some(dir) = non_empty_env(pqvcs_cli_core::prefs::CONFIG_HOME_ENV) {
        return Some(PathBuf::from(dir).join(CACHE_FILE_NAME));
    }
    #[cfg(windows)]
    {
        non_empty_env("LOCALAPPDATA")
            .map(|dir| PathBuf::from(dir).join("ord").join(CACHE_FILE_NAME))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_CACHE_HOME") {
            return Some(PathBuf::from(xdg).join("ord").join(CACHE_FILE_NAME));
        }
        non_empty_env("HOME").map(|home| {
            PathBuf::from(home)
                .join(".cache")
                .join("ord")
                .join(CACHE_FILE_NAME)
        })
    }
}

fn non_empty_env(name: &str) -> Option<OsString> {
    pqvcs_cli_core::env::var_os(name).filter(|value| !value.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BinaryFileKey {
    path: PathBuf,
    size: u64,
    mtime_ns: u128,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Debug)]
struct VersionCacheEntry {
    version: GitVersion,
    binary: BinaryFileKey,
    ord_git: Option<Vec<u8>>,
    path: Option<Vec<u8>>,
    pathext: Option<Vec<u8>>,
    msystem: Option<Vec<u8>>,
}

impl VersionCacheEntry {
    fn env_matches_verbatim(&self, env: &ExecutableEnvKey) -> bool {
        self.ord_git.as_deref() == env.ord_git_bytes()
            && self.path.as_deref() == env.path_bytes()
            && self.pathext.as_deref() == env.pathext_bytes()
            && self.msystem.as_deref() == env.msystem_bytes()
    }

    fn strict_env_matches(&self, env: &ExecutableEnvKey) -> bool {
        self.ord_git.as_deref() == env.ord_git_bytes()
            && self.msystem.as_deref() == env.msystem_bytes()
    }
}

/// Whether executable resolution for `env` is independent of the current
/// working directory and therefore safe to cache across processes.
fn is_cacheable_env(env: &ExecutableEnvKey) -> bool {
    if let Some(ord_git) = env.ord_git.as_deref() {
        return Path::new(ord_git).is_absolute();
    }
    let Some(path) = env.path.as_deref() else {
        return false;
    };
    !std::env::split_paths(path).any(|dir| !dir.as_os_str().is_empty() && !dir.is_absolute())
}

/// Validates the user-level Git version cache on a verbatim environment hit
/// without scanning `PATH`.
pub(super) fn lookup_verbatim(env: &ExecutableEnvKey) -> Option<(PathBuf, GitVersion)> {
    if !is_cacheable_env(env) {
        return None;
    }
    let cache_path = user_version_cache_path()?;
    let entries = read_entries(&cache_path)?;
    let entry = entries
        .into_iter()
        .find(|entry| entry.env_matches_verbatim(env))?;
    if entry.version < MINIMUM_VERSION {
        return None;
    }
    let current = stat_binary_key(&entry.binary.path).ok()?;
    (current == entry.binary).then_some((entry.binary.path, entry.version))
}

/// Validates the user-level Git version cache for an already-resolved
/// executable when `ORD_GIT` and `MSYSTEM` match (e.g. only `PATH` or `PATHEXT`
/// changed, resolving to the same binary).
pub(super) fn lookup_for_resolved(env: &ExecutableEnvKey, exe: &Path) -> Option<GitVersion> {
    let cache_path = user_version_cache_path()?;
    let entries = read_entries(&cache_path)?;
    let current = stat_binary_key(exe).ok()?;
    entries.into_iter().find_map(|entry| {
        (entry.version >= MINIMUM_VERSION
            && entry.strict_env_matches(env)
            && current == entry.binary)
            .then_some(entry.version)
    })
}

/// Best-effort atomic write of the verified Git executable metadata and version
/// to the user-level cache. Never returns an error or follows symlinks.
pub(super) fn store_best_effort(env: &ExecutableEnvKey, exe: &Path, version: GitVersion) {
    if version < MINIMUM_VERSION || !is_cacheable_env(env) {
        return;
    }
    let Some(cache_path) = user_version_cache_path() else {
        return;
    };
    if fs::symlink_metadata(&cache_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return;
    }
    let Ok(binary) = stat_binary_key(exe) else {
        return;
    };
    let new_entry = VersionCacheEntry {
        version,
        binary,
        ord_git: env.ord_git_bytes().map(ToOwned::to_owned),
        path: env.path_bytes().map(ToOwned::to_owned),
        pathext: env.pathext_bytes().map(ToOwned::to_owned),
        msystem: env.msystem_bytes().map(ToOwned::to_owned),
    };
    let mut entries = read_entries(&cache_path).unwrap_or_default();
    entries.retain(|existing| !existing.env_matches_verbatim(env));
    entries.insert(0, new_entry);
    entries.truncate(MAX_VERSION_CACHE_ENTRIES);
    let Some(rendered) = render_entries(&entries) else {
        return;
    };
    if atomic_write_with_retry(&cache_path, rendered.as_bytes(), WriteDurability::NONE).is_ok() {
        mark_selected_executable_persisted(env, exe);
    }
}

fn stat_binary_key(path: &Path) -> io::Result<BinaryFileKey> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Git executable is not a regular file",
        ));
    }
    #[cfg(unix)]
    if metadata.mode() & 0o111 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Git binary is not executable",
        ));
    }
    let mtime_ns = metadata
        .modified()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(BinaryFileKey {
        path: path.to_path_buf(),
        size: metadata.len(),
        mtime_ns,
        #[cfg(unix)]
        dev: metadata.dev(),
        #[cfg(unix)]
        ino: metadata.ino(),
    })
}

fn read_entries(path: &Path) -> Option<Vec<VersionCacheEntry>> {
    let BoundedFile::Bytes(bytes) = read_bounded(path, MAX_VERSION_CACHE_BYTES).ok()? else {
        return None;
    };
    parse_entries(&bytes)
}

fn render_entries(entries: &[VersionCacheEntry]) -> Option<String> {
    let limit = usize::try_from(MAX_VERSION_CACHE_BYTES).ok()?;
    let mut out = String::new();
    push_line(&mut out, "format", CACHE_FORMAT_VERSION);
    let footer = "end = 1\n";
    let mut written = 0usize;
    for entry in entries.iter().take(MAX_VERSION_CACHE_ENTRIES) {
        let block = render_entry_block(entry);
        let next_len = out
            .len()
            .saturating_add(block.len())
            .saturating_add(footer.len());
        if next_len > limit {
            break;
        }
        out.push_str(&block);
        written = written.saturating_add(1);
    }
    if written == 0 {
        return None;
    }
    out.push_str(footer);
    Some(out)
}

fn render_entry_block(entry: &VersionCacheEntry) -> String {
    let mut out = String::new();
    push_line(&mut out, "entry", "1");
    push_line(
        &mut out,
        "version",
        &format!(
            "{}.{}.{}",
            entry.version.0, entry.version.1, entry.version.2
        ),
    );
    push_line(
        &mut out,
        "binary",
        &format!(
            "{} {} {}",
            entry.binary.size,
            entry.binary.mtime_ns,
            escape_ascii(entry.binary.path.as_os_str().as_encoded_bytes())
        ),
    );
    #[cfg(unix)]
    push_line(
        &mut out,
        "binary_id",
        &format!("{} {}", entry.binary.dev, entry.binary.ino),
    );
    #[cfg(not(unix))]
    push_line(&mut out, "binary_id", "none");
    push_line(&mut out, "ord_git", &render_option_bytes(&entry.ord_git));
    push_line(&mut out, "path", &render_option_bytes(&entry.path));
    push_line(&mut out, "pathext", &render_option_bytes(&entry.pathext));
    push_line(&mut out, "msystem", &render_option_bytes(&entry.msystem));
    push_line(&mut out, "end_entry", "1");
    out
}

fn push_line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" = ");
    out.push_str(value);
    out.push('\n');
}

fn render_option_bytes(value: &Option<Vec<u8>>) -> String {
    match value {
        Some(bytes) => format!("some {}", escape_ascii(bytes)),
        None => "none".to_owned(),
    }
}

fn parse_entries(bytes: &[u8]) -> Option<Vec<VersionCacheEntry>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n')?;
    let mut lines = body.split('\n');
    let (format_key, format_value) = lines.next()?.split_once(" = ")?;
    if format_key != "format" || format_value != CACHE_FORMAT_VERSION {
        return None;
    }

    let mut entries = Vec::new();
    let mut saw_end = false;
    while let Some(text_line) = lines.next() {
        if saw_end {
            return None;
        }
        let (key, value) = text_line.split_once(" = ")?;
        match (key, value) {
            ("entry", "1") => {
                if entries.len() >= MAX_VERSION_CACHE_ENTRIES {
                    return None;
                }
                entries.push(parse_entry_block(&mut lines)?);
            }
            ("end", "1") => saw_end = true,
            _ => return None,
        }
    }
    if !saw_end || entries.is_empty() {
        return None;
    }
    Some(entries)
}

fn parse_entry_block<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Option<VersionCacheEntry> {
    let mut version = None;
    let mut binary_meta: Option<(PathBuf, u64, u128)> = None;
    #[cfg(unix)]
    let mut binary_id: Option<(u64, u64)> = None;
    #[cfg(not(unix))]
    let mut binary_id: Option<()> = None;
    let mut ord_git = None;
    let mut path = None;
    let mut pathext = None;
    let mut msystem = None;
    let mut saw_end_entry = false;

    for text_line in lines {
        let (key, value) = text_line.split_once(" = ")?;
        match key {
            "version" => set_once(&mut version, parse_version_triplet(value)?)?,
            "binary" => set_once(&mut binary_meta, parse_binary_meta(value)?)?,
            "binary_id" => {
                #[cfg(unix)]
                set_once(&mut binary_id, parse_unix_id(value)?)?;
                #[cfg(not(unix))]
                {
                    if value != "none" {
                        return None;
                    }
                    set_once(&mut binary_id, ())?;
                }
            }
            "ord_git" => set_once(&mut ord_git, parse_option_bytes(value)?)?,
            "path" => set_once(&mut path, parse_option_bytes(value)?)?,
            "pathext" => set_once(&mut pathext, parse_option_bytes(value)?)?,
            "msystem" => set_once(&mut msystem, parse_option_bytes(value)?)?,
            "end_entry" => {
                if value != "1" {
                    return None;
                }
                saw_end_entry = true;
                break;
            }
            _ => return None,
        }
    }
    if !saw_end_entry {
        return None;
    }
    let (binary_path, size, mtime_ns) = binary_meta?;
    #[cfg(unix)]
    let (dev, ino) = binary_id?;
    #[cfg(not(unix))]
    binary_id?;

    Some(VersionCacheEntry {
        version: version?,
        binary: BinaryFileKey {
            path: binary_path,
            size,
            mtime_ns,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        },
        ord_git: ord_git?,
        path: path?,
        pathext: pathext?,
        msystem: msystem?,
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.replace(value).is_some() {
        return None;
    }
    Some(())
}

fn parse_version_triplet(value: &str) -> Option<GitVersion> {
    let mut parts = value.split('.');
    let major = parse_u32(parts.next()?)?;
    let minor = parse_u32(parts.next()?)?;
    let patch = parse_u32(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_u32(value: &str) -> Option<u32> {
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

#[cfg(unix)]
fn parse_unix_id(value: &str) -> Option<(u64, u64)> {
    let (dev, ino) = value.split_once(' ')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

fn parse_binary_meta(value: &str) -> Option<(PathBuf, u64, u128)> {
    let (size, rest) = value.split_once(' ')?;
    let (mtime_ns, escaped_path) = rest.split_once(' ')?;
    let bytes = unescape(escaped_path.as_bytes())?;
    Some((
        path_from_bytes(&bytes)?,
        size.parse().ok()?,
        mtime_ns.parse().ok()?,
    ))
}

fn parse_option_bytes(value: &str) -> Option<Option<Vec<u8>>> {
    if value == "none" {
        return Some(None);
    }
    let escaped = value.strip_prefix("some ")?;
    unescape(escaped.as_bytes()).map(Some)
}

fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec()).ok().map(PathBuf::from)
    }
}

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
                let pair = [high, low];
                let text = std::str::from_utf8(&pair).ok()?;
                out.push(u8::from_str_radix(text, 16).ok()?);
            }
            _ => return None,
        }
    }
    Some(out)
}
