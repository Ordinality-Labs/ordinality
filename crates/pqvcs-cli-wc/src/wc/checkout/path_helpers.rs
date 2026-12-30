use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::KernelError;

#[cfg(not(unix))]
use crate::wc::portable::windows_name_problem;
use crate::wc::portable::{is_hfs_repository_alias, NameFolding, Problem};

#[cfg(test)]
use super::test_probes::drop_probe;
#[cfg(any(test, not(unix)))]
use super::Listing;

pub(super) fn reason_of(p: Problem) -> Vec<u8> {
    p.reason().as_bytes().to_vec()
}

/// Whether `path` is strictly below `dir`.
pub(super) fn is_below(path: &[u8], dir: &[u8]) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

pub(super) fn descendant_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut start = path.to_vec();
    start.push(b'/');
    let mut end = path.to_vec();
    end.push(b'0');
    (start, end)
}

#[cfg(test)]
#[inline]
pub(super) fn note_key_scan() {
    drop_probe::note_scan();
}

#[cfg(not(test))]
#[inline]
pub(super) fn note_key_scan() {}

#[cfg(test)]
#[inline]
pub(super) fn note_key_probe() {
    drop_probe::note_probe();
}

#[cfg(not(test))]
#[inline]
pub(super) fn note_key_probe() {}

/// Every proper ancestor directory of `path`, shallowest first.
pub(crate) fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

pub(super) fn depth(path: &[u8]) -> usize {
    path.iter().filter(|&&b| b == b'/').count()
}

/// The parent of `path` and its last component.
pub(crate) fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (
            path.get(..i).unwrap_or_default(),
            path.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (b"", path),
    }
}

/// Every directory that holds one of `paths`.
pub(super) fn dirs_of<'a>(paths: impl Iterator<Item = &'a Vec<u8>>) -> BTreeSet<Vec<u8>> {
    let mut dirs = BTreeSet::new();
    for p in paths {
        for a in ancestors(p) {
            dirs.insert(a.to_vec());
        }
    }
    dirs
}

/// One component as an OS name: raw bytes on non-macOS Unix; valid UTF-8 on
/// macOS (APFS rejects non-UTF-8 with `EILSEQ`); elsewhere UTF-8 that
/// Windows can hold as written (Requirement 10.2), else `None`.
#[cfg(unix)]
pub(super) fn os_name_for_unix(c: &[u8], is_macos: bool) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    if is_hfs_repository_alias(c) || (is_macos && std::str::from_utf8(c).is_err()) {
        return None;
    }
    Some(OsStr::from_bytes(c))
}

#[cfg(unix)]
pub(crate) fn os_name(c: &[u8]) -> Option<&OsStr> {
    os_name_for_unix(c, cfg!(target_os = "macos"))
}

#[cfg(not(unix))]
pub(crate) fn os_name(c: &[u8]) -> Option<&OsStr> {
    if is_hfs_repository_alias(c) || windows_name_problem(c).is_some() {
        return None;
    }
    std::str::from_utf8(c).ok().map(OsStr::new)
}

/// `root` joined with each component of `rel`, or `None` when a component
/// can't be named on this platform (then nothing of the Tree's is there).
/// Components are pushed one at a time, so no separator inside one is ever
/// parsed; Tree names never hold `/`, `.` or `..` (`check_entry_name`).
pub(crate) fn abs_path(root: &Path, rel: &[u8]) -> Option<PathBuf> {
    let mut p = root.to_path_buf();
    for c in rel.split(|&b| b == b'/') {
        p.push(os_name(c)?);
    }
    Some(p)
}

/// Indices of names that lose a case or Unicode-normalization clash in a
/// single directory: each group of names with one [`NameFolding::key`]
/// keeps its first name in byte order, and the others are returned.
pub(crate) fn clash_losers(names: &[&[u8]], folding: NameFolding) -> BTreeSet<usize> {
    let mut order: Vec<usize> = (0..names.len()).collect();
    order.sort_by_key(|&i| (names.get(i).copied().unwrap_or_default(), i));
    let mut seen = BTreeSet::new();
    let mut losers = BTreeSet::new();
    for i in order {
        let key = folding.key(names.get(i).copied().unwrap_or_default());
        if !seen.insert(key) {
            losers.insert(i);
        }
    }
    losers
}

/// Whether `a` and `b` are one directory entry reached by two spellings.
#[cfg(unix)]
pub(super) fn same_entry(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// Whether `a` and `b` are one directory entry reached by two spellings.
/// std has no stable file ID on Windows, so this compares what each reports.
#[cfg(not(unix))]
pub(super) fn same_entry(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.file_type() == b.file_type()
        && a.len() == b.len()
        && a.modified().ok() == b.modified().ok()
        && a.created().ok() == b.created().ok())
}

/// A real directory: not a symlink, junction or other link std reports as one.
pub(super) fn is_real_dir(m: &Metadata) -> bool {
    pqvcs_cli_core::helpers::is_real_dir_metadata(m)
}

/// Whether `name` contains an 8.3 short-name tilde-digit pattern (`~[0-9]`).
#[cfg(any(windows, test))]
pub(super) fn has_short_name_pattern(name: &[u8]) -> bool {
    name.windows(2)
        .any(|w| matches!(w, [b'~', d] if d.is_ascii_digit()))
}

/// Whether `listing` contains any entry matching `name` under NTFS case folding
/// (`portable::fold_key`, which folds case on the original spelling without
/// normalizing).
#[cfg(any(windows, test))]
pub(super) fn listing_has_folded_name(
    listing: &Listing,
    folding: NameFolding,
    name: &[u8],
) -> bool {
    let key = crate::wc::portable::fold_key(name);
    if folding.case && !folding.normalization.insensitive() {
        // `folding.key` is identical to `portable::fold_key`, so `listing` is
        // already indexed by `key`.
        return listing.get(&key).is_some_and(|names| !names.is_empty());
    }
    // On volumes with per-directory case sensitivity or normalization
    // differences, `folding.key` does not match `portable::fold_key`; scan the
    // cached listing entries in memory.
    listing
        .values()
        .flatten()
        .any(|n| crate::wc::portable::fold_key(n) == key)
}

/// Access denied or a sharing violation (Requirement 9.5).
pub(super) fn is_busy(e: &io::Error) -> bool {
    pqvcs_kernel::atomic_rename::is_busy_error(e)
}

/// Creating a symlink failed for lack of privilege (Windows
/// `ERROR_PRIVILEGE_NOT_HELD`, or access denied).
#[cfg(windows)]
pub(super) fn no_link_privilege(e: &io::Error) -> bool {
    e.raw_os_error() == Some(1314) || e.kind() == io::ErrorKind::PermissionDenied
}

pub(super) fn random_hex() -> Result<String, KernelError> {
    let id = ChangeId::random()?;
    Ok(hex::encode(id.0.get(..6).unwrap_or_default()))
}

/// `.<name>.ord-tmp-<nonce>-<seq>` next to `abs`; the name is cut to 64
/// bytes (on a character boundary) so the temporary name stays within 255.
pub(super) fn temp_path_with(abs: &Path, nonce: &str, seq: u64) -> PathBuf {
    let parent = abs.parent().unwrap_or(Path::new("."));
    let name = abs
        .file_name()
        .map(OsStr::to_string_lossy)
        .unwrap_or_default();
    let name = name.get(..name.floor_char_boundary(64)).unwrap_or_default();
    parent.join(format!(".{name}.ord-tmp-{nonce}-{seq}"))
}

/// Sets (or clears) the owner execute bit, with group and other execute
/// where they can read (Requirement 9.9).
#[cfg(unix)]
pub(super) fn set_exec(f: &File, exec: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = f.metadata()?.permissions();
    let mode = perm.mode();
    let mode = if exec {
        mode | ((mode & 0o444) >> 2)
    } else {
        mode & !0o111
    };
    perm.set_mode(mode);
    f.set_permissions(perm)
}

#[cfg(not(unix))]
pub(super) fn set_exec(_f: &File, _exec: bool) -> io::Result<()> {
    Ok(())
}

/// Whether the symlink `m` is a Windows directory symlink, which
/// `remove_dir` removes; the link itself, never its target.
#[cfg(windows)]
pub(crate) fn is_dir_link(m: &Metadata) -> bool {
    use std::os::windows::fs::FileTypeExt;
    m.file_type().is_symlink_dir()
}

#[cfg(not(windows))]
pub(crate) fn is_dir_link(_m: &Metadata) -> bool {
    false
}

/// Removes the file or link at `abs`: the link itself, never what it names.
pub(super) fn remove_entry(abs: &Path, dir_link: bool) -> io::Result<()> {
    if dir_link {
        fs::remove_dir(abs)
    } else {
        fs::remove_file(abs)
    }
}
