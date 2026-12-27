//! Shared helpers for `pqvcs-cli` workspace crates.

use std::borrow::Cow;
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::portable::NameFolding;

/// Returns whether `meta` (from `fs::symlink_metadata`) represents a Windows
/// reparse point (such as a symlink or directory junction).
#[cfg(windows)]
pub fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Non-Windows platforms do not have Windows reparse points; symlinks are
/// already identified by `fs::symlink_metadata`.
#[cfg(not(windows))]
pub fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Returns whether `meta` (from `fs::symlink_metadata`) describes a real
/// directory and not a symlink or Windows reparse point.
pub fn is_real_dir_metadata(meta: &fs::Metadata) -> bool {
    meta.is_dir() && !is_reparse_point(meta)
}

/// Returns whether `path` is a real directory without following symlinks or
/// Windows reparse points.
pub fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_real_dir_metadata(&meta))
}

/// Returns whether `path` is a real regular file without following symlinks or
/// Windows reparse points.
pub fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !is_reparse_point(&meta))
}

/// Loads one [`View`] object from `store`.
pub fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Loads one [`Change`] object from `store`.
pub fn load_change_from_store(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Reads at most `max` bytes of `path`; a longer file is `InvalidData`.
pub fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    match regular_file::read_bounded_following_symlinks(path, max)? {
        BoundedFile::Bytes(bytes) => Ok(bytes),
        BoundedFile::NotFound => Err(io::Error::from(io::ErrorKind::NotFound)),
        BoundedFile::NotRegular => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        )),
        BoundedFile::TooLarge => Err(io::Error::new(io::ErrorKind::InvalidData, "file too long")),
    }
}

/// Constructs a [`KernelError::Corrupt`] error at log `position`.
pub fn corrupt(position: usize) -> CliError {
    KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    }
    .into()
}

thread_local! {
    static STDERR_COLOR: Cell<bool> = const { Cell::new(false) };
}

/// RAII guard restoring the previous thread-local standard error color setting.
#[derive(Debug)]
struct StderrColorGuard {
    previous: bool,
}

impl Drop for StderrColorGuard {
    fn drop(&mut self) {
        STDERR_COLOR.with(|flag| flag.set(self.previous));
    }
}

/// Enables or disables styled standard error output on the current thread until
/// the returned guard is dropped.
pub fn set_stderr_color_guard(enabled: bool) -> impl Drop {
    let previous = STDERR_COLOR.with(|flag| flag.replace(enabled));
    StderrColorGuard { previous }
}

/// Returns whether styled standard error output is currently enabled on this thread.
fn stderr_color_enabled() -> bool {
    STDERR_COLOR.with(Cell::get)
}

/// Formats an `ord: <text>` error line, highlighting the `ord:` prefix in bold
/// red (`\x1b[1;31m`, matching `Style::conflict`) when `color` is true.
fn format_error_line(text: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;31mord:\x1b[0m {text}")
    } else {
        format!("ord: {text}")
    }
}

/// Formats an `ord: warning: <text>` line, highlighting the `ord: warning:`
/// prefix in bold yellow (`\x1b[1;33m`, matching `Style::warning`) when `color`
/// is true.
fn format_warning_line(text: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;33mord: warning:\x1b[0m {text}")
    } else {
        format!("ord: warning: {text}")
    }
}

/// Writes an error line to standard error (best-effort), styling the `ord:`
/// prefix when interactive stderr color is active.
pub fn write_error(text: &str) {
    let line = format_error_line(text, stderr_color_enabled());
    crate::stderr::write_line(&line);
}

/// Writes a warning line to standard error (best-effort), styling the
/// `ord: warning:` prefix when interactive stderr color is active.
pub fn write_warning(text: &str) {
    let line = format_warning_line(text, stderr_color_enabled());
    crate::stderr::write_line(&line);
}

/// Strips the Windows verbatim path prefix (`\\?\` for drive paths and
/// `\\?\UNC\` for UNC paths) so paths returned by [`std::fs::canonicalize`]
/// can be passed to external tools such as Git on Windows.
///
/// Non-drive, non-UNC verbatim paths (such as `\\?\Volume{...}\`) and
/// already-normal paths are returned unchanged. On non-Windows targets this
/// returns `Cow::Borrowed(path)`.
pub fn strip_windows_verbatim_prefix(path: &Path) -> Cow<'_, Path> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        match strip_windows_verbatim_wide(&wide) {
            Some(stripped) => Cow::Owned(PathBuf::from(OsString::from_wide(&stripped))),
            None => Cow::Borrowed(path),
        }
    }
    #[cfg(not(windows))]
    {
        Cow::Borrowed(path)
    }
}

/// Pure UTF-16 implementation of Windows verbatim prefix stripping, compiled on
/// Windows and in tests so cross-platform test suites cover all prefix forms.
#[cfg(any(windows, test))]
fn strip_windows_verbatim_wide(wide: &[u16]) -> Option<Vec<u16>> {
    const BACKSLASH: u16 = b'\\' as u16;
    const SLASH: u16 = b'/' as u16;
    const COLON: u16 = b':' as u16;
    const VERBATIM_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH];

    let rest = wide.strip_prefix(&VERBATIM_PREFIX)?;

    // `\\?\C:\...`, `\\?\C:/...`, or `\\?\C:` -> `C:\...`, `C:/...`, or `C:`.
    if let [drive, colon, tail @ ..] = rest {
        let is_ascii_alpha = (u16::from(b'A')..=u16::from(b'Z')).contains(drive)
            || (u16::from(b'a')..=u16::from(b'z')).contains(drive);
        let valid_after_colon = tail.first().is_none_or(|&c| c == BACKSLASH || c == SLASH);
        if is_ascii_alpha && *colon == COLON && valid_after_colon {
            return Some(rest.to_vec());
        }
    }

    // `\\?\UNC\server\share...` (case-insensitive `UNC`) -> `\\server\share...`.
    if let [u, n, c, sep, tail @ ..] = rest {
        let is_unc = (*u == u16::from(b'U') || *u == u16::from(b'u'))
            && (*n == u16::from(b'N') || *n == u16::from(b'n'))
            && (*c == u16::from(b'C') || *c == u16::from(b'c'))
            && (*sep == BACKSLASH || *sep == SLASH);
        if is_unc && !tail.is_empty() {
            let mut out = Vec::with_capacity(tail.len().saturating_add(2));
            out.push(BACKSLASH);
            out.push(BACKSLASH);
            out.extend_from_slice(tail);
            return Some(out);
        }
    }

    None
}

/// Strips `root` from `path`, returning the repository-relative remainder.
///
/// Uses [`Path::strip_prefix`] as a zero-syscall fast path. When that does not
/// match and either `folding.any()` is true or a Windows [`Component::Prefix`]
/// is present, compares root components with Windows verbatim-prefix
/// normalization (and [`NameFolding::key`] folding when `folding.any()` is
/// true), then verifies canonical root identity via [`std::fs::canonicalize`].
pub fn strip_repo_prefix<'a>(
    path: &'a Path,
    root: &Path,
    folding: NameFolding,
) -> Option<&'a Path> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel);
    }
    if !folding.any() && !has_prefix_component(path) && !has_prefix_component(root) {
        return None;
    }
    let mut root_comps = root.components();
    let mut path_comps = path.components();
    let mut candidate_root = PathBuf::new();
    for rc in &mut root_comps {
        let pc = path_comps.next()?;
        if !component_eq(rc, pc, folding) {
            return None;
        }
        candidate_root.push(pc.as_os_str());
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_candidate = std::fs::canonicalize(&candidate_root).ok()?;
    if canon_candidate != canon_root {
        return None;
    }
    Some(path_comps.as_path())
}

fn has_prefix_component(path: &Path) -> bool {
    matches!(path.components().next(), Some(Component::Prefix(_)))
}

fn component_eq(a: Component<'_>, b: Component<'_>, folding: NameFolding) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(a), Component::Normal(b)) => {
            if folding.any() {
                os_eq_ci(a, b, folding)
            } else {
                a == b
            }
        }
        (Component::Prefix(a), Component::Prefix(b)) => prefix_eq(a.kind(), b.kind(), folding),
        _ => false,
    }
}

fn prefix_eq(a: Prefix<'_>, b: Prefix<'_>, folding: NameFolding) -> bool {
    match (a, b) {
        (Prefix::Disk(a) | Prefix::VerbatimDisk(a), Prefix::Disk(b) | Prefix::VerbatimDisk(b)) => {
            a.eq_ignore_ascii_case(&b)
        }
        (
            Prefix::UNC(a_server, a_share) | Prefix::VerbatimUNC(a_server, a_share),
            Prefix::UNC(b_server, b_share) | Prefix::VerbatimUNC(b_server, b_share),
        ) => {
            let unc_folding = NameFolding {
                case: true,
                normalization: folding.normalization,
            };
            os_eq_ci(a_server, b_server, unc_folding) && os_eq_ci(a_share, b_share, unc_folding)
        }
        (Prefix::Verbatim(a), Prefix::Verbatim(b)) | (Prefix::DeviceNS(a), Prefix::DeviceNS(b)) => {
            if folding.any() {
                os_eq_ci(a, b, folding)
            } else {
                a == b
            }
        }
        _ => false,
    }
}

fn os_eq_ci(a: &OsStr, b: &OsStr, folding: NameFolding) -> bool {
    if a == b {
        return true;
    }
    match (os_bytes(a), os_bytes(b)) {
        (Some(a), Some(b)) => folding.key(&a) == folding.key(&b),
        _ => false,
    }
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wc::portable::Normalization;

    const STRICT: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::None,
    };
    const CASE_ONLY: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    #[test]
    fn strip_repo_prefix_fast_path_matches_exact_without_disk() {
        let root = Path::new("/nonexistent/ord-root");
        let target = root.join("sub").join("file.txt");
        assert_eq!(
            strip_repo_prefix(&target, root, STRICT),
            Some(Path::new("sub/file.txt"))
        );
        assert_eq!(strip_repo_prefix(root, root, STRICT), Some(Path::new("")));
        let sibling = Path::new("/nonexistent/ord-root-other/file.txt");
        assert_eq!(strip_repo_prefix(sibling, root, STRICT), None);
        assert_eq!(strip_repo_prefix(sibling, root, CASE_ONLY), None);
    }

    #[test]
    fn read_bounded_handles_empty_exact_limit_over_limit_and_extreme_bounds() {
        let f = crate::ops::test_support::fixture();
        let base = f.repo.root();

        let empty_path = base.join("empty.bin");
        fs::write(&empty_path, b"").unwrap();
        assert_eq!(read_bounded(&empty_path, 0).unwrap(), b"");
        assert_eq!(read_bounded(&empty_path, 64).unwrap(), b"");

        let exact_path = base.join("exact.bin");
        let payload = vec![b'x'; 256];
        fs::write(&exact_path, &payload).unwrap();
        assert_eq!(read_bounded(&exact_path, 256).unwrap(), payload);
        assert_eq!(read_bounded(&exact_path, u64::MAX).unwrap(), payload);

        let over_err = read_bounded(&exact_path, 255).unwrap_err();
        assert_eq!(over_err.kind(), io::ErrorKind::InvalidData);

        let one_byte_path = base.join("one.bin");
        fs::write(&one_byte_path, b"a").unwrap();
        let zero_max_err = read_bounded(&one_byte_path, 0).unwrap_err();
        assert_eq!(zero_max_err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn prefix_eq_normalizes_disk_and_unc_verbatim_prefixes() {
        assert!(prefix_eq(Prefix::Disk(b'C'), Prefix::Disk(b'c'), STRICT));
        assert!(prefix_eq(
            Prefix::Disk(b'c'),
            Prefix::VerbatimDisk(b'C'),
            STRICT
        ));
        assert!(prefix_eq(
            Prefix::VerbatimDisk(b'C'),
            Prefix::Disk(b'c'),
            CASE_ONLY
        ));
        assert!(!prefix_eq(
            Prefix::Disk(b'C'),
            Prefix::VerbatimDisk(b'D'),
            CASE_ONLY
        ));

        let srv_lo = OsStr::new("server");
        let srv_hi = OsStr::new("SERVER");
        let shr_lo = OsStr::new("share");
        let shr_hi = OsStr::new("SHARE");
        let other = OsStr::new("other");
        assert!(prefix_eq(
            Prefix::UNC(srv_lo, shr_lo),
            Prefix::VerbatimUNC(srv_hi, shr_hi),
            STRICT
        ));
        assert!(prefix_eq(
            Prefix::VerbatimUNC(srv_hi, shr_lo),
            Prefix::UNC(srv_lo, shr_hi),
            CASE_ONLY
        ));
        assert!(!prefix_eq(
            Prefix::UNC(srv_lo, shr_lo),
            Prefix::VerbatimUNC(srv_lo, other),
            CASE_ONLY
        ));
        assert!(!prefix_eq(
            Prefix::Disk(b'C'),
            Prefix::UNC(srv_lo, shr_lo),
            CASE_ONLY
        ));

        let dev_lo = OsStr::new("pipe");
        let dev_hi = OsStr::new("PIPE");
        assert!(!prefix_eq(
            Prefix::DeviceNS(dev_lo),
            Prefix::DeviceNS(dev_hi),
            STRICT
        ));
        assert!(prefix_eq(
            Prefix::DeviceNS(dev_lo),
            Prefix::DeviceNS(dev_hi),
            CASE_ONLY
        ));
    }

    #[test]
    fn strip_repo_prefix_handles_case_folding_and_rejects_distinct_dirs() {
        let f = crate::ops::test_support::fixture();
        let base = f.repo.root();
        let repo_root = base.join("RepoDir");
        std::fs::create_dir(&repo_root).unwrap();

        let other_case_root = base.join("repodir");
        let other_case_file = other_case_root.join("nested").join("a.txt");
        let same_dir = std::fs::canonicalize(&other_case_root)
            .ok()
            .zip(std::fs::canonicalize(&repo_root).ok())
            .is_some_and(|(a, b)| a == b);
        if same_dir {
            assert_eq!(
                strip_repo_prefix(&other_case_file, &repo_root, CASE_ONLY),
                Some(Path::new("nested").join("a.txt").as_path())
            );
            assert_eq!(
                strip_repo_prefix(&other_case_file, &repo_root, STRICT),
                None
            );
        } else {
            std::fs::create_dir(&other_case_root).unwrap();
            assert_eq!(
                strip_repo_prefix(&other_case_file, &repo_root, CASE_ONLY),
                None
            );
            assert_eq!(
                strip_repo_prefix(&other_case_file, &repo_root, STRICT),
                None
            );
        }

        let sibling = base.join("RepoDir-sibling").join("a.txt");
        assert_eq!(strip_repo_prefix(&sibling, &repo_root, CASE_ONLY), None);
        assert_eq!(strip_repo_prefix(&sibling, &repo_root, STRICT), None);
    }

    #[cfg(unix)]
    #[test]
    fn strip_repo_prefix_rejects_symlink_to_other_dir_and_allows_case_alias_symlink() {
        use std::os::unix::fs::symlink;

        let f = crate::ops::test_support::fixture();
        let base = f.repo.root();
        let repo_root = base.join("RepoLink");
        let other_dir = base.join("OtherDir");
        std::fs::create_dir(&repo_root).unwrap();
        std::fs::create_dir(&other_dir).unwrap();

        let alias_to_other = base.join("repolink");
        // Skip only if the filesystem is case-insensitive and `repolink` already names `RepoLink`.
        if symlink(&other_dir, &alias_to_other).is_ok() {
            let file_in_other = alias_to_other.join("a.txt");
            assert_eq!(
                strip_repo_prefix(&file_in_other, &repo_root, CASE_ONLY),
                None
            );
            assert_eq!(strip_repo_prefix(&file_in_other, &repo_root, STRICT), None);
            std::fs::remove_file(&alias_to_other).unwrap();

            symlink(&repo_root, &alias_to_other).unwrap();
            let file_via_alias = alias_to_other.join("sub").join("a.txt");
            assert_eq!(
                strip_repo_prefix(&file_via_alias, &repo_root, CASE_ONLY),
                Some(Path::new("sub/a.txt"))
            );
            assert_eq!(strip_repo_prefix(&file_via_alias, &repo_root, STRICT), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn strip_repo_prefix_handles_unicode_normalization_aliases_and_rejects_outside() {
        use std::os::unix::fs::symlink;

        let f = crate::ops::test_support::fixture();
        let base = f.repo.root();
        let nfc_root = base.join("Caf\u{00e9}Repo");
        let other_dir = base.join("OtherNormDir");
        std::fs::create_dir(&nfc_root).unwrap();
        std::fs::create_dir(&other_dir).unwrap();

        let nfd_alias = base.join("Cafe\u{0301}Repo");
        let nfd_upper_alias = base.join("CAFE\u{0301}REPO");
        if symlink(&nfc_root, &nfd_alias).is_ok() {
            let via_nfd = nfd_alias.join("src").join("lib.rs");
            for norm in [Normalization::Canonical, Normalization::Hfs] {
                let cs = NameFolding {
                    case: false,
                    normalization: norm,
                };
                let ci = NameFolding {
                    case: true,
                    normalization: norm,
                };
                assert_eq!(
                    strip_repo_prefix(&via_nfd, &nfc_root, cs),
                    Some(Path::new("src/lib.rs"))
                );
                assert_eq!(
                    strip_repo_prefix(&via_nfd, &nfc_root, ci),
                    Some(Path::new("src/lib.rs"))
                );
            }
            assert_eq!(strip_repo_prefix(&via_nfd, &nfc_root, STRICT), None);
            assert_eq!(strip_repo_prefix(&via_nfd, &nfc_root, CASE_ONLY), None);
        }
        if symlink(&nfc_root, &nfd_upper_alias).is_ok() {
            let via_upper = nfd_upper_alias.join("src").join("lib.rs");
            for norm in [Normalization::Canonical, Normalization::Hfs] {
                let cs = NameFolding {
                    case: false,
                    normalization: norm,
                };
                let ci = NameFolding {
                    case: true,
                    normalization: norm,
                };
                assert_eq!(strip_repo_prefix(&via_upper, &nfc_root, cs), None);
                assert_eq!(
                    strip_repo_prefix(&via_upper, &nfc_root, ci),
                    Some(Path::new("src/lib.rs"))
                );
            }
        }
        // Symlink with equivalent NFD name pointing to a different directory is rejected.
        let bad_root = base.join("R\u{00e9}sum\u{00e9}");
        std::fs::create_dir(&bad_root).unwrap();
        let bad_alias = base.join("Re\u{0301}sume\u{0301}");
        if symlink(&other_dir, &bad_alias).is_ok() {
            let file_in_other = bad_alias.join("a.txt");
            let ci = NameFolding {
                case: true,
                normalization: Normalization::Canonical,
            };
            assert_eq!(strip_repo_prefix(&file_in_other, &bad_root, ci), None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn strip_repo_prefix_normalizes_windows_verbatim_and_drive_casing() {
        let f = crate::ops::test_support::fixture();
        let root = f.repo.root();
        let canon = std::fs::canonicalize(root).unwrap();
        let canon_str = canon.to_str().unwrap();
        let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
        let plain_root = PathBuf::from(plain_str);
        let verbatim_root = PathBuf::from(format!(r"\\?\{plain_str}"));

        let target_verbatim = verbatim_root.join("dir").join("file.txt");
        assert_eq!(
            strip_repo_prefix(&target_verbatim, &plain_root, STRICT),
            Some(Path::new(r"dir\file.txt"))
        );
        let target_plain = plain_root.join("dir").join("file.txt");
        assert_eq!(
            strip_repo_prefix(&target_plain, &verbatim_root, STRICT),
            Some(Path::new(r"dir\file.txt"))
        );

        let mut chars = plain_str.chars();
        if let Some(drive) = chars.next() {
            let flipped = if drive.is_ascii_uppercase() {
                drive.to_ascii_lowercase()
            } else {
                drive.to_ascii_uppercase()
            };
            let rest: String = chars.collect();
            let flipped_root = PathBuf::from(format!("{flipped}{rest}"));
            let flipped_target = flipped_root.join("dir").join("file.txt");
            assert_eq!(
                strip_repo_prefix(&flipped_target, &plain_root, STRICT),
                Some(Path::new(r"dir\file.txt"))
            );
            let flipped_verbatim = PathBuf::from(format!(r"\\?\{flipped}{rest}")).join("file.txt");
            assert_eq!(
                strip_repo_prefix(&flipped_verbatim, &plain_root, STRICT),
                Some(Path::new("file.txt"))
            );
        }
    }

    #[test]
    fn strip_windows_verbatim_wide_handles_drive_unc_and_unmodified_paths() {
        let strip_str = |s: &str| {
            let wide: Vec<u16> = s.encode_utf16().collect();
            strip_windows_verbatim_wide(&wide).map(|out| String::from_utf16(&out).unwrap())
        };

        // Verbatim drive paths (uppercase, lowercase, forward slash, bare drive).
        assert_eq!(
            strip_str(r"\\?\C:\Users\runner\work\.git\worktrees\wt1"),
            Some(r"C:\Users\runner\work\.git\worktrees\wt1".to_owned())
        );
        assert_eq!(
            strip_str(r"\\?\c:\work\.git"),
            Some(r"c:\work\.git".to_owned())
        );
        assert_eq!(strip_str(r"\\?\D:/work"), Some(r"D:/work".to_owned()));
        assert_eq!(strip_str(r"\\?\C:"), Some(r"C:".to_owned()));

        // Verbatim UNC paths (uppercase and lowercase).
        assert_eq!(
            strip_str(r"\\?\UNC\server\share\repo\.git"),
            Some(r"\\server\share\repo\.git".to_owned())
        );
        assert_eq!(
            strip_str(r"\\?\unc\server\share"),
            Some(r"\\server\share".to_owned())
        );

        // Non-drive, non-UNC verbatim paths must remain untouched.
        assert_eq!(strip_str(r"\\?\Volume{1234-5678}\repo"), None);
        assert_eq!(strip_str(r"\\?\GLOBALROOT\Device\HarddiskVolume1"), None);
        assert_eq!(strip_str(r"\\?\pipe\ord-test"), None);

        // Malformed or short verbatim prefixes must remain untouched.
        assert_eq!(strip_str(r"\\?\"), None);
        assert_eq!(strip_str(r"\\?\C"), None);
        assert_eq!(strip_str(r"\\?\C:foo"), None);
        assert_eq!(strip_str(r"\\?\1:\foo"), None);
        assert_eq!(strip_str(r"\\?\UNC\"), None);

        // Already-normal paths must remain untouched.
        assert_eq!(strip_str(r"C:\Users\runner\work"), None);
        assert_eq!(strip_str(r"\\server\share\repo"), None);
        assert_eq!(strip_str("/tmp/work/.git/worktrees/wt1"), None);

        // Unpaired UTF-16 surrogates are preserved intact.
        let mut wide: Vec<u16> = r"\\?\C:\dir\".encode_utf16().collect();
        wide.push(0xD800);
        let mut expected: Vec<u16> = r"C:\dir\".encode_utf16().collect();
        expected.push(0xD800);
        assert_eq!(strip_windows_verbatim_wide(&wide), Some(expected));
    }

    #[cfg(windows)]
    #[test]
    fn strip_windows_verbatim_prefix_simplifies_canonicalized_path() {
        let f = crate::ops::test_support::fixture();
        let canon = std::fs::canonicalize(f.repo.root()).unwrap();
        let simplified = strip_windows_verbatim_prefix(&canon);
        let text = simplified.to_string_lossy();
        assert!(
            !text.starts_with(r"\\?\"),
            "canonicalized path should have verbatim prefix stripped: {text}"
        );
        assert_eq!(std::fs::canonicalize(simplified.as_ref()).unwrap(), canon);
    }
}
