//! Clean and smudge conversion at the Git boundary.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::check_entry_name;

use super::attributes::{Attributes, CrlfAttr, PathAttrs, Text};
use super::binary::{Git, WORK_TREE_ENV};
use super::config::{AutoCrlf, Eol, GitConfig};
use crate::repo::Repo;
use crate::wc::portable::windows_name_problem;
use crate::CliError;

/// The result of deciding how to convert working-tree bytes to a Git blob.
#[derive(Debug)]
pub enum Cleaned {
    /// The bytes to store as a blob.
    Bytes(Vec<u8>),
    /// Git must perform the conversion.
    AskGit,
}

/// The result of deciding how to convert a Git blob to working-tree bytes.
#[derive(Debug)]
pub enum Smudged {
    /// The bytes to write to a working file.
    Bytes(Vec<u8>),
    /// Git must perform the conversion.
    AskGit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Treatment {
    Binary,
    Text,
    Auto,
}

fn crlf_eol(eol: &Eol) -> bool {
    match eol {
        Eol::Lf => false,
        Eol::Crlf => true,
        Eol::Native => cfg!(windows),
    }
}

/// The input treatment and whether text should be checked out with CRLF.
fn action(attrs: &PathAttrs, cfg: &GitConfig) -> (Treatment, bool) {
    let treatment = match (&attrs.text, &attrs.crlf) {
        (Text::Unset, _) | (Text::Unspecified, Some(CrlfAttr::Unset)) => Treatment::Binary,
        (Text::Auto, _) => Treatment::Auto,
        (Text::Set, _) | (Text::Unspecified, Some(CrlfAttr::Set | CrlfAttr::Input)) => {
            Treatment::Text
        }
        (Text::Unspecified, None) if attrs.eol.is_some() => Treatment::Text,
        (Text::Unspecified, None) if matches!(cfg.autocrlf, AutoCrlf::False) => Treatment::Binary,
        (Text::Unspecified, None) => Treatment::Auto,
    };
    let checkout_crlf = match &attrs.eol {
        Some(eol) => crlf_eol(eol),
        None if matches!(attrs.text, Text::Unspecified)
            && matches!(attrs.crlf, Some(CrlfAttr::Input)) =>
        {
            false
        }
        None => match cfg.autocrlf {
            AutoCrlf::True => true,
            AutoCrlf::Input => false,
            AutoCrlf::False => crlf_eol(&cfg.eol),
        },
    };
    (treatment, checkout_crlf)
}

#[derive(Default)]
struct Stats {
    crlf: bool,
    lone_cr: bool,
    nul: bool,
    printable: usize,
    nonprintable: usize,
}

impl Stats {
    fn gather(bytes: &[u8]) -> Self {
        let mut stats = Self::default();
        let mut iter = bytes.iter().copied().peekable();
        while let Some(byte) = iter.next() {
            match byte {
                b'\r' if iter.next_if_eq(&b'\n').is_some() => stats.crlf = true,
                b'\r' => stats.lone_cr = true,
                b'\n' => {}
                8 | 9 | 12 | 27 | 32..=126 | 128..=255 => {
                    stats.printable = stats.printable.saturating_add(1);
                }
                _ => {
                    stats.nul |= byte == 0;
                    stats.nonprintable = stats.nonprintable.saturating_add(1);
                }
            }
        }
        if bytes.last() == Some(&0x1a) {
            stats.nonprintable = stats.nonprintable.saturating_sub(1);
        }
        stats
    }

    fn is_binary(&self) -> bool {
        self.nul || self.lone_cr || (self.printable >> 7) < self.nonprintable
    }
}

fn asks_git(attrs: &PathAttrs) -> bool {
    attrs.filter || attrs.ident || attrs.encoding
}

/// Whether [`clean`] would consult the parent's blob for these bytes: only
/// automatic treatment of a text candidate containing CRLF does. Callers use
/// this to read the parent's blob lazily, so an unchanged binary (or `-text`)
/// file never forces a read of its previous blob.
pub fn needs_parent(attrs: &PathAttrs, cfg: &GitConfig, bytes: &[u8]) -> bool {
    if asks_git(attrs) || !bytes.contains(&b'\r') {
        return false;
    }
    let (treatment, _) = action(attrs, cfg);
    treatment == Treatment::Auto && {
        let stats = Stats::gather(bytes);
        stats.crlf && !stats.is_binary()
    }
}

/// Converts bytes for storing in Git. Only automatic treatment consults the
/// parent's blob (the bridge's equivalent of Git's index entry).
pub fn clean(
    attrs: &PathAttrs,
    cfg: &GitConfig,
    bytes: &[u8],
    parent_blob: Option<&[u8]>,
) -> Result<Cleaned, CliError> {
    if asks_git(attrs) {
        return Ok(Cleaned::AskGit);
    }
    let (treatment, _) = action(attrs, cfg);
    if treatment == Treatment::Binary || !bytes.contains(&b'\r') {
        return Ok(Cleaned::Bytes(bytes.to_vec()));
    }
    if treatment == Treatment::Auto {
        let stats = Stats::gather(bytes);
        if !stats.crlf || stats.is_binary() || parent_blob.is_some_and(has_text_crlf) {
            return Ok(Cleaned::Bytes(bytes.to_vec()));
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().copied().peekable();
    while let Some(byte) = iter.next() {
        if byte != b'\r' || iter.peek() != Some(&b'\n') {
            out.push(byte);
        }
    }
    Ok(Cleaned::Bytes(out))
}

fn has_text_crlf(blob: &[u8]) -> bool {
    let stats = Stats::gather(blob);
    stats.crlf && !stats.is_binary()
}

/// Converts bytes for the working tree, never doubling existing CRLFs.
pub fn smudge(attrs: &PathAttrs, cfg: &GitConfig, blob: &[u8]) -> Result<Smudged, CliError> {
    if asks_git(attrs) {
        return Ok(Smudged::AskGit);
    }
    let (treatment, checkout_crlf) = action(attrs, cfg);
    if !checkout_crlf || treatment == Treatment::Binary || !blob.contains(&b'\n') {
        return Ok(Smudged::Bytes(blob.to_vec()));
    }
    if treatment == Treatment::Auto {
        let stats = Stats::gather(blob);
        if stats.crlf || stats.is_binary() {
            return Ok(Smudged::Bytes(blob.to_vec()));
        }
    }
    let mut out = Vec::with_capacity(blob.len());
    let mut after_cr = false;
    for &byte in blob {
        if byte == b'\n' && !after_cr {
            out.push(b'\r');
        }
        out.push(byte);
        after_cr = byte == b'\r';
    }
    Ok(Smudged::Bytes(out))
}

fn path_arg(path: &OsStr) -> OsString {
    let mut arg = OsString::from("--path=");
    arg.push(path);
    arg
}

/// A scratch work tree holding one Tree's `.gitattributes` files, so that
/// [`clean_with_git`] and [`smudge_with_attributes`] make Git read that
/// Tree's attributes instead of the checkout's. Git still reads `$GIT_DIR/info/attributes` and
/// `core.attributesFile`; its index is an empty scratch one, so the live
/// index's `.gitattributes` are not read either. Configured clean filters
/// still run from the real work tree. The directory is created on first use
/// and removed on drop.
#[derive(Debug)]
pub struct AttributeScratch {
    dir: PathBuf,
    attributes_file: Option<PathBuf>,
    filters: Option<Vec<OsString>>,
    written: HashSet<Vec<u8>>,
    created: bool,
}

impl AttributeScratch {
    /// An unused scratch context in the Repo_Dir.
    pub fn new(repo: &Repo, cfg: &GitConfig) -> Self {
        Self {
            dir: repo.dir().join("git").join("attributes"),
            // Git resolves a relative path from its work tree, which is the
            // scratch directory here, not the root `Attributes` read it from.
            attributes_file: cfg
                .attributes_file
                .as_ref()
                .filter(|file| from_work_tree(file))
                .map(|file| repo.root().join(file)),
            filters: None,
            written: HashSet::new(),
            created: false,
        }
    }

    fn work_tree(&self) -> PathBuf {
        self.dir.join("tree")
    }

    fn index(&self) -> PathBuf {
        self.dir.join("index")
    }

    /// `-c` settings that run every configured clean and smudge filter from
    /// the real work tree, with its work tree and index, as Git runs them without the
    /// scratch context (filters may name repository-relative scripts).
    fn filter_settings(&mut self, git: &Git) -> Result<&[OsString], CliError> {
        if self.filters.is_none() {
            let listed = git.run(&["config".as_ref(), "-z".as_ref(), "--list".as_ref()], &[])?;
            let mut commands = BTreeMap::new();
            for item in listed.split(|&byte| byte == 0) {
                let mut parts = item.splitn(2, |&byte| byte == b'\n');
                let Some(key) = parts.next() else {
                    continue;
                };
                let filter = key.starts_with(b"filter.")
                    && (key.ends_with(b".clean")
                        || key.ends_with(b".smudge")
                        || key.ends_with(b".process"));
                if filter && !key.contains(&b'=') {
                    // The last value wins, and an empty one disables the filter.
                    commands.insert(key, parts.next().filter(|command| !command.is_empty()));
                }
            }
            let mut settings = Vec::new();
            for (key, command) in commands {
                let Some(command) = command else {
                    continue;
                };
                let mut setting = os_str(key, UNREPRESENTABLE_FILTER)?.to_owned();
                setting.push("=");
                setting.push(&*FILTER_PREFIX);
                setting.push(os_str(command, UNREPRESENTABLE_FILTER)?);
                settings.extend([OsString::from("-c"), setting]);
            }
            self.filters = Some(settings);
        }
        Ok(self.filters.as_deref().unwrap_or_default())
    }

    /// Makes the scratch work tree hold exactly the `.gitattributes` files
    /// of `attrs` in the directories that hold `path`.
    fn prepare(&mut self, attrs: &Attributes, path: &[u8]) -> Result<(), CliError> {
        let work_tree = self.work_tree();
        if !self.created {
            match fs::remove_dir_all(&self.dir) {
                Err(source) if source.kind() != ErrorKind::NotFound => {
                    return Err(io_error(&self.dir, source));
                }
                _ => {}
            }
            fs::create_dir_all(&work_tree).map_err(|source| io_error(&work_tree, source))?;
            self.created = true;
        }
        for (dir, contents) in attrs.tree_files() {
            if self.written.contains(dir) || !holds(dir, path) || !attribute_dir_is_safe(dir) {
                continue;
            }
            let target = work_tree.join(os_path(dir)?);
            fs::create_dir_all(&target).map_err(|source| io_error(&target, source))?;
            let file = target.join(".gitattributes");
            fs::write(&file, contents).map_err(|source| io_error(&file, source))?;
            self.written.insert(dir.clone());
        }
        Ok(())
    }
}

impl Drop for AttributeScratch {
    fn drop(&mut self) {
        if self.created {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

const UNREPRESENTABLE_FILTER: &str = "Git filter setting is not representable";

/// Whether Git resolves a configured path from its work tree: relative to
/// Git, and not a `~` or `%(prefix)/` path that Git expands itself.
fn from_work_tree(file: &Path) -> bool {
    let bytes = file.as_os_str().as_encoded_bytes();
    let rooted = cfg!(windows) && matches!(bytes.first(), Some(b'/' | b'\\'));
    file.is_relative()
        && !rooted
        && bytes.first() != Some(&b'~')
        && !bytes.starts_with(b"%(prefix)/")
}

/// A shell prefix that runs the rest of a filter command from the real work
/// tree, with it as the work tree and the default index. The path comes from
/// the environment so Git neither needs it as text nor expands `%f` in it.
static FILTER_PREFIX: LazyLock<String> = LazyLock::new(|| {
    format!(
        "cd \"${WORK_TREE_ENV}\" && GIT_WORK_TREE=\"${WORK_TREE_ENV}\" && export GIT_WORK_TREE && unset GIT_INDEX_FILE {WORK_TREE_ENV} && "
    )
});

/// Whether the directory `dir` (empty for the root) contains `path`.
fn holds(dir: &[u8], path: &[u8]) -> bool {
    dir.is_empty() || (path.starts_with(dir) && path.get(dir.len()) == Some(&b'/'))
}

/// Whether every component of a tree directory is safe to join below the
/// scratch work tree on this platform. Windows also rejects drive-relative,
/// rooted and device-name components; other platforms reject only components
/// that are empty, absolute, parent-directory traversals or NUL-containing.
fn attribute_dir_is_safe(dir: &[u8]) -> bool {
    if dir.is_empty() {
        return true;
    }
    if cfg!(windows) {
        return dir
            .split(|&byte| byte == b'/')
            .all(|name| check_entry_name(name).is_ok() && windows_name_problem(name).is_none());
    }
    !dir.starts_with(b"/")
        && dir
            .split(|&byte| byte == b'/')
            .all(|name| !name.is_empty() && name != b".." && !name.contains(&0))
}

fn io_error(path: &Path, source: std::io::Error) -> CliError {
    CliError::Io {
        path: path.to_owned(),
        source,
    }
}

/// A `/`-separated Tree path as a path Git and the host accept.
pub(crate) fn os_path(path: &[u8]) -> Result<&OsStr, CliError> {
    os_str(path, "path for Git clean conversion is not representable")
}

#[cfg(unix)]
fn os_str<'a>(bytes: &'a [u8], _what: &'static str) -> Result<&'a OsStr, CliError> {
    Ok(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn os_str<'a>(bytes: &'a [u8], what: &'static str) -> Result<&'a OsStr, CliError> {
    std::str::from_utf8(bytes)
        .map(OsStr::new)
        .map_err(|_| CliError::GitData(what))
}

/// Answers [`Cleaned::AskGit`] at export: store the filtered blob and return
/// its ID, converted under `attrs`, the exported Tree's attributes.
pub fn clean_with_git(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    path: &[u8],
    bytes: &[u8],
) -> Result<GitId, CliError> {
    scratch.prepare(attrs, path)?;
    let mut args: Vec<OsString> = scratch.filter_settings(git)?.to_vec();
    if let Some(file) = &scratch.attributes_file {
        let mut setting = OsString::from("core.attributesFile=");
        setting.push(file);
        args.extend([OsString::from("-c"), setting]);
    }
    args.extend(["hash-object", "-w", "--stdin"].map(OsString::from));
    args.push(path_arg(os_path(path)?));
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let output = git.run_in(&scratch.work_tree(), &scratch.index(), &args, bytes)?;
    let digest = hex::decode(output.trim_ascii_end())
        .map_err(|_| CliError::GitData("hash-object returned an invalid object ID"))?;
    GitId::new(format, &digest).map_err(|_| CliError::GitData("unexpected hash-object ID length"))
}

/// Answers [`Smudged::AskGit`] at import: Git's smudged bytes for `blob` at
/// `path`, converted under `attrs`, the imported Tree's attributes.
pub fn smudge_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    scratch.prepare(attrs, path)?;
    let mut args: Vec<OsString> = scratch.filter_settings(git)?.to_vec();
    if let Some(file) = &scratch.attributes_file {
        let mut setting = OsString::from("core.attributesFile=");
        setting.push(file);
        args.extend([OsString::from("-c"), setting]);
    }
    args.extend(["--no-replace-objects", "cat-file", "--filters"].map(OsString::from));
    args.push(path_arg(os_path(path)?));
    args.push(OsString::from(hex::encode(blob.bytes())));
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    git.run_in(&scratch.work_tree(), &scratch.index(), &args, &[])
}

/// Answers [`Smudged::AskGit`] for the checkout, using the path to select Git's filters.
pub fn smudge_with_git(git: &Git, path: &OsStr, blob: &GitId) -> Result<Vec<u8>, CliError> {
    git.run(
        &[
            "--no-replace-objects".as_ref(),
            "cat-file".as_ref(),
            "--filters".as_ref(),
            &path_arg(path),
            hex::encode(blob.bytes()).as_ref(),
        ],
        &[],
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::store::ObjectStore;

    use super::*;
    use crate::git::attributes::tests::config;
    use crate::git::binary::test_support::lock_env;
    use crate::ops::test_support::{fixture, TestDir};

    fn attrs(text: Text) -> PathAttrs {
        PathAttrs {
            text,
            eol: None,
            crlf: None,
            filter: false,
            ident: false,
            encoding: false,
        }
    }

    fn cleaned(attrs: &PathAttrs, cfg: &GitConfig, bytes: &[u8], parent: Option<&[u8]>) -> Vec<u8> {
        let Cleaned::Bytes(out) = clean(attrs, cfg, bytes, parent).unwrap() else {
            panic!("unexpected Git delegation")
        };
        out
    }

    fn smudged(attrs: &PathAttrs, cfg: &GitConfig, bytes: &[u8]) -> Vec<u8> {
        let Smudged::Bytes(out) = smudge(attrs, cfg, bytes).unwrap() else {
            panic!("unexpected Git delegation")
        };
        out
    }

    fn stored_tree(repo: &Repo, entries: Vec<TreeEntry>) -> pqvcs_kernel::hash::ObjectId {
        let tree = Tree::new(entries).unwrap();
        repo.store().put(&tree.encode().unwrap()).unwrap()
    }

    fn file_entry(repo: &Repo, name: &[u8], bytes: &[u8]) -> TreeEntry {
        TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::File,
            target: store_file(
                repo.store(),
                repo.config().hash,
                bytes,
                &ChunkerParams::default(),
            )
            .unwrap(),
        }
    }

    #[cfg(windows)]
    fn attribute_dir(repo: &Repo, name: &[u8]) -> TreeEntry {
        let attributes = file_entry(repo, b".gitattributes", b"*.txt filter=example\n");
        TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::Directory,
            target: stored_tree(repo, vec![attributes]),
        }
    }

    #[cfg(windows)]
    fn files_below(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    out.extend(files_below(&path));
                } else {
                    out.push(path);
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn automatic_clean_protects_text_crlf_in_index() {
        let cfg = config(AutoCrlf::True, Eol::Lf);
        let automatic = attrs(Text::Unspecified);
        let bytes = b"changed\r\n";
        assert_eq!(cleaned(&automatic, &cfg, bytes, None), b"changed\n");
        assert_eq!(cleaned(&automatic, &cfg, bytes, Some(b"old\r\n")), bytes);
        for parent in [b"old\n".as_slice(), b"old\r", b"old\0\r\n"] {
            assert_eq!(cleaned(&automatic, &cfg, bytes, Some(parent)), b"changed\n");
        }
        let forced = attrs(Text::Set);
        assert_eq!(cleaned(&forced, &cfg, bytes, Some(bytes)), b"changed\n");
    }

    #[test]
    fn parent_blob_is_needed_only_for_automatic_text_crlf() {
        let cfg = config(AutoCrlf::True, Eol::Lf);
        let automatic = attrs(Text::Unspecified);
        assert!(needs_parent(&automatic, &cfg, b"changed\r\n"));
        assert!(!needs_parent(&automatic, &cfg, b"changed\n"));
        assert!(!needs_parent(&automatic, &cfg, b"\0\r\n"));
        assert!(!needs_parent(&automatic, &cfg, b"lone\rend"));
        assert!(!needs_parent(&attrs(Text::Unset), &cfg, b"changed\r\n"));
        assert!(!needs_parent(&attrs(Text::Set), &cfg, b"changed\r\n"));
        let mut filtered = attrs(Text::Auto);
        filtered.filter = true;
        assert!(!needs_parent(&filtered, &cfg, b"changed\r\n"));
    }

    #[test]
    fn binary_detection_counts_printable_bytes_like_git() {
        let cfg = config(AutoCrlf::True, Eol::Native);
        let automatic = attrs(Text::Auto);
        for bytes in [b"\0\r\n".as_slice(), b"\r\r\n", b"\x7f\r\n", b"\x01\n\r\n"] {
            assert_eq!(cleaned(&automatic, &cfg, bytes, None), bytes);
        }
        for byte in [8, 9, 12, 27, 32, 126, 128, 255] {
            let mut bytes = vec![byte; 127];
            bytes.extend_from_slice(b"\x01\r\n");
            assert_eq!(cleaned(&automatic, &cfg, &bytes, None), bytes);
            bytes.insert(0, byte);
            assert_eq!(
                cleaned(&automatic, &cfg, &bytes, None).len(),
                bytes.len() - 1
            );
        }
        assert_eq!(cleaned(&automatic, &cfg, b"\r\n\x1a", None), b"\n\x1a");
    }

    #[test]
    fn automatic_and_forced_smudge_differ_on_mixed_content() {
        let cfg = config(AutoCrlf::False, Eol::Lf);
        let mut attr = attrs(Text::Auto);
        attr.eol = Some(Eol::Crlf);
        assert_eq!(smudged(&attr, &cfg, b"one\ntwo\n"), b"one\r\ntwo\r\n");
        for bytes in [b"\r\n\n".as_slice(), b"lone\rend\n", b"\0\n", b"\x01\n"] {
            assert_eq!(smudged(&attr, &cfg, bytes), bytes);
        }
        attr.text = Text::Set;
        assert_eq!(smudged(&attr, &cfg, b"\r\n\n\0\r"), b"\r\n\r\n\0\r");
        assert_eq!(cleaned(&attr, &cfg, b"\0\r\r\n", None), b"\0\r\n");
        attr.text = Text::Unset;
        assert_eq!(smudged(&attr, &cfg, b"a\n"), b"a\n");
        assert_eq!(cleaned(&attr, &cfg, b"a\r\n", None), b"a\r\n");
    }

    #[test]
    fn attributes_and_configuration_select_checkout_ending() {
        let mut attr = attrs(Text::Unspecified);
        let disabled = config(AutoCrlf::False, Eol::Crlf);
        let input = config(AutoCrlf::Input, Eol::Crlf);
        let both = config(AutoCrlf::True, Eol::Lf);
        assert_eq!(cleaned(&attr, &disabled, b"\r\n", None), b"\r\n");
        assert_eq!(cleaned(&attr, &input, b"\r\n", None), b"\n");
        assert_eq!(smudged(&attr, &disabled, b"\n"), b"\n");
        attr.crlf = Some(CrlfAttr::Set);
        assert_eq!(smudged(&attr, &disabled, b"\n"), b"\r\n");
        assert_eq!(smudged(&attr, &input, b"\n"), b"\n");
        attr.crlf = Some(CrlfAttr::Input);
        assert_eq!(smudged(&attr, &both, b"\n"), b"\n");
        attr.eol = Some(Eol::Crlf);
        assert_eq!(smudged(&attr, &input, b"\n"), b"\r\n");
        attr.crlf = Some(CrlfAttr::Unset);
        assert_eq!(cleaned(&attr, &both, b"\r\n", None), b"\r\n");
        attr.text = Text::Set;
        assert_eq!(cleaned(&attr, &both, b"\r\n", None), b"\n");
        attr.eol = Some(Eol::Lf);
        assert_eq!(smudged(&attr, &both, b"\n"), b"\n");
    }

    #[cfg(windows)]
    #[test]
    fn native_checkout_of_explicit_text_uses_crlf_on_windows() {
        let cfg = config(AutoCrlf::False, Eol::Native);
        assert_eq!(smudged(&attrs(Text::Set), &cfg, b"a\n"), b"a\r\n");
    }

    #[test]
    fn delegates_even_when_text_conversion_is_off() {
        let cfg = config(AutoCrlf::False, Eol::Lf);
        for (filter, ident, encoding) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let attr = PathAttrs {
                filter,
                ident,
                encoding,
                ..attrs(Text::Unset)
            };
            assert!(matches!(clean(&attr, &cfg, b"", None), Ok(Cleaned::AskGit)));
            assert!(matches!(smudge(&attr, &cfg, b""), Ok(Smudged::AskGit)));
        }
    }

    #[test]
    fn add_and_checkout_agree_with_conversion_of_indexed_mixed_text() {
        // The binary.rs tests set GIT_DIR and friends in this process while they hold this
        // lock. Without it a thread-per-test runner (cargo test on Windows) lets that
        // leak into the Git children below.
        let _env = lock_env();
        let dir = TestDir::new();
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .current_dir(&dir.0)
                .env("HOME", &dir.0)
                .env("XDG_CONFIG_HOME", &dir.0)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_ATTR_NOSYSTEM", "1")
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                ])
                .args(["-c", "core.autocrlf=true"])
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        git(&["init", "-q"]);
        let cfg = config(AutoCrlf::True, Eol::Lf);
        let attributes = dir.0.join(".gitattributes");
        let file = dir.0.join("file");
        let parent = b"old\r\n";
        fs::write(&attributes, b"* -text").unwrap();
        fs::write(&file, parent).unwrap();
        git(&["add", "file"]);
        let bytes = b"mixed\r\nand\nnew\n";
        fs::write(&attributes, b"* text=auto eol=crlf").unwrap();
        fs::write(&file, bytes).unwrap();
        git(&["add", "file"]);
        let mut attr = attrs(Text::Auto);
        attr.eol = Some(Eol::Crlf);
        let blob = git(&["show", ":file"]);
        assert_eq!(cleaned(&attr, &cfg, bytes, Some(parent)), blob);
        for (line, text) in [
            ("* text=auto eol=crlf", Text::Auto),
            ("* text eol=crlf", Text::Set),
        ] {
            fs::write(&attributes, line).unwrap();
            fs::remove_file(&file).unwrap();
            git(&["checkout-index", "--", "file"]);
            attr.text = text;
            assert_eq!(smudged(&attr, &cfg, &blob), fs::read(&file).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_colon_attribute_directory_rules_are_applied() {
        let _lock = lock_env();
        let f = fixture();
        let repo = &f.repo;
        let home = repo.dir().join("test-home");
        fs::create_dir(&home).unwrap();
        let mut env = crate::git::binary::test_support::EnvGuard::new();
        crate::git::binary::test_support::isolate_git_env(&mut env, &home);
        let root = repo.root().to_path_buf();
        let git_output = |args: &[&str]| {
            let output = crate::git::binary::test_support::real_git(&root, args);
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        git_output(&["init", "--template=", "-qb", "main"]);
        fs::create_dir(root.join("docs:legacy")).unwrap();
        fs::write(root.join("docs:legacy").join("version.txt"), b"$Id$\n").unwrap();
        let blob_hex = String::from_utf8(git_output(&[
            "hash-object",
            "-w",
            "docs:legacy/version.txt",
        ]))
        .unwrap()
        .trim()
        .to_owned();
        let blob_bytes = hex::decode(&blob_hex).unwrap();
        let blob = GitId::new(ObjectFormat::Sha1, &blob_bytes).unwrap();

        let cfg = config(AutoCrlf::False, Eol::Lf);
        let attributes = file_entry(repo, b".gitattributes", b"version.txt ident\n");
        let legacy = stored_tree(repo, vec![attributes]);
        let root_tree = stored_tree(
            repo,
            vec![TreeEntry {
                name: b"docs:legacy".to_vec(),
                kind: EntryKind::Directory,
                target: legacy,
            }],
        );
        let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
        let git = Git::find(&root).unwrap();
        let mut scratch = AttributeScratch::new(repo, &cfg);

        let converted = smudge_with_attributes(
            &git,
            &mut scratch,
            &attrs,
            b"docs:legacy/version.txt",
            &blob,
        )
        .unwrap();
        assert_eq!(converted, format!("$Id: {blob_hex} $\n").into_bytes());
    }

    #[cfg(windows)]
    #[test]
    fn unsafe_attribute_directories_are_never_joined_onto_the_scratch_tree() {
        let f = fixture();
        let repo = &f.repo;
        let cfg = config(AutoCrlf::False, Eol::Lf);
        let traversal = b"..\\..\\outside".as_slice();
        let root_tree = stored_tree(
            repo,
            vec![
                attribute_dir(repo, traversal),
                attribute_dir(repo, b"C:"),
                attribute_dir(repo, b"NUL"),
                attribute_dir(repo, b"safe"),
            ],
        );
        let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
        let mut scratch = AttributeScratch::new(repo, &cfg);

        scratch
            .prepare(&attrs, b"..\\..\\outside/payload.txt")
            .unwrap();
        let outside = repo
            .dir()
            .join("git")
            .join("outside")
            .join(".gitattributes");
        assert!(
            !outside.exists(),
            "traversal wrote attribute rules outside the scratch tree"
        );
        let literal = scratch
            .work_tree()
            .join(os_path(traversal).unwrap())
            .join(".gitattributes");
        assert!(
            !literal.exists(),
            "traversal attribute rules were written under the scratch tree"
        );

        for path in [
            b"C:/payload.txt".as_slice(),
            b"NUL/payload.txt".as_slice(),
            b"safe/payload.txt".as_slice(),
        ] {
            scratch.prepare(&attrs, path).unwrap();
        }
        assert_eq!(
            files_below(&scratch.work_tree()),
            vec![scratch.work_tree().join("safe").join(".gitattributes")]
        );
    }

    #[test]
    fn only_work_tree_relative_attribute_files_are_re_anchored() {
        assert!(from_work_tree(Path::new("attrs")));
        assert!(from_work_tree(Path::new("dir/attrs")));
        assert!(!from_work_tree(Path::new("~user/attrs")));
        assert!(!from_work_tree(Path::new("%(prefix)/etc/attrs")));
        assert!(!from_work_tree(&std::env::temp_dir().join("attrs")));
        assert!(!from_work_tree(Path::new("/attrs")));
    }
}
