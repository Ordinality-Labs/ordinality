//! Clean and smudge conversion at the Git boundary.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::{check_entry_name, ChangeId};

use super::attributes::{Attributes, CrlfAttr, PathAttrs, Text};
use super::binary::{Batch, Git, WORK_TREE_ENV};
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

/// Whether conversion for `attrs` must be delegated to Git (`filter`, `ident`,
/// or `working-tree-encoding`).
pub fn asks_git(attrs: &PathAttrs) -> bool {
    attrs.filter.is_some() || attrs.ident || attrs.encoding.is_some()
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

const FILTERED_CAT_FILE_HEADER_LIMIT: usize = 128;
const FILTERED_CAT_FILE_OBJECT_LIMIT: usize = 256 * 1024 * 1024;

/// A batch smudge reader backed by a single `git --no-replace-objects cat-file
/// --batch --filters` process running in a scratch work tree.
///
/// Drop this reader after any stream error or `.gitattributes` change.
#[derive(Debug)]
pub struct FilteredCatFile {
    batch: Batch,
}

impl FilteredCatFile {
    /// Starts a `cat-file --batch --filters` child in `work_tree` with `index`
    /// and any leading `-c` overrides in `leading_args`.
    pub(crate) fn start(
        git: &Git,
        work_tree: &Path,
        index: &Path,
        leading_args: &[OsString],
    ) -> Result<Self, CliError> {
        let mut args: Vec<OsString> = leading_args.to_vec();
        args.extend(
            ["--no-replace-objects", "cat-file", "--batch", "--filters"].map(OsString::from),
        );
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let batch = git.batch_in(work_tree, index, &args)?;
        Ok(Self { batch })
    }

    /// Reads the filtered (smudged) bytes for `blob` at `path`.
    ///
    /// Because `git cat-file --batch --filters` reports the raw (unfiltered)
    /// blob size in its header, each request is followed by a fresh 128-bit
    /// random sentinel request (`<sentinel>\n`) whose `<sentinel> missing\n`
    /// line frames the exact filtered payload regardless of size changes.
    pub(crate) fn read(&mut self, blob: &GitId, path: &[u8]) -> Result<Vec<u8>, CliError> {
        let hex = hex::encode(blob.bytes());
        let sentinel = format!("ord-batch-sentinel-{}", hex::encode(ChangeId::random()?.0));
        self.batch
            .write_all(hex.as_bytes())
            .and_then(|()| self.batch.write_all(b" "))
            .and_then(|()| self.batch.write_all(path))
            .and_then(|()| self.batch.write_all(b"\n"))
            .and_then(|()| self.batch.write_all(sentinel.as_bytes()))
            .and_then(|()| self.batch.write_all(b"\n"))
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send filtered cat-file request"))?;

        let header = read_filtered_header(&mut self.batch)?;
        parse_filtered_header(&header, hex.as_bytes())?;

        let marker = format!("\n{sentinel} missing\n").into_bytes();
        read_until_marker(&mut self.batch, &marker)
    }
}

fn read_filtered_header(input: &mut impl BufRead) -> Result<Vec<u8>, CliError> {
    let mut header = Vec::with_capacity(FILTERED_CAT_FILE_HEADER_LIMIT);
    let read = Read::take(&mut *input, FILTERED_CAT_FILE_HEADER_LIMIT as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| CliError::GitData("incomplete filtered cat-file header"))?;
    if header.last() == Some(&b'\n') {
        header.pop();
        return Ok(header);
    }
    if read == FILTERED_CAT_FILE_HEADER_LIMIT {
        return Err(CliError::GitData(
            "filtered cat-file header exceeds size limit",
        ));
    }
    Err(CliError::GitData("incomplete filtered cat-file header"))
}

fn parse_filtered_header(header: &[u8], requested_hex: &[u8]) -> Result<(), CliError> {
    let pos = header
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let (hex, tail) = header
        .split_at_checked(pos)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let rest = tail
        .get(1..)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    if hex != requested_hex {
        return Err(CliError::GitData(
            "filtered cat-file object ID did not match request",
        ));
    }
    if rest == b"missing" {
        return Err(CliError::GitData("Git object is missing"));
    }
    let ty_pos = rest
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let (ty, size_tail) = rest
        .split_at_checked(ty_pos)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    let size = size_tail
        .get(1..)
        .ok_or(CliError::GitData("malformed filtered cat-file header"))?;
    if ty != b"blob" {
        return Err(CliError::GitData(
            "unexpected filtered cat-file object type",
        ));
    }
    let valid_size = !size.is_empty() && size.iter().all(u8::is_ascii_digit);
    if !valid_size {
        return Err(CliError::GitData("invalid filtered cat-file object size"));
    }
    Ok(())
}

fn read_until_marker(input: &mut impl BufRead, marker: &[u8]) -> Result<Vec<u8>, CliError> {
    let max_bytes = FILTERED_CAT_FILE_OBJECT_LIMIT.saturating_add(marker.len());
    let mut out = Vec::new();
    loop {
        let available = input
            .fill_buf()
            .map_err(|_| CliError::GitData("could not read filtered cat-file body"))?;
        if available.is_empty() {
            return Err(CliError::GitData(
                "filtered cat-file stream terminated unexpectedly",
            ));
        }
        let prev_len = out.len();
        let remaining = max_bytes.saturating_sub(prev_len);
        let take = available.len().min(remaining);
        let chunk = available
            .get(..take)
            .ok_or(CliError::GitData("could not read filtered cat-file body"))?;
        out.extend_from_slice(chunk);
        let search_start = prev_len.saturating_sub(marker.len().saturating_sub(1));
        if let Some(rel_pos) = out
            .get(search_start..)
            .and_then(|tail| find_subslice(tail, marker))
        {
            let match_start = search_start.saturating_add(rel_pos);
            let match_end = match_start.saturating_add(marker.len());
            let consumed = match_end.saturating_sub(prev_len);
            input.consume(consumed);
            out.truncate(match_start);
            return Ok(out);
        }
        input.consume(take);
        if out.len() >= max_bytes {
            return Err(CliError::GitData(
                "filtered cat-file object exceeds size limit",
            ));
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Whether `path` can be framed on a single line of `cat-file --batch --filters`
/// (`<blob_hex> <path>\n`) without ambiguity.
fn batch_smudge_path_is_safe(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.contains(&b'\n')
        && !path.contains(&b'\r')
        && !path.contains(&0)
        && !matches!(path.first(), Some(b' ' | b'\t'))
}

/// A scratch work tree holding a Tree's `.gitattributes` files, so that
/// [`clean_with_git`], [`clean_batch_with_git`], and [`smudge_with_attributes`]
/// make Git read that Tree's attributes instead of the checkout's. Git still
/// reads `$GIT_DIR/info/attributes` and `core.attributesFile`; its index is an
/// empty scratch one, so the live index's `.gitattributes` are not read either.
/// Configured clean/smudge filters still run from the real work tree. The
/// directory is created on first use, reused across commits with incremental
/// `.gitattributes` synchronization, and removed on drop.
#[derive(Debug)]
pub struct AttributeScratch {
    dir: PathBuf,
    attributes_file: Option<PathBuf>,
    filter_commands: BTreeMap<Vec<u8>, Vec<u8>>,
    filters: Option<Vec<OsString>>,
    written: BTreeMap<Vec<u8>, Vec<u8>>,
    created: bool,
    batch_smudge: Option<FilteredCatFile>,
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
            filter_commands: cfg.filters.clone(),
            filters: None,
            written: BTreeMap::new(),
            created: false,
            batch_smudge: None,
        }
    }

    fn work_tree(&self) -> PathBuf {
        self.dir.join("tree")
    }

    fn index(&self) -> PathBuf {
        self.dir.join("index")
    }

    /// `-c` settings that run every configured clean and smudge filter from
    /// the real work tree, with its work tree and index, as Git runs them
    /// without the scratch context (filters may name repository-relative
    /// scripts). Emits nothing when no `filter.*` commands are configured.
    fn filter_settings(&mut self) -> Result<&[OsString], CliError> {
        if self.filters.is_none() {
            let mut settings = Vec::new();
            for (key, command) in &self.filter_commands {
                if command.is_empty() {
                    continue;
                }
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

    fn common_args(&mut self) -> Result<Vec<OsString>, CliError> {
        let mut args: Vec<OsString> = self.filter_settings()?.to_vec();
        if let Some(file) = &self.attributes_file {
            let mut setting = OsString::from("core.attributesFile=");
            setting.push(file);
            args.extend([OsString::from("-c"), setting]);
        }
        Ok(args)
    }

    /// Synchronizes the scratch work tree so it holds exactly the safe
    /// `.gitattributes` files of `attrs`, updating only added, changed, or
    /// removed files and restarting any running batch smudge reader on change.
    fn sync_attributes(&mut self, attrs: &Attributes) -> Result<(), CliError> {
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
        let mut desired: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
        for (dir, contents) in attrs.tree_files() {
            if attribute_dir_is_safe(dir) {
                desired.insert(dir.as_slice(), contents.as_slice());
            }
        }
        let mut changed = false;
        let removed: Vec<Vec<u8>> = self
            .written
            .keys()
            .filter(|dir| !desired.contains_key(dir.as_slice()))
            .cloned()
            .collect();
        for dir in removed {
            let target = work_tree.join(os_path(&dir)?);
            let file = target.join(".gitattributes");
            match fs::remove_file(&file) {
                Ok(()) => {}
                Err(source) if source.kind() == ErrorKind::NotFound => {}
                Err(source) => return Err(io_error(&file, source)),
            }
            remove_empty_parents(&work_tree, &target);
            self.written.remove(&dir);
            changed = true;
        }
        for (dir, contents) in desired {
            if self.written.get(dir).map(Vec::as_slice) == Some(contents) {
                continue;
            }
            let target = work_tree.join(os_path(dir)?);
            fs::create_dir_all(&target).map_err(|source| io_error(&target, source))?;
            let file = target.join(".gitattributes");
            fs::write(&file, contents).map_err(|source| io_error(&file, source))?;
            self.written.insert(dir.to_vec(), contents.to_vec());
            changed = true;
        }
        if changed {
            self.batch_smudge = None;
        }
        Ok(())
    }

    /// Makes the scratch work tree hold the safe `.gitattributes` files of `attrs`.
    #[cfg(all(test, windows))]
    fn prepare(&mut self, attrs: &Attributes, _path: &[u8]) -> Result<(), CliError> {
        self.sync_attributes(attrs)
    }
}

impl Drop for AttributeScratch {
    fn drop(&mut self) {
        self.batch_smudge = None;
        if self.created {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn remove_empty_parents(root: &Path, mut dir: &Path) {
    while dir != root && dir.starts_with(root) {
        if fs::remove_dir(dir).is_err() {
            break;
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        dir = parent;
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

/// Whether a file path is safe to stage under the scratch work tree and pass
/// line-delimited to `git hash-object -w --stdin-paths`.
fn stage_path_is_safe(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.contains(&b'\n')
        && !path.contains(&b'\r')
        && !path.starts_with(b"\"")
        && path != b".gitattributes"
        && !path.ends_with(b"/.gitattributes")
        && attribute_dir_is_safe(path)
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
    scratch.sync_attributes(attrs)?;
    let mut args = scratch.common_args()?;
    args.extend(["hash-object", "-w", "--stdin"].map(OsString::from));
    args.push(path_arg(os_path(path)?));
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let output = git.run_in(&scratch.work_tree(), &scratch.index(), &args, bytes)?;
    parse_hash_object_id(format, &output)
}

fn parse_hash_object_id(format: ObjectFormat, line: &[u8]) -> Result<GitId, CliError> {
    let digest = hex::decode(line.trim_ascii_end())
        .map_err(|_| CliError::GitData("hash-object returned an invalid object ID"))?;
    GitId::new(format, &digest).map_err(|_| CliError::GitData("unexpected hash-object ID length"))
}

struct StagedCleanup {
    root: PathBuf,
    files: Vec<PathBuf>,
}

impl Drop for StagedCleanup {
    fn drop(&mut self) {
        for file in self.files.drain(..) {
            let _ = fs::remove_file(&file);
            if let Some(parent) = file.parent() {
                remove_empty_parents(&self.root, parent);
            }
        }
    }
}

/// Batches multiple [`Cleaned::AskGit`] conversions for one commit through a
/// single `git hash-object -w --stdin-paths` call using staged files under the
/// scratch work tree. Paths that are unsafe for the host filesystem, name
/// `.gitattributes`, or cannot be staged cleanly fall back to per-file
/// [`clean_with_git`].
pub fn clean_batch_with_git(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    items: &[(&[u8], &[u8])],
) -> Result<Vec<GitId>, CliError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if let &[(path, bytes)] = items {
        return Ok(vec![clean_with_git(
            git, scratch, attrs, format, path, bytes,
        )?]);
    }
    scratch.sync_attributes(attrs)?;
    let work_tree = scratch.work_tree();
    let mut results: Vec<Option<GitId>> = vec![None; items.len()];
    let mut staged_indices = Vec::new();
    let mut fallback_indices = Vec::new();
    let mut stdin_paths = Vec::new();
    let mut cleanup = StagedCleanup {
        root: work_tree.clone(),
        files: Vec::new(),
    };

    for (index, &(path, bytes)) in items.iter().enumerate() {
        if !stage_path_is_safe(path) {
            fallback_indices.push(index);
            continue;
        }
        let Ok(rel) = os_path(path) else {
            fallback_indices.push(index);
            continue;
        };
        let target = work_tree.join(rel);
        if let Some(parent) = target.parent() {
            if let Err(source) = fs::create_dir_all(parent) {
                return Err(io_error(parent, source));
            }
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(mut file) => {
                cleanup.files.push(target.clone());
                file.write_all(bytes)
                    .map_err(|source| io_error(&target, source))?;
                staged_indices.push(index);
                stdin_paths.extend_from_slice(path);
                stdin_paths.push(b'\n');
            }
            Err(source) if source.kind() == ErrorKind::AlreadyExists => {
                fallback_indices.push(index);
            }
            Err(source) => return Err(io_error(&target, source)),
        }
    }

    if !staged_indices.is_empty() {
        let mut args = scratch.common_args()?;
        args.extend(["hash-object", "-w", "--stdin-paths"].map(OsString::from));
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let output = git.run_in(&work_tree, &scratch.index(), &args, &stdin_paths)?;
        let lines: Vec<&[u8]> = output
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        if lines.len() != staged_indices.len() {
            return Err(CliError::GitData(
                "hash-object returned unexpected number of object IDs",
            ));
        }
        for (idx, line) in staged_indices.into_iter().zip(lines) {
            let slot = results
                .get_mut(idx)
                .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
            *slot = Some(parse_hash_object_id(format, line)?);
        }
    }

    drop(cleanup);

    for idx in fallback_indices {
        let &(path, bytes) = items
            .get(idx)
            .ok_or(CliError::GitData("missing clean fallback item"))?;
        let slot = results
            .get_mut(idx)
            .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
        *slot = Some(clean_with_git(git, scratch, attrs, format, path, bytes)?);
    }

    results
        .into_iter()
        .map(|id| id.ok_or(CliError::GitData("missing cleaned object ID")))
        .collect()
}

/// Answers [`Smudged::AskGit`] at import: Git's smudged bytes for `blob` at
/// `path`, converted under `attrs`, the imported Tree's attributes. Uses a
/// persistent [`FilteredCatFile`] batch process whenever `path` can use
/// line-delimited batch framing, and falls back to single-file `cat-file
/// --filters` otherwise.
pub fn smudge_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    scratch.sync_attributes(attrs)?;
    if !batch_smudge_path_is_safe(path) {
        return smudge_single_with_attributes(git, scratch, path, blob);
    }
    if scratch.batch_smudge.is_none() {
        let leading = scratch.common_args()?;
        let reader = FilteredCatFile::start(git, &scratch.work_tree(), &scratch.index(), &leading)?;
        scratch.batch_smudge = Some(reader);
    }
    let result = match scratch.batch_smudge.as_mut() {
        Some(reader) => reader.read(blob, path),
        None => unreachable!(),
    };
    if result.is_err() {
        // Never reuse a batch child after a stream or filter error.
        scratch.batch_smudge = None;
    }
    result
}

fn smudge_single_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    let mut args = scratch.common_args()?;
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
    use crate::ops::test_support::{fixture, TestDir};

    fn attrs(text: Text) -> PathAttrs {
        PathAttrs {
            text,
            eol: None,
            crlf: None,
            filter: None,
            ident: false,
            encoding: None,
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
        filtered.filter = Some(b"example".to_vec());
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
            (Some(b"example".to_vec()), false, None),
            (None, true, None),
            (None, false, Some(b"UTF-16".to_vec())),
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

    #[test]
    fn filter_settings_emit_nothing_without_configured_filters() {
        let f = fixture();
        let cfg = config(AutoCrlf::False, Eol::Lf);
        let mut scratch = AttributeScratch::new(&f.repo, &cfg);
        assert!(scratch.filter_settings().unwrap().is_empty());

        let mut cfg_with_filter = config(AutoCrlf::False, Eol::Lf);
        cfg_with_filter
            .filters
            .insert(b"filter.custom.clean".to_vec(), b"cat".to_vec());
        let mut scratch_with_filter = AttributeScratch::new(&f.repo, &cfg_with_filter);
        let settings = scratch_with_filter.filter_settings().unwrap();
        assert_eq!(settings.len(), 2);
        assert_eq!(settings[0], OsStr::new("-c"));
        let setting_text = settings[1].to_string_lossy();
        assert!(setting_text.starts_with("filter.custom.clean="));
        assert!(setting_text.contains(WORK_TREE_ENV));
    }

    #[cfg(unix)]
    #[test]
    fn batch_smudge_handles_ident_encoding_empty_fallback_and_error_recovery() {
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
        git_output(&["config", "filter.empty.smudge", "true"]);
        git_output(&["config", "filter.reqfail.smudge", "exit 1"]);
        git_output(&["config", "filter.reqfail.required", "true"]);

        let hash_raw = |bytes: &[u8]| -> (GitId, String) {
            let tmp = root.join(".tmp-blob");
            fs::write(&tmp, bytes).unwrap();
            let hex = String::from_utf8(git_output(&["hash-object", "-w", ".tmp-blob"]))
                .unwrap()
                .trim()
                .to_owned();
            fs::remove_file(&tmp).unwrap();
            let id = GitId::new(ObjectFormat::Sha1, &hex::decode(&hex).unwrap()).unwrap();
            (id, hex)
        };

        let (id_ident, hex_ident) = hash_raw(b"$Id$\n");
        let (id_no_nl, hex_no_nl) = hash_raw(b"$Id$");
        let (id_utf16, _) = hash_raw(b"hello\n");
        let (id_empty, _) = hash_raw(b"discarded\n");
        let (id_fail, _) = hash_raw(b"fail\n");

        let git = Git::find(&root).unwrap();
        let cfg = crate::git::config::read(&git, repo).unwrap();
        let rules = b"*.i ident\n*.u working-tree-encoding=UTF-16LE\n*.e filter=empty\n*.bad filter=reqfail\n\" leading.i\" ident\n\"line\\nbreak.i\" ident\n";
        let root_tree = stored_tree(repo, vec![file_entry(repo, b".gitattributes", rules)]);
        let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
        let mut scratch = AttributeScratch::new(repo, &cfg);

        // Multiple reads through the same FilteredCatFile batch process.
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b"sub dir/a.i", &id_ident).unwrap(),
            format!("$Id: {hex_ident} $\n").into_bytes()
        );
        assert!(scratch.batch_smudge.is_some());
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b"no_nl.i", &id_no_nl).unwrap(),
            format!("$Id: {hex_no_nl} $").into_bytes()
        );
        let expected_utf16: Vec<u8> = "hello\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b"text.u", &id_utf16).unwrap(),
            expected_utf16
        );
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b"zero.e", &id_empty).unwrap(),
            b""
        );

        // Fallback paths (newline and leading space) use single-file smudge cleanly.
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b"line\nbreak.i", &id_ident)
                .unwrap(),
            format!("$Id: {hex_ident} $\n").into_bytes()
        );
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b" leading.i", &id_ident).unwrap(),
            format!("$Id: {hex_ident} $\n").into_bytes()
        );

        // Required filter failure drops the broken batch child, and a subsequent valid read recovers.
        assert!(smudge_with_attributes(&git, &mut scratch, &attrs, b"boom.bad", &id_fail).is_err());
        assert!(scratch.batch_smudge.is_none());
        assert_eq!(
            smudge_with_attributes(&git, &mut scratch, &attrs, b"after.i", &id_ident).unwrap(),
            format!("$Id: {hex_ident} $\n").into_bytes()
        );
        assert!(scratch.batch_smudge.is_some());
    }
}
