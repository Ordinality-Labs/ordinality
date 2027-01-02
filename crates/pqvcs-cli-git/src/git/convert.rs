//! Clean and smudge conversion at the Git boundary.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::check_entry_name;

use super::attributes::{Attributes, CrlfAttr, PathAttrs, Text};
use super::binary::{Git, WORK_TREE_ENV};
use super::config::{AutoCrlf, Eol, GitConfig};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::windows_name_problem;
use pqvcs_cli_core::CliError;

mod cat_file;
mod filter_state;
mod smudge_workers;
mod workers;

#[doc(hidden)]
pub use self::cat_file::{FilteredCatFile, MarkerSearcher};
#[doc(hidden)]
pub use self::filter_state::{
    compute_driver_fingerprints, snapshot_for_attrs, FilterReusePolicy, FilterState,
};
#[doc(hidden)]
pub use self::smudge_workers::{
    smudge_batch_with_attributes, smudge_batch_with_attributes_with_budget, smudge_with_attributes,
};
use self::workers::parse_hash_object_id;
#[doc(hidden)]
pub use self::workers::{
    clean_batch_with_git, clean_batch_with_git_with_budget, filter_worker_count_with_budget,
    work_tree_matches_attributes,
};
pub(crate) use self::workers::{
    clean_batch_with_git_verified, filter_worker_count, MIN_ITEMS_PER_CLEAN_WORKER,
};

/// The result of deciding how to convert working-tree bytes to a Git blob.
#[derive(Debug)]
pub enum Cleaned<'a> {
    /// The bytes to store as a blob.
    Bytes(Cow<'a, [u8]>),
    /// Git must perform the conversion.
    AskGit,
}

/// The result of deciding how to convert a Git blob to working-tree bytes.
#[derive(Debug)]
#[doc(hidden)]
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
pub(crate) fn asks_git(attrs: &PathAttrs) -> bool {
    attrs.filter.is_some() || attrs.ident || attrs.encoding.is_some()
}

/// Whether `attrs` and `cfg` pass file bytes through unmodified without
/// consulting Git or the parent blob.
pub(crate) fn is_passthrough_binary(attrs: &PathAttrs, cfg: &GitConfig) -> bool {
    !asks_git(attrs) && matches!(action(attrs, cfg).0, Treatment::Binary)
}

fn is_git_lfs_clean_command(cmd: &[u8]) -> bool {
    let tokens: Vec<&[u8]> = cmd
        .split(|b| b.is_ascii_whitespace())
        .filter(|tok| !tok.is_empty())
        .collect();
    matches!(
        tokens.as_slice(),
        [b"git-lfs", b"clean", b"--", b"%f"]
            | [b"git-lfs", b"clean", b"%f"]
            | [b"git", b"lfs", b"clean", b"--", b"%f"]
            | [b"git", b"lfs", b"clean", b"%f"]
    )
}

fn is_git_lfs_process_command(cmd: &[u8]) -> bool {
    let tokens: Vec<&[u8]> = cmd
        .split(|b| b.is_ascii_whitespace())
        .filter(|tok| !tok.is_empty())
        .collect();
    matches!(
        tokens.as_slice(),
        [b"git-lfs", b"filter-process"] | [b"git", b"lfs", b"filter-process"]
    )
}

/// Reports whether the named Git filter is configured as a standard Git LFS
/// clean/process command under `cfg.filters`.
#[doc(hidden)]
pub(crate) fn is_standard_git_lfs_clean_filter(name: &[u8], cfg: &GitConfig) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut clean_key = Vec::with_capacity(
        b"filter."
            .len()
            .saturating_add(name.len())
            .saturating_add(b".clean".len()),
    );
    clean_key.extend_from_slice(b"filter.");
    clean_key.extend_from_slice(name);
    clean_key.extend_from_slice(b".clean");

    let mut process_key = Vec::with_capacity(
        b"filter."
            .len()
            .saturating_add(name.len())
            .saturating_add(b".process".len()),
    );
    process_key.extend_from_slice(b"filter.");
    process_key.extend_from_slice(name);
    process_key.extend_from_slice(b".process");

    let clean = cfg.filters.get(&clean_key);
    let process = cfg.filters.get(&process_key);
    match (process, clean) {
        (Some(proc_cmd), Some(clean_cmd)) => {
            is_git_lfs_process_command(proc_cmd) && is_git_lfs_clean_command(clean_cmd)
        }
        (Some(proc_cmd), None) => is_git_lfs_process_command(proc_cmd),
        (None, Some(clean_cmd)) => is_git_lfs_clean_command(clean_cmd),
        (None, None) => false,
    }
}

/// Reports whether the named Git filter is classified as a deterministic clean
/// filter (standard Git LFS) under `cfg.filters`.
#[doc(hidden)]
pub fn is_deterministic_clean_filter(name: &[u8], cfg: &GitConfig) -> bool {
    is_standard_git_lfs_clean_filter(name, cfg)
}

#[cfg(all(debug_assertions, unix))]
std::thread_local! {
    static CLEAN_WITH_GIT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CLEAN_SCRATCH_WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(debug_assertions, unix))]
fn record_clean_with_git_call() {
    CLEAN_WITH_GIT_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn take_clean_with_git_calls() -> usize {
    CLEAN_WITH_GIT_CALLS.with(|count| count.replace(0))
}

#[cfg(all(debug_assertions, unix))]
fn record_clean_scratch_write() {
    CLEAN_SCRATCH_WRITES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn take_clean_scratch_writes() -> usize {
    CLEAN_SCRATCH_WRITES.with(|count| count.replace(0))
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
pub fn clean<'a>(
    attrs: &PathAttrs,
    cfg: &GitConfig,
    bytes: &'a [u8],
    parent_blob: Option<&[u8]>,
) -> Result<Cleaned<'a>, CliError> {
    if asks_git(attrs) {
        return Ok(Cleaned::AskGit);
    }
    let (treatment, _) = action(attrs, cfg);
    if treatment == Treatment::Binary || !bytes.contains(&b'\r') {
        return Ok(Cleaned::Bytes(Cow::Borrowed(bytes)));
    }
    if treatment == Treatment::Auto {
        let stats = Stats::gather(bytes);
        if !stats.crlf || stats.is_binary() || parent_blob.is_some_and(has_text_crlf) {
            return Ok(Cleaned::Bytes(Cow::Borrowed(bytes)));
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().copied().peekable();
    while let Some(byte) = iter.next() {
        if byte != b'\r' || iter.peek() != Some(&b'\n') {
            out.push(byte);
        }
    }
    Ok(Cleaned::Bytes(Cow::Owned(out)))
}

fn has_text_crlf(blob: &[u8]) -> bool {
    let stats = Stats::gather(blob);
    stats.crlf && !stats.is_binary()
}

/// Converts bytes for the working tree, never doubling existing CRLFs.
#[doc(hidden)]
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

static ATTRIBUTE_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// A scratch work tree holding a Tree's `.gitattributes` files, so that
/// [`clean_with_git`], [`clean_batch_with_git`], and [`smudge_with_attributes`]
/// make Git read that Tree's attributes instead of the checkout's. Git still
/// reads `$GIT_DIR/info/attributes` and `core.attributesFile`; its index is an
/// empty scratch one, so the live index's `.gitattributes` are not read either.
/// Configured clean/smudge filters still run from the real work tree. Each
/// instance uses an isolated `<workspace_dir>/git/attributes/s-<pid>-<seq>/`
/// directory that is created on first use, reused across commits with
/// incremental `.gitattributes` synchronization, and removed on drop.
#[derive(Debug)]
#[doc(hidden)]
pub struct AttributeScratch {
    dir: PathBuf,
    attributes_file: Option<PathBuf>,
    filter_commands: BTreeMap<Vec<u8>, Vec<u8>>,
    filters: Option<Vec<OsString>>,
    written: BTreeMap<Vec<u8>, Vec<u8>>,
    created: bool,
    #[doc(hidden)]
    pub batch_smudge: Option<FilteredCatFile>,
    batch_smudge_direct: bool,
    batch_smudge_tree_files: Vec<(Vec<u8>, Vec<u8>)>,
}

impl AttributeScratch {
    /// An unused scratch context isolated per workspace and instance.
    pub fn new(repo: &Repo, cfg: &GitConfig) -> Self {
        let seq = ATTRIBUTE_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = repo
            .workspace_dir()
            .join("git")
            .join("attributes")
            .join(format!("s-{}-{seq}", std::process::id()));
        Self {
            dir,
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
            batch_smudge_direct: false,
            batch_smudge_tree_files: Vec::new(),
        }
    }

    #[doc(hidden)]
    pub fn work_tree(&self) -> PathBuf {
        self.dir.join("tree")
    }

    fn index(&self) -> PathBuf {
        self.dir.join("index")
    }

    /// `-c` settings that run every configured clean and smudge filter from
    /// the real work tree, with its work tree and index, as Git runs them
    /// without the scratch context (filters may name repository-relative
    /// scripts). Emits nothing when no `filter.*` commands are configured.
    #[doc(hidden)]
    pub fn filter_settings(&mut self) -> Result<&[OsString], CliError> {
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
                    return Err(CliError::io(&self.dir, source));
                }
                _ => {}
            }
            fs::create_dir_all(&work_tree)
                .map_err(|source| CliError::io(work_tree.as_path(), source))?;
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
                Err(source) => return Err(CliError::io(file.as_path(), source)),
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
            fs::create_dir_all(&target).map_err(|source| CliError::io(target.as_path(), source))?;
            let file = target.join(".gitattributes");
            fs::write(&file, contents).map_err(|source| CliError::io(file.as_path(), source))?;
            self.written.insert(dir.to_vec(), contents.to_vec());
            changed = true;
        }
        if changed {
            self.batch_smudge = None;
        }
        Ok(())
    }

    /// Makes the scratch work tree hold the safe `.gitattributes` files of `attrs`.
    #[cfg(all(debug_assertions, windows))]
    #[doc(hidden)]
    pub fn prepare(&mut self, attrs: &Attributes, _path: &[u8]) -> Result<(), CliError> {
        self.sync_attributes(attrs)
    }
}

impl Drop for AttributeScratch {
    fn drop(&mut self) {
        self.batch_smudge = None;
        if fs::remove_dir_all(&self.dir).is_ok()
            && let Some(parent) = self.dir.parent()
        {
            let _ = fs::remove_dir(parent);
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
#[doc(hidden)]
pub fn from_work_tree(file: &Path) -> bool {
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

/// Whether a file path's final segment names `.gitattributes` under ASCII
/// case folding (at root or any nested directory).
fn is_gitattributes_path(path: &[u8]) -> bool {
    path.rsplit(|&byte| byte == b'/')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(b".gitattributes"))
}

/// Whether a file path is safe to stage under the scratch work tree and pass
/// line-delimited to `git hash-object -w --stdin-paths`.
#[doc(hidden)]
pub fn stage_path_is_safe(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.contains(&b'\n')
        && !path.contains(&b'\r')
        && !path.starts_with(b"\"")
        && !is_gitattributes_path(path)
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

/// A `/`-separated Tree path as a path Git and the host accept.
#[doc(hidden)]
pub fn os_path(path: &[u8]) -> Result<&OsStr, CliError> {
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
#[doc(hidden)]
pub fn clean_with_git(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    path: &[u8],
    bytes: &[u8],
) -> Result<GitId, CliError> {
    #[cfg(all(debug_assertions, unix))]
    record_clean_with_git_call();
    if work_tree_matches_attributes(git.work_tree(), attrs, std::iter::once(path)) {
        let args = [
            OsString::from("hash-object"),
            OsString::from("-w"),
            OsString::from("--stdin"),
            path_arg(os_path(path)?),
        ];
        let args_ref: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let output = git.run_in(git.work_tree(), &scratch.index(), &args_ref, bytes)?;
        return parse_hash_object_id(format, &output);
    }
    scratch.sync_attributes(attrs)?;
    let mut args = scratch.common_args()?;
    args.extend(["hash-object", "-w", "--stdin"].map(OsString::from));
    args.push(path_arg(os_path(path)?));
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let output = git.run_in(&scratch.work_tree(), &scratch.index(), &args, bytes)?;
    parse_hash_object_id(format, &output)
}
