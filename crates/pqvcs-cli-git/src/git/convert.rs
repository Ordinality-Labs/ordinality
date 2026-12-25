//! Clean and smudge conversion at the Git boundary.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::{check_entry_name, ChangeId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::attributes::{Attributes, CrlfAttr, PathAttrs, Text};
use super::binary::{Batch, Git, WORK_TREE_ENV};
use super::config::{AutoCrlf, Eol, GitConfig};
use super::MAX_ATTRIBUTES_FILE_BYTES;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::windows_name_problem;
use pqvcs_cli_core::CliError;

mod filter_state;
pub(crate) use self::filter_state::{
    compute_driver_fingerprints, snapshot_for_attrs, FilterReusePolicy, FilterState,
};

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
pub(crate) enum Smudged {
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
#[cfg(test)]
pub(crate) fn is_deterministic_clean_filter(name: &[u8], cfg: &GitConfig) -> bool {
    is_standard_git_lfs_clean_filter(name, cfg)
}

#[cfg(all(test, unix))]
std::thread_local! {
    static CLEAN_WITH_GIT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CLEAN_SCRATCH_WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, unix))]
fn record_clean_with_git_call() {
    CLEAN_WITH_GIT_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(all(test, unix))]
pub(super) fn take_clean_with_git_calls() -> usize {
    CLEAN_WITH_GIT_CALLS.with(|count| count.replace(0))
}

#[cfg(all(test, unix))]
fn record_clean_scratch_write() {
    CLEAN_SCRATCH_WRITES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(all(test, unix))]
pub(super) fn take_clean_scratch_writes() -> usize {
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
pub(crate) fn smudge(attrs: &PathAttrs, cfg: &GitConfig, blob: &[u8]) -> Result<Smudged, CliError> {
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
/// Maximum stdin bytes written per pipelined chunk to `cat-file --batch
/// --filters` (kept well below the 4 KiB Windows / 64 KiB Unix pipe buffer
/// to prevent write-side blocking before draining stdout).
const MAX_PIPELINE_STDIN_BYTES: usize = 2048;
/// Maximum number of requests pipelined in a single flush.
const MAX_PIPELINE_REQUESTS: usize = 32;
/// Hard upper bound on parallel Git filter worker processes.
const MAX_FILTER_WORKERS: usize = 8;
/// Minimum items per worker before sharding across additional processes.
const MIN_ITEMS_PER_CLEAN_WORKER: usize = 16;
const MIN_ITEMS_PER_SMUDGE_WORKER: usize = 24;

static WORKER_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

fn filter_worker_count(item_count: usize, min_per_worker: usize) -> usize {
    let threshold = min_per_worker.saturating_mul(2);
    if item_count < threshold || min_per_worker == 0 {
        return 1;
    }
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let max_workers = cpus.clamp(1, MAX_FILTER_WORKERS);
    let desired = item_count.checked_div(min_per_worker).unwrap_or(1);
    desired.clamp(1, max_workers)
}

/// A batch smudge reader backed by a single `git --no-replace-objects cat-file
/// --batch --filters` process.
///
/// Drop this reader after any stream error or `.gitattributes` change.
#[derive(Debug)]
pub(crate) struct FilteredCatFile {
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

    /// Reads multiple `(blob, path)` items using bounded windowed pipelining.
    pub(crate) fn read_batch(
        &mut self,
        items: &[(&GitId, &[u8])],
    ) -> Result<Vec<Vec<u8>>, CliError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if let &[(blob, path)] = items {
            return Ok(vec![self.read(blob, path)?]);
        }
        let prefix = hex::encode(ChangeId::random()?.0);
        let mut results = Vec::with_capacity(items.len());
        let mut start = 0usize;
        let mut pending: Vec<(String, Vec<u8>)> = Vec::with_capacity(MAX_PIPELINE_REQUESTS);

        while start < items.len() {
            pending.clear();
            let mut stdin_bytes = 0usize;
            let mut end = start;
            while end < items.len() && pending.len() < MAX_PIPELINE_REQUESTS {
                let Some(&(blob, path)) = items.get(end) else {
                    break;
                };
                let hex = hex::encode(blob.bytes());
                let sentinel = format!("ord-batch-sentinel-{prefix}-{end}");
                let req_len = hex
                    .len()
                    .saturating_add(1)
                    .saturating_add(path.len())
                    .saturating_add(1)
                    .saturating_add(sentinel.len())
                    .saturating_add(1);
                if !pending.is_empty()
                    && stdin_bytes.saturating_add(req_len) > MAX_PIPELINE_STDIN_BYTES
                {
                    break;
                }
                self.batch
                    .write_all(hex.as_bytes())
                    .and_then(|()| self.batch.write_all(b" "))
                    .and_then(|()| self.batch.write_all(path))
                    .and_then(|()| self.batch.write_all(b"\n"))
                    .and_then(|()| self.batch.write_all(sentinel.as_bytes()))
                    .and_then(|()| self.batch.write_all(b"\n"))
                    .map_err(|_| CliError::GitData("could not send filtered cat-file request"))?;
                let marker = format!("\n{sentinel} missing\n").into_bytes();
                pending.push((hex, marker));
                stdin_bytes = stdin_bytes.saturating_add(req_len);
                end = end.saturating_add(1);
            }
            self.batch
                .flush()
                .map_err(|_| CliError::GitData("could not send filtered cat-file request"))?;

            for (hex, marker) in &pending {
                let header = read_filtered_header(&mut self.batch)?;
                parse_filtered_header(&header, hex.as_bytes())?;
                let body = read_until_marker(&mut self.batch, marker)?;
                results.push(body);
            }
            start = end;
        }

        Ok(results)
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
    let searcher = MarkerSearcher::new(marker);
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
        if let Some(rel_pos) = out.get(search_start..).and_then(|tail| searcher.find(tail)) {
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

/// Boyer-Moore-Horspool substring searcher with a precomputed bad-character
/// shift table, avoiding O(N*M) sliding-window comparisons for long sentinels.
struct MarkerSearcher<'a> {
    needle: &'a [u8],
    shift: [usize; 256],
}

impl<'a> MarkerSearcher<'a> {
    fn new(needle: &'a [u8]) -> Self {
        let len = needle.len();
        let mut shift = [len; 256];
        if let Some(prefix) = len.checked_sub(1).and_then(|last| needle.get(..last)) {
            let last = prefix.len();
            for (i, &byte) in prefix.iter().enumerate() {
                if let Some(slot) = shift.get_mut(usize::from(byte)) {
                    *slot = last.saturating_sub(i);
                }
            }
        }
        Self { needle, shift }
    }

    fn find(&self, haystack: &[u8]) -> Option<usize> {
        let m = self.needle.len();
        if m == 0 {
            return Some(0);
        }
        let last = m.checked_sub(1)?;
        let last_byte = *self.needle.get(last)?;
        let prefix = self.needle.get(..last)?;
        let limit = haystack.len().checked_sub(m)?;
        let mut i = 0usize;
        while i <= limit {
            let tail_pos = i.saturating_add(last);
            let tail = *haystack.get(tail_pos)?;
            if tail == last_byte && haystack.get(i..tail_pos) == Some(prefix) {
                return Some(i);
            }
            let step = self
                .shift
                .get(usize::from(tail))
                .copied()
                .unwrap_or(1)
                .max(1);
            i = i.saturating_add(step);
        }
        None
    }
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
pub(crate) struct AttributeScratch {
    dir: PathBuf,
    attributes_file: Option<PathBuf>,
    filter_commands: BTreeMap<Vec<u8>, Vec<u8>>,
    filters: Option<Vec<OsString>>,
    written: BTreeMap<Vec<u8>, Vec<u8>>,
    created: bool,
    batch_smudge: Option<FilteredCatFile>,
    batch_smudge_direct: bool,
    batch_smudge_tree_files: Vec<(Vec<u8>, Vec<u8>)>,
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
            batch_smudge_direct: false,
            batch_smudge_tree_files: Vec::new(),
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

/// Whether a file path's final segment names `.gitattributes` under ASCII
/// case folding (at root or any nested directory).
fn is_gitattributes_path(path: &[u8]) -> bool {
    path.rsplit(|&byte| byte == b'/')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(b".gitattributes"))
}

/// Whether a file path is safe to stage under the scratch work tree and pass
/// line-delimited to `git hash-object -w --stdin-paths`.
fn stage_path_is_safe(path: &[u8]) -> bool {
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
pub(crate) fn clean_with_git(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    path: &[u8],
    bytes: &[u8],
) -> Result<GitId, CliError> {
    #[cfg(all(test, unix))]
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

/// Checks whether the real working tree's `.gitattributes` files match `attrs`
/// for every directory in `attrs.tree_files()` and every ancestor directory of
/// `paths` (including root `""`). When true, Git filter commands can run
/// directly in `work_tree` without a scratch tree or `FILTER_PREFIX` wrapper.
fn work_tree_matches_attributes<'a>(
    work_tree: &Path,
    attrs: &Attributes,
    paths: impl IntoIterator<Item = &'a [u8]>,
) -> bool {
    let mut expected: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
    for (dir, contents) in attrs.tree_files() {
        if !attribute_dir_is_safe(dir) {
            return false;
        }
        let Ok(rel) = os_path(dir) else {
            return false;
        };
        let file_path = if dir.is_empty() {
            work_tree.join(".gitattributes")
        } else {
            work_tree.join(rel).join(".gitattributes")
        };
        match read_bounded(&file_path, MAX_ATTRIBUTES_FILE_BYTES) {
            Ok(BoundedFile::Bytes(actual)) if actual.as_slice() == contents.as_slice() => {
                expected.insert(dir.as_slice(), contents.as_slice());
            }
            _ => return false,
        }
    }

    let mut checked_dirs: HashSet<&[u8]> = HashSet::new();
    let check_absent = |dir: &[u8]| -> bool {
        if expected.contains_key(dir) {
            return true;
        }
        if !attribute_dir_is_safe(dir) {
            return false;
        }
        let Ok(rel) = os_path(dir) else {
            return false;
        };
        let file_path = if dir.is_empty() {
            work_tree.join(".gitattributes")
        } else {
            work_tree.join(rel).join(".gitattributes")
        };
        matches!(fs::symlink_metadata(&file_path), Err(err) if err.kind() == ErrorKind::NotFound)
    };

    if !check_absent(b"") {
        return false;
    }
    checked_dirs.insert(b"");

    for path in paths {
        for (offset, &byte) in path.iter().enumerate() {
            if byte == b'/' {
                if let Some(dir) = path.get(..offset) {
                    if checked_dirs.insert(dir) && !check_absent(dir) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Checks whether `work_tree/<path>` is a regular file whose bytes equal `bytes`.
fn work_tree_file_matches_bytes(work_tree: &Path, path: &[u8], bytes: &[u8]) -> bool {
    let Ok(rel) = os_path(path) else {
        return false;
    };
    let target = work_tree.join(rel);
    let Ok(meta) = fs::symlink_metadata(&target) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() != bytes.len() as u64 {
        return false;
    }
    fs::read(&target).is_ok_and(|actual| actual.as_slice() == bytes)
}

/// Isolated per-worker scratch directory under `.ord/git/attributes/w<id>-<seq>/`,
/// removed unconditionally on drop (success, error, or panic).
struct WorkerScratchDir {
    dir: PathBuf,
}

impl WorkerScratchDir {
    fn create(base_dir: &Path, worker_id: usize, attrs: &Attributes) -> Result<Self, CliError> {
        let seq = WORKER_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base_dir.join(format!("w{worker_id}-{seq}"));
        let guard = Self { dir };
        let work_tree = guard.work_tree();
        fs::create_dir_all(&work_tree)
            .map_err(|source| CliError::io(work_tree.as_path(), source))?;
        for (attr_dir, contents) in attrs.tree_files() {
            if !attribute_dir_is_safe(attr_dir) {
                continue;
            }
            let target = work_tree.join(os_path(attr_dir)?);
            fs::create_dir_all(&target).map_err(|source| CliError::io(target.as_path(), source))?;
            let file = target.join(".gitattributes");
            fs::write(&file, contents).map_err(|source| CliError::io(file.as_path(), source))?;
        }
        Ok(guard)
    }

    fn work_tree(&self) -> PathBuf {
        self.dir.join("tree")
    }

    fn index(&self) -> PathBuf {
        self.dir.join("index")
    }
}

impl Drop for WorkerScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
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

fn run_hash_object_stdin_paths(
    git: &Git,
    work_tree: &Path,
    index: &Path,
    leading_args: &[OsString],
    format: ObjectFormat,
    stdin_paths: &[u8],
    expected_count: usize,
) -> Result<Vec<GitId>, CliError> {
    let mut args: Vec<OsString> = leading_args.to_vec();
    args.extend(["hash-object", "-w", "--stdin-paths"].map(OsString::from));
    let args_ref: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let output = git.run_in(work_tree, index, &args_ref, stdin_paths)?;
    let lines: Vec<&[u8]> = output
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() != expected_count {
        return Err(CliError::GitData(
            "hash-object returned unexpected number of object IDs",
        ));
    }
    lines
        .into_iter()
        .map(|line| parse_hash_object_id(format, line))
        .collect()
}

/// Batches multiple [`Cleaned::AskGit`] conversions for one commit through
/// bounded parallel `git hash-object -w --stdin-paths` workers. When the
/// target tree's `.gitattributes` and file contents match the real working
/// tree, workers run directly in the working tree without scratch staging or
/// shell wrappers; otherwise each worker uses an isolated scratch tree under
/// `.ord/git/attributes/`. Paths that are unsafe for the host filesystem, name
/// `.gitattributes` (case-insensitively), or cannot be staged cleanly fall
/// back to per-file [`clean_with_git`].
pub(crate) fn clean_batch_with_git(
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

    let mut results: Vec<Option<GitId>> = vec![None; items.len()];
    let mut safe_indices = Vec::new();
    let mut fallback_indices = Vec::new();
    for (index, &(path, _)) in items.iter().enumerate() {
        if stage_path_is_safe(path) && os_path(path).is_ok() {
            safe_indices.push(index);
        } else {
            fallback_indices.push(index);
        }
    }

    let direct_clean = !safe_indices.is_empty()
        && work_tree_matches_attributes(
            git.work_tree(),
            attrs,
            safe_indices
                .iter()
                .filter_map(|&idx| items.get(idx).map(|&(p, _)| p)),
        )
        && safe_indices.iter().all(|&idx| {
            items
                .get(idx)
                .is_some_and(|&(p, b)| work_tree_file_matches_bytes(git.work_tree(), p, b))
        });

    if !safe_indices.is_empty() {
        let worker_count = filter_worker_count(safe_indices.len(), MIN_ITEMS_PER_CLEAN_WORKER);
        if direct_clean {
            let empty_index = scratch.index();
            let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
            if worker_count == 1 {
                let mut stdin_paths = Vec::new();
                for &idx in &safe_indices {
                    let &(path, _) = items
                        .get(idx)
                        .ok_or(CliError::GitData("missing clean item"))?;
                    stdin_paths.extend_from_slice(path);
                    stdin_paths.push(b'\n');
                }
                #[cfg(all(test, unix))]
                record_clean_with_git_call();
                let ids = run_hash_object_stdin_paths(
                    git,
                    git.work_tree(),
                    &empty_index,
                    &[],
                    format,
                    &stdin_paths,
                    safe_indices.len(),
                )?;
                for (idx, id) in safe_indices.into_iter().zip(ids) {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                    *slot = Some(id);
                }
            } else {
                let chunk_size = safe_indices.len().div_ceil(worker_count).max(1);
                let chunks: Vec<&[usize]> = safe_indices.chunks(chunk_size).collect();
                let worker_results: Vec<Result<Vec<(usize, GitId)>, CliError>> =
                    std::thread::scope(|scope| {
                        let handles: Vec<_> = chunks
                            .into_iter()
                            .map(|chunk| {
                                let empty_index = &empty_index;
                                let env_snapshot = &env_snapshot;
                                scope.spawn(move || {
                                    env_snapshot.apply_scoped(|| {
                                        let mut stdin_paths = Vec::new();
                                        for &idx in chunk {
                                            let &(path, _) = items
                                                .get(idx)
                                                .ok_or(CliError::GitData("missing clean item"))?;
                                            stdin_paths.extend_from_slice(path);
                                            stdin_paths.push(b'\n');
                                        }
                                        let ids = run_hash_object_stdin_paths(
                                            git,
                                            git.work_tree(),
                                            empty_index,
                                            &[],
                                            format,
                                            &stdin_paths,
                                            chunk.len(),
                                        )?;
                                        Ok(chunk.iter().copied().zip(ids).collect())
                                    })
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| {
                                h.join().unwrap_or(Err(CliError::GitData(
                                    "clean worker thread panicked",
                                )))
                            })
                            .collect()
                    });
                for worker_out in worker_results {
                    let pairs = worker_out?;
                    #[cfg(all(test, unix))]
                    record_clean_with_git_call();
                    for (idx, id) in pairs {
                        let slot = results
                            .get_mut(idx)
                            .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                        *slot = Some(id);
                    }
                }
            }
        } else if worker_count == 1 {
            scratch.sync_attributes(attrs)?;
            let work_tree = scratch.work_tree();
            let mut staged_indices = Vec::new();
            let mut stdin_paths = Vec::new();
            let mut cleanup = StagedCleanup {
                root: work_tree.clone(),
                files: Vec::new(),
            };

            for idx in safe_indices {
                let &(path, bytes) = items
                    .get(idx)
                    .ok_or(CliError::GitData("missing clean item"))?;
                let Ok(rel) = os_path(path) else {
                    fallback_indices.push(idx);
                    continue;
                };
                let target = work_tree.join(rel);
                if let Some(parent) = target.parent() {
                    if let Err(source) = fs::create_dir_all(parent) {
                        return Err(CliError::io(parent, source));
                    }
                }
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                {
                    Ok(mut file) => {
                        cleanup.files.push(target.clone());
                        #[cfg(all(test, unix))]
                        record_clean_scratch_write();
                        file.write_all(bytes)
                            .map_err(|source| CliError::io(target.as_path(), source))?;
                        staged_indices.push(idx);
                        stdin_paths.extend_from_slice(path);
                        stdin_paths.push(b'\n');
                    }
                    Err(source) if source.kind() == ErrorKind::AlreadyExists => {
                        fallback_indices.push(idx);
                    }
                    Err(source) => return Err(CliError::io(target.as_path(), source)),
                }
            }

            if !staged_indices.is_empty() {
                #[cfg(all(test, unix))]
                record_clean_with_git_call();
                let common = scratch.common_args()?;
                let ids = run_hash_object_stdin_paths(
                    git,
                    &work_tree,
                    &scratch.index(),
                    &common,
                    format,
                    &stdin_paths,
                    staged_indices.len(),
                )?;
                for (idx, id) in staged_indices.into_iter().zip(ids) {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                    *slot = Some(id);
                }
            }
            drop(cleanup);
        } else {
            let common = scratch.common_args()?;
            let base_dir = scratch.dir.clone();
            let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
            let chunk_size = safe_indices.len().div_ceil(worker_count).max(1);
            let chunks: Vec<&[usize]> = safe_indices.chunks(chunk_size).collect();
            type CleanWorkerOutput = (Vec<(usize, GitId)>, Vec<usize>, usize);
            let worker_results: Vec<Result<CleanWorkerOutput, CliError>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = chunks
                        .into_iter()
                        .enumerate()
                        .map(|(worker_id, chunk)| {
                            let common = &common;
                            let base_dir = &base_dir;
                            let env_snapshot = &env_snapshot;
                            scope.spawn(move || {
                                env_snapshot.apply_scoped(|| {
                                    let worker_scratch =
                                        WorkerScratchDir::create(base_dir, worker_id, attrs)?;
                                    let work_tree = worker_scratch.work_tree();
                                    let mut staged_indices = Vec::new();
                                    let mut local_fallbacks = Vec::new();
                                    let mut stdin_paths = Vec::new();
                                    let mut scratch_writes = 0usize;

                                    for &idx in chunk {
                                        let &(path, bytes) = items
                                            .get(idx)
                                            .ok_or(CliError::GitData("missing clean item"))?;
                                        let Ok(rel) = os_path(path) else {
                                            local_fallbacks.push(idx);
                                            continue;
                                        };
                                        let target = work_tree.join(rel);
                                        if let Some(parent) = target.parent() {
                                            fs::create_dir_all(parent)
                                                .map_err(|source| CliError::io(parent, source))?;
                                        }
                                        match OpenOptions::new()
                                            .write(true)
                                            .create_new(true)
                                            .open(&target)
                                        {
                                            Ok(mut file) => {
                                                scratch_writes = scratch_writes.saturating_add(1);
                                                file.write_all(bytes).map_err(|source| {
                                                    CliError::io(target.as_path(), source)
                                                })?;
                                                staged_indices.push(idx);
                                                stdin_paths.extend_from_slice(path);
                                                stdin_paths.push(b'\n');
                                            }
                                            Err(source)
                                                if source.kind() == ErrorKind::AlreadyExists =>
                                            {
                                                local_fallbacks.push(idx);
                                            }
                                            Err(source) => {
                                                return Err(CliError::io(target.as_path(), source))
                                            }
                                        }
                                    }

                                    let pairs = if !staged_indices.is_empty() {
                                        let ids = run_hash_object_stdin_paths(
                                            git,
                                            &work_tree,
                                            &worker_scratch.index(),
                                            common,
                                            format,
                                            &stdin_paths,
                                            staged_indices.len(),
                                        )?;
                                        staged_indices.into_iter().zip(ids).collect()
                                    } else {
                                        Vec::new()
                                    };
                                    drop(worker_scratch);
                                    Ok((pairs, local_fallbacks, scratch_writes))
                                })
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join()
                                .unwrap_or(Err(CliError::GitData("clean worker thread panicked")))
                        })
                        .collect()
                });

            for worker_out in worker_results {
                let (pairs, local_fallbacks, _scratch_writes) = worker_out?;
                #[cfg(all(test, unix))]
                {
                    if !pairs.is_empty() {
                        record_clean_with_git_call();
                    }
                    for _ in 0.._scratch_writes {
                        record_clean_scratch_write();
                    }
                }
                for (idx, id) in pairs {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                    *slot = Some(id);
                }
                fallback_indices.extend(local_fallbacks);
            }
        }
    }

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
/// line-delimited batch framing, bypassing the scratch work tree and shell
/// wrapper when `attrs` matches the real working tree.
pub(crate) fn smudge_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    let direct = work_tree_matches_attributes(git.work_tree(), attrs, std::iter::once(path));
    if !batch_smudge_path_is_safe(path) {
        return smudge_single_with_attributes(git, scratch, attrs, direct, path, blob);
    }
    ensure_batch_smudge_reader(git, scratch, attrs, direct)?;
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

/// Batches multiple [`Smudged::AskGit`] conversions for one commit across
/// bounded parallel pipelined [`FilteredCatFile`] workers.
pub(crate) fn smudge_batch_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    items: &[(&[u8], &GitId)],
) -> Result<Vec<Vec<u8>>, CliError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if let &[(path, blob)] = items {
        return Ok(vec![smudge_with_attributes(
            git, scratch, attrs, path, blob,
        )?]);
    }

    let mut results: Vec<Option<Vec<u8>>> = vec![None; items.len()];
    let mut batch_indices = Vec::new();
    let mut fallback_indices = Vec::new();
    for (index, &(path, _)) in items.iter().enumerate() {
        if batch_smudge_path_is_safe(path) {
            batch_indices.push(index);
        } else {
            fallback_indices.push(index);
        }
    }

    let direct =
        work_tree_matches_attributes(git.work_tree(), attrs, items.iter().map(|&(path, _)| path));

    if !batch_indices.is_empty() {
        let worker_count = filter_worker_count(batch_indices.len(), MIN_ITEMS_PER_SMUDGE_WORKER);
        if worker_count == 1 {
            ensure_batch_smudge_reader(git, scratch, attrs, direct)?;
            let batch_reqs: Vec<(&GitId, &[u8])> = batch_indices
                .iter()
                .filter_map(|&idx| items.get(idx).map(|&(path, blob)| (blob, path)))
                .collect();
            let result = match scratch.batch_smudge.as_mut() {
                Some(reader) => reader.read_batch(&batch_reqs),
                None => unreachable!(),
            };
            match result {
                Ok(bodies) => {
                    for (idx, body) in batch_indices.into_iter().zip(bodies) {
                        let slot = results
                            .get_mut(idx)
                            .ok_or(CliError::GitData("missing smudged blob slot"))?;
                        *slot = Some(body);
                    }
                }
                Err(err) => {
                    scratch.batch_smudge = None;
                    return Err(err);
                }
            }
        } else {
            scratch.batch_smudge = None;
            let empty_index = scratch.index();
            let common = if direct {
                Vec::new()
            } else {
                scratch.common_args()?
            };
            let base_dir = scratch.dir.clone();
            let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
            let chunk_size = batch_indices.len().div_ceil(worker_count).max(1);
            let chunks: Vec<&[usize]> = batch_indices.chunks(chunk_size).collect();
            type SmudgeWorkerResult = Result<Vec<(usize, Vec<u8>)>, CliError>;
            let worker_results: Vec<SmudgeWorkerResult> = std::thread::scope(|scope| {
                let handles: Vec<_> = chunks
                    .into_iter()
                    .enumerate()
                    .map(|(worker_id, chunk)| {
                        let empty_index = &empty_index;
                        let common = &common;
                        let base_dir = &base_dir;
                        let env_snapshot = &env_snapshot;
                        scope.spawn(move || {
                            env_snapshot.apply_scoped(|| {
                                let reqs: Vec<(&GitId, &[u8])> = chunk
                                    .iter()
                                    .filter_map(|&idx| {
                                        items.get(idx).map(|&(path, blob)| (blob, path))
                                    })
                                    .collect();
                                let bodies = if direct {
                                    let mut reader = FilteredCatFile::start(
                                        git,
                                        git.work_tree(),
                                        empty_index,
                                        &[],
                                    )?;
                                    reader.read_batch(&reqs)?
                                } else {
                                    let worker_scratch =
                                        WorkerScratchDir::create(base_dir, worker_id, attrs)?;
                                    let mut reader = FilteredCatFile::start(
                                        git,
                                        &worker_scratch.work_tree(),
                                        &worker_scratch.index(),
                                        common,
                                    )?;
                                    let bodies = reader.read_batch(&reqs)?;
                                    drop(reader);
                                    drop(worker_scratch);
                                    bodies
                                };
                                Ok(chunk.iter().copied().zip(bodies).collect())
                            })
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or(Err(CliError::GitData("smudge worker thread panicked")))
                    })
                    .collect()
            });

            for worker_out in worker_results {
                let pairs = worker_out?;
                for (idx, body) in pairs {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing smudged blob slot"))?;
                    *slot = Some(body);
                }
            }
        }
    }

    for idx in fallback_indices {
        let &(path, blob) = items
            .get(idx)
            .ok_or(CliError::GitData("missing smudge fallback item"))?;
        let slot = results
            .get_mut(idx)
            .ok_or(CliError::GitData("missing smudged blob slot"))?;
        *slot = Some(smudge_single_with_attributes(
            git, scratch, attrs, direct, path, blob,
        )?);
    }

    results
        .into_iter()
        .map(|body| body.ok_or(CliError::GitData("missing smudged blob")))
        .collect()
}

fn ensure_batch_smudge_reader(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    direct: bool,
) -> Result<(), CliError> {
    if direct {
        if scratch.batch_smudge.is_some()
            && (!scratch.batch_smudge_direct
                || scratch.batch_smudge_tree_files.as_slice() != attrs.tree_files())
        {
            scratch.batch_smudge = None;
        }
        if scratch.batch_smudge.is_none() {
            let reader = FilteredCatFile::start(git, git.work_tree(), &scratch.index(), &[])?;
            scratch.batch_smudge = Some(reader);
            scratch.batch_smudge_direct = true;
            scratch.batch_smudge_tree_files = attrs.tree_files().to_vec();
        }
    } else {
        if scratch.batch_smudge_direct {
            scratch.batch_smudge = None;
            scratch.batch_smudge_direct = false;
        }
        scratch.sync_attributes(attrs)?;
        if scratch.batch_smudge.is_none() {
            let leading = scratch.common_args()?;
            let reader =
                FilteredCatFile::start(git, &scratch.work_tree(), &scratch.index(), &leading)?;
            scratch.batch_smudge = Some(reader);
            scratch.batch_smudge_direct = false;
            scratch.batch_smudge_tree_files = attrs.tree_files().to_vec();
        }
    }
    Ok(())
}

fn smudge_single_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    direct: bool,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    if direct {
        let args = [
            OsString::from("--no-replace-objects"),
            OsString::from("cat-file"),
            OsString::from("--filters"),
            path_arg(os_path(path)?),
            OsString::from(hex::encode(blob.bytes())),
        ];
        let args_ref: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        return git.run_in(git.work_tree(), &scratch.index(), &args_ref, &[]);
    }
    scratch.sync_attributes(attrs)?;
    let mut args = scratch.common_args()?;
    args.extend(["--no-replace-objects", "cat-file", "--filters"].map(OsString::from));
    args.push(path_arg(os_path(path)?));
    args.push(OsString::from(hex::encode(blob.bytes())));
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    git.run_in(&scratch.work_tree(), &scratch.index(), &args, &[])
}

#[cfg(test)]
mod tests;
