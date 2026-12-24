//! Git loose object writes, batch reads and object body formats.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::ObjectStore;

use super::binary::{Batch, Git};
use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

/// A writer of loose Git objects for one object format.
#[derive(Debug)]
pub struct LooseWriter {
    objects_dir: PathBuf,
    format: ObjectFormat,
    /// Object shard directories (and their parents when a shard is new) whose
    /// entries this writer has published or relied on. They are flushed in
    /// one batch by [`flush`](Self::flush), before refs or a crash marker may
    /// depend on the objects.
    pending_dirs: RefCell<BTreeSet<PathBuf>>,
}

impl LooseWriter {
    /// Creates a writer for the Git object directory (usually `.git/objects`).
    pub fn new(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            pending_dirs: RefCell::new(BTreeSet::new()),
        }
    }

    /// Writes an object and returns its ID without replacing an existing object.
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        let hex = hex::encode(id.bytes());
        let (shard, name) = hex
            .split_at_checked(2)
            .ok_or(CliError::GitData("object ID"))?;
        let dir = self.objects_dir.join(shard);
        let target = dir.join(name);
        if target
            .try_exists()
            .map_err(|source| io_error(&target, source))?
        {
            // The bytes were made durable by whoever published this object;
            // what this writer must still confirm before depending on it is
            // the directory entry. That barrier is deferred to `flush`.
            self.pending_dirs.borrow_mut().insert(dir);
            return Ok(id);
        }

        let objects_existed = self.objects_dir.is_dir();
        let shard_existed = dir.is_dir();
        fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
        if !objects_existed {
            if let Some(parent) = self.objects_dir.parent() {
                self.pending_dirs.borrow_mut().insert(parent.to_path_buf());
            }
            self.pending_dirs
                .borrow_mut()
                .insert(self.objects_dir.clone());
        } else if !shard_existed {
            self.pending_dirs
                .borrow_mut()
                .insert(self.objects_dir.clone());
        }
        let (temp, mut file) = create_temp(&dir)?;
        let header = format!("{} {}\0", ty.as_str(), body.len());
        let written = write_stored_zlib(&mut file, header.as_bytes(), body)
            .and_then(|()| file.sync_all())
            .map_err(|source| io_error(&temp, source));
        drop(file);

        let published = written.and_then(|()| match fs::hard_link(&temp, &target) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(source) => Err(io_error(&target, source)),
        });
        // Temporary-file cleanup is best effort: it does not change whether
        // publication happened, and a stale temporary object is not armed.
        let _ = fs::remove_file(&temp);
        published?;
        self.pending_dirs.borrow_mut().insert(dir);
        Ok(id)
    }

    /// Flushes the directory entries of every object this writer published
    /// or relied on since the last successful flush. On error the pending set
    /// is retained, so a retry still performs the complete barrier.
    pub fn flush(&self) -> Result<(), CliError> {
        for dir in self.pending_dirs.borrow().iter() {
            flush_dir(dir)?;
        }
        self.pending_dirs.borrow_mut().clear();
        Ok(())
    }
}

fn io_error(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_temp_file(dir, |suffix| format!("tmp_obj_{suffix}"))
        .map_err(|(path, source)| io_error(&path, source))
}

fn write_stored_zlib(out: &mut impl Write, header: &[u8], body: &[u8]) -> io::Result<()> {
    const ADLER_MODULUS: u32 = 65_521;

    // shortcut: objects are stored uncompressed until Git repacks them; add real deflate if loose objects' size matters before gc.
    out.write_all(&[0x78, 0x01])?;
    let mut blocks = std::iter::once(header)
        .chain(body.chunks(usize::from(u16::MAX)))
        .peekable();
    let mut first = 1u32;
    let mut second = 0u32;
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).map_err(io::Error::other)?;
        let [len_lo, len_hi] = length.to_le_bytes();
        let [nlen_lo, nlen_hi] = (!length).to_le_bytes();
        out.write_all(&[
            u8::from(blocks.peek().is_none()),
            len_lo,
            len_hi,
            nlen_lo,
            nlen_hi,
        ])?;
        out.write_all(block)?;
        for &byte in block {
            first = first
                .wrapping_add(u32::from(byte))
                .wrapping_rem(ADLER_MODULUS);
            second = second.wrapping_add(first).wrapping_rem(ADLER_MODULUS);
        }
    }
    out.write_all(&((second << 16) | first).to_be_bytes())
}

/// Reads the complete stored file (including all manifest chunks) for clean conversion.
pub fn read_blob_source(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, CliError> {
    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    Ok(read_file(store, id)?)
}

const CAT_FILE_HEADER_LIMIT: usize = 128;
const CAT_FILE_OBJECT_LIMIT: u64 = 256 * 1024 * 1024;

#[cfg(test)]
std::thread_local! {
    static CAT_FILE_STARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_BLOB_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_cat_file_start() {
    CAT_FILE_STARTS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of `CatFile` processes started on the current
/// thread.
#[cfg(test)]
pub(in crate::git) fn take_cat_file_starts() -> usize {
    CAT_FILE_STARTS.with(|count| count.replace(0))
}

#[cfg(test)]
fn record_cat_file_read(kind: GitObjectType) {
    match kind {
        GitObjectType::Tree => {
            CAT_FILE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
        }
        GitObjectType::Blob => {
            CAT_FILE_BLOB_READS.with(|count| count.set(count.get().saturating_add(1)));
        }
        _ => {}
    }
}

/// Resets and returns `(tree_reads, blob_reads)` recorded by [`CatFile::read`]
/// on the current thread.
#[cfg(test)]
pub(in crate::git) fn take_cat_file_read_counts() -> (usize, usize) {
    let trees = CAT_FILE_TREE_READS.with(|count| count.replace(0));
    let blobs = CAT_FILE_BLOB_READS.with(|count| count.replace(0));
    (trees, blobs)
}

/// A reader backed by a single Git cat-file batch process.
#[derive(Debug)]
pub struct CatFile {
    batch: Batch,
}

impl CatFile {
    /// Starts one Git child for all reads through this reader.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        #[cfg(test)]
        record_cat_file_start();
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])?;
        Ok(Self { batch })
    }

    pub(crate) fn start_without_replacements(git: &Git) -> Result<Self, CliError> {
        #[cfg(test)]
        record_cat_file_start();
        let batch = git.batch(&[
            OsStr::new("--no-replace-objects"),
            OsStr::new("cat-file"),
            OsStr::new("--batch"),
        ])?;
        Ok(Self { batch })
    }

    /// Reads an object's type and body, or returns `None` if it is missing.
    ///
    /// Drop this reader after an error, since the batch stream may not be aligned.
    pub fn read(&mut self, id: &GitId) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let hex = hex::encode(id.bytes());
        writeln!(self.batch, "{hex}")
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send cat-file request"))?;
        let response = read_cat_file_response(&mut self.batch, hex.as_bytes())?;
        #[cfg(test)]
        if let Some((kind, _)) = &response {
            record_cat_file_read(*kind);
        }
        Ok(response)
    }
}

/// Whether `id` is present as a loose object file, without starting `git cat-file`.
/// Packed objects return `false` here and are checked through Git.
pub(crate) fn loose_object_exists(git: &Git, id: &GitId) -> bool {
    let hex = hex::encode(id.bytes());
    let Some((shard, name)) = hex.split_at_checked(2) else {
        return false;
    };
    fs::metadata(git.git_dir().join("objects").join(shard).join(name)).is_ok()
}

/// An object-existence checker backed by a single Git `cat-file --batch-check` process.
#[derive(Debug)]
pub struct CatFileCheck {
    batch: Batch,
}

impl CatFileCheck {
    /// Starts one Git child for all existence checks through this checker.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch-check")])?;
        Ok(Self { batch })
    }

    /// Returns an object's type if it exists in Git, or `None` if it is missing.
    ///
    /// Drop this checker after an error, since the batch stream may not be aligned.
    pub fn check(&mut self, id: &GitId) -> Result<Option<GitObjectType>, CliError> {
        let hex = hex::encode(id.bytes());
        writeln!(self.batch, "{hex}")
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send cat-file request"))?;
        read_cat_file_check_response(&mut self.batch, hex.as_bytes())
    }
}

fn read_cat_file_header(input: &mut impl BufRead) -> Result<Vec<u8>, CliError> {
    let mut header = Vec::with_capacity(CAT_FILE_HEADER_LIMIT);
    let read = Read::take(&mut *input, CAT_FILE_HEADER_LIMIT as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| CliError::GitData("incomplete cat-file header"))?;
    if header.last() == Some(&b'\n') {
        header.pop();
        return Ok(header);
    }
    if read == CAT_FILE_HEADER_LIMIT {
        return Err(CliError::GitData("cat-file header exceeds size limit"));
    }
    Err(CliError::GitData("incomplete cat-file header"))
}

fn parse_cat_file_header(
    header: &[u8],
    requested_hex: &[u8],
) -> Result<Option<(GitObjectType, u64)>, CliError> {
    let (hex, rest) =
        split_field(header, b' ').ok_or(CliError::GitData("malformed cat-file header"))?;
    if hex != requested_hex {
        return Err(CliError::GitData(
            "cat-file object ID did not match request",
        ));
    }
    if rest == b"missing" {
        return Ok(None);
    }
    let (ty, size) =
        split_field(rest, b' ').ok_or(CliError::GitData("malformed cat-file header"))?;
    let ty = match ty {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => return Err(CliError::GitData("unknown cat-file object type")),
    };
    let size = std::str::from_utf8(size)
        .ok()
        .filter(|size| size.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|size| size.parse::<u64>().ok())
        .ok_or(CliError::GitData(
            "invalid or oversized cat-file object size",
        ))?;
    Ok(Some((ty, size)))
}

fn read_cat_file_check_response(
    input: &mut impl BufRead,
    requested_hex: &[u8],
) -> Result<Option<GitObjectType>, CliError> {
    let header = read_cat_file_header(input)?;
    Ok(parse_cat_file_header(&header, requested_hex)?.map(|(ty, _)| ty))
}

fn read_cat_file_response(
    input: &mut impl BufRead,
    requested_hex: &[u8],
) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
    let header = read_cat_file_header(input)?;
    let Some((ty, size)) = parse_cat_file_header(&header, requested_hex)? else {
        return Ok(None);
    };
    if size > CAT_FILE_OBJECT_LIMIT {
        return Err(CliError::GitData(
            "invalid or oversized cat-file object size",
        ));
    }
    let capacity = usize::try_from(size)
        .map_err(|_| CliError::GitData("invalid or oversized cat-file object size"))?;

    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    let mut body = Vec::with_capacity(capacity);
    let mut contents = Read::take(&mut *input, size);
    contents
        .read_to_end(&mut body)
        .map_err(|_| CliError::GitData("could not read cat-file object body"))?;
    if contents.limit() != 0 {
        return Err(CliError::GitData("truncated cat-file object body"));
    }
    let mut terminator = [0];
    input
        .read_exact(&mut terminator)
        .map_err(|_| CliError::GitData("missing cat-file object terminator"))?;
    if terminator != *b"\n" {
        return Err(CliError::GitData("invalid cat-file object terminator"));
    }
    Ok(Some((ty, body)))
}

/// An entry in a Git tree.
#[derive(Debug, Clone)]
pub struct GitTreeEntry {
    /// The entry's Git mode.
    pub mode: u64,
    /// The entry name as raw bytes.
    pub name: Vec<u8>,
    /// The object named by the entry.
    pub id: GitId,
}

/// Inputs to a newly exported Git commit.
#[derive(Debug)]
pub struct NewCommit {
    /// The root Git tree.
    pub tree: GitId,
    /// Parent commits in Revision parent order.
    pub parents: Vec<GitId>,
    /// The resolved author and committer name (configured or fallback).
    pub name: Vec<u8>,
    /// The resolved author and committer email (configured or fallback).
    pub email: Vec<u8>,
    /// The Change's UTC time in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// The Change_ID to render in the `ord-change` header.
    pub change_id: ChangeId,
    /// The Change description, copied verbatim as the commit message.
    pub message: Vec<u8>,
    /// Optional signer Key_ID to append as an advisory `Ord-Signer` Git trailer.
    pub ord_signer: Option<KeyId>,
    /// Optional agent run ID to append as an advisory `Ord-Agent-Run` Git trailer.
    pub ord_agent_run: Option<Vec<u8>>,
}

impl GitTreeEntry {
    fn sort_name(&self) -> impl Iterator<Item = u8> + '_ {
        let directory = self.mode & 0o170000 == 0o040000;
        self.name.iter().copied().chain(directory.then_some(b'/'))
    }
}

fn valid_tree_name(name: &[u8]) -> bool {
    !name.is_empty() && !name.contains(&b'/') && !name.contains(&0)
}

/// Encodes a tree body in Git tree order without changing the input slice.
pub fn tree_body(entries: &[GitTreeEntry]) -> Result<Vec<u8>, CliError> {
    let format = entries.first().map(|entry| entry.id.format());
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_by(|left, right| left.sort_name().cmp(right.sort_name()));
    let mut body = Vec::new();
    for entry in sorted {
        if !valid_tree_name(&entry.name) {
            return Err(CliError::GitData("tree entry name"));
        }
        if Some(entry.id.format()) != format {
            return Err(CliError::GitData("tree entry object format"));
        }
        if entry.mode > u64::from(u32::MAX) {
            return Err(CliError::GitData("tree entry mode"));
        }
        body.extend_from_slice(format!("{:o} ", entry.mode).as_bytes());
        body.extend_from_slice(&entry.name);
        body.push(0);
        body.extend_from_slice(entry.id.bytes());
    }
    Ok(body)
}

fn split_field(input: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let position = input.iter().position(|&byte| byte == delimiter)?;
    let (field, rest) = input.split_at_checked(position)?;
    Some((field, rest.get(1..)?))
}

/// Parses the tree body without applying Ordinality's mode or name policy.
pub fn parse_tree(format: ObjectFormat, mut body: &[u8]) -> Result<Vec<GitTreeEntry>, CliError> {
    let mut entries = Vec::new();
    while !body.is_empty() {
        let (mode, rest) = split_field(body, b' ').ok_or(CliError::GitData("tree entry mode"))?;
        if !mode.iter().all(|&byte| matches!(byte, b'0'..=b'7')) {
            return Err(CliError::GitData("tree entry mode"));
        }
        let mode = std::str::from_utf8(mode)
            .ok()
            .and_then(|mode| u32::from_str_radix(mode, 8).ok())
            .ok_or(CliError::GitData("tree entry mode"))?;
        let (name, rest) = split_field(rest, 0).ok_or(CliError::GitData("tree entry name"))?;
        if !valid_tree_name(name) {
            return Err(CliError::GitData("tree entry name"));
        }
        let (raw_id, tail) = rest
            .split_at_checked(format.digest_len())
            .ok_or(CliError::GitData("truncated tree entry object ID"))?;
        let id =
            GitId::new(format, raw_id).map_err(|_| CliError::GitData("tree entry object ID"))?;
        entries.push(GitTreeEntry {
            mode: u64::from(mode),
            name: name.to_vec(),
            id,
        });
        body = tail;
    }
    Ok(entries)
}

fn valid_identity_field(field: &[u8]) -> bool {
    !field.is_empty()
        && !field
            .iter()
            .any(|&byte| matches!(byte, 0 | b'\n' | b'\r' | b'<' | b'>'))
}

/// Builds a commit body with a `ord-change` header and the exact message bytes.
pub fn commit_body(commit: &NewCommit) -> Result<Vec<u8>, CliError> {
    if !valid_identity_field(&commit.name) || !valid_identity_field(&commit.email) {
        return Err(CliError::GitData("commit identity"));
    }
    let mut body = format!("tree {}\n", hex::encode(commit.tree.bytes())).into_bytes();
    for parent in &commit.parents {
        if parent.format() != commit.tree.format() {
            return Err(CliError::GitData("commit parent object format"));
        }
        body.extend_from_slice(format!("parent {}\n", hex::encode(parent.bytes())).as_bytes());
    }

    let seconds = Duration::from_millis(commit.time_ms).as_secs();
    let date = format!("> {seconds} +0000\n");
    for role in ["author ", "committer "] {
        body.extend_from_slice(role.as_bytes());
        body.extend_from_slice(&commit.name);
        body.extend_from_slice(b" <");
        body.extend_from_slice(&commit.email);
        body.extend_from_slice(date.as_bytes());
    }
    body.extend_from_slice(format!("ord-change {}\n\n", commit.change_id.render()).as_bytes());
    append_message_with_trailers(
        &mut body,
        &commit.message,
        commit.ord_signer,
        commit.ord_agent_run.as_deref(),
    );
    Ok(body)
}

/// Returns whether `line` (without trailing newline) has the syntax of a Git
/// trailer (`Token: value`, where `Token` is ASCII alphanumeric or `-`).
fn is_git_trailer_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let Some(token) = line.get(..colon) else {
        return false;
    };
    let Some(rest) = line.get(colon.saturating_add(1)..) else {
        return false;
    };
    !token.is_empty()
        && token
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && rest.starts_with(b" ")
}

/// Appends `message` to `body`, adding advisory `Ord-Signer` and
/// `Ord-Agent-Run` Git trailers when present using standard Git trailer
/// spacing without duplicating trailers already present in a trailing block.
///
/// When both `ord_signer` and `ord_agent_run` are `None`, `message` is copied
/// byte-for-byte unchanged.
fn append_message_with_trailers(
    body: &mut Vec<u8>,
    message: &[u8],
    ord_signer: Option<KeyId>,
    ord_agent_run: Option<&[u8]>,
) {
    let mut wanted: Vec<Vec<u8>> = Vec::new();
    if let Some(signer) = ord_signer {
        wanted.push(format!("Ord-Signer: {}", hex::encode(signer.as_bytes())).into_bytes());
    }
    if let Some(run) = ord_agent_run {
        wanted.push(format!("Ord-Agent-Run: {}", hex::encode(run)).into_bytes());
    }
    if wanted.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    // Strip trailing LF/CR bytes only to inspect the final paragraph.
    let trimmed_end = message
        .iter()
        .rposition(|&b| b != b'\n' && b != b'\r')
        .map_or(0, |idx| idx.saturating_add(1));
    let trimmed = message.get(..trimmed_end).unwrap_or(&[]);

    if trimmed.is_empty() {
        for trailer in &wanted {
            body.extend_from_slice(trailer);
            body.push(b'\n');
        }
        return;
    }

    // Find the last paragraph (lines after the last blank line).
    let last_para_start = trimmed
        .windows(2)
        .rposition(|w| w == b"\n\n")
        .map_or(0, |pos| pos.saturating_add(2));
    let last_para = trimmed.get(last_para_start..).unwrap_or(trimmed);
    let para_lines: Vec<&[u8]> = last_para
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect();
    let ends_with_trailers =
        !para_lines.is_empty() && para_lines.iter().all(|line| is_git_trailer_line(line));

    let missing: Vec<&[u8]> = if ends_with_trailers {
        wanted
            .iter()
            .map(Vec::as_slice)
            .filter(|trailer| !para_lines.contains(trailer))
            .collect()
    } else {
        wanted.iter().map(Vec::as_slice).collect()
    };

    if missing.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    body.extend_from_slice(trimmed);
    if ends_with_trailers {
        body.push(b'\n');
    } else {
        body.extend_from_slice(b"\n\n");
    }
    for trailer in missing {
        body.extend_from_slice(trailer);
        body.push(b'\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Scratch {
        fn new() -> Self {
            let random = hex::encode(ChangeId::random().unwrap().0);
            let path =
                pqvcs_cli_core::test_tmp::temp_root().join(format!("sor-git-objects-{random}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    struct Scratch(PathBuf);

    #[test]
    fn cat_file_rejects_malformed_and_truncated_output() {
        let id = "1234567890abcdef1234567890abcdef12345678";
        for output in [
            String::new(),
            "x".repeat(CAT_FILE_HEADER_LIMIT),
            format!("{id} missing"),
            format!("{id}\n"),
            format!("{id} missing extra\n"),
            format!("{} missing\n", "0".repeat(id.len())),
            format!("{id} unknown 0\n\n"),
            format!("{id} blob +1\nx\n"),
            format!("{id} blob 1 extra\nx\n"),
            format!("{id} blob 18446744073709551616\n"),
            format!("{id} blob 5\nhi\n"),
            format!("{id} blob 2\nhi"),
            format!("{id} blob 1\nhi\n"),
        ] {
            assert!(
                matches!(
                    read_cat_file_response(&mut output.as_bytes(), id.as_bytes()),
                    Err(CliError::GitData(_))
                ),
                "accepted {output:?}"
            );
        }

        let oversized = format!("{id} blob {}\nbody", CAT_FILE_OBJECT_LIMIT + 1);
        let mut input = oversized.as_bytes();
        assert!(matches!(
            read_cat_file_response(&mut input, id.as_bytes()),
            Err(CliError::GitData(
                "invalid or oversized cat-file object size"
            ))
        ));
        assert_eq!(input, b"body");
    }

    #[test]
    fn cat_file_header_enforces_exact_boundary_limits_and_alignment() {
        let max_body = vec![b'a'; CAT_FILE_HEADER_LIMIT - 1];
        let mut at_limit = max_body.clone();
        at_limit.push(b'\n');
        at_limit.extend_from_slice(b"next");
        let mut input = at_limit.as_slice();
        assert_eq!(read_cat_file_header(&mut input).unwrap(), max_body);
        assert_eq!(input, b"next");

        let exact_limit_no_nl = vec![b'b'; CAT_FILE_HEADER_LIMIT];
        let mut input = exact_limit_no_nl.as_slice();
        assert!(matches!(
            read_cat_file_header(&mut input),
            Err(CliError::GitData("cat-file header exceeds size limit"))
        ));

        let mut over_limit_with_nl = vec![b'c'; CAT_FILE_HEADER_LIMIT];
        over_limit_with_nl.push(b'\n');
        let mut input = over_limit_with_nl.as_slice();
        assert!(matches!(
            read_cat_file_header(&mut input),
            Err(CliError::GitData("cat-file header exceeds size limit"))
        ));

        for truncated in [
            Vec::new(),
            b"truncated".to_vec(),
            vec![b'd'; CAT_FILE_HEADER_LIMIT - 1],
        ] {
            let mut input = truncated.as_slice();
            assert!(
                matches!(
                    read_cat_file_header(&mut input),
                    Err(CliError::GitData("incomplete cat-file header"))
                ),
                "unexpected result for truncated header of len {}",
                truncated.len()
            );
        }
    }

    #[test]
    fn cat_file_does_not_consume_the_next_response() {
        let id = "1234567890abcdef1234567890abcdef12345678";
        let next = format!("{id} missing\n");
        let mut output = format!("{id} tag 3\n").into_bytes();
        output.extend_from_slice(b"\0\n\xff\n");
        output.extend_from_slice(next.as_bytes());
        let mut input = output.as_slice();
        assert_eq!(
            read_cat_file_response(&mut input, id.as_bytes()).unwrap(),
            Some((GitObjectType::Tag, b"\0\n\xff".to_vec()))
        );
        assert_eq!(input, next.as_bytes());
        assert_eq!(
            read_cat_file_response(&mut input, id.as_bytes()).unwrap(),
            None
        );
        assert!(input.is_empty());
    }

    #[test]
    fn loose_object_directory_entries_are_flushed_in_one_batch() {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let body = b"batched object";
        writer.write(GitObjectType::Blob, body).unwrap();
        assert!(
            pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
            "object publication must defer its directory barrier"
        );

        writer.flush().unwrap();

        let hex = hex::encode(git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, body).bytes());
        let shard = objects.join(&hex[..2]);
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        assert!(
            flushed.contains(&objects),
            "new shard entry was not flushed in {flushed:?}"
        );
        assert!(
            flushed.contains(&shard),
            "object entry was not flushed in {flushed:?}"
        );
    }

    #[test]
    fn cat_file_response_presizes_body_buffer() {
        let id = "1234567890abcdef1234567890abcdef12345678";

        let empty_payload = format!("{id} blob 0\n\n");
        let mut empty_input = empty_payload.as_bytes();
        let (ty, empty_body) = read_cat_file_response(&mut empty_input, id.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(ty, GitObjectType::Blob);
        assert!(empty_body.is_empty());
        assert!(empty_input.is_empty());

        let data = vec![b'z'; 65_536];
        let mut payload = format!("{id} blob {}\n", data.len()).into_bytes();
        payload.extend_from_slice(&data);
        payload.push(b'\n');
        let mut input = payload.as_slice();
        let (ty, body) = read_cat_file_response(&mut input, id.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(ty, GitObjectType::Blob);
        assert_eq!(body, data);
        assert!(body.capacity() >= data.len());
        assert!(input.is_empty());
    }
}
