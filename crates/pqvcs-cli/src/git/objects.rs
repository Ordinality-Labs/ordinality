//! Git loose object writes, batch reads and object body formats.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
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
use crate::repo::flush_dir;
use crate::CliError;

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
    let pid = std::process::id();
    for _ in 0..16 {
        let random = hex::encode(ChangeId::random()?.0);
        let path = dir.join(format!("tmp_obj_{pid}_{random}"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(io_error(&path, source)),
        }
    }
    Err(io_error(
        dir,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary Git object file",
        ),
    ))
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

/// A reader backed by a single Git cat-file batch process.
#[derive(Debug)]
pub struct CatFile {
    batch: Batch,
}

impl CatFile {
    /// Starts one Git child for all reads through this reader.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])?;
        Ok(Self { batch })
    }

    pub(crate) fn start_without_replacements(git: &Git) -> Result<Self, CliError> {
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
        read_cat_file_response(&mut self.batch, hex.as_bytes())
    }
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

    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    let mut body = Vec::new();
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
#[derive(Debug)]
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
    /// The Change_ID to render in the `sor-change` header.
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

/// Builds a commit body with a `sor-change` header and the exact message bytes.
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
    body.extend_from_slice(format!("sor-change {}\n\n", commit.change_id.render()).as_bytes());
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
    use std::process::Command;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams, CHUNK_THRESHOLD};
    use pqvcs_kernel::git::parse_commit_body;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::{check_object, ObjectKind};
    use pqvcs_kernel::store::MemoryStore;

    use super::*;
    use crate::git::binary::test_support::{isolate_git_env, EnvGuard};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let random = hex::encode(ChangeId::random().unwrap().0);
            let path = std::env::temp_dir().join(format!("sor-git-objects-{random}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn git(&self, args: &[&str]) -> Vec<u8> {
            let mut command = Command::new("git");
            for var in [
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_COMMON_DIR",
                "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_NAMESPACE",
                "GIT_CEILING_DIRECTORIES",
                "GIT_DISCOVERY_ACROSS_FILESYSTEM",
                "GIT_REPLACE_REF_BASE",
                "GIT_NO_REPLACE_OBJECTS",
                "GIT_CONFIG",
                "GIT_CONFIG_GLOBAL",
                "GIT_CONFIG_SYSTEM",
                "GIT_CONFIG_COUNT",
                "GIT_CONFIG_PARAMETERS",
                "GIT_DEFAULT_HASH",
                "GIT_DEFAULT_REF_FORMAT",
                "GIT_TEMPLATE_DIR",
                "ORD_AGENT_KEY",
                "ORD_AGENT_RUN",
            ] {
                command.env_remove(var);
            }
            let output = command
                .current_dir(&self.0)
                .env("HOME", &self.0)
                .env("USERPROFILE", &self.0)
                .env("XDG_CONFIG_HOME", self.0.join(".config"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_ATTR_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("PQVCS_KEY_DIR", self.0.join("keys"))
                .env("LC_ALL", "C")
                .env("GIT_AUTHOR_NAME", "Sor Test")
                .env("GIT_AUTHOR_EMAIL", "test@ord.invalid")
                .env("GIT_COMMITTER_NAME", "Sor Test")
                .env("GIT_COMMITTER_EMAIL", "test@ord.invalid")
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "git {args:?}: {output:?}");
            output.stdout
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loose_object_directory_entries_are_flushed_in_one_batch() {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let body = b"batched object";
        writer.write(GitObjectType::Blob, body).unwrap();
        assert!(
            crate::repo::dir_flush_log::take().is_empty(),
            "object publication must defer its directory barrier"
        );

        writer.flush().unwrap();

        let hex = hex::encode(git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, body).bytes());
        let shard = objects.join(&hex[..2]);
        let flushed = crate::repo::dir_flush_log::take();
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
    fn large_loose_blob_spans_stored_blocks_and_git_reads_it() {
        let body = (u8::MIN..=u8::MAX).collect::<Vec<_>>().repeat(600);
        for (format, init_flag) in [
            (ObjectFormat::Sha1, "--object-format=sha1"),
            (ObjectFormat::Sha256, "--object-format=sha256"),
        ] {
            let scratch = Scratch::new();
            let _ = scratch.git(&["init", "--quiet", "--template=", init_flag]);
            let objects = scratch.0.join(".git").join("objects");
            let writer = LooseWriter::new(objects.clone(), format);
            let id = writer.write(GitObjectType::Blob, &body).unwrap();
            let hex = hex::encode(id.bytes());
            assert_eq!(scratch.git(&["cat-file", "blob", &hex]), body);
            let _ = scratch.git(&["fsck", "--strict"]);

            let (shard, name) = hex.split_at(2);
            let dir = objects.join(shard);
            let raw = fs::read(dir.join(name)).unwrap();
            let mut blocks = raw.strip_prefix(&[0x78, 0x01]).unwrap();
            let mut count = 0;
            loop {
                let [flag, len_lo, len_hi, nlen_lo, nlen_hi] = *blocks.first_chunk::<5>().unwrap();
                assert!(flag <= 1);
                let len = u16::from_le_bytes([len_lo, len_hi]);
                assert_eq!(u16::from_le_bytes([nlen_lo, nlen_hi]), !len);
                blocks = &blocks[5 + usize::from(len)..];
                count += 1;
                if flag == 1 {
                    break;
                }
            }
            assert!(count >= 3);
            assert_eq!(blocks.len(), 4);
            assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
        }
    }

    #[test]
    fn cat_file_reuses_one_batch_for_loose_objects_in_both_formats() {
        let large = (u8::MIN..=u8::MAX).collect::<Vec<_>>().repeat(600);
        for (format, init_flag) in [
            (ObjectFormat::Sha1, "--object-format=sha1"),
            (ObjectFormat::Sha256, "--object-format=sha256"),
        ] {
            let scratch = Scratch::new();
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, &scratch.0);
            env.remove("ORD_GIT");
            let _ = scratch.git(&["init", "--quiet", "--template=", init_flag]);
            let writer = LooseWriter::new(scratch.0.join(".git").join("objects"), format);
            let empty_id = writer.write(GitObjectType::Blob, b"").unwrap();
            let large_id = writer.write(GitObjectType::Blob, &large).unwrap();
            let tree = tree_body(&[
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"empty".to_vec(),
                    id: empty_id.clone(),
                },
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"large".to_vec(),
                    id: large_id.clone(),
                },
            ])
            .unwrap();
            let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
            let commit = commit_body(&NewCommit {
                tree: tree_id.clone(),
                parents: Vec::new(),
                name: b"Sor Test".to_vec(),
                email: b"test@ord.invalid".to_vec(),
                time_ms: 1_700_000_000_000,
                change_id: ChangeId([0xab; 16]),
                message: b"batch round trip\n".to_vec(),
                ord_signer: None,
                ord_agent_run: None,
            })
            .unwrap();
            let commit_id = writer.write(GitObjectType::Commit, &commit).unwrap();
            let missing_id = git_object_id(format, GitObjectType::Blob, b"not written");

            let git = Git::find(&scratch.0).unwrap();
            let mut cat_file = CatFile::start(&git).unwrap();
            assert_eq!(
                cat_file.read(&empty_id).unwrap(),
                Some((GitObjectType::Blob, Vec::new()))
            );
            assert_eq!(cat_file.read(&missing_id).unwrap(), None);
            assert_eq!(
                cat_file.read(&commit_id).unwrap(),
                Some((GitObjectType::Commit, commit))
            );
            assert_eq!(
                cat_file.read(&tree_id).unwrap(),
                Some((GitObjectType::Tree, tree))
            );
            let (ty, body) = cat_file.read(&large_id).unwrap().unwrap();
            assert_eq!(ty, GitObjectType::Blob);
            assert_eq!(body, large);
            assert_eq!(cat_file.read(&missing_id).unwrap(), None);
        }
    }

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

    #[cfg(unix)]
    #[test]
    fn cat_file_reports_truncated_child_body_as_git_data() {
        use crate::git::binary::test_support::fake_git;

        let scratch = Scratch::new();
        let fake = fake_git(
            &scratch.0,
            "git",
            r#"#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = version ]; then
        printf 'git version 2.34.0\n'
        exit 0
    fi
done
IFS= read -r id || exit 1
printf '%s blob 5\nhi' "$id"
"#,
            "",
        );
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &fake);
        let git = Git::find(&scratch.0).unwrap();
        let mut cat_file = CatFile::start(&git).unwrap();
        let id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"hello");
        assert!(matches!(
            cat_file.read(&id),
            Err(CliError::GitData("truncated cat-file object body"))
        ));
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
    fn cat_file_check_detects_loose_packed_and_missing_objects() {
        for (format, init_flag) in [
            (ObjectFormat::Sha1, "--object-format=sha1"),
            (ObjectFormat::Sha256, "--object-format=sha256"),
        ] {
            let scratch = Scratch::new();
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, &scratch.0);
            env.remove("ORD_GIT");
            let _ = scratch.git(&["init", "--quiet", "--template=", init_flag]);
            let objects = scratch.0.join(".git").join("objects");
            let writer = LooseWriter::new(objects.clone(), format);
            let blob_id = writer
                .write(GitObjectType::Blob, b"packed sibling")
                .unwrap();
            let tree = tree_body(&[GitTreeEntry {
                mode: 0o100644,
                name: b"sibling".to_vec(),
                id: blob_id.clone(),
            }])
            .unwrap();
            let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
            let commit = commit_body(&NewCommit {
                tree: tree_id.clone(),
                parents: Vec::new(),
                name: b"Sor Test".to_vec(),
                email: b"test@ord.invalid".to_vec(),
                time_ms: 1_700_000_000_000,
                change_id: ChangeId([0xcd; 16]),
                message: b"pack check\n".to_vec(),
                ord_signer: None,
                ord_agent_run: None,
            })
            .unwrap();
            let commit_id = writer.write(GitObjectType::Commit, &commit).unwrap();
            let missing_id = git_object_id(format, GitObjectType::Blob, b"never written");
            let _ = scratch.git(&[
                "update-ref",
                "refs/heads/main",
                &hex::encode(commit_id.bytes()),
            ]);

            let git = Git::find(&scratch.0).unwrap();
            let mut checker = CatFileCheck::start(&git).unwrap();
            assert_eq!(checker.check(&blob_id).unwrap(), Some(GitObjectType::Blob));
            assert_eq!(checker.check(&tree_id).unwrap(), Some(GitObjectType::Tree));
            assert_eq!(
                checker.check(&commit_id).unwrap(),
                Some(GitObjectType::Commit)
            );
            assert_eq!(checker.check(&missing_id).unwrap(), None);
            drop(checker);

            let _ = scratch.git(&["gc", "--prune=now", "--quiet"]);
            let blob_hex = hex::encode(blob_id.bytes());
            let (shard, name) = blob_hex.split_at(2);
            assert!(
                !objects.join(shard).join(name).exists(),
                "expected git gc to pack loose blob"
            );

            let mut checker = CatFileCheck::start(&git).unwrap();
            assert_eq!(checker.check(&blob_id).unwrap(), Some(GitObjectType::Blob));
            assert_eq!(checker.check(&tree_id).unwrap(), Some(GitObjectType::Tree));
            assert_eq!(
                checker.check(&commit_id).unwrap(),
                Some(GitObjectType::Commit)
            );
            assert_eq!(checker.check(&missing_id).unwrap(), None);
        }
    }

    #[test]
    fn loose_write_never_replaces_an_existing_path() {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let format = ObjectFormat::Sha1;
        let body = b"hello";
        let id = git_object_id(format, GitObjectType::Blob, body);
        let hex = hex::encode(id.bytes());
        let (shard, name) = hex.split_at(2);
        let dir = objects.join(shard);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, b"already present").unwrap();

        let writer = LooseWriter::new(objects, format);
        assert_eq!(writer.write(GitObjectType::Blob, body).unwrap(), id);
        assert_eq!(fs::read(path).unwrap(), b"already present");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    }

    #[test]
    fn tree_order_compares_directories_with_a_trailing_slash() {
        let format = ObjectFormat::Sha1;
        let dir = git_object_id(format, GitObjectType::Tree, b"");
        let blob = git_object_id(format, GitObjectType::Blob, b"");
        let entries = [
            GitTreeEntry {
                mode: 0o100644,
                name: b"a0".to_vec(),
                id: blob.clone(),
            },
            GitTreeEntry {
                mode: 0o040000,
                name: b"a".to_vec(),
                id: dir.clone(),
            },
            GitTreeEntry {
                mode: 0o100644,
                name: b"a.txt".to_vec(),
                id: blob.clone(),
            },
        ];
        let body = tree_body(&entries).unwrap();
        let mut expected = b"100644 a.txt\0".to_vec();
        expected.extend_from_slice(blob.bytes());
        expected.extend_from_slice(b"40000 a\0");
        expected.extend_from_slice(dir.bytes());
        expected.extend_from_slice(b"100644 a0\0");
        expected.extend_from_slice(blob.bytes());
        assert_eq!(body, expected);
        let parsed = parse_tree(format, &body).unwrap();
        assert_eq!(parsed[0].name, b"a.txt");
        assert_eq!(parsed[1].name, b"a");
        assert_eq!(parsed[1].mode, 0o040000);
        assert_eq!(parsed[1].id, dir);
        assert_eq!(parsed[2].name, b"a0");
    }

    #[test]
    fn malformed_tree_body_returns_git_data() {
        let malformed: &[&[u8]] = &[
            b"100644",
            b"100648 name\0",
            b"+100644 name\0",
            b"40000000000 name\0",
            b"100644 name",
            b"100644 \0",
            b"100644 directory/name\0",
            b"100644 name\0short ID",
        ];
        for &body in malformed {
            assert!(matches!(
                parse_tree(ObjectFormat::Sha1, body),
                Err(CliError::GitData(_))
            ));
        }
    }

    #[test]
    fn parse_tree_accepts_unmapped_modes_and_raw_names() {
        let format = ObjectFormat::Sha256;
        let id = git_object_id(format, GitObjectType::Blob, b"foreign");
        let mut body = b"0100640 .sor\xff\0".to_vec();
        body.extend_from_slice(id.bytes());
        let parsed = parse_tree(format, &body).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].mode, 0o100640);
        assert_eq!(parsed[0].name, b".sor\xff");
        assert_eq!(parsed[0].id, id);
    }

    #[test]
    fn commit_keeps_parent_order_and_exact_message_with_sor_change() {
        let format = ObjectFormat::Sha256;
        let commit = NewCommit {
            tree: git_object_id(format, GitObjectType::Tree, b""),
            parents: [b"first", b"other"]
                .into_iter()
                .map(|body| git_object_id(format, GitObjectType::Commit, body))
                .collect(),
            name: b"Sor Test".to_vec(),
            email: b"test@ord.invalid".to_vec(),
            time_ms: 1_700_000_000_123,
            change_id: ChangeId([0xab; 16]),
            message: b"raw message\xff".to_vec(),
            ord_signer: None,
            ord_agent_run: None,
        };
        let body = commit_body(&commit).unwrap();
        let parsed = parse_commit_body(format, &body).unwrap();
        assert_eq!(parsed.tree, commit.tree);
        assert_eq!(parsed.parents, commit.parents);
        let expected_identity = b"Sor Test <test@ord.invalid> 1700000000 +0000";
        assert_eq!(parsed.author, expected_identity);
        assert_eq!(parsed.committer, expected_identity);
        assert_eq!(parsed.committer_time, Some(1_700_000_000));
        assert_eq!(parsed.sor_change, Some(commit.change_id));
        assert_eq!(parsed.message, commit.message);
    }

    #[test]
    fn commit_identity_rejects_empty_and_header_breaking_bytes() {
        let format = ObjectFormat::Sha256;
        let tree = git_object_id(format, GitObjectType::Tree, b"");
        let valid_name = b"Sor Test".to_vec();
        let valid_email = b"test@ord.invalid".to_vec();
        let invalid_fields: Vec<Vec<u8>> = [
            b"".as_slice(),
            b"bad\0field",
            b"bad\nfield",
            b"bad\rfield",
            b"bad<field",
            b"bad>field",
        ]
        .into_iter()
        .map(Vec::from)
        .collect();

        for invalid in invalid_fields {
            for (name, email) in [
                (invalid.clone(), valid_email.clone()),
                (valid_name.clone(), invalid.clone()),
            ] {
                let commit = NewCommit {
                    tree: tree.clone(),
                    parents: Vec::new(),
                    name,
                    email,
                    time_ms: 0,
                    change_id: ChangeId([0xab; 16]),
                    message: Vec::new(),
                    ord_signer: None,
                    ord_agent_run: None,
                };
                assert!(
                    matches!(
                        commit_body(&commit),
                        Err(CliError::GitData("commit identity"))
                    ),
                    "accepted invalid identity field {invalid:?}"
                );
            }
        }
    }

    #[test]
    fn commit_rejects_a_parent_in_a_different_object_format() {
        let tree = git_object_id(ObjectFormat::Sha256, GitObjectType::Tree, b"");
        let parent = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, b"parent");
        let commit = NewCommit {
            tree,
            parents: vec![parent],
            name: b"Sor Test".to_vec(),
            email: b"test@ord.invalid".to_vec(),
            time_ms: 0,
            change_id: ChangeId([0xab; 16]),
            message: Vec::new(),
            ord_signer: None,
            ord_agent_run: None,
        };
        assert!(matches!(
            commit_body(&commit),
            Err(CliError::GitData("commit parent object format"))
        ));
    }

    #[test]
    fn commit_appends_provenance_trailers_with_standard_spacing_and_deduplication() {
        let format = ObjectFormat::Sha256;
        let tree = git_object_id(format, GitObjectType::Tree, b"");
        let signer = KeyId::from_slice(&[0x12; 48]).unwrap();
        let signer_hex = hex::encode(signer.as_bytes());
        let run = vec![0xab; 16];
        let run_hex = hex::encode(&run);

        let make = |message: &[u8], ord_signer: Option<KeyId>, ord_agent_run: Option<Vec<u8>>| {
            let body = commit_body(&NewCommit {
                tree: tree.clone(),
                parents: Vec::new(),
                name: b"Ord Test".to_vec(),
                email: b"test@ord.invalid".to_vec(),
                time_ms: 1_700_000_000_000,
                change_id: ChangeId([0xab; 16]),
                message: message.to_vec(),
                ord_signer,
                ord_agent_run,
            })
            .unwrap();
            parse_commit_body(format, &body).unwrap().message.to_vec()
        };

        // Normal message gets a blank line before trailers.
        assert_eq!(
            make(b"Add feature\n", Some(signer), None),
            format!("Add feature\n\nOrd-Signer: {signer_hex}\n").into_bytes()
        );
        // Agent revision includes both Ord-Signer and Ord-Agent-Run.
        assert_eq!(
            make(b"Agent edit", Some(signer), Some(run.clone())),
            format!("Agent edit\n\nOrd-Signer: {signer_hex}\nOrd-Agent-Run: {run_hex}\n")
                .into_bytes()
        );
        // Existing trailer block appends directly without extra blank line.
        assert_eq!(
            make(
                b"Add feature\n\nSigned-off-by: Alice <a@example.com>\n",
                Some(signer),
                None
            ),
            format!(
                "Add feature\n\nSigned-off-by: Alice <a@example.com>\nOrd-Signer: {signer_hex}\n"
            )
            .into_bytes()
        );
        // Re-exporting a message that already contains the trailers does not duplicate them.
        let already = format!("Agent edit\n\nOrd-Signer: {signer_hex}\nOrd-Agent-Run: {run_hex}\n");
        assert_eq!(
            make(already.as_bytes(), Some(signer), Some(run)),
            already.into_bytes()
        );
        // Empty message gets trailers directly.
        assert_eq!(
            make(b"", Some(signer), None),
            format!("Ord-Signer: {signer_hex}\n").into_bytes()
        );
    }

    #[test]
    fn tree_body_rejects_invalid_names_mixed_formats_and_oversized_modes() {
        let sha1 = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"sha1");
        let sha256 = git_object_id(ObjectFormat::Sha256, GitObjectType::Blob, b"sha256");
        for (entries, error) in [
            (
                vec![GitTreeEntry {
                    mode: 0o100644,
                    name: b"directory/name".to_vec(),
                    id: sha1.clone(),
                }],
                "tree entry name",
            ),
            (
                vec![GitTreeEntry {
                    mode: 0o100644,
                    name: Vec::new(),
                    id: sha1.clone(),
                }],
                "tree entry name",
            ),
            (
                vec![
                    GitTreeEntry {
                        mode: 0o100644,
                        name: b"sha1".to_vec(),
                        id: sha1.clone(),
                    },
                    GitTreeEntry {
                        mode: 0o100644,
                        name: b"sha256".to_vec(),
                        id: sha256.clone(),
                    },
                ],
                "tree entry object format",
            ),
            (
                vec![GitTreeEntry {
                    mode: u64::from(u32::MAX) + 1,
                    name: b"oversized".to_vec(),
                    id: sha1.clone(),
                }],
                "tree entry mode",
            ),
        ] {
            assert!(
                matches!(tree_body(&entries), Err(CliError::GitData(message)) if message == error),
                "tree_body did not reject with {error}"
            );
        }
    }

    #[test]
    fn whole_manifest_supplies_one_blob_buffer() {
        let content = (u8::MIN..=u8::MAX)
            .collect::<Vec<_>>()
            .repeat(1 + usize::try_from(CHUNK_THRESHOLD).unwrap() / 256);
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let manifest = store_file(&store, alg, &content, &ChunkerParams::default()).unwrap();
        assert!(matches!(
            check_object(&store.get(&manifest).unwrap()).unwrap(),
            ObjectKind::FileManifest
        ));
        assert_eq!(read_blob_source(&store, &manifest).unwrap(), content);
    }
}
