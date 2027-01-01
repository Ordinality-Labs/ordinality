//! `ord archive`: export a deterministic `.tar`, `.tar.gz`, or `.zip` source
//! archive from any Ordinality revision without `.ord/`, `.git/`, or ignored files.
//!
//! Strictly local and read-only: opens the repository with [`LockMode::Read`],
//! resolves revisions through [`resolve_read_only_revision`], never creates a
//! working-copy snapshot or operation, and streams file chunks through
//! `pqvcs_kernel::chunk::open_file`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::tree_path;
use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{ObjectId, Sha256Hasher};
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::integrate::load_change;
use super::log::print;
use super::promisor_hydrate::hydrate_single_target;
use super::wc_overlay::resolve_read_only_revision;
use super::RunContext;
use crate::error::CliError;
use crate::json;
use crate::repo::LockMode;
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};

#[cfg(test)]
mod archive_tests;
mod cli_args;
mod crc32;
mod deflate;
mod gzip_writer;
mod tar_writer;
mod zip_writer;

pub use cli_args::ArchiveArgs;
use cli_args::ArchiveFormat;

use gzip_writer::GzipWriter;
use tar_writer::TarWriter;
use zip_writer::ZipWriter;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Summary produced after writing an archive.
#[derive(Debug)]
struct ArchiveSummary {
    revision_hex: String,
    format: ArchiveFormat,
    output_display: String,
    entry_count: u64,
    bytes: u64,
    sha256_hex: String,
    submodules: Vec<String>,
}

/// A validated, hydrated entry ready for deterministic archive streaming.
#[derive(Debug)]
struct PreparedEntry {
    repo_path: Vec<u8>,
    archive_path: Vec<u8>,
    kind: EntryKind,
    target: ObjectId,
}

/// Counting + SHA-256 hashing wrapper around any `Write` sink.
#[derive(Debug)]
struct CountingSha256Writer<W> {
    inner: W,
    bytes: u64,
    hasher: Sha256Hasher,
}

impl<W: Write> CountingSha256Writer<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            bytes: 0,
            hasher: Sha256Hasher::new(),
        }
    }

    fn finish(mut self) -> io::Result<(W, u64, String)> {
        self.inner.flush()?;
        let digest = self.hasher.finish();
        Ok((self.inner, self.bytes, hex::encode(digest)))
    }
}

impl<W: Write> Write for CountingSha256Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        if let Some(slice) = buf.get(..written) {
            self.hasher.update(slice);
            self.bytes = self
                .bytes
                .saturating_add(u64::try_from(slice.len()).unwrap_or(u64::MAX));
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Runs `ord archive`.
pub fn run(args: &ArchiveArgs, ctx: &RunContext) -> Result<(), CliError> {
    if ctx.is_json() && args.output.is_none() {
        return Err(CliError::InvalidUsage(
            "cannot combine --json with archive output to stdout; pass -o/--output <PATH>"
                .to_owned(),
        ));
    }

    let format = resolve_format(args.format, args.output.as_deref())?;
    let normalized_prefix = normalize_prefix(args.prefix.as_deref())?;

    let repo = ctx.open_repo(LockMode::Read)?;
    let folding = repo.config().name_folding();
    let idx = super::open_index_read_only(&repo)?;
    let bridge = if args.output.is_some() {
        super::warn_if_git_stale(ctx, &repo, &idx)
    } else {
        None
    };

    let raw_filters = normalize_path_filters(repo.root(), ctx.work_dir(), &args.paths, folding)?;
    let resolved =
        resolve_read_only_revision(&repo, &idx, ctx, args.rev.as_deref(), &raw_filters, bridge)?;
    let change = load_change(&resolved.overlay, &resolved.rev_id)?;
    let mtime_secs = change.time / 1_000;

    let all_entries = flatten_revision_tree(&resolved.overlay, &change.tree)?;
    let resolved_filters = resolve_path_filters(&all_entries, &raw_filters, folding)?;

    // Pre-flight validation: reject conflicts and hydrate deferred promisor refs
    // BEFORE creating any output file or writing any bytes to stdout.
    let mut prepared = Vec::new();
    let mut submodules = Vec::new();
    for (path, entry) in &all_entries {
        if is_forbidden_metadata_path(path) {
            continue;
        }
        if !matches_any_filter(path, &resolved_filters) {
            continue;
        }
        if entry.kind == EntryKind::Conflict {
            return Err(CliError::PathConflicted(path.clone()));
        }
        let target = match entry.kind {
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink => hydrate_single_target(
                &repo,
                &resolved.overlay,
                Some(&change.tree),
                path,
                entry.kind,
                &entry.target,
            )?,
            EntryKind::Submodule => {
                submodules.push(String::from_utf8_lossy(path).into_owned());
                entry.target.clone()
            }
            EntryKind::Directory => entry.target.clone(),
            EntryKind::Conflict => return Err(CliError::PathConflicted(path.clone())),
        };
        let mut archive_path =
            Vec::with_capacity(normalized_prefix.len().saturating_add(path.len()));
        archive_path.extend_from_slice(&normalized_prefix);
        archive_path.extend_from_slice(path);
        prepared.push(PreparedEntry {
            repo_path: path.clone(),
            archive_path,
            kind: entry.kind,
            target,
        });
    }

    let entry_count = u64::try_from(prepared.len()).unwrap_or(u64::MAX);
    let rev_hex = hex::encode(resolved.rev_id.digest());

    let Some(raw_output) = args.output.as_deref() else {
        let stdout = ctx.stdout_writer();
        let counting = CountingSha256Writer::new(stdout);
        let counting =
            match write_archive(counting, format, mtime_secs, &resolved.overlay, &prepared) {
                Ok(w) => w,
                Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::BrokenPipe => {
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
        match counting.finish() {
            Ok((_w, _bytes, _sha)) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(CliError::io(PathBuf::from("stdout"), e)),
        }
    };

    let output_path = resolve_output_path(ctx.work_dir(), raw_output);
    let (bytes, sha256_hex) = write_archive_atomically(
        &output_path,
        format,
        mtime_secs,
        &resolved.overlay,
        &prepared,
    )?;

    let summary = ArchiveSummary {
        revision_hex: rev_hex,
        format,
        output_display: raw_output.display().to_string(),
        entry_count,
        bytes,
        sha256_hex,
        submodules,
    };

    if ctx.is_json() {
        let rendered = encode_archive_json(&summary);
        return print(&rendered, ctx);
    }

    if !ctx.presentation().is_quiet() {
        let line = format!(
            "Wrote {} ({}, {} {}, {} bytes, sha256:{})\n",
            summary.output_display,
            summary.format.as_str(),
            summary.entry_count,
            if summary.entry_count == 1 {
                "entry"
            } else {
                "entries"
            },
            summary.bytes,
            summary.sha256_hex,
        );
        print(&line, ctx)?;
    }

    Ok(())
}

/// Resolves the output archive format from `--format` or the `-o` file extension.
pub(super) fn resolve_format(
    explicit: Option<ArchiveFormat>,
    output: Option<&Path>,
) -> Result<ArchiveFormat, CliError> {
    if let Some(fmt) = explicit {
        return Ok(fmt);
    }
    let Some(path) = output else {
        return Ok(ArchiveFormat::Tar);
    };
    let lower = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Ok(ArchiveFormat::TarGz)
    } else if lower.ends_with(".tar") {
        Ok(ArchiveFormat::Tar)
    } else if lower.ends_with(".zip") {
        Ok(ArchiveFormat::Zip)
    } else {
        Err(CliError::InvalidUsage(format!(
            "cannot infer archive format from '{}'; pass --format <tar|tar.gz|zip>",
            path.display()
        )))
    }
}

/// Validates and normalizes `--prefix` into a safe relative POSIX prefix ending in `/`.
pub(super) fn normalize_prefix(prefix: Option<&str>) -> Result<Vec<u8>, CliError> {
    let Some(raw) = prefix else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.contains('\0') {
        return Err(CliError::InvalidUsage(
            "invalid --prefix: must not contain NUL bytes".to_owned(),
        ));
    }
    if raw.contains("..") {
        return Err(CliError::InvalidUsage(
            "invalid --prefix: must not contain '..'".to_owned(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(CliError::InvalidUsage(
            "invalid --prefix: must be a relative path".to_owned(),
        ));
    }
    let normalized = raw.replace('\\', "/");
    let mut out = Vec::new();
    for component in normalized.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".ord" || component == ".git" {
            return Err(CliError::InvalidUsage(format!(
                "invalid --prefix: forbidden metadata directory component '{component}'"
            )));
        }
        out.extend_from_slice(component.as_bytes());
        out.push(b'/');
    }
    Ok(out)
}

fn is_forbidden_metadata_path(path: &[u8]) -> bool {
    path.split(|&b| b == b'/')
        .any(|comp| comp.eq_ignore_ascii_case(b".ord") || comp.eq_ignore_ascii_case(b".git"))
}

fn resolve_output_path(work_dir: &Path, output: &Path) -> PathBuf {
    if output.is_absolute() {
        output.to_path_buf()
    } else {
        work_dir.join(output)
    }
}

fn write_archive_atomically(
    dest: &Path,
    format: ArchiveFormat,
    mtime_secs: u64,
    store: &dyn ObjectStore,
    entries: &[PreparedEntry],
) -> Result<(u64, String), CliError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".ord-archive-{pid}-{seq}.tmp");
    let tmp_path = parent.join(tmp_name);

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| CliError::io(dest.to_path_buf(), e))?;

    let write_res = (|| -> Result<(u64, String), CliError> {
        let buffered = BufWriter::new(file);
        let counting = CountingSha256Writer::new(buffered);
        let counting = write_archive(counting, format, mtime_secs, store, entries)?;
        let (mut buffered, bytes, sha256_hex) = counting
            .finish()
            .map_err(|e| CliError::io(dest.to_path_buf(), e))?;
        buffered
            .flush()
            .map_err(|e| CliError::io(dest.to_path_buf(), e))?;
        let inner_file = buffered
            .into_inner()
            .map_err(|e| CliError::io(dest.to_path_buf(), e.into_error()))?;
        inner_file
            .sync_all()
            .map_err(|e| CliError::io(dest.to_path_buf(), e))?;
        Ok((bytes, sha256_hex))
    })();

    let (bytes, sha256_hex) = match write_res {
        Ok(ok) => ok,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(err) = rename_with_retry(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::io(dest.to_path_buf(), err));
    }

    Ok((bytes, sha256_hex))
}

fn write_archive<W: Write>(
    sink: W,
    format: ArchiveFormat,
    mtime_secs: u64,
    store: &dyn ObjectStore,
    entries: &[PreparedEntry],
) -> Result<W, CliError> {
    match format {
        ArchiveFormat::Tar => write_tar_entries(sink, mtime_secs, store, entries),
        ArchiveFormat::TarGz => {
            let gz = GzipWriter::new(sink, mtime_secs)
                .map_err(|e| CliError::io(PathBuf::from("archive"), e))?;
            let gz = write_tar_entries(gz, mtime_secs, store, entries)?;
            gz.finish()
                .map_err(|e| CliError::io(PathBuf::from("archive"), e))
        }
        ArchiveFormat::Zip => write_zip_entries(sink, mtime_secs, store, entries),
    }
}

fn write_tar_entries<W: Write>(
    sink: W,
    mtime_secs: u64,
    store: &dyn ObjectStore,
    entries: &[PreparedEntry],
) -> Result<W, CliError> {
    let mut tar = TarWriter::new(sink, mtime_secs);
    for entry in entries {
        match entry.kind {
            EntryKind::File => {
                let mut reader = pqvcs_kernel::chunk::open_file(store, &entry.target)?;
                tar.write_file(&entry.archive_path, 0o644, &mut reader)?;
            }
            EntryKind::Executable => {
                let mut reader = pqvcs_kernel::chunk::open_file(store, &entry.target)?;
                tar.write_file(&entry.archive_path, 0o755, &mut reader)?;
            }
            EntryKind::Symlink => {
                let target_bytes = read_symlink_target(store, &entry.target)?;
                tar.write_symlink(&entry.archive_path, &target_bytes)
                    .map_err(|e| CliError::io(PathBuf::from("archive"), e))?;
            }
            EntryKind::Submodule | EntryKind::Directory => {
                tar.write_directory(&entry.archive_path)
                    .map_err(|e| CliError::io(PathBuf::from("archive"), e))?;
            }
            EntryKind::Conflict => {
                return Err(CliError::PathConflicted(entry.repo_path.clone()));
            }
        }
    }
    tar.finish()
        .map_err(|e| CliError::io(PathBuf::from("archive"), e))
}

fn write_zip_entries<W: Write>(
    sink: W,
    mtime_secs: u64,
    store: &dyn ObjectStore,
    entries: &[PreparedEntry],
) -> Result<W, CliError> {
    let mut zip = ZipWriter::new(sink, mtime_secs);
    for entry in entries {
        match entry.kind {
            EntryKind::File => {
                let mut reader = pqvcs_kernel::chunk::open_file(store, &entry.target)?;
                zip.write_file(&entry.archive_path, false, &mut reader)?;
            }
            EntryKind::Executable => {
                let mut reader = pqvcs_kernel::chunk::open_file(store, &entry.target)?;
                zip.write_file(&entry.archive_path, true, &mut reader)?;
            }
            EntryKind::Symlink => {
                let target_bytes = read_symlink_target(store, &entry.target)?;
                zip.write_symlink(&entry.archive_path, &target_bytes)?;
            }
            EntryKind::Submodule | EntryKind::Directory => {
                zip.write_directory(&entry.archive_path)?;
            }
            EntryKind::Conflict => {
                return Err(CliError::PathConflicted(entry.repo_path.clone()));
            }
        }
    }
    zip.finish()
}

fn read_symlink_target(store: &dyn ObjectStore, target_id: &ObjectId) -> Result<Vec<u8>, CliError> {
    let mut reader = pqvcs_kernel::chunk::open_file(store, target_id)?;
    let cap = usize::try_from(reader.total_length()).unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    while let Some(chunk) = reader.next_chunk()? {
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

fn encode_archive_json(summary: &ArchiveSummary) -> String {
    let capacity = 256usize
        .saturating_add(summary.output_display.len())
        .saturating_add(summary.submodules.len().saturating_mul(32));
    json::success_stream("archive", capacity, |w| {
        w.object(|data| {
            data.field_str("revision", &summary.revision_hex);
            data.field_str("format", summary.format.as_str());
            data.field_str("output", &summary.output_display);
            data.field_u64("entry_count", summary.entry_count);
            data.field_u64("bytes", summary.bytes);
            data.field_str("sha256", &summary.sha256_hex);
            data.field_array("submodules", |arr| {
                for path in &summary.submodules {
                    arr.str(path);
                }
            });
        });
    })
}

fn flatten_revision_tree(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree_bytes = store.get(tree_id)?;
    let tree = Tree::decode(&tree_bytes).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(store, &tree, &mut entries, None, EmptyDirs::Omit)?;
    Ok(entries)
}

fn normalize_path_filters(
    root: &Path,
    cwd: &Path,
    paths: &[PathBuf],
    folding: crate::wc::portable::NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| Ok(join_names(&tree_path::repo_names(root, cwd, p, folding)?)))
        .collect()
}

fn resolve_path_filters(
    entries: &BTreeMap<Vec<u8>, Entry>,
    filters: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut resolved = Vec::with_capacity(filters.len());
    for filter in filters {
        if filter.is_empty() {
            resolved.push(Vec::new());
            continue;
        }
        let Some(matched) =
            tree_path::resolve_path_filter(entries.keys().map(Vec::as_slice), filter, folding)?
        else {
            return Err(CliError::PathNotFound(filter.clone()));
        };
        resolved.push(matched);
    }
    Ok(resolved)
}

fn matches_any_filter(path: &[u8], filters: &[Vec<u8>]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let strict = crate::wc::portable::NameFolding::default();
    filters
        .iter()
        .any(|prefix| tree_path::path_matches_prefix(path, prefix, strict))
}

fn join_names(names: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(name);
    }
    out
}
