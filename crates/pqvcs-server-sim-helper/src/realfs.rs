//! Real-filesystem `StorageFs` adapter used only by evidence runners.
//!
//! The adapter stores self-describing object files below one caller-created root. Logical
//! replacement is serialized with a lock directory and uses a synchronized temporary file
//! plus atomic rename. Temporary files and stale lock directories are deliberately visible
//! to the read-only artifact scanner; recovery never deletes or rewrites them. The optional
//! process-exit hook exists only for the fault-runner helper process and is never armed in
//! ordinary simulation tests.

#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, FloorStorageFs, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};

const MAGIC: &[u8; 8] = b"ORFobj1\0";
const HEADER_LEN: usize = 32;
const HEADER_LEN_U64: u64 = 32;
const LOCK_NAME: &str = ".orf-lock";
const TEMP_PREFIX: &str = ".orf-tmp-";
const MAX_SYNC_WORKERS: usize = 16;
/// Minimum number of staged writes or unique directories on Linux before
/// [`RealFs`] switches from per-entry `sync_all` to per-mount `syncfs(2)`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_THRESHOLD: usize = 2;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct PendingTempWrite {
    file: Option<File>,
    temp: PathBuf,
    host: PathBuf,
}

fn sync_pending_file(item: &PendingTempWrite) -> io::Result<()> {
    if let Some(file) = item.file.as_ref() {
        file.sync_all()
    } else {
        File::open(&item.temp)?.sync_all()
    }
}

fn sync_worker_count(task_count: usize) -> usize {
    if task_count <= 1 {
        return task_count;
    }
    task_count.min(MAX_SYNC_WORKERS)
}

fn sync_files_parallel(pending: &[PendingTempWrite]) -> Result<(), StorageFailure> {
    if pending.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    syncfs_hook::record_fallback_file_syncs(pending.len());
    if let [only] = pending {
        return sync_pending_file(only).map_err(io_failure);
    }
    let workers = sync_worker_count(pending.len());
    let next_index = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| -> Result<(), io::Error> {
                loop {
                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = pending.get(idx) else {
                        break;
                    };
                    sync_pending_file(item)?;
                }
                Ok(())
            }));
        }
        let mut first_error: Option<StorageFailure> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if first_error.is_none() {
                        first_error = Some(io_failure(error));
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some(backend(BackendErrorKind::Unavailable));
                    }
                }
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    })
}

fn sync_dirs_parallel(dirs: &[PathBuf]) -> Result<(), StorageFailure> {
    if dirs.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    syncfs_hook::record_fallback_dir_syncs(dirs.len());
    if let [only] = dirs {
        return sync_dir(only).map_err(io_failure);
    }
    let workers = sync_worker_count(dirs.len());
    let next_index = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| -> Result<(), io::Error> {
                loop {
                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                    let Some(dir) = dirs.get(idx) else {
                        break;
                    };
                    sync_dir(dir)?;
                }
                Ok(())
            }));
        }
        let mut first_error: Option<StorageFailure> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if first_error.is_none() {
                        first_error = Some(io_failure(error));
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some(backend(BackendErrorKind::Unavailable));
                    }
                }
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    })
}

fn backend(kind: BackendErrorKind) -> StorageFailure {
    StorageFailure::Backend(BackendError::new(kind))
}

fn io_failure(error: io::Error) -> StorageFailure {
    match error.kind() {
        io::ErrorKind::NotFound => StorageFailure::NotFound,
        io::ErrorKind::AlreadyExists => StorageFailure::AlreadyExists,
        io::ErrorKind::PermissionDenied => StorageFailure::PermissionDenied,
        _ => backend(BackendErrorKind::Unavailable),
    }
}

fn encode_object(
    generation: u64,
    fence: FenceToken,
    payload: &[u8],
) -> Result<Vec<u8>, StorageFailure> {
    let payload_len = u64::try_from(payload.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&fence.get().to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_header(
    header: &[u8; HEADER_LEN],
    file_len: u64,
) -> Result<(u64, u64, u64), StorageFailure> {
    if header.get(..8) != Some(MAGIC.as_slice()) {
        return Err(StorageFailure::Corrupted);
    }
    let fixed = |range: std::ops::Range<usize>| -> Result<u64, StorageFailure> {
        let slice = header.get(range).ok_or(StorageFailure::Corrupted)?;
        let array: [u8; 8] = slice.try_into().map_err(|_| StorageFailure::Corrupted)?;
        Ok(u64::from_be_bytes(array))
    };
    let generation = fixed(8..16)?;
    let fence = fixed(16..24)?;
    let payload_len = fixed(24..32)?;
    let _ = usize::try_from(payload_len).map_err(|_| StorageFailure::Corrupted)?;
    let expected_len = HEADER_LEN_U64
        .checked_add(payload_len)
        .ok_or(StorageFailure::Corrupted)?;
    if expected_len != file_len {
        return Err(StorageFailure::Corrupted);
    }
    Ok((generation, fence, payload_len))
}

fn decode_object(bytes: &[u8]) -> Result<(u64, u64, &[u8]), StorageFailure> {
    if bytes.len() < HEADER_LEN || bytes.get(..8) != Some(MAGIC.as_slice()) {
        return Err(StorageFailure::Corrupted);
    }
    let fixed = |range: std::ops::Range<usize>| -> Result<u64, StorageFailure> {
        let slice = bytes.get(range).ok_or(StorageFailure::Corrupted)?;
        let array: [u8; 8] = slice.try_into().map_err(|_| StorageFailure::Corrupted)?;
        Ok(u64::from_be_bytes(array))
    };
    let generation = fixed(8..16)?;
    let fence = fixed(16..24)?;
    let payload_len = fixed(24..32)?;
    let payload_len_usize = usize::try_from(payload_len).map_err(|_| StorageFailure::Corrupted)?;
    let end = HEADER_LEN
        .checked_add(payload_len_usize)
        .ok_or(StorageFailure::Corrupted)?;
    if end != bytes.len() {
        return Err(StorageFailure::Corrupted);
    }
    let payload = bytes
        .get(HEADER_LEN..end)
        .ok_or(StorageFailure::Corrupted)?;
    Ok((generation, fence, payload))
}

fn utf8_segment(segment: &[u8]) -> Result<&str, StorageFailure> {
    std::str::from_utf8(segment).map_err(|_| StorageFailure::InvalidPath)
}

fn host_path(root: &Path, path: &StoragePath) -> Result<PathBuf, StorageFailure> {
    let mut out = root.to_path_buf();
    for segment in path.segments() {
        out.push(utf8_segment(segment)?);
    }
    Ok(out)
}

struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

/// Read-only artifact counts for one real filesystem tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RealFsArtifactScan {
    /// Runner temporary files.
    pub temporary_files: u64,
    /// Runner lock directories.
    pub lock_directories: u64,
    /// Logical object files.
    pub logical_objects: u64,
    /// Files in the logical namespace whose framing is corrupt.
    pub corrupt_objects: u64,
    /// Entries outside runner-owned classes.
    pub unexpected_entries: u64,
}

/// A real-filesystem compare-and-publish adapter for evidence use.
#[derive(Debug)]
pub struct RealFs {
    root: PathBuf,
    exit_at: Option<(u64, RealOsWriteStage)>,
    last_target_version: u64,
    bytes_written: u64,
}

impl RealFs {
    /// Opens an existing root without creating or modifying it.
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            exit_at: None,
            last_target_version: 0,
            bytes_written: 0,
        }
    }

    /// Total encoded bytes written and flushed through `write_object`.
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Arms the helper-only process-exit fault. When `(version, stage)` is reached the
    /// process exits immediately without running destructors, intentionally leaving the
    /// lock/temp artifacts appropriate for that stage.
    pub fn arm_process_exit(&mut self, version: u64, stage: RealOsWriteStage) {
        self.exit_at = Some((version, stage));
    }

    /// Root directory supplied by the caller.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn maybe_exit(&self, version: u64, stage: RealOsWriteStage) {
        if self.exit_at == Some((version, stage)) {
            std::process::exit(0);
        }
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join(LOCK_NAME)
    }

    fn acquire_lock(&self) -> Result<LockGuard, StorageFailure> {
        fs::create_dir(self.lock_path()).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                StorageFailure::Busy
            } else {
                io_failure(error)
            }
        })?;
        Ok(LockGuard {
            path: self.lock_path(),
        })
    }

    fn temp_path(&self, dir: &Path, version: u64) -> Result<PathBuf, StorageFailure> {
        for _ in 0..128 {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(
                "{TEMP_PREFIX}{}-{}-{version}",
                std::process::id(),
                counter
            ));
            if !candidate.exists() {
                return Ok(candidate);
            }
        }
        Err(backend(BackendErrorKind::CapacityExceeded))
    }

    fn open_and_validate_header(
        &self,
        path: &StoragePath,
    ) -> Result<(File, u64, u64, u64), StorageFailure> {
        if path.is_root() {
            return Err(StorageFailure::InvalidPath);
        }
        let host = host_path(&self.root, path)?;
        let mut file = File::open(&host).map_err(io_failure)?;
        let file_len = file.metadata().map_err(io_failure)?.len();
        if file_len < HEADER_LEN_U64 {
            return Err(StorageFailure::Corrupted);
        }
        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                StorageFailure::Corrupted
            } else {
                io_failure(error)
            }
        })?;
        let (generation, fence, payload_len) = decode_header(&header, file_len)?;
        Ok((file, generation, fence, payload_len))
    }

    fn write_object(
        &mut self,
        path: &StoragePath,
        payload: &[u8],
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        let host = host_path(&self.root, path)?;
        let Some(parent) = host.parent().map(Path::to_path_buf) else {
            return Err(StorageFailure::InvalidPath);
        };
        fs::create_dir_all(&parent).map_err(io_failure)?;
        let encoded = encode_object(generation, fence, payload)?;
        let temp = self.temp_path(&parent, generation)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(io_failure)?;
        file.write_all(&encoded).map_err(io_failure)?;
        self.bytes_written = self
            .bytes_written
            .saturating_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX));
        self.maybe_exit(generation, RealOsWriteStage::TempWritten);
        file.sync_all().map_err(io_failure)?;
        drop(file);
        self.maybe_exit(generation, RealOsWriteStage::TempSynced);
        // Dev-only deterministic OS crash-injection adapter (`pqvcs-server-sim`
        // does not depend on `pqvcs-kernel` in `[dependencies]`).
        #[allow(clippy::disallowed_methods)]
        fs::rename(&temp, &host).map_err(io_failure)?;
        self.maybe_exit(generation, RealOsWriteStage::Renamed);
        Ok(())
    }

    /// Recursively scans the root without mutating it.
    pub fn scan_readonly(root: &Path) -> io::Result<RealFsArtifactScan> {
        fn walk(path: &Path, scan: &mut RealFsArtifactScan) -> io::Result<()> {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let file_type = entry.file_type()?;
                if file_type.is_dir() {
                    if name == LOCK_NAME {
                        scan.lock_directories = scan.lock_directories.saturating_add(1);
                    } else {
                        walk(&entry.path(), scan)?;
                    }
                } else if file_type.is_file() {
                    if name.starts_with(TEMP_PREFIX) {
                        scan.temporary_files = scan.temporary_files.saturating_add(1);
                    } else {
                        let bytes = fs::read(entry.path())?;
                        if decode_object(&bytes).is_ok() {
                            scan.logical_objects = scan.logical_objects.saturating_add(1);
                        } else {
                            scan.corrupt_objects = scan.corrupt_objects.saturating_add(1);
                        }
                    }
                } else {
                    scan.unexpected_entries = scan.unexpected_entries.saturating_add(1);
                }
            }
            Ok(())
        }
        let mut scan = RealFsArtifactScan::default();
        walk(root, &mut scan)?;
        Ok(scan)
    }

    fn collect_paths(&self, dir: &Path, prefix: &mut Vec<String>, out: &mut Vec<StoragePath>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name == LOCK_NAME || name.starts_with(TEMP_PREFIX) {
                continue;
            }
            prefix.push(name.to_owned());
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                self.collect_paths(&entry.path(), prefix, out);
            } else {
                let encoded = prefix.join("/");
                if let Ok(path) = StoragePath::parse(encoded.as_bytes()) {
                    out.push(path);
                }
            }
            let _ = prefix.pop();
        }
    }
}

impl StorageFs for RealFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let (mut file, _, _, payload_len) = self.open_and_validate_header(path)?;
        let _ = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if offset > payload_len {
            return Err(StorageFailure::OutOfRange);
        }
        if offset == payload_len || buf.is_empty() {
            return Ok(0);
        }
        let remaining = payload_len.saturating_sub(offset);
        let remaining_usize = usize::try_from(remaining).map_err(|_| StorageFailure::OutOfRange)?;
        let to_read = remaining_usize.min(buf.len());
        let Some(destination) = buf.get_mut(..to_read) else {
            return Err(backend(BackendErrorKind::ProtocolViolation));
        };
        if offset > 0 {
            let seek_pos = HEADER_LEN_U64
                .checked_add(offset)
                .ok_or(StorageFailure::OutOfRange)?;
            file.seek(SeekFrom::Start(seek_pos)).map_err(io_failure)?;
        }
        file.read_exact(destination).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                StorageFailure::Corrupted
            } else {
                io_failure(error)
            }
        })?;
        Ok(to_read)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let (_, generation, fence, _) = self.open_and_validate_header(path)?;
        Ok(StorageObjectMetadata {
            generation,
            fence: FenceToken::new(fence),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if path.is_root() {
            return Err(StorageFailure::InvalidPath);
        }
        self.maybe_exit(0, RealOsWriteStage::BeforeLock);
        let guard = self.acquire_lock()?;
        self.maybe_exit(0, RealOsWriteStage::LockAcquired);
        let host = host_path(&self.root, path)?;
        if host.exists() {
            return Err(StorageFailure::AlreadyExists);
        }
        self.write_object(path, bytes, 0, FenceToken::new(0))?;
        self.last_target_version = 0;
        drop(guard);
        self.maybe_exit(0, RealOsWriteStage::OperationReturned);
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut hosts = Vec::with_capacity(items.len());
        for (path, _) in items {
            if path.is_root() {
                return Err(StorageFailure::InvalidPath);
            }
            hosts.push(host_path(&self.root, path)?);
        }
        self.maybe_exit(0, RealOsWriteStage::BeforeLock);
        let guard = self.acquire_lock()?;
        self.maybe_exit(0, RealOsWriteStage::LockAcquired);
        let mut outcomes = Vec::with_capacity(items.len());
        if self.exit_at.is_some() {
            for ((path, bytes), host) in items.iter().zip(hosts.iter()) {
                if host.exists() {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                    continue;
                }
                self.write_object(path, bytes, 0, FenceToken::new(0))?;
                self.last_target_version = 0;
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        } else {
            let mut seen_hosts = BTreeSet::new();
            let mut created_parents = BTreeSet::new();
            let mut pending: Vec<PendingTempWrite> = Vec::with_capacity(items.len());
            for ((_, bytes), host) in items.iter().zip(hosts.iter()) {
                if host.exists() || !seen_hosts.insert(host.clone()) {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                    continue;
                }
                let Some(parent) = host.parent().map(Path::to_path_buf) else {
                    return Err(StorageFailure::InvalidPath);
                };
                if created_parents.insert(parent.clone()) {
                    fs::create_dir_all(&parent).map_err(io_failure)?;
                }
                let encoded = encode_object(0, FenceToken::new(0), bytes)?;
                let temp = self.temp_path(&parent, 0)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&temp)
                    .map_err(io_failure)?;
                file.write_all(&encoded).map_err(io_failure)?;
                self.bytes_written = self
                    .bytes_written
                    .saturating_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX));
                #[cfg(target_os = "linux")]
                let retained_file = {
                    let next_len = pending.len().saturating_add(1);
                    if next_len < LINUX_SYNCFS_THRESHOLD {
                        Some(file)
                    } else {
                        drop(file);
                        if next_len == LINUX_SYNCFS_THRESHOLD {
                            for item in &mut pending {
                                item.file = None;
                            }
                        }
                        None
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let retained_file = Some(file);
                pending.push(PendingTempWrite {
                    file: retained_file,
                    temp,
                    host: host.clone(),
                });
                outcomes.push(CreateExclusiveOutcome::Created);
            }

            #[cfg(target_os = "linux")]
            let synced_via_syncfs = if pending.len() >= LINUX_SYNCFS_THRESHOLD {
                syncfs_hook::record_phase1_retained_handles(&pending);
                let parent_dirs: Vec<PathBuf> = created_parents.into_iter().collect();
                syncfs_mounts(&parent_dirs)?
            } else {
                false
            };
            #[cfg(not(target_os = "linux"))]
            let synced_via_syncfs = false;

            if !synced_via_syncfs {
                sync_files_parallel(&pending)?;
            }

            for PendingTempWrite { file, temp, host } in pending {
                drop(file);
                // Dev-only deterministic OS crash-injection adapter (`pqvcs-server-sim`
                // does not depend on `pqvcs-kernel` in `[dependencies]`).
                #[allow(clippy::disallowed_methods)]
                fs::rename(&temp, &host).map_err(io_failure)?;
                self.last_target_version = 0;
            }
        }
        drop(guard);
        self.maybe_exit(0, RealOsWriteStage::OperationReturned);
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        if path.is_root() {
            return Err(StorageFailure::InvalidPath);
        }
        let target_version = match mode {
            PublishMode::NoReplace => 0,
            PublishMode::ReplaceExpected { generation, .. } => generation.saturating_add(1),
        };
        self.maybe_exit(target_version, RealOsWriteStage::BeforeLock);
        let guard = self.acquire_lock()?;
        self.maybe_exit(target_version, RealOsWriteStage::LockAcquired);
        let host = host_path(&self.root, path)?;
        let exists = host.exists();
        let receipt = match mode {
            PublishMode::NoReplace => {
                if exists {
                    return Err(StorageFailure::AlreadyExists);
                }
                PublishReceipt {
                    generation: 0,
                    fence: FenceToken::new(0),
                }
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                if !exists {
                    return Err(StorageFailure::NotFound);
                }
                let current = self.stat(path)?;
                if current.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                if current.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence.get(),
                    });
                }
                PublishReceipt {
                    generation: current.generation.saturating_add(1),
                    fence: FenceToken::new(current.fence.get().saturating_add(1)),
                }
            }
        };
        self.write_object(path, bytes, receipt.generation, receipt.fence)?;
        self.last_target_version = receipt.generation;
        drop(guard);
        self.maybe_exit(target_version, RealOsWriteStage::OperationReturned);
        Ok(receipt)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        let host = host_path(&self.root, path)?;
        sync_dir(&host).map_err(io_failure)?;
        self.maybe_exit(self.last_target_version, RealOsWriteStage::DirectorySynced);
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        if paths.is_empty() {
            return Ok(());
        }
        if self.exit_at.is_some() {
            for path in paths {
                self.sync_dir(path)?;
            }
            return Ok(());
        }
        let mut unique = BTreeSet::new();
        for path in paths {
            unique.insert(host_path(&self.root, path)?);
        }
        let dirs: Vec<PathBuf> = unique.into_iter().collect();
        #[cfg(target_os = "linux")]
        if dirs.len() >= LINUX_SYNCFS_THRESHOLD && syncfs_mounts(&dirs)? {
            return Ok(());
        }
        sync_dirs_parallel(&dirs)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        let mut components = Vec::new();
        let mut out = Vec::new();
        self.collect_paths(&self.root, &mut components, &mut out);
        out.sort();
        out.retain(|path| path.starts_with(prefix));
        if out.len() > max_entries {
            return Err(StorageFailure::BoundsExceeded);
        }
        Ok(Some(out))
    }
}

impl FloorStorageFs for RealFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        let (_, generation, fence, _) = self.open_and_validate_header(path)?;
        Ok((generation, FenceToken::new(fence)))
    }
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

// Mirrors `pqvcs_kernel::atomic_rename::is_syncfs_unsupported` without adding a `pqvcs-kernel` dep.
#[cfg(target_os = "linux")]
fn is_syncfs_unsupported(err: &io::Error) -> bool {
    use rustix::io::Errno;
    matches!(err.raw_os_error(), Some(c) if c == Errno::NOSYS.raw_os_error() || c == Errno::PERM.raw_os_error())
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(target_os = "linux")]
fn syncfs_mounts(dirs: &[PathBuf]) -> Result<bool, StorageFailure> {
    let mut mounts: BTreeMap<u64, &Path> = BTreeMap::new();
    for dir in dirs {
        let dev = fs::metadata(dir).map_err(io_failure)?.dev();
        mounts.entry(dev).or_insert(dir.as_path());
    }
    for dir in mounts.values() {
        let handle = File::open(dir).map_err(io_failure)?;
        match syncfs_dir(&handle) {
            Ok(()) => {}
            Err(err) if is_syncfs_unsupported(&err) => return Ok(false),
            Err(err) => return Err(io_failure(err)),
        }
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    use super::PendingTempWrite;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_errno: Option<i32>,
        fallback_file_syncs: usize,
        fallback_dir_syncs: usize,
        last_phase1_retained_handles: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub fn fail_with_errno(errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_errno = Some(errno);
            state.fallback_file_syncs = 0;
            state.fallback_dir_syncs = 0;
            state.last_phase1_retained_handles = None;
        });
    }

    pub fn take_counts() -> (usize, usize, usize, Option<usize>) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let result = (
                state.calls,
                state.fallback_file_syncs,
                state.fallback_dir_syncs,
                state.last_phase1_retained_handles,
            );
            *state = State::default();
            result
        })
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = state.calls.saturating_add(1);
            if let Some(errno) = state.fail_errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        })
    }

    pub(super) fn record_fallback_file_syncs(count: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.fallback_file_syncs = state.fallback_file_syncs.saturating_add(count);
        });
    }

    pub(super) fn record_fallback_dir_syncs(count: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.fallback_dir_syncs = state.fallback_dir_syncs.saturating_add(count);
        });
    }

    pub(super) fn record_phase1_retained_handles(pending: &[PendingTempWrite]) {
        let retained = pending.iter().filter(|item| item.file.is_some()).count();
        STATE.with(|s| {
            s.borrow_mut().last_phase1_retained_handles = Some(retained);
        });
    }
}
