//! The WC_State cache, `pqvcs/wcstate/v1` (Requirements 8.7, 8.9, 8.10,
//! 8.12, 10.5; design.md, "Data Models").
//!
//! `.ord/wc-state` holds, for each path the last Snapshot or Checkout saw,
//! what the Working_Copy_Change's Tree has there and what the disk had: its
//! size and modification time, and its content where that differs from the
//! Tree. It is a local file, never exchanged, and only a cache for normal
//! paths. Unmaterialized_Paths, Pending_Paths and written conflict files are
//! known only from it, so a damaged file is an error, never read as empty.
//!
//! Encoding, after the tag: written time (u64 ms), then a list sorted by path
//! of: path (bytes, `/`-separated), state (u64: 1 normal, 2 unmaterialized,
//! 3 pending, 4 symlink stored as file, 5 conflict written), Tree_Entry kind
//! (u64), target Object_ID, disk content Object_ID (absent unless it differs
//! from the target), size (u64), modification time (u64 ns), reason (bytes).
//!
//! Interpretations of the Data Models row, which leaves these open:
//! - A Pending_Path whose wanted state is "no entry" (a removal that failed)
//!   has kind 0 and an absent target. No other state may.
//! - A written conflict file's disk content is absent when Checkout wrote no
//!   file (a binary conflict whose current side is absent).
//! - The reason is non-empty for unmaterialized and pending paths and empty
//!   for the others.

use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_kernel::encoding::{Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::repo::{flush_dir, Repo};
use crate::temp_name;

/// The cache's file name in `.ord`.
pub const FILE_NAME: &str = "wc-state";

/// Reasons recorded for Unmaterialized_Paths and Pending_Paths that don't
/// come from [`crate::wc::portable::Problem::reason`].
pub mod reason {
    /// The target's Domain_Tag is not an object kind this build reads (Requirement 3.4).
    pub const UNSUPPORTED_KIND: &[u8] = b"unsupported object kind";
    /// The target's kind doesn't fit the entry's kind (Requirement 3.6).
    pub const KIND_MISMATCH: &[u8] = b"kind mismatch";
    /// The file to replace or remove is read-only (Requirement 9.11).
    pub const READ_ONLY: &[u8] = b"read-only file";
    /// Another program held the file through every retry (Requirement 9.5).
    pub const IN_USE: &[u8] = b"file in use";
}

/// How far a record's written time must be past a file's modification time
/// before Snapshot trusts the record without reading the file (Requirement 8.7).
pub const FAST_PATH_MARGIN_NS: u64 = 2_000_000_000;

/// A Tree_Entry without its name: what a path holds in a Tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// The entry's kind.
    pub kind: EntryKind,
    /// The entry's target.
    pub target: ObjectId,
}

/// What a path is on disk compared with the Working_Copy_Change's Tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathState {
    /// State 1: the disk holds `entry` (a file, an executable file, a symlink
    /// or a submodule; submodule records decode for import's WC_State carry-over).
    Normal(Entry),
    /// State 2: Checkout couldn't write `entry` here; nothing it wrote is on
    /// disk. Snapshot keeps the entry unchanged (Requirement 8.9).
    Unmaterialized {
        /// The Tree's entry, of any kind (a directory keeps its whole Tree).
        entry: Entry,
        /// Why, such as [`reason::KIND_MISMATCH`] or a portability reason.
        reason: Vec<u8>,
    },
    /// State 3: Checkout couldn't replace or remove the file here. Snapshot
    /// keeps `wanted` while the disk still holds `disk` (Requirement 8.12).
    Pending {
        /// The entry Checkout wanted; `None` when it wanted the path removed.
        wanted: Option<Entry>,
        /// The content on disk when the path became pending.
        disk: ObjectId,
        /// Why, such as [`reason::READ_ONLY`] or [`reason::IN_USE`].
        reason: Vec<u8>,
    },
    /// State 4: a symlink written as a plain file holding its target, because
    /// the platform refused the link (Requirement 10.5). `target` is the
    /// symlink entry's blob, which is also the file's content.
    SymlinkAsFile {
        /// The symlink entry's target blob.
        target: ObjectId,
    },
    /// State 5: Checkout wrote a conflict file for the Conflict object
    /// `conflict`. Snapshot keeps the conflict entry while the disk holds
    /// `written` (Requirement 8.10).
    ConflictWritten {
        /// The conflict entry's target.
        conflict: ObjectId,
        /// The written file's content; `None` when Checkout wrote no file.
        written: Option<ObjectId>,
    },
}

impl PathState {
    /// The state's number in the encoding.
    pub fn code(&self) -> u64 {
        match self {
            Self::Normal(_) => 1,
            Self::Unmaterialized { .. } => 2,
            Self::Pending { .. } => 3,
            Self::SymlinkAsFile { .. } => 4,
            Self::ConflictWritten { .. } => 5,
        }
    }

    /// The Tree_Entry the Working_Copy_Change's Tree has for this path, or
    /// `None` for a Pending_Path that Checkout wanted removed.
    pub fn entry(&self) -> Option<Entry> {
        self.entry_ref().map(|(kind, target)| Entry {
            kind,
            target: target.clone(),
        })
    }

    /// Borrowed equivalent of [`Self::entry`]: returns the entry's kind and
    /// target [`ObjectId`] without cloning.
    pub fn entry_ref(&self) -> Option<(EntryKind, &ObjectId)> {
        match self {
            Self::Normal(e) | Self::Unmaterialized { entry: e, .. } => Some((e.kind, &e.target)),
            Self::Pending { wanted, .. } => wanted.as_ref().map(|e| (e.kind, &e.target)),
            Self::SymlinkAsFile { target } => Some((EntryKind::Symlink, target)),
            Self::ConflictWritten { conflict, .. } => Some((EntryKind::Conflict, conflict)),
        }
    }

    /// What the disk holds when it is as this record left it: `None` when
    /// nothing was written there (unmaterialized, or a conflict with no file).
    pub fn disk_content(&self) -> Option<&ObjectId> {
        match self {
            Self::Normal(e) => Some(&e.target),
            Self::Unmaterialized { .. } => None,
            Self::Pending { disk, .. } => Some(disk),
            Self::SymlinkAsFile { target } => Some(target),
            Self::ConflictWritten { written, .. } => written.as_ref(),
        }
    }
}

/// Strong platform file fingerprint metadata recorded alongside `size` and
/// `mtime_ns` in local `.ord/wc-state` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WcFingerprint {
    /// Strong Unix file fingerprint metadata (`stat` / `fstat`, tag `1`).
    Unix {
        /// Device ID (`st_dev`).
        dev: u64,
        /// Inode number (`st_ino`).
        ino: u64,
        /// Status-change time in ns since the Unix epoch (`st_ctime` /
        /// `st_ctime_nsec`), or 0 when unknown or before the epoch.
        ctime_ns: u64,
        /// Raw file mode bits (`st_mode`).
        mode: u32,
    },
    /// Strong Windows file fingerprint metadata (`GetFileInformationByHandle`,
    /// tag `2`).
    Windows {
        /// Volume serial number (`dwVolumeSerialNumber`).
        volume_serial: u32,
        /// 64-bit file index (`(nFileIndexHigh << 32) | nFileIndexLow`).
        file_index: u64,
        /// Creation time in ns since the Unix epoch (`ftCreationTime`), or 0
        /// when unknown or before the epoch.
        creation_time_ns: u64,
        /// Raw non-reparse regular file attributes (`dwFileAttributes`).
        file_attributes: u32,
    },
}

/// One path's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WcRecord {
    /// The path's state and entries.
    pub state: PathState,
    /// The disk file's size in bytes when recorded (0 when nothing is on disk).
    pub size: u64,
    /// The disk file's modification time in ns since the Unix epoch when
    /// recorded; 0 when unknown, which never matches (see [`mtime_ns`]).
    pub mtime_ns: u64,
    /// Strong platform file fingerprint metadata (`Unix` or `Windows`) when
    /// captured, or `None` when unavailable or decoded from records without
    /// fingerprint metadata.
    pub fingerprint: Option<WcFingerprint>,
}

/// The decoded `.ord/wc-state`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WcState {
    /// When the records were taken, in ms since the Unix epoch: the time a
    /// Snapshot or Checkout started looking at the disk.
    pub written_ms: u64,
    /// The records, by `/`-separated path.
    pub records: BTreeMap<Vec<u8>, WcRecord>,
}

/// A file's modification time in ns since the Unix epoch, or 0 when the
/// platform doesn't give one or it is before the epoch.
pub fn mtime_ns(meta: &Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Strong Unix file fingerprint metadata from `meta`, or `None` on non-Unix
/// platforms.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub fn fingerprint_of_metadata(meta: &Metadata) -> Option<WcFingerprint> {
    use std::os::unix::fs::MetadataExt;
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    let ctime_ns = if ctime_sec < 0 || ctime_nsec < 0 {
        0
    } else {
        (ctime_sec as u64)
            .checked_mul(1_000_000_000)
            .and_then(|s| s.checked_add(ctime_nsec as u64))
            .unwrap_or(0)
    };
    Some(WcFingerprint::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
        ctime_ns,
        mode: meta.mode(),
    })
}

/// Strong Unix file fingerprint metadata from `meta`, or `None` on non-Unix
/// platforms (use [`fingerprint_of_path`] on Windows, where `Metadata` does
/// not expose `GetFileInformationByHandle` volume serial or file index).
#[cfg(not(unix))]
pub fn fingerprint_of_metadata(_meta: &Metadata) -> Option<WcFingerprint> {
    None
}

/// Captures a strong platform file fingerprint for a regular file at `path`
/// without following symlinks or Windows reparse points.
pub fn fingerprint_of_path(path: &Path) -> Option<WcFingerprint> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path).ok()?;
        meta.file_type()
            .is_file()
            .then(|| fingerprint_of_metadata(&meta))
            .flatten()
    }
    #[cfg(windows)]
    {
        crate::windows_file_info::regular_file_info_for_path(path)
            .ok()
            .flatten()
            .map(|info| info.wc_fingerprint())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// The path of `.ord/wc-state`.
pub fn path(repo: &Repo) -> PathBuf {
    repo.dir().join(FILE_NAME)
}

impl WcState {
    /// An empty cache taken at `written_ms`.
    pub fn new(written_ms: u64) -> Self {
        Self {
            written_ms,
            records: BTreeMap::new(),
        }
    }

    /// Reads `.ord/wc-state`. A missing file is an empty cache (a repository
    /// before its first Snapshot). A file that doesn't decode is an error:
    /// reading it as empty would record its Unmaterialized_Paths as deleted.
    pub fn load(repo: &Repo) -> Result<Self, CliError> {
        Self::load_from(&path(repo))
    }

    /// Reads `.ord/wc-state`, returning `None` when the file does not yet exist
    /// on disk.
    pub fn load_optional(repo: &Repo) -> Result<Option<Self>, CliError> {
        Self::load_from_optional(&path(repo))
    }

    /// [`load`](Self::load) from an explicit file.
    pub fn load_from(file: &Path) -> Result<Self, CliError> {
        Ok(Self::load_from_optional(file)?.unwrap_or_default())
    }

    /// [`load_optional`](Self::load_optional) from an explicit file.
    pub fn load_from_optional(file: &Path) -> Result<Option<Self>, CliError> {
        #[cfg(any(test, debug_assertions))]
        note_load();
        let bytes = match fs::read(file) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(file, e)),
        };
        Self::decode(&bytes).map(Some).map_err(|e| {
            io_err(
                file,
                io::Error::new(io::ErrorKind::InvalidData, format!("corrupt wc-state: {e}")),
            )
        })
    }

    /// Writes `.ord/wc-state` atomically: a new temporary file in `.ord`,
    /// written and flushed, renamed over the old file, then the directory
    /// flushed. A crash leaves the old file or the new one, never a mix.
    pub fn save(&self, repo: &Repo) -> Result<(), CliError> {
        self.save_to(repo.dir())
    }

    /// [`save`](Self::save) into the directory `dir`.
    pub fn save_to(&self, dir: &Path) -> Result<(), CliError> {
        let bytes = self.encode()?;
        let target = dir.join(FILE_NAME);
        let (temp, mut file) =
            temp_name::create_temp_file(dir, |suffix| format!("{FILE_NAME}.tmp-{suffix}"))
                .map_err(|(path, source)| io_err(&path, source))?;
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        let renamed =
            written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(e) = renamed {
            // Best effort: the temporary file is ours and useless now.
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, e));
        }
        flush_dir(dir)
    }

    /// Whether `rec` may be trusted without reading the file, given the
    /// file's current `size` and `mtime_ns`: they equal the record's, the
    /// modification time is known, and the cache was taken at least
    /// [`FAST_PATH_MARGIN_NS`] after it (Requirement 8.7). The caller also
    /// compares the kind.
    pub fn is_fresh(&self, rec: &WcRecord, size: u64, mtime_ns: u64) -> bool {
        let taken = self.written_ms.checked_mul(1_000_000);
        let needed = rec.mtime_ns.checked_add(FAST_PATH_MARGIN_NS);
        rec.size == size
            && rec.mtime_ns == mtime_ns
            && rec.mtime_ns != 0
            && matches!((taken, needed), (Some(t), Some(n)) if t >= n)
    }
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

fn encode_opt_id(e: &mut Encoder, id: Option<&ObjectId>) {
    match id {
        Some(id) => id.encode_into(e),
        None => e.absent(),
    }
}

/// Reads an Object_ID or an absent one (a single empty byte string).
fn decode_opt_id(d: &mut Decoder<'_>) -> Result<Option<ObjectId>, DecodeError> {
    let name = d.bytes()?;
    if name.is_empty() {
        return Ok(None);
    }
    let alg = HashAlgorithm::from_name(name).ok_or(invalid("object id algorithm"))?;
    let digest = d.bytes()?;
    ObjectId::from_digest(alg, digest)
        .map(Some)
        .map_err(|_| invalid("object id digest"))
}

/// Every component of `path` is a valid Tree_Entry name.
fn check_path(path: &[u8]) -> Result<(), DecodeError> {
    path.split(|&b| b == b'/').try_for_each(check_entry_name)
}

/// Smallest encoded record: an empty path, an absent target, an absent disk
/// content and an empty reason (4 bytes each), and four u64s (8 bytes each).
const MIN_RECORD_LEN: usize = 48;

impl Canonical for WcState {
    const TAG: DomainTag = DomainTag::WC_STATE;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.written_ms);
        e.list_iter(self.records.iter(), |e, (path, rec)| {
            e.bytes(path);
            e.u64(rec.state.code());
            let entry = rec.state.entry_ref();
            e.u64(entry.map_or(0, |(kind, _)| kind.code()));
            encode_opt_id(e, entry.map(|(_, target)| target));
            let disk = match &rec.state {
                PathState::Pending { disk, .. } => Some(disk),
                PathState::ConflictWritten { written, .. } => written.as_ref(),
                _ => None,
            };
            encode_opt_id(e, disk);
            e.u64(rec.size);
            e.u64(rec.mtime_ns);
            match &rec.state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    e.bytes(reason);
                }
                _ => e.bytes(b""),
            }
        });
        if self.records.values().any(|rec| rec.fingerprint.is_some()) {
            e.list_iter(self.records.values(), |e, rec| match rec.fingerprint {
                Some(WcFingerprint::Unix {
                    dev,
                    ino,
                    ctime_ns,
                    mode,
                }) => {
                    e.u64(1);
                    e.u64(dev);
                    e.u64(ino);
                    e.u64(ctime_ns);
                    e.u64(u64::from(mode));
                }
                Some(WcFingerprint::Windows {
                    volume_serial,
                    file_index,
                    creation_time_ns,
                    file_attributes,
                }) => {
                    e.u64(2);
                    e.u64(u64::from(volume_serial));
                    e.u64(file_index);
                    e.u64(creation_time_ns);
                    e.u64(u64::from(file_attributes));
                }
                None => e.u64(0),
            });
        }
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for paths that aren't strictly ascending
    /// or hold an invalid name, an undefined state or kind, or fields that
    /// don't fit the state (see the module notes).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let written_ms = d.u64()?;
        let mut list = d.list(MIN_RECORD_LEN, |d| {
            let path = d.bytes()?.to_vec();
            check_path(&path)?;
            let code = d.u64()?;
            let kind = d.u64()?;
            let target = decode_opt_id(d)?;
            let disk = decode_opt_id(d)?;
            let size = d.u64()?;
            let mtime_ns = d.u64()?;
            let reason = d.bytes()?.to_vec();
            let entry = match (EntryKind::from_code(kind), target) {
                (Some(kind), Some(target)) => Some(Entry { kind, target }),
                (None, None) if kind == 0 => None,
                _ => return Err(invalid("wc-state entry")),
            };
            let state = decode_state(code, entry, disk, reason)?;
            Ok((
                path,
                WcRecord {
                    state,
                    size,
                    mtime_ns,
                    fingerprint: None,
                },
            ))
        })?;
        if !d.is_empty() {
            let fps = d.list(Decoder::MIN_U64_LEN, |d| match d.u64()? {
                0 => Ok(None),
                1 => {
                    let dev = d.u64()?;
                    let ino = d.u64()?;
                    let ctime_ns = d.u64()?;
                    let mode = u32::try_from(d.u64()?)
                        .map_err(|_| invalid("wc-state fingerprint mode"))?;
                    Ok(Some(WcFingerprint::Unix {
                        dev,
                        ino,
                        ctime_ns,
                        mode,
                    }))
                }
                2 => {
                    let volume_serial = u32::try_from(d.u64()?)
                        .map_err(|_| invalid("wc-state fingerprint volume_serial"))?;
                    let file_index = d.u64()?;
                    let creation_time_ns = d.u64()?;
                    let file_attributes = u32::try_from(d.u64()?)
                        .map_err(|_| invalid("wc-state fingerprint file_attributes"))?;
                    Ok(Some(WcFingerprint::Windows {
                        volume_serial,
                        file_index,
                        creation_time_ns,
                        file_attributes,
                    }))
                }
                _ => Err(invalid("wc-state fingerprint")),
            })?;
            if fps.len() != list.len() || !fps.iter().any(Option::is_some) {
                return Err(invalid("wc-state fingerprints"));
            }
            for ((_, rec), fp) in list.iter_mut().zip(fps) {
                rec.fingerprint = fp;
            }
        }
        d.finish()?;
        if !list.iter().zip(list.iter().skip(1)).all(|(a, b)| a.0 < b.0) {
            return Err(invalid("wc-state path order"));
        }
        Ok(Self {
            written_ms,
            records: list.into_iter().collect(),
        })
    }
}

fn decode_state(
    code: u64,
    entry: Option<Entry>,
    disk: Option<ObjectId>,
    reason: Vec<u8>,
) -> Result<PathState, DecodeError> {
    let bad = || invalid("wc-state record");
    let has_reason = matches!(code, 2 | 3);
    if has_reason == reason.is_empty() {
        return Err(bad());
    }
    Ok(match (code, entry, disk) {
        (1, Some(e), None)
            if matches!(
                e.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Submodule
            ) =>
        {
            PathState::Normal(e)
        }
        (2, Some(entry), None) => PathState::Unmaterialized { entry, reason },
        (3, wanted, Some(disk)) => PathState::Pending {
            wanted,
            disk,
            reason,
        },
        (4, Some(e), None) if e.kind == EntryKind::Symlink => {
            PathState::SymlinkAsFile { target: e.target }
        }
        (5, Some(e), written) if e.kind == EntryKind::Conflict => PathState::ConflictWritten {
            conflict: e.target,
            written,
        },
        _ => return Err(bad()),
    })
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(any(test, debug_assertions))]
std::thread_local! {
    static LOAD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, debug_assertions))]
fn note_load() {
    LOAD_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Resets the test-only `WC_State` load counter to zero.
#[cfg(any(test, debug_assertions))]
pub fn reset_load_count() {
    LOAD_COUNT.with(|c| c.set(0));
}

/// Returns the number of `WC_State` loads recorded on the current thread.
#[cfg(any(test, debug_assertions))]
pub fn load_count() -> usize {
    LOAD_COUNT.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::test_support::TestDir;

    fn id(n: u8) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
    }

    fn entry(kind: EntryKind, n: u8) -> Entry {
        Entry {
            kind,
            target: id(n),
        }
    }

    fn rec(state: PathState) -> WcRecord {
        WcRecord {
            state,
            size: 7,
            mtime_ns: 1_000,
            fingerprint: None,
        }
    }

    /// One record of every state, and both optional shapes.
    fn sample() -> WcState {
        let mut s = WcState::new(123);
        let mut put = |p: &str, st| {
            s.records.insert(p.as_bytes().to_vec(), rec(st));
        };
        put("a", PathState::Normal(entry(EntryKind::File, 1)));
        put("b/x", PathState::Normal(entry(EntryKind::Executable, 2)));
        put(
            "c",
            PathState::Unmaterialized {
                entry: entry(EntryKind::Directory, 3),
                reason: reason::KIND_MISMATCH.to_vec(),
            },
        );
        put(
            "d",
            PathState::Pending {
                wanted: Some(entry(EntryKind::File, 4)),
                disk: id(5),
                reason: reason::READ_ONLY.to_vec(),
            },
        );
        put(
            "e",
            PathState::Pending {
                wanted: None,
                disk: id(6),
                reason: reason::IN_USE.to_vec(),
            },
        );
        put("f", PathState::SymlinkAsFile { target: id(7) });
        put(
            "g",
            PathState::ConflictWritten {
                conflict: id(8),
                written: Some(id(9)),
            },
        );
        put(
            "h",
            PathState::ConflictWritten {
                conflict: id(10),
                written: None,
            },
        );
        put("sub", PathState::Normal(entry(EntryKind::Submodule, 11)));
        s
    }

    #[test]
    fn round_trips_every_state() {
        let s = sample();
        let bytes = s.encode().unwrap();
        assert!(bytes.starts_with(b"pqvcs/wcstate/v1\0"));
        assert_eq!(WcState::decode(&bytes).unwrap(), s);
        let empty = WcState::new(0);
        assert_eq!(WcState::decode(&empty.encode().unwrap()).unwrap(), empty);
    }

    #[test]
    fn encoding_matches_the_data_models_row() {
        // Built by hand from design.md, "Data Models", WC_State.
        let mut s = WcState::new(5);
        s.records.insert(
            b"p".to_vec(),
            WcRecord {
                state: PathState::Pending {
                    wanted: None,
                    disk: id(1),
                    reason: b"r".to_vec(),
                },
                size: 2,
                mtime_ns: 3,
                fingerprint: None,
            },
        );
        let mut want = b"pqvcs/wcstate/v1\0".to_vec();
        want.extend(5u64.to_be_bytes());
        want.extend(1u32.to_be_bytes());
        want.extend(1u32.to_be_bytes());
        want.push(b'p');
        want.extend(3u64.to_be_bytes());
        want.extend(0u64.to_be_bytes());
        want.extend(0u32.to_be_bytes()); // absent target
        want.extend(6u32.to_be_bytes());
        want.extend(b"sha384");
        want.extend(48u32.to_be_bytes());
        want.extend(id(1).digest());
        want.extend(2u64.to_be_bytes());
        want.extend(3u64.to_be_bytes());
        want.extend(1u32.to_be_bytes());
        want.push(b'r');
        assert_eq!(s.encode().unwrap(), want);
    }

    enum RawId {
        Absent,
        Id(ObjectId),
        UnknownAlgorithm,
    }

    struct RawRecord<'a> {
        path: &'a [u8],
        code: u64,
        kind: u64,
        target: RawId,
        disk: RawId,
        reason: &'a [u8],
    }

    fn encode_raw_id(e: &mut Encoder, id: &RawId) {
        match id {
            RawId::Absent => e.absent(),
            RawId::Id(id) => id.encode_into(e),
            RawId::UnknownAlgorithm => {
                e.bytes(b"md5");
                e.bytes(b"");
            }
        }
    }

    fn encode_raw_records(records: &[RawRecord<'_>]) -> Vec<u8> {
        let mut e = Encoder::new(DomainTag::WC_STATE);
        e.u64(1);
        e.list(records, |e, record| {
            e.bytes(record.path);
            e.u64(record.code);
            e.u64(record.kind);
            encode_raw_id(e, &record.target);
            encode_raw_id(e, &record.disk);
            e.u64(7);
            e.u64(1_000);
            e.bytes(record.reason);
        });
        e.finish().unwrap()
    }

    fn raw_normal(path: &[u8], n: u8) -> RawRecord<'_> {
        RawRecord {
            path,
            code: 1,
            kind: EntryKind::File.code(),
            target: RawId::Id(id(n)),
            disk: RawId::Absent,
            reason: b"",
        }
    }

    fn invalid_field(bytes: &[u8]) -> &'static str {
        match WcState::decode(bytes).unwrap_err() {
            DecodeError::InvalidValue { field } => field,
            other => panic!("expected an invalid value, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_bad_path_order_entry_shapes_and_state_kinds() {
        let out_of_order = encode_raw_records(&[raw_normal(b"b", 1), raw_normal(b"a", 2)]);
        assert_eq!(invalid_field(&out_of_order), "wc-state path order");
        let duplicate = encode_raw_records(&[raw_normal(b"a", 1), raw_normal(b"a", 2)]);
        assert_eq!(invalid_field(&duplicate), "wc-state path order");

        for (name, record) in [
            (
                "kind zero with a target",
                RawRecord {
                    kind: 0,
                    target: RawId::Id(id(1)),
                    ..raw_normal(b"a", 2)
                },
            ),
            (
                "file kind without a target",
                RawRecord {
                    target: RawId::Absent,
                    ..raw_normal(b"a", 1)
                },
            ),
        ] {
            let bytes = encode_raw_records(&[record]);
            assert_eq!(invalid_field(&bytes), "wc-state entry", "{name}");
        }

        for (name, code, kind, disk, reason) in [
            (
                "symlink-as-file with a file kind",
                4,
                EntryKind::File.code(),
                RawId::Absent,
                &b""[..],
            ),
            (
                "conflict-written with a file kind",
                5,
                EntryKind::File.code(),
                RawId::Absent,
                b"",
            ),
            (
                "pending without disk content",
                3,
                EntryKind::File.code(),
                RawId::Absent,
                b"read-only",
            ),
        ] {
            let record = RawRecord {
                path: b"a",
                code,
                kind,
                target: RawId::Id(id(1)),
                disk,
                reason,
            };
            let bytes = encode_raw_records(&[record]);
            assert_eq!(invalid_field(&bytes), "wc-state record", "{name}");
        }

        let unknown_algorithm = RawRecord {
            target: RawId::UnknownAlgorithm,
            ..raw_normal(b"a", 1)
        };
        let bytes = encode_raw_records(&[unknown_algorithm]);
        assert_eq!(invalid_field(&bytes), "object id algorithm");
    }

    #[test]
    fn rejects_records_that_do_not_fit_their_state() {
        let good = sample().encode().unwrap();
        // Every strict prefix is truncated or malformed, never accepted.
        for n in 0..good.len() {
            assert!(WcState::decode(&good[..n]).is_err(), "prefix {n}");
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(WcState::decode(&trailing).is_err());

        let one = |state: PathState, path: &[u8]| {
            let mut s = WcState::new(1);
            s.records.insert(path.to_vec(), rec(state));
            s.encode().unwrap()
        };
        let normal = one(PathState::Normal(entry(EntryKind::File, 1)), b"a");
        // State code 9.
        let mut bad = normal.clone();
        let at = b"pqvcs/wcstate/v1\0".len() + 8 + 4 + 4 + 1;
        bad[at + 7] = 9;
        assert!(WcState::decode(&bad).is_err());
        // Normal with a directory kind.
        assert!(WcState::decode(&one(
            PathState::Normal(entry(EntryKind::Directory, 1)),
            b"a"
        ))
        .is_err());
        // A reason on a normal record, or none on an unmaterialized one.
        let mut s = WcState::decode(&normal).unwrap();
        let r = s.records.get_mut(&b"a"[..]).unwrap();
        r.state = PathState::Unmaterialized {
            entry: entry(EntryKind::File, 1),
            reason: vec![],
        };
        assert!(WcState::decode(&s.encode().unwrap()).is_err());
        // Paths with invalid names.
        for p in [&b""[..], b"a//b", b"a/", b".ord", b"x/.."] {
            assert!(
                WcState::decode(&one(PathState::Normal(entry(EntryKind::File, 1)), p)).is_err()
            );
        }
        // Wrong tag.
        let mut tag = normal;
        tag[6] = b'X';
        assert!(WcState::decode(&tag).is_err());
    }

    #[test]
    fn save_is_atomic_and_load_reads_it_back() {
        let dir = TestDir::new();
        assert_eq!(
            WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(),
            WcState::default()
        );
        let s = sample();
        s.save_to(&dir.0).unwrap();
        assert_eq!(WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(), s);
        // Saving again replaces it and leaves no temporary file.
        let t = WcState::new(9);
        t.save_to(&dir.0).unwrap();
        assert_eq!(WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(), t);
        let names: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [FILE_NAME]);
        // A damaged file is an error, not an empty cache.
        fs::write(dir.0.join(FILE_NAME), b"pqvcs/wcstate/v1\0\x01").unwrap();
        assert!(WcState::load_from(&dir.0.join(FILE_NAME)).is_err());
    }

    #[test]
    fn borrow_based_encode_matches_legacy_encoder_for_all_variants() {
        let s = sample();
        let legacy_encode = |state: &WcState| -> Vec<u8> {
            let mut e = Encoder::new(WcState::TAG);
            e.u64(state.written_ms);
            let records: Vec<(&Vec<u8>, &WcRecord)> = state.records.iter().collect();
            e.list(&records, |e, (path, rec)| {
                e.bytes(path);
                e.u64(rec.state.code());
                let entry = rec.state.entry();
                e.u64(entry.as_ref().map_or(0, |en| en.kind.code()));
                encode_opt_id(e, entry.as_ref().map(|en| &en.target));
                let disk = match &rec.state {
                    PathState::Pending { disk, .. } => Some(disk),
                    PathState::ConflictWritten { written, .. } => written.as_ref(),
                    _ => None,
                };
                encode_opt_id(e, disk);
                e.u64(rec.size);
                e.u64(rec.mtime_ns);
                match &rec.state {
                    PathState::Unmaterialized { reason, .. }
                    | PathState::Pending { reason, .. } => {
                        e.bytes(reason);
                    }
                    _ => e.bytes(b""),
                }
            });
            e.finish().unwrap()
        };
        assert_eq!(s.encode().unwrap(), legacy_encode(&s));
        let empty = WcState::new(0);
        assert_eq!(empty.encode().unwrap(), legacy_encode(&empty));
    }

    #[test]
    fn fast_path_needs_two_seconds_and_a_known_mtime() {
        let r = WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 1)),
            size: 4,
            mtime_ns: 10_000_000_000,
            fingerprint: None,
        };
        let at = |ms| WcState::new(ms);
        assert!(at(12_000).is_fresh(&r, 4, 10_000_000_000));
        assert!(!at(11_999).is_fresh(&r, 4, 10_000_000_000));
        assert!(!at(12_000).is_fresh(&r, 5, 10_000_000_000));
        assert!(!at(12_000).is_fresh(&r, 4, 10_000_000_001));
        let unknown = WcRecord { mtime_ns: 0, ..r };
        assert!(!at(u64::MAX).is_fresh(&unknown, 4, 0));
    }

    #[test]
    fn fingerprints_round_trip_and_reject_malformed_trailers() {
        let mut s = WcState::new(9_000);
        s.records.insert(
            b"a.txt".to_vec(),
            WcRecord {
                state: PathState::Normal(entry(EntryKind::File, 1)),
                size: 42,
                mtime_ns: 1_000_000_000,
                fingerprint: Some(WcFingerprint::Unix {
                    dev: 7,
                    ino: 99,
                    ctime_ns: 2_000_000_000,
                    mode: 0o100644,
                }),
            },
        );
        s.records.insert(
            b"link".to_vec(),
            WcRecord {
                state: PathState::Normal(entry(EntryKind::Symlink, 2)),
                size: 5,
                mtime_ns: 1_000_000_000,
                fingerprint: None,
            },
        );

        let encoded = s.encode().unwrap();
        assert_eq!(WcState::decode(&encoded).unwrap(), s);

        // An older v1 encoding without the fingerprint list decodes with None.
        let mut legacy = s.clone();
        for rec in legacy.records.values_mut() {
            rec.fingerprint = None;
        }
        let legacy_bytes = legacy.encode().unwrap();
        let decoded_legacy = WcState::decode(&legacy_bytes).unwrap();
        assert_eq!(decoded_legacy, legacy);

        // Every strict prefix except the exact v1 boundary and any trailing
        // byte must fail.
        for n in 0..encoded.len() {
            if n == legacy_bytes.len() {
                assert_eq!(WcState::decode(&encoded[..n]).unwrap(), legacy);
            } else {
                assert!(WcState::decode(&encoded[..n]).is_err(), "prefix {n}");
            }
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(WcState::decode(&trailing).is_err());

        // Appending an all-None fingerprint list or wrong-length list is rejected.
        let mut all_none = legacy_bytes.clone();
        all_none.extend(2u32.to_be_bytes());
        all_none.extend(0u64.to_be_bytes());
        all_none.extend(0u64.to_be_bytes());
        assert_eq!(invalid_field(&all_none), "wc-state fingerprints");

        let mut wrong_len = legacy_bytes;
        wrong_len.extend(1u32.to_be_bytes());
        wrong_len.extend(1u64.to_be_bytes());
        wrong_len.extend(7u64.to_be_bytes());
        wrong_len.extend(99u64.to_be_bytes());
        wrong_len.extend(2_000_000_000u64.to_be_bytes());
        wrong_len.extend(0o100644u64.to_be_bytes());
        assert_eq!(invalid_field(&wrong_len), "wc-state fingerprints");
    }

    #[test]
    fn windows_and_mixed_fingerprint_tags_round_trip_and_validate() {
        let mut s = WcState::new(12_000);
        s.records.insert(
            b"a_absent.txt".to_vec(),
            WcRecord {
                state: PathState::Normal(entry(EntryKind::File, 1)),
                size: 10,
                mtime_ns: 1_000_000_000,
                fingerprint: None,
            },
        );
        s.records.insert(
            b"b_unix.txt".to_vec(),
            WcRecord {
                state: PathState::Normal(entry(EntryKind::File, 2)),
                size: 20,
                mtime_ns: 2_000_000_000,
                fingerprint: Some(WcFingerprint::Unix {
                    dev: 11,
                    ino: 22,
                    ctime_ns: 3_000_000_000,
                    mode: 0o100755,
                }),
            },
        );
        s.records.insert(
            b"c_windows.txt".to_vec(),
            WcRecord {
                state: PathState::Normal(entry(EntryKind::File, 3)),
                size: 30,
                mtime_ns: 4_000_000_000,
                fingerprint: Some(WcFingerprint::Windows {
                    volume_serial: 0xDEAD_BEEF,
                    file_index: 0x0001_0002_0003_0004,
                    creation_time_ns: 3_500_000_000,
                    file_attributes: 0x20,
                }),
            },
        );

        let encoded = s.encode().unwrap();
        assert_eq!(WcState::decode(&encoded).unwrap(), s);

        let mut legacy = s.clone();
        for rec in legacy.records.values_mut() {
            rec.fingerprint = None;
        }
        let legacy_bytes = legacy.encode().unwrap();
        assert_eq!(WcState::decode(&legacy_bytes).unwrap(), legacy);

        // Every strict prefix except the exact v1 boundary must fail.
        for n in 0..encoded.len() {
            if n == legacy_bytes.len() {
                assert_eq!(WcState::decode(&encoded[..n]).unwrap(), legacy);
            } else {
                assert!(WcState::decode(&encoded[..n]).is_err(), "prefix {n}");
            }
        }

        // Unknown fingerprint tag (3) is rejected.
        let mut bad_tag = legacy_bytes.clone();
        bad_tag.extend(3u32.to_be_bytes());
        bad_tag.extend(3u64.to_be_bytes());
        bad_tag.extend(0u64.to_be_bytes());
        bad_tag.extend(0u64.to_be_bytes());
        assert_eq!(invalid_field(&bad_tag), "wc-state fingerprint");

        // Out-of-range u32 volume_serial for Windows tag 2 is rejected.
        let mut bad_vol = legacy_bytes.clone();
        bad_vol.extend(3u32.to_be_bytes());
        bad_vol.extend(0u64.to_be_bytes());
        bad_vol.extend(0u64.to_be_bytes());
        bad_vol.extend(2u64.to_be_bytes());
        bad_vol.extend((u64::from(u32::MAX) + 1).to_be_bytes());
        bad_vol.extend(1u64.to_be_bytes());
        bad_vol.extend(1u64.to_be_bytes());
        bad_vol.extend(0x20u64.to_be_bytes());
        assert_eq!(
            invalid_field(&bad_vol),
            "wc-state fingerprint volume_serial"
        );

        // Out-of-range u32 file_attributes for Windows tag 2 is rejected.
        let mut bad_attrs = legacy_bytes;
        bad_attrs.extend(3u32.to_be_bytes());
        bad_attrs.extend(0u64.to_be_bytes());
        bad_attrs.extend(0u64.to_be_bytes());
        bad_attrs.extend(2u64.to_be_bytes());
        bad_attrs.extend(1u64.to_be_bytes());
        bad_attrs.extend(1u64.to_be_bytes());
        bad_attrs.extend(1u64.to_be_bytes());
        bad_attrs.extend((u64::from(u32::MAX) + 1).to_be_bytes());
        assert_eq!(
            invalid_field(&bad_attrs),
            "wc-state fingerprint file_attributes"
        );
    }
}
