//! Sealed authority-group journal/HWM installation primitive (M4 task 3.3).
//!
//! This module installs a complete, already sealed group in the offline
//! [`StorageFs`] harness. It is deliberately not an append endpoint: callers
//! supply the exact frame bytes for the whole sealed group, and this module
//! rewrites the compare-and-published journal image only after validating the
//! complete prefix, both HWM tuples and the descriptor. Authorization,
//! admission and lease acquisition belong to the sealed install owner in task 3.20.
//!
//! Publication order is descriptor, journal data, then HWM. Each write is
//! verified and its parent directory synchronized before the next commit object
//! is published. At the old mark, exact retry first isolates the uncommitted
//! tail in deterministic quarantine and truncates the journal back to the
//! validated committed prefix. At the new mark, exact retry revalidates the
//! immutable descriptor, every frame boundary/CRC and the caller-authenticated
//! native roots. A missing or malformed HWM is FailStop, never a repair invitation.
//!
//! Journal leaves passed to [`JournalRootVerifier`] are event payloads only,
//! never frame lengths or CRC bytes.

use std::fmt;

use crate::earliest_error::MAX_NATIVE_FRAME_BODY_BYTES;
use crate::envelope_v2::NativeHash;
use crate::error::StorageFailure;
use crate::floor_custody::FloorStorageFs;
use crate::group_boundary::{crc32c, Descriptor, Hwm, StorageRole, Tuple};
use crate::log_bootstrap::header_bytes;
use crate::storage::{FenceToken, PublishMode, PublishReceipt, StorageFs, StoragePath};
use crate::wire::{WireError, WireErrorKind};

/// Maximum frames accepted in one ordinary unpublished group (design bound).
pub const MAX_GROUP_FRAMES: u64 = 1024;
/// Maximum unpublished frame bytes in one ordinary group (64 MiB design bound).
pub const MAX_GROUP_FRAME_BYTES: usize = 67_108_864;
const HWM_PROBE_BYTES: usize = 129;
const TAIL_READ_CHUNK_BYTES: usize = 8192;

fn wire_error(kind: WireErrorKind, offset: usize, field: &'static str) -> WireError {
    WireError {
        kind,
        offset,
        field,
    }
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Exact journal-frame validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameError {
    /// Failure kind.
    pub kind: FrameErrorKind,
    /// Zero-based byte offset in the journal image.
    pub offset: u64,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl FrameError {
    fn new(kind: FrameErrorKind, offset: usize, field: &'static str) -> Self {
        Self {
            kind,
            offset: usize_to_u64(offset),
            field,
        }
    }
}

/// Why frame-prefix validation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FrameErrorKind {
    /// The fixed native header is absent or truncated.
    HeaderTruncated,
    /// The fixed native header belongs to another role or is malformed.
    HeaderMismatch,
    /// A frame length is zero, over the native cap, or otherwise impossible.
    FrameLengthInvalid,
    /// Input ends inside a frame length, payload or CRC.
    FrameTruncated,
    /// The frame CRC32C does not match its payload.
    FrameCrcMismatch,
    /// The number of complete frames does not match the tuple.
    CountMismatch,
    /// The byte end does not match the tuple/checkpoint.
    EndMismatch,
    /// A tuple is inconsistent with the native header or empty/nonzero invariant.
    TupleInvalid,
    /// The caller-supplied root verifier produced no root.
    RootUnavailable,
    /// The recomputed native prefix root differs from the tuple.
    RootMismatch,
}

impl FrameErrorKind {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::HeaderTruncated => "ERR_GROUP_HEADER_TRUNCATED",
            Self::HeaderMismatch => "ERR_GROUP_HEADER_MISMATCH",
            Self::FrameLengthInvalid => "ERR_GROUP_FRAME_LENGTH_INVALID",
            Self::FrameTruncated => "ERR_GROUP_FRAME_TRUNCATED",
            Self::FrameCrcMismatch => "ERR_GROUP_FRAME_CRC",
            Self::CountMismatch => "ERR_GROUP_COUNT_MISMATCH",
            Self::EndMismatch => "ERR_GROUP_END_MISMATCH",
            Self::TupleInvalid => "ERR_GROUP_TUPLE_INVALID",
            Self::RootUnavailable => "ERR_GROUP_ROOT_UNAVAILABLE",
            Self::RootMismatch => "ERR_GROUP_ROOT_MISMATCH",
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at journal offset {}:{}",
            self.kind.code(),
            self.offset,
            self.field
        )
    }
}
impl std::error::Error for FrameError {}

/// Errors at the group/HWM storage boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupInstallError {
    /// Caller-supplied group material is internally invalid before storage is touched.
    InvalidInput(&'static str),
    /// Candidate frame bytes are malformed or do not match the descriptor.
    Frame(FrameError),
    /// A storage operation failed for a reason other than a compare-and-publish conflict.
    Storage(StorageFailure),
    /// The descriptor deny generation differs from the externally held lease generation.
    LeaseMismatch {
        /// Generation encoded in the descriptor.
        descriptor: u64,
        /// Generation asserted by the caller's exclusive lease.
        lease: u64,
    },
    /// A compare-and-publish precondition was lost; private staged work must be discarded.
    PublicationConflict(StorageFailure),
    /// `hwm.bin` is absent, so no write may proceed.
    MissingHwm,
    /// `hwm.bin` is malformed, truncated, CRC-invalid or semantically inconsistent.
    TornHwm(WireError),
    /// `journal.log` is absent.
    MissingJournal,
    /// The journal ends before the committed HWM end.
    CommittedJournalTruncated,
    /// The committed journal prefix failed exact frame/root validation.
    InvalidCommittedJournal(FrameError),
    /// The immutable descriptor named by the new mark is absent.
    MissingDescriptor,
    /// The immutable descriptor cannot be decoded.
    InvalidDescriptor(WireError),
    /// The immutable descriptor bytes differ from the exact descriptor being installed.
    DescriptorMismatch,
    /// Bytes exist after the new committed end during exact retry validation.
    TrailingAfterNewMark,
    /// The installed HWM is neither the descriptor's old nor new mark.
    MixedGeneration {
        /// Old mark expected by the descriptor.
        old: Tuple,
        /// New mark expected by the descriptor.
        new: Tuple,
        /// Mark actually installed.
        actual: Tuple,
    },
}

impl GroupInstallError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_GROUP_INSTALL_INVALID_INPUT",
            Self::Frame(error) => error.kind.code(),
            Self::Storage(failure) => failure.code(),
            Self::LeaseMismatch { .. } => "ERR_GROUP_LEASE_MISMATCH",
            Self::PublicationConflict(_) => "ERR_GROUP_PUBLICATION_CONFLICT",
            Self::MissingHwm => "ERR_GROUP_HWM_MISSING",
            Self::TornHwm(_) => "ERR_GROUP_HWM_TORN",
            Self::MissingJournal => "ERR_GROUP_JOURNAL_MISSING",
            Self::CommittedJournalTruncated => "ERR_GROUP_JOURNAL_TRUNCATED",
            Self::InvalidCommittedJournal(error) => error.kind.code(),
            Self::MissingDescriptor => "ERR_GROUP_DESCRIPTOR_MISSING",
            Self::InvalidDescriptor(_) => "ERR_GROUP_DESCRIPTOR_INVALID",
            Self::DescriptorMismatch => "ERR_GROUP_DESCRIPTOR_MISMATCH",
            Self::TrailingAfterNewMark => "ERR_GROUP_TRAILING_AFTER_NEW_MARK",
            Self::MixedGeneration { .. } => "ERR_GROUP_MIXED_GENERATION",
        }
    }

    /// Whether this error is FailStop: writes and reopening for authority use must stop.
    pub const fn is_fail_stop(&self) -> bool {
        matches!(
            self,
            Self::MissingHwm
                | Self::TornHwm(_)
                | Self::MissingJournal
                | Self::CommittedJournalTruncated
                | Self::InvalidCommittedJournal(_)
                | Self::MissingDescriptor
                | Self::InvalidDescriptor(_)
                | Self::DescriptorMismatch
                | Self::TrailingAfterNewMark
                | Self::MixedGeneration { .. }
        )
    }
}

impl fmt::Display for GroupInstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => write!(f, "{}:{field}", self.code()),
            Self::Frame(error) | Self::InvalidCommittedJournal(error) => error.fmt(f),
            Self::Storage(failure) => write!(f, "storage failure: {failure}"),
            Self::LeaseMismatch { descriptor, lease } => write!(
                f,
                "descriptor deny generation {descriptor} differs from lease generation {lease}"
            ),
            Self::PublicationConflict(failure) => {
                write!(f, "publication precondition lost: {failure}")
            }
            Self::MissingHwm => f.write_str("installed HWM is missing"),
            Self::TornHwm(error) => write!(f, "installed HWM is torn: {error}"),
            Self::MissingJournal => f.write_str("installed journal is missing"),
            Self::CommittedJournalTruncated => {
                f.write_str("installed journal ends before the committed HWM")
            }
            Self::MissingDescriptor => f.write_str("descriptor named by the new mark is missing"),
            Self::InvalidDescriptor(error) => write!(f, "stored descriptor is invalid: {error}"),
            Self::DescriptorMismatch => f.write_str("stored descriptor bytes differ"),
            Self::TrailingAfterNewMark => {
                f.write_str("bytes exist after the newly validated committed end")
            }
            Self::MixedGeneration { actual, .. } => write!(
                f,
                "installed HWM count/end {}/{} matches neither descriptor mark",
                actual.count, actual.end
            ),
        }
    }
}
impl std::error::Error for GroupInstallError {}

/// Metadata extension needed for compare-and-publish recovery.
pub trait GroupStorageFs: StorageFs {
    /// Returns current object generation/fence metadata, or `None` when absent.
    fn object_metadata(
        &mut self,
        path: &StoragePath,
    ) -> Result<Option<(u64, FenceToken)>, StorageFailure>;
}

impl<T: FloorStorageFs> GroupStorageFs for T {
    fn object_metadata(
        &mut self,
        path: &StoragePath,
    ) -> Result<Option<(u64, FenceToken)>, StorageFailure> {
        match FloorStorageFs::object_metadata(self, path) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(StorageFailure::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Incremental native journal-prefix root verifier supplied by the sealed owner.
pub trait JournalRootVerifier {
    /// Clears all previously delivered frames.
    fn reset(&mut self);
    /// Adds one complete frame payload at zero-based journal position.
    fn add_frame(&mut self, position: u64, payload: &[u8]);
    /// Root of the frames delivered since `reset`.
    fn root(&self) -> Option<Vec<u8>>;
}

/// Object paths used by the group installer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPaths {
    journal: StoragePath,
    hwm: StoragePath,
    descriptor_directory: StoragePath,
    quarantine_directory: StoragePath,
}

impl GroupPaths {
    /// Constructs distinct paths. The descriptor and quarantine directories may be root.
    pub fn new(
        journal: StoragePath,
        hwm: StoragePath,
        descriptor_directory: StoragePath,
        quarantine_directory: StoragePath,
    ) -> Result<Self, GroupInstallError> {
        if journal.is_root() || hwm.is_root() {
            return Err(GroupInstallError::InvalidInput("paths.fileRoot"));
        }
        if journal == hwm
            || descriptor_directory == journal
            || descriptor_directory == hwm
            || quarantine_directory == journal
            || quarantine_directory == hwm
            || descriptor_directory == quarantine_directory
        {
            return Err(GroupInstallError::InvalidInput("paths.alias"));
        }
        Ok(Self {
            journal,
            hwm,
            descriptor_directory,
            quarantine_directory,
        })
    }

    /// Journal object path.
    pub const fn journal(&self) -> &StoragePath {
        &self.journal
    }
    /// HWM object path.
    pub const fn hwm(&self) -> &StoragePath {
        &self.hwm
    }

    /// Immutable descriptor object path for `descriptor`.
    pub fn descriptor_path(
        &self,
        descriptor: &Descriptor,
    ) -> Result<StoragePath, GroupInstallError> {
        join_path(&self.descriptor_directory, &descriptor_key(descriptor))
    }

    fn boundary_descriptor_path(&self, tuple: &Tuple) -> Result<StoragePath, GroupInstallError> {
        join_path(&self.descriptor_directory, &boundary_key(tuple))
    }

    fn quarantine_tail_path(
        &self,
        descriptor: &Descriptor,
        tail: &[u8],
    ) -> Result<StoragePath, GroupInstallError> {
        let mut key = descriptor_key(descriptor);
        key.push(b"journal-tail".to_vec());
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, tail);
        key.push(lower_hex(digest.as_ref()));
        join_path(&self.quarantine_directory, &key)
    }
}

/// Complete sealed group material accepted by the storage primitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInstallInput {
    descriptor: Descriptor,
    frame_bytes: Vec<u8>,
    lease_deny_generation: u64,
}

impl GroupInstallInput {
    /// Constructs input. `frame_bytes` must be exactly the concatenated frames
    /// from `descriptor.old.end` through `descriptor.new.end`.
    pub const fn new(
        descriptor: Descriptor,
        frame_bytes: Vec<u8>,
        lease_deny_generation: u64,
    ) -> Self {
        Self {
            descriptor,
            frame_bytes,
            lease_deny_generation,
        }
    }

    /// Descriptor committing the transition.
    pub const fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }
    /// Exact concatenated frame bytes for this group.
    pub fn frame_bytes(&self) -> &[u8] {
        &self.frame_bytes
    }
    /// Deny generation held under the caller's exclusive lease.
    pub const fn lease_deny_generation(&self) -> u64 {
        self.lease_deny_generation
    }
}

/// Receipts and recovery facts for a successful installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInstallReport {
    /// Whether the immutable descriptor object was newly created rather than reused.
    pub descriptor_created: bool,
    /// Whether an aborted uncommitted tail was quarantined and truncated before installation.
    pub tail_aborted: bool,
    /// Journal compare-and-publish receipt.
    pub journal_receipt: PublishReceipt,
    /// HWM compare-and-publish receipt.
    pub hwm_receipt: PublishReceipt,
}

/// Installation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupInstallOutcome {
    /// The new mark was installed and validated by this call.
    Installed(GroupInstallReport),
    /// The exact group was already installed and was revalidated byte-for-byte.
    AlreadyInstalled,
}

/// Offline storage primitive for complete sealed groups.
#[derive(Debug)]
pub struct GroupInstaller<S, V> {
    storage: S,
    paths: GroupPaths,
    role: StorageRole,
    native_hash: NativeHash,
    root_verifier: V,
}

impl<S: GroupStorageFs, V: JournalRootVerifier> GroupInstaller<S, V> {
    /// Constructs the primitive for one pinned native role/hash pair.
    pub const fn new(
        storage: S,
        paths: GroupPaths,
        role: StorageRole,
        native_hash: NativeHash,
        root_verifier: V,
    ) -> Self {
        Self {
            storage,
            paths,
            role,
            native_hash,
            root_verifier,
        }
    }

    /// Borrows storage for test or adapter inspection.
    pub const fn storage(&self) -> &S {
        &self.storage
    }
    /// Mutably borrows storage for test or adapter control.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }
    /// Consumes the installer and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Install or exactly retry the complete sealed group.
    pub fn install(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<GroupInstallOutcome, GroupInstallError> {
        self.validate_input(input)?;
        let current = self.read_valid_hwm()?;
        let descriptor = input.descriptor();

        if current.tuple == descriptor.new {
            self.validate_installed_group(descriptor)?;
            let supplied = self.read_group_range(descriptor)?;
            if supplied != input.frame_bytes() {
                return Err(GroupInstallError::InvalidInput("frameBytes.retryMismatch"));
            }
            let hwm_path = self.paths.hwm().clone();
            self.storage
                .sync_dir(&hwm_path.parent())
                .map_err(GroupInstallError::Storage)?;
            return Ok(GroupInstallOutcome::AlreadyInstalled);
        }
        if current.tuple != descriptor.old {
            return Err(GroupInstallError::MixedGeneration {
                old: descriptor.old.clone(),
                new: descriptor.new.clone(),
                actual: current.tuple,
            });
        }

        let old_prefix = self.read_valid_committed_prefix(&current.tuple)?;
        let mut image = old_prefix;
        image.extend_from_slice(input.frame_bytes());
        scan_group_image(
            &image,
            self.role,
            self.native_hash,
            descriptor,
            &mut self.root_verifier,
        )
        .map_err(GroupInstallError::Frame)?;
        if image.len() > self.storage.max_object_bytes() {
            return Err(GroupInstallError::InvalidInput("journal.imageTooLarge"));
        }
        let old_prefix_len = usize::try_from(current.tuple.end)
            .map_err(|_| GroupInstallError::InvalidInput("tuple.endTooLarge"))?;
        self.validate_predecessor(&current.tuple, descriptor)?;
        let old_prefix = image
            .get(..old_prefix_len)
            .ok_or(GroupInstallError::Storage(StorageFailure::Corrupted))?;
        let tail_aborted = self.abort_staged_tail(&current.tuple, old_prefix, descriptor)?;

        let descriptor_bytes = descriptor
            .encode(self.role, self.native_hash)
            .map_err(|_| GroupInstallError::InvalidInput("descriptor.encode"))?;
        let descriptor_path = self.paths.descriptor_path(descriptor)?;
        let descriptor_created = self.install_descriptor(&descriptor_path, &descriptor_bytes)?;

        let journal_metadata = self
            .storage
            .object_metadata(self.paths.journal())
            .map_err(GroupInstallError::Storage)?
            .ok_or(GroupInstallError::MissingJournal)?;
        let journal_receipt = self
            .storage
            .publish(
                self.paths.journal(),
                &image,
                PublishMode::ReplaceExpected {
                    generation: journal_metadata.0,
                    fence: journal_metadata.1,
                },
            )
            .map_err(publication_error)?;
        let journal_path = self.paths.journal().clone();
        self.verify_exact_object(&journal_path, &image)?;
        self.storage
            .sync_dir(&journal_path.parent())
            .map_err(GroupInstallError::Storage)?;

        let new_hwm = Hwm {
            tuple: descriptor.new.clone(),
        };
        let hwm_bytes = new_hwm
            .encode(self.role, self.native_hash)
            .map_err(|_| GroupInstallError::InvalidInput("hwm.encode"))?;
        let hwm_metadata = self
            .storage
            .object_metadata(self.paths.hwm())
            .map_err(GroupInstallError::Storage)?
            .ok_or(GroupInstallError::MissingHwm)?;
        let hwm_receipt = self
            .storage
            .publish(
                self.paths.hwm(),
                &hwm_bytes,
                PublishMode::ReplaceExpected {
                    generation: hwm_metadata.0,
                    fence: hwm_metadata.1,
                },
            )
            .map_err(publication_error)?;
        let hwm_path = self.paths.hwm().clone();
        self.verify_exact_object(&hwm_path, &hwm_bytes)?;
        self.storage
            .sync_dir(&hwm_path.parent())
            .map_err(GroupInstallError::Storage)?;

        self.validate_installed_group(descriptor)?;
        Ok(GroupInstallOutcome::Installed(GroupInstallReport {
            descriptor_created,
            tail_aborted,
            journal_receipt,
            hwm_receipt,
        }))
    }

    fn validate_input(&self, input: &GroupInstallInput) -> Result<(), GroupInstallError> {
        let descriptor = input.descriptor();
        descriptor
            .encode(self.role, self.native_hash)
            .map_err(|_| GroupInstallError::InvalidInput("descriptor.shape"))?;
        if descriptor.old.root.len() != self.native_hash.width()
            || descriptor.new.root.len() != self.native_hash.width()
        {
            return Err(GroupInstallError::InvalidInput("descriptor.rootWidth"));
        }
        let header_len = header_bytes(self.role).len() as u64;
        if descriptor.old.count == 0 {
            if descriptor.old.end != header_len || descriptor.old.root.iter().any(|byte| *byte != 0)
            {
                return Err(GroupInstallError::InvalidInput("descriptor.emptyOldTuple"));
            }
        } else if descriptor.old.root.iter().all(|byte| *byte == 0) {
            return Err(GroupInstallError::InvalidInput("descriptor.zeroOldRoot"));
        }
        if descriptor.new.root.iter().all(|byte| *byte == 0) {
            return Err(GroupInstallError::InvalidInput("descriptor.zeroNewRoot"));
        }
        let frame_count = descriptor
            .new
            .count
            .checked_sub(descriptor.old.count)
            .ok_or(GroupInstallError::InvalidInput("descriptor.frameCount"))?;
        if frame_count == 0 || frame_count > MAX_GROUP_FRAMES {
            return Err(GroupInstallError::InvalidInput("descriptor.frameCount"));
        }
        let byte_count = descriptor
            .new
            .end
            .checked_sub(descriptor.old.end)
            .ok_or(GroupInstallError::InvalidInput("descriptor.end"))?;
        if byte_count == 0 || byte_count > MAX_GROUP_FRAME_BYTES as u64 {
            return Err(GroupInstallError::InvalidInput("descriptor.end"));
        }
        if usize_to_u64(input.frame_bytes().len()) != byte_count {
            return Err(GroupInstallError::InvalidInput("frameBytes.length"));
        }
        if input.lease_deny_generation() != descriptor.deny_generation {
            return Err(GroupInstallError::LeaseMismatch {
                descriptor: descriptor.deny_generation,
                lease: input.lease_deny_generation(),
            });
        }
        Ok(())
    }

    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    fn read_valid_hwm(&mut self) -> Result<Hwm, GroupInstallError> {
        let mut bytes = [0u8; HWM_PROBE_BYTES];
        let mut filled = 0usize;
        while filled < bytes.len() {
            let chunk_len = (bytes.len() - filled).min(self.storage.max_read_bytes());
            if chunk_len == 0 {
                return Err(GroupInstallError::Storage(StorageFailure::BoundsExceeded));
            }
            let read = match self.storage.read_at(
                self.paths.hwm(),
                usize_to_u64(filled),
                &mut bytes[filled..filled + chunk_len],
            ) {
                Ok(read) => read,
                Err(StorageFailure::NotFound) => return Err(GroupInstallError::MissingHwm),
                Err(error) => return Err(GroupInstallError::Storage(error)),
            };
            if read > bytes.len() - filled {
                return Err(GroupInstallError::Storage(StorageFailure::Corrupted));
            }
            if read == 0 {
                break;
            }
            filled += read;
        }
        let hwm_path = self.paths.hwm().clone();
        if self.probe_byte(&hwm_path, usize_to_u64(filled))? {
            return Err(GroupInstallError::TornHwm(wire_error(
                WireErrorKind::TrailingBytes,
                filled,
                "hwm",
            )));
        }
        let hwm = Hwm::decode(&bytes[..filled], self.role, self.native_hash)
            .map_err(GroupInstallError::TornHwm)?;
        Ok(hwm)
    }

    fn read_group_range(&mut self, descriptor: &Descriptor) -> Result<Vec<u8>, GroupInstallError> {
        let start = usize::try_from(descriptor.old.end)
            .map_err(|_| GroupInstallError::InvalidInput("tuple.endTooLarge"))?;
        let end = usize::try_from(descriptor.new.end)
            .map_err(|_| GroupInstallError::InvalidInput("tuple.endTooLarge"))?;
        let full = match read_exact_len(&mut self.storage, self.paths.journal(), end) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(GroupInstallError::CommittedJournalTruncated),
            Err(StorageFailure::NotFound) => return Err(GroupInstallError::MissingJournal),
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        Ok(full
            .get(start..)
            .ok_or(GroupInstallError::Storage(StorageFailure::Corrupted))?
            .to_vec())
    }

    fn validate_predecessor(
        &mut self,
        tuple: &Tuple,
        next: &Descriptor,
    ) -> Result<(), GroupInstallError> {
        if tuple.count == 0 {
            return Ok(());
        }
        let path = self.paths.boundary_descriptor_path(tuple)?;
        let bytes = read_object_bounded(&mut self.storage, &path, 512)?
            .ok_or(GroupInstallError::MissingDescriptor)?;
        let previous = Descriptor::decode(&bytes, self.role, self.native_hash)
            .map_err(GroupInstallError::InvalidDescriptor)?;
        if previous.new != *tuple
            || next.old != previous.new
            || next.deny_generation < previous.deny_generation
        {
            return Err(GroupInstallError::DescriptorMismatch);
        }
        Ok(())
    }

    fn read_valid_committed_prefix(&mut self, tuple: &Tuple) -> Result<Vec<u8>, GroupInstallError> {
        let len = usize::try_from(tuple.end)
            .map_err(|_| GroupInstallError::InvalidInput("tuple.endTooLarge"))?;
        let bytes = match read_exact_len(&mut self.storage, self.paths.journal(), len) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(GroupInstallError::CommittedJournalTruncated),
            Err(StorageFailure::NotFound) => return Err(GroupInstallError::MissingJournal),
            Err(StorageFailure::BoundsExceeded) => {
                return Err(GroupInstallError::CommittedJournalTruncated)
            }
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        scan_committed_image(
            &bytes,
            self.role,
            self.native_hash,
            tuple,
            &mut self.root_verifier,
        )
        .map_err(GroupInstallError::InvalidCommittedJournal)?;
        Ok(bytes)
    }

    fn abort_staged_tail(
        &mut self,
        tuple: &Tuple,
        committed_prefix: &[u8],
        descriptor: &Descriptor,
    ) -> Result<bool, GroupInstallError> {
        let journal_path = self.paths.journal().clone();
        if !self.probe_byte(&journal_path, tuple.end)? {
            return Ok(false);
        }
        let tail = read_tail_bounded(&mut self.storage, self.paths.journal(), tuple.end)?;
        let quarantine_path = self.paths.quarantine_tail_path(descriptor, &tail)?;
        match self.storage.create_exclusive(&quarantine_path, &tail) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {
                self.verify_exact_object(&quarantine_path, &tail)?
            }
            Err(error) => return Err(GroupInstallError::Storage(error)),
        }
        self.storage
            .sync_dir(&quarantine_path.parent())
            .map_err(GroupInstallError::Storage)?;

        let metadata = self
            .storage
            .object_metadata(self.paths.journal())
            .map_err(GroupInstallError::Storage)?
            .ok_or(GroupInstallError::MissingJournal)?;
        self.storage
            .publish(
                self.paths.journal(),
                committed_prefix,
                PublishMode::ReplaceExpected {
                    generation: metadata.0,
                    fence: metadata.1,
                },
            )
            .map_err(publication_error)?;
        self.verify_exact_object(&journal_path, committed_prefix)?;
        self.storage
            .sync_dir(&journal_path.parent())
            .map_err(GroupInstallError::Storage)?;
        Ok(true)
    }

    fn install_descriptor(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<bool, GroupInstallError> {
        let created = match self.storage.create_exclusive(path, bytes) {
            Ok(()) => true,
            Err(StorageFailure::AlreadyExists) => {
                self.verify_exact_object(path, bytes)?;
                false
            }
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        self.verify_exact_object(path, bytes)?;
        self.storage
            .sync_dir(&path.parent())
            .map_err(GroupInstallError::Storage)?;
        Ok(created)
    }

    fn validate_installed_group(
        &mut self,
        descriptor: &Descriptor,
    ) -> Result<(), GroupInstallError> {
        let descriptor_path = self.paths.descriptor_path(descriptor)?;
        let expected_descriptor = descriptor
            .encode(self.role, self.native_hash)
            .map_err(|_| GroupInstallError::InvalidInput("descriptor.encode"))?;
        let stored_descriptor = match read_exact_len(
            &mut self.storage,
            &descriptor_path,
            expected_descriptor.len(),
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Err(GroupInstallError::InvalidDescriptor(wire_error(
                    WireErrorKind::Truncated,
                    0,
                    "descriptor",
                )))
            }
            Err(StorageFailure::NotFound) => return Err(GroupInstallError::MissingDescriptor),
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        if self.probe_byte(&descriptor_path, usize_to_u64(expected_descriptor.len()))? {
            return Err(GroupInstallError::InvalidDescriptor(wire_error(
                WireErrorKind::TrailingBytes,
                expected_descriptor.len(),
                "descriptor",
            )));
        }
        let decoded = Descriptor::decode(&stored_descriptor, self.role, self.native_hash)
            .map_err(GroupInstallError::InvalidDescriptor)?;
        if decoded != *descriptor || stored_descriptor != expected_descriptor {
            return Err(GroupInstallError::DescriptorMismatch);
        }

        let len = usize::try_from(descriptor.new.end)
            .map_err(|_| GroupInstallError::InvalidInput("tuple.endTooLarge"))?;
        let image = match read_exact_len(&mut self.storage, self.paths.journal(), len) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(GroupInstallError::CommittedJournalTruncated),
            Err(StorageFailure::NotFound) => return Err(GroupInstallError::MissingJournal),
            Err(StorageFailure::BoundsExceeded) => {
                return Err(GroupInstallError::CommittedJournalTruncated)
            }
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        scan_group_image(
            &image,
            self.role,
            self.native_hash,
            descriptor,
            &mut self.root_verifier,
        )
        .map_err(GroupInstallError::InvalidCommittedJournal)?;
        let journal_path = self.paths.journal().clone();
        if self.probe_byte(&journal_path, descriptor.new.end)? {
            return Err(GroupInstallError::TrailingAfterNewMark);
        }
        Ok(())
    }

    fn verify_exact_object(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), GroupInstallError> {
        let actual = match read_exact_len(&mut self.storage, path, bytes.len()) {
            Ok(Some(actual)) => actual,
            Ok(None) => return Err(GroupInstallError::Storage(StorageFailure::Corrupted)),
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        if actual != bytes || self.probe_byte(path, usize_to_u64(bytes.len()))? {
            return Err(GroupInstallError::Storage(StorageFailure::Corrupted));
        }
        Ok(())
    }

    fn probe_byte(&mut self, path: &StoragePath, offset: u64) -> Result<bool, GroupInstallError> {
        let mut one = [0u8; 1];
        match self.storage.read_at(path, offset, &mut one) {
            Ok(0) => Ok(false),
            Ok(1) => Ok(true),
            Ok(_) => Err(GroupInstallError::Storage(StorageFailure::Corrupted)),
            Err(StorageFailure::OutOfRange) | Err(StorageFailure::NotFound) => Ok(false),
            Err(error) => Err(GroupInstallError::Storage(error)),
        }
    }
}

fn publication_error(error: StorageFailure) -> GroupInstallError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => GroupInstallError::PublicationConflict(error),
        other => GroupInstallError::Storage(other),
    }
}

fn scan_committed_image<V: JournalRootVerifier>(
    bytes: &[u8],
    role: StorageRole,
    native_hash: NativeHash,
    tuple: &Tuple,
    verifier: &mut V,
) -> Result<(), FrameError> {
    scan_image(bytes, role, native_hash, tuple, &[], verifier)
}

fn scan_group_image<V: JournalRootVerifier>(
    bytes: &[u8],
    role: StorageRole,
    native_hash: NativeHash,
    descriptor: &Descriptor,
    verifier: &mut V,
) -> Result<(), FrameError> {
    scan_image(
        bytes,
        role,
        native_hash,
        &descriptor.new,
        std::slice::from_ref(&descriptor.old),
        verifier,
    )
}

fn scan_image<V: JournalRootVerifier>(
    bytes: &[u8],
    role: StorageRole,
    native_hash: NativeHash,
    final_tuple: &Tuple,
    checkpoints: &[Tuple],
    verifier: &mut V,
) -> Result<(), FrameError> {
    let header = header_bytes(role);
    if bytes.len() < header.len() {
        return Err(FrameError::new(
            FrameErrorKind::HeaderTruncated,
            bytes.len(),
            "header",
        ));
    }
    if bytes.get(..header.len()) != Some(header) {
        return Err(FrameError::new(FrameErrorKind::HeaderMismatch, 0, "header"));
    }
    validate_tuple_shape(final_tuple, header.len(), native_hash)?;
    for checkpoint in checkpoints {
        validate_tuple_shape(checkpoint, header.len(), native_hash)?;
    }
    if usize_to_u64(bytes.len()) != final_tuple.end {
        return Err(FrameError::new(
            FrameErrorKind::EndMismatch,
            bytes.len(),
            "endOffset",
        ));
    }

    verifier.reset();
    let mut offset = header.len();
    let mut count = 0u64;
    check_tuple_checkpoint(
        final_tuple,
        checkpoints,
        count,
        offset,
        native_hash,
        verifier,
    )?;
    while offset < bytes.len() {
        let remaining = bytes.len().saturating_sub(offset);
        if remaining < 4 {
            return Err(FrameError::new(
                FrameErrorKind::FrameTruncated,
                offset,
                "frame.length",
            ));
        }
        let len_end = offset.checked_add(4).ok_or_else(|| {
            FrameError::new(FrameErrorKind::FrameLengthInvalid, offset, "frame.length")
        })?;
        let len_bytes: [u8; 4] = bytes
            .get(offset..len_end)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| {
                FrameError::new(FrameErrorKind::FrameTruncated, offset, "frame.length")
            })?;
        let body_len = usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| {
            FrameError::new(FrameErrorKind::FrameLengthInvalid, offset, "frame.length")
        })?;
        if body_len == 0 || body_len > MAX_NATIVE_FRAME_BODY_BYTES {
            return Err(FrameError::new(
                FrameErrorKind::FrameLengthInvalid,
                offset,
                "frame.length",
            ));
        }
        let frame_len = body_len.checked_add(8).ok_or_else(|| {
            FrameError::new(FrameErrorKind::FrameLengthInvalid, offset, "frame.length")
        })?;
        if frame_len > remaining {
            return Err(FrameError::new(
                FrameErrorKind::FrameTruncated,
                offset,
                "frame.bodyOrCrc",
            ));
        }
        let body_start = offset.checked_add(4).ok_or_else(|| {
            FrameError::new(FrameErrorKind::FrameLengthInvalid, offset, "frame.length")
        })?;
        let body_end = body_start.checked_add(body_len).ok_or_else(|| {
            FrameError::new(FrameErrorKind::FrameLengthInvalid, offset, "frame.length")
        })?;
        let frame_end = body_end.checked_add(4).ok_or_else(|| {
            FrameError::new(FrameErrorKind::FrameLengthInvalid, offset, "frame.length")
        })?;
        let body = bytes.get(body_start..body_end).ok_or_else(|| {
            FrameError::new(FrameErrorKind::FrameTruncated, body_start, "frame.body")
        })?;
        let crc_bytes: [u8; 4] = bytes
            .get(body_end..frame_end)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| {
                FrameError::new(FrameErrorKind::FrameTruncated, body_end, "frame.crc")
            })?;
        if crc32c(body) != u32::from_be_bytes(crc_bytes) {
            return Err(FrameError::new(
                FrameErrorKind::FrameCrcMismatch,
                body_end,
                "frame.crc",
            ));
        }
        verifier.add_frame(count, body);
        count = count.checked_add(1).ok_or_else(|| {
            FrameError::new(FrameErrorKind::CountMismatch, frame_end, "frameCount")
        })?;
        offset = frame_end;
        check_tuple_checkpoint(
            final_tuple,
            checkpoints,
            count,
            offset,
            native_hash,
            verifier,
        )?;
    }

    if count != final_tuple.count {
        return Err(FrameError::new(
            FrameErrorKind::CountMismatch,
            offset,
            "frameCount",
        ));
    }
    check_root(final_tuple, count, native_hash, verifier, offset)
}

fn validate_tuple_shape(
    tuple: &Tuple,
    header_len: usize,
    native_hash: NativeHash,
) -> Result<(), FrameError> {
    if tuple.root.len() != native_hash.width() {
        return Err(FrameError::new(FrameErrorKind::TupleInvalid, 20, "root"));
    }
    if tuple.count == 0 {
        if tuple.end != usize_to_u64(header_len) || tuple.root.iter().any(|byte| *byte != 0) {
            return Err(FrameError::new(
                FrameErrorKind::TupleInvalid,
                4,
                "frameCount",
            ));
        }
    } else {
        if tuple.end <= usize_to_u64(header_len) {
            return Err(FrameError::new(
                FrameErrorKind::TupleInvalid,
                12,
                "endOffset",
            ));
        }
        if tuple.root.iter().all(|byte| *byte == 0) {
            return Err(FrameError::new(FrameErrorKind::TupleInvalid, 20, "root"));
        }
    }
    Ok(())
}

fn check_tuple_checkpoint<V: JournalRootVerifier>(
    final_tuple: &Tuple,
    checkpoints: &[Tuple],
    count: u64,
    offset: usize,
    native_hash: NativeHash,
    verifier: &V,
) -> Result<(), FrameError> {
    for checkpoint in checkpoints {
        if checkpoint.count == count {
            if usize_to_u64(offset) != checkpoint.end {
                return Err(FrameError::new(
                    FrameErrorKind::EndMismatch,
                    offset,
                    "oldEndOffset",
                ));
            }
            check_root(checkpoint, count, native_hash, verifier, offset)?;
        }
    }
    if final_tuple.count == count && usize_to_u64(offset) != final_tuple.end {
        return Err(FrameError::new(
            FrameErrorKind::EndMismatch,
            offset,
            "endOffset",
        ));
    }
    Ok(())
}

fn check_root<V: JournalRootVerifier>(
    tuple: &Tuple,
    count: u64,
    native_hash: NativeHash,
    verifier: &V,
    offset: usize,
) -> Result<(), FrameError> {
    if count == 0 {
        return if tuple.root.iter().all(|byte| *byte == 0) {
            Ok(())
        } else {
            Err(FrameError::new(
                FrameErrorKind::RootMismatch,
                offset,
                "root",
            ))
        };
    }
    if tuple.root.len() != native_hash.width() {
        return Err(FrameError::new(
            FrameErrorKind::TupleInvalid,
            offset,
            "root",
        ));
    }
    let root = verifier
        .root()
        .ok_or_else(|| FrameError::new(FrameErrorKind::RootUnavailable, offset, "root"))?;
    if root == tuple.root {
        Ok(())
    } else {
        Err(FrameError::new(
            FrameErrorKind::RootMismatch,
            offset,
            "root",
        ))
    }
}

#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
fn read_exact_len(
    storage: &mut impl StorageFs,
    path: &StoragePath,
    len: usize,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    if len > storage.max_object_bytes() {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut out = Vec::new();
    let max_read = TAIL_READ_CHUNK_BYTES.min(storage.max_read_bytes());
    if max_read == 0 {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut filled = 0usize;
    while filled < len {
        let remaining = len - filled;
        let chunk_len = remaining.min(max_read);
        let mut chunk = vec![0u8; chunk_len];
        let read = storage.read_at(path, usize_to_u64(filled), &mut chunk)?;
        if read == 0 {
            return Ok(None);
        }
        if read > chunk.len() {
            return Err(StorageFailure::Corrupted);
        }
        out.try_reserve(read)
            .map_err(|_| StorageFailure::BoundsExceeded)?;
        out.extend_from_slice(chunk.get(..read).ok_or(StorageFailure::Corrupted)?);
        filled = filled
            .checked_add(read)
            .ok_or(StorageFailure::BoundsExceeded)?;
    }
    Ok(Some(out))
}

fn read_object_bounded(
    storage: &mut impl StorageFs,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, GroupInstallError> {
    let mut out = Vec::new();
    loop {
        let chunk_len = 128usize.min(storage.max_read_bytes());
        if chunk_len == 0 {
            return Err(GroupInstallError::Storage(StorageFailure::BoundsExceeded));
        }
        let mut chunk = vec![0u8; chunk_len];
        let offset = usize_to_u64(out.len());
        let read = match storage.read_at(path, offset, &mut chunk) {
            Ok(read) => read,
            Err(StorageFailure::NotFound) if out.is_empty() => return Ok(None),
            Err(error) => return Err(GroupInstallError::Storage(error)),
        };
        if read == 0 {
            return Ok(Some(out));
        }
        if read > chunk.len() || out.len().checked_add(read).is_none_or(|len| len > limit) {
            return Err(GroupInstallError::InvalidDescriptor(wire_error(
                WireErrorKind::Malformed,
                out.len(),
                "descriptor",
            )));
        }
        out.try_reserve(read)
            .map_err(|_| GroupInstallError::Storage(StorageFailure::BoundsExceeded))?;
        out.extend_from_slice(
            chunk
                .get(..read)
                .ok_or(GroupInstallError::Storage(StorageFailure::Corrupted))?,
        );
    }
}

fn read_tail_bounded(
    storage: &mut impl StorageFs,
    path: &StoragePath,
    start: u64,
) -> Result<Vec<u8>, GroupInstallError> {
    let mut out = Vec::new();
    let chunk_len = TAIL_READ_CHUNK_BYTES.min(storage.max_read_bytes());
    if chunk_len == 0 {
        return Err(GroupInstallError::Storage(StorageFailure::BoundsExceeded));
    }
    loop {
        let mut chunk = vec![0u8; chunk_len];
        let offset = start
            .checked_add(usize_to_u64(out.len()))
            .ok_or(GroupInstallError::Storage(StorageFailure::BoundsExceeded))?;
        let read = storage
            .read_at(path, offset, &mut chunk)
            .map_err(GroupInstallError::Storage)?;
        if read == 0 {
            return Ok(out);
        }
        if read > chunk.len() {
            return Err(GroupInstallError::Storage(StorageFailure::Corrupted));
        }
        let bytes = chunk
            .get(..read)
            .ok_or(GroupInstallError::Storage(StorageFailure::Corrupted))?;
        out.extend_from_slice(bytes);
        if out.len() > MAX_GROUP_FRAME_BYTES {
            return Err(GroupInstallError::Storage(StorageFailure::BoundsExceeded));
        }
    }
}

fn join_path(base: &StoragePath, segments: &[Vec<u8>]) -> Result<StoragePath, GroupInstallError> {
    let mut bytes = base.as_bytes();
    for segment in segments {
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(segment);
    }
    StoragePath::parse(&bytes).map_err(|_| GroupInstallError::InvalidInput("paths.tooLong"))
}

fn descriptor_key(descriptor: &Descriptor) -> Vec<Vec<u8>> {
    vec![
        descriptor.new.count.to_string().into_bytes(),
        descriptor.new.end.to_string().into_bytes(),
        lower_hex(&descriptor.new.root),
    ]
}

fn boundary_key(tuple: &Tuple) -> Vec<Vec<u8>> {
    vec![
        tuple.count.to_string().into_bytes(),
        tuple.end.to_string().into_bytes(),
        lower_hex(&tuple.root),
    ]
}

fn lower_hex(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        if let Some(value) = HEX.get(high) {
            out.push(*value);
        }
        if let Some(value) = HEX.get(low) {
            out.push(*value);
        }
    }
    out
}
