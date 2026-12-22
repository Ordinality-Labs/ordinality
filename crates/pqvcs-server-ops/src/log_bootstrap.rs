//! Native server-log bootstrap/header recovery (M4 task 3.2).
//!
//! A native M4 framed log starts with exactly one immutable header: the
//! 16-byte native-A header approved by Ballot 1A, or the 17-byte native-B
//! reversal-contingency header. The role is never sniffed from storage. It is
//! selected from the signed genesis `storageRole` and the independently
//! provisioned pin role by [`select_storage_role`]; a CRC-valid file for the
//! other role is a cross-role restart and fails closed.
//!
//! Empty initialization is a staged, no-replace transaction over [`StorageFs`]:
//! create the unsigned header in the caller's exclusive staging path, sync that
//! staging parent, no-replace publish `journal.log`, verify the winner, sync
//! its parent, then do the same for the canonical empty `hwm.bin`. Exact retry
//! after a crash reuses byte-identical staging and converges. Staging is never
//! opened as a journal, malformed staging is a conflict, and storage has no
//! delete primitive with which a loser may remove another attempt.
//!
//! A zero-length installed journal is a truncated header, never an empty log.
//! A valid header-only journal with an empty HWM is not authority. It may be
//! opened only as positively identified new initialization; if the caller's
//! recovered state says the log was active, opening fails closed. This module
//! does not parse frames or decide that a nonempty log is authoritative: that
//! belongs to the group/HWM verifier.

use std::fmt;

use crate::envelope_v2::NativeHash;
use crate::group_boundary::{crc32c, Hwm, StorageRole, Tuple};
use pqvcs_server_error::error::{BackendError, BackendErrorKind, DomainError, StorageFailure};
use pqvcs_server_foundation::storage::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};

/// Canonical native-A header bytes approved by Ballot 1A.
pub const NATIVE_A_HEADER: [u8; 16] = [
    0x50, 0x51, 0x56, 0x43, 0x53, 0x4c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xcb, 0x02, 0x73, 0x52,
];

/// Canonical native-B reversal-contingency header bytes.
pub const NATIVE_B_HEADER: [u8; 17] = [
    0x50, 0x51, 0x56, 0x43, 0x53, 0x4c, 0x4f, 0x47, 0x00, 0x00, 0x01, 0x00, 0x00, 0x09, 0xeb, 0xef,
    0x87,
];

/// Length of the staging/journal probe: the larger header plus one byte, so a
/// header-only file is distinguished from a file that has any frame byte.
const HEADER_PROBE_BYTES: usize = 18;
/// HWMs are 72 or 88 bytes. A larger probe proves trailing bytes without
/// needing a file-length operation that `StorageFs` deliberately does not have.
const HWM_PROBE_BYTES: usize = 129;

const A_MAGIC: &[u8] = b"PQVCSL\0";
const B_MAGIC: &[u8] = b"PQVCSLOG\0";

fn err_at(kind: WireErrorKind, field: &'static str, offset: usize) -> WireError {
    WireError {
        kind,
        offset,
        field,
    }
}

fn role_from_u64(value: u64, field: &'static str) -> Result<StorageRole, WireError> {
    match value {
        1 => Ok(StorageRole::A),
        2 => Ok(StorageRole::B),
        _ => Err(err_at(WireErrorKind::InvalidValue, field, 0)),
    }
}

/// Selects the only native storage role that may be used for creation,
/// recovery or restart.
///
/// `signed_role` is the `storageRole` inside the validated signed genesis and
/// `provisioned_role` is the independently provisioned pin role. Both use the
/// wire values 1 for native-A and 2 for native-B. Unknown values are
/// `InvalidValue`; two valid but different roles are `ScopeMismatch`, so a
/// valid file cannot be reinterpreted across the A/B boundary.
pub fn select_storage_role(
    signed_role: u64,
    provisioned_role: u64,
) -> Result<StorageRole, WireError> {
    let signed = role_from_u64(signed_role, "signedStorageRole")?;
    let provisioned = role_from_u64(provisioned_role, "provisionedStorageRole")?;
    if signed == provisioned {
        Ok(signed)
    } else {
        Err(err_at(WireErrorKind::ScopeMismatch, "storageRole", 0))
    }
}

/// The fixed canonical header for `role`.
pub fn header_bytes(role: StorageRole) -> &'static [u8] {
    match role {
        StorageRole::A => &NATIVE_A_HEADER,
        StorageRole::B => &NATIVE_B_HEADER,
    }
}

/// Role header length as a `usize` for slice operations.
pub const fn header_len(role: StorageRole) -> usize {
    match role {
        StorageRole::A => 16,
        StorageRole::B => 17,
    }
}

#[derive(Debug, Clone, Copy)]
struct HeaderLayout {
    magic: &'static [u8],
    version_start: usize,
    version_end: usize,
    version_error_offset: usize,
    flags_start: usize,
    flags_end: usize,
    crc_input_end: usize,
    crc_start: usize,
    crc_end: usize,
}

fn layout(role: StorageRole) -> HeaderLayout {
    match role {
        StorageRole::A => HeaderLayout {
            magic: A_MAGIC,
            version_start: 7,
            version_end: 8,
            version_error_offset: 7,
            flags_start: 8,
            flags_end: 12,
            crc_input_end: 12,
            crc_start: 12,
            crc_end: 16,
        },
        StorageRole::B => HeaderLayout {
            magic: B_MAGIC,
            version_start: 9,
            version_end: 11,
            version_error_offset: 10,
            flags_start: 11,
            flags_end: 13,
            crc_input_end: 13,
            crc_start: 13,
            crc_end: 17,
        },
    }
}

fn required<'a>(
    bytes: &'a [u8],
    start: usize,
    end: usize,
    field: &'static str,
) -> Result<&'a [u8], WireError> {
    if bytes.len() < end {
        return Err(err_at(WireErrorKind::Truncated, field, bytes.len()));
    }
    bytes
        .get(start..end)
        .ok_or(err_at(WireErrorKind::Truncated, field, bytes.len()))
}

/// Validates the fixed header prefix for the already selected role.
///
/// This is deliberately a prefix decoder because frames begin immediately
/// after the header. It performs no v1 sniffing and no A/B fallback. A complete
/// canonical header for the non-selected native role is `ScopeMismatch` at
/// byte zero. Other failures use the fixed-field positions: bad magic is
/// `UnknownRecord` at 0; bad version/flags/CRC are `InvalidValue` at their
/// first decisive byte; short input is `Truncated` at the input length.
pub fn decode_header_prefix(bytes: &[u8], role: StorageRole) -> Result<(), WireError> {
    if bytes.is_empty() {
        return Err(err_at(WireErrorKind::Truncated, "header", 0));
    }
    let other_role = match role {
        StorageRole::A => StorageRole::B,
        StorageRole::B => StorageRole::A,
    };
    if bytes.starts_with(header_bytes(other_role)) {
        return Err(err_at(WireErrorKind::ScopeMismatch, "storageRole", 0));
    }

    let layout = layout(role);
    if bytes.len() < layout.magic.len() {
        if layout.magic.starts_with(bytes) {
            return Err(err_at(WireErrorKind::Truncated, "magic", bytes.len()));
        }
        return Err(err_at(WireErrorKind::UnknownRecord, "magic", 0));
    }
    if !bytes.starts_with(layout.magic) {
        return Err(err_at(WireErrorKind::UnknownRecord, "magic", 0));
    }

    let version = required(bytes, layout.version_start, layout.version_end, "version")?;
    let version_valid = match role {
        StorageRole::A => version == [1],
        StorageRole::B => version == [0, 1],
    };
    if !version_valid {
        return Err(err_at(
            WireErrorKind::InvalidValue,
            "version",
            layout.version_error_offset,
        ));
    }

    let flags = required(bytes, layout.flags_start, layout.flags_end, "flags")?;
    for (index, byte) in flags.iter().enumerate() {
        if *byte != 0 {
            return Err(err_at(
                WireErrorKind::InvalidValue,
                "flags",
                layout.flags_start.saturating_add(index),
            ));
        }
    }

    let covered = required(bytes, 0, layout.crc_input_end, "crc")?;
    let stored = required(bytes, layout.crc_start, layout.crc_end, "crc")?;
    let expected = crc32c(covered).to_be_bytes();
    if stored != expected.as_slice() {
        return Err(err_at(WireErrorKind::InvalidValue, "crc", layout.crc_start));
    }

    Ok(())
}

/// The canonical empty high-water mark for a role and native hash width.
pub fn empty_hwm(role: StorageRole, hash: NativeHash) -> Hwm {
    Hwm {
        tuple: Tuple {
            count: 0,
            end: role.header_len(),
            root: vec![0; hash.width()],
        },
    }
}

/// Canonical `hwm.bin` bytes for empty initialization.
pub fn empty_hwm_bytes(role: StorageRole, hash: NativeHash) -> Result<Vec<u8>, WireError> {
    empty_hwm(role, hash).encode(role, hash)
}

fn push_hex_digit(out: &mut String, nibble: u8) {
    let digit = match nibble {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        9 => '9',
        10 => 'a',
        11 => 'b',
        12 => 'c',
        13 => 'd',
        14 => 'e',
        _ => 'f',
    };
    out.push(digit);
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        push_hex_digit(out, byte >> 4);
        push_hex_digit(out, byte & 0x0f);
    }
}

/// Caller-supplied unique nonce naming one unsigned bootstrap staging attempt.
///
/// The nonce names an attempt but carries no authority. An exact retry may
/// reuse it; recovery after malformed or zero-length staging uses a fresh
/// nonce because the storage contract intentionally has no delete primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogBootstrapNonce([u8; 16]);

impl LogBootstrapNonce {
    /// Length of the nonce in bytes.
    pub const LEN: usize = 16;

    /// Wraps nonce bytes supplied by the caller.
    pub const fn from_array(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Deterministic nonce whose final eight bytes are `value` in big-endian.
    /// This is for deterministic tests and simulations, not production unique
    /// allocation policy.
    pub const fn from_u64(value: u64) -> Self {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = value.to_be_bytes();
        Self([0, 0, 0, 0, 0, 0, 0, 0, b0, b1, b2, b3, b4, b5, b6, b7])
    }

    /// Raw nonce bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hexadecimal form used in staging path names.
    pub fn hex(&self) -> String {
        let mut out = String::new();
        push_hex(&mut out, &self.0);
        out
    }
}

fn child_path(parent: &StoragePath, child: &[u8]) -> Result<StoragePath, DomainError> {
    let mut bytes = parent.as_bytes();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(child);
    StoragePath::parse(&bytes)
}

/// Storage paths participating in one log bootstrap.
///
/// `journal` and `hwm` are the installed objects. `staging` is an exclusive
/// unsigned temporary object supplied for this initialization attempt. It is
/// never a fallback journal and is never served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogBootstrapPaths {
    journal: StoragePath,
    hwm: StoragePath,
    staging: StoragePath,
}

impl LogBootstrapPaths {
    /// Constructs paths for `journal.log` and `hwm.bin` below `directory`,
    /// with the complete staging object path supplied separately.
    pub fn new(directory: &StoragePath, staging: &StoragePath) -> Result<Self, DomainError> {
        let journal = child_path(directory, b"journal.log")?;
        let hwm = child_path(directory, b"hwm.bin")?;
        if staging == &journal || staging == &hwm {
            return Err(DomainError::refused(
                pqvcs_server_error::error::RefusalReason::InvalidStoragePath,
            ));
        }
        Ok(Self {
            journal,
            hwm,
            staging: staging.clone(),
        })
    }

    /// Constructs the standard authority-log paths for a 16-byte authority
    /// domain identifier and caller-supplied bootstrap nonce.
    ///
    /// The upload ID is `log-bootstrap-<domain>-<nonce>` under the design's
    /// root `staging/` namespace. The nonce makes independent attempts distinct
    /// while keeping every attempt observable and unsigned.
    pub fn authority(domain: [u8; 16], nonce: LogBootstrapNonce) -> Result<Self, DomainError> {
        let mut directory_text = String::from("authority/");
        push_hex(&mut directory_text, &domain);
        let directory = StoragePath::parse(directory_text.as_bytes())?;

        let mut staging_text = String::from("staging/log-bootstrap-");
        push_hex(&mut staging_text, &domain);
        staging_text.push('-');
        push_hex(&mut staging_text, nonce.as_bytes());
        let staging = StoragePath::parse(staging_text.as_bytes())?;

        Self::new(&directory, &staging)
    }

    /// Installed framed journal path.
    pub const fn journal(&self) -> &StoragePath {
        &self.journal
    }

    /// Installed high-water mark path.
    pub const fn hwm(&self) -> &StoragePath {
        &self.hwm
    }

    /// Exclusive unsigned staging path.
    pub const fn staging(&self) -> &StoragePath {
        &self.staging
    }
}

/// Caller-authenticated recovery state for a read-only open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogActivation {
    /// Positively identified new initialization: no pins, receipts,
    /// checkpoints or other evidence imply that any frame ever existed.
    NewInitialization,
    /// Recovered state says this log was previously active or any evidence
    /// implies frames existed. A header-only log is lost data, not emptiness.
    Active,
}

/// Result of a read-only validated open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedLog {
    /// Valid header plus canonical empty HWM in positively identified new
    /// initialization. This is not authority and must never be served as a
    /// genesis, checkpoint or replacement empty log.
    EmptyNewInitialization(Tuple),
    /// The journal has at least one frame byte and the installed HWM names a
    /// nonempty tuple. Frame verification and authority decisions are outside
    /// this bootstrap layer.
    FramesPresent(Tuple),
}

/// Accounting for one empty-install call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InstallOutcome {
    /// Whether this call created the unsigned staging object.
    pub staging_created: bool,
    /// Whether this call reused byte-identical pre-existing staging.
    pub staging_reused: bool,
    /// Whether this call no-replace published the journal header.
    pub journal_created: bool,
    /// Whether this call no-replace published the empty HWM.
    pub hwm_created: bool,
}

/// Bootstrap/open failure for native server logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogBootstrapError {
    /// The storage adapter failed.
    Storage(StorageFailure),
    /// A bootstrap path could not be constructed within storage-path rules.
    Path(DomainError),
    /// The installed journal header failed strict validation.
    Header(WireError),
    /// The installed HWM failed strict validation.
    Hwm(WireError),
    /// The installed journal is absent. Unsigned staging does not fill this role.
    MissingJournal,
    /// The journal exists but `hwm.bin` is absent.
    MissingHwm,
    /// Journal frame presence and the HWM tuple disagree.
    InconsistentHwm,
    /// Recovered state says the log was active, but only empty header/HWM state exists.
    ActiveHeaderOnly,
    /// Pre-existing unsigned staging differs from the canonical header bytes.
    StagingConflict,
    /// An installed winner conflicts with empty initialization and is never replaced.
    InstalledConflict,
}

impl LogBootstrapError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Storage(failure) => failure.code(),
            Self::Path(error) => error.code(),
            Self::Header(error) | Self::Hwm(error) => error.kind.code(),
            Self::MissingJournal => "ERR_LOG_BOOTSTRAP_MISSING_JOURNAL",
            Self::MissingHwm => "ERR_LOG_BOOTSTRAP_MISSING_HWM",
            Self::InconsistentHwm => "ERR_LOG_BOOTSTRAP_INCONSISTENT_HWM",
            Self::ActiveHeaderOnly => "ERR_LOG_BOOTSTRAP_ACTIVE_HEADER_ONLY",
            Self::StagingConflict => "ERR_LOG_BOOTSTRAP_STAGING_CONFLICT",
            Self::InstalledConflict => "ERR_LOG_BOOTSTRAP_INSTALLED_CONFLICT",
        }
    }
}

impl fmt::Display for LogBootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(failure) => write!(f, "storage failure: {failure}"),
            Self::Path(error) => write!(f, "invalid bootstrap path: {error}"),
            Self::Header(error) => write!(f, "journal header: {error}"),
            Self::Hwm(error) => write!(f, "hwm: {error}"),
            Self::MissingJournal
            | Self::MissingHwm
            | Self::InconsistentHwm
            | Self::ActiveHeaderOnly
            | Self::StagingConflict
            | Self::InstalledConflict => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for LogBootstrapError {}

fn protocol_violation() -> LogBootstrapError {
    LogBootstrapError::Storage(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )))
}

/// Native log bootstrap/open operations over one storage adapter.
#[derive(Debug, Clone)]
pub struct LogBootstrap<S> {
    storage: S,
    paths: LogBootstrapPaths,
    role: StorageRole,
    hash: NativeHash,
}

impl<S> LogBootstrap<S> {
    /// Creates a bootstrap boundary for the already selected role and hash.
    pub const fn new(
        storage: S,
        paths: LogBootstrapPaths,
        role: StorageRole,
        hash: NativeHash,
    ) -> Self {
        Self {
            storage,
            paths,
            role,
            hash,
        }
    }

    /// Configured paths.
    pub const fn paths(&self) -> &LogBootstrapPaths {
        &self.paths
    }

    /// Signed/provisioned native storage role.
    pub const fn role(&self) -> StorageRole {
        self.role
    }

    /// Native hash width used by the HWM.
    pub const fn hash(&self) -> NativeHash {
        self.hash
    }

    /// Borrows the storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the storage adapter.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the bootstrap boundary and returns the storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }
}

impl<S: StorageFs> LogBootstrap<S> {
    fn read_prefix(
        &mut self,
        path: &StoragePath,
        buf: &mut [u8],
    ) -> Result<Vec<u8>, LogBootstrapError> {
        let count = self
            .storage
            .read_at(path, 0, buf)
            .map_err(LogBootstrapError::Storage)?;
        if count > buf.len() {
            return Err(protocol_violation());
        }
        let bytes = buf.get(..count).ok_or_else(protocol_violation)?;
        Ok(bytes.to_vec())
    }

    fn canonical_empty_hwm(&self) -> Result<Vec<u8>, LogBootstrapError> {
        empty_hwm_bytes(self.role, self.hash).map_err(LogBootstrapError::Hwm)
    }

    fn verify_empty_journal(&mut self) -> Result<(), LogBootstrapError> {
        let mut probe = [0u8; HEADER_PROBE_BYTES];
        let path = self.paths.journal().clone();
        let bytes = self.read_prefix(&path, &mut probe)?;
        decode_header_prefix(&bytes, self.role).map_err(LogBootstrapError::Header)?;
        if bytes.len() != header_len(self.role) {
            return Err(LogBootstrapError::InstalledConflict);
        }
        Ok(())
    }

    fn verify_empty_hwm(&mut self) -> Result<(), LogBootstrapError> {
        let mut probe = [0u8; HWM_PROBE_BYTES];
        let path = self.paths.hwm().clone();
        let bytes = self.read_prefix(&path, &mut probe)?;
        let hwm = Hwm::decode(&bytes, self.role, self.hash).map_err(LogBootstrapError::Hwm)?;
        if hwm == empty_hwm(self.role, self.hash) {
            Ok(())
        } else {
            Err(LogBootstrapError::InstalledConflict)
        }
    }

    /// Installs empty native-log state with exclusive staging and no-replace
    /// publication. Exact retry is crash-safe; malformed staging, cross-role
    /// winners, nonempty journals and nonempty HWMs fail closed without rewrite.
    pub fn install_empty(&mut self) -> Result<InstallOutcome, LogBootstrapError> {
        let header = header_bytes(self.role);
        let hwm_bytes = self.canonical_empty_hwm()?;
        let mut outcome = InstallOutcome::default();

        match self.storage.create_exclusive(self.paths.staging(), header) {
            Ok(()) => outcome.staging_created = true,
            Err(StorageFailure::AlreadyExists) => {
                let mut probe = [0u8; HEADER_PROBE_BYTES];
                let path = self.paths.staging().clone();
                let staged = self.read_prefix(&path, &mut probe)?;
                if staged.as_slice() != header {
                    return Err(LogBootstrapError::StagingConflict);
                }
                outcome.staging_reused = true;
            }
            Err(failure) => return Err(LogBootstrapError::Storage(failure)),
        }
        self.storage
            .sync_dir(&self.paths.staging().parent())
            .map_err(LogBootstrapError::Storage)?;

        // A durable HWM without a journal cannot be produced by our publication
        // order. Do not create the missing journal and turn that orphan into a
        // seemingly valid empty installation. Recheck the journal to allow a
        // concurrent initializer that published it during this check.
        let mut hwm_probe = [0u8; HWM_PROBE_BYTES];
        let hwm_path = self.paths.hwm().clone();
        match self.read_prefix(&hwm_path, &mut hwm_probe) {
            Ok(_) => {
                let mut journal_probe = [0u8; HEADER_PROBE_BYTES];
                let journal_path = self.paths.journal().clone();
                match self.read_prefix(&journal_path, &mut journal_probe) {
                    Ok(_) => {}
                    Err(LogBootstrapError::Storage(StorageFailure::NotFound)) => {
                        return Err(LogBootstrapError::InstalledConflict)
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(LogBootstrapError::Storage(StorageFailure::NotFound)) => {}
            Err(error) => return Err(error),
        }

        match self
            .storage
            .publish(self.paths.journal(), header, PublishMode::NoReplace)
        {
            Ok(_) => outcome.journal_created = true,
            Err(StorageFailure::AlreadyExists) => {}
            Err(failure) => return Err(LogBootstrapError::Storage(failure)),
        }
        self.verify_empty_journal()?;
        self.storage
            .sync_dir(&self.paths.journal().parent())
            .map_err(LogBootstrapError::Storage)?;

        match self
            .storage
            .publish(self.paths.hwm(), &hwm_bytes, PublishMode::NoReplace)
        {
            Ok(_) => outcome.hwm_created = true,
            Err(StorageFailure::AlreadyExists) => {}
            Err(failure) => return Err(LogBootstrapError::Storage(failure)),
        }
        self.verify_empty_hwm()?;
        self.storage
            .sync_dir(&self.paths.hwm().parent())
            .map_err(LogBootstrapError::Storage)?;

        Ok(outcome)
    }

    /// Opens installed state read-only and validates the selected-role header
    /// plus installed HWM. It never repairs, truncates, scans ahead or serves
    /// the staging file.
    pub fn open(&mut self, activation: LogActivation) -> Result<OpenedLog, LogBootstrapError> {
        let mut journal_probe = [0u8; HEADER_PROBE_BYTES];
        let journal_path = self.paths.journal().clone();
        let journal = match self.read_prefix(&journal_path, &mut journal_probe) {
            Ok(bytes) => bytes,
            Err(LogBootstrapError::Storage(StorageFailure::NotFound)) => {
                return Err(LogBootstrapError::MissingJournal)
            }
            Err(error) => return Err(error),
        };
        decode_header_prefix(&journal, self.role).map_err(LogBootstrapError::Header)?;
        let frames_present = journal.len() > header_len(self.role);

        let mut hwm_probe = [0u8; HWM_PROBE_BYTES];
        let hwm_path = self.paths.hwm().clone();
        let hwm_bytes = match self.read_prefix(&hwm_path, &mut hwm_probe) {
            Ok(bytes) => bytes,
            Err(LogBootstrapError::Storage(StorageFailure::NotFound)) => {
                return Err(LogBootstrapError::MissingHwm)
            }
            Err(error) => return Err(error),
        };
        let hwm = Hwm::decode(&hwm_bytes, self.role, self.hash).map_err(LogBootstrapError::Hwm)?;
        let tuple = hwm.tuple;

        if tuple.count == 0 {
            if frames_present {
                return Err(LogBootstrapError::InconsistentHwm);
            }
            match activation {
                LogActivation::NewInitialization => Ok(OpenedLog::EmptyNewInitialization(tuple)),
                LogActivation::Active => Err(LogBootstrapError::ActiveHeaderOnly),
            }
        } else if frames_present {
            Ok(OpenedLog::FramesPresent(tuple))
        } else {
            Err(LogBootstrapError::InconsistentHwm)
        }
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13: native header and empty-HWM strict bytes
    use super::*;

    fn hex_bytes(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn refusal(error: WireError) -> (WireErrorKind, usize, &'static str) {
        (error.kind, error.offset, error.field)
    }

    #[test]
    fn at13_header_golden_bytes_crcs_and_prefix_rules_are_stable() {
        assert_eq!(
            header_bytes(StorageRole::A),
            hex_bytes("50515643534c000100000000cb027352")
        );
        assert_eq!(
            header_bytes(StorageRole::B),
            hex_bytes("50515643534c4f47000001000009ebef87")
        );
        assert_eq!(crc32c(&NATIVE_A_HEADER[..12]), 0xcb02_7352);
        assert_eq!(crc32c(&NATIVE_B_HEADER[..13]), 0x09eb_ef87);
        assert_eq!(
            decode_header_prefix(&NATIVE_A_HEADER, StorageRole::A),
            Ok(())
        );
        assert_eq!(
            decode_header_prefix(&NATIVE_B_HEADER, StorageRole::B),
            Ok(())
        );
        let mut framed = NATIVE_A_HEADER.to_vec();
        framed.extend_from_slice(&[0, 0, 0, 1, b'x']);
        assert_eq!(decode_header_prefix(&framed, StorageRole::A), Ok(()));
    }

    #[test]
    fn at13_empty_hwm_golden_crcs_and_lengths_are_stable() {
        let cases = [
            (StorageRole::A, NativeHash::Sha384, 72usize, 0xb48d_b298u32),
            (StorageRole::A, NativeHash::Sha512, 88, 0xca55_980f),
            (StorageRole::B, NativeHash::Sha384, 72, 0x730b_0c9a),
            (StorageRole::B, NativeHash::Sha512, 88, 0x2b1a_e617),
        ];
        for (role, hash, len, crc) in cases {
            let bytes = empty_hwm_bytes(role, hash).expect("valid empty hwm");
            assert_eq!(bytes.len(), len);
            assert_eq!(bytes[len - 4..], crc.to_be_bytes());
            assert_eq!(
                Hwm::decode(&bytes, role, hash).expect("decode"),
                empty_hwm(role, hash)
            );
        }
    }

    #[test]
    fn at13_header_single_field_mutants_report_exact_refusals() {
        let good = header_bytes(StorageRole::A).to_vec();
        let refuse = |bytes: &[u8], role: StorageRole| {
            refusal(decode_header_prefix(bytes, role).expect_err("must refuse"))
        };
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            refuse(&bad_magic, StorageRole::A),
            (WireErrorKind::UnknownRecord, 0, "magic")
        );
        let mut bad_version = good.clone();
        bad_version[7] = 2;
        assert_eq!(
            refuse(&bad_version, StorageRole::A),
            (WireErrorKind::InvalidValue, 7, "version")
        );
        let mut bad_flags = good.clone();
        bad_flags[8] = 1;
        assert_eq!(
            refuse(&bad_flags, StorageRole::A),
            (WireErrorKind::InvalidValue, 8, "flags")
        );
        let mut bad_crc = good;
        bad_crc[12] ^= 1;
        assert_eq!(
            refuse(&bad_crc, StorageRole::A),
            (WireErrorKind::InvalidValue, 12, "crc")
        );
        assert_eq!(
            refuse(&header_bytes(StorageRole::A)[..6], StorageRole::A),
            (WireErrorKind::Truncated, 6, "magic")
        );
        for role in [StorageRole::A, StorageRole::B] {
            assert_eq!(
                refuse(&[], role),
                (WireErrorKind::Truncated, 0, "header"),
                "empty input is a truncated prefix for {role:?}"
            );
        }
        assert_eq!(
            refuse(&header_bytes(StorageRole::A)[..10], StorageRole::A),
            (WireErrorKind::Truncated, 10, "flags")
        );
        assert_eq!(
            refuse(&header_bytes(StorageRole::A)[..14], StorageRole::A),
            (WireErrorKind::Truncated, 14, "crc")
        );
        assert_eq!(
            refuse(header_bytes(StorageRole::B), StorageRole::A),
            (WireErrorKind::ScopeMismatch, 0, "storageRole")
        );
        assert_eq!(
            refuse(header_bytes(StorageRole::A), StorageRole::B),
            (WireErrorKind::ScopeMismatch, 0, "storageRole")
        );
    }

    #[test]
    fn at13_native_b_mutants_and_role_selection_are_exact() {
        let good = header_bytes(StorageRole::B).to_vec();
        let refuse = |bytes: &[u8], role: StorageRole| {
            refusal(decode_header_prefix(bytes, role).expect_err("must refuse"))
        };
        let mut bad_version = good.clone();
        bad_version[10] = 2;
        assert_eq!(
            refuse(&bad_version, StorageRole::B),
            (WireErrorKind::InvalidValue, 10, "version")
        );
        let mut bad_flags = good;
        bad_flags[12] = 1;
        assert_eq!(
            refuse(&bad_flags, StorageRole::B),
            (WireErrorKind::InvalidValue, 12, "flags")
        );

        assert_eq!(select_storage_role(1, 1), Ok(StorageRole::A));
        assert_eq!(select_storage_role(2, 2), Ok(StorageRole::B));
        assert_eq!(
            refusal(select_storage_role(1, 2).expect_err("cross role")),
            (WireErrorKind::ScopeMismatch, 0, "storageRole")
        );
        assert_eq!(
            refusal(select_storage_role(0, 1).expect_err("bad signed role")),
            (WireErrorKind::InvalidValue, 0, "signedStorageRole")
        );
        assert_eq!(
            refusal(select_storage_role(1, 3).expect_err("bad provisioned role")),
            (WireErrorKind::InvalidValue, 0, "provisionedStorageRole")
        );
    }
}
