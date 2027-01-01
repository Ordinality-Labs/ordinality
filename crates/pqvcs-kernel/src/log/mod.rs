//! The action log and its storage (Requirements 9 and 11.12).
//!
//! [`ActionLog`] checks and appends signed entries, builds their
//! [`ServerEnvelope`]s and keeps the Merkle tree; see its module for the
//! append rules.
//!
//! One interface, [`LogStorage`], with an in-memory implementation
//! ([`MemoryLogStorage`]) and a file-backed one ([`FileLogStorage`]). Neither
//! has any operation that modifies or removes an entry: the only way to change
//! a log is to append to it (Requirement 9.6).
//!
//! What a log stores for each entry is a [`StoredEntry`]: the server envelope
//! as opaque bytes, the client's signed payload, and the client's signature.
//! The envelope type itself belongs to the log layer above storage.
//!
//! M2's Operation_Log, [`OpLogFile`], is a file of the same frames, shared
//! code included, with a stricter tail rule (M2 Requirement 4).
#[doc(hidden)]
pub mod action_log;
#[doc(hidden)]
pub mod authorize;
#[doc(hidden)]
pub mod checkpoint;
#[doc(hidden)]
pub mod envelope;
#[doc(hidden)]
pub mod file;
#[doc(hidden)]
pub mod frames;
mod frames_append;
mod frames_resume;
mod frames_scan;
mod frames_zero;
#[doc(hidden)]
pub mod memory;
#[doc(hidden)]
pub mod oplog;
mod oplog_compact;
mod oplog_resume;

pub use action_log::{
    ActionLog, ConcurrentActionLog, KeyPresence, KeyResolver, LogConfig, LogKind,
};
pub use checkpoint::{
    verify_checkpoint, Checkpoint, CheckpointVerifier, VerifiedLogKeyCertificate,
};
pub use envelope::ServerEnvelope;
pub use file::FileLogStorage;
#[doc(hidden)]
pub use frames::combine_prefix_crc;
pub use frames::{OpenReport, ReadReport};
pub use memory::MemoryLogStorage;
pub use oplog::{DecodedOpLogEntry, DecodedOpLogPrefix, OpLogFile, OpLogPrefix, MAX_OP_RECORD};
pub use oplog_compact::OPLOG_COMPACT_TEMP_PREFIX;

use std::sync::Arc;

use crate::crypto::{SigAlgorithm, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag};
use crate::error::{DecodeError, KernelError};

/// One log entry as stored (`pqvcs/storedentry/v1`).
///
/// Fields, in order: envelope bytes (bytes), payload bytes (bytes), signature
/// algorithm ID (bytes), signature bytes (bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    /// The canonical Server_Envelope bytes. Opaque to storage.
    pub envelope: Vec<u8>,
    /// The canonical signed payload bytes the client signed.
    pub payload: Vec<u8>,
    /// The client's signature over the payload, with its algorithm.
    pub signature: Signature,
}

/// Borrowed view of one stored log entry (`pqvcs/storedentry/v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredEntryRef<'a> {
    /// The canonical Server_Envelope bytes.
    pub(crate) envelope: &'a [u8],
    /// The canonical signed payload bytes the client signed.
    pub(crate) payload: &'a [u8],
    /// The client's signature algorithm.
    pub(crate) sig_alg: SigAlgorithm,
    /// The client's signature bytes over the payload.
    pub(crate) signature_bytes: &'a [u8],
}

impl StoredEntry {
    /// Decodes a canonical `StoredEntry` without allocating owned buffers.
    pub(crate) fn decode_ref(bytes: &[u8]) -> Result<StoredEntryRef<'_>, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let envelope = d.bytes()?;
        let payload = d.bytes()?;
        let alg = d.bytes()?;
        let signature_bytes = d.bytes()?;
        d.finish()?;
        let sig_alg = SigAlgorithm::from_id(alg).ok_or(DecodeError::InvalidValue {
            field: "signature algorithm id",
        })?;
        Ok(StoredEntryRef {
            envelope,
            payload,
            sig_alg,
            signature_bytes,
        })
    }

    /// Returns a borrowed view of this stored entry.
    pub(crate) fn as_ref(&self) -> StoredEntryRef<'_> {
        StoredEntryRef {
            envelope: &self.envelope,
            payload: &self.payload,
            sig_alg: self.signature.alg(),
            signature_bytes: self.signature.bytes(),
        }
    }

    /// Exact encoded byte length of this entry, saturating on overflow (used as
    /// a buffer capacity hint).
    #[doc(hidden)]
    pub fn encoded_len_hint(&self) -> usize {
        let tag_len = Self::TAG.name().len().saturating_add(1);
        let fields = [
            self.envelope.len(),
            self.payload.len(),
            self.signature.alg().id().len(),
            self.signature.bytes().len(),
        ];
        fields.into_iter().fold(tag_len, |acc, len| {
            acc.saturating_add(4).saturating_add(len)
        })
    }

    /// Appends the canonical encoding of this entry directly to `buf` without
    /// allocating an intermediate vector.
    #[doc(hidden)]
    pub fn encode_into(&self, buf: &mut Vec<u8>) -> Result<(), KernelError> {
        let fields = [
            self.envelope.as_slice(),
            self.payload.as_slice(),
            self.signature.alg().id(),
            self.signature.bytes(),
        ];
        let mut lengths = [0u32; 4];
        for (dst, field) in lengths.iter_mut().zip(fields.iter()) {
            *dst = u32::try_from(field.len()).map_err(|_| {
                KernelError::InvalidParams(
                    "byte string or list longer than u32::MAX can't be encoded",
                )
            })?;
        }
        buf.extend_from_slice(Self::TAG.name().as_bytes());
        buf.push(0);
        for (len, field) in lengths.into_iter().zip(fields) {
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(field);
        }
        Ok(())
    }
}

impl Canonical for StoredEntry {
    const TAG: DomainTag = DomainTag::STORED_ENTRY;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut buf = Vec::with_capacity(self.encoded_len_hint());
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// [`DecodeError::InvalidValue`] if the signature algorithm ID is not one
    /// the kernel defines.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let entry = Self::decode_ref(bytes)?;
        Ok(Self {
            envelope: entry.envelope.to_vec(),
            payload: entry.payload.to_vec(),
            signature: Signature::new(entry.sig_alg, entry.signature_bytes.to_vec()),
        })
    }
}

/// Concurrent reader for committed log entries.
///
/// Implementations allow callers such as [`ConcurrentActionLog`] to read
/// already-committed entries without blocking on an exclusive storage writer
/// lock during durable flushes.
pub trait LogReader: Send + Sync {
    /// The committed entry at `index`. [`KernelError::InvalidParams`] if
    /// `index` is not yet committed.
    fn get(&self, index: u64) -> Result<StoredEntry, KernelError>;
}

/// Append-only storage for log entries.
///
/// Entries are numbered from 0 in the order they were appended. There is no
/// operation that changes or removes one (Requirement 9.6).
pub trait LogStorage {
    /// Appends `stored` as the next entry. For durable storage the entry is
    /// on stable storage when this returns `Ok`.
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError>;

    /// Appends `entries` in order as the next entries. For durable storage,
    /// every entry is on stable storage when this returns `Ok`.
    ///
    /// The default implementation calls [`append`](Self::append) for each entry.
    fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
        for entry in entries {
            self.append(entry)?;
        }
        Ok(())
    }

    /// The number of entries.
    fn len(&self) -> u64;

    /// Whether the log has no entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entry at `index`. [`KernelError::InvalidParams`] if `index >= len()`.
    fn get(&self, index: u64) -> Result<StoredEntry, KernelError>;

    /// Every entry in order. After an error the iterator ends.
    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_>;

    /// Optional concurrent reader handle for committed entries.
    ///
    /// When `Some`, [`ConcurrentActionLog`] routes committed entry reads
    /// through the returned handle instead of acquiring its exclusive storage
    /// mutex. Defaults to `None`.
    fn concurrent_reader(&self) -> Option<Arc<dyn LogReader>> {
        None
    }
}

/// The error for an entry index outside the log.
#[doc(hidden)]
pub(crate) fn index_out_of_range() -> KernelError {
    KernelError::InvalidParams("log index out of range")
}
