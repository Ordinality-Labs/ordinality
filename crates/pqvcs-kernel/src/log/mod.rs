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
#[doc(hidden)]
pub mod memory;
#[doc(hidden)]
pub mod oplog;

pub use action_log::{ActionLog, ConcurrentActionLog, KeyResolver, LogConfig, LogKind};
pub use checkpoint::{verify_checkpoint, Checkpoint};
pub use envelope::ServerEnvelope;
pub use file::FileLogStorage;
pub(crate) use frames::combine_prefix_crc;
pub use frames::{OpenReport, ReadReport};
pub use memory::MemoryLogStorage;
pub use oplog::{OpLogFile, OpLogPrefix, MAX_OP_RECORD};

use crate::crypto::{SigAlgorithm, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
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

impl Canonical for StoredEntry {
    const TAG: DomainTag = DomainTag::STORED_ENTRY;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(&self.envelope);
        e.bytes(&self.payload);
        e.bytes(self.signature.alg().id());
        e.bytes(self.signature.bytes());
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] if the signature algorithm ID is not one
    /// the kernel defines.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let envelope = d.bytes()?.to_vec();
        let payload = d.bytes()?.to_vec();
        let alg = d.bytes()?;
        let signature = d.bytes()?.to_vec();
        d.finish()?;
        let alg = SigAlgorithm::from_id(alg).ok_or(DecodeError::InvalidValue {
            field: "signature algorithm id",
        })?;
        Ok(Self {
            envelope,
            payload,
            signature: Signature::new(alg, signature),
        })
    }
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
}

/// The error for an entry index outside the log.
#[doc(hidden)]
pub fn index_out_of_range() -> KernelError {
    KernelError::InvalidParams("log index out of range")
}
