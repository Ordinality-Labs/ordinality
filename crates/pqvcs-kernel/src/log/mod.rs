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
mod action_log;
pub(crate) mod authorize;
mod checkpoint;
mod envelope;
mod file;
mod frames;
mod memory;
mod oplog;

pub use action_log::{ActionLog, ConcurrentActionLog, KeyResolver, LogConfig, LogKind};
pub use checkpoint::{
    verify_checkpoint, Checkpoint, CheckpointVerifier, VerifiedLogKeyCertificate,
};
pub use envelope::ServerEnvelope;
pub use file::FileLogStorage;
pub(crate) use frames::combine_prefix_crc;
pub use frames::{OpenReport, ReadReport};
pub use memory::MemoryLogStorage;
pub use oplog::{DecodedOpLogEntry, DecodedOpLogPrefix, OpLogFile, OpLogPrefix, MAX_OP_RECORD};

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

impl StoredEntry {
    /// Exact encoded byte length of this entry, saturating on overflow (used as
    /// a buffer capacity hint).
    pub(crate) fn encoded_len_hint(&self) -> usize {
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
    pub(crate) fn encode_into(&self, buf: &mut Vec<u8>) -> Result<(), KernelError> {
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
fn index_out_of_range() -> KernelError {
    KernelError::InvalidParams("log index out of range")
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::encoding::Encoder;

    pub(crate) fn entry(i: u8) -> StoredEntry {
        let n = usize::from(i);
        StoredEntry {
            envelope: vec![i; 20 + n],
            payload: vec![i.wrapping_add(1); 40 + 3 * n],
            signature: Signature::new(
                if i.is_multiple_of(2) {
                    SigAlgorithm::MlDsa87
                } else {
                    SigAlgorithm::InterimMlDsa87EcdsaP384
                },
                vec![i.wrapping_add(2); 10 + n],
            ),
        }
    }

    #[test]
    fn layout() {
        let e = StoredEntry {
            envelope: b"env".to_vec(),
            payload: b"pay".to_vec(),
            signature: Signature::new(SigAlgorithm::MlDsa87, b"sig!".to_vec()),
        };
        let mut expected = b"pqvcs/storedentry/v1\0".to_vec();
        for field in [&b"env"[..], b"pay", b"ML-DSA-87", b"sig!"] {
            expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(field);
        }
        assert_eq!(e.encode().unwrap(), expected);
        assert_eq!(StoredEntry::decode(&expected).unwrap(), e);
    }

    #[test]
    fn empty_fields_round_trip() {
        let e = StoredEntry {
            envelope: Vec::new(),
            payload: Vec::new(),
            signature: Signature::new(SigAlgorithm::CompositeMlDsa87EcdsaP384, Vec::new()),
        };
        assert_eq!(StoredEntry::decode(&e.encode().unwrap()).unwrap(), e);
    }

    #[test]
    fn decoding_rejects_bad_input() {
        let good = entry(3).encode().unwrap();
        for n in 0..good.len() {
            assert!(
                matches!(
                    StoredEntry::decode(&good[..n]),
                    Err(DecodeError::Truncated
                        | DecodeError::LengthExceedsInput
                        | DecodeError::CountExceedsInput)
                ),
                "prefix of {n} bytes"
            );
        }
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(
            StoredEntry::decode(&longer),
            Err(DecodeError::TrailingBytes)
        );
        let mut e = Encoder::new(DomainTag::STORED_ENTRY);
        e.bytes(b"env");
        e.bytes(b"pay");
        e.bytes(b"ML-DSA-65");
        e.bytes(b"sig");
        assert_eq!(
            StoredEntry::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "signature algorithm id"
            })
        );
        let mut other = good;
        other[0] = b'x';
        assert!(matches!(
            StoredEntry::decode(&other),
            Err(DecodeError::UnknownRecord { .. })
        ));
    }
}
