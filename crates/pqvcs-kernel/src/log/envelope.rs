//! The server envelope (Requirements 9.1, 9.2).
//!
//! **ServerEnvelope** (`pqvcs/envelope/v1`, not signed by the client):
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | log index | u64 |
//! | 2 | previous entry hash | bytes: the log hash of the previous encoded envelope, or the all-zero hash for index 0 |
//! | 3 | Entry_ID | bytes: the log hash of the signed payload |
//! | 4 | signature hash | bytes: the log hash of the signature bytes |
//! | 5 | server time | u64, milliseconds since the Unix epoch |
//! | 6 | Identity_Position | u64 |
//! | 7 | merge record | bytes, absent in M1 |
//!
//! The signature hash is the only kernel value that commits to signature
//! bytes (Requirement 8.6). The encoded envelope is the Merkle leaf.
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};

/// What the log owner adds to an entry when it accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServerEnvelope {
    /// The entry's log index, from 0.
    pub index: u64,
    /// The hash of the previous encoded envelope, or the all-zero hash of the
    /// log's hash length for the first entry.
    pub prev_entry_hash: Vec<u8>,
    /// The entry's Entry_ID: the hash of its signed payload.
    pub entry_id: Vec<u8>,
    /// The hash of the entry's signature bytes.
    pub sig_hash: Vec<u8>,
    /// The server time the entry was accepted at.
    pub server_time: u64,
    /// The Identity_Log size when the entry was accepted. Key state for the
    /// entry is evaluated at this position.
    pub identity_position: u64,
    /// The merge record. Always absent in M1; present values must be non-empty.
    pub merge_record: Option<Vec<u8>>,
}

impl Canonical for ServerEnvelope {
    const TAG: DomainTag = DomainTag::ENVELOPE;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.index);
        e.bytes(&self.prev_entry_hash);
        e.bytes(&self.entry_id);
        e.bytes(&self.sig_hash);
        e.u64(self.server_time);
        e.u64(self.identity_position);
        if self.merge_record.as_deref().is_some_and(<[u8]>::is_empty) {
            e.refuse("merge record is empty");
        }
        e.optional(self.merge_record.as_deref());
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let index = d.u64()?;
        let prev_entry_hash = d.bytes()?.to_vec();
        let entry_id = d.bytes()?.to_vec();
        let sig_hash = d.bytes()?.to_vec();
        let server_time = d.u64()?;
        let identity_position = d.u64()?;
        let merge_record = d.optional()?.map(<[u8]>::to_vec);
        d.finish()?;
        Ok(Self {
            index,
            prev_entry_hash,
            entry_id,
            sig_hash,
            server_time,
            identity_position,
            merge_record,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_round_trip() {
        let env = ServerEnvelope {
            index: 3,
            prev_entry_hash: vec![1; 48],
            entry_id: vec![2; 48],
            sig_hash: vec![3; 48],
            server_time: 0x0102,
            identity_position: 7,
            merge_record: None,
        };
        let mut expected = b"pqvcs/envelope/v1\0".to_vec();
        expected.extend_from_slice(&3u64.to_be_bytes());
        for fill in [1u8, 2, 3] {
            expected.extend_from_slice(&[0, 0, 0, 48]);
            expected.extend_from_slice(&[fill; 48]);
        }
        expected.extend_from_slice(&0x0102u64.to_be_bytes());
        expected.extend_from_slice(&7u64.to_be_bytes());
        expected.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(env.encode().unwrap(), expected);
        assert_eq!(ServerEnvelope::decode(&expected).unwrap(), env);

        let merged = ServerEnvelope {
            merge_record: Some(b"m".to_vec()),
            ..env
        };
        assert_eq!(
            ServerEnvelope::decode(&merged.encode().unwrap()).unwrap(),
            merged
        );
    }

    #[test]
    fn decoding_rejects_bad_input() {
        let good = ServerEnvelope {
            index: 0,
            prev_entry_hash: vec![0; 48],
            entry_id: vec![5; 48],
            sig_hash: vec![6; 48],
            server_time: 1,
            identity_position: 0,
            merge_record: None,
        }
        .encode()
        .unwrap();
        for n in 0..good.len() {
            assert!(
                matches!(
                    ServerEnvelope::decode(&good[..n]),
                    Err(DecodeError::Truncated
                        | DecodeError::LengthExceedsInput
                        | DecodeError::CountExceedsInput)
                ),
                "prefix of {n} bytes"
            );
        }
        let mut longer = good;
        longer.push(0);
        assert_eq!(
            ServerEnvelope::decode(&longer),
            Err(DecodeError::TrailingBytes)
        );
    }

    #[test]
    fn empty_merge_record_is_refused() {
        let env = ServerEnvelope {
            index: 0,
            prev_entry_hash: vec![0; 48],
            entry_id: vec![5; 48],
            sig_hash: vec![6; 48],
            server_time: 1,
            identity_position: 0,
            merge_record: Some(vec![]),
        };
        assert!(matches!(env.encode(), Err(KernelError::InvalidParams(_))));
    }
}
