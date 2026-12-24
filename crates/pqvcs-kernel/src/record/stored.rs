//! Stored records and signer public key files (M2 Requirements 4.1, 4.8).
//!
//! - **StoredRecord** (`pqvcs/storedrecord/v1`, container): signed payload
//!   (bytes), signature algorithm ID (bytes), signature (bytes). The
//!   algorithm ID must equal the payload header's H3; [`StoredRecord::to_signed`]
//!   checks that. It is how M2 stores a signed record on disk: each
//!   Operation_Log frame and each `.ord/runs/<id>/delegation` file is one.
//! - **PublicKeyFile** (`pqvcs/publickey/v1`, container): one
//!   Typed_Public_Key (algorithm ID bytes, key bytes), the content of
//!   `.ord/signers/<Key_ID hex>`.
//!
//! Neither is hashed or signed. An Op_ID is the hash of the payload alone
//! (E1), so a Stored_Record's signature bytes never reach any ID.

use std::fmt;

use crate::crypto::{PublicKey, SigAlgorithm, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::record::{Payload, Signable, SignedHeader, SignedRecord};

/// A signed payload and its signature, as stored.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredRecord {
    /// The canonical payload bytes that were signed.
    pub payload: Vec<u8>,
    /// The signature over [`payload`](Self::payload), with its algorithm.
    pub signature: Signature,
}

impl fmt::Debug for StoredRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredRecord")
            .field("payload_len", &self.payload.len())
            .field("signature_alg", &self.signature.alg())
            .field("signature_len", &self.signature.bytes().len())
            .finish()
    }
}

impl Canonical for StoredRecord {
    const TAG: DomainTag = DomainTag::STORED_RECORD;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(&self.payload);
        e.bytes(self.signature.alg().id());
        e.bytes(self.signature.bytes());
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] if the signature algorithm ID is not one
    /// the kernel defines. The payload is not looked at; see
    /// [`to_signed`](Self::to_signed).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let payload = d.bytes()?.to_vec();
        let alg = d.bytes()?;
        let signature = d.bytes()?.to_vec();
        d.finish()?;
        let alg = SigAlgorithm::from_id(alg).ok_or(DecodeError::InvalidValue {
            field: "signature algorithm id",
        })?;
        Ok(Self {
            payload,
            signature: Signature::new(alg, signature),
        })
    }
}

impl StoredRecord {
    /// The stored form of `record`.
    pub fn from_signed<T>(record: &SignedRecord<T>) -> Self {
        Self {
            payload: record.payload.clone(),
            signature: record.signature.clone(),
        }
    }

    /// The signed record of type `T` this holds.
    ///
    /// Checks that the payload starts with `T`'s tag
    /// ([`DecodeError::UnknownRecord`] otherwise) and a well-formed signed
    /// header whose algorithm ID is the signature's
    /// ([`DecodeError::InvalidValue`] otherwise). The rest of the payload is
    /// decoded by [`SignedRecord::decode_record`], and the signature checked
    /// by [`SignedRecord::verify`].
    pub fn to_signed<T: Signable>(&self) -> Result<SignedRecord<T>, DecodeError> {
        let mut d = Decoder::new(&self.payload, T::TAG)?;
        let header = SignedHeader::decode_from(&mut d)?;
        if header.alg != self.signature.alg() {
            return Err(DecodeError::InvalidValue {
                field: "signature algorithm id",
            });
        }
        Ok(SignedRecord::from_parts(
            self.payload.clone(),
            self.signature.clone(),
        ))
    }

    /// Decodes this stored payload as record type `T` and checks the signed
    /// header's algorithm binding, without cloning the payload or signature.
    ///
    /// This is the validation [`to_signed`](Self::to_signed) and
    /// [`SignedRecord::decode_payload`] apply together, in the same order:
    /// record type, signed header, header/signature algorithm match, then the
    /// record fields and their header checks.
    pub fn decode_signed_payload<T: Signable>(&self) -> Result<Payload<T>, DecodeError> {
        decode_signed_payload_bytes(&self.payload, self.signature.alg())
    }

    /// Validates a canonical `StoredRecord` frame body and decodes its signed
    /// payload of type `T` directly from `bytes` without allocating `Vec<u8>`
    /// copies of the payload or signature.
    ///
    /// Returns the borrowed canonical payload slice together with the decoded
    /// [`Payload<T>`]. Applies the exact same container and header validation
    /// order as [`StoredRecord::decode`] followed by
    /// [`StoredRecord::decode_signed_payload`].
    pub fn decode_borrowed_signed_payload<T: Signable>(
        bytes: &[u8],
    ) -> Result<(&[u8], Payload<T>), DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let payload = d.bytes()?;
        let alg = d.bytes()?;
        let _signature = d.bytes()?;
        d.finish()?;
        let alg = SigAlgorithm::from_id(alg).ok_or(DecodeError::InvalidValue {
            field: "signature algorithm id",
        })?;
        let decoded = decode_signed_payload_bytes(payload, alg)?;
        Ok((payload, decoded))
    }
}

fn decode_signed_payload_bytes<T: Signable>(
    payload: &[u8],
    sig_alg: SigAlgorithm,
) -> Result<Payload<T>, DecodeError> {
    let mut d = Decoder::new(payload, T::TAG)?;
    let header = SignedHeader::decode_from(&mut d)?;
    if header.alg != sig_alg {
        return Err(DecodeError::InvalidValue {
            field: "signature algorithm id",
        });
    }
    let record = T::decode_fields(&mut d)?;
    d.finish()?;
    record.check_header(&header)?;
    Ok(Payload { header, record })
}

/// A signer's public key file: one Typed_Public_Key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyFile {
    /// The key, with the algorithm it is bound to.
    pub key: PublicKey,
}

impl Canonical for PublicKeyFile {
    const TAG: DomainTag = DomainTag::PUBLIC_KEY;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        self.key.encode_typed_into(&mut e);
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] if the algorithm ID is unknown or the key
    /// doesn't fit it.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let key = PublicKey::decode_typed_from(&mut d)?;
        d.finish()?;
        Ok(Self { key })
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::{KeyPair, Profile};
    use crate::hash::{HashAlgorithm, ObjectId};
    use crate::record::{op_id, op_type, previous_operation_hash, LocalOperationRecord};

    fn op(key: &KeyPair) -> LocalOperationRecord {
        LocalOperationRecord {
            operation_type: op_type::SNAPSHOT,
            repository: vec![9; 16],
            signer: key.key_id(),
            delegation: None,
            agent_run: None,
            previous: HashAlgorithm::Sha384.zero(),
            inputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"v0")],
            outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"v1")],
            client_time: 1,
        }
    }

    #[test]
    fn layout_and_round_trip() {
        let r = StoredRecord {
            payload: b"pay".to_vec(),
            signature: Signature::new(SigAlgorithm::MlDsa87, b"sig!".to_vec()),
        };
        let mut expected = b"pqvcs/storedrecord/v1\0".to_vec();
        for field in [&b"pay"[..], b"ML-DSA-87", b"sig!"] {
            expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(field);
        }
        assert_eq!(r.encode().unwrap(), expected);
        assert_eq!(StoredRecord::decode(&expected).unwrap(), r);
        let mut e = Encoder::new(DomainTag::STORED_RECORD);
        e.bytes(b"pay");
        e.bytes(b"ML-DSA-65");
        e.bytes(b"sig");
        assert_eq!(
            StoredRecord::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "signature algorithm id"
            })
        );
        assert!(!format!("{r:?}").contains("sig!"));
    }

    #[test]
    fn signed_records_round_trip_and_verify() {
        for profile in Profile::ALL {
            let key = KeyPair::generate(profile).unwrap();
            let signed = SignedRecord::sign(&op(&key), &key, profile).unwrap();
            let stored = StoredRecord::from_signed(&signed);
            let back: SignedRecord<LocalOperationRecord> =
                StoredRecord::decode(&stored.encode().unwrap())
                    .unwrap()
                    .to_signed()
                    .unwrap();
            assert_eq!(back, signed);
            back.verify(profile, key.public()).unwrap();
            assert_eq!(back.decode_record().unwrap(), op(&key));
            assert_eq!(
                stored
                    .decode_signed_payload::<LocalOperationRecord>()
                    .unwrap(),
                back.decode_payload().unwrap()
            );
        }
    }

    #[test]
    fn to_signed_rejects_another_algorithm_or_record_type() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let signed = SignedRecord::sign(&op(&key), &key, Profile::Default).unwrap();
        for alg in SigAlgorithm::ALL {
            if alg == signed.signature.alg() {
                continue;
            }
            let stored = StoredRecord {
                payload: signed.payload.clone(),
                signature: Signature::new(alg, signed.signature.bytes().to_vec()),
            };
            assert_eq!(
                stored.to_signed::<LocalOperationRecord>().unwrap_err(),
                DecodeError::InvalidValue {
                    field: "signature algorithm id"
                }
            );
            assert_eq!(
                stored
                    .decode_signed_payload::<LocalOperationRecord>()
                    .unwrap_err(),
                DecodeError::InvalidValue {
                    field: "signature algorithm id"
                }
            );
        }
        let stored = StoredRecord::from_signed(&signed);
        assert!(matches!(
            stored.to_signed::<crate::record::DelegationRecord>(),
            Err(DecodeError::UnknownRecord { .. })
        ));
    }

    #[test]
    fn op_id_is_the_chain_link_of_the_same_record() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let a = SignedRecord::sign(&op(&key), &key, Profile::Strict).unwrap();
        let b = SignedRecord::sign(&op(&key), &key, Profile::Strict).unwrap();
        for alg in HashAlgorithm::ALL {
            let id = op_id(&a, alg);
            assert_eq!(id.alg(), alg);
            assert_eq!(id.digest(), previous_operation_hash(Some(&a), alg));
            assert_eq!(id, ObjectId::of_encoded(alg, &a.payload));
            // Payload only: a fresh signature gives the same Op_ID (E1).
            assert_ne!(a.signature, b.signature);
            assert_eq!(op_id(&b, alg), id);
        }
    }

    #[test]
    fn op_type_codes() {
        assert_eq!(
            [
                op_type::INIT,
                op_type::SNAPSHOT,
                op_type::SAVE,
                op_type::UNDO,
                op_type::RESTORE,
                op_type::RUN_START,
                op_type::RUN_END,
                op_type::UNDO_RUN,
                op_type::RESCUE,
                op_type::RUN_CLOSED,
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
    }

    #[test]
    fn public_key_files_round_trip_for_every_algorithm() {
        for profile in Profile::ALL {
            let key = KeyPair::generate(profile).unwrap();
            let f = PublicKeyFile {
                key: key.public().clone(),
            };
            let enc = f.encode().unwrap();
            let mut expected = b"pqvcs/publickey/v1\0".to_vec();
            for field in [key.alg().id(), &key.public().encode()[..]] {
                expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
                expected.extend_from_slice(field);
            }
            assert_eq!(enc, expected);
            assert_eq!(PublicKeyFile::decode(&enc).unwrap(), f);
            let mut bad = enc.clone();
            bad.pop();
            assert!(PublicKeyFile::decode(&bad).is_err());
        }
    }
}
