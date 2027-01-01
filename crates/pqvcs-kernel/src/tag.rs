//! Native annotated and signed tag objects (`pqvcs/tag/v1`).
//!
//! A [`Tag`] is a canonical content-addressed object referenced from a
//! [`View`](crate::history::View) (`pqvcs/view/v4`) when a tag carries
//! metadata, a native post-quantum signature, or preserved raw Git tag bytes
//! for byte-exact colocated re-export.

use crate::crypto::{verify_signature, KeyId, KeyPair, PublicKey, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError, SigError};
use crate::hash::ObjectId;
use crate::record::SignedHeader;

/// A native post-quantum signature embedded in a [`Tag`] object, produced by
/// an Ordinality device key over the tag's canonical unsigned signing payload
/// (`pqvcs/tag-sig/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TagSignature {
    /// The signed header (profile, algorithm, component Key_IDs).
    pub header: SignedHeader,
    /// The signing device key's Key_ID.
    pub signer: KeyId,
    /// Raw signature bytes for [`SignedHeader::alg`].
    pub signature: Vec<u8>,
}

/// A canonical annotated or signed tag object (`pqvcs/tag/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tag {
    /// Target revision [`ObjectId`] (must point to a [`Change`](crate::history::Change)).
    pub target: ObjectId,
    /// Tagger identity bytes (for example `"Name <email>"` or a signer label).
    pub tagger: Vec<u8>,
    /// Client tag creation time in milliseconds since the Unix epoch, UTC.
    pub time: u64,
    /// Tag annotation message bytes.
    pub message: Vec<u8>,
    /// Optional native post-quantum device-key signature over the tag metadata.
    pub signature: Option<TagSignature>,
    /// Optional raw Git tag object body (the bytes after `tag <len>\0`) retained
    /// for byte-exact colocated Git re-export and `ord undo` fidelity.
    pub git_tag_body: Option<Vec<u8>>,
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

impl Tag {
    /// Encodes the canonical signing payload (`pqvcs/tag-sig/v1`) bound by
    /// [`TagSignature`].
    pub fn signing_payload(
        header: &SignedHeader,
        target: &ObjectId,
        tagger: &[u8],
        time: u64,
        message: &[u8],
    ) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(DomainTag::TAG_SIG);
        header.encode_into(&mut e);
        target.encode_into(&mut e);
        e.bytes(tagger);
        e.u64(time);
        e.bytes(message);
        e.finish()
    }

    /// Creates a natively signed [`Tag`] using `key_pair`.
    pub fn sign(
        target: ObjectId,
        tagger: Vec<u8>,
        time: u64,
        message: Vec<u8>,
        git_tag_body: Option<Vec<u8>>,
        key_pair: &KeyPair,
    ) -> Result<Self, KernelError> {
        let pk = key_pair.public();
        let header = SignedHeader::for_key(pk);
        let payload = Self::signing_payload(&header, &target, &tagger, time, &message)?;
        let sig = key_pair.sign(&payload)?;
        Ok(Self {
            target,
            tagger,
            time,
            message,
            signature: Some(TagSignature {
                header,
                signer: pk.key_id(),
                signature: sig.bytes().to_vec(),
            }),
            git_tag_body,
        })
    }

    /// Verifies the embedded native [`TagSignature`] offline against `pk`.
    ///
    /// Returns [`KernelError::InvalidParams`] if the tag carries no native
    /// signature, or [`KernelError::Signature`] if the key does not match the
    /// signed header/signer or the cryptographic signature is invalid.
    pub fn verify_signature(&self, pk: &PublicKey) -> Result<(), KernelError> {
        let Some(sig) = &self.signature else {
            return Err(KernelError::InvalidParams("tag has no native signature"));
        };
        if pk.key_id() != sig.signer || SignedHeader::for_key(pk) != sig.header {
            return Err(SigError::KeyIdMismatch.into());
        }
        let payload = Self::signing_payload(
            &sig.header,
            &self.target,
            &self.tagger,
            self.time,
            &self.message,
        )?;
        let signature = Signature::new(sig.header.alg, sig.signature.clone());
        verify_signature(pk, &payload, &signature)?;
        Ok(())
    }
}

impl Canonical for Tag {
    const TAG: DomainTag = DomainTag::TAG;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        self.target.encode_into(&mut e);
        e.bytes(&self.tagger);
        e.u64(self.time);
        e.bytes(&self.message);
        match &self.signature {
            Some(sig) => {
                if sig.signature.is_empty() {
                    e.refuse("tag signature bytes must not be empty");
                }
                e.u64(1);
                sig.header.encode_into(&mut e);
                e.bytes(sig.signer.as_bytes());
                e.bytes(&sig.signature);
            }
            None => {
                e.u64(0);
            }
        }
        match &self.git_tag_body {
            Some(body) => {
                if body.is_empty() {
                    e.refuse("git tag body must not be empty");
                }
                e.u64(1);
                e.bytes(body);
            }
            None => {
                e.u64(0);
            }
        }
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let target = ObjectId::decode_from(&mut d)?;
        let tagger = d.bytes()?.to_vec();
        let time = d.u64()?;
        let message = d.bytes()?.to_vec();
        let signature = match d.u64()? {
            0 => None,
            1 => {
                let header = SignedHeader::decode_from(&mut d)?;
                let signer = KeyId::from_slice(d.bytes()?).ok_or(invalid("tag signer key id"))?;
                let sig_bytes = d.bytes()?.to_vec();
                if sig_bytes.is_empty() {
                    return Err(invalid("tag signature bytes"));
                }
                Some(TagSignature {
                    header,
                    signer,
                    signature: sig_bytes,
                })
            }
            _ => return Err(invalid("tag signature flag")),
        };
        let git_tag_body = match d.u64()? {
            0 => None,
            1 => {
                let body = d.bytes()?.to_vec();
                if body.is_empty() {
                    return Err(invalid("tag git body"));
                }
                Some(body)
            }
            _ => return Err(invalid("tag git body flag")),
        };
        d.finish()?;
        Ok(Self {
            target,
            tagger,
            time,
            message,
            signature,
            git_tag_body,
        })
    }
}
