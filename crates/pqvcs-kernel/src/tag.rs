//! Native annotated and signed tag objects (`pqvcs/tag/v1`).
//!
//! A [`Tag`] is a canonical content-addressed object referenced from a
//! [`View`](crate::history::View) (`pqvcs/view/v4`) when a tag carries
//! metadata, a native post-quantum signature, or preserved raw Git tag bytes
//! for byte-exact colocated re-export.

use std::collections::HashMap;
use std::sync::Arc;

use crate::crypto::sign::verify_tasks_parallel;
use crate::crypto::{
    KeyId, KeyPair, ParsedVerifyKey, PublicKey, SigAlgorithm, VerifyTask, VerifyWorkerPool,
};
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

fn matches_parsed_key(sig: &TagSignature, key: &ParsedVerifyKey) -> bool {
    key.key_id() == sig.signer
        && sig.header.profile == key.alg().profile()
        && sig.header.alg == key.alg()
        && key.matches_component_key_ids(&sig.header.component_key_ids)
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
        if self.signature.is_none() {
            return Err(KernelError::InvalidParams("tag has no native signature"));
        }
        let parsed = ParsedVerifyKey::from_public_key(pk);
        self.verify_signature_with_parsed_key(&parsed)
    }

    /// Verifies the embedded native [`TagSignature`] offline against a
    /// pre-parsed [`ParsedVerifyKey`], reusing parsed cryptographic key handles
    /// and thread-local [`VerifyScratch`](crate::crypto::VerifyScratch) without
    /// cloning signature bytes.
    ///
    /// Returns [`KernelError::InvalidParams`] if the tag carries no native
    /// signature, or [`KernelError::Signature`] if the key does not match the
    /// signed header/signer or the cryptographic signature is invalid.
    pub fn verify_signature_with_parsed_key(
        &self,
        key: &ParsedVerifyKey,
    ) -> Result<(), KernelError> {
        let Some(sig) = &self.signature else {
            return Err(KernelError::InvalidParams("tag has no native signature"));
        };
        if !matches_parsed_key(sig, key) {
            return Err(SigError::KeyIdMismatch.into());
        }
        let payload = Self::signing_payload(
            &sig.header,
            &self.target,
            &self.tagger,
            self.time,
            &self.message,
        )?;
        VerifyWorkerPool::verify_one(key, &payload, sig.header.alg, &sig.signature)?;
        Ok(())
    }

    /// Verifies a batch of native [`TagSignature`]s in parallel, deduplicating
    /// public keys into reusable [`ParsedVerifyKey`] handles and returning one
    /// outcome per input pair in exact input order.
    ///
    /// Batches up to 15 tags execute inline on the calling thread with
    /// thread-local [`VerifyScratch`](crate::crypto::VerifyScratch) without
    /// initializing [`VerifyWorkerPool::global`].
    pub fn verify_signatures_batch(items: &[(&Tag, &PublicKey)]) -> Vec<Result<(), KernelError>> {
        if items.is_empty() {
            return Vec::new();
        }
        struct PendingTag<'a> {
            index: usize,
            key: Arc<ParsedVerifyKey>,
            payload: Vec<u8>,
            alg: SigAlgorithm,
            signature: &'a [u8],
        }

        let mut results: Vec<Option<Result<(), KernelError>>> = Vec::with_capacity(items.len());
        results.resize_with(items.len(), || None);
        let mut key_cache: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
        let mut pending: Vec<PendingTag<'_>> = Vec::with_capacity(items.len());

        for (index, &(tag, pk)) in items.iter().enumerate() {
            let Some(sig) = &tag.signature else {
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(KernelError::InvalidParams(
                        "tag has no native signature",
                    )));
                }
                continue;
            };
            let parsed_key = key_cache
                .entry(pk.key_id())
                .or_insert_with(|| Arc::new(ParsedVerifyKey::from_public_key(pk)));
            if !matches_parsed_key(sig, parsed_key) {
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(SigError::KeyIdMismatch.into()));
                }
                continue;
            }
            let payload = match Self::signing_payload(
                &sig.header,
                &tag.target,
                &tag.tagger,
                tag.time,
                &tag.message,
            ) {
                Ok(p) => p,
                Err(err) => {
                    if let Some(slot) = results.get_mut(index) {
                        *slot = Some(Err(err));
                    }
                    continue;
                }
            };
            pending.push(PendingTag {
                index,
                key: Arc::clone(parsed_key),
                payload,
                alg: sig.header.alg,
                signature: &sig.signature,
            });
        }

        let tasks: Vec<VerifyTask<'_>> = pending
            .iter()
            .map(|item| VerifyTask {
                key: &item.key,
                payload: &item.payload,
                alg: item.alg,
                signature: item.signature,
            })
            .collect();
        let sig_results = verify_tasks_parallel(&tasks);

        for (item, sig_res) in pending.into_iter().zip(sig_results) {
            if let Some(slot) = results.get_mut(item.index) {
                *slot = Some(sig_res.map_err(KernelError::from));
            }
        }

        results
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err(SigError::Malformed.into())))
            .collect()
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
