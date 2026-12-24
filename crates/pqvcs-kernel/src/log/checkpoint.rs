//! Checkpoints, batch closes and Merkle proofs over a log (Requirements 9.1,
//! 9.7, 10.9 and 10.10).
//!
//! A [`Checkpoint`] is a signed statement by the Log_Key that, at a given
//! time, the log had a given size and Merkle root. It is encoded under
//! `pqvcs/checkpoint/v1`, after the signed header every signed record starts
//! with:
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | log ID | bytes |
//! | 2 | tree size | u64 |
//! | 3 | root hash | bytes |
//! | 4 | time | u64, milliseconds since the Unix epoch |
//! | 5 | log Key_ID | bytes (48) |
//!
//! [`ActionLog::close_batch`] signs one with the Log_Key. [`verify_checkpoint`]
//! accepts it only under a Log_Key_Certificate signed by the expected root.
//! It does not compare the root hash with a tree; the caller holds the tree
//! and does that (design.md, "Checkpoints and root signer").
use super::{ActionLog, LogStorage};
use crate::crypto::{verify_signature, KeyId, KeyPair, Profile, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::record::{verify_payload, Signable, SignedRecord};
use crate::root::SignedLogKeyCertificate;

/// What a Log_Key signs when a batch is closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Checkpoint {
    /// The ID of the log the checkpoint is for.
    pub log_id: Vec<u8>,
    /// The number of entries the root covers.
    pub tree_size: u64,
    /// The Merkle root over the first `tree_size` entries.
    pub root_hash: Vec<u8>,
    /// The time the batch was closed, in milliseconds since the Unix epoch.
    pub time: u64,
    /// The Key_ID of the Log_Key that signs the checkpoint.
    pub log_key_id: KeyId,
}

impl Signable for Checkpoint {
    const TAG: DomainTag = DomainTag::CHECKPOINT;

    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(&self.log_id);
        e.u64(self.tree_size);
        e.bytes(&self.root_hash);
        e.u64(self.time);
        e.bytes(self.log_key_id.as_bytes());
    }

    /// [`DecodeError::InvalidValue`] if the log Key_ID isn't 48 bytes.
    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let log_id = d.bytes()?.to_vec();
        let tree_size = d.u64()?;
        let root_hash = d.bytes()?.to_vec();
        let time = d.u64()?;
        let log_key_id = KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "log key id",
        })?;
        Ok(Self {
            log_id,
            tree_size,
            root_hash,
            time,
            log_key_id,
        })
    }
}

impl<S: LogStorage> ActionLog<S> {
    /// Validates `log_key`'s profile and snapshots the current durable prefix
    /// `(tree_size, root_hash, time)` as an unsigned [`Checkpoint`].
    pub(crate) fn snapshot_checkpoint(&self, log_key: &KeyPair) -> Result<Checkpoint, KernelError> {
        if log_key.profile() != self.profile() {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile(),
                found: log_key.profile().id().to_vec(),
            });
        }
        let tree_size = self.tree().len();
        Ok(Checkpoint {
            log_id: self.log_id().to_vec(),
            tree_size,
            root_hash: self.tree().root(tree_size)?,
            time: self.clock_now(),
            log_key_id: log_key.key_id(),
        })
    }

    /// Closes a batch: signs the log ID, the current tree size and root, and
    /// the clock's time with `log_key` (Requirement 10.9).
    ///
    /// The Log_Key's profile must be the log's profile: a key of the other
    /// profile is [`KernelError::ProfileMismatch`] (`expected` is the log's
    /// profile, `found` the key's profile ID), and nothing is signed. Switching
    /// profiles is M7 work. An empty log gives a checkpoint of size 0 over the
    /// RFC 9162 empty-tree root. Works on repo and identity logs alike.
    pub fn close_batch(
        &mut self,
        log_key: &KeyPair,
    ) -> Result<SignedRecord<Checkpoint>, KernelError> {
        let checkpoint = self.snapshot_checkpoint(log_key)?;
        SignedRecord::sign(&checkpoint, log_key, self.profile())
    }

    /// The RFC 9162 audit path for the leaf at `index` in the tree of the first
    /// `tree_size` entries (Requirement 10.3).
    pub fn inclusion_proof(&self, index: u64, tree_size: u64) -> Result<Vec<Vec<u8>>, KernelError> {
        self.tree().inclusion_proof(index, tree_size)
    }

    /// The RFC 9162 consistency proof between the trees of the first `old_size`
    /// and `new_size` entries (Requirement 10.6).
    pub fn consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        self.tree().consistency_proof(old_size, new_size)
    }
}

/// Checks a checkpoint against its Log_Key_Certificate (Requirement 10.10).
///
/// In order:
///
/// 1. `cert` is signed by `expected_root`: [`KernelError::ProfileMismatch`] if
///    the key isn't of `expected_root_profile`, [`KernelError::Signature`] if
///    the root's signature over the certificate digest fails, a decode error
///    if the signed certificate bytes don't decode, and
///    [`KernelError::Certificate`] if it names another root key;
/// 2. the certificate's log Key_ID is the checkpoint's ([`KernelError::Certificate`]);
/// 3. `not_before <= time <= not_after` ([`KernelError::Certificate`]);
/// 4. the checkpoint's signature verifies under the certificate's log key and
///    profile, with the usual header checks ([`KernelError::ProfileMismatch`],
///    [`KernelError::Signature`]).
///
/// The checkpoint's root hash is not compared with any tree here.
pub fn verify_checkpoint(
    cp: &SignedRecord<Checkpoint>,
    cert: &SignedLogKeyCertificate,
    expected_root: &PublicKey,
    expected_root_profile: Profile,
) -> Result<(), KernelError> {
    // 1. The certificate.
    if expected_root.profile() != expected_root_profile {
        return Err(KernelError::ProfileMismatch {
            expected: expected_root_profile,
            found: expected_root.profile().id().to_vec(),
        });
    }
    verify_signature(expected_root, &cert.digest()?, &cert.signature.signature)?;
    let certificate = cert.decode_certificate()?;
    if certificate.root_key_id != expected_root.key_id() {
        return Err(KernelError::Certificate(
            "certificate names another root key",
        ));
    }
    // 2. The Log_Key.
    let checkpoint = cp.decode_record()?;
    if certificate.log_key_id() != checkpoint.log_key_id {
        return Err(KernelError::Certificate(
            "certificate names another log key",
        ));
    }
    // 3. The validity period.
    if checkpoint.time < certificate.not_before || checkpoint.time > certificate.not_after {
        return Err(KernelError::Certificate(
            "checkpoint time is outside the certificate's validity period",
        ));
    }
    // 4. The checkpoint's signature.
    verify_payload(
        DomainTag::CHECKPOINT,
        certificate.profile(),
        &certificate.log_public_key,
        &cp.payload,
        &cp.signature,
    )
}
