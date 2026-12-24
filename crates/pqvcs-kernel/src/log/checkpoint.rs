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
//! Callers verifying multiple checkpoints under one certificate can verify the
//! certificate once into a [`VerifiedLogKeyCertificate`] (or wrap it in a
//! [`CheckpointVerifier`]) to reuse the decoded certificate, parsed log key,
//! and verification scratch state across checkpoints.
//! It does not compare the root hash with a tree; the caller holds the tree
//! and does that (design.md, "Checkpoints and root signer").
use super::authorize::check_header_binding;
use super::{ActionLog, LogStorage};
use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{verify_signature, KeyId, KeyPair, Profile, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::record::{Signable, SignedRecord};
use crate::root::{LogKeyCertificate, SignedLogKeyCertificate};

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

/// A root-verified [`LogKeyCertificate`] paired with its pre-parsed
/// cryptographic verification key.
///
/// Construct via [`VerifiedLogKeyCertificate::verify`], which runs the root
/// signature and root Key_ID checks once and caches the parsed log public key.
/// The resulting handle is immutable and `Send + Sync`, so worker threads can
/// share one instance and verify checkpoints concurrently with per-thread
/// [`VerifyScratch`] state via [`verify_checkpoint_with_scratch`](Self::verify_checkpoint_with_scratch).
#[derive(Debug)]
pub struct VerifiedLogKeyCertificate {
    certificate: LogKeyCertificate,
    parsed_key: ParsedVerifyKey,
}

impl VerifiedLogKeyCertificate {
    /// Verifies `cert` against `expected_root` under `expected_root_profile`
    /// and caches the decoded certificate and parsed log verification key.
    ///
    /// Runs step 1 of [`verify_checkpoint`] in exact order:
    ///
    /// 1. `expected_root.profile() == expected_root_profile`
    ///    ([`KernelError::ProfileMismatch`]);
    /// 2. the root signature over `cert.digest()` verifies
    ///    ([`KernelError::Signature`]);
    /// 3. `cert` decodes as a [`LogKeyCertificate`] ([`KernelError::Decode`]);
    /// 4. `certificate.root_key_id == expected_root.key_id()`
    ///    ([`KernelError::Certificate`]).
    pub fn verify(
        cert: &SignedLogKeyCertificate,
        expected_root: &PublicKey,
        expected_root_profile: Profile,
    ) -> Result<Self, KernelError> {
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
        let parsed_key = ParsedVerifyKey::from_public_key(&certificate.log_public_key);
        Ok(Self {
            certificate,
            parsed_key,
        })
    }

    /// The decoded [`LogKeyCertificate`].
    pub fn certificate(&self) -> &LogKeyCertificate {
        &self.certificate
    }

    /// The certified Log_Key's Key_ID.
    pub fn log_key_id(&self) -> KeyId {
        self.parsed_key.key_id()
    }

    /// The certified Log_Key's profile.
    pub fn profile(&self) -> Profile {
        self.certificate.profile()
    }

    /// Start of the certificate's validity period, in milliseconds since the Unix epoch.
    pub fn not_before(&self) -> u64 {
        self.certificate.not_before
    }

    /// End of the certificate's validity period, in milliseconds since the Unix epoch.
    pub fn not_after(&self) -> u64 {
        self.certificate.not_after
    }

    /// The Key_ID of the root key that signed this certificate.
    pub fn root_key_id(&self) -> KeyId {
        self.certificate.root_key_id
    }

    /// Verifies `cp` under this verified certificate, allocating a temporary
    /// [`VerifyScratch`] for this call.
    ///
    /// Runs steps 2–4 of [`verify_checkpoint`] in exact order without
    /// re-verifying the root certificate or re-parsing the log public key.
    pub fn verify_checkpoint(&self, cp: &SignedRecord<Checkpoint>) -> Result<(), KernelError> {
        let mut scratch = VerifyScratch::new()?;
        self.verify_checkpoint_with_scratch(&mut scratch, cp)
    }

    /// Verifies `cp` under this verified certificate using caller-owned
    /// [`VerifyScratch`] state.
    ///
    /// Runs steps 2–4 of [`verify_checkpoint`] in exact order:
    ///
    /// 2. decodes `Payload<Checkpoint>` once and checks the checkpoint's
    ///    `log_key_id` matches [`log_key_id`](Self::log_key_id)
    ///    ([`KernelError::Certificate`]);
    /// 3. checks `not_before <= time <= not_after`
    ///    ([`KernelError::Certificate`]);
    /// 4. checks the header profile, algorithm, and component Key_ID bindings,
    ///    then verifies the checkpoint signature with the cached parsed key
    ///    ([`KernelError::ProfileMismatch`], [`KernelError::Signature`]).
    pub fn verify_checkpoint_with_scratch(
        &self,
        scratch: &mut VerifyScratch,
        cp: &SignedRecord<Checkpoint>,
    ) -> Result<(), KernelError> {
        // 2. The Log_Key.
        let payload = cp.decode_payload()?;
        if self.log_key_id() != payload.record.log_key_id {
            return Err(KernelError::Certificate(
                "certificate names another log key",
            ));
        }
        // 3. The validity period.
        if payload.record.time < self.certificate.not_before
            || payload.record.time > self.certificate.not_after
        {
            return Err(KernelError::Certificate(
                "checkpoint time is outside the certificate's validity period",
            ));
        }
        // 4. The checkpoint's signature.
        if payload.header.profile != self.profile() {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile(),
                found: payload.header.profile.id().to_vec(),
            });
        }
        check_header_binding(&payload.header, &self.parsed_key, &cp.signature)?;
        self.parsed_key
            .verify_signature(scratch, &cp.payload, &cp.signature)?;
        Ok(())
    }
}

/// Stateful single-thread checkpoint verifier that holds a
/// [`VerifiedLogKeyCertificate`] and an owned [`VerifyScratch`].
///
/// Use this when verifying a stream of checkpoints under one active
/// certificate on a single thread to avoid repeating root verification,
/// key parsing, and scratch allocation on each checkpoint.
#[derive(Debug)]
pub struct CheckpointVerifier {
    certificate: VerifiedLogKeyCertificate,
    scratch: VerifyScratch,
}

impl CheckpointVerifier {
    /// Creates a verifier from an already-verified [`VerifiedLogKeyCertificate`].
    pub fn new(certificate: VerifiedLogKeyCertificate) -> Result<Self, KernelError> {
        Ok(Self {
            certificate,
            scratch: VerifyScratch::new()?,
        })
    }

    /// Verifies `cert` against `expected_root` under `expected_root_profile`
    /// and returns a ready-to-use [`CheckpointVerifier`].
    pub fn from_certificate(
        cert: &SignedLogKeyCertificate,
        expected_root: &PublicKey,
        expected_root_profile: Profile,
    ) -> Result<Self, KernelError> {
        let verified =
            VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)?;
        Self::new(verified)
    }

    /// Verifies `cp` using the cached certificate, parsed log key, and owned
    /// verification scratch state.
    pub fn verify(&mut self, cp: &SignedRecord<Checkpoint>) -> Result<(), KernelError> {
        self.certificate
            .verify_checkpoint_with_scratch(&mut self.scratch, cp)
    }

    /// The underlying [`VerifiedLogKeyCertificate`].
    pub fn verified_certificate(&self) -> &VerifiedLogKeyCertificate {
        &self.certificate
    }

    /// Consumes this verifier and returns its [`VerifiedLogKeyCertificate`].
    pub fn into_verified_certificate(self) -> VerifiedLogKeyCertificate {
        self.certificate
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
///
/// For verifying multiple checkpoints under the same certificate, prefer
/// [`VerifiedLogKeyCertificate`] or [`CheckpointVerifier`].
pub fn verify_checkpoint(
    cp: &SignedRecord<Checkpoint>,
    cert: &SignedLogKeyCertificate,
    expected_root: &PublicKey,
    expected_root_profile: Profile,
) -> Result<(), KernelError> {
    let verified = VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)?;
    verified.verify_checkpoint(cp)
}

#[cfg(test)]
mod backend_tests {
    use std::sync::Arc;

    use super::*;
    use crate::clock::FixedClock;
    use crate::crypto::Signature;
    use crate::encoding::Canonical;
    use crate::hash::HashAlgorithm;
    use crate::identity::KeyState;
    use crate::log::{KeyResolver, LogConfig, LogKind, MemoryLogStorage};
    use crate::merkle::{leaf_hash, verify_consistency, verify_inclusion};
    use crate::record::{ActionRecord, ActionScope, ActionType, Payload, SignedHeader};
    use crate::root::{
        issue_log_key_certificate, LogKeyCertificate, RootSigner, SignedLogKeyCertificate,
        TestRootSigner,
    };

    /// A resolver that knows one key, always valid.
    struct OneKey(PublicKey);

    impl KeyResolver for OneKey {
        fn public_key(&self, id: &KeyId) -> Option<PublicKey> {
            (*id == self.0.key_id()).then(|| self.0.clone())
        }
        fn key_state(&self, _: &KeyId, _: u64) -> KeyState {
            KeyState::Valid
        }
    }

    const ALG: HashAlgorithm = HashAlgorithm::Sha384;

    fn log(clock: &Arc<FixedClock>) -> ActionLog<MemoryLogStorage> {
        log_of(Profile::Default, clock)
    }

    fn log_of(profile: Profile, clock: &Arc<FixedClock>) -> ActionLog<MemoryLogStorage> {
        ActionLog::open(
            MemoryLogStorage::new(),
            LogConfig {
                log_id: b"repo".to_vec(),
                kind: LogKind::Repo,
                profile,
                alg: ALG,
            },
            Box::new(clock.clone()),
        )
        .unwrap()
    }

    fn append(log: &mut ActionLog<MemoryLogStorage>, key: &KeyPair, n: u64) {
        let rec = ActionRecord {
            action_type: ActionType::Land,
            actor: key.key_id(),
            device: b"d".to_vec(),
            delegation: None,
            agent_run: None,
            scope: ActionScope {
                repository: b"r".to_vec(),
                paths: vec![],
            },
            base: None,
            inputs: vec![],
            outputs: vec![],
            intent: None,
            client_time: n,
        };
        let s = SignedRecord::sign(&rec, key, Profile::Default).unwrap();
        log.append(&s.payload, &s.signature, &OneKey(key.public().clone()), 0)
            .unwrap();
    }

    fn certificate(
        root: &TestRootSigner,
        log_key: &KeyPair,
        not_before: u64,
        not_after: u64,
    ) -> SignedLogKeyCertificate {
        issue_log_key_certificate(
            root,
            &LogKeyCertificate {
                log_public_key: log_key.public().clone(),
                not_before,
                not_after,
                root_key_id: root.public_key().key_id(),
            },
        )
        .unwrap()
    }

    #[test]
    fn layout() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let cp = Checkpoint {
            log_id: b"repo".to_vec(),
            tree_size: 5,
            root_hash: vec![9; 48],
            time: 77,
            log_key_id: key.key_id(),
        };
        let header = SignedHeader::for_key(key.public());
        let bytes = Payload {
            header: header.clone(),
            record: cp.clone(),
        }
        .encode()
        .unwrap();
        let mut expected = b"pqvcs/checkpoint/v1\0".to_vec();
        for b in [Profile::Strict.id(), b"ML-DSA-87"] {
            expected.extend_from_slice(&(b.len() as u32).to_be_bytes());
            expected.extend_from_slice(b);
        }
        expected.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 48]);
        expected.extend_from_slice(header.component_key_ids[0].as_bytes());
        expected.extend_from_slice(&[0, 0, 0, 4]);
        expected.extend_from_slice(b"repo");
        expected.extend_from_slice(&5u64.to_be_bytes());
        expected.extend_from_slice(&[0, 0, 0, 48]);
        expected.extend_from_slice(&[9; 48]);
        expected.extend_from_slice(&77u64.to_be_bytes());
        expected.extend_from_slice(&[0, 0, 0, 48]);
        expected.extend_from_slice(key.key_id().as_bytes());
        assert_eq!(bytes, expected);
        assert_eq!(
            Payload::<Checkpoint>::decode(&bytes).unwrap(),
            Payload { header, record: cp }
        );
    }

    #[test]
    fn decoding_rejects_bad_input() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let clock = Arc::new(FixedClock::new(5));
        let good = log_of(Profile::Strict, &clock)
            .close_batch(&key)
            .unwrap()
            .payload;
        for n in 0..good.len() {
            assert!(
                matches!(
                    Payload::<Checkpoint>::decode(&good[..n]),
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
            Payload::<Checkpoint>::decode(&longer),
            Err(DecodeError::TrailingBytes)
        );
        // A log Key_ID of the wrong length.
        let mut short = good[..good.len() - 48 - 4].to_vec();
        short.extend_from_slice(&[0, 0, 0, 47]);
        short.extend_from_slice(&[1; 47]);
        assert_eq!(
            Payload::<Checkpoint>::decode(&short),
            Err(DecodeError::InvalidValue {
                field: "log key id"
            })
        );
    }

    #[test]
    fn close_batch_signs_the_current_size_root_and_time() {
        let clock = Arc::new(FixedClock::new(1_000));
        let mut log = log(&clock);
        let writer = KeyPair::generate(Profile::Default).unwrap();
        let log_key = KeyPair::generate(Profile::Default).unwrap();

        // An empty log closes at size 0 over the empty-tree root.
        let empty = log.close_batch(&log_key).unwrap().decode_record().unwrap();
        assert_eq!(empty.tree_size, 0);
        assert_eq!(empty.root_hash, ALG.digest(b""));

        for n in 0..3 {
            append(&mut log, &writer, n);
        }
        clock.set(2_000);
        let signed = log.close_batch(&log_key).unwrap();
        let cp = signed.decode_record().unwrap();
        assert_eq!(cp.log_id, b"repo");
        assert_eq!(cp.tree_size, 3);
        assert_eq!(cp.root_hash, log.root().unwrap());
        assert_eq!(cp.time, 2_000);
        assert_eq!(cp.log_key_id, log_key.key_id());
        signed.verify(Profile::Default, log_key.public()).unwrap();

        // Closing a batch adds no entry, and the next close sees later entries.
        assert_eq!(log.len(), 3);
        append(&mut log, &writer, 3);
        let later = log.close_batch(&log_key).unwrap().decode_record().unwrap();
        assert_eq!(later.tree_size, 4);
        assert_ne!(later.root_hash, cp.root_hash);
    }

    #[test]
    fn a_strict_log_signs_with_a_strict_key() {
        let clock = Arc::new(FixedClock::new(1_000));
        let mut log = log_of(Profile::Strict, &clock);
        let log_key = KeyPair::generate(Profile::Strict).unwrap();
        let signed = log.close_batch(&log_key).unwrap();
        signed.verify(Profile::Strict, log_key.public()).unwrap();
        // The root that certifies it is a Default_Profile key; only the log key's profile is the log's.
        let root = TestRootSigner::new(false).unwrap();
        let cert = certificate(&root, &log_key, 0, u64::MAX);
        verify_checkpoint(&signed, &cert, root.public_key(), Profile::Default).unwrap();
    }

    #[test]
    fn close_batch_refuses_a_log_key_of_another_profile() {
        let clock = Arc::new(FixedClock::new(1_000));
        let writer = KeyPair::generate(Profile::Default).unwrap();
        let strict_key = KeyPair::generate(Profile::Strict).unwrap();
        let composite_key = KeyPair::generate(Profile::Default).unwrap();
        for (profile, wrong_key) in [
            (Profile::Default, &strict_key),
            (Profile::Strict, &composite_key),
        ] {
            let mut log = log_of(profile, &clock);
            if profile == Profile::Default {
                append(&mut log, &writer, 0);
            }
            let (len, root) = (log.len(), log.root().unwrap());
            match log.close_batch(wrong_key) {
                Err(KernelError::ProfileMismatch { expected, found }) => {
                    assert_eq!(expected, profile);
                    assert_eq!(found, wrong_key.profile().id());
                }
                other => panic!("{profile:?} log: {other:?}"),
            }
            // Nothing was produced or changed, and a key of the log's profile still works.
            assert_eq!((log.len(), log.root().unwrap()), (len, root));
            let right_key = if profile == Profile::Default {
                &composite_key
            } else {
                &strict_key
            };
            log.close_batch(right_key).unwrap();
        }
    }

    #[test]
    fn proofs_are_the_trees_and_verify() {
        let clock = Arc::new(FixedClock::new(1_000));
        let mut log = log(&clock);
        let writer = KeyPair::generate(Profile::Default).unwrap();
        for n in 0..5 {
            append(&mut log, &writer, n);
        }
        let size = log.len();
        let root = log.root().unwrap();
        for index in 0..size {
            let proof = log.inclusion_proof(index, size).unwrap();
            assert_eq!(proof, log.tree().inclusion_proof(index, size).unwrap());
            let leaf = leaf_hash(ALG, &log.get(index).unwrap().envelope);
            verify_inclusion(ALG, &leaf, index, size, &proof, &root).unwrap();
        }
        for old in 1..=size {
            let proof = log.consistency_proof(old, size).unwrap();
            let old_root = log.tree().root(old).unwrap();
            verify_consistency(ALG, old, size, &old_root, &root, &proof).unwrap();
        }
        assert!(log.inclusion_proof(size, size).is_err());
        assert!(log.inclusion_proof(0, size + 1).is_err());
        assert!(log.consistency_proof(size + 1, size).is_err());
    }

    #[test]
    fn verifies_under_a_certificate_for_the_log_key() {
        let clock = Arc::new(FixedClock::new(1_500));
        let mut log = log(&clock);
        let root = TestRootSigner::new(false).unwrap();
        let log_key = KeyPair::generate(Profile::Default).unwrap();
        let cp = log.close_batch(&log_key).unwrap();
        let verify = |cert: &SignedLogKeyCertificate| {
            verify_checkpoint(&cp, cert, root.public_key(), Profile::Default)
        };
        // The window's ends are inside it.
        verify(&certificate(&root, &log_key, 1_500, 1_500)).unwrap();
        verify(&certificate(&root, &log_key, 0, u64::MAX)).unwrap();
        assert!(matches!(
            verify(&certificate(&root, &log_key, 1_501, 2_000)),
            Err(KernelError::Certificate(_))
        ));
        assert!(matches!(
            verify(&certificate(&root, &log_key, 0, 1_499)),
            Err(KernelError::Certificate(_))
        ));
    }

    #[test]
    fn rejects_the_wrong_root_log_key_profile_or_signature() {
        let clock = Arc::new(FixedClock::new(1_500));
        let mut log = log(&clock);
        let root = TestRootSigner::new(false).unwrap();
        let other_root = TestRootSigner::new(false).unwrap();
        let log_key = KeyPair::generate(Profile::Default).unwrap();
        let other_key = KeyPair::generate(Profile::Default).unwrap();
        let cp = log.close_batch(&log_key).unwrap();
        let cert = certificate(&root, &log_key, 0, 2_000);

        // A different expected root.
        assert!(matches!(
            verify_checkpoint(&cp, &cert, other_root.public_key(), Profile::Default),
            Err(KernelError::Signature(_))
        ));
        // A different expected profile for the root.
        assert!(matches!(
            verify_checkpoint(&cp, &cert, root.public_key(), Profile::Strict),
            Err(KernelError::ProfileMismatch { .. })
        ));
        // A certificate for another log key, validly signed by the root.
        let for_other = certificate(&root, &other_key, 0, 2_000);
        assert!(matches!(
            verify_checkpoint(&cp, &for_other, root.public_key(), Profile::Default),
            Err(KernelError::Certificate(_))
        ));
        // A certificate that names another root but carries this root's
        // signature over its own digest can't be issued, so sign one by hand.
        let forged_cert = LogKeyCertificate {
            log_public_key: log_key.public().clone(),
            not_before: 0,
            not_after: 2_000,
            root_key_id: other_root.public_key().key_id(),
        }
        .encode()
        .unwrap();
        let digest = crate::root::log_key_certificate_digest(&forged_cert).unwrap();
        let forged = SignedLogKeyCertificate {
            certificate: forged_cert,
            signature: root.sign(&digest).unwrap(),
        };
        assert!(matches!(
            verify_checkpoint(&cp, &forged, root.public_key(), Profile::Default),
            Err(KernelError::Certificate(_))
        ));
        // The checkpoint signed by a key other than the certificate's: the
        // Key_ID in the record is the certificate's, the signature isn't.
        let record = cp.decode_record().unwrap();
        let by_other = SignedRecord::<Checkpoint>::from_parts(
            cp.payload.clone(),
            other_key.sign(&cp.payload).unwrap(),
        );
        assert!(matches!(
            verify_checkpoint(&by_other, &cert, root.public_key(), Profile::Default),
            Err(KernelError::Signature(_))
        ));
        assert_eq!(record.log_key_id, log_key.key_id());
        // A checkpoint under the other profile's header.
        let strict_key = KeyPair::generate(Profile::Strict).unwrap();
        let strict_cp = log_of(Profile::Strict, &clock)
            .close_batch(&strict_key)
            .unwrap();
        let strict_cert = certificate(&root, &strict_key, 0, 2_000);
        verify_checkpoint(
            &strict_cp,
            &strict_cert,
            root.public_key(),
            Profile::Default,
        )
        .unwrap();
        assert!(matches!(
            verify_checkpoint(&strict_cp, &cert, root.public_key(), Profile::Default),
            Err(KernelError::Certificate(_))
        ));
    }

    #[test]
    fn a_changed_byte_in_either_part_is_rejected() {
        let clock = Arc::new(FixedClock::new(1_500));
        let mut log = log_of(Profile::Strict, &clock);
        let root = TestRootSigner::new(false).unwrap();
        let log_key = KeyPair::generate(Profile::Strict).unwrap();
        let cp = log.close_batch(&log_key).unwrap();
        let cert = certificate(&root, &log_key, 0, 2_000);
        verify_checkpoint(&cp, &cert, root.public_key(), Profile::Default).unwrap();
        for i in 0..cp.payload.len() {
            let mut payload = cp.payload.clone();
            payload[i] ^= 1;
            let changed = SignedRecord::from_parts(payload, cp.signature.clone());
            assert!(
                verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default).is_err(),
                "payload byte {i}"
            );
        }
        for i in (0..cp.signature.bytes().len()).step_by(97) {
            let mut bytes = cp.signature.bytes().to_vec();
            bytes[i] ^= 1;
            let changed = SignedRecord::from_parts(
                cp.payload.clone(),
                Signature::new(cp.signature.alg(), bytes),
            );
            assert!(
                verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default).is_err(),
                "signature byte {i}"
            );
        }
        for i in 0..cert.certificate.len() {
            let mut changed = cert.clone();
            changed.certificate[i] ^= 1;
            assert!(
                verify_checkpoint(&cp, &changed, root.public_key(), Profile::Default).is_err(),
                "certificate byte {i}"
            );
        }
    }

    fn assert_same_result(a: &Result<(), KernelError>, b: &Result<(), KernelError>, ctx: &str) {
        assert_eq!(
            format!("{a:?}"),
            format!("{b:?}"),
            "mismatch for {ctx}: {a:?} vs {b:?}"
        );
    }

    fn check_all_verifiers_match(
        cp: &SignedRecord<Checkpoint>,
        cert: &SignedLogKeyCertificate,
        expected_root: &PublicKey,
        expected_root_profile: Profile,
        ctx: &str,
    ) {
        let stateless = verify_checkpoint(cp, cert, expected_root, expected_root_profile);
        let via_verified =
            VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)
                .and_then(|v| v.verify_checkpoint(cp));
        let via_scratch =
            VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile).and_then(
                |v| {
                    let mut scratch = VerifyScratch::new()?;
                    v.verify_checkpoint_with_scratch(&mut scratch, cp)
                },
            );
        let via_verifier =
            CheckpointVerifier::from_certificate(cert, expected_root, expected_root_profile)
                .and_then(|mut v| v.verify(cp));

        assert_same_result(&stateless, &via_verified, &format!("{ctx} (verified)"));
        assert_same_result(&stateless, &via_scratch, &format!("{ctx} (scratch)"));
        assert_same_result(&stateless, &via_verifier, &format!("{ctx} (verifier)"));
    }

    #[test]
    fn verified_certificate_is_send_and_sync_and_exposes_accessors() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<VerifiedLogKeyCertificate>();

        let root = TestRootSigner::new(false).unwrap();
        let log_key = KeyPair::generate(Profile::Default).unwrap();
        let cert = certificate(&root, &log_key, 1_000, 2_000);
        let verified =
            VerifiedLogKeyCertificate::verify(&cert, root.public_key(), Profile::Default).unwrap();

        assert_eq!(verified.log_key_id(), log_key.key_id());
        assert_eq!(verified.profile(), Profile::Default);
        assert_eq!(verified.not_before(), 1_000);
        assert_eq!(verified.not_after(), 2_000);
        assert_eq!(verified.root_key_id(), root.public_key().key_id());
        assert_eq!(verified.certificate().log_public_key, *log_key.public());

        let verifier = CheckpointVerifier::new(verified).unwrap();
        assert_eq!(
            verifier.verified_certificate().log_key_id(),
            log_key.key_id()
        );
        let recovered = verifier.into_verified_certificate();
        assert_eq!(recovered.root_key_id(), root.public_key().key_id());
    }

    #[test]
    fn cached_verifiers_match_stateless_across_all_cases() {
        let clock = Arc::new(FixedClock::new(1_500));
        let mut default_log = log(&clock);
        let mut strict_log = log_of(Profile::Strict, &clock);
        let root = TestRootSigner::new(false).unwrap();
        let other_root = TestRootSigner::new(false).unwrap();
        let log_key = KeyPair::generate(Profile::Default).unwrap();
        let other_key = KeyPair::generate(Profile::Default).unwrap();
        let strict_key = KeyPair::generate(Profile::Strict).unwrap();

        let cp = default_log.close_batch(&log_key).unwrap();
        let strict_cp = strict_log.close_batch(&strict_key).unwrap();
        let cert = certificate(&root, &log_key, 1_000, 2_000);
        let strict_cert = certificate(&root, &strict_key, 1_000, 2_000);

        // Valid checkpoints (Default and Strict).
        check_all_verifiers_match(
            &cp,
            &cert,
            root.public_key(),
            Profile::Default,
            "valid default",
        );
        check_all_verifiers_match(
            &strict_cp,
            &strict_cert,
            root.public_key(),
            Profile::Default,
            "valid strict",
        );

        // Wrong root, wrong root profile.
        check_all_verifiers_match(
            &cp,
            &cert,
            other_root.public_key(),
            Profile::Default,
            "wrong root",
        );
        check_all_verifiers_match(
            &cp,
            &cert,
            root.public_key(),
            Profile::Strict,
            "wrong root profile",
        );

        // Expired and not-yet-valid times.
        let before_cert = certificate(&root, &log_key, 1_501, 2_000);
        let after_cert = certificate(&root, &log_key, 0, 1_499);
        check_all_verifiers_match(
            &cp,
            &before_cert,
            root.public_key(),
            Profile::Default,
            "not yet valid",
        );
        check_all_verifiers_match(
            &cp,
            &after_cert,
            root.public_key(),
            Profile::Default,
            "expired",
        );

        // Wrong log key in certificate.
        let other_key_cert = certificate(&root, &other_key, 1_000, 2_000);
        check_all_verifiers_match(
            &cp,
            &other_key_cert,
            root.public_key(),
            Profile::Default,
            "wrong log key",
        );

        // Forged certificate naming another root.
        let forged_bytes = LogKeyCertificate {
            log_public_key: log_key.public().clone(),
            not_before: 1_000,
            not_after: 2_000,
            root_key_id: other_root.public_key().key_id(),
        }
        .encode()
        .unwrap();
        let forged = SignedLogKeyCertificate {
            signature: root
                .sign(&crate::root::log_key_certificate_digest(&forged_bytes).unwrap())
                .unwrap(),
            certificate: forged_bytes,
        };
        check_all_verifiers_match(
            &cp,
            &forged,
            root.public_key(),
            Profile::Default,
            "forged root key id",
        );

        // Checkpoint with mismatched header profile but matching log_key_id.
        let mismatched_header_cp = SignedRecord::<Checkpoint>::from_parts(
            Payload {
                header: SignedHeader::for_key(strict_key.public()),
                record: cp.decode_record().unwrap(),
            }
            .encode()
            .unwrap(),
            strict_key.sign(&cp.payload).unwrap(),
        );
        check_all_verifiers_match(
            &mismatched_header_cp,
            &cert,
            root.public_key(),
            Profile::Default,
            "mismatched header profile",
        );

        // Checkpoint with mismatched signature algorithm.
        let wrong_alg_cp = SignedRecord::<Checkpoint>::from_parts(
            cp.payload.clone(),
            Signature::new(
                crate::crypto::SigAlgorithm::MlDsa87,
                cp.signature.bytes().to_vec(),
            ),
        );
        check_all_verifiers_match(
            &wrong_alg_cp,
            &cert,
            root.public_key(),
            Profile::Default,
            "wrong sig alg",
        );

        // Checkpoint with wrong component key IDs in header.
        let wrong_header_ids_cp = SignedRecord::<Checkpoint>::from_parts(
            Payload {
                header: SignedHeader::for_key(other_key.public()),
                record: cp.decode_record().unwrap(),
            }
            .encode()
            .unwrap(),
            cp.signature.clone(),
        );
        check_all_verifiers_match(
            &wrong_header_ids_cp,
            &cert,
            root.public_key(),
            Profile::Default,
            "wrong component key ids",
        );

        // Checkpoint signed by another key.
        let by_other = SignedRecord::<Checkpoint>::from_parts(
            cp.payload.clone(),
            other_key.sign(&cp.payload).unwrap(),
        );
        check_all_verifiers_match(
            &by_other,
            &cert,
            root.public_key(),
            Profile::Default,
            "signed by other key",
        );

        // Single-byte flips across payload, signature, and certificate.
        let mut verifier =
            CheckpointVerifier::from_certificate(&cert, root.public_key(), Profile::Default)
                .unwrap();
        for i in (0..cp.payload.len()).step_by(7) {
            let mut payload = cp.payload.clone();
            payload[i] ^= 1;
            let changed = SignedRecord::from_parts(payload, cp.signature.clone());
            let expected = verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default);
            assert!(expected.is_err(), "payload flip {i}");
            assert_same_result(
                &expected,
                &verifier.verify(&changed),
                &format!("payload flip {i}"),
            );
        }
        for i in (0..cp.signature.bytes().len()).step_by(257) {
            let mut bytes = cp.signature.bytes().to_vec();
            bytes[i] ^= 1;
            let changed = SignedRecord::from_parts(
                cp.payload.clone(),
                Signature::new(cp.signature.alg(), bytes),
            );
            let expected = verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default);
            assert!(expected.is_err(), "signature flip {i}");
            assert_same_result(
                &expected,
                &verifier.verify(&changed),
                &format!("signature flip {i}"),
            );
        }
        for i in (0..cert.certificate.len()).step_by(193) {
            let mut changed = cert.clone();
            changed.certificate[i] ^= 1;
            check_all_verifiers_match(
                &cp,
                &changed,
                root.public_key(),
                Profile::Default,
                &format!("cert flip {i}"),
            );
        }
    }

    #[test]
    fn shared_verified_certificate_verifies_concurrently_across_threads() {
        let clock = Arc::new(FixedClock::new(1_000));
        let mut log = log(&clock);
        let writer = KeyPair::generate(Profile::Default).unwrap();
        let log_key = KeyPair::generate(Profile::Default).unwrap();
        let root = TestRootSigner::new(false).unwrap();
        let cert = certificate(&root, &log_key, 1_000, 2_000);
        let verified =
            VerifiedLogKeyCertificate::verify(&cert, root.public_key(), Profile::Default).unwrap();

        let mut checkpoints = Vec::new();
        for n in 0..8u64 {
            append(&mut log, &writer, n);
            clock.set(1_000 + n * 10);
            checkpoints.push(log.close_batch(&log_key).unwrap());
        }

        // Single-thread stateful verifier across all checkpoints.
        let mut verifier =
            CheckpointVerifier::from_certificate(&cert, root.public_key(), Profile::Default)
                .unwrap();
        for cp in &checkpoints {
            verifier.verify(cp).unwrap();
        }

        // Multi-thread concurrent verification sharing `&VerifiedLogKeyCertificate`.
        std::thread::scope(|s| {
            for chunk in checkpoints.chunks(2) {
                let verified_ref = &verified;
                s.spawn(move || {
                    let mut scratch = VerifyScratch::new().unwrap();
                    for cp in chunk {
                        verified_ref
                            .verify_checkpoint_with_scratch(&mut scratch, cp)
                            .unwrap();
                    }
                });
            }
        });
    }
}
