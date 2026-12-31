use crate::{sha384, MAX_RECORD_BYTES};

use super::workflow::{check_bytes, RecoveryError};
#[cfg(feature = "postgres")]
pub(super) const MAX_STORED_JOURNAL_ENTRY_BYTES: usize = MAX_RECOVERY_BYTES + 1_024;

/// Maximum encrypted snapshot, journal entry payload, or wrapped-key size.
pub const MAX_RECOVERY_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum number of journal entries replayed by one restore.
pub const MAX_RECOVERY_JOURNAL_ENTRIES: usize = 65_536;
pub(super) const MANIFEST_TAG: &[u8] = b"pqvcs/hosted-store/snapshot-manifest/v1\0";
pub(super) const JOURNAL_TAG: &[u8] = b"pqvcs/hosted-store/journal-entry/v1\0";
pub(super) const JOURNAL_AAD_TAG: &[u8] = b"pqvcs/hosted-store/journal-aad/v1\0";
pub(super) const SNAPSHOT_AAD_TAG: &[u8] = b"pqvcs/hosted-store/snapshot-aad/v1\0";
pub(super) const HEAD_TAG: &[u8] = b"pqvcs/hosted-store/journal-head/v1\0";
pub(super) const EVIDENCE_TAG: &[u8] = b"pqvcs/hosted-store/restore-evidence/v1\0";
pub(super) const SIGNATURE_LIMIT: usize = 16_384;

#[cfg(any(feature = "postgres", test))]
pub(crate) const RECOVERY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_heads (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48),
 sequence BIGINT NOT NULL CHECK(sequence>=0), hash BYTEA NOT NULL CHECK(octet_length(hash)=48),
 writer_fence BIGINT NOT NULL CHECK(writer_fence>=0), PRIMARY KEY(scope_key));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_journal (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), sequence BIGINT NOT NULL CHECK(sequence>0),
 entry_hash BYTEA NOT NULL CHECK(octet_length(entry_hash)=48), entry BYTEA NOT NULL CHECK(octet_length(entry)>0),
 custody_receipt BYTEA NOT NULL CHECK(octet_length(custody_receipt)>0), PRIMARY KEY(scope_key,sequence));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_journal_digests (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48),
 coverage_digest BYTEA NOT NULL CHECK(octet_length(coverage_digest)=48),
 sequence BIGINT NOT NULL CHECK(sequence>0), PRIMARY KEY(scope_key,coverage_digest));
CREATE INDEX IF NOT EXISTS recovery_journal_digests_scope_sequence_idx
 ON pqvcs_hosted_store.recovery_journal_digests (scope_key,sequence);
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_snapshots (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), snapshot_id BYTEA NOT NULL CHECK(octet_length(snapshot_id)=48),
 sequence BIGINT NOT NULL CHECK(sequence>=0), key_version BIGINT NOT NULL CHECK(key_version>0),
 manifest BYTEA NOT NULL CHECK(octet_length(manifest)>0), signature BYTEA NOT NULL CHECK(octet_length(signature)>0),
 ciphertext BYTEA NOT NULL CHECK(octet_length(ciphertext)>0), custody_receipt BYTEA NOT NULL CHECK(octet_length(custody_receipt)>0),
 PRIMARY KEY(scope_key,snapshot_id));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_keys (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), version BIGINT NOT NULL CHECK(version>0),
 previous_version BIGINT NOT NULL CHECK(previous_version>=0), wrapped_key BYTEA NOT NULL CHECK(octet_length(wrapped_key)>0),
 custody_receipt BYTEA NOT NULL CHECK(octet_length(custody_receipt)>0), PRIMARY KEY(scope_key,version));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.recovery_restores (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), restore_id BYTEA NOT NULL CHECK(octet_length(restore_id)>0),
 snapshot_id BYTEA NOT NULL CHECK(octet_length(snapshot_id)=48), sequence BIGINT, fence BIGINT NOT NULL CHECK(fence>0),
 key_version BIGINT, status SMALLINT NOT NULL CHECK(status IN (0,1)), evidence_digest BYTEA,
 CHECK(evidence_digest IS NULL OR octet_length(evidence_digest)=48), PRIMARY KEY(scope_key,restore_id));
";

/// One monotonic safety floor and its digest at that revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyFloor {
    /// Monotonic revision or sequence at the floor.
    pub revision: u64,
    /// SHA-384 digest binding the exact state at this revision.
    pub digest: [u8; 48],
}

impl SafetyFloor {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.digest);
    }
}

/// Independently tracked policy, roster, publication, writer, deletion,
/// revocation, and cancellation high-water marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyFloors {
    /// Highest accepted policy revision.
    pub policy: SafetyFloor,
    /// Highest accepted roster epoch.
    pub roster: SafetyFloor,
    /// Highest accepted publication sequence.
    pub publication: SafetyFloor,
    /// Highest committed writer fence.
    pub writer_fence: SafetyFloor,
    /// Highest deletion or tombstone sequence.
    pub deletion: SafetyFloor,
    /// Highest revocation sequence.
    pub revocation: SafetyFloor,
    /// Highest cancellation sequence.
    pub cancellation: SafetyFloor,
}

impl SafetyFloors {
    pub(super) fn encode(self, out: &mut Vec<u8>) {
        self.policy.encode(out);
        self.roster.encode(out);
        self.publication.encode(out);
        self.writer_fence.encode(out);
        self.deletion.encode(out);
        self.revocation.encode(out);
        self.cancellation.encode(out);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecoveryError> {
        Ok(Self {
            policy: reader.floor()?,
            roster: reader.floor()?,
            publication: reader.floor()?,
            writer_fence: reader.floor()?,
            deletion: reader.floor()?,
            revocation: reader.floor()?,
            cancellation: reader.floor()?,
        })
    }

    /// Creates the all-zero genesis floor set.
    pub const fn zero() -> Self {
        const ZERO: SafetyFloor = SafetyFloor {
            revision: 0,
            digest: [0; 48],
        };
        Self {
            policy: ZERO,
            roster: ZERO,
            publication: ZERO,
            writer_fence: ZERO,
            deletion: ZERO,
            revocation: ZERO,
            cancellation: ZERO,
        }
    }

    /// Returns true when each recovered revision covers the required revision.
    /// Equal revisions must have equal digests; higher revisions rely on the
    /// separately verified, contiguous committed journal.
    pub fn covers(self, required: Self) -> bool {
        covers(self.policy, required.policy)
            && covers(self.roster, required.roster)
            && covers(self.publication, required.publication)
            && covers(self.writer_fence, required.writer_fence)
            && covers(self.deletion, required.deletion)
            && covers(self.revocation, required.revocation)
            && covers(self.cancellation, required.cancellation)
    }
}

pub(super) fn covers(got: SafetyFloor, required: SafetyFloor) -> bool {
    got.revision > required.revision
        || (got.revision == required.revision && got.digest == required.digest)
}

/// A signed safety-floor statement obtained from an independent source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSafetyFloors {
    /// Exact scope digest covered by the statement.
    pub scope: [u8; 48],
    /// Independently recorded safety floors.
    pub floors: SafetyFloors,
    /// Opaque signature package.
    pub signature: Vec<u8>,
}

impl SignedSafetyFloors {
    /// Canonical bytes covered by the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"pqvcs/hosted-store/safety-floors/v1\0".to_vec();
        out.extend_from_slice(&self.scope);
        self.floors.encode(&mut out);
        out
    }
}

/// Signature verification against independently configured floor pins.
pub trait SafetyFloorAuthenticator {
    /// Verifies the exact canonical floor statement.
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool;
}

/// A safety-floor statement whose signature and scope have been checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedSafetyFloors {
    scope: [u8; 48],
    floors: SafetyFloors,
}

impl AuthenticatedSafetyFloors {
    /// Verifies the statement against its expected scope and configured pins.
    pub fn verify<V: SafetyFloorAuthenticator + ?Sized>(
        statement: &SignedSafetyFloors,
        expected_scope: [u8; 48],
        verifier: &V,
    ) -> Result<Self, RecoveryError> {
        if statement.scope != expected_scope {
            return Err(RecoveryError::ScopeMismatch);
        }
        if statement.signature.is_empty()
            || statement.signature.len() > SIGNATURE_LIMIT
            || !verifier.verify(&statement.signing_bytes(), &statement.signature)
        {
            return Err(RecoveryError::InvalidSignature);
        }
        Ok(Self {
            scope: expected_scope,
            floors: statement.floors,
        })
    }

    /// Returns the verified scope digest.
    pub const fn scope(&self) -> &[u8; 48] {
        &self.scope
    }

    /// Returns the verified floors.
    pub const fn floors(&self) -> SafetyFloors {
        self.floors
    }
}

/// External key-custody and authenticated-encryption boundary.
/// Implementations must enforce scope and key version on every operation and
/// refuse missing, revoked, or retired keys.
pub trait RecoveryKeyCustody {
    /// Returns the active data-key version for this scope.
    fn active_key_version(&self, scope: &[u8; 48]) -> Result<u64, RecoveryError>;
    /// Reports whether this exact scoped key is available for decryption.
    fn key_available(&self, scope: &[u8; 48], version: u64) -> bool;
    /// Encrypts using authenticated associated data and a scoped key.
    fn encrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError>;
    /// Authenticates and decrypts using the exact scoped key version.
    fn decrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError>;
    /// Rewraps a scoped data key without returning its plaintext bytes.
    fn rotate_key(
        &self,
        scope: &[u8; 48],
        previous_version: u64,
        next_version: u64,
    ) -> Result<WrappedRecoveryKey, RecoveryError>;
}

/// Wrapped data-key version and receipt from separate key custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedRecoveryKey {
    /// Scope digest for this key.
    pub scope: [u8; 48],
    /// Prior version, or zero for initial enrollment.
    pub previous_version: u64,
    /// New version; must be previous plus one.
    pub version: u64,
    /// Opaque KMS/HSM wrapped key envelope.
    pub wrapped_key: Vec<u8>,
    /// Separate-custody receipt.
    pub custody_receipt: Vec<u8>,
}

/// Signing and verification boundary for snapshot manifests.
pub trait RecoveryManifestAuthenticator {
    /// Signs the canonical manifest using an independently controlled key.
    fn sign(&self, scope: &[u8; 48], manifest: &[u8]) -> Result<Vec<u8>, RecoveryError>;
    /// Verifies the exact canonical manifest under configured custody pins.
    fn verify(&self, scope: &[u8; 48], manifest: &[u8], signature: &[u8]) -> bool;
}

/// Canonical metadata binding one encrypted snapshot to a scope and journal head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    /// Exact scope digest.
    pub scope: [u8; 48],
    /// Snapshot format version.
    pub schema_version: u64,
    /// Last committed journal sequence represented.
    pub sequence: u64,
    /// Scoped encryption key version.
    pub key_version: u64,
    /// Exact encrypted payload length.
    pub ciphertext_len: u64,
    /// SHA-384 digest of the encrypted payload.
    pub ciphertext_digest: [u8; 48],
    /// Journal hash-chain head at the snapshot sequence.
    pub journal_head: [u8; 48],
    /// Safety floors represented by the snapshot.
    pub floors: SafetyFloors,
}

impl SnapshotManifest {
    /// Encodes the exact fixed-width version-one representation.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = MANIFEST_TAG.to_vec();
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_digest);
        out.extend_from_slice(&self.journal_head);
        self.floors.encode(&mut out);
        out
    }

    /// Decodes a canonical v1 manifest and rejects trailing or unsupported fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecoveryError> {
        let mut reader = Reader::new(bytes);
        if reader.take(MANIFEST_TAG.len())? != MANIFEST_TAG {
            return Err(RecoveryError::Malformed("manifest tag"));
        }
        let scope = reader.array()?;
        let schema_version = reader.u64()?;
        let sequence = reader.u64()?;
        let key_version = reader.u64()?;
        let ciphertext_len = reader.u64()?;
        let ciphertext_digest = reader.array()?;
        let journal_head = reader.array()?;
        let floors = SafetyFloors::decode(&mut reader)?;
        if !reader.done() || schema_version != 1 || key_version == 0 {
            return Err(RecoveryError::Malformed("manifest fields"));
        }
        Ok(Self {
            scope,
            schema_version,
            sequence,
            key_version,
            ciphertext_len,
            ciphertext_digest,
            journal_head,
            floors,
        })
    }

    /// Content-addressed identifier for this exact manifest.
    pub fn id(&self) -> [u8; 48] {
        sha384(&self.canonical_bytes())
    }
}

/// Encrypted snapshot and independent custody signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSnapshot {
    /// Canonical snapshot manifest.
    pub manifest: SnapshotManifest,
    /// Separate-custody signature over the manifest bytes.
    pub signature: Vec<u8>,
    /// AEAD ciphertext; plaintext is never stored by this crate.
    pub ciphertext: Vec<u8>,
}

impl SealedSnapshot {
    /// Encrypts and signs one consistent snapshot using external custody adapters.
    #[allow(clippy::too_many_arguments)]
    pub fn seal<K: RecoveryKeyCustody + ?Sized, A: RecoveryManifestAuthenticator + ?Sized>(
        scope: [u8; 48],
        sequence: u64,
        journal_head: [u8; 48],
        key_version: u64,
        floors: SafetyFloors,
        plaintext: &[u8],
        keys: &K,
        auth: &A,
    ) -> Result<Self, RecoveryError> {
        check_bytes(plaintext)?;
        if key_version == 0
            || keys.active_key_version(&scope)? != key_version
            || !keys.key_available(&scope, key_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        let ciphertext = keys.encrypt(
            &scope,
            key_version,
            &snapshot_aad(&scope, sequence, key_version),
            plaintext,
        )?;
        check_bytes(&ciphertext)?;
        let manifest = SnapshotManifest {
            scope,
            schema_version: 1,
            sequence,
            key_version,
            ciphertext_len: u64::try_from(ciphertext.len())
                .map_err(|_| RecoveryError::Malformed("ciphertext length"))?,
            ciphertext_digest: sha384(&ciphertext),
            journal_head,
            floors,
        };
        let signature = auth.sign(&scope, &manifest.canonical_bytes())?;
        if signature.is_empty() || signature.len() > SIGNATURE_LIMIT {
            return Err(RecoveryError::Malformed("manifest signature"));
        }
        Ok(Self {
            manifest,
            signature,
            ciphertext,
        })
    }

    /// Rereads manifest invariants and authenticates the ciphertext before decryption.
    pub fn open<K: RecoveryKeyCustody + ?Sized, A: RecoveryManifestAuthenticator + ?Sized>(
        &self,
        expected_scope: &[u8; 48],
        keys: &K,
        auth: &A,
    ) -> Result<Vec<u8>, RecoveryError> {
        let bytes = self.manifest.canonical_bytes();
        if SnapshotManifest::decode(&bytes)? != self.manifest
            || &self.manifest.scope != expected_scope
        {
            return Err(RecoveryError::ScopeMismatch);
        }
        if self.ciphertext.is_empty()
            || self.ciphertext.len() > MAX_RECOVERY_BYTES
            || u64::try_from(self.ciphertext.len()).ok() != Some(self.manifest.ciphertext_len)
            || sha384(&self.ciphertext) != self.manifest.ciphertext_digest
        {
            return Err(RecoveryError::CorruptManifest);
        }
        if self.signature.is_empty()
            || self.signature.len() > SIGNATURE_LIMIT
            || !auth.verify(expected_scope, &bytes, &self.signature)
        {
            return Err(RecoveryError::InvalidSignature);
        }
        if !keys.key_available(expected_scope, self.manifest.key_version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        let plaintext = keys.decrypt(
            expected_scope,
            self.manifest.key_version,
            &snapshot_aad(
                expected_scope,
                self.manifest.sequence,
                self.manifest.key_version,
            ),
            &self.ciphertext,
        )?;
        check_bytes(&plaintext)?;
        Ok(plaintext)
    }
}

/// One encrypted ordered record from the committed journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedJournalEntry {
    /// Exact hosted scope digest.
    pub scope: [u8; 48],
    /// Strictly increasing committed sequence.
    pub sequence: u64,
    /// Scoped data-key version used for encryption.
    pub key_version: u64,
    /// Hash of the preceding committed entry or scope genesis.
    pub previous_hash: [u8; 48],
    /// High-water marks after applying this committed entry.
    pub floors: SafetyFloors,
    /// Encrypted committed state transition and required bytes.
    pub ciphertext: Vec<u8>,
    /// SHA-384 of the canonical header and ciphertext.
    pub entry_hash: [u8; 48],
}

impl SealedJournalEntry {
    /// Encrypts a committed journal payload and binds it to its sequence and predecessor.
    pub fn seal<K: RecoveryKeyCustody + ?Sized>(
        scope: [u8; 48],
        sequence: u64,
        previous_hash: [u8; 48],
        key_version: u64,
        floors: SafetyFloors,
        plaintext: &[u8],
        keys: &K,
    ) -> Result<Self, RecoveryError> {
        check_bytes(plaintext)?;
        if sequence == 0
            || key_version == 0
            || keys.active_key_version(&scope)? != key_version
            || !keys.key_available(&scope, key_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        let aad = journal_aad(&scope, sequence, key_version, &previous_hash, floors);
        let ciphertext = keys.encrypt(&scope, key_version, &aad, plaintext)?;
        check_bytes(&ciphertext)?;
        let mut entry = Self {
            scope,
            sequence,
            key_version,
            previous_hash,
            floors,
            ciphertext,
            entry_hash: [0; 48],
        };
        entry.entry_hash = sha384(&entry.canonical_bytes());
        Ok(entry)
    }

    /// Canonical bytes hashed into the ordered journal chain.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = JOURNAL_TAG.to_vec();
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.previous_hash);
        self.floors.encode(&mut out);
        out.extend_from_slice(&(self.ciphertext.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes a canonical journal entry and recomputes its chain hash.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecoveryError> {
        let mut reader = Reader::new(bytes);
        if reader.take(JOURNAL_TAG.len())? != JOURNAL_TAG {
            return Err(RecoveryError::Malformed("journal tag"));
        }
        let scope = reader.array()?;
        let sequence = reader.u64()?;
        let key_version = reader.u64()?;
        let previous_hash = reader.array()?;
        let floors = SafetyFloors::decode(&mut reader)?;
        let ciphertext_len = reader.u64()?;
        if ciphertext_len == 0 || ciphertext_len > MAX_RECOVERY_BYTES as u64 {
            return Err(RecoveryError::Malformed("journal ciphertext length"));
        }
        let ciphertext = reader
            .take(
                usize::try_from(ciphertext_len)
                    .map_err(|_| RecoveryError::Malformed("journal ciphertext length"))?,
            )?
            .to_vec();
        if !reader.done() || sequence == 0 || key_version == 0 {
            return Err(RecoveryError::Malformed("journal fields"));
        }
        let mut entry = Self {
            scope,
            sequence,
            key_version,
            previous_hash,
            floors,
            ciphertext,
            entry_hash: [0; 48],
        };
        entry.entry_hash = sha384(&entry.canonical_bytes());
        Ok(entry)
    }

    /// Verifies hash and AEAD binding, then returns the committed payload.
    pub fn open<K: RecoveryKeyCustody + ?Sized>(
        &self,
        expected_scope: &[u8; 48],
        keys: &K,
    ) -> Result<Vec<u8>, RecoveryError> {
        if &self.scope != expected_scope {
            return Err(RecoveryError::ScopeMismatch);
        }
        if self.sequence == 0
            || self.key_version == 0
            || self.ciphertext.is_empty()
            || self.ciphertext.len() > MAX_RECOVERY_BYTES
        {
            return Err(RecoveryError::Malformed("journal fields"));
        }
        if sha384(&self.canonical_bytes()) != self.entry_hash {
            return Err(RecoveryError::JournalConflict {
                sequence: self.sequence,
            });
        }
        if !keys.key_available(expected_scope, self.key_version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        let clear = keys.decrypt(
            expected_scope,
            self.key_version,
            &journal_aad(
                expected_scope,
                self.sequence,
                self.key_version,
                &self.previous_hash,
                self.floors,
            ),
            &self.ciphertext,
        )?;
        check_bytes(&clear)?;
        Ok(clear)
    }
}

pub(super) fn snapshot_aad(scope: &[u8; 48], sequence: u64, key_version: u64) -> Vec<u8> {
    let mut out = SNAPSHOT_AAD_TAG.to_vec();
    out.extend_from_slice(scope);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

pub(super) fn journal_aad(
    scope: &[u8; 48],
    sequence: u64,
    key_version: u64,
    previous_hash: &[u8; 48],
    floors: SafetyFloors,
) -> Vec<u8> {
    let mut out = JOURNAL_AAD_TAG.to_vec();
    out.extend_from_slice(scope);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(previous_hash);
    floors.encode(&mut out);
    out
}

pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], RecoveryError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(RecoveryError::Malformed("record length"))?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or(RecoveryError::Malformed("record length"))?;
        self.offset = end;
        Ok(result)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RecoveryError> {
        self.take(N)?
            .try_into()
            .map_err(|_| RecoveryError::Malformed("record field"))
    }

    pub(super) fn u64(&mut self) -> Result<u64, RecoveryError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn floor(&mut self) -> Result<SafetyFloor, RecoveryError> {
        Ok(SafetyFloor {
            revision: self.u64()?,
            digest: self.array()?,
        })
    }

    pub(super) fn done(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
