//! Signing on-ramp records: the Artifact_Statement a maintainer signs and the
//! Signature_File (`.pqsig`) that carries it (on-ramp Requirements 5, 6, 7).
//!
//! **ArtifactStatement** (`pqvcs/artifactsig/v1`, signed): the M1 signed
//! header, then
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | signer public key | Typed_Public_Key |
//! | 2 | artifact digest | hash name (bytes), digest (bytes) |
//! | 3 | artifact length | u64 |
//! | 4 | artifact name | bytes, absent allowed, at most 4,096 |
//! | 5 | source repository | bytes, absent allowed, at most 4,096 |
//! | 6 | source revision | bytes, absent allowed, at most 4,096 |
//! | 7 | release tag | bytes, absent allowed, at most 4,096 |
//! | 8 | CI run | bytes, absent allowed, at most 4,096 |
//! | 9 | signing time | u64, ms since the Unix epoch, UTC |
//!
//! **SignatureFile** (`pqvcs/artifactsigfile/v1`, neither hashed nor signed):
//! the statement bytes exactly as signed, the signature algorithm ID, the
//! signature bytes.
//!
//! **Statement_ID**: the statement's digest algorithm applied to the
//! statement bytes only, which is M1's Entry_ID of the same payload. A
//! Signature_File or its signature bytes are never an identifier (E1,
//! Requirement 7.5): anyone can make another valid `.pqsig` for one statement.

use std::fmt;
use std::io::Read;

pub use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{default_backend, KeyId, KeyPair, Profile, PublicKey, SigAlgorithm, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{ArtifactError, DecodeError, KernelError, SigError};
use crate::hash::{digests_reader, HashAlgorithm, ObjectId};
use crate::record::{
    verify_payload, verify_payload_with_parsed_key, Payload, Signable, SignedHeader, SignedRecord,
};

/// Longest artifact name or other claim, in bytes (Requirement 6.6).
pub const MAX_CLAIM_LEN: usize = 4096;
/// Largest Signature_File, in bytes (Requirement 7.4).
pub const MAX_SIGNATURE_FILE_LEN: usize = 64 * 1024;

/// The plain SHA-384 or SHA-512 of an artifact's bytes, with no domain tag
/// or length prefix (Requirement 5.1). Rendered as `sha384:<lowercase hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArtifactDigest {
    alg: HashAlgorithm,
    digest: Vec<u8>,
}

impl ArtifactDigest {
    /// A digest from raw bytes, which must have the algorithm's length.
    pub fn new(alg: HashAlgorithm, digest: &[u8]) -> Result<Self, KernelError> {
        if digest.len() != alg.len() {
            return Err(KernelError::InvalidParams(
                "digest length does not match the hash algorithm",
            ));
        }
        Ok(Self {
            alg,
            digest: digest.to_vec(),
        })
    }

    /// The digest of everything `r` yields, read in bounded chunks, and the
    /// number of bytes read (Requirements 5.1, 5.4, 5.5).
    pub fn of_reader(alg: HashAlgorithm, r: &mut dyn Read) -> std::io::Result<(Self, u64)> {
        let (digest, len) = alg.digest_reader(r)?;
        Ok((Self { alg, digest }, len))
    }

    /// The hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The raw digest.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// `<hash name>:<lowercase hex>` (Requirement 5.3).
    pub fn render(&self) -> String {
        self.to_string()
    }

    /// Parses exactly the [`render`](Self::render) form, with the same rules
    /// as [`ObjectId::parse`]: `sha384` or `sha512`, a colon, and lowercase hex
    /// of the algorithm's length.
    pub fn parse(s: &str) -> Result<Self, KernelError> {
        let id = ObjectId::parse(s)?;
        Ok(Self {
            alg: id.alg(),
            digest: id.digest().to_vec(),
        })
    }

    /// Writes the hash name (bytes), then the raw digest (bytes).
    fn encode_into(&self, e: &mut Encoder) {
        e.bytes(self.alg.name().as_bytes());
        e.bytes(&self.digest);
    }

    /// Reads the form [`encode_into`](Self::encode_into) writes (Requirement 6.5).
    fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let alg = HashAlgorithm::from_name(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "artifact digest algorithm",
        })?;
        let digest = d.bytes()?;
        if digest.len() != alg.len() {
            return Err(DecodeError::InvalidValue {
                field: "artifact digest",
            });
        }
        Ok(Self {
            alg,
            digest: digest.to_vec(),
        })
    }
}

impl fmt::Display for ArtifactDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.name(), hex::encode(&self.digest))
    }
}

/// What the signer says about an artifact. None of it is checked by anyone
/// but the signer. `None` is absent; an empty value is never stored, because
/// it would encode exactly like an absent one (Requirement 6.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Claims {
    /// The artifact's file name, without directories.
    pub name: Option<Vec<u8>>,
    /// For example `https://github.com/owner/name`.
    pub source_repository: Option<Vec<u8>>,
    /// For example a Git commit ID as hex text.
    pub source_revision: Option<Vec<u8>>,
    /// The release tag.
    pub release_tag: Option<Vec<u8>>,
    /// For example `https://github.com/owner/name/actions/runs/<id>/attempts/<n>`.
    pub ci_run: Option<Vec<u8>>,
    /// Milliseconds since the Unix epoch, UTC.
    pub signing_time: u64,
}

/// `None` for an empty value.
fn non_empty(v: impl Into<Vec<u8>>) -> Option<Vec<u8>> {
    Some(v.into()).filter(|v| !v.is_empty())
}

impl Claims {
    /// Claims with only a signing time.
    pub fn new(signing_time: u64) -> Self {
        Self {
            signing_time,
            ..Self::default()
        }
    }

    /// Sets the artifact name; an empty value makes it absent.
    pub fn with_name(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.name = non_empty(v);
        self
    }

    /// Sets the source repository; an empty value makes it absent.
    pub fn with_source_repository(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.source_repository = non_empty(v);
        self
    }

    /// Sets the source revision; an empty value makes it absent.
    pub fn with_source_revision(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.source_revision = non_empty(v);
        self
    }

    /// Sets the release tag; an empty value makes it absent.
    pub fn with_release_tag(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.release_tag = non_empty(v);
        self
    }

    /// Sets the CI run; an empty value makes it absent.
    pub fn with_ci_run(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.ci_run = non_empty(v);
        self
    }

    /// The five byte-string claims in encoding order.
    fn byte_claims(&self) -> [&Option<Vec<u8>>; 5] {
        [
            &self.name,
            &self.source_repository,
            &self.source_revision,
            &self.release_tag,
            &self.ci_run,
        ]
    }
}

/// Field names for decode errors, in encoding order.
const CLAIM_FIELDS: [&str; 5] = [
    "artifact name",
    "source repository",
    "source revision",
    "release tag",
    "CI run",
];

/// What is signed: who signed, which bytes, and the signer's claims
/// (Requirement 6). Encoded after the M1 signed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactStatement {
    /// The signer's public key. It must match the signed header.
    pub signer: PublicKey,
    /// The artifact's digest.
    pub digest: ArtifactDigest,
    /// The artifact's length in bytes.
    pub length: u64,
    /// The signer's claims.
    pub claims: Claims,
}

impl Signable for ArtifactStatement {
    const TAG: DomainTag = DomainTag::ARTIFACT_SIG;

    /// Refuses (through [`Encoder::refuse`]) a claim that is present but
    /// empty, or longer than [`MAX_CLAIM_LEN`] (Requirements 6.6, 6.10).
    fn encode_fields(&self, e: &mut Encoder) {
        self.signer.encode_typed_into(e);
        self.digest.encode_into(e);
        e.u64(self.length);
        for claim in self.claims.byte_claims() {
            match claim {
                Some(v) if v.is_empty() => e.refuse("a present claim is empty"),
                Some(v) if v.len() > MAX_CLAIM_LEN => {
                    e.refuse("a claim is longer than 4,096 bytes")
                }
                _ => {}
            }
            e.optional(claim.as_deref());
        }
        e.u64(self.claims.signing_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let signer = PublicKey::decode_typed_from(d)?;
        let digest = ArtifactDigest::decode_from(d)?;
        let length = d.u64()?;
        let mut claims: [Option<Vec<u8>>; 5] = Default::default();
        for (claim, field) in claims.iter_mut().zip(CLAIM_FIELDS) {
            let v = d.optional()?;
            if v.is_some_and(|v| v.len() > MAX_CLAIM_LEN) {
                return Err(DecodeError::InvalidValue { field });
            }
            *claim = v.map(<[u8]>::to_vec);
        }
        let signing_time = d.u64()?;
        let [name, source_repository, source_revision, release_tag, ci_run] = claims;
        Ok(Self {
            signer,
            digest,
            length,
            claims: Claims {
                name,
                source_repository,
                source_revision,
                release_tag,
                ci_run,
                signing_time,
            },
        })
    }

    /// The signer key must have the header's profile, algorithm and
    /// component Key_IDs (Requirement 6.4).
    fn check_header(&self, header: &SignedHeader) -> Result<(), DecodeError> {
        if SignedHeader::for_key(&self.signer) != *header {
            return Err(DecodeError::InvalidValue {
                field: "signer public key",
            });
        }
        Ok(())
    }
}

/// A `.pqsig` file: a signed Artifact_Statement (Requirement 7).
///
/// Decoding checks that it is internally consistent; it is not trusted until
/// verified against a pinned Key_ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFile {
    /// The statement bytes and the signature over them.
    pub signed: SignedRecord<ArtifactStatement>,
}

impl SignatureFile {
    /// Signs a statement about an artifact with `key`, under the key's own
    /// profile. The statement's signer is `key`'s public key.
    ///
    /// [`KernelError::InvalidParams`] for an empty or over-long claim.
    pub fn sign(
        key: &KeyPair,
        digest: ArtifactDigest,
        length: u64,
        claims: Claims,
    ) -> Result<Self, KernelError> {
        let statement = ArtifactStatement {
            signer: key.public().clone(),
            digest,
            length,
            claims,
        };
        Ok(Self {
            signed: SignedRecord::sign(&statement, key, key.profile())?,
        })
    }

    /// The decoded statement and its header.
    pub fn statement(&self) -> Result<Payload<ArtifactStatement>, DecodeError> {
        self.signed.decode_payload()
    }

    /// The Statement_ID: the statement's digest algorithm applied to the
    /// statement bytes only (Requirements 6.7, 6.8). It equals
    /// [`SignedRecord::entry_id`] under that algorithm.
    pub fn statement_id(&self) -> Result<ObjectId, KernelError> {
        let alg = self.statement()?.record.digest.alg();
        Ok(ObjectId::of_encoded(alg, &self.signed.payload))
    }
}

impl Canonical for SignatureFile {
    const TAG: DomainTag = DomainTag::ARTIFACT_SIG_FILE;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(&self.signed.payload);
        e.bytes(self.signed.signature.alg().id());
        e.bytes(self.signed.signature.bytes());
        e.finish()
    }

    /// Decodes the container, then the statement (including its header
    /// checks), and requires the container's algorithm ID to equal the
    /// header's (Requirement 7.2).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let payload = d.bytes()?;
        let alg_id = d.bytes()?;
        let signature = d.bytes()?;
        d.finish()?;
        let bad_alg = DecodeError::InvalidValue {
            field: "signature algorithm id",
        };
        let alg = SigAlgorithm::from_id(alg_id).ok_or(bad_alg.clone())?;
        let statement = Payload::<ArtifactStatement>::decode(payload)?;
        if statement.header.alg != alg {
            return Err(bad_alg);
        }
        Ok(Self {
            signed: SignedRecord::from_parts(
                payload.to_vec(),
                Signature::new(alg, signature.to_vec()),
            ),
        })
    }
}

/// What a Verifier requires of a Signature_File and its artifact.
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions<'a> {
    /// The Key_IDs the project publishes. Must not be empty (Requirement 9.10).
    pub pins: &'a [KeyId],
    /// The profile to require; `None` uses the signer key's (Requirement 9.6).
    pub profile: Option<Profile>,
    /// A digest the artifact must also have, under its own algorithm (Requirement 9.4).
    pub digest_pin: Option<&'a ArtifactDigest>,
    /// The name the statement must carry: the artifact's file name without
    /// directories, or the name the user gave (Requirement 9.11).
    pub expected_name: &'a [u8],
    /// The source repository the statement must carry, if given.
    pub expected_repo: Option<&'a [u8]>,
    /// The source revision the statement must carry, if given.
    pub expected_revision: Option<&'a [u8]>,
    /// The release tag the statement must carry, if given (Requirement 9.12).
    pub expected_tag: Option<&'a [u8]>,
    /// The CI run the statement must carry, if given.
    pub expected_run: Option<&'a [u8]>,
}

/// A verified artifact: what the pinned key signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    /// The signer's Key_ID, one of the pins.
    pub key_id: KeyId,
    /// The statement's profile.
    pub profile: Profile,
    /// The signature algorithm.
    pub alg: SigAlgorithm,
    /// The artifact's digest, which the statement names.
    pub digest: ArtifactDigest,
    /// The artifact's length in bytes.
    pub length: u64,
    /// The Statement_ID.
    pub statement_id: ObjectId,
    /// The signer's claims, checked against any expected values in [`VerifyOptions`].
    pub claims: Claims,
}

/// The read cap: one byte more than [`MAX_SIGNATURE_FILE_LEN`].
const SIGNATURE_FILE_READ_CAP: u64 = 65_537;

/// Reads a Signature_File, reading at most 64 KiB and one byte
/// ([`ArtifactError::TooLarge`] if there is more, Requirement 7.4).
pub fn read_signature_file(r: &mut dyn Read) -> Result<Vec<u8>, ArtifactError> {
    let mut bytes = Vec::new();
    Read::take(r, SIGNATURE_FILE_READ_CAP).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(ArtifactError::TooLarge);
    }
    Ok(bytes)
}

/// Verifies a Signature_File against the artifact read from `artifact`.
///
/// Checks, in this order, stopping at the first failure:
///
/// 1. at least one Key_ID is pinned ([`ArtifactError::NoPins`]);
/// 2. the bytes are at most 64 KiB ([`ArtifactError::TooLarge`]) and decode as
///    a Signature_File, statement and header checks included
///    ([`ArtifactError::Malformed`]);
/// 3. the signer's Key_ID is pinned ([`ArtifactError::KeyNotPinned`]);
/// 4. the configured profile, or the signer's, is the statement's
///    ([`ArtifactError::ProfileMismatch`]);
/// 5. an RFC 10073 signature needs this build's context-string capability
///    ([`ArtifactError::UnsupportedInThisBuild`], Requirement 11.4);
/// 6. M1's [`verify_payload`] passes, with its strict DER rules for the ECDSA
///    half ([`ArtifactError::BadSignature`]);
/// 7. one read of the artifact gives the statement's length
///    ([`ArtifactError::LengthMismatch`]) and digest
///    ([`ArtifactError::DigestMismatch`]);
/// 8. the statement names `expected_name` ([`ArtifactError::NameMismatch`]; an
///    absent name never matches) and, when given, `expected_repo`
///    ([`ArtifactError::RepoMismatch`]), `expected_revision`
///    ([`ArtifactError::RevisionMismatch`]), `expected_tag`
///    ([`ArtifactError::TagMismatch`]), and `expected_run`
///    ([`ArtifactError::RunMismatch`]) (an absent claim never matches);
/// 9. the digest pin, if any, equals the artifact's digest under the pin's own
///    algorithm, computed in the same read ([`ArtifactError::DigestNotPinned`]).
///
/// The public key inside the file is trusted only once step 3 ties it to a pin.
pub fn verify_artifact(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedArtifact, ArtifactError> {
    verify_artifact_inner(sig_file, artifact, opts, None)
}

/// Like [`verify_artifact`], executing all nine checks in the same order
/// (including a fresh read of `artifact` for Requirement 8.6), but reusing a
/// pre-parsed [`ParsedVerifyKey`] and per-worker [`VerifyScratch`] when the
/// statement's pinned signer matches `parsed_key`.
pub fn verify_artifact_with_parsed_key(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
) -> Result<VerifiedArtifact, ArtifactError> {
    verify_artifact_inner(sig_file, artifact, opts, Some((parsed_key, scratch)))
}

fn verify_artifact_inner(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
    parsed: Option<(&ParsedVerifyKey, &mut VerifyScratch)>,
) -> Result<VerifiedArtifact, ArtifactError> {
    // 1.
    if opts.pins.is_empty() {
        return Err(ArtifactError::NoPins);
    }
    // 2.
    if sig_file.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(ArtifactError::TooLarge);
    }
    let file = SignatureFile::decode(sig_file).map_err(ArtifactError::Malformed)?;
    let Payload { header, record } = file.statement().map_err(ArtifactError::Malformed)?;
    // 3.
    let key_id = record.signer.key_id();
    if !opts.pins.contains(&key_id) {
        return Err(ArtifactError::KeyNotPinned { signer: key_id });
    }
    // 4.
    let profile = opts.profile.unwrap_or(record.signer.profile());
    if header.profile != profile {
        return Err(ArtifactError::ProfileMismatch {
            expected: profile,
            found: header.profile,
        });
    }
    // 5.
    let alg = file.signed.signature.alg();
    if alg == SigAlgorithm::CompositeMlDsa87EcdsaP384 && !default_backend().supports_context() {
        return Err(ArtifactError::UnsupportedInThisBuild { alg });
    }
    // 6.
    let sig_result = match parsed {
        Some((parsed_key, scratch)) if key_id == parsed_key.key_id() => {
            verify_payload_with_parsed_key(
                ArtifactStatement::TAG,
                profile,
                parsed_key,
                scratch,
                &file.signed.payload,
                &file.signed.signature,
            )
        }
        _ => verify_payload(
            ArtifactStatement::TAG,
            profile,
            &record.signer,
            &file.signed.payload,
            &file.signed.signature,
        ),
    };
    sig_result.map_err(|e| match e {
        KernelError::Signature(e) => ArtifactError::BadSignature(e),
        KernelError::Decode(e) => ArtifactError::Malformed(e),
        _ => ArtifactError::BadSignature(SigError::Malformed),
    })?;
    // 7.
    let statement_alg = record.digest.alg();
    let pin_alg = opts
        .digest_pin
        .map(ArtifactDigest::alg)
        .filter(|a| *a != statement_alg);
    let algs: Vec<HashAlgorithm> = std::iter::once(statement_alg).chain(pin_alg).collect();
    let (digests, length) = digests_reader(&algs, artifact)?;
    if length != record.length {
        return Err(ArtifactError::LengthMismatch {
            statement: record.length,
            artifact: length,
        });
    }
    if digests.first().map(Vec::as_slice) != Some(record.digest.digest()) {
        return Err(ArtifactError::DigestMismatch);
    }
    // 8.
    if record.claims.name.as_deref() != Some(opts.expected_name) {
        return Err(ArtifactError::NameMismatch);
    }
    if let Some(repo) = opts.expected_repo {
        if record.claims.source_repository.as_deref() != Some(repo) {
            return Err(ArtifactError::RepoMismatch);
        }
    }
    if let Some(revision) = opts.expected_revision {
        if record.claims.source_revision.as_deref() != Some(revision) {
            return Err(ArtifactError::RevisionMismatch);
        }
    }
    if let Some(tag) = opts.expected_tag {
        if record.claims.release_tag.as_deref() != Some(tag) {
            return Err(ArtifactError::TagMismatch);
        }
    }
    if let Some(run) = opts.expected_run {
        if record.claims.ci_run.as_deref() != Some(run) {
            return Err(ArtifactError::RunMismatch);
        }
    }
    // 9.
    if let Some(pin) = opts.digest_pin {
        let actual = if pin.alg() == statement_alg {
            digests.first()
        } else {
            digests.get(1)
        };
        if actual.map(Vec::as_slice) != Some(pin.digest()) {
            return Err(ArtifactError::DigestNotPinned);
        }
    }
    let statement_id = ObjectId::of_encoded(statement_alg, &file.signed.payload);
    Ok(VerifiedArtifact {
        key_id,
        profile,
        alg,
        digest: record.digest,
        length,
        statement_id,
        claims: record.claims,
    })
}

#[cfg(test)]
mod backend_tests {
    use super::*;

    fn digest_of(alg: HashAlgorithm, data: &[u8]) -> ArtifactDigest {
        ArtifactDigest::new(alg, &alg.digest(data)).unwrap()
    }

    fn signed(key: &KeyPair, claims: Claims) -> Result<SignatureFile, KernelError> {
        SignatureFile::sign(key, digest_of(HashAlgorithm::Sha384, b"x"), 1, claims)
    }

    #[test]
    fn digests_render_parse_and_read() {
        for alg in HashAlgorithm::ALL {
            let d = digest_of(alg, b"abc");
            assert_eq!(
                d.render(),
                format!("{}:{}", alg.name(), hex::encode(alg.digest(b"abc")))
            );
            assert_eq!(ArtifactDigest::parse(&d.render()).unwrap(), d);
            let (r, n) = ArtifactDigest::of_reader(alg, &mut &b"abc"[..]).unwrap();
            assert_eq!((r, n), (d, 3));
        }
        assert!(ArtifactDigest::parse("sha256:00").is_err());
        assert!(ArtifactDigest::new(HashAlgorithm::Sha512, &[0; 48]).is_err());
    }

    #[test]
    fn claim_constructors_drop_empty_values() {
        let c = Claims::new(5)
            .with_name("")
            .with_source_repository(Vec::new())
            .with_source_revision("r")
            .with_release_tag("")
            .with_ci_run("u");
        assert_eq!(c.name, None);
        assert_eq!(c.source_repository, None);
        assert_eq!(c.source_revision.as_deref(), Some(&b"r"[..]));
        assert_eq!(c.release_tag, None);
        assert_eq!(c.ci_run.as_deref(), Some(&b"u"[..]));
        assert_eq!(c.signing_time, 5);
    }

    #[test]
    fn claims_of_4096_bytes_are_accepted_and_4097_rejected() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let at_limit = Claims::new(0)
            .with_name(vec![b'n'; MAX_CLAIM_LEN])
            .with_ci_run(vec![b'c'; MAX_CLAIM_LEN]);
        let file = signed(&key, at_limit.clone()).unwrap();
        let bytes = file.encode().unwrap();
        let back = SignatureFile::decode(&bytes).unwrap();
        assert_eq!(back, file);
        assert_eq!(back.statement().unwrap().record.claims, at_limit);

        for (field, name) in CLAIM_FIELDS.iter().enumerate() {
            let mut c = Claims::new(0);
            let long = Some(vec![b'x'; MAX_CLAIM_LEN + 1]);
            match field {
                0 => c.name = long,
                1 => c.source_repository = long,
                2 => c.source_revision = long,
                3 => c.release_tag = long,
                _ => c.ci_run = long,
            }
            assert!(matches!(
                signed(&key, c.clone()),
                Err(KernelError::InvalidParams(_))
            ));
            // A hand-made encoding with the long claim is rejected by the decoder.
            let statement = ArtifactStatement {
                signer: key.public().clone(),
                digest: digest_of(HashAlgorithm::Sha384, b"x"),
                length: 1,
                claims: Claims::new(0),
            };
            let mut e = Encoder::new(DomainTag::ARTIFACT_SIG);
            SignedHeader::for_key(key.public()).encode_into(&mut e);
            statement.signer.encode_typed_into(&mut e);
            statement.digest.encode_into(&mut e);
            e.u64(1);
            for i in 0..5 {
                if i == field {
                    e.bytes(&[b'x'; MAX_CLAIM_LEN + 1]);
                } else {
                    e.absent();
                }
            }
            e.u64(0);
            let bytes = e.finish().unwrap();
            assert_eq!(
                Payload::<ArtifactStatement>::decode(&bytes),
                Err(DecodeError::InvalidValue { field: name })
            );
        }
    }

    #[test]
    fn a_present_empty_claim_is_refused() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let mut c = Claims::new(0).with_name("app");
        c.release_tag = Some(Vec::new());
        assert!(matches!(
            signed(&key, c),
            Err(KernelError::InvalidParams("a present claim is empty"))
        ));
    }

    #[test]
    fn composite_signature_file_with_short_claims_is_under_64_kib() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let claims = Claims::new(1_796_616_000_000)
            .with_name("app-1.0.tar.gz")
            .with_source_repository("https://github.com/owner/name")
            .with_source_revision("0123456789abcdef0123456789abcdef01234567")
            .with_release_tag("v1.0")
            .with_ci_run("https://github.com/owner/name/actions/runs/1/attempts/1");
        let file = signed(&key, claims).unwrap();
        let bytes = file.encode().unwrap();
        assert!(bytes.len() < MAX_SIGNATURE_FILE_LEN, "{}", bytes.len());
        assert!(bytes.len() < 8 * 1024, "{}", bytes.len());
        assert_eq!(SignatureFile::decode(&bytes).unwrap(), file);
    }

    #[test]
    fn statement_id_is_the_entry_id_of_the_statement_bytes() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        for alg in HashAlgorithm::ALL {
            let file =
                SignatureFile::sign(&key, digest_of(alg, b"data"), 4, Claims::new(1)).unwrap();
            let id = file.statement_id().unwrap();
            assert_eq!(id.alg(), alg);
            assert_eq!(id.digest(), file.signed.entry_id(alg));
            assert_eq!(id.digest(), alg.digest(&file.signed.payload));
            // A second signing has other signature bytes and the same ID.
            let again =
                SignatureFile::sign(&key, digest_of(alg, b"data"), 4, Claims::new(1)).unwrap();
            assert_ne!(again.signed.signature, file.signed.signature);
            assert_eq!(again.statement_id().unwrap(), id);
        }
    }

    #[test]
    fn decode_checks_signer_and_algorithm_against_the_header() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let other = KeyPair::generate(Profile::Default).unwrap();
        let file = signed(&key, Claims::new(0)).unwrap();
        let payload = file.statement().unwrap();

        // Signer key other than the header's.
        let swapped = Payload {
            header: payload.header.clone(),
            record: ArtifactStatement {
                signer: other.public().clone(),
                ..payload.record.clone()
            },
        };
        assert_eq!(
            Payload::<ArtifactStatement>::decode(&swapped.encode().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "signer public key"
            })
        );

        // Container algorithm ID other than the header's.
        let other_alg = match key.alg() {
            SigAlgorithm::CompositeMlDsa87EcdsaP384 => SigAlgorithm::InterimMlDsa87EcdsaP384,
            _ => SigAlgorithm::CompositeMlDsa87EcdsaP384,
        };
        let relabeled = SignatureFile {
            signed: SignedRecord::from_parts(
                file.signed.payload.clone(),
                Signature::new(other_alg, file.signed.signature.bytes().to_vec()),
            ),
        };
        assert_eq!(
            SignatureFile::decode(&relabeled.encode().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "signature algorithm id"
            })
        );
    }

    #[test]
    fn verify_artifact_enforces_repo_revision_and_run_claims() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let data = b"release payload";
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let claims = Claims::new(1_700_000_000_000)
            .with_name("app.tar.gz")
            .with_source_repository("https://github.com/org/repo")
            .with_source_revision("0123456789abcdef0123456789abcdef01234567")
            .with_release_tag("v1.0.0")
            .with_ci_run("https://github.com/org/repo/actions/runs/42/attempts/1");
        let sig = SignatureFile::sign(&key, digest.clone(), length, claims)
            .unwrap()
            .encode()
            .unwrap();
        let pins = [key.key_id()];
        let base_opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"app.tar.gz",
            expected_repo: Some(b"https://github.com/org/repo"),
            expected_revision: Some(b"0123456789abcdef0123456789abcdef01234567"),
            expected_tag: Some(b"v1.0.0"),
            expected_run: Some(b"https://github.com/org/repo/actions/runs/42/attempts/1"),
        };
        assert!(verify_artifact(&sig, &mut &data[..], &base_opts).is_ok());

        // Differing values return typed mismatch errors.
        assert!(matches!(
            verify_artifact(
                &sig,
                &mut &data[..],
                &VerifyOptions {
                    expected_repo: Some(b"https://github.com/other/repo"),
                    ..base_opts
                }
            ),
            Err(ArtifactError::RepoMismatch)
        ));
        assert!(matches!(
            verify_artifact(
                &sig,
                &mut &data[..],
                &VerifyOptions {
                    expected_revision: Some(b"deadbeef"),
                    ..base_opts
                }
            ),
            Err(ArtifactError::RevisionMismatch)
        ));
        assert!(matches!(
            verify_artifact(
                &sig,
                &mut &data[..],
                &VerifyOptions {
                    expected_run: Some(b"https://github.com/org/repo/actions/runs/99"),
                    ..base_opts
                }
            ),
            Err(ArtifactError::RunMismatch)
        ));

        // Absent claims are treated as mismatches when expected.
        let minimal_claims = Claims::new(1_700_000_000_000).with_name("app.tar.gz");
        let minimal_sig = SignatureFile::sign(&key, digest, length, minimal_claims)
            .unwrap()
            .encode()
            .unwrap();
        let no_optional = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"app.tar.gz",
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        assert!(verify_artifact(&minimal_sig, &mut &data[..], &no_optional).is_ok());
        assert!(matches!(
            verify_artifact(
                &minimal_sig,
                &mut &data[..],
                &VerifyOptions {
                    expected_repo: Some(b"https://github.com/org/repo"),
                    ..no_optional
                }
            ),
            Err(ArtifactError::RepoMismatch)
        ));
        assert!(matches!(
            verify_artifact(
                &minimal_sig,
                &mut &data[..],
                &VerifyOptions {
                    expected_revision: Some(b"0123456789abcdef0123456789abcdef01234567"),
                    ..no_optional
                }
            ),
            Err(ArtifactError::RevisionMismatch)
        ));
        assert!(matches!(
            verify_artifact(
                &minimal_sig,
                &mut &data[..],
                &VerifyOptions {
                    expected_run: Some(b"https://github.com/org/repo/actions/runs/42/attempts/1"),
                    ..no_optional
                }
            ),
            Err(ArtifactError::RunMismatch)
        ));
    }

    #[test]
    fn verify_artifact_with_parsed_key_matches_verify_artifact() {
        for profile in [Profile::Default, Profile::Strict] {
            let (key, _) = KeyPair::generate_exportable(profile).unwrap();
            let parsed_key = ParsedVerifyKey::from_public_key(key.public());
            assert_eq!(parsed_key.key_id(), key.key_id());
            let mut scratch = VerifyScratch::new().unwrap();

            let data = b"parallel signing payload";
            let (digest, length) =
                ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
            let claims = Claims::new(1_700_000_000_000)
                .with_name("release.tar.gz")
                .with_release_tag("v2.0.0");
            let sig = SignatureFile::sign(&key, digest, length, claims)
                .unwrap()
                .encode()
                .unwrap();
            let pins = [key.key_id()];
            let opts = VerifyOptions {
                pins: &pins,
                profile: None,
                digest_pin: None,
                expected_name: b"release.tar.gz",
                expected_repo: None,
                expected_revision: None,
                expected_tag: Some(b"v2.0.0"),
                expected_run: None,
            };

            let unparsed = verify_artifact(&sig, &mut &data[..], &opts).unwrap();
            let parsed = verify_artifact_with_parsed_key(
                &sig,
                &mut &data[..],
                &opts,
                &parsed_key,
                &mut scratch,
            )
            .unwrap();
            assert_eq!(parsed, unparsed);

            // Fresh artifact read catches modified bytes (Requirement 8.6).
            let tampered_data = b"parallel signing payloaD";
            assert!(matches!(
                verify_artifact_with_parsed_key(
                    &sig,
                    &mut &tampered_data[..],
                    &opts,
                    &parsed_key,
                    &mut scratch
                ),
                Err(ArtifactError::DigestMismatch)
            ));

            // Tampered signature fails verification.
            let mut bad_sig = sig.clone();
            let last = bad_sig.last_mut().unwrap();
            *last ^= 0x01;
            assert!(matches!(
                verify_artifact_with_parsed_key(
                    &bad_sig,
                    &mut &data[..],
                    &opts,
                    &parsed_key,
                    &mut scratch
                ),
                Err(ArtifactError::BadSignature(_) | ArtifactError::Malformed(_))
            ));

            // Unpinned key fails at step 3.
            let (other_key, _) = KeyPair::generate_exportable(profile).unwrap();
            let other_pins = [other_key.key_id()];
            let other_opts = VerifyOptions {
                pins: &other_pins,
                ..opts
            };
            assert!(matches!(
                verify_artifact_with_parsed_key(
                    &sig,
                    &mut &data[..],
                    &other_opts,
                    &parsed_key,
                    &mut scratch
                ),
                Err(ArtifactError::KeyNotPinned { signer }) if signer == key.key_id()
            ));

            // Name mismatch fails at step 8.
            let wrong_name_opts = VerifyOptions {
                expected_name: b"other.tar.gz",
                ..opts
            };
            assert!(matches!(
                verify_artifact_with_parsed_key(
                    &sig,
                    &mut &data[..],
                    &wrong_name_opts,
                    &parsed_key,
                    &mut scratch
                ),
                Err(ArtifactError::NameMismatch)
            ));
        }
    }
}
