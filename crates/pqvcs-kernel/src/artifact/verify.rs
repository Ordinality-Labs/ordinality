//! Artifact verification entry points and ordered Steps 1–9 implementation.

use std::io::Read;

use crate::crypto::sign::{verify_with_bytes, ParsedVerifyKey, VerifyScratch};
use crate::crypto::{default_backend, KeyId, SigAlgorithm};
use crate::error::ArtifactError;
use crate::hash::{digests_reader, HashAlgorithm, ObjectId};

use super::{
    decode_signature_file_for_verify, ArtifactDigest, ArtifactVerifier, ArtifactVerifyScratch,
    DecodedSigner, DecodedVerifySignatureFile, VerifiedArtifact, VerifyOptions,
    MAX_SIGNATURE_FILE_LEN,
};

fn available_parallelism() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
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
/// 6. the signature verifies under the signer's key, with strict DER rules for
///    the ECDSA half ([`ArtifactError::BadSignature`]);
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
    verify_artifact_core(sig_file, artifact, opts, VerifyStrategy::Direct, false)
}

/// Like [`verify_artifact`], executing all nine checks with the exact same
/// error precedence, but overlapping Step 6 signature verification with Step 7
/// streaming artifact hashing via [`std::thread::scope`] when at least two
/// hardware threads are available.
///
/// Intended for single-file verification of larger artifacts; multi-file batch
/// workers should continue using [`verify_artifact`] or
/// [`ArtifactVerifier::verify_with_scratch`] to avoid nested thread spawning.
pub fn verify_artifact_concurrent(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedArtifact, ArtifactError> {
    verify_artifact_core(sig_file, artifact, opts, VerifyStrategy::Direct, true)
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
    verify_artifact_core(
        sig_file,
        artifact,
        opts,
        VerifyStrategy::Parsed(parsed_key, scratch),
        false,
    )
}

pub(super) enum VerifyStrategy<'a> {
    Direct,
    Cached(&'a ArtifactVerifier, &'a mut ArtifactVerifyScratch),
    Parsed(&'a ParsedVerifyKey, &'a mut VerifyScratch),
}

fn verify_step6_signature(
    strategy: VerifyStrategy<'_>,
    signer: DecodedSigner,
    key_id: KeyId,
    payload: &[u8],
    alg: SigAlgorithm,
    signature_bytes: &[u8],
) -> Result<(), ArtifactError> {
    match (strategy, signer) {
        (VerifyStrategy::Cached(_, scratch), DecodedSigner::Cached { parsed, .. }) => parsed
            .verify_signature_bytes(&mut scratch.inner, payload, alg, signature_bytes)
            .map_err(ArtifactError::BadSignature),
        (VerifyStrategy::Cached(verifier, scratch), DecodedSigner::Decoded(pk)) => {
            verifier.verify_pinned_signature(scratch, &pk, key_id, payload, alg, signature_bytes)
        }
        (VerifyStrategy::Parsed(parsed_key, scratch), _) if key_id == parsed_key.key_id() => {
            parsed_key
                .verify_signature_bytes(scratch, payload, alg, signature_bytes)
                .map_err(ArtifactError::BadSignature)
        }
        (VerifyStrategy::Direct | VerifyStrategy::Parsed(_, _), DecodedSigner::Decoded(pk)) => {
            verify_with_bytes(default_backend(), &pk, payload, alg, signature_bytes)
                .map_err(ArtifactError::BadSignature)
        }
        (VerifyStrategy::Direct | VerifyStrategy::Parsed(_, _), DecodedSigner::Cached { .. }) => {
            unreachable!("raw-key cache is only probed for VerifyStrategy::Cached");
        }
    }
}

pub(super) fn verify_artifact_core(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
    strategy: VerifyStrategy<'_>,
    concurrent: bool,
) -> Result<VerifiedArtifact, ArtifactError> {
    // 1.
    if opts.pins.is_empty() {
        return Err(ArtifactError::NoPins);
    }
    // 2.
    if sig_file.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(ArtifactError::TooLarge);
    }
    let verifier = match &strategy {
        VerifyStrategy::Cached(verifier, _) => Some(*verifier),
        VerifyStrategy::Direct | VerifyStrategy::Parsed(_, _) => None,
    };
    let DecodedVerifySignatureFile {
        payload,
        alg,
        signature: signature_bytes,
        header,
        signer,
        digest,
        length: statement_length,
        claims,
    } = decode_signature_file_for_verify(sig_file, verifier).map_err(ArtifactError::Malformed)?;
    // 3.
    let key_id = signer.key_id();
    if !opts.pins.contains(&key_id) {
        return Err(ArtifactError::KeyNotPinned { signer: key_id });
    }
    // 4.
    let profile = opts.profile.unwrap_or(signer.profile());
    if header.profile != profile {
        return Err(ArtifactError::ProfileMismatch {
            expected: profile,
            found: header.profile,
        });
    }
    // 5.
    if alg == SigAlgorithm::CompositeMlDsa87EcdsaP384 && !default_backend().supports_context() {
        return Err(ArtifactError::UnsupportedInThisBuild { alg });
    }
    // 6 & 7. Step 2 already checked the domain tag, header algorithm/profile
    // consistency, container algorithm match, and signer-key header binding;
    // step 4 checked the configured profile. When concurrent overlap is opted
    // into, run Step 6 signature verification on a scoped thread while hashing
    // `artifact` on the calling thread, then inspect Step 6 before Step 7 to
    // preserve exact 1..9 error precedence.
    let statement_alg = digest.alg();
    let pin_alg = opts
        .digest_pin
        .map(ArtifactDigest::alg)
        .filter(|a| *a != statement_alg);
    let algs: Vec<HashAlgorithm> = std::iter::once(statement_alg).chain(pin_alg).collect();
    let (digests, length) =
        if concurrent && matches!(strategy, VerifyStrategy::Direct) && available_parallelism() >= 2
        {
            let DecodedSigner::Decoded(pk) = signer else {
                unreachable!("raw-key cache is only probed for VerifyStrategy::Cached");
            };
            let (sig_result, hash_result) = std::thread::scope(|scope| {
                let sig_handle = scope.spawn(move || {
                    verify_with_bytes(default_backend(), &pk, payload, alg, signature_bytes)
                        .map_err(ArtifactError::BadSignature)
                });
                let hash_result = digests_reader(&algs, artifact);
                let sig_result = match sig_handle.join() {
                    Ok(res) => res,
                    Err(payload) => std::panic::resume_unwind(payload),
                };
                (sig_result, hash_result)
            });
            sig_result?;
            hash_result?
        } else {
            verify_step6_signature(strategy, signer, key_id, payload, alg, signature_bytes)?;
            digests_reader(&algs, artifact)?
        };
    if length != statement_length {
        return Err(ArtifactError::LengthMismatch {
            statement: statement_length,
            artifact: length,
        });
    }
    if digests.first().map(Vec::as_slice) != Some(digest.digest()) {
        return Err(ArtifactError::DigestMismatch);
    }
    // 8.
    if claims.name.as_deref() != Some(opts.expected_name) {
        return Err(ArtifactError::NameMismatch);
    }
    if let Some(repo) = opts.expected_repo
        && claims.source_repository.as_deref() != Some(repo)
    {
        return Err(ArtifactError::RepoMismatch);
    }
    if let Some(revision) = opts.expected_revision
        && claims.source_revision.as_deref() != Some(revision)
    {
        return Err(ArtifactError::RevisionMismatch);
    }
    if let Some(tag) = opts.expected_tag
        && claims.release_tag.as_deref() != Some(tag)
    {
        return Err(ArtifactError::TagMismatch);
    }
    if let Some(run) = opts.expected_run
        && claims.ci_run.as_deref() != Some(run)
    {
        return Err(ArtifactError::RunMismatch);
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
    let statement_id = ObjectId::of_encoded(statement_alg, payload);
    Ok(VerifiedArtifact {
        key_id,
        profile,
        alg,
        digest,
        length,
        statement_id,
        claims,
    })
}
