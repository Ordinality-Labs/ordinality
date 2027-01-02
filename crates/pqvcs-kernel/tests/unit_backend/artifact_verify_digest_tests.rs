use pqvcs_kernel::artifact::{
    verify_artifact, verify_artifact_with_digest_and_parsed_key, ArtifactDigest, Claims,
    SignatureFile, VerifyOptions, MAX_SIGNATURE_FILE_LEN,
};
use pqvcs_kernel::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use pqvcs_kernel::crypto::{KeyPair, Profile, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::ArtifactError;
use pqvcs_kernel::hash::HashAlgorithm;

fn digest_of(alg: HashAlgorithm, data: &[u8]) -> ArtifactDigest {
    ArtifactDigest::new(alg, &alg.digest(data)).unwrap()
}

fn full_claims() -> Claims {
    Claims::new(1_700_000_000_000)
        .with_name("app.tar.gz")
        .with_source_repository("https://github.com/org/repo")
        .with_source_revision("0123456789abcdef0123456789abcdef01234567")
        .with_release_tag("v1.0.0")
        .with_ci_run("https://github.com/org/repo/actions/runs/42/attempts/1")
}

#[test]
fn verify_with_digest_and_parsed_key_matches_verify_artifact_for_valid_signatures() {
    let data = b"precomputed digest verification payload";
    for profile in [Profile::Default, Profile::Strict] {
        let key = KeyPair::generate(profile).unwrap();
        let other_key = KeyPair::generate(profile).unwrap();
        let parsed_key = ParsedVerifyKey::from_public_key(key.public());
        let other_parsed_key = ParsedVerifyKey::from_public_key(other_key.public());
        let mut scratch = VerifyScratch::new().unwrap();

        for alg in HashAlgorithm::ALL {
            let digest = digest_of(alg, data);
            let length = data.len() as u64;
            let sig_bytes = SignatureFile::sign(&key, digest.clone(), length, full_claims())
                .unwrap()
                .encode()
                .unwrap();
            let pins = [key.key_id()];
            let opts = VerifyOptions {
                pins: &pins,
                profile: Some(profile),
                digest_pin: Some(&digest),
                expected_name: b"app.tar.gz",
                expected_repo: Some(b"https://github.com/org/repo"),
                expected_revision: Some(b"0123456789abcdef0123456789abcdef01234567"),
                expected_tag: Some(b"v1.0.0"),
                expected_run: Some(b"https://github.com/org/repo/actions/runs/42/attempts/1"),
            };

            let expected = verify_artifact(&sig_bytes, &mut &data[..], &opts).unwrap();
            let actual = verify_artifact_with_digest_and_parsed_key(
                &sig_bytes,
                &digest,
                length,
                &opts,
                &parsed_key,
                &mut scratch,
            )
            .unwrap();
            assert_eq!(actual, expected);

            // When parsed_key belongs to a different key than the pinned signer,
            // verification falls back to decoding/verifying the statement's signer key.
            let fallback = verify_artifact_with_digest_and_parsed_key(
                &sig_bytes,
                &digest,
                length,
                &opts,
                &other_parsed_key,
                &mut scratch,
            )
            .unwrap();
            assert_eq!(fallback, expected);
        }
    }
}

#[test]
fn verify_with_digest_and_parsed_key_enforces_steps_1_through_9() {
    let data = b"artifact bytes for step ordering";
    let key = KeyPair::generate(Profile::Default).unwrap();
    let other_key = KeyPair::generate(Profile::Strict).unwrap();
    let parsed_key = ParsedVerifyKey::from_public_key(key.public());
    let mut scratch = VerifyScratch::new().unwrap();

    let digest = digest_of(HashAlgorithm::Sha384, data);
    let length = data.len() as u64;
    let sig_file = SignatureFile::sign(&key, digest.clone(), length, full_claims()).unwrap();
    let sig_bytes = sig_file.encode().unwrap();

    let pins = [key.key_id()];
    let base_opts = VerifyOptions {
        pins: &pins,
        profile: Some(Profile::Default),
        digest_pin: None,
        expected_name: b"app.tar.gz",
        expected_repo: Some(b"https://github.com/org/repo"),
        expected_revision: Some(b"0123456789abcdef0123456789abcdef01234567"),
        expected_tag: Some(b"v1.0.0"),
        expected_run: Some(b"https://github.com/org/repo/actions/runs/42/attempts/1"),
    };

    // Step 1: empty pins -> NoPins.
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                pins: &[],
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::NoPins)
    ));

    // Step 2: oversized and malformed signature files.
    let oversized = vec![0u8; MAX_SIGNATURE_FILE_LEN + 1];
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &oversized,
            &digest,
            length,
            &base_opts,
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::TooLarge)
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            b"not-a-signature-file",
            &digest,
            length,
            &base_opts,
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::Malformed(_))
    ));

    // Step 3: unpinned key -> KeyNotPinned.
    let other_pins = [other_key.key_id()];
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                pins: &other_pins,
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::KeyNotPinned { signer }) if signer == key.key_id()
    ));

    // Step 4: profile mismatch -> ProfileMismatch.
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                profile: Some(Profile::Strict),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::ProfileMismatch {
            expected: Profile::Strict,
            found: Profile::Default,
        })
    ));

    // Step 6: tampered signature -> BadSignature (wins over Step 7 length/digest mismatch).
    let mut bad_sig = sig_file.clone();
    let mut corrupted = bad_sig.signed.signature.bytes().to_vec();
    corrupted[0] ^= 0xff;
    bad_sig.signed.signature = Signature::new(bad_sig.signed.signature.alg(), corrupted);
    let bad_sig_bytes = bad_sig.encode().unwrap();
    let wrong_digest = digest_of(HashAlgorithm::Sha384, b"different");
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &bad_sig_bytes,
            &wrong_digest,
            length + 1,
            &base_opts,
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::BadSignature(_))
    ));

    // Step 7: length mismatch, digest mismatch, and hash algorithm mismatch.
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length + 1,
            &base_opts,
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::LengthMismatch {
            statement,
            artifact,
        }) if statement == length && artifact == length + 1
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &wrong_digest,
            length,
            &base_opts,
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::DigestMismatch)
    ));
    let wrong_alg_digest = digest_of(HashAlgorithm::Sha512, data);
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &wrong_alg_digest,
            length,
            &base_opts,
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::DigestMismatch)
    ));

    // Step 8: claim mismatches.
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                expected_name: b"other.tar.gz",
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::NameMismatch)
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                expected_repo: Some(b"https://github.com/other/repo"),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::RepoMismatch)
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                expected_revision: Some(b"deadbeef"),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::RevisionMismatch)
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                expected_tag: Some(b"v2.0.0"),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::TagMismatch)
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                expected_run: Some(b"https://github.com/org/repo/actions/runs/99/attempts/1"),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::RunMismatch)
    ));

    // Step 9: digest_pin mismatch (wrong digest bytes or different hash algorithm).
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                digest_pin: Some(&wrong_digest),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::DigestNotPinned)
    ));
    assert!(matches!(
        verify_artifact_with_digest_and_parsed_key(
            &sig_bytes,
            &digest,
            length,
            &VerifyOptions {
                digest_pin: Some(&wrong_alg_digest),
                ..base_opts
            },
            &parsed_key,
            &mut scratch,
        ),
        Err(ArtifactError::DigestNotPinned)
    ));
}
