use super::*;

fn digest_of(alg: HashAlgorithm, data: &[u8]) -> ArtifactDigest {
    ArtifactDigest::new(alg, &alg.digest(data)).unwrap()
}

fn signed(key: &KeyPair, claims: Claims) -> Result<SignatureFile, KernelError> {
    SignatureFile::sign(key, digest_of(HashAlgorithm::Sha384, b"x"), 1, claims)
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
fn artifact_verifier_checks_full_public_key_equality_before_cache_reuse() {
    let key_a = KeyPair::generate(Profile::Default).unwrap();
    let key_b = KeyPair::generate(Profile::Default).unwrap();
    let data = b"collision guard payload";
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_a = SignatureFile::sign(&key_a, digest, length, Claims::new(1).with_name("a.bin"))
        .unwrap()
        .encode()
        .unwrap();

    // Seed the cache with key_b's PublicKey stored under key_a's KeyId.
    let verifier = ArtifactVerifier::new();
    {
        let mut guard = verifier.keys.write().unwrap();
        guard.insert(
            key_a.key_id(),
            CachedVerifyKey {
                public_key: key_b.public().clone(),
                parsed: Arc::new(ParsedVerifyKey::from_public_key(key_b.public())),
            },
        );
    }

    let pins = [key_a.key_id()];
    let opts = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: b"a.bin",
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };

    // Full PublicKey equality fails on the mismatched cache entry, so verification
    // parses key_a fresh and verifies legitimately.
    let verified = verifier.verify(&sig_a, &mut &data[..], &opts).unwrap();
    assert_eq!(verified.key_id, key_a.key_id());

    // Tampered signature still fails.
    let mut tampered = sig_a;
    *tampered.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        verifier.verify(&tampered, &mut &data[..], &opts),
        Err(ArtifactError::BadSignature(_))
    ));
}
