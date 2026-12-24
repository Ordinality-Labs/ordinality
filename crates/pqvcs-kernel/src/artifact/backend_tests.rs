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
fn encode_raw_signature_file(
    header: &SignedHeader,
    pk_alg: SigAlgorithm,
    raw_pk: &[u8],
    digest: &ArtifactDigest,
    length: u64,
    claims: &Claims,
    signature: &Signature,
) -> Vec<u8> {
    let mut payload_enc = Encoder::new(DomainTag::ARTIFACT_SIG);
    header.encode_into(&mut payload_enc);
    payload_enc.bytes(pk_alg.id());
    payload_enc.bytes(raw_pk);
    digest.encode_into(&mut payload_enc);
    payload_enc.u64(length);
    for claim in claims.byte_claims() {
        payload_enc.optional(claim.as_deref());
    }
    payload_enc.u64(claims.signing_time);
    let payload = payload_enc.finish().unwrap();

    let mut file_enc = Encoder::new(DomainTag::ARTIFACT_SIG_FILE);
    file_enc.bytes(&payload);
    file_enc.bytes(signature.alg().id());
    file_enc.bytes(signature.bytes());
    file_enc.finish().unwrap()
}

#[test]
fn artifact_verifier_raw_key_cache_hits_for_composite_and_strict() {
    for profile in [Profile::Default, Profile::Strict] {
        let key = KeyPair::generate(profile).unwrap();
        let data1 = b"cached composite/strict one";
        let data2 = b"cached composite/strict two";
        let (d1, l1) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data1[..]).unwrap();
        let (d2, l2) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data2[..]).unwrap();
        let sig1 = SignatureFile::sign(&key, d1, l1, Claims::new(100).with_name("one.bin"))
            .unwrap()
            .encode()
            .unwrap();
        let sig2 = SignatureFile::sign(&key, d2, l2, Claims::new(200).with_name("two.bin"))
            .unwrap()
            .encode()
            .unwrap();

        let pins = [key.key_id()];
        let opts1 = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"one.bin",
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        let opts2 = VerifyOptions {
            expected_name: b"two.bin",
            ..opts1
        };

        let verifier = ArtifactVerifier::new();
        let mut scratch = ArtifactVerifyScratch::new().unwrap();

        // First verification misses the raw-key cache and populates it on success.
        let decoded_before = decode_signature_file_for_verify(&sig1, Some(&verifier)).unwrap();
        assert!(matches!(decoded_before.signer, DecodedSigner::Decoded(_)));
        verifier
            .verify_with_scratch(&mut scratch, &sig1, &mut &data1[..], &opts1)
            .unwrap();
        assert_eq!(verifier.cached_key_count(), 1);

        // Second verification probes the raw-key cache and hits without PublicKey::from_encoded.
        let decoded_after = decode_signature_file_for_verify(&sig2, Some(&verifier)).unwrap();
        assert!(matches!(
            decoded_after.signer,
            DecodedSigner::Cached {
                key_id,
                profile: cached_profile,
                ..
            } if key_id == key.key_id() && cached_profile == profile
        ));

        let verified = verifier
            .verify_with_scratch(&mut scratch, &sig2, &mut &data2[..], &opts2)
            .unwrap();
        let direct = verify_artifact(&sig2, &mut &data2[..], &opts2).unwrap();
        assert_eq!(verified, direct);
    }
}

#[test]
fn artifact_verifier_rejects_tampered_header_or_raw_key_bytes_as_malformed() {
    for profile in [Profile::Default, Profile::Strict] {
        let key = KeyPair::generate(profile).unwrap();
        let data = b"tamper payload";
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let claims = Claims::new(500).with_name("artifact.bin");
        let sig_file = SignatureFile::sign(&key, digest.clone(), length, claims.clone()).unwrap();
        let sig_bytes = sig_file.encode().unwrap();

        let pins = [key.key_id()];
        let opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"artifact.bin",
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };

        // Warm the verifier cache with a legitimate verification.
        let verifier = ArtifactVerifier::new();
        let mut scratch = ArtifactVerifyScratch::new().unwrap();
        verifier
            .verify_with_scratch(&mut scratch, &sig_bytes, &mut &data[..], &opts)
            .unwrap();
        assert_eq!(verifier.cached_key_count(), 1);

        let header = SignedHeader::for_key(key.public());
        let raw_pk = key.public().encode();
        let signature = &sig_file.signed.signature;
        assert!(verifier
            .lookup_by_header(&header, key.alg(), &raw_pk)
            .is_some());

        // 1. Mutated raw public key byte with matching header Key_ID must miss cache and fail Malformed.
        let mut mutated_pk = raw_pk.clone();
        mutated_pk[0] ^= 0x01;
        assert!(verifier
            .lookup_by_header(&header, key.alg(), &mutated_pk)
            .is_none());
        let mutated_sig = encode_raw_signature_file(
            &header,
            key.alg(),
            &mutated_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &mutated_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        // For composite keys, also test mutating the ECDSA half.
        if profile == Profile::Default {
            let mut mutated_ecdsa = raw_pk.clone();
            *mutated_ecdsa.last_mut().unwrap() ^= 0x01;
            assert!(verifier
                .lookup_by_header(&header, key.alg(), &mutated_ecdsa)
                .is_none());
            let mutated_ecdsa_sig = encode_raw_signature_file(
                &header,
                key.alg(),
                &mutated_ecdsa,
                &digest,
                length,
                &claims,
                signature,
            );
            assert!(matches!(
                verifier.verify_with_scratch(
                    &mut scratch,
                    &mutated_ecdsa_sig,
                    &mut &data[..],
                    &opts
                ),
                Err(ArtifactError::Malformed(_))
            ));
        }

        // 2. Wrong-length raw public key (truncated and extended) must miss cache and fail Malformed.
        let truncated_pk = &raw_pk[..raw_pk.len() - 1];
        assert!(verifier
            .lookup_by_header(&header, key.alg(), truncated_pk)
            .is_none());
        let truncated_sig = encode_raw_signature_file(
            &header,
            key.alg(),
            truncated_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &truncated_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        let mut extended_pk = raw_pk.clone();
        extended_pk.push(0x00);
        assert!(verifier
            .lookup_by_header(&header, key.alg(), &extended_pk)
            .is_none());
        let extended_sig = encode_raw_signature_file(
            &header,
            key.alg(),
            &extended_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &extended_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        // 3. Mismatched Typed_Public_Key algorithm with matching header Key_ID must fail Malformed.
        let wrong_alg = match key.alg() {
            SigAlgorithm::CompositeMlDsa87EcdsaP384 => SigAlgorithm::InterimMlDsa87EcdsaP384,
            SigAlgorithm::InterimMlDsa87EcdsaP384 => SigAlgorithm::CompositeMlDsa87EcdsaP384,
            SigAlgorithm::MlDsa87 => SigAlgorithm::CompositeMlDsa87EcdsaP384,
        };
        assert!(verifier
            .lookup_by_header(&header, wrong_alg, &raw_pk)
            .is_none());
        let wrong_alg_sig = encode_raw_signature_file(
            &header, wrong_alg, &raw_pk, &digest, length, &claims, signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &wrong_alg_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        // 4. Tampered header component Key_ID must miss cache and fail Malformed.
        let mut tampered_header = header.clone();
        let mut flipped = *tampered_header.component_key_ids[0].as_bytes();
        flipped[0] ^= 0x01;
        tampered_header.component_key_ids[0] = KeyId(flipped);
        assert!(verifier
            .lookup_by_header(&tampered_header, key.alg(), &raw_pk)
            .is_none());
        let tampered_header_sig = encode_raw_signature_file(
            &tampered_header,
            key.alg(),
            &raw_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &tampered_header_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));
    }
}
