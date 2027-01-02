use pqvcs_kernel::crypto::{KeyId, KeyPair, ParsedVerifyKey, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::error::{KernelError, SigError};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;
use pqvcs_kernel::object::{
    check_object, inspect_object, ChildExpect, InspectedObject, ObjectKind,
};
use pqvcs_kernel::record::SignedHeader;
use pqvcs_kernel::tag::{Tag, TagSignature};

fn obj_id(tag: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
}

#[test]
fn tag_unsigned_and_git_body_round_trip() {
    let target = obj_id(1);
    let tag = Tag {
        target: target.clone(),
        tagger: b"Alice <alice@example.com>".to_vec(),
        time: 1_700_000_000_000,
        message: b"Release v1.0.0\n".to_vec(),
        signature: None,
        git_tag_body: Some(b"object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1.0.0\ntagger Alice <alice@example.com> 1700000000 +0000\n\nRelease v1.0.0\n".to_vec()),
    };
    let encoded = tag.encode().unwrap();
    assert!(encoded.starts_with(b"pqvcs/tag/v1\0"));
    assert_eq!(check_object(&encoded), Ok(ObjectKind::Tag));
    let decoded = Tag::decode(&encoded).unwrap();
    assert_eq!(decoded, tag);

    let inspected = inspect_object(&encoded).unwrap();
    assert_eq!(inspected.kind(), ObjectKind::Tag);
    let refs = inspected.child_refs();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].id, target);
    assert_eq!(refs[0].expect, ChildExpect::Change);
}

#[test]
fn tag_sign_and_verify_offline_rejects_tampering_and_wrong_key() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let other_kp = KeyPair::generate(Profile::Default).unwrap();
    let target = obj_id(2);
    let tag = Tag::sign(
        target,
        b"Release Bot <bot@example.com>".to_vec(),
        1_700_000_123_000,
        b"Signed release".to_vec(),
        None,
        &kp,
    )
    .unwrap();
    let encoded = tag.encode().unwrap();
    let decoded = Tag::decode(&encoded).unwrap();
    assert_eq!(decoded, tag);
    decoded.verify_signature(kp.public()).unwrap();
    assert!(decoded.verify_signature(other_kp.public()).is_err());

    let mut tampered = decoded.clone();
    tampered.message = b"Tampered release".to_vec();
    assert!(tampered.verify_signature(kp.public()).is_err());

    let mut unsigned = decoded;
    unsigned.signature = None;
    assert!(unsigned.verify_signature(kp.public()).is_err());
}

#[test]
fn tag_encode_refuses_empty_signature_bytes() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let pk = kp.public();
    let tag = Tag {
        target: obj_id(3),
        tagger: b"Alice <alice@example.com>".to_vec(),
        time: 1_700_000_000_000,
        message: b"Release v1.0.0\n".to_vec(),
        signature: Some(TagSignature {
            header: SignedHeader::for_key(pk),
            signer: pk.key_id(),
            signature: Vec::new(),
        }),
        git_tag_body: None,
    };
    let err = tag.encode().unwrap_err();
    assert!(
        matches!(err, KernelError::InvalidParams(_)),
        "expected InvalidParams for empty signature bytes, got {err:?}"
    );
}

#[test]
fn view_v4_encodes_only_when_tag_objects_present_and_preserves_v1_v2_v3() {
    let wc = obj_id(10);
    let rev = obj_id(11);
    let tag_obj = obj_id(12);
    let ws_rev = obj_id(13);

    // Lightweight-only tags keep encoding as v2 (no workspaces) or v3 (with workspaces).
    let v2 = View::new_with_workspaces(
        wc.clone(),
        vec![],
        vec![(b"v1.0.0".to_vec(), rev.clone())],
        vec![],
    )
    .unwrap();
    let v2_bytes = v2.encode().unwrap();
    assert!(v2_bytes.starts_with(DomainTag::VIEW_V2.name().as_bytes()));
    assert_eq!(View::decode(&v2_bytes).unwrap(), v2);

    let v3 = View::new_with_workspaces(
        wc.clone(),
        vec![],
        vec![(b"v1.0.0".to_vec(), rev.clone())],
        vec![(b"ws2".to_vec(), ws_rev.clone())],
    )
    .unwrap();
    let v3_bytes = v3.encode().unwrap();
    assert!(v3_bytes.starts_with(DomainTag::VIEW_V3.name().as_bytes()));
    assert_eq!(View::decode(&v3_bytes).unwrap(), v3);

    // Annotated tag triggers v4 encoding and emits ChildExpect::Tag.
    let v4 = View::new_with_tag_objects(
        wc.clone(),
        vec![(b"main".to_vec(), rev.clone())],
        vec![
            (b"v1.0.0".to_vec(), rev.clone()),
            (b"v2.0.0".to_vec(), rev.clone()),
        ],
        vec![],
        vec![(b"v2.0.0".to_vec(), tag_obj.clone())],
    )
    .unwrap();
    let v4_bytes = v4.encode().unwrap();
    assert!(v4_bytes.starts_with(DomainTag::VIEW_V4.name().as_bytes()));
    let decoded = View::decode(&v4_bytes).unwrap();
    assert_eq!(decoded, v4);
    assert_eq!(decoded.tag(b"v2.0.0"), Some(&rev));
    assert_eq!(decoded.tag_object(b"v2.0.0"), Some(&tag_obj));
    assert_eq!(decoded.tag_object(b"v1.0.0"), None);

    let inspected = inspect_object(&v4_bytes).unwrap();
    assert!(matches!(inspected, InspectedObject::View(_)));
    let refs = inspected.child_refs();
    assert!(refs
        .iter()
        .any(|r| r.id == tag_obj && r.expect == ChildExpect::Tag));

    // Tag object without corresponding entry in `tags` is rejected.
    assert!(View::new_with_tag_objects(
        wc,
        vec![],
        vec![],
        vec![],
        vec![(b"orphan".to_vec(), tag_obj)],
    )
    .is_err());
}

fn signed_tag(kp: &KeyPair, n: u8, msg: &str) -> Tag {
    Tag::sign(
        obj_id(n),
        format!("Tagger {n} <t{n}@example.com>").into_bytes(),
        1_700_000_000_000 + u64::from(n),
        msg.as_bytes().to_vec(),
        None,
        kp,
    )
    .unwrap()
}

#[test]
fn verify_signature_with_parsed_key_checks_headers_and_payload() {
    let default_kp = KeyPair::generate(Profile::Default).unwrap();
    let strict_kp = KeyPair::generate(Profile::Strict).unwrap();
    let other_kp = KeyPair::generate(Profile::Default).unwrap();

    let default_parsed = ParsedVerifyKey::from_public_key(default_kp.public());
    let strict_parsed = ParsedVerifyKey::from_public_key(strict_kp.public());
    let other_parsed = ParsedVerifyKey::from_public_key(other_kp.public());

    let default_tag = signed_tag(&default_kp, 20, "default signed");
    let strict_tag = signed_tag(&strict_kp, 21, "strict signed");

    default_tag
        .verify_signature_with_parsed_key(&default_parsed)
        .unwrap();
    strict_tag
        .verify_signature_with_parsed_key(&strict_parsed)
        .unwrap();

    // Missing signature returns InvalidParams("tag has no native signature").
    let mut unsigned = default_tag.clone();
    unsigned.signature = None;
    assert!(matches!(
        unsigned.verify_signature_with_parsed_key(&default_parsed),
        Err(KernelError::InvalidParams("tag has no native signature"))
    ));
    assert!(matches!(
        unsigned.verify_signature(default_kp.public()),
        Err(KernelError::InvalidParams("tag has no native signature"))
    ));

    // Wrong key returns SigError::KeyIdMismatch.
    assert!(matches!(
        default_tag.verify_signature_with_parsed_key(&other_parsed),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));

    // Mismatched header profile returns SigError::KeyIdMismatch.
    let mut wrong_profile = default_tag.clone();
    wrong_profile.signature.as_mut().unwrap().header.profile = Profile::Strict;
    assert!(matches!(
        wrong_profile.verify_signature_with_parsed_key(&default_parsed),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));

    // Mismatched header algorithm returns SigError::KeyIdMismatch.
    let mut wrong_alg = default_tag.clone();
    wrong_alg.signature.as_mut().unwrap().header.alg = SigAlgorithm::MlDsa87;
    assert!(matches!(
        wrong_alg.verify_signature_with_parsed_key(&default_parsed),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));

    // Mismatched component_key_ids returns SigError::KeyIdMismatch.
    let mut wrong_components = default_tag.clone();
    wrong_components
        .signature
        .as_mut()
        .unwrap()
        .header
        .component_key_ids[0] = KeyId([0xAA; KeyId::LEN]);
    assert!(matches!(
        wrong_components.verify_signature_with_parsed_key(&default_parsed),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));

    // Tampered payload fails cryptographic verification.
    let mut tampered = default_tag;
    tampered.message = b"tampered".to_vec();
    let err = tampered
        .verify_signature_with_parsed_key(&default_parsed)
        .unwrap_err();
    assert!(
        matches!(err, KernelError::Signature(ref e) if *e != SigError::KeyIdMismatch),
        "expected cryptographic signature failure, got {err:?}"
    );
}

#[test]
fn verify_signatures_batch_empty_single_and_multi_signer() {
    assert!(Tag::verify_signatures_batch(&[]).is_empty());

    let signers = [
        KeyPair::generate(Profile::Default).unwrap(),
        KeyPair::generate(Profile::Default).unwrap(),
        KeyPair::generate(Profile::Strict).unwrap(),
        KeyPair::generate(Profile::Default).unwrap(),
    ];

    // Single-tag batch (inline path).
    let single_tag = signed_tag(&signers[0], 30, "single");
    let single_res = Tag::verify_signatures_batch(&[(&single_tag, signers[0].public())]);
    assert_eq!(single_res.len(), 1);
    assert!(
        single_res[0].is_ok(),
        "unexpected error: {:?}",
        single_res[0]
    );

    // Multi-signer batch with repeated signers to exercise ParsedVerifyKey deduplication.
    let mut tags = Vec::new();
    for i in 0..16u8 {
        let signer = &signers[usize::from(i) % signers.len()];
        tags.push(signed_tag(signer, 40 + i, &format!("release-{i}")));
    }
    let items: Vec<(&Tag, &pqvcs_kernel::crypto::PublicKey)> = tags
        .iter()
        .enumerate()
        .map(|(i, tag)| (tag, signers[i % signers.len()].public()))
        .collect();
    let results = Tag::verify_signatures_batch(&items);
    assert_eq!(results.len(), tags.len());
    for (i, res) in results.into_iter().enumerate() {
        assert!(res.is_ok(), "tag {i} should verify, got {res:?}");
    }
}

#[test]
fn verify_signatures_batch_mixed_valid_and_invalid_preserves_order_and_errors() {
    let kp_a = KeyPair::generate(Profile::Default).unwrap();
    let kp_b = KeyPair::generate(Profile::Strict).unwrap();

    let valid_a1 = signed_tag(&kp_a, 60, "valid-a1");
    let valid_b = signed_tag(&kp_b, 61, "valid-b");
    let valid_a2 = signed_tag(&kp_a, 62, "valid-a2");

    let mut missing_sig = signed_tag(&kp_a, 63, "missing");
    missing_sig.signature = None;

    let wrong_key_tag = signed_tag(&kp_a, 64, "wrong-key");

    let mut wrong_header_tag = signed_tag(&kp_a, 65, "wrong-header");
    wrong_header_tag.signature.as_mut().unwrap().header.profile = Profile::Strict;

    let mut tampered_tag = signed_tag(&kp_b, 66, "tampered");
    tampered_tag.time += 1;

    let items = [
        (&valid_a1, kp_a.public()),
        (&missing_sig, kp_a.public()),
        (&valid_b, kp_b.public()),
        (&wrong_key_tag, kp_b.public()),
        (&wrong_header_tag, kp_a.public()),
        (&tampered_tag, kp_b.public()),
        (&valid_a2, kp_a.public()),
    ];

    let results = Tag::verify_signatures_batch(&items);
    assert_eq!(results.len(), items.len());
    for (i, ((tag, pk), batch_res)) in items.iter().zip(results.iter()).enumerate() {
        let single_res = tag.verify_signature(pk);
        match (batch_res, single_res) {
            (Ok(()), Ok(())) => {}
            (Err(b), Err(s)) => assert_eq!(
                b.to_string(),
                s.to_string(),
                "error mismatch at index {i}: batch={b:?}, single={s:?}"
            ),
            (b, s) => panic!("parity mismatch at index {i}: batch={b:?}, single={s:?}"),
        }
    }
    assert!(
        results[0].is_ok(),
        "unexpected error at 0: {:?}",
        results[0]
    );
    assert!(matches!(
        results[1],
        Err(KernelError::InvalidParams("tag has no native signature"))
    ));
    assert!(
        results[2].is_ok(),
        "unexpected error at 2: {:?}",
        results[2]
    );
    assert!(matches!(
        results[3],
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert!(matches!(
        results[4],
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert!(
        matches!(results[5], Err(KernelError::Signature(ref e)) if *e != SigError::KeyIdMismatch),
        "expected crypto signature failure at index 5, got {:?}",
        results[5]
    );
    assert!(
        results[6].is_ok(),
        "unexpected error at 6: {:?}",
        results[6]
    );

    // Also confirm parity on a >15-tag batch exercising VerifyWorkerPool::global().
    let extra_valid: Vec<Tag> = (0..18u8)
        .map(|i| {
            let kp = if i % 2 == 0 { &kp_a } else { &kp_b };
            signed_tag(kp, 80 + i, &format!("extra-{i}"))
        })
        .collect();
    let mut large_items: Vec<(&Tag, &pqvcs_kernel::crypto::PublicKey)> = extra_valid
        .iter()
        .enumerate()
        .map(|(i, tag)| {
            let pk = if i % 2 == 0 {
                kp_a.public()
            } else {
                kp_b.public()
            };
            (tag, pk)
        })
        .collect();
    large_items.extend_from_slice(&items);
    let large_results = Tag::verify_signatures_batch(&large_items);
    assert_eq!(large_results.len(), large_items.len());
    for (i, ((tag, pk), batch_res)) in large_items.iter().zip(large_results.iter()).enumerate() {
        let single_res = tag.verify_signature(pk);
        match (batch_res, single_res) {
            (Ok(()), Ok(())) => {}
            (Err(b), Err(s)) => assert_eq!(
                b.to_string(),
                s.to_string(),
                "large-batch error mismatch at index {i}: batch={b:?}, single={s:?}"
            ),
            (b, s) => panic!("large-batch parity mismatch at index {i}: batch={b:?}, single={s:?}"),
        }
    }
}

#[test]
fn verify_signatures_batch_inline_threshold_does_not_init_global_pool() {
    const CHILD_ENV: &str = "PQVCS_TAG_INLINE_THRESHOLD_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("locate current test executable");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "tag::verify_signatures_batch_inline_threshold_does_not_init_global_pool",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env_remove("NEXTEST")
            .env_remove("ORD_TEST_WORKERS")
            .output()
            .expect("spawn isolated tag inline-threshold test");
        assert!(
            output.status.success(),
            "isolated child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    use pqvcs_kernel::crypto::VerifyWorkerPool;
    use pqvcs_kernel::store::is_host_parallelism_initialized;

    assert!(!VerifyWorkerPool::is_global_initialized());
    assert!(!is_host_parallelism_initialized());

    let kp_a = KeyPair::generate(Profile::Default).unwrap();
    let kp_b = KeyPair::generate(Profile::Strict).unwrap();
    let tags: Vec<Tag> = (0..15u8)
        .map(|i| {
            let kp = if i % 2 == 0 { &kp_a } else { &kp_b };
            signed_tag(kp, 100 + i, &format!("inline-{i}"))
        })
        .collect();
    let items: Vec<(&Tag, &pqvcs_kernel::crypto::PublicKey)> = tags
        .iter()
        .enumerate()
        .map(|(i, tag)| {
            let pk = if i % 2 == 0 {
                kp_a.public()
            } else {
                kp_b.public()
            };
            (tag, pk)
        })
        .collect();

    for len in [1usize, 2, 8, 15] {
        let res = Tag::verify_signatures_batch(&items[..len]);
        assert_eq!(res.len(), len);
        assert!(res.iter().all(Result::is_ok), "len={len}: {res:?}");
    }

    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "tag batches up to VERIFY_INLINE_THRESHOLD (15) must not initialize VerifyWorkerPool::global()"
    );
    assert!(
        !is_host_parallelism_initialized(),
        "tag batches up to VERIFY_INLINE_THRESHOLD (15) must not probe host parallelism"
    );
}
