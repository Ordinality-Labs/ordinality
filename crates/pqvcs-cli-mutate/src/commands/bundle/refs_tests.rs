use std::collections::{HashMap, HashSet};

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, PublicKey};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::InspectedObject;
use pqvcs_kernel::tag::Tag;

use super::format::BundlePayload;
use super::refs::{verify_packaged_tags, BundleTagKind};
use crate::error::CliError;

fn obj_id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn empty_payload() -> BundlePayload {
    BundlePayload {
        hash_alg: HashAlgorithm::Sha384,
        profile: Profile::Default,
        source_repo: [0x11; 16],
        revset: "main".to_owned(),
        bases: vec![],
        tips: vec![],
        revisions: vec![],
        objects: vec![],
        operations: vec![],
        signers: vec![],
        delegations: vec![],
        branches: vec![],
        tags: vec![],
        tag_objects: vec![],
    }
}

fn signed_tag(kp: &KeyPair, target: ObjectId, msg: &str) -> Tag {
    Tag::sign(
        target,
        b"Release Bot <bot@example.com>".to_vec(),
        1_700_000_000_000,
        msg.as_bytes().to_vec(),
        None,
        kp,
    )
    .unwrap()
}

#[test]
fn verify_packaged_tags_batches_multi_signer_tags_and_preserves_order() {
    let kp_a = KeyPair::generate(Profile::Default).unwrap();
    let kp_b = KeyPair::generate(Profile::Strict).unwrap();
    let target = obj_id(1);

    let tag_a1_id = obj_id(10);
    let tag_b_id = obj_id(11);
    let tag_a2_id = obj_id(12);
    let tag_ann_id = obj_id(13);

    let tag_a1 = signed_tag(&kp_a, target.clone(), "a1");
    let tag_b = signed_tag(&kp_b, target.clone(), "b1");
    let tag_a2 = signed_tag(&kp_a, target.clone(), "a2");
    let tag_ann = Tag {
        target: target.clone(),
        tagger: b"Alice <alice@example.com>".to_vec(),
        time: 1_700_000_000_000,
        message: b"annotated".to_vec(),
        signature: None,
        git_tag_body: None,
    };

    let mut payload = empty_payload();
    payload.tags = vec![
        (b"v1-a1".to_vec(), target.clone()),
        (b"v1-light".to_vec(), target.clone()),
        (b"v1-b".to_vec(), target.clone()),
        (b"v1-ann".to_vec(), target.clone()),
        (b"v1-a2".to_vec(), target),
    ];
    payload.tag_objects = vec![
        (b"v1-a1".to_vec(), tag_a1_id.clone()),
        (b"v1-b".to_vec(), tag_b_id.clone()),
        (b"v1-ann".to_vec(), tag_ann_id.clone()),
        (b"v1-a2".to_vec(), tag_a2_id.clone()),
    ];

    let mut inspected: HashMap<&ObjectId, InspectedObject> = HashMap::new();
    inspected.insert(&tag_a1_id, InspectedObject::Tag(tag_a1));
    inspected.insert(&tag_b_id, InspectedObject::Tag(tag_b));
    inspected.insert(&tag_ann_id, InspectedObject::Tag(tag_ann));
    inspected.insert(&tag_a2_id, InspectedObject::Tag(tag_a2));

    let mut signer_keys: HashMap<KeyId, PublicKey> = HashMap::new();
    signer_keys.insert(kp_a.key_id(), kp_a.public().clone());
    signer_keys.insert(kp_b.key_id(), kp_b.public().clone());

    let (verified, signers) =
        verify_packaged_tags(&payload, &inspected, &signer_keys, &HashSet::new()).unwrap();

    let names: Vec<&[u8]> = verified.iter().map(|t| t.name.as_slice()).collect();
    assert_eq!(
        names,
        vec![
            b"v1-a1".as_slice(),
            b"v1-light".as_slice(),
            b"v1-b".as_slice(),
            b"v1-ann".as_slice(),
            b"v1-a2".as_slice(),
        ]
    );
    let kinds: Vec<BundleTagKind> = verified.iter().map(|t| t.kind).collect();
    assert_eq!(
        kinds,
        vec![
            BundleTagKind::Signed,
            BundleTagKind::Lightweight,
            BundleTagKind::Signed,
            BundleTagKind::Annotated,
            BundleTagKind::Signed,
        ]
    );
    // Deduplicated signer order must match first appearance in payload.tags.
    assert_eq!(signers, vec![kp_a.key_id(), kp_b.key_id()]);
}

#[test]
fn verify_packaged_tags_flushes_earlier_bad_signature_before_later_errors() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let unknown_kp = KeyPair::generate(Profile::Default).unwrap();
    let target = obj_id(2);
    let wrong_target = obj_id(3);

    let bad_tag_id = obj_id(20);
    let missing_obj_id = obj_id(21);
    let target_mismatch_id = obj_id(22);
    let unknown_signer_id = obj_id(23);

    let mut bad_tag = signed_tag(&kp, target.clone(), "bad");
    bad_tag.message = b"tampered".to_vec();

    let mismatch_tag = signed_tag(&kp, wrong_target, "mismatch");
    let unknown_tag = signed_tag(&unknown_kp, target.clone(), "unknown");

    let mut signer_keys: HashMap<KeyId, PublicKey> = HashMap::new();
    signer_keys.insert(kp.key_id(), kp.public().clone());

    // Earlier invalid signature before later missing Tag object -> earlier signature error wins.
    let mut payload = empty_payload();
    payload.tags = vec![
        (b"v-bad".to_vec(), target.clone()),
        (b"v-missing".to_vec(), target.clone()),
    ];
    payload.tag_objects = vec![
        (b"v-bad".to_vec(), bad_tag_id.clone()),
        (b"v-missing".to_vec(), missing_obj_id),
    ];
    let mut inspected: HashMap<&ObjectId, InspectedObject> = HashMap::new();
    inspected.insert(&bad_tag_id, InspectedObject::Tag(bad_tag.clone()));
    let err =
        verify_packaged_tags(&payload, &inspected, &signer_keys, &HashSet::new()).unwrap_err();
    match err {
        CliError::Bundle(msg) => assert!(
            msg.starts_with("bundle tag 'v-bad' native signature failed verification: "),
            "expected earlier bad signature error, got: {msg}"
        ),
        other => panic!("expected CliError::Bundle, got {other:?}"),
    }

    // Earlier invalid signature before later target mismatch -> earlier signature error wins.
    let mut payload = empty_payload();
    payload.tags = vec![
        (b"v-bad".to_vec(), target.clone()),
        (b"v-mismatch".to_vec(), target.clone()),
    ];
    payload.tag_objects = vec![
        (b"v-bad".to_vec(), bad_tag_id.clone()),
        (b"v-mismatch".to_vec(), target_mismatch_id.clone()),
    ];
    let mut inspected: HashMap<&ObjectId, InspectedObject> = HashMap::new();
    inspected.insert(&bad_tag_id, InspectedObject::Tag(bad_tag.clone()));
    inspected.insert(&target_mismatch_id, InspectedObject::Tag(mismatch_tag));
    let err =
        verify_packaged_tags(&payload, &inspected, &signer_keys, &HashSet::new()).unwrap_err();
    match err {
        CliError::Bundle(msg) => assert!(
            msg.starts_with("bundle tag 'v-bad' native signature failed verification: "),
            "expected earlier bad signature error, got: {msg}"
        ),
        other => panic!("expected CliError::Bundle, got {other:?}"),
    }

    // Earlier invalid signature before later missing PublicKeyFile -> earlier signature error wins.
    let mut payload = empty_payload();
    payload.tags = vec![
        (b"v-bad".to_vec(), target.clone()),
        (b"v-unknown".to_vec(), target.clone()),
    ];
    payload.tag_objects = vec![
        (b"v-bad".to_vec(), bad_tag_id.clone()),
        (b"v-unknown".to_vec(), unknown_signer_id.clone()),
    ];
    let mut inspected: HashMap<&ObjectId, InspectedObject> = HashMap::new();
    inspected.insert(&bad_tag_id, InspectedObject::Tag(bad_tag));
    inspected.insert(
        &unknown_signer_id,
        InspectedObject::Tag(unknown_tag.clone()),
    );
    let err =
        verify_packaged_tags(&payload, &inspected, &signer_keys, &HashSet::new()).unwrap_err();
    match err {
        CliError::Bundle(msg) => assert!(
            msg.starts_with("bundle tag 'v-bad' native signature failed verification: "),
            "expected earlier bad signature error, got: {msg}"
        ),
        other => panic!("expected CliError::Bundle, got {other:?}"),
    }

    // Earlier valid signature before later missing PublicKeyFile -> later error surfaces cleanly.
    let good_tag_id = obj_id(24);
    let good_tag = signed_tag(&kp, target.clone(), "good");
    let mut payload = empty_payload();
    payload.tags = vec![
        (b"v-good".to_vec(), target.clone()),
        (b"v-unknown".to_vec(), target),
    ];
    payload.tag_objects = vec![
        (b"v-good".to_vec(), good_tag_id.clone()),
        (b"v-unknown".to_vec(), unknown_signer_id.clone()),
    ];
    let mut inspected: HashMap<&ObjectId, InspectedObject> = HashMap::new();
    inspected.insert(&good_tag_id, InspectedObject::Tag(good_tag));
    inspected.insert(&unknown_signer_id, InspectedObject::Tag(unknown_tag));
    let err =
        verify_packaged_tags(&payload, &inspected, &signer_keys, &HashSet::new()).unwrap_err();
    match err {
        CliError::Bundle(msg) => assert_eq!(
            msg,
            format!(
                "bundle tag 'v-unknown' signer {} has no embedded PublicKeyFile",
                hex::encode(unknown_kp.key_id().as_bytes())
            )
        ),
        other => panic!("expected CliError::Bundle, got {other:?}"),
    }
}

#[test]
fn verify_packaged_tags_parallel_batch_preserves_earliest_failure_and_signer_order() {
    let kp_a = KeyPair::generate(Profile::Default).unwrap();
    let kp_b = KeyPair::generate(Profile::Strict).unwrap();
    let target = obj_id(30);

    let mut signer_keys: HashMap<KeyId, PublicKey> = HashMap::new();
    signer_keys.insert(kp_a.key_id(), kp_a.public().clone());
    signer_keys.insert(kp_b.key_id(), kp_b.public().clone());

    // 1. All-valid 20-tag bundle (> VERIFY_INLINE_THRESHOLD) preserves exact
    //    verified_tags order and deduplicated tag_signers first-appearance order.
    let mut payload = empty_payload();
    let mut tag_ids = Vec::with_capacity(20);
    let mut tags = Vec::with_capacity(20);
    for i in 0u8..20 {
        let kp = if i == 0 || i % 3 == 0 { &kp_b } else { &kp_a };
        let name = format!("v2.0.{i:02}").into_bytes();
        let id = obj_id(60 + i);
        let tag = signed_tag(kp, target.clone(), &format!("release-{i}"));
        payload.tags.push((name.clone(), target.clone()));
        payload.tag_objects.push((name, id.clone()));
        tag_ids.push(id);
        tags.push(tag);
    }
    let inspected: HashMap<&ObjectId, InspectedObject> = tag_ids
        .iter()
        .zip(tags.iter().cloned())
        .map(|(id, tag)| (id, InspectedObject::Tag(tag)))
        .collect();
    let (verified, signers) =
        verify_packaged_tags(&payload, &inspected, &signer_keys, &HashSet::new()).unwrap();
    assert_eq!(verified.len(), 20);
    assert_eq!(signers, vec![kp_b.key_id(), kp_a.key_id()]);

    // 2. Tamper multiple tags (indices 5, 11, and 18) and confirm the earliest
    //    failing tag in payload.tags order ('v2.0.05') is reported.
    for bad_idx in [5usize, 11, 18] {
        tags[bad_idx].message = format!("tampered-{bad_idx}").into_bytes();
    }
    let inspected_bad: HashMap<&ObjectId, InspectedObject> = tag_ids
        .iter()
        .zip(tags)
        .map(|(id, tag)| (id, InspectedObject::Tag(tag)))
        .collect();
    let err =
        verify_packaged_tags(&payload, &inspected_bad, &signer_keys, &HashSet::new()).unwrap_err();
    match err {
        CliError::Bundle(msg) => assert!(
            msg.starts_with("bundle tag 'v2.0.05' native signature failed verification: "),
            "expected earliest bad tag v2.0.05, got: {msg}"
        ),
        other => panic!("expected CliError::Bundle, got {other:?}"),
    }
}
