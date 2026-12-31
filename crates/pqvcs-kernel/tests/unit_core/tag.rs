use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::error::KernelError;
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
