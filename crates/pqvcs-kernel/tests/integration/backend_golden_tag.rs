//! Golden vectors for `pqvcs/tag/v1` and `pqvcs/tag-sig/v1` (`vectors/history/tag.txt`).

use crate::vector_file::{parse, Case};

use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::SignedHeader;
use pqvcs_kernel::tag::{Tag, TagSignature};

const TAG_VECTORS: &str = include_str!("../../vectors/history/tag.txt");

fn opt<'a>(case: &'a Case, key: &str) -> Option<&'a [u8]> {
    let mut vals = case.all(key);
    assert!(vals.len() <= 1, "{}: {key} repeated", case.id);
    vals.pop()
}

#[test]
fn tag_v1_vectors() {
    let cases = parse(TAG_VECTORS);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let target = ObjectId::from_digest(
            HashAlgorithm::from_name(case.one("target_alg")).unwrap(),
            case.one("target_digest"),
        )
        .unwrap();
        let tagger = case.one("tagger").to_vec();
        let time = case.u64("time");
        let message = case.one("message").to_vec();

        let signature = opt(case, "sig_profile").map(|profile_bytes| {
            let profile = Profile::from_id(profile_bytes).unwrap();
            let alg = SigAlgorithm::from_id(case.one("sig_alg")).unwrap();
            let component_key_ids = case
                .all("sig_component_key_id")
                .into_iter()
                .map(|b| KeyId::from_slice(b).unwrap())
                .collect();
            let header = SignedHeader {
                profile,
                alg,
                component_key_ids,
            };
            let payload = Tag::signing_payload(&header, &target, &tagger, time, &message).unwrap();
            assert_eq!(
                hex::encode(&payload),
                hex::encode(case.one("signing_payload")),
                "{}: signing_payload",
                case.id
            );
            TagSignature {
                header,
                signer: KeyId::from_slice(case.one("sig_signer")).unwrap(),
                signature: case.one("sig_bytes").to_vec(),
            }
        });
        let git_tag_body = opt(case, "git_tag_body").map(|b| b.to_vec());

        let tag = Tag {
            target,
            tagger,
            time,
            message,
            signature,
            git_tag_body,
        };

        let enc = tag.encode().unwrap();
        assert_eq!(
            hex::encode(&enc),
            hex::encode(case.one("encoding")),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(&enc),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(&enc),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );
        assert_eq!(Tag::decode(&enc).unwrap(), tag, "{}: decode", case.id);
    }
}
