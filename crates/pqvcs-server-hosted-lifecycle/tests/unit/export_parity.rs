use aws_lc_rs::digest;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_proofs_change::offline_bundle::{
    read_offline_capsule, OfflineBundleBudget, OfflineBundleChunkSink,
};
use pqvcs_server_proofs_core::proof_preimage::{PreimageForm, PreimageItem};

use pqvcs_server_hosted_lifecycle::export_parity::{
    verify_export_capsule, verify_indexed_export_capsule, ExportObjectRole, ExportParityError,
    Section12StreamParser,
};
use pqvcs_server_proofs_change::offline_bundle::{
    stream_encode_capsule, OfflineBundleInput, OfflineBundleSectionInput, SliceBundleBytes,
};
use pqvcs_wire_test_support::wire as e;

#[derive(Debug)]
struct VecSink(Vec<u8>);

impl OfflineBundleChunkSink for VecSink {
    fn write_chunk(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), pqvcs_server_error::error::StorageFailure> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

fn encoded_id(fill: u8) -> Vec<u8> {
    let mut out = e::b(b"sha384");
    out.extend(e::b(&[fill; 48]));
    out
}

fn manifest(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = e::u(1);
    out.extend(e::d(0xd0));
    out.extend(e::d(0xa0));
    out.extend(encoded_id(0x10));
    out.extend(encoded_id(0x11));
    out.extend(e::u(41));
    out.extend(e::u(6));
    out.extend(e::list(objects));
    out.extend(e::list(&[]));
    out
}

fn input_for<'a>(manifest: &'a [u8], section12: Vec<&'a [u8]>) -> OfflineBundleInput<'a> {
    OfflineBundleInput {
        manifest_bytes: manifest,
        sections: (1..=12u64)
            .map(|kind| OfflineBundleSectionInput {
                kind,
                items: match kind {
                    1 => vec![&b"receipt"[..]],
                    12 => section12.clone(),
                    _ => Vec::new(),
                },
            })
            .collect(),
        profile: Profile::Default,
    }
}

fn encoded(input: &OfflineBundleInput<'_>) -> Vec<u8> {
    let mut sink = VecSink(Vec::new());
    stream_encode_capsule(&mut sink, input, &OfflineBundleBudget::default()).expect("encode");
    sink.0
}

#[test]
fn verifier_rejects_unclosed_or_wrong_raw_object() {
    let wrong_id = {
        let mut out = e::b(b"sha384");
        out.extend(e::b(&[9; 48]));
        out
    };
    let manifest = manifest(&[wrong_id]);
    let item = {
        let mut out = e::b(b"sha384");
        out.extend(e::b(&[9; 48]));
        out.extend(e::u(1));
        out.extend(e::b(b"not the right bytes"));
        out
    };
    let input = input_for(&manifest, vec![&item]);
    let bytes = encoded(&input);
    let mut slice = SliceBundleBytes::new(&bytes);
    let index = read_offline_capsule(
        &mut slice,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("framing reads");
    let mut slice = SliceBundleBytes::new(&bytes);
    let error = verify_indexed_export_capsule(&mut slice, &index, ExportParityError::Read)
        .expect_err("raw object hash mismatch");
    assert_eq!(
        error,
        ExportParityError::ObjectClosure {
            field: "section12.rawObjectHash"
        }
    );
}

fn section12_item(alg: &[u8], digest_bytes: &[u8], variant: u64, content: &[u8]) -> Vec<u8> {
    let mut out = e::b(alg);
    out.extend(e::b(digest_bytes));
    out.extend(e::u(variant));
    out.extend(e::b(content));
    out
}

#[test]
fn section12_stream_parser_hashes_sha512_content_across_single_byte_chunks() {
    let content: Vec<u8> = (0..257u32).map(|n| (n % 251) as u8).collect();
    let digest = digest::digest(&digest::SHA512, &content);
    let item = section12_item(b"sha512", digest.as_ref(), 1, &content);
    let mut parser = Section12StreamParser::new();
    for byte in item.chunks(1) {
        parser.feed(byte).expect("one-byte chunk feeds");
    }
    let parsed = parser.finish().expect("complete item");
    assert_eq!(parsed.content_len, u64::try_from(content.len()).unwrap());
    assert_eq!(parsed.raw_digest.as_deref(), Some(digest.as_ref()));
}

#[test]
fn section12_stream_parser_rejects_truncation_and_trailing_bytes() {
    let content = b"content";
    let digest = digest::digest(&digest::SHA384, content);
    let item = section12_item(b"sha384", digest.as_ref(), 1, content);

    let mut truncated = Section12StreamParser::new();
    truncated
        .feed(&item[..item.len() - 1])
        .expect("prefix feeds");
    let error = truncated.finish().expect_err("truncated content");
    assert_eq!(
        error,
        ExportParityError::ObjectClosure {
            field: "section12.truncated"
        }
    );

    let mut trailing = Section12StreamParser::new();
    trailing.feed(&item).expect("complete item feeds");
    let error = trailing.feed(&[0]).expect_err("trailing byte");
    assert_eq!(
        error,
        ExportParityError::ObjectClosure {
            field: "section12.trailingBytes"
        }
    );
}

#[test]
fn redacted_marker_closes_commitment_without_raw_content_assurance() {
    let object_id = {
        let mut out = e::b(b"sha384");
        out.extend(e::b(&[0x55; 48]));
        out
    };
    let manifest = manifest(&[object_id]);
    let item = section12_item(b"sha384", &[0x55; 48], 2, b"marker package");
    let input = input_for(&manifest, vec![&item]);
    let bytes = encoded(&input);
    let mut slice = SliceBundleBytes::new(&bytes);
    let verified = verify_export_capsule(
        &mut slice,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("marker closure is structurally valid");
    assert_eq!(verified.closure.raw_objects, 0);
    assert_eq!(verified.closure.redacted_commitments, 1);
    assert_eq!(
        verified.closure.objects[0].role,
        ExportObjectRole::RedactedCommitment
    );
}

fn closure_preimage(seq: u64, fill: u8) -> Vec<u8> {
    let payload = pqvcs_server_proofs_core::proof_preimage::ClosurePayload {
        objects: Vec::new(),
        decision_tuple: b"decision".to_vec(),
        time_material: Vec::new(),
        policy_payload: b"policy".to_vec(),
    }
    .encode()
    .expect("closure payload");
    PreimageItem {
        seq,
        form: PreimageForm::PbClosure,
        subject: pqvcs_server_foundation::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        },
        payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    }
    .encode()
    .expect("preimage")
}

#[test]
fn section6_preimages_must_be_distinct_and_canonically_ordered() {
    let manifest = manifest(&[]);
    let first = closure_preimage(2, 0x70);
    let second = closure_preimage(1, 0x71);
    let mut input = input_for(&manifest, Vec::new());
    for section in &mut input.sections {
        if section.kind == 6 {
            section.items = vec![&first, &second];
        }
    }
    let bytes = encoded(&input);
    let mut slice = SliceBundleBytes::new(&bytes);
    let error = verify_export_capsule(
        &mut slice,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("out-of-order occurrences refuse");
    assert_eq!(
        error,
        ExportParityError::ObjectClosure {
            field: "section6.canonicalOrder"
        }
    );
}
