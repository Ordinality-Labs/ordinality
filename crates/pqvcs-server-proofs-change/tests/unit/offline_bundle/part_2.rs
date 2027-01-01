use super::*;

#[test]
fn export_write_is_chunked_and_item_payload_is_not_concatenated_by_encoder() {
    let manifest = manifest(1);
    let large = vec![0x5au8; DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES.saturating_add(17)];
    let mut input = input_for(&manifest, false, Vec::new(), Profile::Default);
    if let Some(section) = input.sections.get_mut(5) {
        section.items.push(&large);
    }
    #[derive(Debug)]
    struct CountingSink {
        chunks: Vec<usize>,
    }
    impl OfflineBundleChunkSink for CountingSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.chunks.push(bytes.len());
            Ok(())
        }
    }
    let budget = OfflineBundleBudget {
        chunk_bytes: DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
        ..OfflineBundleBudget::default()
    };
    let mut sink = CountingSink { chunks: Vec::new() };
    stream_encode_capsule(&mut sink, &input, &budget).expect("encode");
    assert!(sink.chunks.contains(&DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES));
    assert!(sink.chunks.contains(&17));
}

#[test]
fn multi_thousand_item_capsule_reuses_skip_scratch_and_preserves_index_and_digest() {
    let manifest = manifest(2);
    let item_count = 4_096usize;
    let empty_item: &[u8] = &[];
    let item_16 = [0x42u8; 16];
    let item_64 = [0x99u8; 64];
    let mut section_items: Vec<&[u8]> = Vec::with_capacity(item_count);
    for i in 0..item_count {
        match i % 3 {
            0 => section_items.push(&item_16),
            1 => section_items.push(&item_64),
            _ => section_items.push(empty_item),
        }
    }

    let mut sections = Vec::with_capacity(12);
    for kind in 1..=12u64 {
        let items = if kind == 6 {
            section_items.clone()
        } else {
            Vec::new()
        };
        sections.push(section_input(kind, items));
    }
    let input = OfflineBundleInput {
        manifest_bytes: &manifest,
        sections,
        profile: Profile::Default,
    };
    let bytes = encoded(&input);
    let mut readable = SliceBundleBytes::new(&bytes);
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("scan 4096-item capsule");

    assert_eq!(index.bundle_digest, sha384(&bytes));
    assert_eq!(
        index.byte_len,
        u64::try_from(bytes.len()).expect("byte_len")
    );
    let sec6 = index.section(6).expect("section 6");
    assert_eq!(sec6.items.len(), item_count);
    for (idx, loc) in sec6.items.iter().enumerate() {
        let expected = section_items[idx];
        let start = usize::try_from(loc.offset).expect("offset");
        let len = usize::try_from(loc.len).expect("len");
        assert_eq!(len, expected.len());
        assert_eq!(&bytes[start..start + len], expected);
    }
}

#[test]
fn slice_bundle_bytes_matches_streaming_reader_for_change_proof_and_capsule() {
    #[derive(Debug)]
    struct StreamingOnly<'a>(&'a [u8]);
    impl OfflineBundleBytes for StreamingOnly<'_> {
        fn byte_len(&mut self) -> Result<u64, StorageFailure> {
            Ok(u64::try_from(self.0.len()).expect("len"))
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
            SliceBundleBytes::new(self.0).read_at(offset, buf)
        }
    }

    let bytes = crate::change_proof::positive_bytes();
    let budget = OfflineBundleBudget::default();

    let mut slice_src = SliceBundleBytes::new(&bytes);
    assert!(slice_src.as_slice().is_some());
    let mut stream_src = StreamingOnly(&bytes);
    assert!(stream_src.as_slice().is_none());

    let slice_idx = read_change_proof_bundle(&mut slice_src, &budget).expect("slice decode");
    let stream_idx = read_change_proof_bundle(&mut stream_src, &budget).expect("stream decode");

    assert_eq!(slice_idx, stream_idx);
    assert_eq!(slice_idx.envelope_digest, sha384(&bytes));
}

#[test]
fn extract_checked_object_closure_roots_matches_full_decode_and_fails_closed() {
    use pqvcs_server_proofs_change::change_proof::{
        checked_object_closure_roots, decode, encode, extract_checked_object_closure_roots,
        PccValue, RecordKind, RefusalCode,
    };

    let good = crate::change_proof::positive_bytes();
    let envelope = decode(&good).expect("decode fixture");
    let expected = checked_object_closure_roots(&envelope).expect("checked roots");
    let extracted = extract_checked_object_closure_roots(&good).expect("extracted roots");
    assert_eq!(extracted, expected);

    // Malformed / truncated envelope is rejected.
    assert!(extract_checked_object_closure_roots(&good[..good.len() / 2]).is_err());

    // Trailing bytes are rejected.
    let mut trailing = good.clone();
    trailing.push(0x00);
    assert!(extract_checked_object_closure_roots(&trailing).is_err());

    // Corrupted transport_digest is rejected with PccDigestMismatch.
    let mut bad_digest = good.clone();
    let last = bad_digest.len() - 1;
    bad_digest[last] ^= 0xff;
    let err = extract_checked_object_closure_roots(&bad_digest).expect_err("bad digest");
    assert_eq!(err.code, RefusalCode::PccDigestMismatch);

    // Corrupted capsule manifestHash is rejected.
    let mut bad_manifest = envelope.clone();
    if let Some(cap) = bad_manifest
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Capsule)
        && let Some(field) = cap.fields.iter_mut().find(|f| f.id == 3)
        && let PccValue::Bytes(hash) = &mut field.value
    {
        hash[0] ^= 0xff;
    }
    let bad_manifest_bytes = encode(&bad_manifest).expect("re-encode");
    let err = extract_checked_object_closure_roots(&bad_manifest_bytes)
        .expect_err("mismatched capsule manifest hash");
    assert_eq!(err.code, RefusalCode::PccCapsuleMismatch);

    // Non-SHA-384 capsule object ID is rejected with PccCapsuleMismatch.
    let mut non_sha384_env = envelope;
    let cap_bytes = non_sha384_env
        .record(RecordKind::Capsule)
        .and_then(|r| r.bytes(4))
        .expect("capsule bytes")
        .to_vec();
    let decoded_cap = pqvcs_wire::capsule::decode(&cap_bytes).expect("decode capsule");
    let sha512_id = |fill: u8| {
        let mut out = e::b(b"sha512");
        out.extend(e::b(&[fill; 64]));
        out
    };
    let mut bad_manifest_raw = e::u(1);
    bad_manifest_raw.extend(e::d(0xd0));
    bad_manifest_raw.extend(e::d(0xa0));
    bad_manifest_raw.extend(sha512_id(0x10));
    bad_manifest_raw.extend(sha512_id(0x11));
    bad_manifest_raw.extend(e::u(41));
    bad_manifest_raw.extend(e::u(6));
    bad_manifest_raw.extend(e::list(&[sha512_id(0x71)]));
    bad_manifest_raw.extend(e::list(&[]));
    let bad_manifest_hash = sha384(&bad_manifest_raw);
    let sections: Vec<OfflineBundleSectionInput<'_>> = decoded_cap
        .sections
        .iter()
        .map(|s| OfflineBundleSectionInput {
            kind: s.kind,
            items: s.items.clone(),
        })
        .collect();
    let rebuilt_cap = encoded(&OfflineBundleInput {
        manifest_bytes: &bad_manifest_raw,
        sections,
        profile: Profile::Strict,
    });
    if let Some(cap) = non_sha384_env
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Capsule)
    {
        for field in &mut cap.fields {
            match field.id {
                2 => field.value = PccValue::Bytes(bad_manifest_raw.clone()),
                3 => field.value = PccValue::Bytes(bad_manifest_hash.to_vec()),
                4 => field.value = PccValue::Bytes(rebuilt_cap.clone()),
                5 => field.value = PccValue::Bytes(sha384(&rebuilt_cap).to_vec()),
                _ => {}
            }
        }
    }
    let non_sha384_bytes = encode(&non_sha384_env).expect("encode non-sha384");
    let err = extract_checked_object_closure_roots(&non_sha384_bytes)
        .expect_err("non-sha384 capsule object must refuse");
    assert_eq!(err.code, RefusalCode::PccCapsuleMismatch);
}
