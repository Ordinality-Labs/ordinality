use super::*;

#[test]
fn malformed_export_input_is_rejected_before_first_write() {
    let mut bad_manifest = manifest(3);
    let input = input_for(&bad_manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool::default();
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("bad subject kind");
    assert!(matches!(error, OfflineBundleError::Wire(_)));
    assert_eq!(spool.write_calls, 0);

    bad_manifest = manifest(1);
    let mut input = input_for(&bad_manifest, false, Vec::new(), Profile::Default);
    input.sections.pop();
    let mut spool = MemorySpool::default();
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("missing section");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert_eq!(spool.write_calls, 0);
}

#[test]
fn write_failure_discards_staged_bytes_without_publication() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool {
        fail_write_call: Some(2),
        ..MemorySpool::default()
    };
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("injected write failure");
    assert_eq!(error, OfflineBundleError::Storage(StorageFailure::Busy));
    assert!(spool.discarded);
    assert!(spool.staged.is_empty());
    assert!(spool.published.is_none());
}

#[test]
fn corrupted_staged_readback_blocks_publication() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool {
        corrupt_after_sync: true,
        ..MemorySpool::default()
    };
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("corrupt readback");
    assert!(matches!(
        error,
        OfflineBundleError::Wire(_) | OfflineBundleError::SpoolDigestMismatch { .. }
    ));
    assert!(spool.discarded);
    assert!(spool.published.is_none());
    assert!(!spool.events.contains(&"publish"));
}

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
