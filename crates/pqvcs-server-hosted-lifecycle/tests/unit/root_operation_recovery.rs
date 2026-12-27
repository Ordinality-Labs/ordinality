use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted_lifecycle::root_operation_recovery::{
    decode_head, encode_head, encode_result, head_path, key_code, leaf_code, purpose_code,
    result_path, BeginRootOperation, Head, HeadState, LeafBurnEvidence, LeafSpan, LeafState,
    RootBurnEvidenceVerifier, RootOperationError, RootOperationOutcome, RootOperationPolicy,
    RootOperationRecovery, HEAD_TAG, HEAD_TAG_V2,
};
use pqvcs_server_identity::sign::{
    Remaining, RootKeyType, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_identity::strict_cert_fixtures::{decode_vector, VECTOR_Q0};
use pqvcs_server_identity::strict_hss_l1::HSS_L1_LEAVES;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

// Replaying an idle result must only read and sync the stored record.
struct StoredResult {
    path: StoragePath,
    bytes: Vec<u8>,
}

impl StorageFs for StoredResult {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        assert_eq!(path, &self.path);
        let offset = usize::try_from(offset)
            .expect("test offset")
            .min(self.bytes.len());
        let count = buf.len().min(self.bytes.len() - offset);
        buf[..count].copy_from_slice(&self.bytes[offset..offset + count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let (generation, fence) = self.object_metadata(path)?;
        Ok(StorageObjectMetadata { generation, fence })
    }

    fn create_exclusive(&mut self, _: &StoragePath, _: &[u8]) -> Result<(), StorageFailure> {
        panic!("completed-result replay must not create an object")
    }

    fn publish(
        &mut self,
        _: &StoragePath,
        _: &[u8],
        _: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        panic!("completed-result replay must not publish a head")
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        assert_eq!(path, &self.path.parent());
        Ok(())
    }
}

impl FloorStorageFs for StoredResult {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        if path == &self.path {
            Ok((1, FenceToken::new(1)))
        } else {
            Err(StorageFailure::NotFound)
        }
    }
}

fn completed_ledger(
    root: [u8; 48],
    package: VerifiedPackage,
) -> RootOperationRecovery<StoredResult> {
    let id = package.request_id();
    let outcome = RootOperationOutcome::Success(Box::new(package.clone()));
    let storage = StoredResult {
        path: result_path(&root, id).expect("result path"),
        bytes: encode_result(&root, id, package.purpose(), package.digest48(), &outcome)
            .expect("stored result"),
    };
    let mut ledger = RootOperationRecovery::open_admitted(
        storage,
        root,
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 1,
        },
    )
    .expect("strict ledger");
    ledger.head.state = Some(HeadState::Idle);
    ledger.head.spans.push(LeafSpan {
        start_q: 0,
        end_q: 0,
        state: LeafState::Issued,
        purpose: package.purpose(),
        request_id: id,
        digest48: package.digest48().to_array(),
    });
    ledger
}

fn fixture_package() -> ([u8; 48], VerifiedPackage) {
    let vector = decode_vector(&VECTOR_Q0).expect("strict fixture");
    let pin = pqvcs_server_identity::certificate_lifecycle::RootPin::new(
        [9; 16],
        pqvcs_server_foundation::config::Profile::Strict,
        pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS.to_vec(),
        vector.public_key.to_vec(),
    )
    .expect("fixture root");
    let package = VerifiedPackage::new(VerifiedPackageParts {
        request_id: SignRequestId::from_u64(4604),
        purpose: SignPurpose::WitnessConfiguration,
        digest48: vector.digest48,
        key_type: RootKeyType::HssL1,
        signature: vector.signature.to_vec(),
        verification_key: vector.public_key.to_vec(),
        one_time_index: Some(u64::from(vector.q)),
        remaining: Remaining::Count(u64::from(HSS_L1_LEAVES - 1)),
    })
    .expect("fixture package");
    (pin.root_key_id, package)
}

#[test]
fn completed_result_rejects_another_root_on_retry_and_durable_lookup() {
    let (mut root, package) = fixture_package();
    root[0] ^= 1;
    let id = package.request_id();
    let purpose = package.purpose();
    let digest48 = package.digest48();
    let mut ledger = completed_ledger(root, package);
    for _ in 0..2 {
        assert_eq!(ledger.in_flight(), None);
        assert_eq!(
            ledger.begin_operation(id, purpose, digest48),
            Err(RootOperationError::KeyMismatch)
        );
        assert_eq!(
            ledger.durable_outcome_for_operation(id, purpose, digest48),
            Err(RootOperationError::KeyMismatch)
        );
    }
}

#[test]
fn completed_matching_result_replays_without_an_active_reservation() {
    let (root, package) = fixture_package();
    let id = package.request_id();
    let purpose = package.purpose();
    let digest48 = package.digest48();
    let expected = RootOperationOutcome::Success(Box::new(package.clone()));
    let mut ledger = completed_ledger(root, package);
    for _ in 0..2 {
        assert_eq!(ledger.in_flight(), None);
        assert_eq!(
            ledger.begin_operation(id, purpose, digest48),
            Ok(BeginRootOperation::Complete(Box::new(expected.clone())))
        );
        assert_eq!(
            ledger.durable_outcome_for_operation(id, purpose, digest48),
            Ok(Some(expected.clone()))
        );
        assert_eq!(ledger.inventory().expect("inventory").reserved, 0);
    }
}

fn encode_v1_head(
    root: &[u8; 48],
    key: RootKeyType,
    state: HeadState,
    sequence: u64,
    entries: &[(u32, LeafState, SignPurpose, SignRequestId, [u8; 48])],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(HEAD_TAG);
    put_b(&mut out, root).expect("root");
    put_u64(&mut out, key_code(key));
    let (state_code, request) = match state {
        HeadState::Idle => (0, None),
        HeadState::InFlight(id) => (1, Some(id)),
        HeadState::Quarantined => (2, None),
        HeadState::Exhausted => (3, None),
    };
    put_u64(&mut out, state_code);
    match request {
        Some(id) => put_b(&mut out, id.as_bytes()).expect("id"),
        None => put_b(&mut out, &[]).expect("empty id"),
    }
    put_u64(&mut out, sequence);
    put_n(&mut out, entries.len()).expect("count");
    for (q, leaf_state, purpose, request_id, digest48) in entries {
        put_u64(&mut out, u64::from(*q));
        put_u64(&mut out, leaf_code(*leaf_state));
        put_u64(&mut out, purpose_code(*purpose));
        put_b(&mut out, request_id.as_bytes()).expect("request_id");
        put_b(&mut out, digest48).expect("digest");
    }
    out
}

#[derive(Default)]
struct MemStorage {
    objects: std::collections::BTreeMap<StoragePath, (Vec<u8>, u64, FenceToken)>,
    next_gen: u64,
}

impl StorageFs for MemStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let Some((bytes, _, _)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let offset = usize::try_from(offset)
            .expect("test offset")
            .min(bytes.len());
        let count = buf.len().min(bytes.len() - offset);
        buf[..count].copy_from_slice(&bytes[offset..offset + count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let (generation, fence) = self.object_metadata(path)?;
        Ok(StorageObjectMetadata { generation, fence })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.next_gen += 1;
        self.objects.insert(
            path.clone(),
            (bytes.to_vec(), self.next_gen, FenceToken::new(1)),
        );
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some((_, cur_gen, cur_fence)) = self.objects.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if *cur_gen != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: *cur_gen,
                    });
                }
                if *cur_fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: cur_fence.get(),
                    });
                }
            }
        }
        self.next_gen += 1;
        let fence = FenceToken::new(1);
        self.objects
            .insert(path.clone(), (bytes.to_vec(), self.next_gen, fence));
        Ok(PublishReceipt {
            generation: self.next_gen,
            fence,
        })
    }

    fn sync_dir(&mut self, _: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

impl FloorStorageFs for MemStorage {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.objects
            .get(path)
            .map(|(_, generation, fence)| (*generation, *fence))
            .ok_or(StorageFailure::NotFound)
    }
}

struct AcceptAllBurn;
impl RootBurnEvidenceVerifier for AcceptAllBurn {
    fn verify_leaf_burn(&self, _: &LeafBurnEvidence) -> bool {
        true
    }
}

#[test]
fn head_v2_round_trip_and_compact_near_exhaustion_size() {
    let root = [0x42u8; 48];
    let head = Head {
        sequence: 7,
        state: Some(HeadState::Idle),
        spans: vec![
            LeafSpan {
                start_q: 0,
                end_q: HSS_L1_LEAVES - 2,
                state: LeafState::Burned,
                purpose: SignPurpose::WitnessConfiguration,
                request_id: SignRequestId::from_u64(1),
                digest48: [0x11u8; 48],
            },
            LeafSpan {
                start_q: HSS_L1_LEAVES - 1,
                end_q: HSS_L1_LEAVES - 1,
                state: LeafState::Issued,
                purpose: SignPurpose::AuthorityEraTransition,
                request_id: SignRequestId::from_u64(2),
                digest48: [0x22u8; 48],
            },
        ],
    };

    let encoded = encode_head(&root, RootKeyType::HssL1, &head).expect("encode v2 head");
    assert!(encoded.starts_with(HEAD_TAG_V2));
    assert!(
        encoded.len() < 512,
        "expected compact head/v2 under 512 bytes, got {}",
        encoded.len()
    );
    assert_eq!(encoded.len(), encoded.capacity());

    let decoded = decode_head(&encoded, &root, RootKeyType::HssL1).expect("decode v2 head");
    assert_eq!(decoded, head);
}

#[test]
fn head_v1_decodes_into_spans_and_upgrades_to_head_v2_on_publish() {
    let root = [0x55u8; 48];
    let burn_id = SignRequestId::from_u64(100);
    let issue_id = SignRequestId::from_u64(101);
    let burn_digest = [0xAAu8; 48];
    let issue_digest = [0xBBu8; 48];

    let mut v1_entries = Vec::new();
    for q in 0..10 {
        v1_entries.push((
            q,
            LeafState::Burned,
            SignPurpose::WitnessConfiguration,
            burn_id,
            burn_digest,
        ));
    }
    v1_entries.push((
        10,
        LeafState::Issued,
        SignPurpose::LogKeyCertificate,
        issue_id,
        issue_digest,
    ));

    let v1_bytes = encode_v1_head(&root, RootKeyType::HssL1, HeadState::Idle, 4, &v1_entries);
    assert!(v1_bytes.starts_with(HEAD_TAG));

    let mut storage = MemStorage::default();
    let path = head_path(&root).expect("head path");
    storage
        .publish(&path, &v1_bytes, PublishMode::NoReplace)
        .expect("seed v1 head");

    let mut ledger = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root,
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 1,
        },
    )
    .expect("open v1 head");

    assert_eq!(ledger.head.sequence, 4);
    assert_eq!(
        ledger.head.spans,
        vec![
            LeafSpan {
                start_q: 0,
                end_q: 9,
                state: LeafState::Burned,
                purpose: SignPurpose::WitnessConfiguration,
                request_id: burn_id,
                digest48: burn_digest,
            },
            LeafSpan {
                start_q: 10,
                end_q: 10,
                state: LeafState::Issued,
                purpose: SignPurpose::LogKeyCertificate,
                request_id: issue_id,
                digest48: issue_digest,
            },
        ]
    );
    let inv = ledger.inventory().expect("inventory");
    assert!(inv.conserves_leaves());
    assert_eq!((inv.burned, inv.issued, inv.reserved), (10, 1, 0));

    let next_id = SignRequestId::from_u64(102);
    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(
            next_id,
            SignPurpose::WitnessConfiguration,
            Digest48::from_array([0xCCu8; 48]),
        )
        .expect("begin on upgraded ledger")
    else {
        panic!("expected dispatch");
    };
    assert_eq!(intent.reserved_q, Some(11));

    let storage = ledger.into_storage();
    let (upgraded_bytes, _, _) = storage.objects.get(&path).expect("upgraded head");
    assert!(upgraded_bytes.starts_with(HEAD_TAG_V2));
    let decoded = decode_head(upgraded_bytes, &root, RootKeyType::HssL1).expect("decode upgraded");
    assert_eq!(decoded.sequence, 5);
    assert_eq!(decoded.spans.len(), 3);
    assert_eq!(decoded.spans[2].start_q, 11);
    assert_eq!(decoded.spans[2].end_q, 11);
    assert_eq!(decoded.spans[2].state, LeafState::Reserved);
}

#[test]
fn decode_head_v2_rejects_malformed_spans_and_reservations() {
    let root = [0x33u8; 48];
    let id1 = SignRequestId::from_u64(1);
    let id2 = SignRequestId::from_u64(2);
    let make_span = |start_q, end_q, state, request_id| LeafSpan {
        start_q,
        end_q,
        state,
        purpose: SignPurpose::WitnessConfiguration,
        request_id,
        digest48: [0x77u8; 48],
    };

    let bad_heads = vec![
        // Overlapping spans.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![
                make_span(0, 5, LeafState::Burned, id1),
                make_span(5, 10, LeafState::Burned, id2),
            ],
        },
        // Non-contiguous spans with a gap.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![
                make_span(0, 3, LeafState::Burned, id1),
                make_span(5, 7, LeafState::Burned, id2),
            ],
        },
        // Non-zero start.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![make_span(1, 3, LeafState::Burned, id1)],
        },
        // Out-of-order spans.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![
                make_span(2, 3, LeafState::Burned, id1),
                make_span(0, 1, LeafState::Burned, id2),
            ],
        },
        // Reversed range: end_q < start_q.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![make_span(5, 4, LeafState::Burned, id1)],
        },
        // Out of bounds: end_q >= HSS_L1_LEAVES.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![make_span(0, HSS_L1_LEAVES, LeafState::Burned, id1)],
        },
        // Multi-leaf Reserved span.
        Head {
            sequence: 1,
            state: Some(HeadState::InFlight(id1)),
            spans: vec![make_span(0, 1, LeafState::Reserved, id1)],
        },
        // Multi-leaf Issued span.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![make_span(0, 1, LeafState::Issued, id1)],
        },
        // Idle head with active reservation.
        Head {
            sequence: 1,
            state: Some(HeadState::Idle),
            spans: vec![make_span(0, 0, LeafState::Reserved, id1)],
        },
        // In-flight HssL1 head with no reservation.
        Head {
            sequence: 1,
            state: Some(HeadState::InFlight(id1)),
            spans: vec![make_span(0, 0, LeafState::Issued, id1)],
        },
        // Multiple reservations.
        Head {
            sequence: 1,
            state: Some(HeadState::InFlight(id2)),
            spans: vec![
                make_span(0, 0, LeafState::Reserved, id1),
                make_span(1, 1, LeafState::Reserved, id2),
            ],
        },
        // Non-trailing reservation.
        Head {
            sequence: 1,
            state: Some(HeadState::InFlight(id1)),
            spans: vec![
                make_span(0, 0, LeafState::Reserved, id1),
                make_span(1, 1, LeafState::Issued, id2),
            ],
        },
    ];

    for bad_head in bad_heads {
        let encoded = encode_head(&root, RootKeyType::HssL1, &bad_head).expect("encode bad head");
        assert!(
            matches!(
                decode_head(&encoded, &root, RootKeyType::HssL1),
                Err(RootOperationError::LedgerInconsistent(_)
                    | RootOperationError::MalformedStoredRecord(_))
            ),
            "expected decode_head to reject malformed head: {bad_head:?}"
        );
    }
}

#[test]
fn recover_inflight_burned_matches_direct_reconcile_burned() {
    let root = [0x99u8; 48];
    let id = SignRequestId::from_u64(500);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = Digest48::from_array([0x44u8; 48]);
    let evidence_digest = [0x88u8; 48];
    let last_burned_q = HSS_L1_LEAVES - 2;

    // Direct reconcile_burned path.
    let mut direct = RootOperationRecovery::open_unqualified_for_simulation(
        MemStorage::default(),
        root,
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 1,
        },
    )
    .expect("open direct");
    direct
        .begin_operation(id, purpose, digest48)
        .expect("begin direct");
    direct
        .reconcile_burned(
            &AcceptAllBurn,
            LeafBurnEvidence {
                root,
                request_id: id,
                first_q: 0,
                next_q: last_burned_q + 1,
                evidence_digest,
                proof: b"proof".to_vec(),
            },
        )
        .expect("direct reconcile_burned");

    // Crash recovery path: result persisted before head transition.
    let mut crashed = RootOperationRecovery::open_unqualified_for_simulation(
        MemStorage::default(),
        root,
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 1,
        },
    )
    .expect("open crashed");
    crashed
        .begin_operation(id, purpose, digest48)
        .expect("begin crashed");
    let outcome = RootOperationOutcome::Burned {
        last_burned_q,
        evidence_digest,
    };
    crashed
        .write_result(id, purpose, digest48, &outcome)
        .expect("write durable result");
    let storage = crashed.into_storage();

    let mut recovered = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root,
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 1,
        },
    )
    .expect("reopen after crash");
    assert_eq!(
        recovered.recover_inflight().expect("recover"),
        Some(outcome)
    );

    assert_eq!(recovered.head, direct.head);
    assert_eq!(recovered.inventory(), direct.inventory());
    let path = head_path(&root).expect("head path");
    assert_eq!(
        recovered
            .into_storage()
            .objects
            .get(&path)
            .map(|(b, _, _)| b),
        direct.into_storage().objects.get(&path).map(|(b, _, _)| b)
    );
}
