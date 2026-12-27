use super::*;

#[test]
fn at02_cold_suffix_and_preimages_verify_in_occurrence_order() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let verified = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .expect("valid history");
    assert_eq!(
        (verified.first_seq, verified.last_seq, verified.event_count),
        (0, 2, 3)
    );
    assert_eq!(verified.census.projected_entries.len(), 2);
    assert_eq!(verified.census.closures.len(), 2);
    assert_eq!(verified.final_policies.get(&None), Some(&fixture.policy));
    assert_eq!(verified.warm_start, None);
    assert_eq!(verified.end_start.first_seq, 3);
    assert_eq!(verified.end_start.bindings, BTreeMap::new());
    assert_eq!(
        verified
            .end_start
            .policies
            .first()
            .map(|policy| &policy.payload),
        Some(&fixture.policy)
    );
    let seen = oracle.seen.borrow();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|(seq, signer, policy, epoch)| {
        *signer == [0x33; 48]
            && *epoch == 0
            && *policy == h(&fixture.policy)
            && (*seq == 1 || *seq == 2)
    }));
}

#[test]
fn at02_identity_commit_requires_authenticated_append_state() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let authorization = NoAppendProof;
    let error = verify_history(
        &capsule,
        &HistoryInput {
            profiles: &ProfileSet::all(),
            hasher: &HASHER,
            authorization: &authorization,
            start: &ReplayStart::Cold,
            required_cover_seq: 2,
        },
    )
    .expect_err("identity append proof is required");
    assert_eq!(error.kind, HistoryErrorKind::NotEnabled);
    assert_eq!(error.field, "projection.identity-append-proof");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at02_identity_commit_rejects_inconsistent_append_state() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let authorization = BadAppendState;
    let error = verify_history(
        &capsule,
        &HistoryInput {
            profiles: &ProfileSet::all(),
            hasher: &HASHER,
            authorization: &authorization,
            start: &ReplayStart::Cold,
            required_cover_seq: 2,
        },
    )
    .expect_err("append proof must return exactly the next tree size");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
    assert_eq!(error.field, "projection.identity-append-state");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at02_sha512_journal_accepts_sha384_sidecar_commitment() {
    let policy = policy_bytes(0x20);
    let mut packages = vec![package()];
    packages[0].signer = Digest48::from_array([0x33; 48]);
    let auth_digest = h(&encode_package_list(&packages));
    let prior = test_hash(HashAlg::Sha512, b"prior").unwrap();
    let mut payload = prefix(7, 1, &prior);
    payload.extend(
        [
            e::b(&JOURNAL),
            e::u(1),
            e::d(0x66),
            e::u(1),
            e::k(0x67),
            e::u(0),
            e::b(b""),
        ]
        .concat(),
    );
    let mut header = payload.clone();
    header.extend(e::b(&auth_digest));
    let sidecar = PreimageItem {
        seq: 1,
        form: PreimageForm::JournalSidecar,
        subject: TypedId {
            alg: HashAlg::Sha512,
            digest: test_hash(HashAlg::Sha512, &payload).unwrap(),
        },
        payload,
        envelope: Vec::new(),
        packages,
        evidence: Vec::new(),
    };
    let bytes = capsule_bytes(&[row(1, &header)], &[sidecar.encode().unwrap()], 1);
    let capsule = capsule::decode(&bytes).unwrap();
    let warm = ReplayStart::Warm(WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: policy_bytes(0x20),
        genesis_region: b"us-east-1".to_vec(),
        bindings: BTreeMap::new(),
        first_seq: 1,
        native_hash: HashAlg::Sha512,
        prior_header_digest: prior,
        identity_size: 0,
        identity_root: test_hash(HashAlg::Sha512, b"").unwrap(),
        policies: vec![PolicySnapshot {
            repo: None,
            payload: policy,
        }],
    });
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let profiles = ProfileSet::all();
    let mut input = input(&warm, &oracle, &profiles);
    input.required_cover_seq = 1;
    let verified =
        verify_history(&capsule, &input).expect("SHA-512 journal with SHA-384 authDigest");
    assert_eq!(verified.census.journal_sidecars.len(), 1);
}

#[test]
fn at02_withheld_middle_row_is_incomplete() {
    let fixture = fixture();
    let rows = vec![fixture.rows[0].clone(), fixture.rows[2].clone()];
    let bytes = capsule_bytes(&rows, &fixture.preimages, 2);
    let capsule = capsule::decode(&bytes).expect("capsule");
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let error = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .expect_err("withheld row");
    assert_eq!(error.kind, HistoryErrorKind::Incomplete);
    assert_eq!(error.field, "section5.seq");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at02_occurrence_lookup_returns_only_the_sorted_range() {
    let preimages = (0..32_000u64)
        .flat_map(|seq| {
            [PreimageForm::Evidence, PreimageForm::NonTargetReceipt]
                .into_iter()
                .map(move |form| PreimageItem {
                    seq,
                    form,
                    subject: TypedId {
                        alg: HashAlg::Sha384,
                        digest: vec![(seq % 256) as u8; 48],
                    },
                    payload: Vec::new(),
                    envelope: Vec::new(),
                    packages: Vec::new(),
                    evidence: Vec::new(),
                })
        })
        .collect();
    let dictionary = ProofPreimageDictionary {
        preimages,
        objects: Vec::new(),
    };
    // Exercise a lookup for every row in a near-limit dictionary. Repeated
    // whole-dictionary scans would turn this into billions of comparisons.
    for seq in 0..32_000u64 {
        for form in [PreimageForm::Evidence, PreimageForm::NonTargetReceipt] {
            let found = items_at(&dictionary, seq, form);
            assert_eq!(found.len(), 1);
            assert_eq!((found[0].seq, found[0].form), (seq, form));
        }
    }
    let matches = items_at(&dictionary, 16_000, PreimageForm::Evidence);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].seq, 16_000);
    assert!(items_at(&dictionary, 16_000, PreimageForm::PbClosure).is_empty());
    assert_eq!(
        items_at(&dictionary, 31_999, PreimageForm::NonTargetReceipt).len(),
        1
    );
}

#[test]
fn at02_occurrence_lookup_rejects_ambiguous_required_form() {
    let item = PreimageItem {
        seq: 7,
        form: PreimageForm::JournalSidecar,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x44; 48],
        },
        payload: vec![1],
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    };
    let dictionary = ProofPreimageDictionary {
        preimages: vec![item.clone(), item],
        objects: Vec::new(),
    };
    let error = exactly_one(
        &dictionary,
        7,
        PreimageForm::JournalSidecar,
        "preimage.journal-sidecar",
    )
    .expect_err("multiple records for one occurrence are invalid");
    assert_eq!(error.kind, HistoryErrorKind::InvalidValue);
    assert_eq!(error.field, "preimage.journal-sidecar");
}

#[test]
fn at14_wrong_authorization_key_at_replayed_position_is_refused() {
    let fixture = fixture();
    let capsule = capsule::decode(&fixture.bytes).expect("capsule");
    let oracle = Oracle {
        accept: false,
        ..Oracle::default()
    };
    let error = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .expect_err("unauthorized key");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
    assert_eq!(error.field, "authorization.package");
    assert_eq!(error.seq, Some(1));
}

#[test]
fn at14_warm_replay_requires_exact_old_policy_at_position() {
    let fixture = fixture();
    let rows = fixture.rows[1..].to_vec();
    let bytes = capsule_bytes(&rows, &fixture.preimages, 2);
    let capsule = capsule::decode(&bytes).expect("capsule");
    let warm_start = |payload: Vec<u8>| {
        ReplayStart::Warm(WarmStart {
            domain: DOMAIN,
            journal: JOURNAL,
            genesis_policy_payload: policy_bytes(0x20),
            genesis_region: b"us-east-1".to_vec(),
            bindings: BTreeMap::new(),
            first_seq: 1,
            native_hash: HashAlg::Sha384,
            prior_header_digest: fixture.genesis_digest.clone(),
            identity_size: 0,
            identity_root: h(b""),
            policies: vec![PolicySnapshot {
                repo: None,
                payload,
            }],
        })
    };
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let warm = warm_start(fixture.policy.clone());
    let verified =
        verify_history(&capsule, &input(&warm, &oracle, &ProfileSet::all())).expect("warm replay");
    let ReplayStart::Warm(expected_start) = &warm else {
        unreachable!()
    };
    assert_eq!(verified.warm_start.as_ref(), Some(expected_start));
    assert_eq!(verified.end_start.first_seq, 3);
    assert_ne!(
        verified.end_start.prior_header_digest,
        expected_start.prior_header_digest
    );
    oracle.identity_envelopes.borrow_mut().clear();
    let warm = warm_start(policy_bytes(0x21));
    let error = verify_history(&capsule, &input(&warm, &oracle, &ProfileSet::all()))
        .expect_err("wrong old policy");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
    assert_eq!(error.field, "projection.old-policy");
}

#[test]
fn at02_warm_replay_cannot_skip_required_earlier_sequence() {
    let fixture = fixture();
    let row1 = SuffixRow {
        seq: 1,
        header: fixture.header1.clone(),
        event: pqvcs_server_identity::authority_event::decode(&fixture.header1, &ProfileSet::all())
            .unwrap(),
    };
    let prior = header_digest(&HASHER, HashAlg::Sha384, &row1).unwrap();
    let envelope = fixture
        .preimages
        .iter()
        .map(|raw| PreimageItem::decode(raw).unwrap())
        .find(|item| item.seq == 1 && item.form == PreimageForm::ProjectedEntry)
        .unwrap()
        .envelope;
    let root = identity_root(std::slice::from_ref(&envelope));
    let warm = ReplayStart::Warm(WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: fixture.policy.clone(),
        genesis_region: b"us-east-1".to_vec(),
        bindings: BTreeMap::new(),
        first_seq: 2,
        native_hash: HashAlg::Sha384,
        prior_header_digest: prior,
        identity_size: 1,
        identity_root: root,
        policies: vec![PolicySnapshot {
            repo: None,
            payload: fixture.policy,
        }],
    });
    let bytes = capsule_bytes(&[fixture.rows[2].clone()], &fixture.preimages, 2);
    let capsule = capsule::decode(&bytes).unwrap();
    let oracle = Oracle {
        accept: true,
        identity_envelopes: RefCell::new(vec![envelope]),
        ..Oracle::default()
    };
    let profiles = ProfileSet::all();
    let mut replay = input(&warm, &oracle, &profiles);
    replay.required_cover_seq = 1;
    let error = verify_history(&capsule, &replay).expect_err("required row precedes warm cut");
    assert_eq!(error.kind, HistoryErrorKind::Incomplete);
    assert_eq!(error.field, "section5.required-cover");
}

#[test]
fn at02_cold_first_binding_preserves_template_and_admits_repository_projection() {
    let policy = policy_bytes(0x20);
    let genesis = decoded_row(&genesis_event(&policy));
    let prior = header_digest(&HASHER, HashAlg::Sha384, &genesis).unwrap();
    let repo = [0x81; 16];
    let binding = binding_payload(repo, [0x82; 16], DOMAIN, b"us-east-1", &h(&policy));
    let packages = vec![package()];
    let mut header = prefix(8, 1, &prior);
    header.extend(
        [
            e::b(&JOURNAL),
            e::b(&binding),
            e::b(&h(&encode_package_list(&packages))),
        ]
        .concat(),
    );
    let bound = decoded_row(&header);
    let sidecar = PreimageItem {
        seq: 1,
        form: PreimageForm::JournalSidecar,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: h(&binding),
        },
        payload: binding,
        envelope: vec![],
        packages,
        evidence: vec![],
    };
    let prior = header_digest(&HASHER, HashAlg::Sha384, &bound).unwrap();
    let projection = projection_for(
        2,
        &prior,
        &policy,
        0,
        &h(b""),
        2,
        repo,
        pqvcs_server_identity::delegation_v2::TAG.to_vec(),
    );
    let mut preimages = vec![
        sidecar.encode().unwrap(),
        projection.item.encode().unwrap(),
        projection.closure_item.encode().unwrap(),
    ];
    preimages.sort();
    let bytes = capsule_bytes(
        &[
            row(0, &genesis.header),
            row(1, &header),
            row(2, &projection.header),
        ],
        &preimages,
        2,
    );
    let capsule = capsule::decode(&bytes).unwrap();
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let result = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .unwrap();
    assert_eq!(result.final_policies.get(&Some(repo)), Some(&policy));
}

#[test]
fn at02_binding_uses_immutable_genesis_template_home_and_region() {
    let mut state = cold_state();
    let genesis_policy = state.genesis_policy.payload.clone();
    let mut changed = state.genesis_policy.decoded.clone();
    changed.epoch = 1;
    changed.previous = state.genesis_policy.digest.clone();
    let changed = policy_state(
        changed.encode().unwrap(),
        &ProfileSet::all(),
        &HASHER,
        HashAlg::Sha384,
        None,
    )
    .unwrap();
    state.policies.insert(None, changed);
    let row = decoded_row(&genesis_event(&genesis_policy));
    let oracle = Oracle::default();
    let profiles = ProfileSet::all();
    let input = input(&ReplayStart::Cold, &oracle, &profiles);
    let payload = binding_payload(
        [0x81; 16],
        [0x82; 16],
        DOMAIN,
        b"us-east-1",
        &h(&genesis_policy),
    );
    install_bound_repo_policy(&payload, &row, &mut state, &input).unwrap();
    assert_eq!(
        state.policies.get(&Some([0x81; 16])).unwrap().payload,
        genesis_policy
    );
    for (home, region, template) in [
        ([0x99; 16], b"us-east-1".as_slice(), h(&genesis_policy)),
        (DOMAIN, b"us-west-2".as_slice(), h(&genesis_policy)),
        (
            DOMAIN,
            b"us-east-1".as_slice(),
            state.policies[&None].digest.clone(),
        ),
    ] {
        let payload = binding_payload([0x83; 16], [0x84; 16], home, region, &template);
        let error = install_bound_repo_policy(&payload, &row, &mut state, &input).unwrap_err();
        assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
        assert!(!state.bindings.contains_key(&[0x83; 16]));
    }
}

#[test]
fn at02_rebinding_cannot_reset_policy_or_reuse_target_log() {
    let mut state = cold_state();
    let policy = state.genesis_policy.payload.clone();
    let row = decoded_row(&genesis_event(&policy));
    let oracle = Oracle::default();
    let profiles = ProfileSet::all();
    let input = input(&ReplayStart::Cold, &oracle, &profiles);
    let payload = binding_payload([0x81; 16], [0x82; 16], DOMAIN, b"us-east-1", &h(&policy));
    install_bound_repo_policy(&payload, &row, &mut state, &input).unwrap();
    state.policies.get_mut(&Some([0x81; 16])).unwrap().payload =
        b"updated repository policy".to_vec();
    for (repo, log) in [([0x81; 16], [0x84; 16]), ([0x83; 16], [0x82; 16])] {
        let payload = binding_payload(repo, log, DOMAIN, b"us-east-1", &h(&policy));
        install_bound_repo_policy(&payload, &row, &mut state, &input)
            .expect_err("duplicate binding");
        assert_eq!(state.bindings.len(), 1);
        assert_eq!(
            state.policies[&Some([0x81; 16])].payload,
            b"updated repository policy"
        );
    }
}

#[test]
fn at02_chained_rows_cannot_change_authority_domain() {
    let fixture = fixture();
    let mut header = fixture.header1;
    header[37..53].fill(0x99);
    let bytes = capsule_bytes(
        &[fixture.rows[0].clone(), row(1, &header)],
        &fixture.preimages,
        1,
    );
    let capsule = capsule::decode(&bytes).unwrap();
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let error = verify_history(
        &capsule,
        &input(&ReplayStart::Cold, &oracle, &ProfileSet::all()),
    )
    .unwrap_err();
    assert_eq!(error.field, "authority-event.domain");
    assert_eq!(error.kind, HistoryErrorKind::ScopeMismatch);
}

#[test]
fn at14_sidecar_requires_complete_distinct_approval_quorum() {
    let state = cold_state();
    let profiles = ProfileSet::all();
    let oracle = QuorumOracle;
    let replay = HistoryInput {
        profiles: &profiles,
        hasher: &HASHER,
        authorization: &oracle,
        start: &ReplayStart::Cold,
        required_cover_seq: 1,
    };
    let mut admin = package();
    admin.role = Role::AdminApprove;
    let mut second = admin.clone();
    second.signer = Digest48::from_array([0x34; 48]);
    for (packages, accepted) in [
        (vec![], false),
        (vec![admin.clone()], false),
        (vec![admin.clone(), admin.clone()], false),
        (vec![admin.clone(), second], true),
        (vec![package(), admin], false),
    ] {
        let payload = binding_payload(
            [0x81; 16],
            [0x82; 16],
            DOMAIN,
            b"us-east-1",
            &state.genesis_policy.digest,
        );
        let auth: [u8; 48] = h(&encode_package_list(&packages)).try_into().unwrap();
        let mut header = prefix(8, 1, &h(b"prior"));
        header.extend([e::b(&JOURNAL), e::b(&payload), e::b(&auth)].concat());
        let row = decoded_row(&header);
        let dictionary = ProofPreimageDictionary {
            preimages: vec![PreimageItem {
                seq: 1,
                form: PreimageForm::JournalSidecar,
                subject: TypedId {
                    alg: HashAlg::Sha384,
                    digest: h(&payload),
                },
                payload: payload.clone(),
                envelope: Vec::new(),
                packages,
                evidence: Vec::new(),
            }],
            objects: Vec::new(),
        };
        let result = validate_sidecar(
            &row,
            &payload,
            auth,
            &dictionary,
            &state,
            &replay,
            &mut DependencyCensus::default(),
        );
        if accepted {
            result.expect("two distinct eligible approvals");
        } else {
            assert_eq!(result.unwrap_err().field, "authorization.event");
        }
    }
}

#[test]
fn at14_root_activation_binds_inline_packages_and_requires_root_reducer() {
    use pqvcs_server_identity::authority_event::{RootActivated, RootPackage};
    let state = cold_state();
    let profiles = ProfileSet::all();
    let oracle = NoAppendProof;
    let replay = HistoryInput {
        profiles: &profiles,
        hasher: &HASHER,
        authorization: &oracle,
        start: &ReplayStart::Cold,
        required_cover_seq: 1,
    };
    let old_package = RootPackage {
        alg: b"ML-DSA-87".to_vec(),
        index: Vec::new(),
        sig: vec![1; 8],
    };
    let new_package = RootPackage {
        sig: vec![2; 8],
        ..old_package.clone()
    };
    let commitment = pqvcs_server_identity::root_transition::package_list_bytes(
        &pqvcs_server_identity::root_transition::root_package_bytes(&old_package).unwrap(),
        &pqvcs_server_identity::root_transition::root_package_bytes(&new_package).unwrap(),
    );
    let auth: [u8; 48] = h(&commitment).try_into().unwrap();
    let mut row = decoded_row(&genesis_event(&state.genesis_policy.payload));
    row.seq = 1;
    row.event.seq = 1;
    row.event.event_type = EventType::RootActivated;
    row.event.body = Body::RootActivated(Box::new(RootActivated {
        journal: JOURNAL,
        old_root: [0x60; 48],
        new_alg: b"ML-DSA-87".to_vec(),
        new_key: vec![3; 32],
        new_root: [0x61; 48],
        next_epoch: 1,
        last_witnessed_j: (b"sha384".to_vec(), h(b"witness")),
        region: b"us-east-1".to_vec(),
        old_root_package: old_package,
        new_root_package: new_package,
        auth_digest: auth,
    }));
    let payload = b"exact-root-transition";
    let dictionary = ProofPreimageDictionary {
        preimages: vec![PreimageItem {
            seq: 1,
            form: PreimageForm::JournalSidecar,
            subject: TypedId {
                alg: HashAlg::Sha384,
                digest: h(payload),
            },
            payload: payload.to_vec(),
            envelope: Vec::new(),
            packages: vec![package()],
            evidence: Vec::new(),
        }],
        objects: Vec::new(),
    };
    validate_sidecar_shape(&row, payload, auth, &dictionary, &state, &replay).unwrap();
    let wrong_auth = h(&encode_package_list(&dictionary.preimages[0].packages))
        .try_into()
        .unwrap();
    assert_eq!(
        validate_sidecar_shape(&row, payload, wrong_auth, &dictionary, &state, &replay)
            .unwrap_err()
            .field,
        "journal-sidecar.authDigest"
    );
    assert_eq!(
        validate_sidecar(
            &row,
            payload,
            auth,
            &dictionary,
            &state,
            &replay,
            &mut DependencyCensus::default()
        )
        .unwrap_err()
        .field,
        "authorization.root-activation"
    );
    if let Body::RootActivated(body) = &mut row.event.body {
        body.new_root_package.sig[0] ^= 1;
    }
    assert_eq!(
        validate_sidecar_shape(&row, payload, auth, &dictionary, &state, &replay)
            .unwrap_err()
            .field,
        "journal-sidecar.authDigest"
    );
}

#[test]
fn at14_non_target_receipt_must_match_seal_envelope_and_authenticated_land() {
    let state = cold_state();
    let profiles = ProfileSet::all();
    let oracle = NoAppendProof;
    let replay = HistoryInput {
        profiles: &profiles,
        hasher: &HASHER,
        authorization: &oracle,
        start: &ReplayStart::Cold,
        required_cover_seq: 2,
    };
    let projection = projection_event(1, &h(b"prior"), &state.genesis_policy.payload, &h(b""));
    let envelope = projection.item.envelope.clone();
    let mut row = decoded_row(&projection.header);
    row.seq = 2;
    let mut item = projection.item;
    item.seq = 2;
    item.form = PreimageForm::NonTargetReceipt;
    for fault in 0..3 {
        let mut receipt = item.clone();
        if fault == 0 {
            receipt.payload.push(0xff);
            receipt.subject.digest = h(&receipt.payload);
        } else if fault == 1 {
            receipt.packages[0].sig.push(0xff);
        }
        let dictionary = ProofPreimageDictionary {
            preimages: vec![receipt],
            objects: Vec::new(),
        };
        let error = validate_receipt(
            &row,
            1,
            &envelope,
            &dictionary,
            &state,
            &replay,
            &mut DependencyCensus::default(),
            0,
        )
        .unwrap_err();
        assert_eq!(
            error.field,
            if fault == 2 {
                "non-target-receipt.prefix"
            } else {
                "non-target-receipt.envelope"
            }
        );
    }
}

#[test]
fn at14_primary_signature_binds_actor_raw_signature_and_promotion_signer() {
    let fixture = projection_event(1, &h(b"prior"), &policy_bytes(0x20), &h(b""));
    let row = decoded_row(&fixture.header);
    let Body::Projection(pb) = &row.event.body else {
        panic!("projection")
    };
    let envelope = envelope_v2::decode(&fixture.item.envelope, NativeHash::Sha384).unwrap();
    let spec = projected_carrier::dispatch(
        EventType::IdentityCommitted,
        pqvcs_server_identity::identity_v2::TAG,
    )
    .unwrap();
    check_primary_slot(
        spec,
        &fixture.item,
        &envelope,
        pb,
        &HASHER,
        HashAlg::Sha384,
        1,
    )
    .unwrap();
    let mut wrong_actor = pb.clone();
    wrong_actor.actor = [0x99; 48];
    assert_eq!(
        check_primary_slot(
            spec,
            &fixture.item,
            &envelope,
            &wrong_actor,
            &HASHER,
            HashAlg::Sha384,
            1
        )
        .unwrap_err()
        .field,
        "projection.primary-signer"
    );
    let mut wrong_signature = fixture.item.clone();
    wrong_signature.packages[0].sig.push(1);
    assert_eq!(
        check_primary_slot(
            spec,
            &wrong_signature,
            &envelope,
            pb,
            &HASHER,
            HashAlg::Sha384,
            1
        )
        .unwrap_err()
        .field,
        "projection.signatureHash"
    );
    let mut duplicate = fixture.item.clone();
    duplicate.packages.push(package());
    assert_eq!(
        check_primary_slot(spec, &duplicate, &envelope, pb, &HASHER, HashAlg::Sha384, 1)
            .unwrap_err()
            .field,
        "projection.primary-slot"
    );
    let mut artifact_spec = *spec;
    artifact_spec.slot = PrimarySlot::Role1PlusRole9;
    let mut artifact = fixture.item;
    let mut promotion = package();
    promotion.role = Role::ScopedArtifactPromotion;
    promotion.signer = Digest48::from_array([0x99; 48]);
    artifact.packages.push(promotion);
    assert_eq!(
        check_primary_slot(
            &artifact_spec,
            &artifact,
            &envelope,
            pb,
            &HASHER,
            HashAlg::Sha384,
            1
        )
        .unwrap_err()
        .field,
        "projection.promotion-signer"
    );
    artifact.packages[1].signer = artifact.packages[0].signer;
    check_primary_slot(
        &artifact_spec,
        &artifact,
        &envelope,
        pb,
        &HASHER,
        HashAlg::Sha384,
        1,
    )
    .unwrap();
}

#[test]
fn at02_review_verdict_requires_its_exact_candidate_occurrence() {
    use pqvcs_wire_test_support::rec_codec as rec_e;
    let payload = [
        pqvcs_server_ops_core::review_verdict::TAG.to_vec(),
        rec_e::sh_strict(),
        rec_e::ctx(0),
        e::id384(0x42),
        e::u(1),
        e::d(0x20),
        e::u(1),
        e::u(1),
        e::u(0),
        e::u(STAMP + 1000),
    ]
    .concat();
    let verdict = pqvcs_server_ops_core::review_verdict::ReviewVerdict::decode(&payload).unwrap();
    let spec = projected_carrier::dispatch(
        EventType::RepoAccepted,
        pqvcs_server_ops_core::review_verdict::TAG,
    )
    .unwrap();
    let mut item = PreimageItem {
        seq: 1,
        form: PreimageForm::ProjectedEntry,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: h(&payload),
        },
        payload,
        envelope: Vec::new(),
        packages: vec![package()],
        evidence: Vec::new(),
    };
    let mut dictionary = ProofPreimageDictionary {
        preimages: Vec::new(),
        objects: Vec::new(),
    };
    let mut census = DependencyCensus::default();
    assert_eq!(
        check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census)
            .unwrap_err()
            .field,
        "projection.required-evidence"
    );
    item.evidence.push(TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0x43; 48],
    });
    assert_eq!(
        check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census)
            .unwrap_err()
            .field,
        "projection.required-evidence"
    );
    item.evidence = vec![verdict.candidate.clone()];
    assert_eq!(
        check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census)
            .unwrap_err()
            .field,
        "projection.required-evidence"
    );
    dictionary.preimages.push(PreimageItem {
        seq: 1,
        form: PreimageForm::Evidence,
        subject: verdict.candidate,
        payload: b"signed candidate".to_vec(),
        envelope: Vec::new(),
        packages: vec![package()],
        evidence: Vec::new(),
    });
    check_projection_evidence(spec, &item, &dictionary, HashAlg::Sha384, &mut census).unwrap();
    assert!(census.evidence.contains(&dictionary.preimages[0].key()));
}
