use super::*;

#[test]
fn at02_warm_cut_retains_journal_binding_registry_and_policy_scope() {
    let policy = policy_bytes(0x20);
    let mut header = prefix(10, 1, &h(b"prior"));
    header.extend([e::u(0), e::b(b"receipt-envelope")].concat());
    let first = decoded_row(&header);
    let repo = [0x81; 16];
    let warm = WarmStart {
        domain: DOMAIN,
        journal: JOURNAL,
        genesis_policy_payload: policy.clone(),
        genesis_region: b"us-east-1".to_vec(),
        bindings: BTreeMap::from([(repo, [0x82; 16])]),
        first_seq: 1,
        native_hash: HashAlg::Sha384,
        prior_header_digest: h(b"prior"),
        identity_size: 0,
        identity_root: h(b""),
        policies: vec![
            PolicySnapshot {
                repo: None,
                payload: policy.clone(),
            },
            PolicySnapshot {
                repo: Some(repo),
                payload: policy.clone(),
            },
        ],
    };
    let oracle = Oracle::default();
    let profiles = ProfileSet::all();
    let start = ReplayStart::Warm(warm.clone());
    let replay = input(&start, &oracle, &profiles);
    let mut state = initialize_state(&first, &replay).unwrap();
    assert_eq!(state.journal, JOURNAL);
    assert_eq!(state.bindings, warm.bindings);
    let duplicate = binding_payload(repo, [0x83; 16], DOMAIN, b"us-east-1", &h(&policy));
    assert_eq!(
        install_bound_repo_policy(&duplicate, &first, &mut state, &replay)
            .unwrap_err()
            .kind,
        HistoryErrorKind::InvalidValue
    );
    for fault in 0..4 {
        let mut invalid = warm.clone();
        let expected = match fault {
            0 => {
                invalid.policies[1].repo = Some([0x99; 16]);
                "replay-start.policy-scope"
            }
            1 => {
                invalid.policies.pop();
                "replay-start.policy"
            }
            2 => {
                let mut decoded = Policy::decode(&policy).unwrap();
                decoded.domain = [0x99; 16];
                invalid.policies[0].payload = decoded.encode().unwrap();
                "replay-start.policy-scope"
            }
            _ => {
                invalid.bindings.insert([0x83; 16], [0x82; 16]);
                "replay-start.bindings"
            }
        };
        let start = ReplayStart::Warm(invalid);
        assert_eq!(
            initialize_state(&first, &input(&start, &oracle, &profiles))
                .unwrap_err()
                .field,
            expected
        );
    }
}

#[test]
fn at02_cold_genesis_policy_must_match_authority_domain() {
    let mut policy = Policy::decode(&policy_bytes(0x20)).unwrap();
    policy.domain = [0x99; 16];
    let genesis = decoded_row(&genesis_event(&policy.encode().unwrap()));
    let error = initialize_state(
        &genesis,
        &input(&ReplayStart::Cold, &Oracle::default(), &ProfileSet::all()),
    )
    .unwrap_err();
    assert_eq!(error.field, "genesis.policy-scope");
}

#[test]
fn at02_projection_rejects_forged_identity_position_head_scope_and_time() {
    let policy = policy_bytes(0x20);
    let profiles = ProfileSet::all();
    let oracle = Oracle {
        accept: true,
        ..Oracle::default()
    };
    let replay = input(&ReplayStart::Cold, &oracle, &profiles);
    for fault in 0..6 {
        let mut projection = projection_event(1, &h(b"prior"), &policy, &h(b""));
        let mut row = decoded_row(&projection.header);
        let Body::Projection(pb) = &mut row.event.body else {
            panic!("projection")
        };
        let expected = match fault {
            0 => {
                pb.identity_size = 1;
                "projection.identity-position"
            }
            1 => {
                pb.identity_root = h(b"forged root");
                "projection.identity-position"
            }
            2 => {
                pb.repo_index = 1;
                "projection.identity-index"
            }
            3 => {
                pb.new_head = vec![0x99; 48];
                "projection.head-movement"
            }
            4 => {
                pb.repo = [0x81; 16];
                "projection.repo-scope"
            }
            _ => {
                // Change only the envelope timestamp and recompute its PB commitment.
                let offset = pqvcs_server_ops_core::envelope_v2::TAG.len() + 8 + 3 * 52 + 7;
                projection.item.envelope[offset] ^= 1;
                pb.envelope_digest = h(&projection.item.envelope);
                "projection.envelope-position"
            }
        };
        let dictionary = ProofPreimageDictionary {
            preimages: vec![projection.item, projection.closure_item],
            objects: Vec::new(),
        };
        let mut state = cold_state();
        let Body::Projection(pb) = &row.event.body else {
            panic!("projection")
        };
        let error = validate_projection(
            &row,
            pb,
            &dictionary,
            &mut state,
            &replay,
            &mut DependencyCensus::default(),
        )
        .unwrap_err();
        assert_eq!(error.field, expected);
        assert_eq!(state.identity_size, 0);
        assert_eq!(state.identity_root, h(b""));
    }
}

#[test]
fn at14_stop_evidence_requires_complete_disposition_verification() {
    let fixture = projection_event(1, &h(b"prior"), &policy_bytes(0x20), &h(b""));
    let row = decoded_row(&fixture.header);
    let mut evidence = fixture.item;
    evidence.form = PreimageForm::Evidence;
    let subject = (b"sha384".to_vec(), evidence.subject.digest.clone());
    let dictionary = ProofPreimageDictionary {
        preimages: vec![evidence],
        objects: Vec::new(),
    };
    let error = validate_stop(
        &row,
        &subject,
        &dictionary,
        &cold_state(),
        &input(&ReplayStart::Cold, &Oracle::default(), &ProfileSet::all()),
        &mut DependencyCensus::default(),
    )
    .unwrap_err();
    assert_eq!(error.kind, HistoryErrorKind::NotEnabled);
    assert_eq!(error.field, "stop-disposition.authorization");
}
