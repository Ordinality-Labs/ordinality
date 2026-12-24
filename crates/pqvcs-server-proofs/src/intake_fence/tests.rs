use super::*;
use pqvcs_server_foundation::config::Profile;
use pqvcs_wire::signer_roster::Operator;

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn id_tuple(fill: u8) -> (Vec<u8>, Vec<u8>) {
    (b"sha384".to_vec(), vec![fill; 48])
}

fn length_prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn strict_monitor_public() -> Vec<u8> {
    vec![3; 2_592]
}

fn strict_monitor_typed_pk() -> Vec<u8> {
    let mut out = length_prefixed(b"ML-DSA-87");
    out.extend_from_slice(&length_prefixed(&strict_monitor_public()));
    out
}

fn key_id_test(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    let mut input = length_prefixed(algorithm);
    input.extend_from_slice(&length_prefixed(public));
    let digest = hash(HashAlg::Sha384, &input);
    let mut out = [0; 48];
    out.copy_from_slice(&digest);
    out
}

fn monitor_key_id() -> [u8; 48] {
    key_id_test(b"ML-DSA-87", &strict_monitor_public())
}

fn header(_fill: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![monitor_key_id()],
        profile_offset: TICKET_CONTEXT.len() + 4,
    }
}

struct TestKeys;

impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        Some(key_id_test(algorithm, public))
    }
}

fn leaf(serial: u64, fill: u8) -> IntakeLeaf {
    IntakeLeaf {
        serial,
        lineage: [fill; 16],
        stop_payload: id(fill.wrapping_add(1)),
        issue_j_head: id(fill.wrapping_add(2)),
        policy: id(fill.wrapping_add(3)),
    }
}

fn ticket(serial: u64, fill: u8) -> MonitorTicket {
    let leaf = leaf(serial, fill);
    MonitorTicket {
        header: header(fill),
        domain: [1; 16],
        account: [2; 16],
        operator: [3; 16],
        roster_epoch: 7,
        new_size: leaf.serial + 1,
        leaf,
        new_root: id(9),
    }
}

fn roster(operator: [u8; 16], epoch: u64) -> Roster {
    Roster {
        log: [8; 16],
        origin: b"test-origin".to_vec(),
        epoch,
        f: 0,
        q: 1,
        operators: vec![Operator {
            id: operator,
            note_keys: vec![b"note-key".to_vec()],
            strict_pk: None,
            monitor_pk: strict_monitor_typed_pk(),
        }],
    }
}

fn profiles() -> ProfileSet {
    ProfileSet::all()
}

struct TestHash;

impl NativeDigest for TestHash {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        let width = match algorithm {
            b"sha384" => 48,
            b"sha512" => 64,
            _ => return None,
        };
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ bytes.len() as u64;
        for (position, byte) in bytes.iter().enumerate() {
            state ^= (*byte as u64)
                .wrapping_add(position as u64)
                .wrapping_add(0xbf58_476d_1ce4_e5b9);
            state = splitmix(&mut state);
        }
        let mut out = Vec::new();
        while out.len() < width {
            out.extend_from_slice(&splitmix(&mut state).to_be_bytes());
        }
        out.truncate(width);
        Some(out)
    }
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    TestHash.digest(alg.name(), bytes).unwrap()
}

fn leaf_hash_test(bytes: &[u8]) -> Vec<u8> {
    let mut input = vec![0];
    input.extend_from_slice(bytes);
    hash(HashAlg::Sha384, &input)
}

fn node_hash_test(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut input = vec![1];
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    hash(HashAlg::Sha384, &input)
}

fn response(fill: u8) -> IntakeResponse {
    IntakeResponse {
        header: header(fill),
        domain: [1; 16],
        operator: [3; 16],
        account: [2; 16],
        lineage: [4; 16],
        roster_epoch: 7,
        nonce: [5; 16],
        intake_size: 2,
        intake_root: id(11),
        note_digest32: [12; 32],
        j_head: id(13),
        cut_size: 44,
        cut_root: id(14),
        policy: id(15),
        lo_ms: 10,
        hi_ms: 20,
    }
}

fn challenge(response: &IntakeResponse) -> IntakeChallenge {
    IntakeChallenge {
        lineage: response.lineage,
        nonce: response.nonce,
        note_digest32: response.note_digest32,
        j_head: response.j_head.clone(),
        cut_size: response.cut_size,
        cut_root: response.cut_root.clone(),
        policy: response.policy.clone(),
        expires_ms: 30,
    }
}

fn pins<'a>(roster: &'a Roster, profiles: &'a ProfileSet) -> MonitorPins<'a> {
    MonitorPins {
        domain: [1; 16],
        account: [2; 16],
        roster,
        roster_epoch: roster.epoch,
        native_hash: HashAlg::Sha384,
        profiles,
    }
}

fn package(role: u64) -> DenyPackage {
    DenyPackage {
        role,
        signer: [role as u8; 48],
        algorithm: b"ML-DSA-87".to_vec(),
        signature: vec![role as u8; 8],
    }
}

fn deny(fence: u64, prev_hash: Vec<u8>, fill: u8) -> DenyEntry {
    DenyEntry {
        domain: [1; 16],
        fence,
        prev_hash,
        old_count: 2,
        old_end: 8,
        old_root: vec![fill; 48],
        account: [2; 16],
        issuer: [3; 16],
        target: [4; 16],
        expected: 5,
        installed: 6,
        stop_payload: b"stop".to_vec(),
        packages: vec![package(4)],
    }
}

fn floor(fence: u64, deny_hash: Vec<u8>, root: Vec<u8>) -> FloorStatement {
    FloorStatement {
        header: header(6),
        operator: [3; 16],
        domain: [1; 16],
        fence,
        deny_hash,
        old_count: 2,
        old_end: 8,
        old_root: root,
    }
}

fn causal_valid(expected: u64) -> CausalState {
    CausalState {
        expected_generation: expected,
        installed_generation: None,
        installation_cause: None,
        target_superseded_or_terminal: false,
        supersession_cause: None,
        supersession_is_first_stale_or_terminal: true,
        target_unchanged_nonterminal: true,
        issuer_eligible_at_issue: true,
        disqualification_cause: Some((21, id_tuple(22))),
        disqualification_is_first_intervening: true,
        issuer_still_ineligible: true,
        suspension_retains_stop_rights: false,
        clock_only_expiry: false,
        durably_denied: false,
        installed_claim: false,
        f3_alert: false,
        recovery_fence: false,
    }
}

fn tuple_of(id: &TypedId) -> (Vec<u8>, Vec<u8>) {
    (id.alg.name().to_vec(), id.digest.clone())
}

fn disposition_for(ticket: &MonitorTicket, outcome: u64) -> StopDisposition {
    StopDisposition {
        journal: [8; 16],
        account: ticket.account,
        lineage: ticket.leaf.lineage,
        stop_payload: tuple_of(&ticket.leaf.stop_payload),
        issue_j_head: tuple_of(&ticket.leaf.issue_j_head),
        issue_cut: 44,
        expected: 5,
        outcome,
        cause_seq: 21,
        cause_header: id_tuple(22),
        policy: tuple_of(&ticket.leaf.policy),
    }
}

fn disposition_entry(ticket: MonitorTicket, serial_key: u64) -> DispositionEntry {
    let key = TicketKey {
        account: ticket.account,
        serial: serial_key,
        operator: ticket.operator,
        roster_epoch: ticket.roster_epoch,
    };
    let disposition = disposition_for(&ticket, 3);
    DispositionEntry {
        key,
        ticket,
        issue_cut: 44,
        disposition,
        causal: causal_valid(5),
    }
}

fn split_point(len: usize) -> usize {
    let mut split = 1;
    while split * 2 < len {
        split *= 2;
    }
    split
}

fn merkle_root_test(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves.len() {
        0 => hash(HashAlg::Sha384, b""),
        1 => leaf_hash_test(&leaves[0]),
        len => {
            let split = split_point(len);
            node_hash_test(
                &merkle_root_test(&leaves[..split]),
                &merkle_root_test(&leaves[split..]),
            )
        }
    }
}

fn inclusion_path_test(index: usize, leaves: &[Vec<u8>]) -> Vec<Vec<u8>> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let split = split_point(leaves.len());
    let (left, right) = leaves.split_at(split);
    if index < split {
        let mut out = inclusion_path_test(index, left);
        out.push(merkle_root_test(right));
        out
    } else {
        let mut out = inclusion_path_test(index - split, right);
        out.push(merkle_root_test(left));
        out
    }
}

#[test]
fn rfc9162_inclusion_positive_and_negative_vectors() {
    let leaves: Vec<Vec<u8>> = (0u8..9).map(|i| vec![i; i as usize + 2]).collect();
    let root = merkle_root_test(&leaves);
    for index in 0..leaves.len() {
        let proof = InclusionProof {
            path: inclusion_path_test(index, &leaves),
        };
        verify_inclusion(
            &TestHash,
            HashAlg::Sha384,
            &leaves[index],
            index as u64,
            leaves.len() as u64,
            &proof,
            &root,
        )
        .unwrap();

        let mut wrong_root = root.clone();
        wrong_root[0] ^= 1;
        assert_eq!(
            verify_inclusion(
                &TestHash,
                HashAlg::Sha384,
                &leaves[index],
                index as u64,
                leaves.len() as u64,
                &proof,
                &wrong_root,
            ),
            Err(VerifyError::RootMismatch)
        );
    }

    let proof = InclusionProof {
        path: inclusion_path_test(0, &leaves),
    };
    assert_eq!(
        verify_inclusion(&TestHash, HashAlg::Sha384, &leaves[0], 9, 9, &proof, &root,),
        Err(VerifyError::InvalidProof)
    );
    let short = InclusionProof { path: Vec::new() };
    assert_eq!(
        verify_inclusion(&TestHash, HashAlg::Sha384, &leaves[0], 0, 9, &short, &root,),
        Err(VerifyError::InvalidProof)
    );
}

#[test]
fn ticket_positive_vector_roundtrip_signed_and_inclusion() {
    let leaf0 = leaf(0, 20).encode().unwrap();
    let leaf1 = leaf(1, 21).encode().unwrap();
    let h0 = leaf_hash_test(&leaf0);
    let h1 = leaf_hash_test(&leaf1);
    let root = node_hash_test(&h0, &h1);

    let mut t = ticket(1, 21);
    t.new_size = 2;
    t.new_root.digest = root;
    let bytes = t.encode().unwrap();
    assert!(bytes.starts_with(TICKET_CONTEXT));
    assert_eq!(signing_role(&bytes), Some(SigningRole::Ticket));
    let decoded = MonitorTicket::decode(&bytes).unwrap();
    assert_eq!(decoded, t);

    let signed = t.encode_signed(b"signature").unwrap();
    let package = MonitorTicket::decode_signed(&signed).unwrap();
    assert_eq!(package.payload, t);
    assert_eq!(package.payload_bytes, bytes);
    assert_eq!(package.algorithm, t.header.algorithm);

    let roster = roster(t.operator, 7);
    let profile_set = profiles();
    let pins = pins(&roster, &profile_set);
    let proof = InclusionProof { path: vec![h0] };
    verify_ticket(&decoded, &pins, &proof, &TestHash, &TestKeys).unwrap();
}

#[test]
fn ticket_single_field_negatives_have_exact_positions() {
    let mut bad_serial = ticket(0, 30);
    bad_serial.new_size = 2;
    let bytes = bad_serial.build().unwrap();
    let root_len = 62;
    let size_start = bytes.len() - root_len - 8;
    let error = MonitorTicket::decode(&bytes).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);
    assert_eq!(error.offset, size_start + 7);

    let good = ticket(0, 30).encode().unwrap();
    let mut unknown = good.clone();
    unknown[0] = b'X';
    let error = MonitorTicket::decode(&unknown).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::UnknownRecord, 0)
    );

    let truncated = &good[..good.len() - 1];
    let error = MonitorTicket::decode(truncated).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::Malformed, 413)
    );

    let mut trailing = good.clone();
    trailing.push(0);
    let error = MonitorTicket::decode(&trailing).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::TrailingBytes, good.len())
    );

    let mut wrong_alg = ticket(0, 30);
    wrong_alg.leaf.stop_payload.digest = vec![7; 47];
    let error = MonitorTicket::decode(&wrong_alg.build().unwrap()).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::Malformed);

    let mut unknown_hash = good.clone();
    let alg_at = unknown_hash
        .windows(6)
        .position(|window| window == b"sha384")
        .unwrap();
    unknown_hash[alg_at] = b'X';
    let error = MonitorTicket::decode(&unknown_hash).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::InvalidValue, alg_at)
    );
}

#[test]
fn signed_package_algorithm_mismatch_and_floor_in_ticket_are_refused() {
    let t = ticket(0, 40);
    let payload = t.encode().unwrap();
    let wrong = encode_signed_role(&payload, b"wrong-algorithm", b"sig").unwrap();
    let error = MonitorTicket::decode_signed(&wrong).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);

    let f = floor(0, vec![1; 48], vec![2; 48]);
    let floor_bytes = f.encode().unwrap();
    assert_eq!(
        signing_role(&floor_bytes),
        Some(SigningRole::FloorStatement)
    );
    let error = MonitorTicket::decode(&floor_bytes).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::UnknownRecord, 0)
    );

    let ticket_package = t.encode_signed(b"sig").unwrap();
    let error = FloorStatement::decode_signed(&ticket_package).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::UnknownRecord, 4)
    );
}

#[test]
fn intake_response_roundtrip_and_exact_verification() {
    let r = response(50);
    let bytes = r.encode().unwrap();
    assert!(bytes.starts_with(INTAKE_CONTEXT));
    assert_eq!(signing_role(&bytes), Some(SigningRole::IntakeResponse));
    assert_eq!(IntakeResponse::decode(&bytes).unwrap(), r);

    let roster = roster(r.operator, 7);
    let profile_set = profiles();
    let pins = pins(&roster, &profile_set);
    let challenge = challenge(&r);
    verify_intake_response(&r, &pins, &challenge, 19, &TestKeys).unwrap();
}

#[test]
fn intake_wrong_cut_is_pin_mismatch_at_decisive_byte() {
    let mut r = response(51);
    let roster = roster(r.operator, 7);
    let profile_set = profiles();
    let pins = pins(&roster, &profile_set);
    let mut ch = challenge(&r);
    ch.cut_size += 1;
    let error = verify_intake_response(&r, &pins, &ch, 20, &TestKeys).unwrap_err();
    let offsets = IntakeOffsets::of(&r);
    assert_eq!(
        error,
        VerifyError::PinMismatch(PinMismatch {
            field: "cutSize",
            offset: offsets.cut_size,
        })
    );

    ch = challenge(&r);
    ch.cut_root.digest[0] ^= 1;
    let error = verify_intake_response(&r, &pins, &ch, 20, &TestKeys).unwrap_err();
    assert_eq!(
        error,
        VerifyError::PinMismatch(PinMismatch {
            field: "cutRoot",
            offset: offsets.cut_root,
        })
    );

    r.j_head.digest[0] ^= 1;
    let ch = challenge(&response(51));
    let error = verify_intake_response(&r, &pins, &ch, 20, &TestKeys).unwrap_err();
    assert_eq!(
        error,
        VerifyError::PinMismatch(PinMismatch {
            field: "Jhead",
            offset: offsets.j_head,
        })
    );
}

#[test]
fn intake_scope_stale_nonce_and_canonical_negatives() {
    let r = response(52);
    let roster = roster(r.operator, 7);
    let profile_set = profiles();
    let pins = pins(&roster, &profile_set);
    let ch = challenge(&r);
    let offsets = IntakeOffsets::of(&r);

    let error = verify_intake_response(&r, &pins, &ch, 30, &TestKeys).unwrap_err();
    assert_eq!(
        error,
        VerifyError::StaleNonce {
            offset: offsets.nonce
        }
    );

    let mut wrong_key = r.clone();
    wrong_key.header.key_ids = vec![[0xee; 48]];
    assert!(matches!(
        verify_intake_response(&wrong_key, &pins, &ch, 20, &TestKeys),
        Err(VerifyError::ScopeMismatch {
            field: "monitorKey",
            ..
        })
    ));

    let mut wrong_account = r.clone();
    wrong_account.account = [9; 16];
    let error = verify_intake_response(&wrong_account, &pins, &ch, 20, &TestKeys).unwrap_err();
    assert_eq!(
        error,
        VerifyError::ScopeMismatch {
            field: "account",
            offset: IntakeOffsets::of(&wrong_account).account,
        }
    );

    let bytes = r.encode().unwrap();
    let mut trailing = bytes.clone();
    trailing.push(0);
    let error = IntakeResponse::decode(&trailing).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::TrailingBytes, bytes.len())
    );

    let mut short_note = bytes.clone();
    let note_content = IntakeOffsets::of(&r).note_digest;
    let note_prefix = note_content - 4;
    short_note[note_prefix..note_content].copy_from_slice(&31u32.to_be_bytes());
    short_note.remove(note_content + 31);
    let error = IntakeResponse::decode(&short_note).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::Malformed, note_prefix)
    );

    let mut inverted = bytes.clone();
    let hi_decisive = inverted.len() - 1;
    inverted[hi_decisive] = 9;
    let error = IntakeResponse::decode(&inverted).unwrap_err();
    assert_eq!(
        (error.kind, error.offset),
        (RecordErrorKind::InvalidValue, hi_decisive)
    );
}

#[test]
fn causal_disposition_positive_outcomes_and_priority() {
    let t = ticket(0, 60);
    let mut d = disposition_for(&t, 1);
    d.cause_seq = 30;
    d.cause_header = id_tuple(31);
    let mut state = causal_valid(5);
    state.installed_generation = Some(6);
    state.installation_cause = Some((30, id_tuple(31)));
    verify_causal_disposition(&d, &state).unwrap();

    let d2 = disposition_for(&t, 2);
    let mut state2 = causal_valid(5);
    state2.target_superseded_or_terminal = true;
    state2.supersession_cause = Some((21, id_tuple(22)));
    verify_causal_disposition(&d2, &state2).unwrap();

    let d3 = disposition_for(&t, 3);
    verify_causal_disposition(&d3, &causal_valid(5)).unwrap();

    let mut installed_state = state2.clone();
    installed_state.installed_generation = Some(6);
    installed_state.installation_cause = Some((30, id_tuple(31)));
    assert_eq!(
        verify_causal_disposition(&d2, &installed_state),
        Err(DispositionError::InstallationTakesPrecedence)
    );
}

#[test]
fn outcome_three_refuses_suspension_and_already_durable_denial() {
    let t = ticket(0, 61);
    let d = disposition_for(&t, 3);

    let mut suspended = causal_valid(5);
    suspended.suspension_retains_stop_rights = true;
    assert_eq!(
        verify_causal_disposition(&d, &suspended),
        Err(DispositionError::SuspensionRetainsStopRights)
    );

    let mut denied = causal_valid(5);
    denied.durably_denied = true;
    assert_eq!(
        verify_causal_disposition(&d, &denied),
        Err(DispositionError::AlreadyDurablyDenied)
    );

    let mut clock = causal_valid(5);
    clock.clock_only_expiry = true;
    assert_eq!(
        verify_causal_disposition(&d, &clock),
        Err(DispositionError::ClockOnlyExpiry)
    );

    let mut regained = causal_valid(5);
    regained.issuer_still_ineligible = false;
    assert_eq!(
        verify_causal_disposition(&d, &regained),
        Err(DispositionError::IssuerRegainedEligibility)
    );
}

#[test]
fn ticket_disposition_matching_and_dictionary_order() {
    let first = ticket(0, 70);
    let second = ticket(1, 71);
    let d = disposition_for(&first, 3);
    check_ticket_disposition(&first, &d, 44).unwrap();
    assert_eq!(
        check_ticket_disposition(&second, &d, 44),
        Err(DispositionError::TicketMismatch)
    );

    let entry0 = disposition_entry(first.clone(), 0);
    let entry1 = disposition_entry(second.clone(), 1);
    assert_eq!(
        DispositionDictionary::from_entries(vec![entry1.clone(), entry0.clone()]).unwrap_err(),
        DispositionError::EntriesNotCanonical
    );

    let dictionary = DispositionDictionary::from_entries(vec![entry0, entry1]).unwrap();
    let serials: Vec<u64> = dictionary.iter().map(|entry| entry.key.serial).collect();
    assert_eq!(serials, vec![0, 1]);
}

#[test]
fn deny_entry_and_floor_chain_positive_and_negative() {
    let genesis = deny(0, Vec::new(), 21);
    let genesis_bytes = genesis.encode().unwrap();
    assert_eq!(DenyEntry::decode(&genesis_bytes).unwrap(), genesis);
    let genesis_hash = hash(HashAlg::Sha384, &genesis_bytes);

    let next = deny(1, genesis_hash, 22);
    let next_hash = hash(HashAlg::Sha384, &next.encode().unwrap());
    let statement = floor(1, next_hash, next.old_root.clone());
    let floor_bytes = statement.encode().unwrap();
    let mut decoded_floor = FloorStatement::decode(&floor_bytes).unwrap();
    decoded_floor.header.profile_offset = statement.header.profile_offset;
    assert_eq!(decoded_floor, statement);
    let signed = statement.encode_signed(b"sig").unwrap();
    let mut packaged_floor = FloorStatement::decode_signed(&signed).unwrap().payload;
    packaged_floor.header.profile_offset = statement.header.profile_offset;
    assert_eq!(packaged_floor, statement);

    let profile_set = profiles();
    let pins = FloorPins {
        operator: statement.operator,
        domain: statement.domain,
        signer_profile: statement.header.profile,
        signer_algorithm: &statement.header.algorithm,
        signer_key_ids: &statement.header.key_ids,
        native_hash: HashAlg::Sha384,
        profiles: &profile_set,
    };
    check_floor_entry(&statement, &next, Some(&genesis), &pins, &TestHash).unwrap();

    assert_eq!(
        check_floor_entry(&statement, &next, None, &pins, &TestHash),
        Err(VerifyError::FenceChain)
    );

    let wrong_genesis = deny(0, Vec::new(), 99);
    assert_eq!(
        check_floor_entry(&statement, &next, Some(&wrong_genesis), &pins, &TestHash),
        Err(VerifyError::FenceChain)
    );
}

#[test]
fn deny_entry_canonical_negatives() {
    let mut bad = deny(0, vec![1; 48], 21);
    let error = DenyEntry::decode(&bad.build().unwrap()).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);

    bad = deny(1, Vec::new(), 21);
    let error = DenyEntry::decode(&bad.build().unwrap()).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);

    let mut stale = deny(0, Vec::new(), 21);
    stale.installed = 5;
    let error = DenyEntry::decode(&stale.build().unwrap()).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);

    let mut empty = deny(0, Vec::new(), 21);
    empty.packages.clear();
    let error = DenyEntry::decode(&empty.build().unwrap()).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);

    let mut unsorted = deny(0, Vec::new(), 21);
    unsorted.packages = vec![package(5), package(4)];
    let error = DenyEntry::decode(&unsorted.build().unwrap()).unwrap_err();
    assert_eq!(error.kind, RecordErrorKind::InvalidValue);
}

#[test]
fn deny_entry_encode_into_clears_buffer_and_matches_encode() {
    let genesis = deny(0, Vec::new(), 21);
    let expected_genesis = genesis.encode().unwrap();
    let mut buf = vec![0xaa; 64];
    genesis.encode_into(&mut buf).unwrap();
    assert_eq!(buf, expected_genesis);
    assert_eq!(DenyEntry::decode(&buf).unwrap(), genesis);

    let next = deny(1, hash(HashAlg::Sha384, &expected_genesis), 22);
    let expected_next = next.encode().unwrap();
    next.encode_into(&mut buf).unwrap();
    assert_eq!(buf, expected_next);
    assert_eq!(DenyEntry::decode(&buf).unwrap(), next);

    let digest_single =
        crate::floor_custody::deny_entry_digest(&TestHash, HashAlg::Sha384, &next).unwrap();
    buf.extend_from_slice(b"stale-tail");
    let digest_reused =
        crate::floor_custody::deny_entry_digest_into(&TestHash, HashAlg::Sha384, &next, &mut buf)
            .unwrap();
    assert_eq!(digest_reused, digest_single);
    assert_eq!(buf, expected_next);
}

#[test]
fn deny_entry_encode_into_matches_decode_errors_and_clears_on_failure() {
    let cases: Vec<DenyEntry> = vec![
        // Fence 0 with non-empty prev_hash
        deny(0, vec![1; 48], 21),
        // Fence 0 with oversized prev_hash (> MAX_DIGEST_WIDTH)
        deny(0, vec![1; MAX_DIGEST_WIDTH + 1], 21),
        // Fence > 0 with empty prev_hash
        deny(1, Vec::new(), 21),
        // Fence > 0 with invalid-width prev_hash
        deny(1, vec![1; 32], 21),
        // Invalid old_root width
        {
            let mut e = deny(0, Vec::new(), 21);
            e.old_root = vec![1; 32];
            e
        },
        // Oversized old_root (> MAX_DIGEST_WIDTH)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.old_root = vec![1; MAX_DIGEST_WIDTH + 1];
            e
        },
        // installed != expected + 1
        {
            let mut e = deny(0, Vec::new(), 21);
            e.installed = e.expected;
            e
        },
        // expected == u64::MAX overflow
        {
            let mut e = deny(0, Vec::new(), 21);
            e.expected = u64::MAX;
            e.installed = 0;
            e
        },
        // Empty stop_payload
        {
            let mut e = deny(0, Vec::new(), 21);
            e.stop_payload.clear();
            e
        },
        // Empty packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages.clear();
            e
        },
        // Too many packages (> MAX_DENY_PACKAGES)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = (0..=MAX_DENY_PACKAGES)
                .map(|i| DenyPackage {
                    role: 1,
                    signer: [i as u8; 48],
                    algorithm: b"ML-DSA-87".to_vec(),
                    signature: vec![1; 8],
                })
                .collect();
            e
        },
        // Invalid package role (0, 10, 12)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(0)];
            e
        },
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(10)];
            e
        },
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(12)];
            e
        },
        // Empty package algorithm
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].algorithm.clear();
            e
        },
        // Empty package signature
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].signature.clear();
            e
        },
        // Oversized package signature (> MAX_SIGNATURE_BYTES)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].signature = vec![7; MAX_SIGNATURE_BYTES + 1];
            e
        },
        // Unsorted packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(5), package(4)];
            e
        },
        // Duplicate packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(4), package(4)];
            e
        },
        // Record exceeding MAX_RECORD_BYTES
        {
            let mut e = deny(0, Vec::new(), 21);
            e.stop_payload = vec![0x5a; MAX_RECORD_BYTES];
            e
        },
    ];

    let mut buf = Vec::new();
    for (idx, entry) in cases.iter().enumerate() {
        let decode_err = DenyEntry::decode(&entry.build().unwrap()).unwrap_err();
        buf.clear();
        buf.extend_from_slice(b"leftover-bytes");
        let encode_into_err = entry.encode_into(&mut buf).unwrap_err();
        assert_eq!(
            encode_into_err, decode_err,
            "case {idx}: encode_into error mismatch"
        );
        assert!(buf.is_empty(), "case {idx}: buffer not cleared on error");
        assert_eq!(
            entry.encode().unwrap_err(),
            decode_err,
            "case {idx}: encode error mismatch"
        );
    }
}

#[test]
fn floor_read_roundtrip_is_distinct_role() {
    let f = floor(0, vec![1; 48], vec![2; 48]);
    let read = FloorReadResponse {
        floor: f,
        empty: false,
        nonce: [9; 16],
    };
    let bytes = read.encode().unwrap();
    assert!(bytes.starts_with(FLOOR_READ_CONTEXT));
    assert_eq!(signing_role(&bytes), Some(SigningRole::FloorReadResponse));
    let mut decoded_read = FloorReadResponse::decode(&bytes).unwrap();
    decoded_read.floor.header.profile_offset = read.floor.header.profile_offset;
    assert_eq!(decoded_read, read);
    assert!(FloorStatement::decode(&bytes).is_err());

    let signed = read.encode_signed(b"sig").unwrap();
    let mut packaged = FloorReadResponse::decode_signed(&signed).unwrap().payload;
    packaged.floor.header.profile_offset = read.floor.header.profile_offset;
    assert_eq!(packaged, read);

    let profile_set = profiles();
    let pins = FloorPins {
        operator: read.floor.operator,
        domain: read.floor.domain,
        signer_profile: read.floor.header.profile,
        signer_algorithm: &read.floor.header.algorithm,
        signer_key_ids: &read.floor.header.key_ids,
        native_hash: HashAlg::Sha384,
        profiles: &profile_set,
    };
    let challenge = FloorChallenge {
        nonce: read.nonce,
        expires_ms: 30,
    };
    verify_floor_read_response(&read, &pins, &challenge, 29).unwrap();
    assert_eq!(
        verify_floor_read_response(&read, &pins, &challenge, 30),
        Err(VerifyError::StaleNonce {
            offset: read.nonce_offset(),
        })
    );
    let wrong = FloorChallenge {
        nonce: [8; 16],
        expires_ms: 30,
    };
    assert_eq!(
        verify_floor_read_response(&read, &pins, &wrong, 29),
        Err(VerifyError::ScopeMismatch {
            field: "nonce",
            offset: read.nonce_offset(),
        })
    );
}

#[test]
fn intake_quorum_requires_distinct_operators_in_one_epoch() {
    let r = response(53);
    let roster = roster(r.operator, 7);
    let profile_set = profiles();
    let pins = pins(&roster, &profile_set);
    let ch = challenge(&r);
    assert_eq!(
        verify_intake_quorum(std::slice::from_ref(&r), &pins, &ch, 20, &TestKeys).unwrap(),
        QuorumStatus::WriteEnabling
    );
    assert_eq!(
        verify_intake_quorum(&[], &pins, &ch, 20, &TestKeys).unwrap(),
        QuorumStatus::Unknown
    );
    assert_eq!(
        verify_intake_quorum(&[r.clone(), r.clone()], &pins, &ch, 20, &TestKeys).unwrap(),
        QuorumStatus::Unknown
    );
    let mut other_epoch = r.clone();
    other_epoch.operator = [4; 16];
    other_epoch.roster_epoch = 8;
    assert_eq!(
        verify_intake_quorum(&[r, other_epoch], &pins, &ch, 20, &TestKeys).unwrap(),
        QuorumStatus::Unknown
    );
}
