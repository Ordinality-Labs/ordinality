// Feature: m4-server-core, Property AT-18/AT-19: note/time role validation positives and single-field negatives

use super::*;
use aws_lc_rs::digest;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{SignedHeader, TypedId};
use pqvcs_server_foundation::wire::PROFILE_DEFAULT_ID;
use pqvcs_wire::capsule;
use pqvcs_wire::signer_roster::Operator;
use pqvcs_wire_test_support::wire as e;

const ORIGIN: &[u8] = b"log.example/publication";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1_KEY_A: &[u8] = b"n1+aaaa";
const OP1_KEY_B: &[u8] = b"n1+bbbb";
const OP2_KEY: &[u8] = b"n2+cccc";
const OP3_KEY: &[u8] = b"n3+dddd";
const OP4_KEY: &[u8] = b"n4+eeee";
const ZERO_ROOT_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const SIG_B64: &str = "MTIzNA==";

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn typed_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn typed_id_digest(digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest,
    }
}

fn strict_pk(fill: u8) -> Vec<u8> {
    [e::b(b"ML-DSA-87"), e::b(&vec![fill; 2_592])].concat()
}

fn operator(id: u8, note_keys: &[&[u8]]) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: note_keys.iter().map(|key| key.to_vec()).collect(),
        strict_pk: Some(strict_pk(id)),
        monitor_pk: strict_pk(id.saturating_add(10)),
    }
}

fn roster() -> Roster {
    Roster {
        log: [7; 16],
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, &[OP1_KEY_A, OP1_KEY_B]),
            operator(2, &[OP2_KEY]),
            operator(3, &[OP3_KEY]),
            operator(4, &[OP4_KEY]),
        ],
    }
}

fn key_id(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    sha384_array(&[e::b(algorithm), e::b(public)].concat())
}

fn monitor_public(operator_id: u8) -> Vec<u8> {
    vec![operator_id.saturating_add(10); 2_592]
}

fn monitor_key_id(operator_id: u8) -> [u8; 48] {
    key_id(b"ML-DSA-87", &monitor_public(operator_id))
}

fn header(operator_id: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![monitor_key_id(operator_id)],
        profile_offset: 0,
    }
}

#[derive(Debug)]
struct NativeSha384;

impl NativeDigest for NativeSha384 {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        (algorithm == b"sha384").then(|| sha384(bytes))
    }
}

#[derive(Debug)]
struct TestKeys;

impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        Some(key_id(algorithm, public))
    }
}

#[derive(Debug, Clone)]
struct NoteKeys {
    keys: Vec<Vec<u8>>,
    valid: bool,
}

impl NoteSignatureVerifier for NoteKeys {
    fn verify_note_signers(&self, _note_text: &[u8], _signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        self.valid.then(|| self.keys.clone())
    }
}

#[derive(Debug)]
struct MonitorSignatures;

impl MonitorSignatureVerifier for MonitorSignatures {
    fn verify_monitor_signature(
        &self,
        _payload: &[u8],
        _algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(matches!(signature, b"ok" | b"ok-2" | b"ok-3"))
    }
}

#[derive(Debug)]
struct StopRequests;

impl StopRequestVerifier for StopRequests {
    fn verify_stop_request(
        &self,
        payload_bytes: &[u8],
        request: &pqvcs_server_identity::identity_v2::IdentityV2,
        packages: &[DenyPackage],
        need: &StopEvidenceNeed,
        account: [u8; 16],
        lineage: [u8; 16],
    ) -> bool {
        payload_bytes.starts_with(pqvcs_server_identity::identity_v2::TAG)
            && request.account == account
            && request.lineage == lineage
            && request.target_key_id == need.target_key
            && packages.len() == 1
            && packages[0].role == 1
            && packages[0].signature == b"stop-signature"
    }
}

#[derive(Debug)]
struct PublicationCoverage(bool);

impl PublicationCoverageVerifier for PublicationCoverage {
    fn covers_time_checkpoints(
        &self,
        _covering_note: &ParsedPublicationNote,
        _time_bindings: &[TimeBinding],
    ) -> bool {
        self.0
    }
}

fn pin(roster_bytes: &[u8]) -> PinFile {
    PinFile {
        domain: [0xd0; 16],
        genesis: typed_id(0x10),
        root_profile: PROFILE_DEFAULT_ID.to_vec(),
        root_alg: b"root-alg".to_vec(),
        root_public: b"root-public".to_vec(),
        root_id: [0x11; 48],
        native_hash: b"sha384".to_vec(),
        region: b"test-region".to_vec(),
        owner: [0x12; 16],
        owner_typed_pk: strict_pk(0x62),
        recovery: [0x13; 48],
        policy: [0x14; 48],
        origin: ORIGIN.to_vec(),
        roster: sha384_array(roster_bytes),
        publisher_note_key: PUBLISHER.to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    }
}

fn signed_note(origin: &[u8], tree_size: u64) -> Vec<u8> {
    let mut out = origin.to_vec();
    out.extend_from_slice(b"\n");
    out.extend_from_slice(tree_size.to_string().as_bytes());
    out.extend_from_slice(b"\n");
    out.extend_from_slice(ZERO_ROOT_B64.as_bytes());
    out.extend_from_slice(b"\n\n\xE2\x80\x94 pub ");
    out.extend_from_slice(SIG_B64.as_bytes());
    out.extend_from_slice(b"\n\xE2\x80\x94 op1 ");
    out.extend_from_slice(SIG_B64.as_bytes());
    out.extend_from_slice(b"\n\xE2\x80\x94 op2 ");
    out.extend_from_slice(SIG_B64.as_bytes());
    out.extend_from_slice(b"\n");
    out
}

fn note_body(origin: &[u8], signed: &[u8]) -> Vec<u8> {
    [e::b(origin), e::b(signed)].concat()
}

fn item(variant: u64, body: &[u8]) -> Vec<u8> {
    [e::u(variant), e::b(body)].concat()
}

fn time_body(prev_ms: u64, close_ms: u64, epoch: u64, policy: &TypedId) -> Vec<u8> {
    let mut out = [e::u(prev_ms), e::u(close_ms), e::u(epoch)].concat();
    out.extend(e::b(policy.alg.name()));
    out.extend(e::b(&policy.digest));
    out
}

fn time_binding(time_ref: Vec<u8>, policy: TypedId) -> TimeBinding {
    TimeBinding {
        time_ref,
        policy,
        policy_epoch: 7,
        predecessor_ms: 90,
        closing_ms: 210,
    }
}

fn capsule_bytes(section8_items: &[Vec<u8>]) -> Vec<u8> {
    let mut manifest = e::u(1);
    manifest.extend(e::d(0xd0));
    manifest.extend(e::d(0xa0));
    manifest.extend(e::id384(0x10));
    manifest.extend(e::id384(0x11));
    manifest.extend(e::u(41));
    manifest.extend(e::u(6));
    manifest.extend(e::list(&[]));
    manifest.extend(e::list(&[]));

    let section = |kind: u64, items: &[Vec<u8>]| {
        let wrapped: Vec<Vec<u8>> = items.iter().map(|item| e::b(item)).collect();
        [e::u(kind), e::b(&e::list(&wrapped))].concat()
    };
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        if kind == 1 {
            sections.push(section(1, &[b"receipt".to_vec()]));
        } else if kind == 8 {
            sections.push(section(8, section8_items));
        } else {
            sections.push(section(kind, &[]));
        }
    }
    [
        capsule::TAG.to_vec(),
        e::u(2),
        e::b(&manifest),
        e::k(0x77),
        e::list(&sections),
    ]
    .concat()
}

fn stop_package() -> Vec<u8> {
    [
        e::u(1),
        e::k(0x51),
        e::b(b"ML-DSA-87"),
        e::b(b"stop-signature"),
    ]
    .concat()
}

fn stop_payload_bytes(domain: [u8; 16], account: [u8; 16], lineage: [u8; 16]) -> Vec<u8> {
    [
        pqvcs_server_identity::identity_v2::TAG.to_vec(),
        e::sh_strict(0x22),
        e::b(&domain),
        e::b(&[0x1d; 16]),
        e::b(&account),
        e::b(&lineage),
        e::u(1),
        e::u(4),
        e::u(2),
        e::u(7),
        e::k(0x22),
        e::b(b""),
        e::u(0),
        e::u(0),
        e::u(0),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat()
}

fn encode_path(account: [u8; 16], index: u64, size: u64, siblings: &[Vec<u8>]) -> Vec<u8> {
    let mut out = [e::b(&account), e::u(index), e::u(size)].concat();
    let encoded: Vec<Vec<u8>> = siblings.iter().map(|node| e::b(node)).collect();
    out.extend(e::list(&encoded));
    out
}

struct TicketFixture {
    evidence: TicketEvidenceParts,
    intake_root: Vec<u8>,
}

struct TicketFixtureParts {
    leaf_bytes: Vec<u8>,
    stop_payload: Vec<u8>,
    signed_ticket: Vec<u8>,
    path: Vec<u8>,
}

type TicketEvidenceParts = TicketFixtureParts;

fn ticket_fixture(
    domain: [u8; 16],
    account: [u8; 16],
    lineage: [u8; 16],
    operator_id: u8,
) -> TicketFixture {
    let stop_payload = stop_payload_bytes(domain, account, lineage);
    ticket_fixture_with_payload(domain, account, lineage, operator_id, stop_payload)
}

fn ticket_fixture_with_payload(
    domain: [u8; 16],
    account: [u8; 16],
    lineage: [u8; 16],
    operator_id: u8,
    stop_payload: Vec<u8>,
) -> TicketFixture {
    let leaf = IntakeLeaf {
        serial: 0,
        lineage,
        stop_payload: typed_id_digest(sha384(&stop_payload)),
        issue_j_head: typed_id(0x31),
        policy: typed_id(0x32),
    };
    let leaf_bytes = leaf.encode().unwrap();
    let mut leaf_hash_input = vec![0u8];
    leaf_hash_input.extend_from_slice(&leaf_bytes);
    let intake_root = sha384(&leaf_hash_input);
    let ticket = MonitorTicket {
        header: header(operator_id),
        domain,
        account,
        operator: [operator_id; 16],
        roster_epoch: 0,
        leaf: leaf.clone(),
        new_size: 1,
        new_root: typed_id_digest(intake_root.clone()),
    };
    let signed_ticket = ticket.encode_signed(b"ok").unwrap();
    let path = encode_path(account, 0, 1, &[]);
    TicketFixture {
        evidence: TicketFixtureParts {
            leaf_bytes,
            stop_payload,
            signed_ticket,
            path,
        },
        intake_root,
    }
}

fn ticket_item_bytes(parts: &TicketEvidenceParts) -> Vec<u8> {
    ticket_item_bytes_with_packages(parts, &[stop_package()])
}

fn ticket_item_bytes_with_packages(parts: &TicketEvidenceParts, packages: &[Vec<u8>]) -> Vec<u8> {
    [
        e::b(&parts.leaf_bytes),
        e::b(&parts.signed_ticket),
        e::b(&parts.stop_payload),
        e::list(packages),
        e::b(&parts.path),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
fn intake_response(
    domain: [u8; 16],
    account: [u8; 16],
    lineage: [u8; 16],
    operator_id: u8,
    nonce: [u8; 16],
    intake_root: Vec<u8>,
    note_digest32: [u8; 32],
    policy: TypedId,
    signature: &[u8],
) -> Vec<u8> {
    intake_response_with_window(
        domain,
        account,
        lineage,
        operator_id,
        nonce,
        intake_root,
        note_digest32,
        policy,
        180,
        190,
        signature,
    )
}

#[allow(clippy::too_many_arguments)]
fn intake_response_with_window(
    domain: [u8; 16],
    account: [u8; 16],
    lineage: [u8; 16],
    operator_id: u8,
    nonce: [u8; 16],
    intake_root: Vec<u8>,
    note_digest32: [u8; 32],
    policy: TypedId,
    lo_ms: u64,
    hi_ms: u64,
    signature: &[u8],
) -> Vec<u8> {
    let response = IntakeResponse {
        header: header(operator_id),
        domain,
        operator: [operator_id; 16],
        account,
        lineage,
        roster_epoch: 0,
        nonce,
        intake_size: 1,
        intake_root: typed_id_digest(intake_root),
        note_digest32,
        j_head: typed_id(0x41),
        cut_size: 9,
        cut_root: typed_id(0x42),
        policy,
        lo_ms,
        hi_ms,
    };
    response.encode_signed(signature).unwrap()
}

fn intake_evidence_body(signed_response: &[u8], old_root: &[u8], ticket_item: &[u8]) -> Vec<u8> {
    [
        e::b(signed_response),
        e::u(1),
        e::b(old_root),
        e::list(&[e::b(ticket_item)]),
        e::list(&[]),
    ]
    .concat()
}

struct Fixture {
    roster: Roster,
    pin: PinFile,
    profiles: ProfileSet,
    native: NativeSha384,
    keys: TestKeys,
    monitor_signatures: MonitorSignatures,
    stop_requests: StopRequests,
    publication_coverage: PublicationCoverage,
    covering_note: Vec<u8>,
    covering_item: Vec<u8>,
    roster_item: Vec<u8>,
    policy: TypedId,
    time_body: Vec<u8>,
    time_ref: Vec<u8>,
    time_binding: TimeBinding,
    freshness: FreshnessNeed,
}

impl Fixture {
    fn new() -> Self {
        let roster = roster();
        let roster_bytes = roster.encode().unwrap();
        let pin = pin(&roster_bytes);
        let covering_note = signed_note(ORIGIN, 12);
        let covering_item = item(VARIANT_COVERING_NOTE, &note_body(ORIGIN, &covering_note));
        let roster_item = item(VARIANT_ROSTER, &roster_bytes);
        let policy = typed_id(0x60);
        let time_body = time_body(100, 200, 7, &policy);
        let time_ref = sha384(&time_body);
        let time_binding = time_binding(time_ref.clone(), policy.clone());
        let freshness = FreshnessNeed {
            account: [0xa1; 16],
            lineage: [0xb1; 16],
            nonce: std::array::from_fn(|index| 0xc0u8.wrapping_add(index as u8)),
            j_head: typed_id(0x41),
            cut_size: 9,
            cut_root: typed_id(0x42),
            policy: policy.clone(),
            expires_ms: 1_000,
            now_lo_ms: 500,
            now_hi_ms: 500,
            max_age_ms: 400,
            trusted_intake_size: 1,
            trusted_intake_root: typed_id_digest(
                ticket_fixture(pin.domain, [0xa1; 16], [0xb1; 16], 1).intake_root,
            ),
            stop: StopEvidenceNeed {
                identity_log: [0x1d; 16],
                stop_payload: typed_id_digest(sha384(&stop_payload_bytes(
                    pin.domain, [0xa1; 16], [0xb1; 16],
                ))),
                issue_j_head: typed_id(0x31),
                issue_policy: typed_id(0x32),
                expected_generation: 7,
                target_key: [0x22; 48],
            },
        };
        Self {
            roster,
            pin,
            profiles: ProfileSet::all(),
            native: NativeSha384,
            keys: TestKeys,
            monitor_signatures: MonitorSignatures,
            stop_requests: StopRequests,
            publication_coverage: PublicationCoverage(true),
            covering_note,
            covering_item,
            roster_item,
            policy,
            time_body,
            time_ref,
            time_binding,
            freshness,
        }
    }

    fn standard_note_keys() -> Vec<Vec<u8>> {
        vec![
            PUBLISHER.to_vec(),
            OP1_KEY_A.to_vec(),
            OP1_KEY_B.to_vec(),
            OP2_KEY.to_vec(),
            OP3_KEY.to_vec(),
        ]
    }

    fn note_verifier() -> NoteKeys {
        NoteKeys {
            keys: Self::standard_note_keys(),
            valid: true,
        }
    }

    fn time_item(&self) -> Vec<u8> {
        item(VARIANT_TIME_MATERIAL, &self.time_body)
    }

    fn intake_item(&self, operator_id: u8, signature: &[u8]) -> Vec<u8> {
        self.intake_item_with_window(operator_id, signature, 180, 190)
    }

    fn intake_item_with_window(
        &self,
        operator_id: u8,
        signature: &[u8],
        lo_ms: u64,
        hi_ms: u64,
    ) -> Vec<u8> {
        let parsed = parse_publication_note(&self.covering_note, 0).unwrap();
        let ticket = ticket_fixture(
            self.pin.domain,
            self.freshness.account,
            self.freshness.lineage,
            operator_id,
        );
        let response_bytes = intake_response_with_window(
            self.pin.domain,
            self.freshness.account,
            self.freshness.lineage,
            operator_id,
            self.freshness.nonce,
            ticket.intake_root.clone(),
            parsed.digest32,
            self.policy.clone(),
            lo_ms,
            hi_ms,
            signature,
        );
        let ticket_item = ticket_item_bytes(&ticket.evidence);
        item(
            VARIANT_INTAKE_EVIDENCE,
            &intake_evidence_body(&response_bytes, &ticket.intake_root, &ticket_item),
        )
    }

    fn items(&self, include_intake: bool) -> Vec<Vec<u8>> {
        let mut items = vec![
            self.covering_item.clone(),
            self.roster_item.clone(),
            self.time_item(),
        ];
        if include_intake {
            items.push(self.intake_item(1, b"ok"));
            items.push(self.intake_item(2, b"ok-2"));
            items.push(self.intake_item(3, b"ok-3"));
        }
        items
    }

    fn input<'a>(
        &'a self,
        capsule: &'a capsule::Capsule<'a>,
        notes: &'a dyn NoteSignatureVerifier,
        freshness: Option<FreshnessNeed>,
    ) -> NoteTimeInput<'a> {
        NoteTimeInput {
            capsule,
            pin: &self.pin,
            profiles: &self.profiles,
            notes,
            monitor_signatures: &self.monitor_signatures,
            stop_requests: &self.stop_requests,
            publication_coverage: Some(&self.publication_coverage),
            native: &self.native,
            keys: &self.keys,
            prior_publication: None,
            time_bindings: std::slice::from_ref(&self.time_binding),
            freshness,
            transition_needs: &[],
        }
    }
}

fn decode_capsule(bytes: &[u8]) -> capsule::Capsule<'_> {
    capsule::decode(bytes).unwrap()
}

#[test]
fn positive_verifies_publisher_distinct_operators_time_and_freshness() {
    let fixture = Fixture::new();
    let bytes = capsule_bytes(&fixture.items(true));
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    let verified = verify_note_time(&input).unwrap();
    let binding_preimage = pqvcs_wire::capsule::stage_binding_preimage(&capsule).unwrap();
    assert_eq!(
        verified.capsule_binding,
        TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&binding_preimage),
        }
    );
    assert_eq!(verified.roster, fixture.roster);
    assert_eq!(
        verified.witness_quorum,
        WitnessQuorumStatus::Met {
            required: 3,
            seen: 3
        }
    );
    assert_eq!(verified.covering_note.operators.len(), 3);
    assert_eq!(verified.time_tier, TimeTier::OperatorBoundedTime);
    assert_eq!(verified.freshness, FreshnessStatus::Fresh);
    assert!(verified.missing_time_refs.is_empty());
    assert_eq!(verified.time_materials.len(), 1);
    assert_eq!(verified.time_materials[0].interval.start_ms(), 100);
    assert_eq!(verified.time_materials[0].interval.end_ms(), 200);
}

#[test]
fn note_parser_accepts_checkpoint_shape_and_rejects_bad_base64() {
    let fixture = Fixture::new();
    let parsed = parse_publication_note(&fixture.covering_note, 0).unwrap();
    assert_eq!(parsed.origin, ORIGIN);
    assert_eq!(parsed.tree_size, 12);
    assert_eq!(parsed.root, [0u8; 32]);
    assert_eq!(parsed.signature_count, 3);

    let mut bad = fixture.covering_note.clone();
    let root_at = bad
        .windows(ZERO_ROOT_B64.len())
        .position(|window| window == ZERO_ROOT_B64.as_bytes())
        .unwrap();
    bad[root_at] = b'*';
    let err = parse_publication_note(&bad, 0).unwrap_err();
    assert_eq!(err.code(), "ERR_NOTE_TIME_INVALID_NOTE");
}

#[test]
fn duplicate_signatures_from_one_operator_do_not_raise_quorum_or_time_tier() {
    let fixture = Fixture::new();
    let bytes = capsule_bytes(&fixture.items(false));
    let capsule = decode_capsule(&bytes);
    let notes = NoteKeys {
        keys: vec![
            PUBLISHER.to_vec(),
            OP1_KEY_A.to_vec(),
            OP1_KEY_B.to_vec(),
            OP2_KEY.to_vec(),
        ],
        valid: true,
    };
    let input = fixture.input(&capsule, &notes, None);
    let verified = verify_note_time(&input).unwrap();
    assert_eq!(
        verified.witness_quorum,
        WitnessQuorumStatus::NotMet {
            required: 3,
            seen: 2
        }
    );
    assert_eq!(verified.time_tier, TimeTier::Unknown);
}

#[test]
fn partial_component_signatures_do_not_count_an_operator() {
    let fixture = Fixture::new();
    let bytes = capsule_bytes(&fixture.items(false));
    let capsule = decode_capsule(&bytes);
    for missing_key in [OP1_KEY_A, OP1_KEY_B] {
        let notes = NoteKeys {
            keys: Fixture::standard_note_keys()
                .into_iter()
                .filter(|key| key.as_slice() != missing_key)
                .collect(),
            valid: true,
        };
        let input = fixture.input(&capsule, &notes, None);
        let verified = verify_note_time(&input).unwrap();
        assert_eq!(
            verified.witness_quorum,
            WitnessQuorumStatus::NotMet {
                required: 3,
                seen: 2
            }
        );
        assert!(!verified.covering_note.operators.contains(&[1; 16]));
        assert_eq!(verified.time_tier, TimeTier::Unknown);
    }
}

#[test]
fn omitted_time_material_and_freshness_evidence_cannot_raise_tiers() {
    let fixture = Fixture::new();
    let items = vec![fixture.covering_item.clone(), fixture.roster_item.clone()];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    let verified = verify_note_time(&input).unwrap();
    assert_eq!(verified.time_tier, TimeTier::Unknown);
    assert_eq!(verified.missing_time_refs, vec![fixture.time_ref.clone()]);
    assert_eq!(verified.freshness, FreshnessStatus::Unknown);
}

#[test]
fn publisher_missing_unknown_signer_and_bad_note_signature_fail_closed() {
    let fixture = Fixture::new();
    let bytes = capsule_bytes(&fixture.items(false));
    let capsule = decode_capsule(&bytes);

    let no_publisher = NoteKeys {
        keys: vec![OP1_KEY_A.to_vec(), OP2_KEY.to_vec(), OP3_KEY.to_vec()],
        valid: true,
    };
    let input = fixture.input(&capsule, &no_publisher, None);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::PublisherMissing
    ));

    let unknown = NoteKeys {
        keys: vec![
            PUBLISHER.to_vec(),
            OP1_KEY_A.to_vec(),
            OP2_KEY.to_vec(),
            b"outside+key".to_vec(),
        ],
        valid: true,
    };
    let input = fixture.input(&capsule, &unknown, None);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::UnknownNoteSigner
    ));

    let invalid_crypto = NoteKeys {
        keys: Fixture::standard_note_keys(),
        valid: false,
    };
    let input = fixture.input(&capsule, &invalid_crypto, None);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::InvalidNoteSignature
    ));
}

#[test]
fn policy_epoch_and_signed_close_bracket_are_enforced() {
    let fixture = Fixture::new();
    let bytes = capsule_bytes(&fixture.items(false));
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();

    let mut bad_epoch = fixture.time_binding.clone();
    bad_epoch.policy_epoch = 8;
    let mut input = fixture.input(&capsule, &notes, None);
    input.time_bindings = std::slice::from_ref(&bad_epoch);
    let err = verify_note_time(&input).unwrap_err();
    assert!(matches!(
        err,
        NoteTimeError::ScopeMismatch {
            field: "policyEpoch",
            ..
        }
    ));

    let mut narrow = fixture.time_binding.clone();
    narrow.closing_ms = 199;
    input.time_bindings = std::slice::from_ref(&narrow);
    let err = verify_note_time(&input).unwrap_err();
    assert!(matches!(
        err,
        NoteTimeError::BoundTime(BoundTimeError::OutsideBracket)
    ));

    let mut reversed = fixture.time_binding.clone();
    reversed.predecessor_ms = 211;
    input.time_bindings = std::slice::from_ref(&reversed);
    let err = verify_note_time(&input).unwrap_err();
    assert!(matches!(
        err,
        NoteTimeError::BoundTime(BoundTimeError::Rollback)
    ));
}

#[test]
fn extra_time_material_is_rejected_as_unused_evidence() {
    let fixture = Fixture::new();
    let extra_body = time_body(100, 200, 7, &typed_id(0x61));
    let extra = item(VARIANT_TIME_MATERIAL, &extra_body);
    let mut items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
        extra,
    ];
    items.sort_by_key(|raw| decode_item(raw).unwrap().body_bytes().to_vec());
    items.sort_by_key(|raw| decode_item(raw).unwrap().variant());
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, None);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::UnusedTimeMaterial
    ));
}

#[test]
fn prior_note_is_required_only_for_a_warm_pin_and_must_match_it() {
    let fixture = Fixture::new();
    let prior_note = signed_note(ORIGIN, 10);
    let prior_digest = parse_publication_note(&prior_note, 0).unwrap().digest32;
    let prior_item = item(VARIANT_PRIOR_NOTE, &note_body(ORIGIN, &prior_note));
    let mut items = vec![
        prior_item.clone(),
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let mut input = fixture.input(&capsule, &notes, None);
    input.prior_publication = Some(prior_digest);
    let verified = verify_note_time(&input).unwrap();
    assert!(verified.prior_note.is_some());

    input.prior_publication = Some([0x99; 32]);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::PriorPublicationMismatch
    ));

    items.retain(|raw| *raw != prior_item);
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    // Rebuild because input borrows the new capsule, not the old one.
    let input = NoteTimeInput {
        capsule: &capsule,
        pin: &fixture.pin,
        profiles: &fixture.profiles,
        notes: &notes,
        monitor_signatures: &fixture.monitor_signatures,
        stop_requests: &fixture.stop_requests,
        publication_coverage: Some(&fixture.publication_coverage),
        native: &fixture.native,
        keys: &fixture.keys,
        prior_publication: Some(prior_digest),
        time_bindings: std::slice::from_ref(&fixture.time_binding),
        freshness: None,
        transition_needs: &[],
    };
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::MissingItem {
            variant: VARIANT_PRIOR_NOTE
        }
    ));
}

#[test]
fn duplicate_intake_operator_is_not_independent_freshness() {
    let fixture = Fixture::new();
    let mut items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
        fixture.intake_item(1, b"ok"),
        fixture.intake_item(1, b"ok-2"),
    ];
    items.sort_by_key(|raw| {
        let item = decode_item(raw).unwrap();
        (item.variant(), item.body_bytes().to_vec())
    });
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    let verified = verify_note_time(&input).unwrap();
    assert_eq!(verified.freshness, FreshnessStatus::Unknown);
}

#[test]
fn bad_monitor_signature_and_note_digest_mismatch_are_hard_failures() {
    let fixture = Fixture::new();
    let bad_item = fixture.intake_item(1, b"bad");
    let items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
        bad_item,
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::InvalidMonitorSignature
    ));
}

#[test]
fn variant_six_is_reserved_and_canonical_order_is_exact() {
    let reserved = item(6, b"");
    let err = decode_item(&reserved).unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::NotEnabled);
    assert_eq!(err.offset, 7);

    let fixture = Fixture::new();
    let mut items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
    ];
    items.swap(1, 2);
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, None);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::Ordering { index: 2 }
    ));

    let duplicate = fixture.time_item();
    let items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        duplicate.clone(),
        duplicate,
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let input = fixture.input(&capsule, &notes, None);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::Ordering { index: 3 }
    ));
}

fn note_with_root(root_b64: &str, tree_size: u64) -> Vec<u8> {
    let note = signed_note(ORIGIN, tree_size);
    let text = String::from_utf8(note).unwrap();
    text.replace(ZERO_ROOT_B64, root_b64).into_bytes()
}

#[test]
fn warm_publication_pin_is_monotonic_and_same_size_forks_fail() {
    const ONE_ROOT_B64: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let fixture = Fixture::new();

    // A covering checkpoint lower than the pinned prior checkpoint is a rollback.
    let prior_note = signed_note(ORIGIN, 12);
    let prior_digest = parse_publication_note(&prior_note, 0).unwrap().digest32;
    let covering_note = signed_note(ORIGIN, 11);
    let items = vec![
        item(VARIANT_PRIOR_NOTE, &note_body(ORIGIN, &prior_note)),
        item(VARIANT_COVERING_NOTE, &note_body(ORIGIN, &covering_note)),
        fixture.roster_item.clone(),
        fixture.time_item(),
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let mut input = fixture.input(&capsule, &notes, None);
    input.prior_publication = Some(prior_digest);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::MonotonicityViolation { field: "treeSize" }
    ));

    // Equal size with a different root is fork evidence, not a successful extension.
    let prior_note = signed_note(ORIGIN, 12);
    let prior_digest = parse_publication_note(&prior_note, 0).unwrap().digest32;
    let covering_note = note_with_root(ONE_ROOT_B64, 12);
    let items = vec![
        item(VARIANT_PRIOR_NOTE, &note_body(ORIGIN, &prior_note)),
        item(VARIANT_COVERING_NOTE, &note_body(ORIGIN, &covering_note)),
        fixture.roster_item.clone(),
        fixture.time_item(),
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let mut input = fixture.input(&capsule, &notes, None);
    input.prior_publication = Some(prior_digest);
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::ScopeMismatch {
            field: "sameSizeRoot",
            ..
        }
    ));
}

#[test]
fn ordered_time_bindings_may_not_move_backwards() {
    let fixture = Fixture::new();
    let second_body = time_body(150, 205, 7, &fixture.policy);
    let second_ref = sha384(&second_body);
    let mut second_binding = time_binding(second_ref, fixture.policy.clone());
    second_binding.predecessor_ms = 90;
    second_binding.closing_ms = 210;
    let bindings = vec![fixture.time_binding.clone(), second_binding];
    let mut items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
        item(VARIANT_TIME_MATERIAL, &second_body),
    ];
    items.sort_by_key(|raw| {
        let decoded = decode_item(raw).unwrap();
        (decoded.variant(), decoded.body_bytes().to_vec())
    });
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let mut input = fixture.input(&capsule, &notes, None);
    input.time_bindings = &bindings;
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::BoundTime(BoundTimeError::Rollback)
    ));
}

#[test]
fn consistency_math_accepts_one_to_two_extension_and_rejects_wrong_root() {
    let leaf0 = b"leaf-zero";
    let leaf1 = b"leaf-one";
    let leaf_hash = |leaf: &[u8]| sha384(&[&[0u8], leaf].concat());
    let h0 = leaf_hash(leaf0);
    let h1 = leaf_hash(leaf1);
    let mut node_input = vec![1u8];
    node_input.extend_from_slice(&h0);
    node_input.extend_from_slice(&h1);
    let new_root = sha384(&node_input);
    let native = NativeSha384;
    verify_consistency_math(
        &native,
        HashAlg::Sha384,
        1,
        2,
        &h0,
        &new_root,
        std::slice::from_ref(&h1),
    )
    .unwrap();
    let mut wrong_root = new_root.clone();
    wrong_root[0] ^= 1;
    assert!(matches!(
        verify_consistency_math(&native, HashAlg::Sha384, 1, 2, &h0, &wrong_root, &[h1]),
        Err(NoteTimeError::ScopeMismatch {
            field: "consistencyRoot",
            ..
        })
    ));
}

#[test]
fn transition_notes_are_matched_to_exact_needed_stages() {
    let fixture = Fixture::new();
    let transition_body = [
        e::u(5),
        e::u(TRANSITION_STAGE_PREDECESSOR_CUT),
        e::b(ORIGIN),
        e::b(&fixture.covering_note),
    ]
    .concat();
    let transition_item = item(VARIANT_TRANSITION_NOTE, &transition_body);
    let needs = [TransitionNoteNeed {
        transition_seq: 5,
        stage: TRANSITION_STAGE_PREDECESSOR_CUT,
        tree_size: 12,
        root: [0u8; 32],
    }];
    let items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
        transition_item.clone(),
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let mut input = fixture.input(&capsule, &notes, None);
    input.transition_needs = &needs;
    let verified = verify_note_time(&input).unwrap();
    assert_eq!(verified.transition_notes.len(), 1);
    assert_eq!(verified.transition_notes[0].transition_seq, 5);

    input.transition_needs = &[];
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::UnexpectedItem {
            variant: VARIANT_TRANSITION_NOTE
        }
    ));

    let bad_stage_body = [e::u(5), e::u(3), e::b(ORIGIN), e::b(&fixture.covering_note)].concat();
    let err = decode_item(&item(VARIANT_TRANSITION_NOTE, &bad_stage_body)).unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::InvalidValue);
}

#[test]
fn freshness_uses_now_and_observation_intervals_without_resetting_age() {
    let fixture = Fixture::new();
    let notes = Fixture::note_verifier();

    let run = |now_lo_ms, now_hi_ms, max_age_ms| {
        let items = fixture.items(true);
        let bytes = capsule_bytes(&items);
        let capsule = decode_capsule(&bytes);
        let mut freshness = fixture.freshness.clone();
        freshness.now_lo_ms = now_lo_ms;
        freshness.now_hi_ms = now_hi_ms;
        freshness.max_age_ms = max_age_ms;
        let input = fixture.input(&capsule, &notes, Some(freshness));
        verify_note_time(&input).unwrap().freshness
    };

    // Observation is [180,190]. The worst-case age is exactly delta here.
    assert_eq!(run(205, 210, 30), FreshnessStatus::Fresh);
    // One millisecond beyond delta neither proves fresh nor proves stale.
    assert_eq!(run(205, 211, 30), FreshnessStatus::Unknown);
    // Even the best-case age is beyond delta, so the observation is stale.
    assert_eq!(run(300, 310, 30), FreshnessStatus::Stale);
    // A future/inconsistent observation is never live freshness.
    assert_eq!(run(100, 179, 30), FreshnessStatus::Unknown);
    // A reversed caller-supplied now interval fails closed as unknown.
    assert_eq!(run(501, 500, 400), FreshnessStatus::Unknown);
}

#[test]
fn transition_notes_must_name_exact_checkpoint_and_meet_witness_quorum() {
    let fixture = Fixture::new();
    let transition = item(
        VARIANT_TRANSITION_NOTE,
        &[
            e::u(5),
            e::u(TRANSITION_STAGE_PREDECESSOR_CUT),
            e::b(ORIGIN),
            e::b(&fixture.covering_note),
        ]
        .concat(),
    );
    let needs = [TransitionNoteNeed {
        transition_seq: 5,
        stage: TRANSITION_STAGE_PREDECESSOR_CUT,
        tree_size: 13,
        root: [0u8; 32],
    }];
    let items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        transition.clone(),
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let mut input = fixture.input(&capsule, &notes, None);
    input.transition_needs = &needs;
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::ScopeMismatch {
            field: "transitionCheckpoint",
            ..
        }
    ));

    let mut thin = fixture.covering_note.clone();
    let op2 = b"\n\xE2\x80\x94 op2 ";
    let pos = thin.windows(op2.len()).position(|w| w == op2).unwrap();
    thin.truncate(pos + 1);
    let thin_transition = item(
        VARIANT_TRANSITION_NOTE,
        &[
            e::u(5),
            e::u(TRANSITION_STAGE_PREDECESSOR_CUT),
            e::b(ORIGIN),
            e::b(&thin),
        ]
        .concat(),
    );
    let needs = [TransitionNoteNeed {
        transition_seq: 5,
        stage: TRANSITION_STAGE_PREDECESSOR_CUT,
        tree_size: 12,
        root: [0u8; 32],
    }];
    let items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        thin_transition,
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let mut thin_notes = Fixture::note_verifier();
    thin_notes.keys.truncate(2);
    let mut input = fixture.input(&capsule, &thin_notes, None);
    input.transition_needs = &needs;
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::WitnessQuorumNotMet
    ));
}

#[test]
fn unverified_publication_coverage_cannot_raise_time_tier() {
    let mut fixture = Fixture::new();
    fixture.publication_coverage = PublicationCoverage(false);
    let bytes = capsule_bytes(&fixture.items(false));
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, None);
    let verified = verify_note_time(&input).unwrap();
    assert_eq!(verified.time_tier, TimeTier::Unknown);
}

#[test]
fn freshness_must_anchor_to_the_trusted_intake_cut() {
    let fixture = Fixture::new();
    let bytes = capsule_bytes(&fixture.items(true));
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let mut freshness = fixture.freshness.clone();
    freshness.trusted_intake_size = 2;
    let input = fixture.input(&capsule, &notes, Some(freshness));
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::ScopeMismatch {
            field: "trustedIntakeSize",
            ..
        }
    ));
}

#[test]
fn unrelated_stop_payload_and_bad_detached_package_are_rejected() {
    let fixture = Fixture::new();
    let parsed = parse_publication_note(&fixture.covering_note, 0).unwrap();
    let wrong_payload =
        stop_payload_bytes(fixture.pin.domain, [0xa2; 16], fixture.freshness.lineage);
    let ticket = ticket_fixture_with_payload(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
        wrong_payload,
    );
    let response = intake_response(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
        fixture.freshness.nonce,
        ticket.intake_root.clone(),
        parsed.digest32,
        fixture.policy.clone(),
        b"ok",
    );
    let wrong_item = item(
        VARIANT_INTAKE_EVIDENCE,
        &intake_evidence_body(
            &response,
            &ticket.intake_root,
            &ticket_item_bytes(&ticket.evidence),
        ),
    );
    for evidence_item in [wrong_item, {
        let ticket = ticket_fixture(
            fixture.pin.domain,
            fixture.freshness.account,
            fixture.freshness.lineage,
            1,
        );
        let mut bad_package = stop_package();
        let n = bad_package.len();
        bad_package[n - 1] ^= 1;
        let bad_ticket_item = ticket_item_bytes_with_packages(&ticket.evidence, &[bad_package]);
        let response = intake_response(
            fixture.pin.domain,
            fixture.freshness.account,
            fixture.freshness.lineage,
            1,
            fixture.freshness.nonce,
            ticket.intake_root.clone(),
            parsed.digest32,
            fixture.policy.clone(),
            b"ok",
        );
        item(
            VARIANT_INTAKE_EVIDENCE,
            &intake_evidence_body(&response, &ticket.intake_root, &bad_ticket_item),
        )
    }] {
        let items = vec![
            fixture.covering_item.clone(),
            fixture.roster_item.clone(),
            evidence_item,
        ];
        let bytes = capsule_bytes(&items);
        let capsule = decode_capsule(&bytes);
        let notes = Fixture::note_verifier();
        let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
        assert!(matches!(
            verify_note_time(&input).unwrap_err(),
            NoteTimeError::InvalidStopEvidence | NoteTimeError::ScopeMismatch { .. }
        ));
    }
}

#[test]
fn missing_stop_ticket_is_required_evidence() {
    let fixture = Fixture::new();
    let parsed = parse_publication_note(&fixture.covering_note, 0).unwrap();
    let ticket = ticket_fixture(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
    );
    let response = intake_response(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
        fixture.freshness.nonce,
        ticket.intake_root.clone(),
        parsed.digest32,
        fixture.policy.clone(),
        b"ok",
    );
    let body = [
        e::b(&response),
        e::u(1),
        e::b(&ticket.intake_root),
        e::list(&[]),
        e::list(&[]),
    ]
    .concat();
    let items = vec![
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        item(VARIANT_INTAKE_EVIDENCE, &body),
    ];
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    assert!(matches!(
        verify_note_time(&input).unwrap_err(),
        NoteTimeError::MissingStopEvidence
    ));
}

#[test]
fn freshness_quorum_uses_per_reply_uncertainty_and_excludes_future_replies() {
    let fixture = Fixture::new();
    let base = [
        fixture.covering_item.clone(),
        fixture.roster_item.clone(),
        fixture.time_item(),
    ];

    // Three fresh replies stay fresh even when an extra valid reply is definitively stale.
    let mut items = base.to_vec();
    items.push(fixture.intake_item(1, b"ok"));
    items.push(fixture.intake_item(2, b"ok-2"));
    items.push(fixture.intake_item(3, b"ok-3"));
    items.push(fixture.intake_item_with_window(4, b"ok", 10, 20));
    items.sort_by_key(|raw| {
        let decoded = decode_item(raw).unwrap();
        (decoded.variant(), decoded.body_bytes().to_vec())
    });
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let notes = Fixture::note_verifier();
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    assert_eq!(
        verify_note_time(&input).unwrap().freshness,
        FreshnessStatus::Fresh
    );

    // A wholly future reply cannot make up the required three distinct operators.
    let mut items = base.to_vec();
    items.push(fixture.intake_item_with_window(1, b"ok", 600, 610));
    items.push(fixture.intake_item(2, b"ok-2"));
    items.push(fixture.intake_item(3, b"ok-3"));
    items.sort_by_key(|raw| {
        let decoded = decode_item(raw).unwrap();
        (decoded.variant(), decoded.body_bytes().to_vec())
    });
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let input = fixture.input(&capsule, &notes, Some(fixture.freshness.clone()));
    assert_eq!(
        verify_note_time(&input).unwrap().freshness,
        FreshnessStatus::Unknown
    );

    // If no quorum-sized set can still be fresh, the policy evidence is stale.
    let mut items = base.to_vec();
    items.push(fixture.intake_item(1, b"ok"));
    items.push(fixture.intake_item(2, b"ok-2"));
    items.push(fixture.intake_item(3, b"ok-3"));
    items.sort_by_key(|raw| {
        let decoded = decode_item(raw).unwrap();
        (decoded.variant(), decoded.body_bytes().to_vec())
    });
    let bytes = capsule_bytes(&items);
    let capsule = decode_capsule(&bytes);
    let mut freshness = fixture.freshness.clone();
    freshness.max_age_ms = 100;
    let input = fixture.input(&capsule, &notes, Some(freshness));
    assert_eq!(
        verify_note_time(&input).unwrap().freshness,
        FreshnessStatus::Stale
    );

    // Between those bounds the result remains unknown rather than optimistically fresh.
    let mut freshness = fixture.freshness.clone();
    freshness.max_age_ms = 319;
    let input = fixture.input(&capsule, &notes, Some(freshness));
    assert_eq!(
        verify_note_time(&input).unwrap().freshness,
        FreshnessStatus::Unknown
    );
}

#[test]
fn duplicate_wire_signature_identities_are_rejected_but_distinct_key_ids_may_share_names() {
    let note = signed_note(ORIGIN, 12);
    let mut duplicate = note.clone();
    let needle = b"\n\xE2\x80\x94 op2 ";
    let at = duplicate
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    duplicate[at + 5..at + 8].copy_from_slice(b"op1");
    assert!(parse_publication_note(&duplicate, 0).is_err());

    // Same display name with a distinct four-byte key identity is a distinct signer identity.
    let mut distinct = note;
    let sig_pos = distinct
        .windows(SIG_B64.len())
        .rposition(|w| w == SIG_B64.as_bytes())
        .unwrap();
    distinct[sig_pos..sig_pos + 4].copy_from_slice(b"NTIz"); // base64 for "523" prefix, distinct key bytes after decode
    distinct[at + 5..at + 8].copy_from_slice(b"op1");
    assert!(parse_publication_note(&distinct, 0).is_ok());
}

#[test]
fn consistency_proof_decoder_accepts_the_rfc_seed_boundary() {
    let fixture = Fixture::new();
    let parsed = parse_publication_note(&fixture.covering_note, 0).unwrap();
    let ticket = ticket_fixture(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
    );
    let response = intake_response(
        fixture.pin.domain,
        fixture.freshness.account,
        fixture.freshness.lineage,
        1,
        fixture.freshness.nonce,
        ticket.intake_root.clone(),
        parsed.digest32,
        fixture.policy.clone(),
        b"ok",
    );
    let nodes: Vec<Vec<u8>> = (0..MAX_CONSISTENCY_PROOF_NODES)
        .map(|i| e::b(&[i as u8; 48]))
        .collect();
    let body = [
        e::b(&response),
        e::u(1),
        e::b(&ticket.intake_root),
        e::list(&[e::b(&ticket_item_bytes(&ticket.evidence))]),
        e::list(&nodes),
    ]
    .concat();
    assert!(decode_item(&item(VARIANT_INTAKE_EVIDENCE, &body)).is_ok());
}

#[test]
fn nested_ticket_decode_offsets_are_rebased_to_the_item() {
    let bytes = [
        e::b(b""),
        e::b(b"ticket"),
        e::b(b"stop"),
        e::list(&[]),
        e::b(b"path"),
    ]
    .concat();
    let span = pqvcs_server_foundation::rec_codec::Span {
        bytes: &bytes,
        start: 0,
    };
    let error = decode_ticket_item(span).unwrap_err();
    assert_eq!(error.offset, 4);
}
