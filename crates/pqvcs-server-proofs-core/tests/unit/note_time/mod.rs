use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordErrorKind};
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_identity::verify::{FreshnessStatus, TimeTier, WitnessQuorumStatus};
use pqvcs_server_ops_core::bound_time::BoundTimeError;
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_server_proofs_custody::intake_fence::{
    DenyPackage, IntakeLeaf, IntakeResponse, MonitorTicket,
};
use pqvcs_wire::signer_roster::Roster;

// Feature: m4-server-core, Property AT-18/AT-19: note/time role validation positives and single-field negatives

use aws_lc_rs::digest;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{SignedHeader, TypedId};
use pqvcs_server_foundation::wire::PROFILE_DEFAULT_ID;
use pqvcs_server_proofs_core::note_time::{
    decode_item, decode_ticket_item, parse_publication_note, verify_consistency_math,
    verify_note_time, FreshnessNeed, MonitorSignatureVerifier, NoteSignatureVerifier,
    NoteTimeError, NoteTimeInput, ParsedPublicationNote, PublicationCoverageVerifier,
    StopEvidenceNeed, StopRequestVerifier, TimeBinding, TransitionNoteNeed,
    MAX_CONSISTENCY_PROOF_NODES, TRANSITION_STAGE_PREDECESSOR_CUT, VARIANT_COVERING_NOTE,
    VARIANT_INTAKE_EVIDENCE, VARIANT_PRIOR_NOTE, VARIANT_ROSTER, VARIANT_TIME_MATERIAL,
    VARIANT_TRANSITION_NOTE,
};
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

fn note_with_root(root_b64: &str, tree_size: u64) -> Vec<u8> {
    let note = signed_note(ORIGIN, tree_size);
    let text = String::from_utf8(note).unwrap();
    text.replace(ZERO_ROOT_B64, root_b64).into_bytes()
}

mod part_1;
