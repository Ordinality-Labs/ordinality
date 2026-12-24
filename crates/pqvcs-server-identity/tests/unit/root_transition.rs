use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::WireErrorKind;
use pqvcs_server_identity::authority_event::{self, RootPackage};

// Feature: m4-server-core, Property AT-06/AT-07: root transition codec and proof items
//
// The byte encoders in this module use `wire::testenc` independently of the
// production writer. Offsets are asserted numerically so a layout change is a
// test failure, not a silently updated expectation.

use pqvcs_server_identity::authority_event::{Body, EventType, RootActivated, TAG as EVENT_TAG};
use pqvcs_server_identity::root_transition::{
    check_items, check_packages, digest_input, encode_type11, package_list_bytes,
    root_package_bytes, transition_subject, AuthDigest, RootSigCheck, RootTransitionError,
    Section7Kind2, TransitionR, VerifiedSlot,
};
use pqvcs_server_identity::rootdigest_v2::TAG as ROOTDIGEST_TAG;
use pqvcs_wire_test_support::wire as e;

struct XorHasher;

impl AuthDigest for XorHasher {
    fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
        let mut out = [0u8; 48];
        for (i, b) in bytes.iter().enumerate() {
            out[i % 48] ^= b.wrapping_add(i as u8);
        }
        out[47] ^= bytes.len() as u8;
        out
    }
}

struct EmbeddedSigs;

impl RootSigCheck for EmbeddedSigs {
    fn verifies(&self, root: &[u8; 48], digest_input: &[u8], pkg: &RootPackage) -> bool {
        let mut expected = root.to_vec();
        expected.extend_from_slice(digest_input);
        pkg.sig == expected
    }
}

fn common(seq: u64) -> Vec<u8> {
    let mut out = EVENT_TAG.to_vec();
    out.extend(e::u(11));
    out.extend(e::d(0xd0));
    out.extend(e::u(seq));
    out.extend(e::b(&[0xaa; 48]));
    out
}

fn transition() -> TransitionR {
    TransitionR {
        domain: [0xd0; 16],
        old_root: [0x01; 48],
        new_alg: b"HSS-LMS".to_vec(),
        new_key: vec![0x02; 60],
        new_root: [0x03; 48],
        next_epoch: 1,
        last_witnessed_j: (b"sha384".to_vec(), vec![0x04; 48]),
        region: b"eu-west".to_vec(),
    }
}

fn signed_package(root: &[u8; 48], digest_input: &[u8]) -> RootPackage {
    let mut sig = root.to_vec();
    sig.extend_from_slice(digest_input);
    RootPackage {
        alg: b"HSS-LMS".to_vec(),
        index: vec![0, 0, 0, 5],
        sig,
    }
}

struct Fixture {
    common: Vec<u8>,
    j: [u8; 16],
    r: TransitionR,
    digest_input: Vec<u8>,
    old: RootPackage,
    new: RootPackage,
    event: Vec<u8>,
}

fn fixture() -> Fixture {
    let common = common(4);
    let j = [0x11; 16];
    let r = transition();
    let digest_input = digest_input(&r).expect("valid digest input");
    let old = signed_package(&r.old_root, &digest_input);
    let new = signed_package(&r.new_root, &digest_input);
    let event = encode_type11(&common, j, &r, &old, &new, &XorHasher).expect("valid event");
    Fixture {
        common,
        j,
        r,
        digest_input,
        old,
        new,
        event,
    }
}

struct Layout {
    old_content: usize,
    new_prefix: usize,
    new_content: usize,
    total: usize,
}

fn layout(f: &Fixture) -> Layout {
    let subject_len = transition_subject(&f.r).expect("subject").len();
    let old_len = root_package_bytes(&f.old).expect("old package").len();
    let new_len = root_package_bytes(&f.new).expect("new package").len();
    let old_prefix = f.common.len() + 20 + 4 + subject_len;
    let old_content = old_prefix + 4;
    let new_prefix = old_prefix + 4 + old_len;
    let new_content = new_prefix + 4;
    let auth_prefix = new_prefix + 4 + new_len;
    let total = auth_prefix + 52;
    assert_eq!(f.event.len(), total);
    Layout {
        old_content,
        new_prefix,
        new_content,
        total,
    }
}

fn event_err(bytes: &[u8]) -> (WireErrorKind, usize, &'static str) {
    let err = authority_event::decode(bytes, &ProfileSet::all()).expect_err("must refuse");
    (err.kind, err.offset, err.field)
}

fn item_err(bytes: &[u8]) -> (WireErrorKind, usize, &'static str) {
    let err = Section7Kind2::decode_item(bytes).expect_err("must refuse");
    (err.kind, err.offset, err.field)
}

fn item(seq: u64, old: u8, new: u8, epoch: u64) -> Section7Kind2 {
    Section7Kind2 {
        seq,
        type11_header: (b"sha384".to_vec(), vec![old.wrapping_add(0x40); 48]),
        old_root: [old; 48],
        new_root: [new; 48],
        next_epoch: epoch,
    }
}

fn root_body(bytes: &[u8]) -> RootActivated {
    let decoded = authority_event::decode(bytes, &ProfileSet::all()).expect("valid event");
    let Body::RootActivated(body) = decoded.body else {
        panic!("type 11 body")
    };
    *body
}

fn recomputed_auth(body: &RootActivated) -> [u8; 48] {
    let old = root_package_bytes(&body.old_root_package).expect("old package");
    let new = root_package_bytes(&body.new_root_package).expect("new package");
    XorHasher.sha384(&package_list_bytes(&old, &new))
}

#[test]
fn transition_subject_exact_layout_and_digest_input() {
    let r = transition();
    let subject = transition_subject(&r).expect("valid subject");
    assert_eq!(subject.len(), 280);
    assert_eq!(&subject[0..4], &16u32.to_be_bytes()[..]);
    assert_eq!(&subject[4..20], &[0xd0; 16][..]);
    assert_eq!(&subject[20..24], &48u32.to_be_bytes()[..]);
    assert_eq!(&subject[24..72], &[0x01; 48][..]);
    assert_eq!(&subject[76..83], b"HSS-LMS");
    assert_eq!(&subject[151..199], &[0x03; 48][..]);
    assert_eq!(&subject[199..207], &1u64.to_be_bytes()[..]);
    assert_eq!(&subject[211..217], b"sha384");
    assert_eq!(&subject[273..280], b"eu-west");

    let digest = digest_input(&r).expect("digest input");
    assert_eq!(digest.len(), subject.len() + 32);
    assert_eq!(&digest[..20], ROOTDIGEST_TAG);
    assert_eq!(&digest[20..28], &3u64.to_be_bytes()[..]);
    assert_eq!(&digest[28..32], &(subject.len() as u32).to_be_bytes()[..]);
    assert_eq!(&digest[32..], subject.as_slice());
}

#[test]
fn type11_positive_round_trip_and_auth_digest_binding() {
    let f = fixture();
    let positions = layout(&f);
    assert_eq!(positions.old_content, 421);
    assert_eq!(positions.new_content, 808);
    assert_eq!(positions.total, 1243);

    let decoded = authority_event::decode(&f.event, &ProfileSet::all()).expect("valid event");
    assert_eq!(decoded.event_type, EventType::RootActivated);
    assert_eq!(decoded.seq, 4);
    assert_eq!(decoded.domain, [0xd0; 16]);
    let Body::RootActivated(body) = decoded.body else {
        panic!("type 11 body")
    };
    assert_eq!(body.journal, f.j);
    assert_eq!(body.old_root, f.r.old_root);
    assert_eq!(body.new_alg, f.r.new_alg);
    assert_eq!(body.new_key, f.r.new_key);
    assert_eq!(body.new_root, f.r.new_root);
    assert_eq!(body.next_epoch, f.r.next_epoch);
    assert_eq!(body.last_witnessed_j, f.r.last_witnessed_j);
    assert_eq!(body.region, f.r.region);
    assert_eq!(body.old_root_package, f.old);
    assert_eq!(body.new_root_package, f.new);

    let roundtrip_r = TransitionR {
        domain: decoded.domain,
        old_root: body.old_root,
        new_alg: body.new_alg.clone(),
        new_key: body.new_key.clone(),
        new_root: body.new_root,
        next_epoch: body.next_epoch,
        last_witnessed_j: body.last_witnessed_j.clone(),
        region: body.region.clone(),
    };
    let reencoded = encode_type11(
        &f.common,
        body.journal,
        &roundtrip_r,
        &body.old_root_package,
        &body.new_root_package,
        &XorHasher,
    )
    .expect("re-encode");
    assert_eq!(reencoded, f.event);

    assert_eq!(recomputed_auth(&body), body.auth_digest);
    let tail = f.event.len() - 52;
    assert_eq!(&f.event[tail..tail + 4], &48u32.to_be_bytes()[..]);
    assert_eq!(&f.event[tail + 4..], &body.auth_digest[..]);
}

#[test]
fn transition_subject_value_negatives_have_exact_positions() {
    let r = transition();
    let mut same = r.clone();
    same.new_root = same.old_root;
    let err = transition_subject(&same).expect_err("same root");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 151, "R.newRoot")
    );

    let mut bad_alg = r.clone();
    bad_alg.new_alg.clear();
    let err = transition_subject(&bad_alg).expect_err("empty alg");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 76, "R.newAlg")
    );

    let mut bad_key = r.clone();
    bad_key.new_key.clear();
    let err = transition_subject(&bad_key).expect_err("empty key");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 87, "R.newKey")
    );

    let mut bad_id_alg = r.clone();
    bad_id_alg.last_witnessed_j.0 = b"sha256".to_vec();
    let err = transition_subject(&bad_id_alg).expect_err("bad id alg");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 211, "R.lastWitnessedJ")
    );

    let mut bad_id_digest = r.clone();
    bad_id_digest.last_witnessed_j.1 = vec![0x04; 47];
    let err = transition_subject(&bad_id_digest).expect_err("bad id digest");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::Malformed, 217, "R.lastWitnessedJ")
    );

    let mut bad_region = r.clone();
    bad_region.region = b"EU-west".to_vec();
    let err = transition_subject(&bad_region).expect_err("bad region");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 273, "R.region")
    );

    let f = fixture();
    let mut same = f.r.clone();
    same.new_root = same.old_root;
    let err = encode_type11(&f.common, f.j, &same, &f.old, &f.new, &XorHasher)
        .expect_err("encoder translates R offsets");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 288, "R.newRoot")
    );
}

#[test]
fn encode_type11_rejects_bad_common_and_package_shape() {
    let f = fixture();
    let err = encode_type11(&common(0), f.j, &f.r, &f.old, &f.new, &XorHasher)
        .expect_err("type 11 at seq zero");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 60, "seq")
    );

    let mut empty_alg = f.old.clone();
    empty_alg.alg.clear();
    let err = encode_type11(&f.common, f.j, &f.r, &empty_alg, &f.new, &XorHasher)
        .expect_err("empty package alg");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 425, "rootPackage.alg")
    );

    let mut empty_sig = f.old.clone();
    empty_sig.sig.clear();
    let err = encode_type11(&f.common, f.j, &f.r, &empty_sig, &f.new, &XorHasher)
        .expect_err("empty package sig");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 444, "rootPackage.sig")
    );

    let err = encode_type11(&f.common, f.j, &f.r, &f.old, &f.old, &XorHasher)
        .expect_err("identical packages");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 808, "newRootPackage")
    );
}

#[test]
fn type11_truncated_package_and_trailing_byte_are_exact() {
    let f = fixture();
    let positions = layout(&f);
    let cut = positions.new_prefix + 2;
    assert_eq!(
        event_err(&f.event[..cut]),
        (WireErrorKind::Truncated, cut, "newRootPackage")
    );

    let mut trailing = f.event.clone();
    trailing.push(0);
    assert_eq!(
        event_err(&trailing),
        (WireErrorKind::TrailingBytes, positions.total, "trailing")
    );
}

#[test]
fn section7_item_round_trip_and_exact_offsets() {
    let value = item(41, 1, 2, 7);
    let encoded = value.encode_item().expect("valid item");
    assert_eq!(encoded.len(), 194);
    assert_eq!(&encoded[0..8], &2u64.to_be_bytes()[..]);
    assert_eq!(&encoded[8..12], &182u32.to_be_bytes()[..]);
    assert_eq!(&encoded[12..20], &41u64.to_be_bytes()[..]);
    assert_eq!(&encoded[20..24], &6u32.to_be_bytes()[..]);
    assert_eq!(&encoded[24..30], b"sha384");
    assert_eq!(&encoded[30..34], &48u32.to_be_bytes()[..]);
    assert_eq!(&encoded[34..82], &[0x41; 48][..]);
    assert_eq!(&encoded[82..86], &48u32.to_be_bytes()[..]);
    assert_eq!(&encoded[86..134], &[1; 48][..]);
    assert_eq!(&encoded[134..138], &48u32.to_be_bytes()[..]);
    assert_eq!(&encoded[138..186], &[2; 48][..]);
    assert_eq!(&encoded[186..194], &7u64.to_be_bytes()[..]);

    let decoded = Section7Kind2::decode_item(&encoded).expect("decode");
    assert_eq!(decoded, value);
    assert_eq!(decoded.encode_item().expect("re-encode"), encoded);
}

#[test]
fn section7_decode_negatives_have_exact_positions() {
    let valid = item(41, 1, 2, 7).encode_item().expect("valid");
    let mut wrong_kind = valid.clone();
    wrong_kind[7] = 3;
    assert_eq!(
        item_err(&wrong_kind),
        (WireErrorKind::InvalidValue, 7, "kind")
    );

    let mut outer_trailing = valid.clone();
    outer_trailing.push(0);
    assert_eq!(
        item_err(&outer_trailing),
        (WireErrorKind::TrailingBytes, 194, "trailing")
    );

    let mut inner_trailing = valid.clone();
    inner_trailing[8..12].copy_from_slice(&183u32.to_be_bytes());
    inner_trailing.push(0);
    assert_eq!(
        item_err(&inner_trailing),
        (WireErrorKind::TrailingBytes, 194, "trailing")
    );

    let mut same = item(41, 1, 2, 7);
    same.new_root = same.old_root;
    let err = same.encode_item().expect_err("same roots");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 138, "newRoot")
    );

    let mut bad_alg = item(41, 1, 2, 7);
    bad_alg.type11_header.0 = b"sha256".to_vec();
    let err = bad_alg.encode_item().expect_err("bad id alg");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::InvalidValue, 24, "type11Header")
    );

    let mut bad_digest = item(41, 1, 2, 7);
    bad_digest.type11_header.1 = vec![0x41; 47];
    let err = bad_digest.encode_item().expect_err("bad id digest");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::Malformed, 30, "type11Header")
    );
}

fn chain() -> Vec<Section7Kind2> {
    vec![item(10, 1, 2, 1), item(11, 2, 3, 2), item(12, 3, 4, 3)]
}

#[test]
fn section7_check_items_accepts_a_continuous_chain() {
    check_items(&[]).expect("empty chain");
    check_items(&chain()[..1]).expect("one item");
    check_items(&chain()).expect("continuous chain");
}

#[test]
fn section7_check_items_negative_positions_are_exact() {
    let mut not_ascending = chain();
    not_ascending[1].seq = 10;
    let err = check_items(&not_ascending).expect_err("seq repeats");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::MonotonicityViolation, 19, "seq")
    );

    let mut broken = chain();
    broken[1].old_root = [9; 48];
    let err = check_items(&broken).expect_err("broken root chain");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::ScopeMismatch, 86, "oldRoot")
    );

    let mut epoch_not_ascending = chain();
    epoch_not_ascending[1].next_epoch = 1;
    let err = check_items(&epoch_not_ascending).expect_err("epoch repeats");
    assert_eq!(
        (err.kind, err.offset, err.field),
        (WireErrorKind::MonotonicityViolation, 193, "nextEpoch")
    );
}

fn corrupt(package: &RootPackage) -> RootPackage {
    let mut out = package.clone();
    let last = out.sig.len() - 1;
    out.sig[last] ^= 1;
    out
}

#[test]
fn root_packages_verify_and_valid_signature_swap_is_wrong_predecessor() {
    let f = fixture();
    assert_ne!(VerifiedSlot::Old, VerifiedSlot::New);
    check_packages(&f.r, &f.digest_input, &f.old, &f.new, &EmbeddedSigs)
        .expect("both valid signatures");

    let err = check_packages(&f.r, &f.digest_input, &f.new, &f.old, &EmbeddedSigs)
        .expect_err("swapped valid signatures");
    assert_eq!(
        err,
        RootTransitionError::WrongPredecessor {
            expected_root: f.r.old_root,
            actual_root: Some(f.r.new_root),
        }
    );
    assert_eq!(err.code(), "ERR_ROOT_WRONG_PREDECESSOR");
}

#[test]
fn root_package_failures_are_plain_slot_variants() {
    let f = fixture();
    let bad_old = corrupt(&f.old);
    let err = check_packages(&f.r, &f.digest_input, &bad_old, &f.new, &EmbeddedSigs)
        .expect_err("bad old signature");
    assert_eq!(err, RootTransitionError::OldSignatureInvalid);
    assert_eq!(err.code(), "ERR_ROOT_OLD_SIGNATURE_INVALID");

    let bad_new = corrupt(&f.new);
    let err = check_packages(&f.r, &f.digest_input, &f.old, &bad_new, &EmbeddedSigs)
        .expect_err("bad new signature");
    assert_eq!(err, RootTransitionError::NewSignatureInvalid);
    assert_eq!(err.code(), "ERR_ROOT_NEW_SIGNATURE_INVALID");

    let empty = RootPackage {
        alg: Vec::new(),
        index: Vec::new(),
        sig: Vec::new(),
    };
    let err = check_packages(&f.r, &f.digest_input, &f.old, &empty, &EmbeddedSigs)
        .expect_err("successor-only endorsement is not enough");
    assert_eq!(err, RootTransitionError::NewSignatureInvalid);
}

#[test]
fn identical_root_packages_are_same_package() {
    let f = fixture();
    let err = check_packages(&f.r, &f.digest_input, &f.old, &f.old, &EmbeddedSigs)
        .expect_err("identical packages");
    assert_eq!(err, RootTransitionError::SamePackage);
    assert_eq!(err.code(), "ERR_ROOT_SAME_PACKAGE");
}

#[test]
fn auth_digest_mutation_is_caught_by_decode_and_recomputation() {
    let f = fixture();
    let good = root_body(&f.event);
    assert_eq!(recomputed_auth(&good), good.auth_digest);

    let mut mutated = f.event.clone();
    let first_digest_byte = mutated.len() - 48;
    mutated[first_digest_byte] ^= 1;
    let bad = root_body(&mutated);
    assert_ne!(recomputed_auth(&bad), bad.auth_digest);
}
