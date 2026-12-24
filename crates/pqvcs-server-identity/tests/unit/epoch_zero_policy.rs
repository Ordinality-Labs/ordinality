use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};
use pqvcs_wire::policy::Policy;

use pqvcs_server_identity::epoch_zero_policy::{EpochZeroPolicy, Mode};
use pqvcs_wire::policy::{Rule, Voter};
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property AT-A-GEN: epoch-zero policy positive and single-field negatives

fn strict(fill: u8) -> Vec<u8> {
    e::b(&[e::b(b"ML-DSA-87"), e::b(&vec![fill; 2592])].concat())
}
fn composite(pq: u8, trad: u8) -> Vec<u8> {
    let public = [vec![pq; 2592], vec![trad; 97]].concat();
    e::b(&[e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat())
}
fn typed(pk: &[u8]) -> Vec<u8> {
    pk.get(4..).unwrap().to_vec()
}
fn voter(account: u8, pk: &[u8], role: u64) -> Voter {
    Voter {
        account: [account; 16],
        typed_pk: typed(pk),
        role,
    }
}
fn template(update_threshold: u64, voters: Vec<Voter>) -> Policy {
    let mut voters = voters;
    voters.sort_by(|a, b| (a.account, &a.typed_pk).cmp(&(b.account, &b.typed_pk)));
    Policy {
        domain: [1; 16],
        repo: None,
        epoch: 0,
        previous: Vec::new(),
        proposer_account: [10; 16],
        proposer_key: [0x11; 48],
        update_threshold,
        voters,
        e5_human: 1,
        e5_agent: 2,
        wait_enabled: false,
        max_requests: 8,
        request_lifetime_ms: 3_600_000,
        rules: vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    }
}
fn personal() -> EpochZeroPolicy {
    EpochZeroPolicy {
        policy: template(1, vec![voter(20, &strict(2), 2)]),
        mode: Mode::Personal,
        region: b"us-east-1".to_vec(),
        closed_at_ms: 1_700_000_000_000,
        owner: [10; 16],
        proposer_typed_pk: typed(&composite(1, 1)),
    }
}
fn managed() -> EpochZeroPolicy {
    let voters = vec![
        voter(20, &composite(2, 2), 1),
        voter(21, &composite(3, 3), 1),
        voter(22, &strict(4), 1),
    ];
    EpochZeroPolicy {
        policy: template(2, voters),
        mode: Mode::Managed,
        ..personal()
    }
}
fn refused(z: &EpochZeroPolicy) -> RecordError {
    z.check().unwrap_err()
}
fn offsets(z: &EpochZeroPolicy) -> pqvcs_wire::policy::Layout {
    z.policy.build().unwrap().1
}

#[test]
fn personal_and_managed_templates_roundtrip() {
    for z in [personal(), managed()] {
        let bytes = z.encode().unwrap();
        let back = EpochZeroPolicy::decode(
            &bytes,
            z.mode,
            &z.region,
            z.closed_at_ms,
            &z.proposer_typed_pk,
        )
        .unwrap();
        assert_eq!(back, z);
        assert_eq!(back.encode().unwrap(), bytes);
    }
    assert_eq!(Mode::Personal.code(), 1);
    assert_eq!(Mode::Managed.code(), 2);
}

#[test]
fn impossible_threshold_is_refused_at_the_threshold_byte() {
    let mut z = managed();
    z.policy.update_threshold = 4;
    let at = offsets(&z).threshold + 7;
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::InvalidValue, at)
    );
    z.policy.update_threshold = 1;
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::InvalidValue, at)
    );
    let mut p = personal();
    p.policy.update_threshold = 2;
    assert_eq!(refused(&p).kind, RecordErrorKind::InvalidValue);
}

#[test]
fn proposer_and_voter_keys_must_be_disjoint_by_component() {
    // same whole key as the proposer
    let mut z = managed();
    z.policy.voters[0].typed_pk = z.proposer_typed_pk.clone();
    let at = offsets(&z).voters[0] + 4;
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::InvalidValue, at)
    );
    // shares only the ML-DSA component with the proposer
    let mut z = managed();
    z.policy.voters[1].typed_pk = typed(&composite(1, 9));
    assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
    // two voters share the ECDSA component
    let mut z = managed();
    z.policy.voters[0].typed_pk = typed(&composite(5, 7));
    z.policy.voters[1].typed_pk = typed(&composite(6, 7));
    assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
}

#[test]
fn roles_by_mode() {
    let mut z = managed();
    z.policy.voters[0].role = 2;
    assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
    let mut p = personal();
    p.policy.voters[0].role = 1;
    assert_eq!(refused(&p).kind, RecordErrorKind::InvalidValue);
    let mut p = personal();
    p.policy.voters.push(voter(30, &strict(6), 2));
    p.policy.voters.sort_by_key(|v| v.account);
    assert_eq!(refused(&p).kind, RecordErrorKind::InvalidValue);
}

#[test]
fn genesis_fields_are_checked() {
    let mut z = personal();
    z.owner = [11; 16];
    let at = offsets(&z).proposer_account + 4;
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::ScopeMismatch, at)
    );
    for region in [&b"x"[..], b"Upper", b"has_underscore", &[b'a'; 33]] {
        let mut z = personal();
        z.region = region.to_vec();
        assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
    }
    let mut z = personal();
    z.closed_at_ms = 0;
    assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
    let mut z = personal();
    z.closed_at_ms = u64::MAX;
    assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
    let mut z = personal();
    z.proposer_typed_pk = vec![1, 2, 3];
    assert_eq!(refused(&z).kind, RecordErrorKind::InvalidValue);
}

#[test]
fn only_the_epoch_zero_template_scope_is_accepted() {
    let mut z = personal();
    z.policy.epoch = 1;
    z.policy.previous = vec![9; 48];
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::InvalidValue, offsets(&z).epoch_last)
    );
    let mut z = personal();
    z.policy.repo = Some([5; 16]);
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::InvalidValue, offsets(&z).repo)
    );
    let mut z = personal();
    z.policy.previous = vec![9; 48];
    assert_eq!(
        refused(&z),
        RecordError::new(RecordErrorKind::InvalidValue, offsets(&z).previous)
    );
}

#[test]
fn refusal_leaves_no_bytes() {
    let mut z = managed();
    z.policy.update_threshold = 9;
    assert!(z.encode().is_err());
    let good = managed().encode().unwrap();
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(
        EpochZeroPolicy::decode(
            &bad,
            Mode::Managed,
            b"us-east-1",
            1,
            &managed().proposer_typed_pk
        )
        .unwrap_err()
        .kind,
        RecordErrorKind::TrailingBytes
    );
}
