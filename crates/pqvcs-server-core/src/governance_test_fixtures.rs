#![cfg(test)]

use crate::authority_event;
use crate::config::ProfileSet;
use crate::hard_authorization::{PURPOSE_HOLD_BIT, PURPOSE_POLICY_BIT, PURPOSE_REVIEW_BIT};
use crate::id::AuthorityDomainId;
use crate::identity_replay::{
    replay_prefix, IdentityDelta, JournalEventInput, Prestate, ReplayConfig, PURPOSE_LAND,
};
use crate::identity_v2::{self, PRINCIPAL_SERVICE};
use crate::policy::Voter;
use crate::wire::testenc as e;

pub(crate) const DOMAIN: [u8; 16] = [0xd0; 16];
pub(crate) const JLOG: [u8; 16] = [0x10; 16];
const ILOG: [u8; 16] = [0x1d; 16];
pub(crate) const REPO: [u8; 16] = [0x20; 16];
const SHA384: &[u8] = b"sha384";
pub(crate) const PROPOSER: u8 = 0xac;
pub(crate) const VOTER1: u8 = 0xb1;
pub(crate) const VOTER2: u8 = 0xb2;
pub(crate) const SERVICE: u8 = 0x51;

pub(crate) fn account(seed: u8) -> [u8; 16] {
    [seed; 16]
}

pub(crate) fn key(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn h(data: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 48];
    for (index, byte) in data.iter().enumerate() {
        let slot = index % 48;
        out[slot] = out[slot]
            .wrapping_add(*byte)
            .wrapping_add((index % 251) as u8)
            .wrapping_add(1);
    }
    out.to_vec()
}

fn digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    (algorithm == SHA384).then(|| h(bytes))
}

pub(crate) fn key_id(_algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
    if public.len() < 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&public[..48]);
    Some(out)
}

pub(crate) fn merkle(leaves: &[&[u8]]) -> Vec<u8> {
    match leaves.len() {
        0 => h(b""),
        1 => {
            let mut input = vec![0u8];
            input.extend_from_slice(leaves[0]);
            h(&input)
        }
        n => {
            let mut split = 1usize;
            while split * 2 < n {
                split *= 2;
            }
            let mut input = vec![1u8];
            input.extend_from_slice(&merkle(&leaves[..split]));
            input.extend_from_slice(&merkle(&leaves[split..]));
            h(&input)
        }
    }
}

pub(crate) fn typed_inner(public: &[u8]) -> Vec<u8> {
    [e::b(b"ML-DSA-87"), e::b(public)].concat()
}

fn typed(public: &[u8]) -> Vec<u8> {
    e::b(&typed_inner(public))
}

fn nested_recovery() -> Vec<u8> {
    [
        e::u(1),
        e::u(0),
        e::u(0),
        e::list(&[]),
        e::b(b""),
        e::b(b""),
    ]
    .concat()
}

fn nested_roster() -> Vec<u8> {
    [
        e::d(0x44),
        e::b(b"publication-origin"),
        e::u(0),
        e::u(0),
        e::u(1),
        e::list(&[]),
    ]
    .concat()
}

fn genesis_event() -> Vec<u8> {
    [
        authority_event::TAG.to_vec(),
        e::u(0),
        e::d(0xd0),
        e::u(0),
        e::b(b""),
        e::d(0x10),
        e::d(0x1d),
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(SHA384),
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"ML-DSA-87"),
        e::b(&[0x77; 48]),
        e::k(0x99),
        e::b(b"test-region"),
        e::b(&nested_recovery()),
        e::b(b"initial-policy"),
        e::list(&[]),
        e::b(b"publication-origin"),
        e::k(0x77),
        e::u(2),
        e::list(&[]),
        e::u(100),
        e::d(0xac),
        e::k(0x99),
        typed(&[0x99; 48]),
        e::u(0),
        e::b(&nested_roster()),
        e::u(1),
    ]
    .concat()
}

fn enroll_subject(
    account_seed: u8,
    lineage_seed: u8,
    key_seed: u8,
    purposes: u64,
    principal: u64,
    not_after_ms: u64,
) -> Vec<u8> {
    [
        identity_v2::TAG.to_vec(),
        e::sh_strict(key_seed),
        e::d(0xd0),
        e::d(0x1d),
        e::d(account_seed),
        e::d(lineage_seed),
        e::u(0),
        e::u(1),
        e::u(2),
        e::u(0),
        e::k(key_seed),
        typed(&key(key_seed)),
        e::u(principal),
        e::u(purposes),
        e::u(not_after_ms),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat()
}

fn projection_prefix(event_type: u64, seq: u64, prev: &[u8]) -> Vec<u8> {
    [
        authority_event::TAG.to_vec(),
        e::u(event_type),
        e::d(0xd0),
        e::u(seq),
        e::b(prev),
    ]
    .concat()
}

pub(crate) fn identity_event(
    seq: u64,
    prev: &[u8],
    subject: &[u8],
    leaf: &[u8],
    identity_size: u64,
    identity_root: &[u8],
) -> Vec<u8> {
    [
        projection_prefix(1, seq, prev),
        e::d(0x10),
        e::d(0x01),
        e::k(0x0a),
        e::b(&h(subject)),
        e::d(0),
        e::b(&[0u8; 48]),
        e::b(&[0u8; 48]),
        e::u(identity_size),
        e::b(&h(leaf)),
        e::u(identity_size),
        e::b(identity_root),
        e::b(&h(b"policy")),
        e::b(&h(b"decision")),
        e::b(&h(b"evidence")),
        e::b(&h(b"objects")),
        e::k(0x77),
        e::u(100),
    ]
    .concat()
}

pub(crate) fn header_digest(payload: &[u8]) -> Vec<u8> {
    h(&payload[..113])
}

pub(crate) struct RosterFixture {
    pub(crate) events: Vec<Vec<u8>>,
    pub(crate) subjects: Vec<Vec<u8>>,
    pub(crate) leaves: Vec<Vec<u8>>,
}

pub(crate) fn roster_fixture() -> RosterFixture {
    roster_fixture_with_voter1_expiry(9_000)
}

pub(crate) fn roster_fixture_with_voter1_expiry(not_after_ms: u64) -> RosterFixture {
    let specs = [
        (
            PROPOSER,
            0x11,
            PROPOSER,
            PURPOSE_LAND | PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
            identity_v2::PRINCIPAL_HUMAN,
        ),
        (
            VOTER1,
            0x21,
            VOTER1,
            PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
            identity_v2::PRINCIPAL_HUMAN,
        ),
        (
            VOTER2,
            0x22,
            VOTER2,
            PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
            identity_v2::PRINCIPAL_HUMAN,
        ),
        (
            SERVICE,
            0x31,
            SERVICE,
            PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
            PRINCIPAL_SERVICE,
        ),
    ];
    let genesis = genesis_event();
    let mut events = vec![genesis.clone()];
    let mut subjects = Vec::new();
    let mut leaves = Vec::new();
    let mut leaf_data: Vec<Vec<u8>> = Vec::new();
    let mut identity_root = h(b"");
    let mut previous = header_digest(&genesis);
    for (offset, (account_seed, lineage_seed, key_seed, purposes, principal)) in
        specs.iter().enumerate()
    {
        let subject = enroll_subject(
            *account_seed,
            *lineage_seed,
            *key_seed,
            *purposes,
            *principal,
            if *account_seed == VOTER1 {
                not_after_ms
            } else {
                9_000
            },
        );
        let leaf = vec![*key_seed; 13];
        let seq = u64::try_from(offset).expect("small") + 1;
        let event = identity_event(
            seq,
            &previous,
            &subject,
            &leaf,
            u64::try_from(offset).expect("small"),
            &identity_root,
        );
        previous = header_digest(&event);
        events.push(event);
        leaf_data.push(leaf.clone());
        let refs: Vec<&[u8]> = leaf_data.iter().map(Vec::as_slice).collect();
        identity_root = merkle(&refs);
        subjects.push(subject);
        leaves.push(leaf);
    }
    RosterFixture {
        events,
        subjects,
        leaves,
    }
}

pub(crate) fn prestate() -> Prestate {
    replay_fixture(&roster_fixture())
}

pub(crate) fn replay_fixture(fixture: &RosterFixture) -> Prestate {
    let inputs: Vec<JournalEventInput<'_>> = fixture
        .events
        .iter()
        .enumerate()
        .map(|(index, payload)| {
            let identity_delta = if index == 0 {
                None
            } else {
                Some(IdentityDelta {
                    leaf: Some(&fixture.leaves[index - 1]),
                    subject: Some(&fixture.subjects[index - 1]),
                    approval_pin: None,
                    recovery_authorization: None,
                })
            };
            JournalEventInput {
                payload,
                identity_delta,
                action: None,
            }
        })
        .collect();
    let enabled = ProfileSet::all();
    let config = ReplayConfig {
        domain: AuthorityDomainId::from_array(DOMAIN),
        journal_log: JLOG,
        identity_log: ILOG,
        enabled: &enabled,
        genesis_rootdigest: None,
    };
    let cut = u64::try_from(fixture.events.len()).expect("small");
    replay_prefix(&config, &inputs, cut, &digest, &key_id).expect("valid replay")
}

pub(crate) fn voter(seed: u8) -> Voter {
    Voter {
        account: account(seed),
        typed_pk: typed_inner(&vec![seed; 2592]),
        role: 1,
    }
}
