#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use crate::authority_event;
use crate::hard_authorization::{PURPOSE_HOLD_BIT, PURPOSE_POLICY_BIT, PURPOSE_REVIEW_BIT};
use crate::identity_replay::{
    replay_prefix, IdentityDelta, JournalEventInput, Prestate, ReplayConfig, PURPOSE_LAND,
};
use crate::identity_v2::{self, PRINCIPAL_SERVICE};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::AuthorityDomainId;
use pqvcs_wire::policy::Voter;
#[allow(dead_code)]
mod e {
    use pqvcs_wire::wire::{ALG_STRICT, PROFILE_STRICT_ID};

    pub fn u(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }
    pub fn b(x: &[u8]) -> Vec<u8> {
        let len = u32::try_from(x.len()).unwrap_or(u32::MAX);
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(x);
        out
    }
    pub fn d(fill: u8) -> Vec<u8> {
        b(&[fill; 16])
    }
    pub fn k(fill: u8) -> Vec<u8> {
        b(&[fill; 48])
    }
    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        let len = u32::try_from(items.len()).unwrap_or(u32::MAX);
        let mut out = len.to_be_bytes().to_vec();
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
    pub fn sh_strict(fill: u8) -> Vec<u8> {
        let mut out = b(PROFILE_STRICT_ID);
        out.extend(b(ALG_STRICT));
        out.extend(list(&[k(fill)]));
        out
    }
}

pub const DOMAIN: [u8; 16] = [0xd0; 16];
pub const JLOG: [u8; 16] = [0x10; 16];
const ILOG: [u8; 16] = [0x1d; 16];
pub const REPO: [u8; 16] = [0x20; 16];
const SHA384: &[u8] = b"sha384";
pub const PROPOSER: u8 = 0xac;
pub const VOTER1: u8 = 0xb1;
pub const VOTER2: u8 = 0xb2;
pub const SERVICE: u8 = 0x51;

pub fn account(seed: u8) -> [u8; 16] {
    [seed; 16]
}

pub fn key(seed: u8) -> [u8; 48] {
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

pub fn key_id(_algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
    if public.len() < 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&public[..48]);
    Some(out)
}

pub fn merkle(leaves: &[&[u8]]) -> Vec<u8> {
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

pub fn typed_inner(public: &[u8]) -> Vec<u8> {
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

pub fn identity_event(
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

pub fn header_digest(payload: &[u8]) -> Vec<u8> {
    h(&payload[..113])
}

#[derive(Debug)]
pub struct RosterFixture {
    pub events: Vec<Vec<u8>>,
    pub subjects: Vec<Vec<u8>>,
    pub leaves: Vec<Vec<u8>>,
}

pub fn roster_fixture() -> RosterFixture {
    roster_fixture_with_voter1_expiry(9_000)
}

pub fn roster_fixture_with_voter1_expiry(not_after_ms: u64) -> RosterFixture {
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

pub fn prestate() -> Prestate {
    replay_fixture(&roster_fixture())
}

pub fn replay_fixture(fixture: &RosterFixture) -> Prestate {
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

pub fn voter(seed: u8) -> Voter {
    Voter {
        account: account(seed),
        typed_pk: typed_inner(&vec![seed; 2592]),
        role: 1,
    }
}

pub fn grant(seed: u8, pattern: &[u8], effect: u64) -> pqvcs_wire::policy::Rule {
    pqvcs_wire::policy::Rule::Grant {
        purpose: crate::identity_replay::PURPOSE_LAND,
        account: account(seed),
        pattern: pattern.to_vec(),
        effect,
    }
}

pub fn merge(pattern: &[u8], mode: u64) -> pqvcs_wire::policy::Rule {
    pqvcs_wire::policy::Rule::Merge {
        pattern: pattern.to_vec(),
        mode,
    }
}

pub fn hold(trigger: u64, pattern: &[u8], parameter: u64) -> pqvcs_wire::policy::Rule {
    pqvcs_wire::policy::Rule::Hold {
        trigger,
        pattern: pattern.to_vec(),
        parameter,
        threshold: 1,
        eligible: vec![account(VOTER1)],
        assurance: 1,
        ttl_ms: 500,
        review_required: false,
    }
}

pub fn policy_with_rules(
    epoch: u64,
    rules: Vec<pqvcs_wire::policy::Rule>,
) -> pqvcs_wire::policy::Policy {
    pqvcs_wire::policy::Policy {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch,
        previous: vec![0x77; 48],
        proposer_account: account(PROPOSER),
        proposer_key: key(PROPOSER),
        update_threshold: 2,
        voters: vec![voter(VOTER1), voter(VOTER2)],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1_000,
        rules,
    }
}

pub fn scope(epoch: u64) -> crate::hard_authorization::PolicyScope {
    crate::hard_authorization::PolicyScope {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch,
    }
}

pub fn window() -> crate::hard_authorization::AcceptanceWindow {
    crate::hard_authorization::AcceptanceWindow {
        lower_ms: 10,
        upper_ms: 20,
    }
}

pub fn entry(path: &[u8]) -> crate::hard_authorization::TreeDeltaEntry {
    crate::hard_authorization::TreeDeltaEntry {
        path: path.to_vec(),
        before_kind: crate::hard_authorization::TreeObjectKind::Blob,
        after_kind: crate::hard_authorization::TreeObjectKind::Blob,
        change: crate::hard_authorization::DeltaChange::Modify,
        rename_source: None,
        rewrite: false,
        tier_a_secret: false,
        required_evidence_missing: false,
    }
}

pub fn delete_entry(path: &[u8]) -> crate::hard_authorization::TreeDeltaEntry {
    let mut entry = entry(path);
    entry.before_kind = crate::hard_authorization::TreeObjectKind::Blob;
    entry.after_kind = crate::hard_authorization::TreeObjectKind::Absent;
    entry.change = crate::hard_authorization::DeltaChange::Delete;
    entry
}

pub fn delta(
    entries: Vec<crate::hard_authorization::TreeDeltaEntry>,
) -> crate::hard_authorization::TreeDelta {
    crate::hard_authorization::TreeDelta { entries }
}

pub fn land_input<'a>(
    prestate: &'a crate::identity_replay::Prestate,
    policy: &'a pqvcs_wire::policy::Policy,
    delta: &'a crate::hard_authorization::TreeDelta,
) -> crate::hard_authorization::LandAuthorizationInput<'a> {
    crate::hard_authorization::LandAuthorizationInput {
        prestate,
        policy,
        scope: scope(policy.epoch),
        actor_account: account(PROPOSER),
        actor_key: key(PROPOSER),
        window: window(),
        delta,
    }
}
