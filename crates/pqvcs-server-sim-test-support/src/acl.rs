//! Shared concealment-ACL and object-transfer policy fixtures for `pqvcs-server-sim` tests.

use pqvcs_server_concealment::concealment_acl::ConcealedScope;
use pqvcs_server_identity::identity_replay::{ReplayedKey, PURPOSE_LAND};
use pqvcs_server_identity::identity_v2::PRINCIPAL_HUMAN;
use pqvcs_wire::policy::{Policy, Rule, Voter};

pub fn typed_pk(seed: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(9u32).to_be_bytes());
    out.extend_from_slice(b"ML-DSA-87");
    out.extend_from_slice(&(2_592u32).to_be_bytes());
    out.extend_from_slice(&vec![seed; 2_592]);
    out
}

pub fn voter(seed: u8) -> Voter {
    Voter {
        account: [seed; 16],
        typed_pk: typed_pk(seed),
        role: 1,
    }
}

pub fn grant(account: [u8; 16], pattern: &[u8], effect: u64) -> Rule {
    Rule::Grant {
        purpose: PURPOSE_LAND,
        account,
        pattern: pattern.to_vec(),
        effect,
    }
}

pub fn policy_with(domain: [u8; 16], repo: [u8; 16], rules: Vec<Rule>) -> Policy {
    Policy {
        domain,
        repo: Some(repo),
        epoch: 7,
        previous: vec![0x77; 48],
        proposer_account: [0x10; 16],
        proposer_key: [0x10; 48],
        update_threshold: 2,
        voters: vec![voter(0x21), voter(0x22)],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1_000,
        rules,
    }
}

pub fn scope(
    domain: [u8; 16],
    journal: [u8; 16],
    repo: [u8; 16],
    target_log: [u8; 16],
) -> ConcealedScope {
    ConcealedScope {
        domain,
        journal,
        repo: Some(repo),
        target_log,
        policy_epoch: 7,
    }
}

pub fn facts(account: [u8; 16], key: [u8; 48]) -> ReplayedKey {
    ReplayedKey {
        account,
        key,
        generation: 1,
        principal_kind: PRINCIPAL_HUMAN,
        purposes: PURPOSE_LAND,
        not_after_ms: 9_000,
        active: true,
    }
}
