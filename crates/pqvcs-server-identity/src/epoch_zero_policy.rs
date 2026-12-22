//! Epoch-zero policy (task 1.61): the genesis governance template.
//!
//! The template is an ordinary `policy/v1` payload (task 1.27) at epoch 0 with
//! an empty repo scope and an empty `prev`. This module adds the checks that
//! only apply to the genesis template, from design.md "Bootstrap package":
//!
//! * the RegionTag (`[a-z0-9-]{2,32}`) and `closedAtMs` that genesis carries,
//! * `initialOwner == proposerAccount`,
//! * a governance roster disjoint from the proposer key and from every other
//!   voter by whole key and by component (ML-DSA part, ECDSA part),
//! * a satisfiable threshold: personal is one offline-recovery voter with
//!   threshold 1; managed is threshold 2 or more over distinct governance
//!   accounts other than the proposer.
//!
//! No new wire bytes: the template bytes are exactly `Policy::encode`.
//!
//! Assumptions where the design is silent: a personal recovery voter carries a
//! recovery account `D` that differs from the owner (1.27 refuses a voter equal
//! to the proposer account); a composite key is `ML-DSA-87 (2592) || P-384
//! (97)` public bytes, so components are those two slices.
use std::collections::BTreeSet;

use pqvcs_server_foundation::rec_codec::{Reader, RecordError, RecordErrorKind};
use pqvcs_server_foundation::wire::ALG_STRICT;
use pqvcs_wire::policy::{region_ok, Policy};

const MLDSA_PUBLIC_LEN: usize = 2592;

/// Genesis mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// One owner, one independent offline recovery voter.
    Personal,
    /// Recovery admins vote; the proposer is excluded.
    Managed,
}

impl Mode {
    /// Wire value in the recovery bytes: 1 personal, 2 managed.
    pub const fn code(self) -> u64 {
        match self {
            Self::Personal => 1,
            Self::Managed => 2,
        }
    }
}

/// A checked epoch-zero template with the genesis fields it is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochZeroPolicy {
    /// The `policy/v1` template.
    pub policy: Policy,
    /// Genesis mode.
    pub mode: Mode,
    /// RegionTag, immutable after genesis.
    pub region: Vec<u8>,
    /// `closedAtMs`, operator/root claimed only.
    pub closed_at_ms: u64,
    /// `initialOwner`; equals the proposer account.
    pub owner: [u8; 16],
    /// `proposerTypedPK`, the typed key whose Key_ID is `policy.proposer_key`.
    pub proposer_typed_pk: Vec<u8>,
}

fn at_least(kind: RecordErrorKind, offset: usize) -> RecordError {
    RecordError::new(kind, offset)
}

/// Public-key components of a typed key: one for strict, two for composite.
#[doc(hidden)]
pub fn components(typed_pk: &[u8], at: usize) -> Result<Vec<Vec<u8>>, RecordError> {
    let bad = || at_least(RecordErrorKind::InvalidValue, at);
    let mut r = Reader::new(typed_pk);
    let alg = r.b().map_err(|_| bad())?;
    let public = r.b().map_err(|_| bad())?;
    r.finish().map_err(|_| bad())?;
    if alg.bytes == ALG_STRICT {
        return Ok(vec![public.bytes.to_vec()]);
    }
    let (pq, trad) = public
        .bytes
        .split_at_checked(MLDSA_PUBLIC_LEN)
        .ok_or_else(bad)?;
    Ok(vec![pq.to_vec(), trad.to_vec()])
}

impl EpochZeroPolicy {
    /// Checks the template against the genesis fields. Never partial: the
    /// first violated rule is returned with the offset of its decisive byte
    /// in the canonical policy payload.
    pub fn check(&self) -> Result<(), RecordError> {
        let p = &self.policy;
        let (_, layout) = p.build()?;
        let invalid = |at| at_least(RecordErrorKind::InvalidValue, at);
        if p.epoch != 0 {
            return Err(invalid(layout.epoch_last));
        }
        if p.repo.is_some() {
            return Err(invalid(layout.repo));
        }
        if !p.previous.is_empty() {
            return Err(invalid(layout.previous));
        }
        if !region_ok(&self.region) || self.closed_at_ms == 0 {
            return Err(invalid(0));
        }
        // The anchor interval [closedAtMs, closedAtMs + lifetime] must not overflow.
        if self
            .closed_at_ms
            .checked_add(p.request_lifetime_ms)
            .is_none()
        {
            return Err(invalid(0));
        }
        let account_content = layout.proposer_account.saturating_add(4);
        if self.owner != p.proposer_account {
            return Err(at_least(RecordErrorKind::ScopeMismatch, account_content));
        }

        let proposer = components(&self.proposer_typed_pk, account_content)?;
        let mut seen: BTreeSet<Vec<u8>> = proposer.into_iter().collect();
        let mut accounts: BTreeSet<[u8; 16]> = BTreeSet::new();
        for (voter, at) in p.voters.iter().zip(&layout.voters) {
            let content = at.saturating_add(4);
            for part in components(&voter.typed_pk, content)? {
                if !seen.insert(part) {
                    return Err(invalid(content));
                }
            }
            accounts.insert(voter.account);
        }

        let distinct = u64::try_from(accounts.len()).unwrap_or(u64::MAX);
        let threshold_at = layout.threshold.saturating_add(7);
        let (want_role, min_threshold, exact_voters) = match self.mode {
            Mode::Personal => (2, 1, Some(1usize)),
            Mode::Managed => (1, 2, None),
        };
        if p.update_threshold < min_threshold || p.update_threshold > distinct {
            return Err(invalid(threshold_at));
        }
        if self.mode == Mode::Personal && p.update_threshold != 1 {
            return Err(invalid(threshold_at));
        }
        if exact_voters.is_some_and(|n| p.voters.len() != n) {
            return Err(invalid(threshold_at));
        }
        for (voter, at) in p.voters.iter().zip(&layout.voters) {
            if voter.role != want_role {
                return Err(invalid(at.saturating_add(4)));
            }
        }
        Ok(())
    }

    /// Checks and returns the canonical template bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        self.policy.encode()
    }

    /// Decodes `bytes` as `policy/v1` and checks it against the genesis fields.
    pub fn decode(
        bytes: &[u8],
        mode: Mode,
        region: &[u8],
        closed_at_ms: u64,
        proposer_typed_pk: &[u8],
    ) -> Result<Self, RecordError> {
        let policy = Policy::decode(bytes)?;
        let checked = Self {
            owner: policy.proposer_account,
            policy,
            mode,
            region: region.to_vec(),
            closed_at_ms,
            proposer_typed_pk: proposer_typed_pk.to_vec(),
        };
        checked.check()?;
        Ok(checked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
