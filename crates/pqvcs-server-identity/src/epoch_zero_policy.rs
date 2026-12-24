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
