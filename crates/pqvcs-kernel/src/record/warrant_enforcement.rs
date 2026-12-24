//! Pure M5 Agent Change Warrant enforcement (requirements R19 and R20).
//!
//! This module has no clock, storage, or process-global state. Callers supply
//! the authoritative evaluation time and, when retrying, the prior durable
//! use record.

use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{Profile, PublicKey, Signature};
use crate::encoding::Decoder;
use crate::error::{DelegationError, KernelError, SigError};
use crate::hash::{HashAlgorithm, ObjectId};
use crate::identity::{delegation_covers, verify_decoded_delegation, VerifiedDelegation};
use crate::record::{
    ActionRecord, ActionType, AgentChangeWarrant, DelegationRecord, Signable, SignedHeader,
    SignedRecord,
};

/// The immutable bindings recorded by the owner after consuming a warrant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedWarrantUse {
    /// Repository that consumed the warrant.
    pub repository: Vec<u8>,
    /// Warrant identifier.
    pub warrant_id: Vec<u8>,
    /// Nonce consumed by this warrant.
    pub nonce: Vec<u8>,
    /// Exact proposal/result digest.
    pub proposal: ObjectId,
    /// Target branch or log.
    pub branch_or_target: Vec<u8>,
    /// Policy digest and epoch.
    pub policy_digest: ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Previous authoritative revision.
    pub previous_revision: ObjectId,
    /// Previous authoritative tree.
    pub previous_tree: ObjectId,
    /// Exact canonical path set.
    pub paths: Vec<Vec<u8>>,
    /// Exact signed warrant payload bytes.
    pub warrant_payload: Vec<u8>,
    /// Exact signed agent action payload bytes.
    pub action_payload: Vec<u8>,
    /// Opaque original durable receipt returned for an exact retry.
    pub receipt: Vec<u8>,
}

/// Existing durable one-use state, if this warrant has already been accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WarrantUseState {
    /// Previously accepted use, if any.
    pub accepted: Option<AcceptedWarrantUse>,
}

/// Bindings supplied by the caller for one prepared change.
#[derive(Debug)]
pub struct WarrantContext<'a> {
    /// Configured signature profile.
    pub profile: Profile,
    /// Delegator device public key.
    pub device_key: &'a PublicKey,
    /// Agent public key from the verified run/delegation.
    pub agent_key: &'a PublicKey,
    /// Signed delegation named by the action.
    pub delegation: &'a SignedRecord<DelegationRecord>,
    /// Agent-signed action that carries the warrant object ID in intent.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Current repository ID.
    pub repository: &'a [u8],
    /// Repository's configured object hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Current target branch or log.
    pub branch_or_target: &'a [u8],
    /// Current previous authoritative revision.
    pub previous_revision: &'a ObjectId,
    /// Current previous authoritative tree.
    pub previous_tree: &'a ObjectId,
    /// Prepared proposal/result digest.
    pub proposal: &'a ObjectId,
    /// Evaluated policy digest.
    pub policy_digest: &'a ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Authoritative evaluation time in milliseconds since Unix epoch.
    pub evaluation_time: u64,
    /// Existing durable one-use index entry.
    pub use_state: &'a WarrantUseState,
}

/// Bindings supplied by the caller for one prepared change using a
/// pre-verified [`VerifiedDelegation`].
#[derive(Debug)]
pub struct VerifiedWarrantContext<'a> {
    /// Configured signature profile.
    pub profile: Profile,
    /// Delegator device public key.
    pub device_key: &'a PublicKey,
    /// Agent public key from the verified run/delegation.
    pub agent_key: &'a PublicKey,
    /// Pre-verified delegation named by the action.
    pub delegation: &'a VerifiedDelegation,
    /// Agent-signed action that carries the warrant object ID in intent.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Current repository ID.
    pub repository: &'a [u8],
    /// Repository's configured object hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Current target branch or log.
    pub branch_or_target: &'a [u8],
    /// Current previous authoritative revision.
    pub previous_revision: &'a ObjectId,
    /// Current previous authoritative tree.
    pub previous_tree: &'a ObjectId,
    /// Prepared proposal/result digest.
    pub proposal: &'a ObjectId,
    /// Evaluated policy digest.
    pub policy_digest: &'a ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Authoritative evaluation time in milliseconds since Unix epoch.
    pub evaluation_time: u64,
    /// Existing durable one-use index entry.
    pub use_state: &'a WarrantUseState,
}

/// Stable semantic refusals from pure warrant enforcement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WarrantEnforcementError {
    /// Invalid device signature or profile.
    #[error("warrant device signature verification failed: {0}")]
    DeviceSignature(String),
    /// Invalid agent action signature or profile.
    #[error("agent action signature verification failed: {0}")]
    ActionSignature(String),
    /// Warrant belongs to another repository.
    #[error("warrant repository mismatch")]
    RepositoryMismatch,
    /// Warrant names another target.
    #[error("warrant branch or target mismatch")]
    BranchMismatch,
    /// Warrant does not name the signed action's run.
    #[error("warrant run mismatch")]
    RunMismatch,
    /// Warrant and action do not name the same delegation.
    #[error("warrant delegation mismatch")]
    DelegationMismatch,
    /// Warrant, delegation, action, or supplied key identities differ.
    #[error("warrant key binding mismatch")]
    KeyMismatch,
    /// M5 accepts Land warrants only.
    #[error("warrant action is not Land")]
    ActionMismatch,
    /// The first byte-wise proposed path missing from warrant scope.
    #[error("proposed path is outside warrant scope: {path:?}")]
    Scope {
        /// First uncovered path in byte-wise order.
        path: Vec<u8>,
    },
    /// Warrant contains extra paths beyond the exact proposal.
    #[error("warrant path set differs from the proposal")]
    PathSetMismatch,
    /// Previous authoritative state differs.
    #[error("warrant previous state mismatch")]
    PreviousMismatch,
    /// Policy digest or epoch differs.
    #[error("warrant policy mismatch")]
    PolicyMismatch,
    /// Proposal/result digest differs.
    #[error("warrant result mismatch")]
    ResultMismatch,
    /// The one-use key is not bound to this repository, warrant, and proposal.
    #[error("warrant one-use key mismatch")]
    UseKeyMismatch,
    /// Warrant or one-use window is invalid.
    #[error("warrant validity window is invalid")]
    WindowInvalid,
    /// Evaluation time precedes not-before.
    #[error("warrant is not yet valid")]
    NotYetValid,
    /// Evaluation time exceeds expiry.
    #[error("warrant has expired")]
    Expired,
    /// Delegation rejects the action or time.
    #[error("delegation rejected the action: {0}")]
    DelegationRejected(DelegationError),
    /// Warrant was consumed by a different payload.
    #[error("warrant was already used for a different payload")]
    AlreadyUsed,
}

/// Successful pure decision. Exact retries carry the original durable receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarrantEnforcementResult {
    /// All bindings pass and the caller may proceed to integration/acceptance.
    Admitted,
    /// All bindings pass and the existing exact-retry receipt is returned.
    ExactRetry {
        /// Original durable receipt.
        receipt: Vec<u8>,
    },
}

#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::record::{
        sign_warrant, warrant_object_id, ActionScope, Base, DelegationScope, SignedRecord,
    };

    struct Fixture {
        device: KeyPair,
        agent: KeyPair,
        delegation: SignedRecord<DelegationRecord>,
        warrant: SignedRecord<AgentChangeWarrant>,
        action: SignedRecord<ActionRecord>,
        repository: Vec<u8>,
        previous_revision: ObjectId,
        previous_tree: ObjectId,
        proposal: ObjectId,
        policy: ObjectId,
    }

    impl Fixture {
        fn new(path: &[u8]) -> Self {
            let profile = Profile::Strict;
            let device = KeyPair::generate(profile).unwrap();
            let agent = KeyPair::generate(profile).unwrap();
            let repository = HashAlgorithm::Sha384.digest(&device.public().encode())[..16].to_vec();
            let previous_revision =
                ObjectId::of_encoded(HashAlgorithm::Sha384, &device.public().encode());
            let previous_tree =
                ObjectId::of_encoded(HashAlgorithm::Sha384, &agent.public().encode());
            let proposal_bytes = [device.public().encode(), agent.public().encode()].concat();
            let proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, &proposal_bytes);
            let policy = ObjectId::of_encoded(HashAlgorithm::Sha384, &repository);
            let run = HashAlgorithm::Sha384.digest(&agent.public().encode());
            let workload = HashAlgorithm::Sha384.digest(&device.public().encode());
            let delegated = DelegationRecord {
                delegator: device.key_id(),
                agent_public_key: agent.public().clone(),
                workload: workload.clone(),
                agent_run: run[..24].to_vec(),
                scopes: vec![DelegationScope {
                    repository: repository.clone(),
                    patterns: vec![b"src/**".to_vec()],
                    actions: vec![ActionType::Land],
                }],
                not_before: 100,
                expiry: 500,
            };
            let delegation = SignedRecord::sign(&delegated, &device, profile).unwrap();
            let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
            let nonce = HashAlgorithm::Sha384
                .digest(&[device.public().encode(), agent.public().encode()].concat());
            let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
            let use_key = crate::record::compute_use_key(
                HashAlgorithm::Sha384,
                &repository,
                &warrant_id,
                &proposal,
            )
            .unwrap();
            let record = AgentChangeWarrant {
                warrant_id: warrant_id.clone(),
                nonce,
                repository: repository.clone(),
                branch_or_target: b"refs/heads/main".to_vec(),
                run: delegated.agent_run,
                delegation: delegation_id.clone(),
                agent_key: agent.key_id(),
                delegator_key: device.key_id(),
                action: ActionType::Land,
                paths: vec![path.to_vec()],
                previous_revision: previous_revision.clone(),
                previous_tree: previous_tree.clone(),
                proposal: proposal.clone(),
                policy_digest: policy.clone(),
                policy_epoch: 7,
                not_before: 100,
                expiry: 200,
                maximum_one_use_window: 100,
                use_key,
            };
            let warrant = sign_warrant(&record, &device, profile).unwrap();
            let action_record = ActionRecord {
                action_type: ActionType::Land,
                actor: agent.key_id(),
                device: workload,
                delegation: Some(delegation_id),
                agent_run: Some(record.run.clone()),
                scope: ActionScope {
                    repository: repository.clone(),
                    paths: vec![path.to_vec()],
                },
                base: Some(Base {
                    index: 0,
                    entry_id: previous_revision.digest().to_vec(),
                }),
                inputs: vec![],
                outputs: vec![],
                intent: Some(warrant_object_id(&warrant, HashAlgorithm::Sha384)),
                client_time: 150,
            };
            let action = SignedRecord::sign(&action_record, &agent, profile).unwrap();
            Self {
                device,
                agent,
                delegation,
                warrant,
                action,
                repository,
                previous_revision,
                previous_tree,
                proposal,
                policy,
            }
        }

        fn context<'a>(
            &'a self,
            state: &'a WarrantUseState,
            proposal: &'a ObjectId,
        ) -> WarrantContext<'a> {
            WarrantContext {
                profile: Profile::Strict,
                device_key: self.device.public(),
                agent_key: self.agent.public(),
                delegation: &self.delegation,
                action: &self.action,
                repository: &self.repository,
                hash_algorithm: HashAlgorithm::Sha384,
                branch_or_target: b"refs/heads/main",
                previous_revision: &self.previous_revision,
                previous_tree: &self.previous_tree,
                proposal,
                policy_digest: &self.policy,
                policy_epoch: 7,
                evaluation_time: 150,
                use_state: state,
            }
        }
    }

    #[test]
    fn agent_change_warrant_enforcement_admits_exact_retry_and_rejects_changed_payload() {
        let fixture = Fixture::new(b"src/change.rs");
        let state = WarrantUseState::default();
        let context = fixture.context(&state, &fixture.proposal);
        assert_eq!(
            enforce_warrant(&fixture.warrant, &context),
            Ok(WarrantEnforcementResult::Admitted)
        );

        let record = fixture.warrant.decode_record().unwrap();
        let accepted = AcceptedWarrantUse {
            repository: record.repository,
            warrant_id: record.warrant_id,
            nonce: record.nonce,
            proposal: record.proposal,
            branch_or_target: record.branch_or_target,
            policy_digest: record.policy_digest,
            policy_epoch: record.policy_epoch,
            previous_revision: record.previous_revision,
            previous_tree: record.previous_tree,
            paths: record.paths,
            warrant_payload: fixture.warrant.payload.clone(),
            action_payload: fixture.action.payload.clone(),
            receipt: b"durable-receipt-from-owner".to_vec(),
        };
        let used = WarrantUseState {
            accepted: Some(accepted),
        };
        assert_eq!(
            enforce_warrant(&fixture.warrant, &fixture.context(&used, &fixture.proposal)),
            Ok(WarrantEnforcementResult::ExactRetry {
                receipt: b"durable-receipt-from-owner".to_vec()
            })
        );
        let changed = ObjectId::of_encoded(HashAlgorithm::Sha384, b"different proposed result");
        assert_eq!(
            enforce_warrant(&fixture.warrant, &fixture.context(&used, &changed)),
            Err(WarrantEnforcementError::AlreadyUsed)
        );
    }

    #[test]
    fn agent_change_warrant_enforcement_reports_the_first_uncovered_path() {
        let fixture = Fixture::new(b"src/change.rs");
        let state = WarrantUseState::default();
        let action_record = ActionRecord {
            scope: ActionScope {
                repository: fixture.repository.clone(),
                paths: vec![b"src/change.rs".to_vec(), b"src/uncovered.rs".to_vec()],
            },
            ..fixture.action.decode_record().unwrap()
        };
        let action = SignedRecord::sign(&action_record, &fixture.agent, Profile::Strict).unwrap();
        let context = WarrantContext {
            action: &action,
            ..fixture.context(&state, &fixture.proposal)
        };
        assert_eq!(
            enforce_warrant(&fixture.warrant, &context),
            Err(WarrantEnforcementError::Scope {
                path: b"src/uncovered.rs".to_vec()
            })
        );
    }

    impl Fixture {
        fn with_paths(warrant_paths: Vec<Vec<u8>>, action_paths: Vec<Vec<u8>>) -> Self {
            let base = Self::new(b"src/change.rs");
            let mut record = base.warrant.decode_record().unwrap();
            record.paths = warrant_paths;
            let warrant = sign_warrant(&record, &base.device, Profile::Strict).unwrap();
            let mut action_record = base.action.decode_record().unwrap();
            action_record.scope.paths = action_paths;
            action_record.intent = Some(warrant_object_id(&warrant, HashAlgorithm::Sha384));
            let action = SignedRecord::sign(&action_record, &base.agent, Profile::Strict).unwrap();
            Self {
                warrant,
                action,
                ..base
            }
        }
    }

    #[test]
    fn agent_change_warrant_enforcement_refusal_precedence_and_unsorted_paths() {
        let state = WarrantUseState::default();

        // Missing path takes precedence over extra warrant paths.
        let missing_and_extra = Fixture::with_paths(
            vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
            vec![b"src/b.rs".to_vec(), b"src/c.rs".to_vec()],
        );
        assert_eq!(
            enforce_warrant(
                &missing_and_extra.warrant,
                &missing_and_extra.context(&state, &missing_and_extra.proposal),
            ),
            Err(WarrantEnforcementError::Scope {
                path: b"src/c.rs".to_vec()
            })
        );

        // Extra warrant paths when all proposed paths are covered -> PathSetMismatch.
        let extra_only = Fixture::with_paths(
            vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
            vec![b"src/a.rs".to_vec()],
        );
        assert_eq!(
            enforce_warrant(
                &extra_only.warrant,
                &extra_only.context(&state, &extra_only.proposal),
            ),
            Err(WarrantEnforcementError::PathSetMismatch)
        );

        // Unsorted proposed paths -> PathSetMismatch.
        let unsorted = Fixture::with_paths(
            vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
            vec![b"src/b.rs".to_vec(), b"src/a.rs".to_vec()],
        );
        assert_eq!(
            enforce_warrant(
                &unsorted.warrant,
                &unsorted.context(&state, &unsorted.proposal),
            ),
            Err(WarrantEnforcementError::PathSetMismatch)
        );

        // Duplicate proposed paths -> PathSetMismatch.
        let duplicate = Fixture::with_paths(
            vec![b"src/a.rs".to_vec()],
            vec![b"src/a.rs".to_vec(), b"src/a.rs".to_vec()],
        );
        assert_eq!(
            enforce_warrant(
                &duplicate.warrant,
                &duplicate.context(&state, &duplicate.proposal),
            ),
            Err(WarrantEnforcementError::PathSetMismatch)
        );
    }

    #[test]
    fn agent_change_warrant_enforcement_linear_scaling_regression() {
        fn make_paths(n: usize) -> Vec<Vec<u8>> {
            (0..n)
                .map(|i| format!("src/module_{:04}/file_{:06}.rs", i / 100, i).into_bytes())
                .collect()
        }

        fn min_elapsed_ns(fixture: &Fixture, runs: usize) -> u128 {
            let state = WarrantUseState::default();
            let context = fixture.context(&state, &fixture.proposal);
            assert_eq!(
                enforce_warrant(&fixture.warrant, &context),
                Ok(WarrantEnforcementResult::Admitted)
            );
            (0..runs)
                .map(|_| {
                    let start = std::time::Instant::now();
                    assert_eq!(
                        enforce_warrant(&fixture.warrant, &context),
                        Ok(WarrantEnforcementResult::Admitted)
                    );
                    start.elapsed().as_nanos()
                })
                .min()
                .unwrap()
        }

        let small_paths = make_paths(500);
        let large_paths = make_paths(5_000);
        let small = Fixture::with_paths(small_paths.clone(), small_paths);
        let large = Fixture::with_paths(large_paths.clone(), large_paths);

        let small_ns = min_elapsed_ns(&small, 3).max(100_000);
        let large_ns = min_elapsed_ns(&large, 3);
        // 10x input growth: linear scales <= ~10x; quadratic scales ~100x.
        assert!(
            large_ns < small_ns.saturating_mul(35),
            "enforce_warrant scaling regression: 500 paths={small_ns}ns, 5000 paths={large_ns}ns (ratio={:.2}x)",
            large_ns as f64 / small_ns as f64
        );
    }

    struct ProfiledFixture {
        profile: Profile,
        device: KeyPair,
        agent: KeyPair,
        delegation: SignedRecord<DelegationRecord>,
        verified_delegation: VerifiedDelegation,
        warrant: SignedRecord<AgentChangeWarrant>,
        action: SignedRecord<ActionRecord>,
        repository: Vec<u8>,
        previous_revision: ObjectId,
        previous_tree: ObjectId,
        proposal: ObjectId,
        policy: ObjectId,
    }

    impl ProfiledFixture {
        fn new(profile: Profile, warrant_paths: Vec<Vec<u8>>, action_paths: Vec<Vec<u8>>) -> Self {
            let device = KeyPair::generate(profile).unwrap();
            let agent = KeyPair::generate(profile).unwrap();
            let repository = HashAlgorithm::Sha384.digest(&device.public().encode())[..16].to_vec();
            let previous_revision =
                ObjectId::of_encoded(HashAlgorithm::Sha384, &device.public().encode());
            let previous_tree =
                ObjectId::of_encoded(HashAlgorithm::Sha384, &agent.public().encode());
            let proposal_bytes = [device.public().encode(), agent.public().encode()].concat();
            let proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, &proposal_bytes);
            let policy = ObjectId::of_encoded(HashAlgorithm::Sha384, &repository);
            let run = HashAlgorithm::Sha384.digest(&agent.public().encode());
            let workload = HashAlgorithm::Sha384.digest(&device.public().encode());
            let delegated = DelegationRecord {
                delegator: device.key_id(),
                agent_public_key: agent.public().clone(),
                workload: workload.clone(),
                agent_run: run[..24].to_vec(),
                scopes: vec![DelegationScope {
                    repository: repository.clone(),
                    patterns: vec![b"src/**".to_vec()],
                    actions: vec![ActionType::Land],
                }],
                not_before: 100,
                expiry: 500,
            };
            let delegation = SignedRecord::sign(&delegated, &device, profile).unwrap();
            let verified_delegation =
                VerifiedDelegation::verify(&delegation, profile, device.public()).unwrap();
            let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
            let nonce = HashAlgorithm::Sha384
                .digest(&[device.public().encode(), agent.public().encode()].concat());
            let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
            let use_key = crate::record::compute_use_key(
                HashAlgorithm::Sha384,
                &repository,
                &warrant_id,
                &proposal,
            )
            .unwrap();
            let record = AgentChangeWarrant {
                warrant_id: warrant_id.clone(),
                nonce,
                repository: repository.clone(),
                branch_or_target: b"refs/heads/main".to_vec(),
                run: delegated.agent_run,
                delegation: delegation_id.clone(),
                agent_key: agent.key_id(),
                delegator_key: device.key_id(),
                action: ActionType::Land,
                paths: warrant_paths,
                previous_revision: previous_revision.clone(),
                previous_tree: previous_tree.clone(),
                proposal: proposal.clone(),
                policy_digest: policy.clone(),
                policy_epoch: 7,
                not_before: 100,
                expiry: 200,
                maximum_one_use_window: 100,
                use_key,
            };
            let warrant = sign_warrant(&record, &device, profile).unwrap();
            let action_record = ActionRecord {
                action_type: ActionType::Land,
                actor: agent.key_id(),
                device: workload,
                delegation: Some(delegation_id),
                agent_run: Some(record.run.clone()),
                scope: ActionScope {
                    repository: repository.clone(),
                    paths: action_paths,
                },
                base: Some(Base {
                    index: 0,
                    entry_id: previous_revision.digest().to_vec(),
                }),
                inputs: vec![],
                outputs: vec![],
                intent: Some(warrant_object_id(&warrant, HashAlgorithm::Sha384)),
                client_time: 150,
            };
            let action = SignedRecord::sign(&action_record, &agent, profile).unwrap();
            Self {
                profile,
                device,
                agent,
                delegation,
                verified_delegation,
                warrant,
                action,
                repository,
                previous_revision,
                previous_tree,
                proposal,
                policy,
            }
        }

        fn uncached_context<'a>(
            &'a self,
            state: &'a WarrantUseState,
            proposal: &'a ObjectId,
        ) -> WarrantContext<'a> {
            WarrantContext {
                profile: self.profile,
                device_key: self.device.public(),
                agent_key: self.agent.public(),
                delegation: &self.delegation,
                action: &self.action,
                repository: &self.repository,
                hash_algorithm: HashAlgorithm::Sha384,
                branch_or_target: b"refs/heads/main",
                previous_revision: &self.previous_revision,
                previous_tree: &self.previous_tree,
                proposal,
                policy_digest: &self.policy,
                policy_epoch: 7,
                evaluation_time: 150,
                use_state: state,
            }
        }

        fn verified_context<'a>(
            &'a self,
            state: &'a WarrantUseState,
            proposal: &'a ObjectId,
        ) -> VerifiedWarrantContext<'a> {
            VerifiedWarrantContext {
                profile: self.profile,
                device_key: self.device.public(),
                agent_key: self.agent.public(),
                delegation: &self.verified_delegation,
                action: &self.action,
                repository: &self.repository,
                hash_algorithm: HashAlgorithm::Sha384,
                branch_or_target: b"refs/heads/main",
                previous_revision: &self.previous_revision,
                previous_tree: &self.previous_tree,
                proposal,
                policy_digest: &self.policy,
                policy_epoch: 7,
                evaluation_time: 150,
                use_state: state,
            }
        }
    }

    #[test]
    fn verified_delegation_precomputes_entry_ids_and_metadata() {
        for profile in [Profile::Strict, Profile::Default] {
            let f = ProfiledFixture::new(
                profile,
                vec![b"src/lib.rs".to_vec()],
                vec![b"src/lib.rs".to_vec()],
            );
            assert_eq!(f.verified_delegation.delegator(), f.device.key_id());
            assert_eq!(f.verified_delegation.profile(), profile);
            assert_eq!(f.verified_delegation.agent_key_id(), f.agent.key_id());
            for alg in HashAlgorithm::ALL {
                assert_eq!(
                    f.verified_delegation.entry_id(alg),
                    f.delegation.entry_id(alg).as_slice()
                );
            }
        }
    }

    #[test]
    fn enforce_warrant_with_verified_delegation_matches_uncached_across_all_outcomes() {
        for profile in [Profile::Strict, Profile::Default] {
            let f = ProfiledFixture::new(
                profile,
                vec![b"src/change.rs".to_vec()],
                vec![b"src/change.rs".to_vec()],
            );
            let empty = WarrantUseState::default();

            // 1. Admission
            let uncached = enforce_warrant(&f.warrant, &f.uncached_context(&empty, &f.proposal));
            let cached = enforce_warrant_with_verified_delegation(
                &f.warrant,
                &f.verified_context(&empty, &f.proposal),
            );
            assert_eq!(uncached, Ok(WarrantEnforcementResult::Admitted));
            assert_eq!(cached, uncached);

            // 2. Exact retry & 3. Already used
            let record = f.warrant.decode_record().unwrap();
            let used = WarrantUseState {
                accepted: Some(AcceptedWarrantUse {
                    repository: record.repository,
                    warrant_id: record.warrant_id,
                    nonce: record.nonce,
                    proposal: record.proposal,
                    branch_or_target: record.branch_or_target,
                    policy_digest: record.policy_digest,
                    policy_epoch: record.policy_epoch,
                    previous_revision: record.previous_revision,
                    previous_tree: record.previous_tree,
                    paths: record.paths,
                    warrant_payload: f.warrant.payload.clone(),
                    action_payload: f.action.payload.clone(),
                    receipt: b"receipt-1".to_vec(),
                }),
            };
            assert_eq!(
                enforce_warrant_with_verified_delegation(
                    &f.warrant,
                    &f.verified_context(&used, &f.proposal),
                ),
                enforce_warrant(&f.warrant, &f.uncached_context(&used, &f.proposal))
            );
            let other_proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, b"other-proposal");
            assert_eq!(
                enforce_warrant_with_verified_delegation(
                    &f.warrant,
                    &f.verified_context(&used, &other_proposal),
                ),
                Err(WarrantEnforcementError::AlreadyUsed)
            );
            assert_eq!(
                enforce_warrant_with_verified_delegation(
                    &f.warrant,
                    &f.verified_context(&used, &other_proposal),
                ),
                enforce_warrant(&f.warrant, &f.uncached_context(&used, &other_proposal))
            );

            // 4. Scope failure
            let scope_f = ProfiledFixture::new(
                profile,
                vec![b"src/a.rs".to_vec()],
                vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
            );
            let expected_scope = enforce_warrant(
                &scope_f.warrant,
                &scope_f.uncached_context(&empty, &scope_f.proposal),
            );
            assert_eq!(
                expected_scope,
                Err(WarrantEnforcementError::Scope {
                    path: b"src/b.rs".to_vec()
                })
            );
            assert_eq!(
                enforce_warrant_with_verified_delegation(
                    &scope_f.warrant,
                    &scope_f.verified_context(&empty, &scope_f.proposal),
                ),
                expected_scope
            );

            // 5. Expired warrant & not-yet-valid warrant
            for eval_time in [50u64, 250u64] {
                let mut uctx = f.uncached_context(&empty, &f.proposal);
                uctx.evaluation_time = eval_time;
                let mut vctx = f.verified_context(&empty, &f.proposal);
                vctx.evaluation_time = eval_time;
                let expected = enforce_warrant(&f.warrant, &uctx);
                assert_eq!(
                    enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                    expected
                );
            }

            // 6. Wrong delegator key (both warrant mismatch and delegation delegator mismatch)
            let other_device = KeyPair::generate(profile).unwrap();
            let mut uctx = f.uncached_context(&empty, &f.proposal);
            uctx.device_key = other_device.public();
            let mut vctx = f.verified_context(&empty, &f.proposal);
            vctx.device_key = other_device.public();
            assert_eq!(
                enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                enforce_warrant(&f.warrant, &uctx)
            );

            // Warrant signed by other_device referencing f.delegation (signed by f.device)
            let mut other_warrant_rec = f.warrant.decode_record().unwrap();
            other_warrant_rec.delegator_key = other_device.key_id();
            let other_warrant = sign_warrant(&other_warrant_rec, &other_device, profile).unwrap();
            let mut other_action_rec = f.action.decode_record().unwrap();
            other_action_rec.intent =
                Some(warrant_object_id(&other_warrant, HashAlgorithm::Sha384));
            let other_action = SignedRecord::sign(&other_action_rec, &f.agent, profile).unwrap();
            let uctx = WarrantContext {
                device_key: other_device.public(),
                action: &other_action,
                ..f.uncached_context(&empty, &f.proposal)
            };
            let vctx = VerifiedWarrantContext {
                device_key: other_device.public(),
                action: &other_action,
                ..f.verified_context(&empty, &f.proposal)
            };
            let expected_wrong_del = enforce_warrant(&other_warrant, &uctx);
            assert_eq!(
                expected_wrong_del,
                Err(WarrantEnforcementError::DelegationRejected(
                    DelegationError::BadSignature
                ))
            );
            assert_eq!(
                enforce_warrant_with_verified_delegation(&other_warrant, &vctx),
                expected_wrong_del
            );

            // 7. Wrong delegation Entry_ID
            let other_fixture = ProfiledFixture::new(
                profile,
                vec![b"src/change.rs".to_vec()],
                vec![b"src/change.rs".to_vec()],
            );
            let uctx = WarrantContext {
                delegation: &other_fixture.delegation,
                ..f.uncached_context(&empty, &f.proposal)
            };
            let vctx = VerifiedWarrantContext {
                delegation: &other_fixture.verified_delegation,
                ..f.verified_context(&empty, &f.proposal)
            };
            let expected_id_mismatch = enforce_warrant(&f.warrant, &uctx);
            assert_eq!(
                expected_id_mismatch,
                Err(WarrantEnforcementError::DelegationMismatch)
            );
            assert_eq!(
                enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                expected_id_mismatch
            );

            // 8. Uncovered action (path outside delegation scope `src/**`)
            let uncovered = ProfiledFixture::new(
                profile,
                vec![b"docs/secret.md".to_vec()],
                vec![b"docs/secret.md".to_vec()],
            );
            let expected_uncovered = enforce_warrant(
                &uncovered.warrant,
                &uncovered.uncached_context(&empty, &uncovered.proposal),
            );
            assert_eq!(
                expected_uncovered,
                Err(WarrantEnforcementError::DelegationRejected(
                    DelegationError::NotCovered { reason: "paths" }
                ))
            );
            assert_eq!(
                enforce_warrant_with_verified_delegation(
                    &uncovered.warrant,
                    &uncovered.verified_context(&empty, &uncovered.proposal),
                ),
                expected_uncovered
            );
        }
    }

    #[test]
    fn enforce_warrant_with_verified_delegation_avoids_reverification_on_500_paths() {
        let paths: Vec<Vec<u8>> = (0..500)
            .map(|i| format!("src/module_{:04}/file_{:06}.rs", i / 100, i).into_bytes())
            .collect();
        let state = WarrantUseState::default();

        for profile in [Profile::Default, Profile::Strict] {
            let f = ProfiledFixture::new(profile, paths.clone(), paths.clone());
            let uctx = f.uncached_context(&state, &f.proposal);
            let vctx = f.verified_context(&state, &f.proposal);

            // Warmup
            assert_eq!(
                enforce_warrant(&f.warrant, &uctx),
                Ok(WarrantEnforcementResult::Admitted)
            );
            assert_eq!(
                enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                Ok(WarrantEnforcementResult::Admitted)
            );

            let runs = 9;
            let mut uncached_samples = Vec::with_capacity(runs);
            let mut cached_samples = Vec::with_capacity(runs);
            for _ in 0..runs {
                let t0 = std::time::Instant::now();
                assert_eq!(
                    enforce_warrant(&f.warrant, &uctx),
                    Ok(WarrantEnforcementResult::Admitted)
                );
                uncached_samples.push(t0.elapsed().as_nanos());

                let t1 = std::time::Instant::now();
                assert_eq!(
                    enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                    Ok(WarrantEnforcementResult::Admitted)
                );
                cached_samples.push(t1.elapsed().as_nanos());
            }
            uncached_samples.sort_unstable();
            cached_samples.sort_unstable();
            let uncached_p50 = uncached_samples[runs / 2];
            let cached_p50 = cached_samples[runs / 2];
            println!(
                "500-path {profile:?}: uncached_p50={:.2}us, cached_p50={:.2}us, saved={:.2}us",
                uncached_p50 as f64 / 1_000.0,
                cached_p50 as f64 / 1_000.0,
                (uncached_p50.saturating_sub(cached_p50)) as f64 / 1_000.0,
            );
            assert!(
                cached_p50 < uncached_p50,
                "expected cached VerifiedDelegation path to be faster for {profile:?}: uncached_p50={uncached_p50}ns, cached_p50={cached_p50}ns"
            );
        }
    }
}

fn check<T>(result: Result<T, KernelError>, action: bool) -> Result<T, WarrantEnforcementError> {
    result.map_err(|error| {
        if action {
            WarrantEnforcementError::ActionSignature(error.to_string())
        } else {
            WarrantEnforcementError::DeviceSignature(error.to_string())
        }
    })
}

fn first_uncovered_sorted<'a>(required: &'a [Vec<u8>], allowed: &[Vec<u8>]) -> Option<&'a [u8]> {
    let mut allowed_iter = allowed.iter().peekable();
    for item in required {
        while allowed_iter
            .next_if(|candidate| *candidate < item)
            .is_some()
        {}
        if allowed_iter
            .next_if(|candidate| *candidate == item)
            .is_none()
        {
            return Some(item.as_slice());
        }
    }
    None
}

enum DelegationInput<'a> {
    Signed(&'a SignedRecord<DelegationRecord>),
    Verified(&'a VerifiedDelegation),
}

struct CommonWarrantContext<'a> {
    profile: Profile,
    device_key: &'a PublicKey,
    agent_key: &'a PublicKey,
    delegation: DelegationInput<'a>,
    action: &'a SignedRecord<ActionRecord>,
    repository: &'a [u8],
    hash_algorithm: HashAlgorithm,
    branch_or_target: &'a [u8],
    previous_revision: &'a ObjectId,
    previous_tree: &'a ObjectId,
    proposal: &'a ObjectId,
    policy_digest: &'a ObjectId,
    policy_epoch: u64,
    evaluation_time: u64,
    use_state: &'a WarrantUseState,
}

fn verify_decoded_signed_record(
    header: &SignedHeader,
    profile: Profile,
    key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), KernelError> {
    if header.profile != profile {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: header.profile.id().to_vec(),
        });
    }
    if header.alg != sig.alg() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    if !key.matches_component_key_ids(&header.component_key_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    key.verify_signature(scratch, payload, sig)?;
    Ok(())
}

fn verify_and_decode_action(
    signed: &SignedRecord<ActionRecord>,
    profile: Profile,
    agent_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
) -> Result<ActionRecord, WarrantEnforcementError> {
    let mut d = check(
        Decoder::new(&signed.payload, ActionRecord::TAG).map_err(KernelError::from),
        true,
    )?;
    let declared_profile = check(d.bytes().map_err(KernelError::from), true)?;
    if declared_profile != profile.id() {
        return Err(WarrantEnforcementError::ActionSignature(
            KernelError::ProfileMismatch {
                expected: profile,
                found: declared_profile.to_vec(),
            }
            .to_string(),
        ));
    }
    let declared_alg = check(d.bytes().map_err(KernelError::from), true)?;
    if declared_alg != signed.signature.alg().id() || signed.signature.alg().profile() != profile {
        return Err(WarrantEnforcementError::ActionSignature(
            KernelError::from(SigError::AlgorithmMismatch).to_string(),
        ));
    }
    let declared_ids = check(
        d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes())
            .map_err(KernelError::from),
        true,
    )?;
    if !agent_key.matches_component_key_id_slices(&declared_ids) {
        return Err(WarrantEnforcementError::ActionSignature(
            KernelError::from(SigError::KeyIdMismatch).to_string(),
        ));
    }
    check(
        agent_key
            .verify_signature(scratch, &signed.payload, &signed.signature)
            .map_err(KernelError::from),
        true,
    )?;
    let action = ActionRecord::decode_fields(&mut d)
        .map_err(|error| WarrantEnforcementError::ActionSignature(error.to_string()))?;
    d.finish()
        .map_err(|error| WarrantEnforcementError::ActionSignature(error.to_string()))?;
    Ok(action)
}

fn enforce_warrant_inner(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &CommonWarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    let device_key = ParsedVerifyKey::from_public_key(context.device_key);
    let mut scratch = check(VerifyScratch::new().map_err(KernelError::from), false)?;

    let warrant_payload = check(
        signed_warrant.decode_payload().map_err(KernelError::from),
        false,
    )?;
    if device_key.key_id() != warrant_payload.record.delegator_key {
        return Err(WarrantEnforcementError::DeviceSignature(
            KernelError::from(SigError::KeyIdMismatch).to_string(),
        ));
    }
    check(
        verify_decoded_signed_record(
            &warrant_payload.header,
            context.profile,
            &device_key,
            &mut scratch,
            &signed_warrant.payload,
            &signed_warrant.signature,
        ),
        false,
    )?;
    let warrant = warrant_payload.record;

    let parsed_agent_key;
    let agent_key: &ParsedVerifyKey = match context.delegation {
        DelegationInput::Verified(verified)
            if context.agent_key == &verified.record().agent_public_key =>
        {
            verified.agent_verify_key()
        }
        _ => {
            parsed_agent_key = ParsedVerifyKey::from_public_key(context.agent_key);
            &parsed_agent_key
        }
    };
    let action =
        verify_and_decode_action(context.action, context.profile, agent_key, &mut scratch)?;

    if warrant.repository != context.repository {
        return Err(WarrantEnforcementError::RepositoryMismatch);
    }
    if warrant.branch_or_target != context.branch_or_target {
        return Err(WarrantEnforcementError::BranchMismatch);
    }
    if warrant.run.as_slice() != action.agent_run.as_deref().unwrap_or_default() {
        return Err(WarrantEnforcementError::RunMismatch);
    }
    let delegation_id_matches = match context.delegation {
        DelegationInput::Signed(signed_delegation) => {
            signed_delegation
                .entry_id(context.hash_algorithm)
                .as_slice()
                == warrant.delegation.as_slice()
        }
        DelegationInput::Verified(verified) => {
            verified.entry_id(context.hash_algorithm) == warrant.delegation.as_slice()
        }
    };
    if action.delegation.as_deref() != Some(warrant.delegation.as_slice()) || !delegation_id_matches
    {
        return Err(WarrantEnforcementError::DelegationMismatch);
    }
    if warrant.agent_key != agent_key.key_id()
        || action.actor != agent_key.key_id()
        || warrant.delegator_key != device_key.key_id()
    {
        return Err(WarrantEnforcementError::KeyMismatch);
    }
    if warrant.action != ActionType::Land || action.action_type != ActionType::Land {
        return Err(WarrantEnforcementError::ActionMismatch);
    }
    let expected_intent = ObjectId::of_encoded(context.hash_algorithm, &signed_warrant.payload);
    if action.intent.as_ref() != Some(&expected_intent) {
        return Err(WarrantEnforcementError::ResultMismatch);
    }
    if action.scope.repository != context.repository {
        return Err(WarrantEnforcementError::RepositoryMismatch);
    }
    if !action
        .scope
        .paths
        .iter()
        .zip(action.scope.paths.iter().skip(1))
        .all(|(left, right)| left < right)
    {
        return Err(WarrantEnforcementError::PathSetMismatch);
    }
    if let Some(path) = first_uncovered_sorted(&action.scope.paths, &warrant.paths) {
        return Err(WarrantEnforcementError::Scope {
            path: path.to_vec(),
        });
    }
    if warrant.paths.len() != action.scope.paths.len() {
        return Err(WarrantEnforcementError::PathSetMismatch);
    }
    if let Some(previous) = &context.use_state.accepted {
        if previous.repository == warrant.repository
            && (previous.warrant_id == warrant.warrant_id || previous.nonce == warrant.nonce)
        {
            let same = previous.proposal == *context.proposal
                && previous.branch_or_target == context.branch_or_target
                && previous.policy_digest == *context.policy_digest
                && previous.policy_epoch == context.policy_epoch
                && previous.previous_revision == *context.previous_revision
                && previous.previous_tree == *context.previous_tree
                && previous.paths == action.scope.paths
                && previous.warrant_payload == signed_warrant.payload
                && previous.action_payload == context.action.payload;
            return if same {
                Ok(WarrantEnforcementResult::ExactRetry {
                    receipt: previous.receipt.clone(),
                })
            } else {
                Err(WarrantEnforcementError::AlreadyUsed)
            };
        }
    }
    if warrant.previous_revision != *context.previous_revision
        || warrant.previous_tree != *context.previous_tree
    {
        return Err(WarrantEnforcementError::PreviousMismatch);
    }
    if warrant.policy_digest != *context.policy_digest
        || warrant.policy_epoch != context.policy_epoch
    {
        return Err(WarrantEnforcementError::PolicyMismatch);
    }
    if warrant.proposal != *context.proposal {
        return Err(WarrantEnforcementError::ResultMismatch);
    }
    if crate::record::compute_use_key(
        context.hash_algorithm,
        &warrant.repository,
        &warrant.warrant_id,
        &warrant.proposal,
    )
    .map_err(|_| WarrantEnforcementError::UseKeyMismatch)?
        != warrant.use_key
    {
        return Err(WarrantEnforcementError::UseKeyMismatch);
    }
    if warrant.maximum_one_use_window == 0
        || warrant.not_before > warrant.expiry
        || warrant.expiry.saturating_sub(warrant.not_before) > warrant.maximum_one_use_window
    {
        return Err(WarrantEnforcementError::WindowInvalid);
    }
    if context.evaluation_time < warrant.not_before {
        return Err(WarrantEnforcementError::NotYetValid);
    }
    if context.evaluation_time > warrant.expiry {
        return Err(WarrantEnforcementError::Expired);
    }

    let decoded_delegation;
    let (delegation, delegation_agent_key_id): (&DelegationRecord, _) = match context.delegation {
        DelegationInput::Signed(signed_delegation) => {
            decoded_delegation = signed_delegation.decode_payload().map_err(|error| {
                WarrantEnforcementError::DeviceSignature(KernelError::from(error).to_string())
            })?;
            verify_decoded_delegation(
                &decoded_delegation.header,
                &decoded_delegation.record,
                &signed_delegation.payload,
                &signed_delegation.signature,
                context.profile,
                &device_key,
                &mut scratch,
            )
            .map_err(|error| match error {
                KernelError::Delegation(reason) => {
                    WarrantEnforcementError::DelegationRejected(reason)
                }
                other => WarrantEnforcementError::DeviceSignature(other.to_string()),
            })?;
            (
                &decoded_delegation.record,
                decoded_delegation.record.agent_public_key.key_id(),
            )
        }
        DelegationInput::Verified(verified) => {
            if verified.delegator() != device_key.key_id() {
                return Err(WarrantEnforcementError::DelegationRejected(
                    DelegationError::BadSignature,
                ));
            }
            if verified.profile() != context.profile {
                return Err(WarrantEnforcementError::DeviceSignature(
                    KernelError::ProfileMismatch {
                        expected: context.profile,
                        found: verified.profile().id().to_vec(),
                    }
                    .to_string(),
                ));
            }
            (verified.record(), verified.agent_key_id())
        }
    };

    if delegation.agent_run != warrant.run
        || delegation.workload != action.device
        || delegation_agent_key_id != warrant.agent_key
    {
        return Err(WarrantEnforcementError::KeyMismatch);
    }
    delegation_covers(delegation, &action, context.evaluation_time)
        .map_err(WarrantEnforcementError::DelegationRejected)?;
    if warrant.not_before < delegation.not_before || warrant.expiry > delegation.expiry {
        return Err(WarrantEnforcementError::WindowInvalid);
    }

    Ok(WarrantEnforcementResult::Admitted)
}

/// Verify the warrant, signed action, delegation, and every prepared binding.
/// This function is deterministic for the same inputs and performs no writes.
pub fn enforce_warrant(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &WarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    enforce_warrant_inner(
        signed_warrant,
        &CommonWarrantContext {
            profile: context.profile,
            device_key: context.device_key,
            agent_key: context.agent_key,
            delegation: DelegationInput::Signed(context.delegation),
            action: context.action,
            repository: context.repository,
            hash_algorithm: context.hash_algorithm,
            branch_or_target: context.branch_or_target,
            previous_revision: context.previous_revision,
            previous_tree: context.previous_tree,
            proposal: context.proposal,
            policy_digest: context.policy_digest,
            policy_epoch: context.policy_epoch,
            evaluation_time: context.evaluation_time,
            use_state: context.use_state,
        },
    )
}

/// Verify the warrant, signed action, and every prepared binding using an
/// already-verified [`VerifiedDelegation`].
///
/// Bypasses delegation decoding, `Entry_ID` hashing, and delegation signature
/// re-verification, and reuses the cached parsed agent verification key when
/// `context.agent_key` matches the delegation's agent key. Still enforces
/// `Entry_ID` equality with `warrant.delegation`, delegator `KeyId` equality
/// with `context.device_key`, profile equality, `agent_key` equality,
/// [`delegation_covers`], and validity window bounds.
pub fn enforce_warrant_with_verified_delegation(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &VerifiedWarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    enforce_warrant_inner(
        signed_warrant,
        &CommonWarrantContext {
            profile: context.profile,
            device_key: context.device_key,
            agent_key: context.agent_key,
            delegation: DelegationInput::Verified(context.delegation),
            action: context.action,
            repository: context.repository,
            hash_algorithm: context.hash_algorithm,
            branch_or_target: context.branch_or_target,
            previous_revision: context.previous_revision,
            previous_tree: context.previous_tree,
            proposal: context.proposal,
            policy_digest: context.policy_digest,
            policy_epoch: context.policy_epoch,
            evaluation_time: context.evaluation_time,
            use_state: context.use_state,
        },
    )
}
