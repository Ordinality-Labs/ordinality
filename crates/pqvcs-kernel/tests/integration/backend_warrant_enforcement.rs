//! Integration tests exercising the public `VerifiedDelegation` and
//! `enforce_warrant_with_verified_delegation` APIs from outside `pqvcs-kernel`.

use pqvcs_kernel::crypto::{KeyPair, Profile, Signature};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::identity::VerifiedDelegation;
use pqvcs_kernel::record::{
    compute_use_key, enforce_warrant, enforce_warrant_with_verified_delegation, enforce_warrants,
    enforce_warrants_with_verified_delegation, sign_warrant, warrant_object_id, AcceptedWarrantUse,
    ActionRecord, ActionScope, ActionType, AgentChangeWarrant, Base, DelegationRecord,
    DelegationScope, SignedRecord, VerifiedWarrantContext, WarrantContext, WarrantEnforcementError,
    WarrantEnforcementResult, WarrantUseState,
};

#[test]
fn verified_delegation_public_api_enforces_warrants_with_uncached_parity() {
    let profile = Profile::Strict;
    let device = KeyPair::generate(profile).unwrap();
    let agent = KeyPair::generate(profile).unwrap();
    let repository = HashAlgorithm::Sha384.digest(&device.public().encode())[..16].to_vec();
    let previous_revision = ObjectId::of_encoded(HashAlgorithm::Sha384, &device.public().encode());
    let previous_tree = ObjectId::of_encoded(HashAlgorithm::Sha384, &agent.public().encode());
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

    assert_eq!(verified_delegation.delegator(), device.key_id());
    assert_eq!(verified_delegation.profile(), profile);
    assert_eq!(verified_delegation.agent_key_id(), agent.key_id());
    assert_eq!(verified_delegation.record(), &delegated);
    assert_eq!(
        verified_delegation.entry_id(HashAlgorithm::Sha384),
        delegation.entry_id(HashAlgorithm::Sha384).as_slice()
    );
    assert_eq!(
        verified_delegation.entry_id(HashAlgorithm::Sha512),
        delegation.entry_id(HashAlgorithm::Sha512).as_slice()
    );

    let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
    let nonce =
        HashAlgorithm::Sha384.digest(&[device.public().encode(), agent.public().encode()].concat());
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let use_key =
        compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
    let warrant_record = AgentChangeWarrant {
        warrant_id,
        nonce,
        repository: repository.clone(),
        branch_or_target: b"refs/heads/main".to_vec(),
        run: delegated.agent_run.clone(),
        delegation: delegation_id.clone(),
        agent_key: agent.key_id(),
        delegator_key: device.key_id(),
        action: ActionType::Land,
        paths: vec![b"src/lib.rs".to_vec()],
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
    let warrant = sign_warrant(&warrant_record, &device, profile).unwrap();
    let action_record = ActionRecord {
        action_type: ActionType::Land,
        actor: agent.key_id(),
        device: workload,
        delegation: Some(delegation_id),
        agent_run: Some(warrant_record.run.clone()),
        scope: ActionScope {
            repository: repository.clone(),
            paths: vec![b"src/lib.rs".to_vec()],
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

    let empty_state = WarrantUseState::default();
    let uncached_ctx = WarrantContext {
        profile,
        device_key: device.public(),
        agent_key: agent.public(),
        delegation: &delegation,
        action: &action,
        repository: &repository,
        hash_algorithm: HashAlgorithm::Sha384,
        branch_or_target: b"refs/heads/main",
        previous_revision: &previous_revision,
        previous_tree: &previous_tree,
        proposal: &proposal,
        policy_digest: &policy,
        policy_epoch: 7,
        evaluation_time: 150,
        use_state: &empty_state,
    };
    let verified_ctx = VerifiedWarrantContext {
        profile,
        device_key: device.public(),
        agent_key: agent.public(),
        delegation: &verified_delegation,
        action: &action,
        repository: &repository,
        hash_algorithm: HashAlgorithm::Sha384,
        branch_or_target: b"refs/heads/main",
        previous_revision: &previous_revision,
        previous_tree: &previous_tree,
        proposal: &proposal,
        policy_digest: &policy,
        policy_epoch: 7,
        evaluation_time: 150,
        use_state: &empty_state,
    };

    assert_eq!(
        enforce_warrant(&warrant, &uncached_ctx),
        Ok(WarrantEnforcementResult::Admitted)
    );
    assert_eq!(
        enforce_warrant_with_verified_delegation(&warrant, &verified_ctx),
        Ok(WarrantEnforcementResult::Admitted)
    );

    let used_state = WarrantUseState {
        accepted: Some(AcceptedWarrantUse {
            repository: warrant_record.repository.clone(),
            warrant_id: warrant_record.warrant_id.clone(),
            nonce: warrant_record.nonce.clone(),
            proposal: warrant_record.proposal.clone(),
            branch_or_target: warrant_record.branch_or_target.clone(),
            policy_digest: warrant_record.policy_digest.clone(),
            policy_epoch: warrant_record.policy_epoch,
            previous_revision: warrant_record.previous_revision.clone(),
            previous_tree: warrant_record.previous_tree.clone(),
            paths: warrant_record.paths.clone(),
            warrant_payload: warrant.payload.clone(),
            action_payload: action.payload.clone(),
            receipt: b"durable-receipt-from-owner".to_vec(),
        }),
    };
    let retry_ctx = VerifiedWarrantContext {
        use_state: &used_state,
        ..verified_ctx
    };
    assert_eq!(
        enforce_warrant_with_verified_delegation(&warrant, &retry_ctx),
        Ok(WarrantEnforcementResult::ExactRetry {
            receipt: b"durable-receipt-from-owner".to_vec()
        })
    );

    let other_proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, b"different-proposal");
    let conflict_ctx = VerifiedWarrantContext {
        proposal: &other_proposal,
        use_state: &used_state,
        ..verified_ctx
    };
    assert_eq!(
        enforce_warrant_with_verified_delegation(&warrant, &conflict_ctx),
        Err(WarrantEnforcementError::AlreadyUsed)
    );
}

#[test]
fn batch_public_api_enforces_mixed_warrants_across_profiles() {
    for profile in [Profile::Default, Profile::Strict] {
        let device = KeyPair::generate(profile).unwrap();
        let agent = KeyPair::generate(profile).unwrap();
        let repository = HashAlgorithm::Sha384.digest(&device.public().encode())[..16].to_vec();
        let previous_revision =
            ObjectId::of_encoded(HashAlgorithm::Sha384, &device.public().encode());
        let previous_tree = ObjectId::of_encoded(HashAlgorithm::Sha384, &agent.public().encode());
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
        let use_key =
            compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
        let warrant_record = AgentChangeWarrant {
            warrant_id,
            nonce,
            repository: repository.clone(),
            branch_or_target: b"refs/heads/main".to_vec(),
            run: delegated.agent_run.clone(),
            delegation: delegation_id.clone(),
            agent_key: agent.key_id(),
            delegator_key: device.key_id(),
            action: ActionType::Land,
            paths: vec![b"src/lib.rs".to_vec()],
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
        let warrant = sign_warrant(&warrant_record, &device, profile).unwrap();
        let action_record = ActionRecord {
            action_type: ActionType::Land,
            actor: agent.key_id(),
            device: workload,
            delegation: Some(delegation_id),
            agent_run: Some(warrant_record.run.clone()),
            scope: ActionScope {
                repository: repository.clone(),
                paths: vec![b"src/lib.rs".to_vec()],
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

        let mut bad_sig_bytes = warrant.signature.bytes().to_vec();
        bad_sig_bytes[0] ^= 0xff;
        let bad_warrant = SignedRecord::from_parts(
            warrant.payload.clone(),
            Signature::new(warrant.signature.alg(), bad_sig_bytes),
        );

        let empty_state = WarrantUseState::default();
        let used_state = WarrantUseState {
            accepted: Some(AcceptedWarrantUse {
                repository: warrant_record.repository.clone(),
                warrant_id: warrant_record.warrant_id.clone(),
                nonce: warrant_record.nonce.clone(),
                proposal: warrant_record.proposal.clone(),
                branch_or_target: warrant_record.branch_or_target.clone(),
                policy_digest: warrant_record.policy_digest.clone(),
                policy_epoch: warrant_record.policy_epoch,
                previous_revision: warrant_record.previous_revision.clone(),
                previous_tree: warrant_record.previous_tree.clone(),
                paths: warrant_record.paths.clone(),
                warrant_payload: warrant.payload.clone(),
                action_payload: action.payload.clone(),
                receipt: b"integration-receipt".to_vec(),
            }),
        };
        let other_proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, b"conflict-proposal");

        let u_admitted = WarrantContext {
            profile,
            device_key: device.public(),
            agent_key: agent.public(),
            delegation: &delegation,
            action: &action,
            repository: &repository,
            hash_algorithm: HashAlgorithm::Sha384,
            branch_or_target: b"refs/heads/main",
            previous_revision: &previous_revision,
            previous_tree: &previous_tree,
            proposal: &proposal,
            policy_digest: &policy,
            policy_epoch: 7,
            evaluation_time: 150,
            use_state: &empty_state,
        };
        let u_retry = WarrantContext {
            use_state: &used_state,
            ..u_admitted
        };
        let u_conflict = WarrantContext {
            proposal: &other_proposal,
            use_state: &used_state,
            ..u_admitted
        };
        let u_expired = WarrantContext {
            evaluation_time: 250,
            ..u_admitted
        };

        let uncached_batch = vec![
            (&warrant, &u_admitted),
            (&warrant, &u_retry),
            (&warrant, &u_conflict),
            (&warrant, &u_expired),
            (&bad_warrant, &u_admitted),
        ];
        let expected_u: Vec<_> = uncached_batch
            .iter()
            .map(|(w, ctx)| enforce_warrant(w, ctx))
            .collect();
        let actual_u = enforce_warrants(&uncached_batch);
        assert_eq!(actual_u, expected_u);
        assert_eq!(actual_u[0], Ok(WarrantEnforcementResult::Admitted));
        assert_eq!(
            actual_u[1],
            Ok(WarrantEnforcementResult::ExactRetry {
                receipt: b"integration-receipt".to_vec(),
            })
        );
        assert_eq!(actual_u[2], Err(WarrantEnforcementError::AlreadyUsed));
        assert_eq!(actual_u[3], Err(WarrantEnforcementError::Expired));
        assert!(matches!(
            actual_u[4],
            Err(WarrantEnforcementError::DeviceSignature(_))
        ));

        let v_admitted = VerifiedWarrantContext {
            profile,
            device_key: device.public(),
            agent_key: agent.public(),
            delegation: &verified_delegation,
            action: &action,
            repository: &repository,
            hash_algorithm: HashAlgorithm::Sha384,
            branch_or_target: b"refs/heads/main",
            previous_revision: &previous_revision,
            previous_tree: &previous_tree,
            proposal: &proposal,
            policy_digest: &policy,
            policy_epoch: 7,
            evaluation_time: 150,
            use_state: &empty_state,
        };
        let v_retry = VerifiedWarrantContext {
            use_state: &used_state,
            ..v_admitted
        };
        let v_conflict = VerifiedWarrantContext {
            proposal: &other_proposal,
            use_state: &used_state,
            ..v_admitted
        };
        let v_expired = VerifiedWarrantContext {
            evaluation_time: 250,
            ..v_admitted
        };

        let verified_batch = vec![
            (&warrant, &v_admitted),
            (&warrant, &v_retry),
            (&warrant, &v_conflict),
            (&warrant, &v_expired),
            (&bad_warrant, &v_admitted),
        ];
        let expected_v: Vec<_> = verified_batch
            .iter()
            .map(|(w, ctx)| enforce_warrant_with_verified_delegation(w, ctx))
            .collect();
        let actual_v = enforce_warrants_with_verified_delegation(&verified_batch);
        assert_eq!(actual_v, expected_v);
        assert_eq!(actual_v, actual_u);
    }
}
