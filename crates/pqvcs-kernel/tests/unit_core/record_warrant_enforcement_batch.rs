use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::warrant_enforcement::{
    enforce_warrant, enforce_warrant_with_verified_delegation, enforce_warrants,
    enforce_warrants_with_verified_delegation, enforcement_test_counters,
    reset_enforcement_test_counters, AcceptedWarrantUse, EnforcementTestCounters,
    VerifiedWarrantContext, WarrantContext,
};
use pqvcs_kernel::record::{
    sign_warrant, warrant_object_id, ActionRecord, AgentChangeWarrant, SignedRecord,
    WarrantUseState,
};

use super::record_warrant_enforcement::{tamper_signature, ProfiledFixture};

#[test]
fn batch_enforcement_empty_and_single_item_parity() {
    let empty_state = WarrantUseState::default();

    reset_enforcement_test_counters();
    assert!(enforce_warrants(&[]).is_empty());
    assert!(enforce_warrants_with_verified_delegation(&[]).is_empty());
    assert_eq!(
        enforcement_test_counters(),
        EnforcementTestCounters::default()
    );

    for profile in [Profile::Default, Profile::Strict] {
        let f = ProfiledFixture::new(
            profile,
            vec![b"src/single.rs".to_vec()],
            vec![b"src/single.rs".to_vec()],
        );
        let uctx = f.uncached_context(&empty_state, &f.proposal);
        let vctx = f.verified_context(&empty_state, &f.proposal);

        reset_enforcement_test_counters();
        let batch_u = enforce_warrants(&[(&f.warrant, &uctx)]);
        let u_counters = enforcement_test_counters();
        assert_eq!(batch_u, vec![enforce_warrant(&f.warrant, &uctx)]);
        assert_eq!(u_counters.verify_batch_calls, 1);
        assert_eq!(u_counters.device_key_parses, 1);
        assert_eq!(u_counters.agent_key_parses, 1);

        reset_enforcement_test_counters();
        let batch_v = enforce_warrants_with_verified_delegation(&[(&f.warrant, &vctx)]);
        let v_counters = enforcement_test_counters();
        assert_eq!(
            batch_v,
            vec![enforce_warrant_with_verified_delegation(&f.warrant, &vctx)]
        );
        assert_eq!(v_counters.verify_batch_calls, 1);
        assert_eq!(v_counters.device_key_parses, 0);
        assert_eq!(v_counters.agent_key_parses, 0);
        assert_eq!(v_counters.delegation_verifications, 0);
    }
}

#[test]
fn batch_enforcement_matches_single_across_mixed_outcomes_and_profiles() {
    let empty = WarrantUseState::default();

    for profile in [Profile::Default, Profile::Strict] {
        let f = ProfiledFixture::new(
            profile,
            vec![b"src/change.rs".to_vec()],
            vec![b"src/change.rs".to_vec()],
        );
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
                receipt: b"batch-receipt-1".to_vec(),
            }),
        };
        let other_proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, b"batch-other-proposal");
        let malformed_warrant = SignedRecord::<AgentChangeWarrant>::from_parts(
            b"not-a-warrant".to_vec(),
            f.warrant.signature.clone(),
        );
        let bad_warrant = tamper_signature(&f.warrant);
        let bad_action = tamper_signature(&f.action);
        let bad_delegation = tamper_signature(&f.delegation);
        let malformed_action = SignedRecord::<ActionRecord>::from_parts(
            b"not-an-action".to_vec(),
            f.action.signature.clone(),
        );
        let other_device = KeyPair::generate(profile).unwrap();
        let mut other_warrant_rec = f.warrant.decode_record().unwrap();
        other_warrant_rec.delegator_key = other_device.key_id();
        let other_device_warrant =
            sign_warrant(&other_warrant_rec, &other_device, profile).unwrap();
        let mut other_action_rec = f.action.decode_record().unwrap();
        other_action_rec.intent = Some(warrant_object_id(
            &other_device_warrant,
            HashAlgorithm::Sha384,
        ));
        let other_device_action = SignedRecord::sign(&other_action_rec, &f.agent, profile).unwrap();

        let other_fixture = ProfiledFixture::new(
            profile,
            vec![b"src/change.rs".to_vec()],
            vec![b"src/change.rs".to_vec()],
        );
        let scope_f = ProfiledFixture::new(
            profile,
            vec![b"src/a.rs".to_vec()],
            vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
        );
        let uncovered = ProfiledFixture::new(
            profile,
            vec![b"docs/secret.md".to_vec()],
            vec![b"docs/secret.md".to_vec()],
        );

        // Build mixed uncached batch.
        let u_admitted = f.uncached_context(&empty, &f.proposal);
        let u_retry = f.uncached_context(&used, &f.proposal);
        let u_conflict = f.uncached_context(&used, &other_proposal);
        let u_malformed = f.uncached_context(&empty, &f.proposal);
        let u_bad_warrant_and_action = WarrantContext {
            action: &bad_action,
            delegation: &bad_delegation,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_bad_warrant_malformed_action = WarrantContext {
            action: &malformed_action,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_bad_action = WarrantContext {
            action: &bad_action,
            delegation: &bad_delegation,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_wrong_key = WarrantContext {
            device_key: other_device.public(),
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_wrong_del_signer = WarrantContext {
            device_key: other_device.public(),
            action: &other_device_action,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_wrong_del_id = WarrantContext {
            delegation: &other_fixture.delegation,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_scope = scope_f.uncached_context(&empty, &scope_f.proposal);
        let u_not_yet = WarrantContext {
            evaluation_time: 50,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_expired = WarrantContext {
            evaluation_time: 250,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_uncovered = uncovered.uncached_context(&empty, &uncovered.proposal);
        let u_bad_del = WarrantContext {
            delegation: &bad_delegation,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let u_bad_del_retry = WarrantContext {
            delegation: &bad_delegation,
            ..f.uncached_context(&used, &f.proposal)
        };

        let uncached_items: Vec<(&SignedRecord<AgentChangeWarrant>, &WarrantContext<'_>)> = vec![
            (&f.warrant, &u_admitted),
            (&f.warrant, &u_retry),
            (&f.warrant, &u_conflict),
            (&malformed_warrant, &u_malformed),
            (&bad_warrant, &u_bad_warrant_and_action),
            (&bad_warrant, &u_bad_warrant_malformed_action),
            (&f.warrant, &u_bad_action),
            (&f.warrant, &u_wrong_key),
            (&other_device_warrant, &u_wrong_del_signer),
            (&f.warrant, &u_wrong_del_id),
            (&scope_f.warrant, &u_scope),
            (&f.warrant, &u_not_yet),
            (&f.warrant, &u_expired),
            (&uncovered.warrant, &u_uncovered),
            (&f.warrant, &u_bad_del),
            (&f.warrant, &u_bad_del_retry),
        ];

        let expected_uncached: Vec<_> = uncached_items
            .iter()
            .map(|(w, ctx)| enforce_warrant(w, ctx))
            .collect();
        reset_enforcement_test_counters();
        let actual_uncached = enforce_warrants(&uncached_items);
        let uncached_counters = enforcement_test_counters();
        assert_eq!(
            actual_uncached, expected_uncached,
            "enforce_warrants parity mismatch for {profile:?}"
        );
        assert_eq!(uncached_counters.verify_batch_calls, 1);

        // Build mixed verified-delegation batch.
        let v_admitted = f.verified_context(&empty, &f.proposal);
        let v_retry = f.verified_context(&used, &f.proposal);
        let v_conflict = f.verified_context(&used, &other_proposal);
        let v_malformed = f.verified_context(&empty, &f.proposal);
        let v_bad_warrant_and_action = VerifiedWarrantContext {
            action: &bad_action,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_bad_warrant_malformed_action = VerifiedWarrantContext {
            action: &malformed_action,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_bad_action = VerifiedWarrantContext {
            action: &bad_action,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_wrong_key = VerifiedWarrantContext {
            device_key: other_device.public(),
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_wrong_del_signer = VerifiedWarrantContext {
            device_key: other_device.public(),
            action: &other_device_action,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_wrong_del_id = VerifiedWarrantContext {
            delegation: &other_fixture.verified_delegation,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_scope = scope_f.verified_context(&empty, &scope_f.proposal);
        let v_not_yet = VerifiedWarrantContext {
            evaluation_time: 50,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_expired = VerifiedWarrantContext {
            evaluation_time: 250,
            ..f.verified_context(&empty, &f.proposal)
        };
        let v_uncovered = uncovered.verified_context(&empty, &uncovered.proposal);

        let verified_items: Vec<(
            &SignedRecord<AgentChangeWarrant>,
            &VerifiedWarrantContext<'_>,
        )> = vec![
            (&f.warrant, &v_admitted),
            (&f.warrant, &v_retry),
            (&f.warrant, &v_conflict),
            (&malformed_warrant, &v_malformed),
            (&bad_warrant, &v_bad_warrant_and_action),
            (&bad_warrant, &v_bad_warrant_malformed_action),
            (&f.warrant, &v_bad_action),
            (&f.warrant, &v_wrong_key),
            (&other_device_warrant, &v_wrong_del_signer),
            (&f.warrant, &v_wrong_del_id),
            (&scope_f.warrant, &v_scope),
            (&f.warrant, &v_not_yet),
            (&f.warrant, &v_expired),
            (&uncovered.warrant, &v_uncovered),
        ];

        let expected_verified: Vec<_> = verified_items
            .iter()
            .map(|(w, ctx)| enforce_warrant_with_verified_delegation(w, ctx))
            .collect();
        reset_enforcement_test_counters();
        let actual_verified = enforce_warrants_with_verified_delegation(&verified_items);
        let verified_counters = enforcement_test_counters();
        assert_eq!(
            actual_verified, expected_verified,
            "enforce_warrants_with_verified_delegation parity mismatch for {profile:?}"
        );
        assert_eq!(verified_counters.verify_batch_calls, 1);
    }
}
