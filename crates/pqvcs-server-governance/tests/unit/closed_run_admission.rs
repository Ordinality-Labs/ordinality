mod tests {
    const POSITION_GUARD: usize = 1;
    const POSITION_SHAPE: usize = 2;
    const POSITION_SCOPE: usize = 3;
    const POSITION_CURRENT: usize = 4;
    const POSITION_DEVICE: usize = 5;
    const POSITION_TERMINAL: usize = 6;
    const POSITION_CONSUMPTION: usize = 7;
    const POSITION_APPLY: usize = 8;
    use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
    use pqvcs_server_foundation::time::TimeIntervalMs;
    use pqvcs_server_governance::observed_run_recorder::MATCHES_DEVICE_BOUNDARY;
    use pqvcs_server_identity::action_v2::ActionV2;
    use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
    use pqvcs_server_identity::delegation_v2::{ActionType, DelegationV2};
    use pqvcs_server_identity::run_delegation_guard::{
        DeviceKeyFacts, GuardVerdict, TerminalEvidence,
    };

    // Feature: m4-server-core, Property AT-16/AT-17/AT-C19: closed-run admission positive and intended mutants

    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::{Ctx, SignedHeader};
    use pqvcs_server_governance::closed_run_admission::{
        ClosedRunAdmission, ClosedRunAdmissionErrorKind, ClosedRunAdmissionInput,
        ClosedRunAgentFacts, ClosedRunConsumptionPlan, ClosedRunKeyRole, ClosedRunNonConsumption,
        ClosedRunTransition, RunAttemptDisposition, RUN_ALREADY_CONSUMED_HTTP_STATUS,
        RUN_ALREADY_CONSUMED_STATE_ERROR, SIGNED_BY_DEVICE_FOR_AGENT,
    };
    use pqvcs_server_identity::action_v2::Scope;
    use pqvcs_server_identity::delegation_v2::{
        AgentKey, Ctx as DelegationCtx, DelegationScope, SignatureAlgorithm,
        SignedHeader as DelegationHeader,
    };

    const POLICY_EPOCH: u64 = 7;
    const OUTCOME: u64 = 41;
    const JSEQ: u64 = 42;

    fn bytes(seed: u8, width: usize) -> Vec<u8> {
        (0..width)
            .map(|index| seed.wrapping_add(index as u8))
            .collect()
    }

    fn id16(seed: u8) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        out
    }

    fn key48(seed: u8) -> [u8; 48] {
        let mut out = [0u8; 48];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        out
    }

    fn typed(seed: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: bytes(seed, HashAlg::Sha384.width()),
        }
    }

    fn record_header(key: [u8; 48]) -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![key],
            profile_offset: 0,
        }
    }

    fn delegation_header(key: [u8; 48]) -> DelegationHeader {
        DelegationHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![key],
        }
    }

    #[derive(Clone)]
    struct Fixture {
        run: [u8; 16],
        device: [u8; 48],
        delegation: DelegationV2,
        action: ActionV2,
        action_id: TypedId,
        boundary: AgentRun,
        grant_id: Vec<u8>,
        guard: GuardVerdict,
        device_facts: DeviceKeyFacts,
        agent_facts: ClosedRunAgentFacts,
        terminal: TerminalEvidence,
        acceptance: TimeIntervalMs,
    }

    fn fixture() -> Fixture {
        let domain = id16(1);
        let journal = id16(2);
        let repo = id16(3);
        let target = id16(4);
        let run = id16(5);
        let device = key48(6);
        let agent = key48(7);
        let grant_id = bytes(8, HashAlg::Sha384.width());
        let terminal_op = bytes(13, HashAlg::Sha384.width());
        let delegation = DelegationV2 {
            signed_header: delegation_header(device),
            ctx: DelegationCtx {
                domain,
                journal,
                repo,
                target_log: target,
                policy_epoch: POLICY_EPOCH,
            },
            delegator: device,
            agent_key: AgentKey {
                algorithm: SignatureAlgorithm::MlDsa87,
                public: bytes(9, 100),
            },
            workload_id: b"local:agent".to_vec(),
            run_id: run.to_vec(),
            scopes: vec![DelegationScope {
                repo_id: repo,
                path_patterns: vec![b"src/**".to_vec()],
                action_types: vec![ActionType::Land],
            }],
            not_before_ms: 100,
            expiry_ms: 1_000,
            max_files: 0,
            max_deletes: 0,
            max_bytes: 0,
            max_operations: 0,
            deny_patterns: Vec::new(),
        };
        let boundary = AgentRun {
            signed_header: record_header(device),
            ctx: Ctx {
                domain,
                journal,
                repo: Some(repo),
                target_log: target,
                policy_epoch: POLICY_EPOCH,
            },
            run,
            grant: grant_id.clone(),
            start_op: bytes(10, HashAlg::Sha384.width()),
            terminal_op,
            terminal_type: TERMINAL_RUN_END,
            observed_count: 4,
            order_digest: bytes(14, HashAlg::Sha384.width()),
            final_view: typed(30),
        };
        let action = ActionV2 {
            signed_header: record_header(device),
            domain,
            repo_log: target,
            action_type: 1,
            actor_key: device,
            device_or_workload: b"local:agent".to_vec(),
            delegation: Vec::new(),
            run: Vec::new(),
            scope: Scope {
                repo_id: repo,
                paths: vec![b"src/lib.rs".to_vec()],
            },
            base_index: 1,
            base_entry: bytes(40, HashAlg::Sha384.width()),
            inputs: vec![typed(50)],
            outputs: vec![typed(30)],
            intent: None,
            client_time: 500,
        };
        let guard = GuardVerdict {
            order_count_verified: true,
            policy_level: 2,
            consumption_key_preimage: boundary.consumption_key(HashAlg::Sha384).unwrap(),
            content_available: true,
            guarded_action: action.clone(),
            guarded_boundary: boundary.clone(),
            guarded_acceptance: TimeIntervalMs::new(200, 500).unwrap(),
        };
        Fixture {
            run,
            device,
            delegation,
            action,
            action_id: typed(80),
            boundary,
            grant_id,
            guard,
            device_facts: DeviceKeyFacts {
                key_id: device,
                signed_header_key_ids: vec![device],
                enrolled_before_run: true,
                active_at_land: true,
                not_after_ms: 2_000,
                authorized_observer_for_run: false,
            },
            agent_facts: ClosedRunAgentFacts {
                key_id: agent,
                enrolled_before_run: true,
                active_at_acceptance: true,
            },
            terminal: TerminalEvidence {
                close_type: TERMINAL_RUN_END,
                signer: agent,
                post_terminal_agent_operations: 0,
            },
            acceptance: TimeIntervalMs::new(200, 500).unwrap(),
        }
    }

    impl Fixture {
        fn input(&self, disposition: RunAttemptDisposition) -> ClosedRunAdmissionInput<'_> {
            ClosedRunAdmissionInput {
                action: &self.action,
                action_id: &self.action_id,
                delegation: &self.delegation,
                grant_id: &self.grant_id,
                boundary: &self.boundary,
                guard: Some(&self.guard),
                submission_device: &self.device_facts,
                agent: self.agent_facts,
                delegation_revoked_at_acceptance: false,
                terminal: self.terminal,
                acceptance: self.acceptance,
                disposition,
                journal_seq: JSEQ,
                request_outcome: OUTCOME,
                native_hash: HashAlg::Sha384,
            }
        }
    }

    fn consume_first(
        index: &mut ClosedRunAdmission,
        fixture: &Fixture,
    ) -> ClosedRunConsumptionPlan {
        let decision = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap();
        let ClosedRunTransition::Consume(plan) = decision else {
            panic!("first land must consume");
        };
        index.apply(&plan).unwrap();
        plan
    }

    #[test]
    fn at16_at17_atc19_positive_device_land_consumes_once_and_exact_retry_replays() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let before = index.clone();
        let plan = consume_first(&mut index, &fixture);

        assert_eq!(index.len(), 1);
        assert_eq!(plan.record().journal_seq, JSEQ);
        assert_eq!(plan.record().request_outcome, OUTCOME);
        assert_eq!(plan.record().attribution(), SIGNED_BY_DEVICE_FOR_AGENT);
        assert_eq!(plan.record().assurance(), MATCHES_DEVICE_BOUNDARY);
        assert!(!plan.record().independent_observation());
        assert_ne!(index, before);
        assert_eq!(
            plan.key_preimage(),
            fixture.boundary.consumption_key(HashAlg::Sha384).unwrap()
        );

        let state_after_first = index.clone();
        let retry = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap();
        let ClosedRunTransition::Retry(record) = retry else {
            panic!("same action ID must return the original outcome");
        };
        assert_eq!(record, *plan.record());
        assert_eq!(record.request_outcome, OUTCOME);
        assert_eq!(index, state_after_first);
    }

    #[test]
    fn at17_atc19_device_closed_terminal_positive_consumes() {
        let mut fixture = fixture();
        fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
        fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
        fixture.terminal.signer = fixture.device;
        fixture.guard.guarded_boundary = fixture.boundary.clone();
        let mut index = ClosedRunAdmission::default();

        let plan = consume_first(&mut index, &fixture);
        assert_eq!(plan.record().key.scope.run, fixture.run);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn atc19_released_hold_then_land_consumes_once() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let held = index
            .transition(fixture.input(RunAttemptDisposition::Held))
            .unwrap();
        assert_eq!(
            held,
            ClosedRunTransition::NotConsumed(ClosedRunNonConsumption::Held)
        );
        assert!(index.is_empty());

        consume_first(&mut index, &fixture);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn atc19_two_action_ids_at_same_terminal_return_distinct_run_already_consumed_conflict() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let plan = consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut different_action = fixture.action_id.clone();
        different_action.digest = bytes(81, HashAlg::Sha384.width());
        let mut input = fixture.input(RunAttemptDisposition::Land);
        input.action_id = &different_action;
        let refusal = index.transition(input).unwrap_err();

        assert_eq!(refusal.position, POSITION_CONSUMPTION);
        assert_eq!(refusal.field, "actionID");
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::RunAlreadyConsumed {
                existing_action_id: plan.record().action_id.clone(),
                attempted_action_id: different_action,
            }
        );
        assert_eq!(
            refusal.conflict_http_status(),
            Some(RUN_ALREADY_CONSUMED_HTTP_STATUS)
        );
        assert_eq!(
            refusal.conflict_state_error(),
            Some(RUN_ALREADY_CONSUMED_STATE_ERROR)
        );
        assert_eq!(index, before);
    }

    #[test]
    fn atc19_conflicting_terminal_same_run_grant_is_exclusive_and_does_not_consume() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut conflicting_boundary = fixture.boundary.clone();
        conflicting_boundary.terminal_op = bytes(19, HashAlg::Sha384.width());
        let mut guard = fixture.guard.clone();
        guard.consumption_key_preimage = conflicting_boundary
            .consumption_key(HashAlg::Sha384)
            .unwrap();
        let mut input = fixture.input(RunAttemptDisposition::Land);
        input.boundary = &conflicting_boundary;
        input.guard = Some(&guard);
        let refusal = index.transition(input).unwrap_err();

        assert_eq!(refusal.position, POSITION_CONSUMPTION);
        assert_eq!(refusal.field, "terminalOp");
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::ConflictingTerminal {
                existing_terminal_op: fixture.boundary.terminal_op.clone(),
                attempted_terminal_op: conflicting_boundary.terminal_op.clone(),
            }
        );
        assert_eq!(
            refusal.conflict_http_status(),
            Some(RUN_ALREADY_CONSUMED_HTTP_STATUS)
        );
        assert_eq!(
            refusal.conflict_state_error(),
            Some(RUN_ALREADY_CONSUMED_STATE_ERROR)
        );
        assert_eq!(index, before);
    }

    #[test]
    fn at16_held_prepared_vetoed_timed_out_and_pre_hwm_abort_do_not_consume() {
        let fixture = fixture();
        let index = ClosedRunAdmission::default();
        let cases = [
            (RunAttemptDisposition::Held, ClosedRunNonConsumption::Held),
            (
                RunAttemptDisposition::Prepared,
                ClosedRunNonConsumption::Prepared,
            ),
            (
                RunAttemptDisposition::Vetoed,
                ClosedRunNonConsumption::Vetoed,
            ),
            (
                RunAttemptDisposition::TimedOut,
                ClosedRunNonConsumption::TimedOut,
            ),
            (
                RunAttemptDisposition::PreHwmAbort,
                ClosedRunNonConsumption::PreHwmAbort,
            ),
        ];
        for (disposition, expected) in cases {
            let before = index.clone();
            let decision = index.transition(fixture.input(disposition)).unwrap();
            assert_eq!(
                decision,
                ClosedRunTransition::NotConsumed(expected),
                "{disposition:?}"
            );
            assert_eq!(index, before, "{disposition:?}");
        }
        assert!(index.is_empty());
    }

    #[test]
    fn mutant_agent_signed_or_delegation_scoped_land_is_not_device_submission() {
        let mut fixture = fixture();
        fixture.action.delegation = fixture.grant_id.clone();
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::NotDeviceSubmission
        );
        assert_eq!(refusal.position, POSITION_SHAPE);
        assert_eq!(refusal.field, "action");
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_wrong_delegator_device_is_refused_without_consumption() {
        let mut fixture = fixture();
        fixture.device_facts.key_id = key48(90);
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::SignerMismatch);
        assert_eq!(refusal.position, POSITION_DEVICE);
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_inactive_agent_or_device_key_is_refused_at_current_scope() {
        let index = ClosedRunAdmission::default();

        let mut agent_inactive = fixture();
        agent_inactive.agent_facts.active_at_acceptance = false;
        let before = index.clone();
        let refusal = index
            .transition(agent_inactive.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::KeyNotValid {
                role: ClosedRunKeyRole::Agent
            }
        );
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);

        let mut device_expired = fixture();
        device_expired.device_facts.not_after_ms = 500;
        let refusal = index
            .transition(device_expired.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::KeyNotValid {
                role: ClosedRunKeyRole::DelegatorDevice
            }
        );
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_revoked_or_outside_window_delegation_does_not_consume() {
        let index = ClosedRunAdmission::default();
        let fixture = fixture();
        let before = index.clone();

        let mut revoked = fixture.input(RunAttemptDisposition::Land);
        revoked.delegation_revoked_at_acceptance = true;
        let refusal = index.transition(revoked).unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::DelegationRevoked);
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);

        let mut late = fixture.clone();
        late.acceptance = TimeIntervalMs::new(500, 1_000).unwrap();
        late.guard.guarded_acceptance = late.acceptance;
        let refusal = index
            .transition(late.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::DelegationWindow);
        assert_eq!(refusal.position, POSITION_CURRENT);
        assert_eq!(index, before);
    }

    #[test]
    fn at17_post_terminal_agent_operation_is_refused_and_leaves_usage_unchanged() {
        let mut fixture = fixture();
        fixture.terminal.post_terminal_agent_operations = 1;
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::PostTerminalOperation
        );
        assert_eq!(refusal.position, POSITION_TERMINAL);
        assert_eq!(refusal.field, "postTerminalAgentOperations");
        assert_eq!(index, before);
    }

    #[test]
    fn mutant_terminal_signed_by_wrong_party_is_refused() {
        let mut fixture = fixture();
        fixture.terminal.signer = fixture.device;
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::TerminalEvidenceInvalid
        );
        assert_eq!(refusal.position, POSITION_TERMINAL);
        assert_eq!(refusal.field, "signer");
        assert_eq!(index, before);
    }

    #[test]
    fn atc19_exact_retry_returns_original_after_expiry_or_revocation() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let plan = consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut later = fixture.clone();
        later.acceptance = TimeIntervalMs::new(1_000, 1_001).unwrap();
        later.device_facts.active_at_land = false;
        later.device_facts.not_after_ms = 1_000;
        later.agent_facts.active_at_acceptance = false;
        let mut retry_input = later.input(RunAttemptDisposition::Land);
        retry_input.delegation_revoked_at_acceptance = true;
        retry_input.guard = None;
        let retry = index.transition(retry_input).unwrap();

        assert_eq!(retry, ClosedRunTransition::Retry(plan.record().clone()));
        assert_eq!(index, before);
    }

    #[test]
    fn atc19_reduced_order_evidence_verdict_still_consumes_exact_terminal_once() {
        let mut fixture = fixture();
        fixture.guard.order_count_verified = false;
        fixture.guard.policy_level = 3;
        let mut index = ClosedRunAdmission::default();

        consume_first(&mut index, &fixture);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn mutant_guard_preimage_mismatch_is_refused_before_consumption() {
        let mut fixture = fixture();
        fixture.guard.consumption_key_preimage = vec![0xaa];
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);
        assert_eq!(refusal.position, POSITION_GUARD);
        assert_eq!(refusal.field, "consumptionKey");
        assert_eq!(index, before);
    }

    #[test]
    fn guard_verdict_cannot_be_reused_for_substituted_action_or_boundary() {
        let mut substituted = fixture();
        substituted.action.base_index += 1;
        let index = ClosedRunAdmission::default();
        let refusal = index
            .transition(substituted.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);
        assert_eq!(refusal.field, "candidate");

        let mut substituted = fixture();
        substituted.acceptance = TimeIntervalMs::new(300, 500).unwrap();
        let refusal = ClosedRunAdmission::default()
            .transition(substituted.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);

        let mut substituted = fixture();
        substituted.boundary.observed_count += 1;
        let refusal = ClosedRunAdmission::default()
            .transition(substituted.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::GuardMismatch);
        assert_eq!(refusal.field, "candidate");
    }

    #[test]
    fn consumed_key_conflict_precedes_expiry_or_revocation_checks() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        consume_first(&mut index, &fixture);
        let mut later = fixture.clone();
        later.action_id = typed(81);
        later.acceptance = TimeIntervalMs::new(1_000, 1_001).unwrap();
        let mut input = later.input(RunAttemptDisposition::Land);
        input.delegation_revoked_at_acceptance = true;
        input.guard = None;
        let refusal = index.transition(input).unwrap_err();
        assert!(matches!(
            refusal.kind,
            ClosedRunAdmissionErrorKind::RunAlreadyConsumed { .. }
        ));
        assert_eq!(refusal.conflict_http_status(), Some(409));
    }

    #[test]
    fn mutant_scope_drift_between_delegation_boundary_and_action_is_refused() {
        let mut fixture = fixture();
        fixture.boundary.ctx.policy_epoch = POLICY_EPOCH.saturating_add(1);
        let index = ClosedRunAdmission::default();
        let before = index.clone();
        let refusal = index
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::ScopeMismatch);
        assert_eq!(refusal.position, POSITION_SCOPE);
        assert_eq!(index, before);
    }

    #[test]
    fn restart_rebuild_preserves_original_consumption_and_reject_duplicate_replay() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let plan = consume_first(&mut index, &fixture);

        let rebuilt = ClosedRunAdmission::rebuild(vec![plan.record().clone()]).unwrap();
        assert_eq!(rebuilt, index);
        let retry = rebuilt
            .transition(fixture.input(RunAttemptDisposition::Land))
            .unwrap();
        assert_eq!(ClosedRunTransition::Retry(plan.record().clone()), retry);

        let mut replay = ClosedRunAdmission::default();
        replay.insert_replayed(plan.record().clone()).unwrap();
        let refusal = replay.insert_replayed(plan.record().clone()).unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::RebuildConflict);
        assert_eq!(refusal.position, POSITION_APPLY);
    }

    #[test]
    fn apply_conflict_cannot_overwrite_winning_action() {
        let fixture = fixture();
        let mut index = ClosedRunAdmission::default();
        let winner = consume_first(&mut index, &fixture);
        let before = index.clone();

        let mut alt_fixture = fixture;
        alt_fixture.action_id = typed(81);
        let ClosedRunTransition::Consume(losing) = ClosedRunAdmission::default()
            .transition(alt_fixture.input(RunAttemptDisposition::Land))
            .unwrap()
        else {
            panic!("alternate land must produce a plan");
        };
        let refusal = index.apply(&losing).unwrap_err();
        assert_eq!(refusal.kind, ClosedRunAdmissionErrorKind::ApplyConflict);
        assert_eq!(refusal.position, POSITION_APPLY);
        assert_eq!(index, before);
        assert_eq!(
            index.get(&winner.record().key).unwrap().action_id,
            winner.record().action_id
        );
    }
}
