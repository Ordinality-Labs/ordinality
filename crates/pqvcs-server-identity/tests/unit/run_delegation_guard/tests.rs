use super::*;

#[test]
fn positive_full_closed_run_land() {
    let fixture = fixture();
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
    assert_eq!(verdict.policy_level, 2);
    assert!(verdict.content_available);
    assert!(!verdict.independent_human());
    assert_eq!(verdict.observation(), "MatchesDeviceBoundary");
    assert!(!verdict.consumption_key_preimage.is_empty());
}

#[test]
fn positive_reduced_level_does_not_claim_order_count() {
    let fixture = reduced_fixture();
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(!verdict.order_count_verified);
    assert_eq!(verdict.policy_level, 3);
    assert_eq!(verdict.observation(), "MatchesDeviceBoundary");
}

#[test]
fn mutant_human_summary_cannot_attest_agent_run() {
    let mut fixture = fixture();
    fixture.summary.body = Body::Human { op_head: bytes(10) };
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::ObservationLevelMismatch
    );
}

#[test]
fn mutant_revoked_grant_fails() {
    let mut fixture = fixture();
    let revocation = revocation_record();
    fixture.revocations = vec![RevocationEvidence {
        record: revocation,
        position: 3,
    }];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationRevoked);
    assert_eq!(error.position(), 0);
}

#[test]
fn unrelated_or_wrong_context_revocation_does_not_revoke() {
    let mut fixture = fixture();
    let mut unrelated = revocation_record();
    unrelated.grant.digest = bytes(2);
    let mut wrong_context = revocation_record();
    wrong_context.ctx.repo = [99; 16];
    fixture.revocations = vec![
        RevocationEvidence {
            record: unrelated,
            position: 3,
        },
        RevocationEvidence {
            record: wrong_context,
            position: 4,
        },
    ];
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_late_grant_order_fails() {
    let fixture = fixture();
    let mut input = fixture.input();
    input.grant_position = 10;
    let error = guard_closed_agent_land(input).unwrap_err();
    assert_eq!(error.kind(), GuardFailureKind::DelegationNotOrdered);
}

#[test]
fn mutant_outside_window_fails() {
    let fixture = fixture();
    let mut input = fixture.input();
    input.acceptance = TimeIntervalMs::new(1_000, 1_000).unwrap();
    let error = guard_closed_agent_land(input).unwrap_err();
    assert_eq!(error.kind(), GuardFailureKind::DelegationWindow);
}

#[test]
fn mutant_decision_verb_fails_at_exact_position() {
    let mut fixture = fixture();
    fixture.delegation.scopes[0]
        .action_types
        .push(ActionType::Approval);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ForbiddenActionType);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_wrong_run_fails_scope() {
    let mut fixture = fixture();
    fixture.delegation.run_id = [10; 16].to_vec();
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_wrong_workload_fails_scope() {
    let mut fixture = fixture();
    fixture.action.device_or_workload = b"attempt:0123456789abcdef0123456789abcdef".to_vec();
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_out_of_scope_actual_delta_path_fails() {
    let mut fixture = fixture();
    fixture.delta.entries[0].path = b"docs/lib.rs".to_vec();
    fixture.action.scope.paths = vec![b"docs/lib.rs".to_vec()];
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_undeclared_out_of_scope_actual_delta_path_fails() {
    let mut fixture = fixture();
    fixture.delta.entries.push(delta_entry(b"docs/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ScopeMismatch);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_declared_action_path_outside_delegation_fails() {
    let mut fixture = fixture();
    fixture.action.scope.paths = vec![b"docs/lib.rs".to_vec()];
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn actual_delta_controls_even_when_declared_paths_are_narrower() {
    let mut fixture = fixture();
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_policy_hard_denies_rename_source() {
    let mut fixture = fixture();
    fixture.delta.entries[0] = ResultDeltaEntry {
        path: b"src/new.rs".to_vec(),
        before_kind: ResultObjectKind::Blob,
        after_kind: ResultObjectKind::Blob,
        change: ResultDeltaKind::Rename,
        rename_source: Some(b"src/old.rs".to_vec()),
        bytes_changed: 0,
    };
    fixture.action.scope.paths = vec![b"src/new.rs".to_vec(), b"src/old.rs".to_vec()];
    fixture.policy.rules.insert(
        0,
        Rule::Grant {
            purpose: PURPOSE_LAND_BIT,
            account: ACCOUNT,
            pattern: b"src/old.rs".to_vec(),
            effect: GRANT_HARD_DENY,
        },
    );
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::PolicyHardDeny);
}

#[test]
fn mutant_whole_repo_grant_requires_explicit_policy_grant() {
    let mut fixture = fixture();
    fixture.delegation.scopes[0].path_patterns = vec![b"**".to_vec()];
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::WholeRepoNotGranted
    );
}

#[test]
fn positive_explicit_whole_repo_policy_grant() {
    let mut fixture = fixture();
    fixture.delegation.scopes[0].path_patterns = vec![b"**".to_vec()];
    fixture.policy.rules[0] = Rule::Grant {
        purpose: PURPOSE_LAND_BIT,
        account: ACCOUNT,
        pattern: b"**".to_vec(),
        effect: GRANT_ALLOW,
    };
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_non_delegator_submission_device_fails() {
    let mut fixture = fixture();
    fixture.device.key_id = [90; 48];
    fixture.device.signed_header_key_ids = vec![[90; 48]];
    fixture.action.actor_key = [90; 48];
    fixture.action.signed_header = rec_header([90; 48]);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_action_carrying_agent_grant_run_is_not_device_submission() {
    let mut fixture = fixture();
    fixture.action.delegation = bytes(1);
    fixture.action.run = RUN.to_vec();
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::NotDeviceSubmission
    );
}

#[test]
fn mutant_observer_not_prior_enrolled_fails() {
    let mut fixture = fixture();
    fixture.observer.enrolled_before_run = false;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::NotEnrolled);
}

#[test]
fn mutant_expired_device_key_fails() {
    let mut fixture = fixture();
    fixture.device.not_after_ms = 500;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::KeyNotValid);
}

#[test]
fn mutant_post_terminal_agent_write_fails() {
    let mut fixture = fixture();
    fixture.terminal.post_terminal_agent_operations = 1;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::PostTerminalOperation
    );
}

#[test]
fn mutant_device_signed_run_end_fails() {
    let mut fixture = fixture();
    fixture.terminal.signer = DEVICE;
    fixture.ops[3].signer = DEVICE;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::TerminalEvidenceInvalid
    );
}

#[test]
fn mutant_missing_terminal_fails() {
    let mut fixture = fixture();
    fixture.ops.pop();
    fixture.ops[1].op_type = 2;
    fixture.summary = summary(&fixture.ops, fixture.boundary_id.clone());
    fixture.boundary = boundary(&fixture.ops);
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::TerminalEvidenceInvalid
    );
}

#[test]
fn mutant_wrong_order_digest_fails_boundary() {
    let mut fixture = fixture();
    fixture.boundary.order_digest = bytes(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
    assert_eq!(error.detail(), Some("orderDigest"));
}

#[test]
fn mutant_wrong_e5_order_fails_exact_position() {
    let mut fixture = fixture();
    if let Body::Agent(agent) = &mut fixture.summary.body {
        agent.ops.swap(1, 2);
    }
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("order"));
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_wrong_input_slot_fails_exact_position() {
    let mut fixture = fixture();
    fixture.action.inputs[1] = TypedId::sha384_filled(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("summaryInput"));
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_extra_input_fails() {
    let mut fixture = fixture();
    fixture.action.inputs.push(TypedId::sha384_filled(99));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("inputCount"));
}

#[test]
fn mutant_unknown_required_policy_evidence_blocks_land() {
    let mut fixture = fixture();
    fixture.evidence[0].state = RequiredEvidenceState::Unknown;
    let error = fixture.failure();
    assert_eq!(
        error.kind(),
        GuardFailureKind::UnknownRequiredPolicyEvidence
    );
    assert_eq!(error.position(), 0);
}

#[test]
fn mutant_full_summary_at_reduced_policy_fails() {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 3;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::ObservationLevelMismatch
    );
}

#[test]
fn mutant_reduced_boundary_terminal_mismatch_fails() {
    let mut fixture = reduced_fixture();
    fixture.boundary.terminal_op = bytes(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
    assert_eq!(error.detail(), Some("terminalOp"));
}

#[test]
fn reduced_level_does_not_verify_order_or_count() {
    let mut fixture = reduced_fixture();
    fixture.boundary.observed_count = 99;
    fixture.boundary.order_digest = bytes(99);
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn positive_device_run_closed_terminal() {
    let mut fixture = fixture();
    fixture.terminal.close_type = TERMINAL_RUN_CLOSED;
    fixture.terminal.signer = DEVICE;
    fixture.ops[3].op_type = TERMINAL_RUN_CLOSED;
    fixture.ops[3].signer = DEVICE;
    fixture.boundary.terminal_type = TERMINAL_RUN_CLOSED;
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
}

#[test]
fn positive_distinct_authorized_observer() {
    let mut fixture = fixture();
    let observer_key = [22; 48];
    fixture.observer = DeviceKeyFacts {
        key_id: observer_key,
        signed_header_key_ids: vec![observer_key],
        enrolled_before_run: true,
        active_at_land: true,
        not_after_ms: 2_000,
        authorized_observer_for_run: true,
    };
    fixture.boundary.signed_header = rec_header(observer_key);
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_unauthorized_alternate_observer_fails() {
    let mut fixture = fixture();
    let observer_key = [22; 48];
    fixture.observer = DeviceKeyFacts {
        key_id: observer_key,
        signed_header_key_ids: vec![observer_key],
        enrolled_before_run: true,
        active_at_land: true,
        not_after_ms: 2_000,
        authorized_observer_for_run: false,
    };
    fixture.boundary.signed_header = rec_header(observer_key);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_submission_device_not_prior_enrolled_fails() {
    let mut fixture = fixture();
    fixture.device.enrolled_before_run = false;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::NotEnrolled);
}

#[test]
fn mutant_boundary_observer_header_fails() {
    let mut fixture = fixture();
    fixture.boundary.signed_header = rec_header([22; 48]);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_agent_operation_signer_fails_exact_position() {
    let mut fixture = fixture();
    fixture.ops[1].signer = DEVICE;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::AgentKeyMismatch);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_missing_run_start_fails() {
    let mut fixture = fixture();
    fixture.ops[0].op_type = 2;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::RunStartMissing);
}

#[test]
fn mutant_terminal_then_agent_write_fails_exact_position() {
    let mut fixture = fixture();
    fixture.ops.push(op(14, 2, AGENT));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::PostTerminalOperation);
    assert_eq!(error.position(), 3);
}

#[test]
fn mutant_dropped_presented_tail_fails_count_or_order() {
    let mut fixture = fixture();
    fixture.ops.remove(2);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert!(matches!(error.detail(), Some("count" | "last" | "order")));
}

#[test]
fn mutant_boundary_payload_id_fails_exact_field() {
    let mut fixture = fixture();
    fixture.boundary_id = TypedId::sha384_filled(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::BoundaryMismatch);
    assert_eq!(error.detail(), Some("boundaryPayload"));
}

#[test]
fn mutant_final_view_output_fails() {
    let mut fixture = fixture();
    fixture.action.outputs[0] = TypedId::sha384_filled(99);
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::EvidenceMismatch);
    assert_eq!(error.detail(), Some("finalView"));
}

#[test]
fn mutant_malformed_deny_pattern_fails_before_agent_writes() {
    let mut fixture = fixture();
    fixture.delegation.deny_patterns = vec![b"src/embedded**x".to_vec()];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::MalformedInput);
    assert_eq!(error.position(), 0);
    assert_eq!(error.detail(), Some("denyPattern"));
}

#[test]
fn at16_positive_budgeted_grant_at_exact_limits_passes() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.delegation.max_bytes = 10;
    fixture.delegation.max_operations = 3;
    fixture.delegation.deny_patterns = vec![b"src/generated/**".to_vec()];
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
}

#[test]
fn at16_mutant_file_budget_fails_at_first_excess_actual_entry() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationFilesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at16_mutant_delete_budget_fails_at_first_excess_actual_entry() {
    let mut fixture = fixture();
    fixture.delegation.max_deletes = 1;
    fixture.delta.entries = vec![
        ResultDeltaEntry {
            before_kind: ResultObjectKind::Blob,
            after_kind: ResultObjectKind::Absent,
            change: ResultDeltaKind::Delete,
            ..delta_entry(b"src/one.rs")
        },
        ResultDeltaEntry {
            before_kind: ResultObjectKind::Blob,
            after_kind: ResultObjectKind::Absent,
            change: ResultDeltaKind::Delete,
            ..delta_entry(b"src/two.rs")
        },
    ];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationDeletesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at16_mutant_byte_budget_fails_at_first_excess_actual_entry() {
    let mut fixture = fixture();
    fixture.delegation.max_bytes = 15;
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationBytesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at16_mutant_operation_budget_fails_on_actual_count() {
    let mut fixture = fixture();
    fixture.delegation.max_operations = 2;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationOperationsExceeded);
    assert_eq!(error.position(), 0);
}

#[test]
fn at16_mutant_deny_pattern_matches_actual_result_path() {
    let mut fixture = fixture();
    fixture.delta.entries[0].path = b"src/generated/output.rs".to_vec();
    fixture.delegation.deny_patterns = vec![b"src/generated/**".to_vec()];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationDeniedPath);
    assert_eq!(error.position(), 0);
    assert_eq!(error.detail(), Some("path"));
}

#[test]
fn at16_mutant_deny_pattern_matches_actual_rename_source() {
    let mut fixture = fixture();
    fixture.delta.entries[0] = ResultDeltaEntry {
        path: b"src/new.rs".to_vec(),
        before_kind: ResultObjectKind::Blob,
        after_kind: ResultObjectKind::Blob,
        change: ResultDeltaKind::Rename,
        rename_source: Some(b"src/old.rs".to_vec()),
        bytes_changed: 0,
    };
    fixture.delegation.deny_patterns = vec![b"src/old.rs".to_vec()];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationDeniedPath);
    assert_eq!(error.position(), 0);
    assert_eq!(error.detail(), Some("renameSource"));
}

#[test]
fn at16_mutant_decision_verb_still_fails_with_budgeted_grant() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.delegation.scopes[0].action_types = vec![ActionType::Land, ActionType::Approval];
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ForbiddenActionType);
    assert_eq!(error.position(), 1);
}

#[test]
fn at17_post_terminal_write_still_fails_with_budgeted_grant() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.terminal.post_terminal_agent_operations = 1;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::PostTerminalOperation
    );
}

#[test]
fn at20_budget_uses_actual_result_not_declared_action_paths() {
    let mut fixture = fixture();
    fixture.delegation.max_files = 1;
    fixture.action.scope.paths.clear();
    fixture
        .delta
        .entries
        .push(delta_entry(b"src/undeclared.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::DelegationFilesExceeded);
    assert_eq!(error.position(), 1);
}

#[test]
fn at20_byte_accounting_overflow_is_malformed_actual_result() {
    let mut fixture = fixture();
    fixture.delegation.max_bytes = u64::MAX;
    fixture.delta.entries[0].bytes_changed = u64::MAX;
    fixture.delta.entries.push(delta_entry(b"src/extra.rs"));
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_policy_default_denies_wrong_account() {
    let mut fixture = fixture();
    fixture.policy.rules[0] = Rule::Grant {
        purpose: PURPOSE_LAND_BIT,
        account: [99; 16],
        pattern: b"src/**".to_vec(),
        effect: GRANT_ALLOW,
    };
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::PolicyDefaultDeny
    );
}

#[test]
fn mutant_wrong_repository_fails_scope() {
    let mut fixture = fixture();
    fixture.action.scope.repo_id = [99; 16];
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_non_land_action_fails_device_submission_shape() {
    let mut fixture = fixture();
    fixture.action.action_type = 2;
    assert_eq!(
        fixture.failure().kind(),
        GuardFailureKind::NotDeviceSubmission
    );
}

#[test]
fn mutant_wrong_native_width_fails() {
    let mut fixture = fixture();
    fixture.summary_id.digest.truncate(47);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::MalformedInput);
}

#[test]
fn positive_full_content_policy_level() {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 4;
    let verdict = guard_closed_agent_land(fixture.input()).unwrap();
    assert!(verdict.order_count_verified);
    assert!(verdict.content_available);
    assert_eq!(verdict.policy_level, 4);
}

#[test]
fn mutant_unverified_required_policy_evidence_blocks_land() {
    let mut fixture = fixture();
    fixture.evidence[0].state = RequiredEvidenceState::MissingOrUnverified;
    let error = fixture.failure();
    assert_eq!(
        error.kind(),
        GuardFailureKind::MissingRequiredPolicyEvidence
    );
    assert_eq!(error.position(), 0);
}

#[test]
fn mutant_malformed_actual_delta_shape_fails_exact_position() {
    let mut fixture = fixture();
    fixture.delta.entries[0].before_kind = ResultObjectKind::Blob;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
    assert_eq!(error.position(), 0);
}

#[test]
fn later_revocation_does_not_retroactively_change_prestate() {
    let mut fixture = fixture();
    let revocation = revocation_record();
    fixture.revocations = vec![RevocationEvidence {
        record: revocation,
        position: 11,
    }];
    assert!(guard_closed_agent_land(fixture.input()).is_ok());
}

#[test]
fn mutant_invalid_intermediate_operation_type_fails_exact_position() {
    let mut fixture = fixture();
    fixture.ops[1].op_type = 1;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::InvalidRunOperation);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_duplicate_run_start_inside_run_fails() {
    let mut fixture = fixture();
    fixture.ops[1].op_type = OP_RUN_START;
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::InvalidRunOperation);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_full_content_level_without_evaluated_evidence_fails_unknown() {
    let mut fixture = fixture();
    fixture.policy.e5_agent = 4;
    fixture.evidence.clear();
    let error = fixture.failure();
    assert_eq!(
        error.kind(),
        GuardFailureKind::UnknownRequiredPolicyEvidence
    );
    assert_eq!(error.position(), 0);
}

#[test]
fn mutant_boundary_context_epoch_fails_scope() {
    let mut fixture = fixture();
    fixture.boundary.ctx.policy_epoch = 8;
    assert_eq!(fixture.failure().kind(), GuardFailureKind::ScopeMismatch);
}

#[test]
fn mutant_case_colliding_delta_paths_fail() {
    let mut fixture = fixture();
    fixture.delta.entries.push(delta_entry(b"src/LIB.rs"));
    fixture.action.scope.paths.push(b"src/LIB.rs".to_vec());
    let error = fixture.failure();
    assert_eq!(error.kind(), GuardFailureKind::ResultDeltaMalformed);
    assert_eq!(error.position(), 1);
}

#[test]
fn mutant_post_terminal_agent_signed_land_fails() {
    let mut fixture = fixture();
    fixture.action.actor_key = AGENT;
    fixture.action.signed_header = rec_header(AGENT);
    assert_eq!(fixture.failure().kind(), GuardFailureKind::SignerMismatch);
}

#[test]
fn mutant_noncanonical_reduced_summary_list_fails() {
    let mut fixture = reduced_fixture();
    if let Body::Reduced(agent) = &mut fixture.summary.body {
        agent.ops = vec![bytes(10)];
    }
    assert_eq!(fixture.failure().kind(), GuardFailureKind::MalformedInput);
}

#[test]
fn path_pattern_reference_cases() {
    assert!(path_pattern_matches(b"src/**", b"src/lib.rs"));
    assert!(path_pattern_matches(b"src/**", b"src/a/b.rs"));
    assert!(path_pattern_matches(b"src/**", b"src"));
    assert!(path_pattern_matches(b"docs/*.md", b"docs/README.md"));
    assert!(!path_pattern_matches(b"docs/*.md", b"docs/a/b.md"));
    assert!(!path_pattern_matches(b"docs/*.md", b"docs/readme.MD"));
    assert!(path_pattern_matches(b"**", b"any/path"));
    assert!(valid_guard_path(b"docs/file?.md", true));
    assert!(!valid_guard_path(b"docs/file?.md", false));
    assert!(!valid_guard_path(b"src/CON.rs", false));
    assert!(!valid_guard_path(b"src/embedded**x", true));
}
