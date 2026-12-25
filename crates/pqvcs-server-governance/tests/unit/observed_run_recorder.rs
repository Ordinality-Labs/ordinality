mod tests {
    use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
    use pqvcs_server_identity::agentrun::{TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
    use pqvcs_server_identity::agentrun_boundary::order_preimage;
    use pqvcs_server_identity::e5_attachment::PresentedOp;
    use pqvcs_server_identity::run_delegation_guard::{OP_RESCUE, OP_RUN_START};

    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::SignedHeader;
    use pqvcs_server_governance::observed_run_recorder::{
        InterruptedObservation, InterruptionCause, ObservationClose, ObservationProvenance,
        ObservationReceipt, ObservedBoundary, ObservedOperation, ObservedRunRecorder,
        RecorderConfig, RecorderError, RecorderErrorKind, RecorderFinish, RecorderState,
        MATCHES_DEVICE_BOUNDARY, OBSERVATION_INTERRUPTED,
    };
    use pqvcs_server_identity::agentrun_boundary::{verify_boundary, Evidence as BoundaryEvidence};
    use pqvcs_server_identity::e5_attachment::AgentSummary;

    // Feature: m4-server-core, Property AT-17/AT-C19: observed run recorder freezes live order/count and refuses reconstruction

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL: [u8; 16] = [2; 16];
    const REPO: [u8; 16] = [3; 16];
    const TARGET: [u8; 16] = [4; 16];
    const RUN: [u8; 16] = [5; 16];
    const DELEGATOR: [u8; 48] = [6; 48];
    const DEVICE: [u8; 48] = [7; 48];
    const AGENT: [u8; 48] = [8; 48];

    fn ctx() -> Ctx {
        Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET,
            policy_epoch: 7,
        }
    }

    fn config() -> RecorderConfig {
        RecorderConfig {
            ctx: ctx(),
            run: RUN,
            grant: bytes(1),
            delegator: DELEGATOR,
            agent_key: AGENT,
            native: HashAlg::Sha384,
            max_operations: 16,
        }
    }

    fn bytes(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn view(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: bytes(fill),
        }
    }

    fn hash(bytes: &[u8]) -> Vec<u8> {
        let acc = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |acc, byte| {
            (acc ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        acc.to_be_bytes().repeat(6)
    }

    fn operation(
        fill: u8,
        op_type: u64,
        signer: [u8; 48],
        previous: Option<u8>,
    ) -> ObservedOperation {
        let input_fill = if matches!(op_type, OP_RUN_START | TERMINAL_RUN_END | OP_RESCUE) {
            fill
        } else {
            fill.saturating_sub(1)
        };
        ObservedOperation {
            op: PresentedOp {
                id: bytes(fill),
                run: RUN,
                grant: bytes(1),
                delegator: DELEGATOR,
            },
            repo: REPO,
            signer,
            op_type,
            input_view: view(input_fill),
            output_view: view(fill),
            previous_signer_op: previous.map_or(vec![0; 48], bytes),
        }
    }

    fn start() -> ObservedOperation {
        operation(10, OP_RUN_START, AGENT, None)
    }

    fn middle(fill: u8, previous: u8) -> ObservedOperation {
        operation(fill, 2, AGENT, Some(previous))
    }

    fn terminal(close_type: u64, previous: u8) -> ObservedOperation {
        let (signer, chain_previous) = if close_type == TERMINAL_RUN_CLOSED {
            (DELEGATOR, None)
        } else {
            (AGENT, Some(previous))
        };
        operation(13, close_type, signer, chain_previous)
    }

    fn append(
        recorder: &mut ObservedRunRecorder,
        operation: ObservedOperation,
    ) -> ObservationReceipt {
        recorder
            .append(operation, ObservationProvenance::LiveAppend)
            .unwrap()
    }

    fn normal_recorder() -> ObservedRunRecorder {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        append(&mut recorder, middle(12, 11));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 12));
        recorder
    }

    fn signed_header() -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![DEVICE],
            profile_offset: 0,
        }
    }

    fn presented(ops: &[ObservedOperation]) -> Vec<PresentedOp> {
        ops.iter().map(|operation| operation.op.clone()).collect()
    }

    fn close_boundary(recorder: ObservedRunRecorder) -> ObservedBoundary {
        let RecorderFinish::Closed(boundary) = recorder.finish(&hash).unwrap() else {
            panic!("expected closed observation");
        };
        *boundary
    }

    #[test]
    fn at17_normal_run_end_produces_independent_expected_order_count_and_view() {
        let recorder = normal_recorder();
        let operations = recorder.operations().to_vec();
        let boundary = close_boundary(recorder);
        assert_eq!(boundary.close, ObservationClose::NormalRunEnd);
        assert_eq!(boundary.terminal_type, TERMINAL_RUN_END);
        assert_eq!(boundary.observed_count, 4);
        assert_eq!(boundary.start_op, bytes(10));
        assert_eq!(boundary.terminal_op, bytes(13));
        assert_eq!(boundary.final_view, view(13));
        assert_eq!(boundary.assurance(), MATCHES_DEVICE_BOUNDARY);
        let expected = hash(&order_preimage(&presented(&operations)).unwrap());
        assert_eq!(boundary.order_digest, expected);

        let agentrun = boundary.agentrun(signed_header());
        let payload_id = view(61);
        let summary = AgentSummary {
            run: RUN,
            grant: bytes(1),
            start_op: bytes(10),
            terminal_op: bytes(13),
            ops: presented(&operations)
                .iter()
                .map(|operation| operation.id.clone())
                .collect(),
            boundary: payload_id.clone(),
        };
        let evidence = BoundaryEvidence {
            summary: &summary,
            final_view: &view(13),
            payload_id: &payload_id,
            ops: &presented(&operations),
            terminal_type: TERMINAL_RUN_END,
        };
        assert_eq!(verify_boundary(&agentrun, &evidence, &hash), Ok(()));
    }

    #[test]
    fn at17_killed_run_closed_is_distinct_from_normal_run_end() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        let receipt = append(&mut recorder, terminal(TERMINAL_RUN_CLOSED, 11));
        assert_eq!(receipt.close, Some(ObservationClose::KilledRunClosed));
        let boundary = close_boundary(recorder);
        assert_eq!(boundary.close, ObservationClose::KilledRunClosed);
        assert_eq!(boundary.close.label(), "KilledRunClosed");
        assert_eq!(boundary.terminal_type, TERMINAL_RUN_CLOSED);
        assert_eq!(boundary.observed_count, 3);
    }

    #[test]
    fn at17_interrupted_observation_is_reported_without_a_boundary() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        recorder
            .mark_interrupted(InterruptionCause::RecorderRestarted, 1)
            .unwrap();
        let error = recorder
            .append(middle(11, 10), ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(error.kind, RecorderErrorKind::ObservationInterrupted);
        let finish = recorder.finish(&hash).unwrap();
        assert_eq!(
            finish,
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderRestarted,
                position: 1,
                observed_prefix_len: 1,
            })
        );
        let RecorderFinish::Interrupted(interrupted) = finish else {
            panic!("expected interruption");
        };
        assert_eq!(interrupted.assurance(), OBSERVATION_INTERRUPTED);
    }

    #[test]
    fn atc19_broken_agent_chain_marks_observation_interrupted_without_padding() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let error = recorder
            .append(middle(11, 99), ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::SignerChainInterrupted,
                field: "previous_signer_op",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1, "the gap operation is not padded in");
        assert_eq!(
            recorder.state(),
            RecorderState::Interrupted(InterruptedObservation {
                cause: InterruptionCause::SignerChainGap,
                position: 1,
                observed_prefix_len: 1,
            })
        );
        assert!(matches!(
            recorder.finish(&hash),
            Ok(RecorderFinish::Interrupted(_))
        ));
    }

    #[test]
    fn atc19_retrospective_reconstruction_is_refused_and_does_not_extend_state() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let error = recorder
            .append(middle(11, 10), ObservationProvenance::ReplayedOrPresented)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::RetrospectiveReconstruction,
                field: "provenance",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
        assert_eq!(recorder.state(), RecorderState::Open);
        append(&mut recorder, middle(11, 10));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 11));
        assert_eq!(close_boundary(recorder).observed_count, 3);
    }

    #[test]
    fn atc19_post_terminal_append_is_refused_without_mutating_the_frozen_close() {
        let mut recorder = normal_recorder();
        let error = recorder
            .append(
                operation(14, 2, AGENT, Some(13)),
                ObservationProvenance::LiveAppend,
            )
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::PostTerminalOperation,
                field: "state",
                position: 4,
            }
        );
        let boundary = close_boundary(recorder);
        assert_eq!(boundary.observed_count, 4);
        assert_eq!(boundary.terminal_op, bytes(13));
    }

    #[test]
    fn atc19_order_digest_is_execution_order_not_a_sorted_set() {
        let forward = close_boundary(normal_recorder()).order_digest;
        let mut swapped = ObservedRunRecorder::new(config()).unwrap();
        append(&mut swapped, start());
        append(&mut swapped, middle(12, 10));
        append(&mut swapped, middle(11, 12));
        append(&mut swapped, terminal(TERMINAL_RUN_END, 11));
        let reverse = close_boundary(swapped).order_digest;
        assert_ne!(forward, reverse);
    }

    #[test]
    fn first_live_operation_must_be_run_start_or_the_prefix_is_indeterminate() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        let error = recorder
            .append(middle(11, 10), ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::MissingRunStart,
                field: "op_type",
                position: 0,
            }
        );
        assert_eq!(recorder.len(), 0);
        assert!(matches!(
            recorder.state(),
            RecorderState::Interrupted(InterruptedObservation {
                cause: InterruptionCause::MissingRunStart,
                ..
            })
        ));
    }

    #[test]
    fn invalid_first_offers_leave_recorder_ready_for_genuine_start() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        let wrong_signer = ObservedOperation {
            signer: DEVICE,
            ..middle(11, 10)
        };
        assert_eq!(
            recorder
                .append(wrong_signer, ObservationProvenance::LiveAppend)
                .unwrap_err()
                .kind,
            RecorderErrorKind::InvalidRunOperation
        );
        assert_eq!(recorder.state(), RecorderState::Open);

        let mut unknown = start();
        unknown.op_type = 99;
        assert_eq!(
            recorder
                .append(unknown, ObservationProvenance::LiveAppend)
                .unwrap_err()
                .kind,
            RecorderErrorKind::InvalidRunOperation
        );
        assert_eq!(recorder.state(), RecorderState::Open);
        assert!(recorder.is_empty());
        append(&mut recorder, start());
        append(&mut recorder, terminal(TERMINAL_RUN_END, 10));
        assert_eq!(close_boundary(recorder).observed_count, 2);
    }

    #[test]
    fn operation_from_another_repository_is_refused_without_state_change() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        let foreign = ObservedOperation {
            repo: [9; 16],
            ..start()
        };
        assert_eq!(
            recorder
                .append(foreign, ObservationProvenance::LiveAppend)
                .unwrap_err()
                .kind,
            RecorderErrorKind::ScopeMismatch
        );
        assert_eq!(recorder.state(), RecorderState::Open);
        assert!(recorder.is_empty());
        append(&mut recorder, start());
        append(&mut recorder, terminal(TERMINAL_RUN_END, 10));
        assert_eq!(close_boundary(recorder).ctx.repo, Some(REPO));
    }

    #[test]
    fn final_operation_slot_is_reserved_for_terminal() {
        for limit in [2, 3] {
            for terminal_type in [TERMINAL_RUN_END, TERMINAL_RUN_CLOSED] {
                let mut bounded = config();
                bounded.max_operations = limit;
                let mut recorder = ObservedRunRecorder::new(bounded).unwrap();
                append(&mut recorder, start());
                let previous = if limit == 3 {
                    append(&mut recorder, middle(11, 10));
                    11
                } else {
                    10
                };
                let prefix = recorder.operations().to_vec();
                assert_eq!(
                    recorder
                        .append(middle(12, previous), ObservationProvenance::LiveAppend)
                        .unwrap_err()
                        .kind,
                    RecorderErrorKind::BoundExceeded
                );
                assert_eq!(recorder.operations(), prefix);
                assert_eq!(recorder.state(), RecorderState::Open);
                let receipt = append(&mut recorder, terminal(terminal_type, previous));
                assert_eq!(receipt.sequence as usize, limit - 1);
                let boundary = close_boundary(recorder);
                assert_eq!(boundary.observed_count as usize, limit);
                assert_eq!(boundary.terminal_type, terminal_type);
            }
        }
    }

    #[test]
    fn failed_middle_receipt_is_excluded_from_intact_prefix() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 1)
            .unwrap();
        assert_eq!(recorder.operations().len(), 1);
        assert_eq!(
            recorder.finish(&hash).unwrap(),
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 1,
                observed_prefix_len: 1
            })
        );
    }

    #[test]
    fn failed_terminal_receipt_is_not_reported_as_a_durable_close() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 11));
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 2)
            .unwrap();
        assert_eq!(recorder.operations().len(), 2);
        assert_eq!(
            recorder.finish(&hash).unwrap(),
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 2,
                observed_prefix_len: 2
            })
        );
    }

    #[test]
    fn torn_durable_suffix_is_discarded_and_prefix_cannot_exceed_sequence() {
        let mut recorder = normal_recorder();
        let operations = recorder.operations().to_vec();
        assert_eq!(
            recorder
                .mark_interrupted(InterruptionCause::RecorderStateTorn, 5)
                .unwrap_err()
                .kind,
            RecorderErrorKind::MalformedInput
        );
        assert_eq!(recorder.operations(), operations);
        assert_eq!(
            recorder.state(),
            RecorderState::Closed(ObservationClose::NormalRunEnd)
        );
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 1)
            .unwrap();
        assert_eq!(recorder.operations(), &operations[..1]);
        assert_eq!(
            recorder.finish(&hash).unwrap(),
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 1,
                observed_prefix_len: 1
            })
        );
    }

    #[test]
    fn terminal_signer_roles_and_scope_are_enforced_before_append() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let wrong_signer = terminal(TERMINAL_RUN_END, 10);
        let wrong_signer = ObservedOperation {
            signer: DEVICE,
            ..wrong_signer
        };
        let error = recorder
            .append(wrong_signer, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::InvalidRunOperation,
                field: "signer",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);

        let mut foreign = middle(11, 10);
        foreign.op.run = [9; 16];
        let error = recorder
            .append(foreign, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::ScopeMismatch,
                field: "run",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
    }

    #[test]
    fn invalid_operation_type_and_view_link_mutants_are_refused_at_exact_position() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());

        let mut unknown = middle(11, 10);
        unknown.op_type = 99;
        let error = recorder
            .append(unknown, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::InvalidRunOperation,
                field: "op_type",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
        assert_eq!(recorder.state(), RecorderState::Open);

        let mut bad_end = terminal(TERMINAL_RUN_END, 10);
        bad_end.input_view = view(99);
        let error = recorder
            .append(bad_end, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::InvalidRunOperation,
                field: "input_view",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
        assert_eq!(recorder.state(), RecorderState::Open);

        append(&mut recorder, middle(11, 10));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 11));
        assert_eq!(close_boundary(recorder).observed_count, 3);
    }

    #[test]
    fn closed_but_torn_recorder_state_is_interrupted_before_sealing() {
        let mut recorder = normal_recorder();
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 4)
            .unwrap();
        assert_eq!(
            recorder.state(),
            RecorderState::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 4,
                observed_prefix_len: 4,
            })
        );
        assert!(matches!(
            recorder.finish(&hash),
            Ok(RecorderFinish::Interrupted(_))
        ));
    }

    #[test]
    fn open_observation_cannot_be_finalized_as_closed_evidence() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let error = recorder.finish(&hash).unwrap_err();
        assert_eq!(error.kind, RecorderErrorKind::ObservationOpen);
    }

    #[test]
    fn malformed_widths_and_hash_width_are_refused() {
        let mut bad_config = config();
        bad_config.grant = vec![1; 47];
        assert_eq!(
            ObservedRunRecorder::new(bad_config).unwrap_err().kind,
            RecorderErrorKind::MalformedInput
        );

        let recorder = normal_recorder();
        let error = recorder.finish(&|bytes| bytes.to_vec()).unwrap_err();
        assert_eq!(error.kind, RecorderErrorKind::HashWidthMismatch);
    }
}
