mod tests {
    use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};

    use pqvcs_server_identity::e5_attachment::{
        check_inputs, verify_ordered, AttachmentError, Body, E5Summary, Expect, Mismatch,
        PresentedOp, Verified, KIND_AGENT, KIND_REDUCED,
    };
    use pqvcs_wire_test_support::rec_codec as e;

    // Feature: m4-server-core, Property AT-C19: E5 ordered attachment refuses dropped tails and swaps

    const DELEGATOR: [u8; 48] = [0xd; 48];

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo: [2; 16],
            native: HashAlg::Sha384,
        }
    }

    fn id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn op(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn presented(fills: &[u8]) -> Vec<PresentedOp> {
        fills
            .iter()
            .map(|fill| PresentedOp {
                id: op(*fill),
                run: [3; 16],
                grant: op(7),
                delegator: DELEGATOR,
            })
            .collect()
    }

    fn agent_bytes(kind: u64, fills: &[u8]) -> Vec<u8> {
        let list: Vec<Vec<u8>> = fills.iter().map(|f| e::b(&op(*f))).collect();
        [
            e::u(kind),
            e::d(1),
            e::d(2),
            e::d(3),
            e::b(&op(7)),
            e::b(&op(10)),
            e::b(&op(13)),
            e::id384(9),
            e::list(&list),
            e::id384(8),
        ]
        .concat()
    }

    fn summary(fills: &[u8]) -> E5Summary {
        E5Summary::decode(&agent_bytes(KIND_AGENT, fills), &expect()).unwrap()
    }

    const RUN: &[u8] = &[10, 11, 12, 11, 13];

    #[test]
    fn kinds_roundtrip() {
        let agent = agent_bytes(KIND_AGENT, RUN);
        assert_eq!(
            E5Summary::decode(&agent, &expect())
                .unwrap()
                .encode()
                .unwrap(),
            agent
        );
        let reduced = agent_bytes(KIND_REDUCED, &[]);
        assert!(matches!(
            E5Summary::decode(&reduced, &expect()).unwrap().body,
            Body::Reduced(_)
        ));
        let human = [e::u(1), e::d(1), e::d(2), e::b(&op(5)), e::id384(9)].concat();
        let full = [
            e::u(4),
            e::d(1),
            e::d(2),
            e::b(&op(5)),
            e::id384(9),
            e::list(&[e::b(&op(4)), e::b(&op(5))]),
        ]
        .concat();
        for bytes in [human, full] {
            assert_eq!(
                E5Summary::decode(&bytes, &expect())
                    .unwrap()
                    .encode()
                    .unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn decode_negatives_have_exact_positions() {
        let ok = agent_bytes(KIND_AGENT, RUN);
        let mut kind = ok.clone();
        kind[7] = 5;
        assert_eq!(
            E5Summary::decode(&kind, &expect()),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 7))
        );
        let foreign = Expect {
            domain: [9; 16],
            ..expect()
        };
        assert_eq!(
            E5Summary::decode(&ok, &foreign),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 12))
        );
        // reduced with a list, agent with an empty list
        let reduced_list = agent_bytes(KIND_REDUCED, RUN);
        assert_eq!(
            E5Summary::decode(&reduced_list, &expect())
                .unwrap_err()
                .kind,
            RecordErrorKind::InvalidValue
        );
        let empty_agent = agent_bytes(KIND_AGENT, &[]);
        assert_eq!(
            E5Summary::decode(&empty_agent, &expect()).unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );
        // op of the wrong width
        let bad = [e::u(1), e::d(1), e::d(2), e::b(&[5; 47]), e::id384(9)].concat();
        assert_eq!(
            E5Summary::decode(&bad, &expect()),
            Err(RecordError::new(RecordErrorKind::Malformed, 8 + 20 + 20))
        );
        let mut trailing = ok;
        trailing.push(0);
        assert_eq!(
            E5Summary::decode(&trailing, &expect()).unwrap_err().kind,
            RecordErrorKind::TrailingBytes
        );
    }

    #[test]
    fn positive_ordered_match_and_repeats_are_kept() {
        let s = summary(RUN);
        assert_eq!(
            verify_ordered(&s, &presented(RUN), &id(9), &DELEGATOR),
            Ok(Verified::OrderAndCount)
        );
    }

    #[test]
    fn dropped_tail_and_swap_fail_even_with_matching_final_view() {
        let s = summary(RUN);
        let err = |ops: &[PresentedOp]| verify_ordered(&s, ops, &id(9), &DELEGATOR).unwrap_err();
        let tail = presented(&RUN[..4]);
        assert_eq!(err(&tail), attachment_err(Mismatch::Count, 4));
        let head = presented(&RUN[1..]);
        assert_eq!(err(&head), attachment_err(Mismatch::Count, 4));
        let swapped = presented(&[10, 12, 11, 11, 13]);
        assert_eq!(err(&swapped), attachment_err(Mismatch::Order, 1));
        let wrong_first = presented(&[99, 11, 12, 11, 13]);
        assert_eq!(err(&wrong_first), attachment_err(Mismatch::First, 0));
        let wrong_last = presented(&[10, 11, 12, 11, 99]);
        assert_eq!(err(&wrong_last), attachment_err(Mismatch::Last, 4));
        assert_eq!(err(&[]), attachment_err(Mismatch::Count, 0));
    }

    #[test]
    fn run_grant_delegator_and_view_are_each_checked() {
        let s = summary(RUN);
        let mut ops = presented(RUN);
        ops[2].run = [4; 16];
        assert_eq!(
            verify_ordered(&s, &ops, &id(9), &DELEGATOR),
            Err(attachment_err(Mismatch::Run, 2))
        );
        let mut ops = presented(RUN);
        ops[3].grant = op(8);
        assert_eq!(
            verify_ordered(&s, &ops, &id(9), &DELEGATOR),
            Err(attachment_err(Mismatch::Grant, 3))
        );
        let mut ops = presented(RUN);
        ops[1].delegator = [0xe; 48];
        assert_eq!(
            verify_ordered(&s, &ops, &id(9), &DELEGATOR),
            Err(attachment_err(Mismatch::Delegator, 1))
        );
        assert_eq!(
            verify_ordered(&s, &presented(RUN), &id(1), &DELEGATOR),
            Err(attachment_err(Mismatch::FinalView, 0))
        );
        assert_eq!(
            verify_ordered(&s, &presented(RUN), &id(9), &[0; 48]),
            Err(attachment_err(Mismatch::Delegator, 0))
        );
    }

    #[test]
    fn reduced_proves_only_the_final_view() {
        let reduced = E5Summary::decode(&agent_bytes(KIND_REDUCED, &[]), &expect()).unwrap();
        assert_eq!(
            verify_ordered(&reduced, &[], &id(9), &DELEGATOR),
            Ok(Verified::FinalViewOnly)
        );
    }

    #[test]
    fn full_human_checks_order_and_head() {
        let full = [
            e::u(4),
            e::d(1),
            e::d(2),
            e::b(&op(5)),
            e::id384(9),
            e::list(&[e::b(&op(4)), e::b(&op(5))]),
        ]
        .concat();
        let s = E5Summary::decode(&full, &expect()).unwrap();
        assert_eq!(
            verify_ordered(&s, &presented(&[4, 5]), &id(9), &DELEGATOR),
            Ok(Verified::OrderAndCount)
        );
        assert_eq!(
            verify_ordered(&s, &presented(&[5, 4]), &id(9), &DELEGATOR),
            Err(attachment_err(Mismatch::Last, 1))
        );
    }

    #[test]
    fn land_has_exactly_two_inputs_in_order() {
        let (source, blob) = (id(1), id(2));
        assert_eq!(
            check_inputs(&[source.clone(), blob.clone()], &source, &blob),
            Ok(())
        );
        let three = [source.clone(), blob.clone(), id(3)];
        assert_eq!(
            check_inputs(&three, &source, &blob),
            Err(attachment_err(Mismatch::InputCount, 3))
        );
        assert_eq!(
            check_inputs(&[blob.clone(), source.clone()], &source, &blob),
            Err(attachment_err(Mismatch::SourceInput, 0))
        );
        assert_eq!(
            check_inputs(&[source.clone(), id(9)], &source, &blob),
            Err(attachment_err(Mismatch::SummaryInput, 1))
        );
    }

    fn attachment_err(mismatch: Mismatch, index: usize) -> AttachmentError {
        AttachmentError { mismatch, index }
    }
}
