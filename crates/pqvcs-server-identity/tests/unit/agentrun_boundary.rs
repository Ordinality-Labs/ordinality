mod tests {
    use pqvcs_server_foundation::rec_codec::TypedId;
    use pqvcs_server_identity::e5_attachment::{AgentSummary, PresentedOp};

    use pqvcs_server_foundation::config::{Profile, ProfileSet};
    use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind};
    use pqvcs_server_identity::agentrun_boundary::{
        order_preimage, verify_boundary, Boundary, BoundaryMismatch, Evidence, Expect, TAG,
    };
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-17/AT-C19: device boundary kind 3 refuses wrong run, order and terminal

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo: [3; 16],
            native: HashAlg::Sha384,
        }
    }

    fn op(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    /// A stand-in order-sensitive hash (64-bit FNV-1a, repeated to 48 bytes).
    fn fake_hash(bytes: &[u8]) -> Vec<u8> {
        let acc = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |a, b| {
            (a ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        acc.to_be_bytes().repeat(6)
    }

    const FILLS: &[u8] = &[10, 11, 12, 13];

    fn ops(fills: &[u8]) -> Vec<PresentedOp> {
        fills
            .iter()
            .map(|f| PresentedOp {
                id: op(*f),
                run: [5; 16],
                grant: op(7),
                delegator: [0xd; 48],
            })
            .collect()
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            (
                "ctx",
                [e::d(1), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat(),
            ),
            ("kind", e::u(3)),
            ("run", e::d(5)),
            ("grant", e::b(&op(7))),
            ("start", e::b(&op(10))),
            ("terminal", e::b(&op(13))),
            ("terminalType", e::u(7)),
            ("count", e::u(4)),
            (
                "digest",
                e::b(&fake_hash(&order_preimage(&ops(FILLS)).unwrap())),
            ),
            ("view", e::id384(9)),
        ])
    }

    fn dec(p: &Parts) -> Result<Boundary, RecordError> {
        Boundary::decode(&p.bytes(), &expect())
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<Boundary, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn summary() -> (AgentSummary, TypedId, TypedId) {
        let payload = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![8; 48],
        };
        let view = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![9; 48],
        };
        let agent = AgentSummary {
            run: [5; 16],
            grant: op(7),
            start_op: op(10),
            terminal_op: op(13),
            ops: FILLS.iter().map(|f| op(*f)).collect(),
            boundary: payload.clone(),
        };
        (agent, view, payload)
    }

    fn check(
        boundary: &Boundary,
        presented: &[PresentedOp],
        terminal: u64,
    ) -> Result<(), BoundaryMismatch> {
        let (agent, view, payload) = summary();
        let evidence = Evidence {
            summary: &agent,
            final_view: &view,
            payload_id: &payload,
            ops: presented,
            terminal_type: terminal,
        };
        verify_boundary(boundary, &evidence, &fake_hash)
    }

    #[test]
    fn positive_roundtrips_and_matches() {
        let p = parts();
        assert_eq!(TAG.len(), 18);
        let boundary = dec(&p).unwrap();
        assert_eq!(boundary.encode().unwrap(), p.bytes());
        assert_eq!(
            boundary.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        assert_eq!(check(&boundary, &ops(FILLS), 7), Ok(()));
        let closed = dec(&p.with("terminalType", e::u(10))).unwrap();
        assert_eq!(check(&closed, &ops(FILLS), 10), Ok(()));
    }

    #[test]
    fn decode_negatives_have_exact_positions() {
        let p = parts();
        for kind in [0u64, 1, 2, 4] {
            assert_eq!(
                dec(&p.with("kind", e::u(kind))),
                fail(RecordErrorKind::NotEnabled, p.at("kind") + 7)
            );
        }
        for terminal in [0u64, 6, 8, 11] {
            assert_eq!(
                dec(&p.with("terminalType", e::u(terminal))),
                fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7)
            );
        }
        assert_eq!(
            dec(&p.with(
                "ctx",
                [e::d(8), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat()
            )),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 4)
        );
        assert_eq!(
            dec(&p.with(
                "ctx",
                [e::d(1), e::d(2), e::b(&[8; 16]), e::d(4), e::u(6)].concat()
            )),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 44)
        );
        assert_eq!(
            dec(&p.with("run", e::b(&[5; 15]))),
            fail(RecordErrorKind::Malformed, p.at("run"))
        );
        assert_eq!(
            dec(&p.with("digest", e::b(&[1; 47]))),
            fail(RecordErrorKind::Malformed, p.at("digest"))
        );
        assert_eq!(
            Boundary::decode(&[p.bytes(), vec![0]].concat(), &expect()),
            fail(RecordErrorKind::TrailingBytes, p.bytes().len())
        );
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/agentrun/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
    }

    #[test]
    fn device_signed_wrong_run_order_or_terminal_is_rejected() {
        let boundary = dec(&parts()).unwrap();
        let mismatch = |field| Err(BoundaryMismatch { field });
        let mut wrong_run = ops(FILLS);
        wrong_run[1].run = [6; 16];
        assert_eq!(check(&boundary, &wrong_run, 7), mismatch("run"));
        let mut wrong_grant = ops(FILLS);
        wrong_grant[2].grant = op(9);
        assert_eq!(check(&boundary, &wrong_grant, 7), mismatch("grantID"));
        // a swapped middle pair keeps first, last and count: only the digest sees it
        assert_eq!(
            check(&boundary, &ops(&[10, 12, 11, 13]), 7),
            mismatch("orderDigest")
        );
        assert_eq!(
            check(&boundary, &ops(&[11, 12, 13]), 7),
            mismatch("startOp")
        );
        assert_eq!(
            check(&boundary, &ops(&[10, 11, 12]), 7),
            mismatch("terminalOp")
        );
        assert_eq!(check(&boundary, &ops(FILLS), 10), mismatch("terminalType"));
        assert_eq!(
            check(&boundary, &ops(&[10, 11, 11, 12, 13]), 7),
            mismatch("observedCount")
        );
        let mut other_view = boundary.clone();
        other_view.final_view.digest = vec![1; 48];
        assert_eq!(check(&other_view, &ops(FILLS), 7), mismatch("finalView"));
    }

    #[test]
    fn summary_must_name_this_boundary_payload() {
        let boundary = dec(&parts()).unwrap();
        let (agent, view, _) = summary();
        let other = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0; 48],
        };
        let evidence = Evidence {
            summary: &agent,
            final_view: &view,
            payload_id: &other,
            ops: &ops(FILLS),
            terminal_type: 7,
        };
        assert_eq!(
            verify_boundary(&boundary, &evidence, &fake_hash),
            Err(BoundaryMismatch {
                field: "boundaryPayload"
            })
        );
    }

    #[test]
    fn order_preimage_keeps_execution_order() {
        let forward = order_preimage(&ops(&[1, 2])).unwrap();
        let reverse = order_preimage(&ops(&[2, 1])).unwrap();
        assert_ne!(forward, reverse);
        assert_eq!(forward, [e::list(&[e::b(&op(1)), e::b(&op(2))])].concat());
    }
}
