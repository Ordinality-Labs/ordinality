mod tests {
    use pqvcs_server_foundation::config::ProfileSet;
    use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind};

    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
    use pqvcs_server_identity::agentrun::{
        AgentRun, Expect, TAG, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END,
    };
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-13/AT-C11: agentrun/v1 positive and single-field negatives

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo: [3; 16],
            native: HashAlg::Sha384,
        }
    }

    fn expect512() -> Expect {
        Expect {
            native: HashAlg::Sha512,
            ..expect()
        }
    }

    fn op(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn op64(fill: u8) -> Vec<u8> {
        vec![fill; 64]
    }

    fn id512(fill: u8) -> Vec<u8> {
        [e::b(b"sha512"), e::b(&[fill; 64])].concat()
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
            ("digest", e::b(&op(14))),
            ("view", e::id384(9)),
        ])
    }

    fn parts512() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            (
                "ctx",
                [e::d(1), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat(),
            ),
            ("kind", e::u(3)),
            ("run", e::d(5)),
            ("grant", e::b(&op64(7))),
            ("start", e::b(&op64(10))),
            ("terminal", e::b(&op64(13))),
            ("terminalType", e::u(10)),
            ("count", e::u(4)),
            ("digest", e::b(&op64(14))),
            ("view", id512(9)),
        ])
    }

    fn dec(p: &Parts) -> Result<AgentRun, RecordError> {
        AgentRun::decode(&p.bytes(), &expect())
    }

    fn fail<T>(kind: RecordErrorKind, offset: usize) -> Result<T, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn b_len(len: u32, bytes: &[u8]) -> Vec<u8> {
        [len.to_be_bytes().to_vec(), bytes.to_vec()].concat()
    }

    #[test]
    fn positive_cases_roundtrip_byte_for_byte() {
        let p = parts();
        assert_eq!(TAG.len(), 18);
        for q in [
            p.clone(),
            p.with("terminalType", e::u(10)),
            p.with("sh", e::sh_default()),
        ] {
            let decoded = dec(&q).unwrap();
            assert_eq!(decoded.encode().unwrap(), q.bytes());
        }

        let p512 = parts512();
        let decoded = AgentRun::decode(&p512.bytes(), &expect512()).unwrap();
        assert_eq!(decoded.encode().unwrap(), p512.bytes());
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error_and_offset() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/agentrun/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );

        let mut bad_profile = e::sh_strict();
        bad_profile[4] ^= 1;
        assert_eq!(
            dec(&p.with("sh", bad_profile)),
            fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
        );

        let bad_repo_width = [e::d(1), e::d(2), e::b(&[3; 17]), e::d(4), e::u(6)].concat();
        assert_eq!(
            dec(&p.with("ctx", bad_repo_width)),
            fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
        );
        let wrong_domain = [e::d(8), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat();
        assert_eq!(
            dec(&p.with("ctx", wrong_domain)),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 4)
        );
        let wrong_repo = [e::d(1), e::d(2), e::b(&[8; 16]), e::d(4), e::u(6)].concat();
        assert_eq!(
            dec(&p.with("ctx", wrong_repo)),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 44)
        );

        for kind in [0u64, 1, 2, 4, u64::MAX] {
            assert_eq!(
                dec(&p.with("kind", e::u(kind))),
                fail(RecordErrorKind::NotEnabled, p.at("kind") + 7),
                "kind {kind}"
            );
        }

        for (field, bad) in [
            ("run", e::b(&[5; 15])),
            ("grant", e::b(&[7; 47])),
            ("start", e::b(&[10; 49])),
            ("terminal", e::b(&[13; 0])),
            ("digest", e::b(&[14; 64])),
        ] {
            assert_eq!(
                dec(&p.with(field, bad)),
                fail(RecordErrorKind::Malformed, p.at(field)),
                "{field}"
            );
        }

        for terminal in [0u64, 1, 2, 3, 4, 6, 8, 11, u64::MAX] {
            assert_eq!(
                dec(&p.with("terminalType", e::u(terminal))),
                fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7),
                "terminalType {terminal}"
            );
        }

        let bad_view_alg = [e::b(b"sha256"), e::b(&[9; 32])].concat();
        assert_eq!(
            dec(&p.with("view", bad_view_alg)),
            fail(RecordErrorKind::InvalidValue, p.at("view") + 4)
        );
        let bad_view_width = [e::b(b"sha384"), e::b(&[9; 64])].concat();
        assert_eq!(
            dec(&p.with("view", bad_view_width)),
            fail(RecordErrorKind::Malformed, p.at("view") + 10)
        );

        let mut trailing = p.bytes();
        let end = trailing.len();
        trailing.push(0);
        assert_eq!(
            AgentRun::decode(&trailing, &expect()),
            fail(RecordErrorKind::TrailingBytes, end)
        );
    }

    #[test]
    fn terminal_close_reason_is_not_a_terminal_outcome() {
        let p = parts();
        assert_eq!(TERMINAL_RUN_END, 7);
        assert_eq!(TERMINAL_RUN_CLOSED, 10);

        // Hypothetical success/failure/partial/unknown outcome numbers are not
        // close reasons and are invalid in terminalType.
        for outcome in [1u64, 2, 3, 4] {
            assert_eq!(
                dec(&p.with("terminalType", e::u(outcome))),
                fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7)
            );
        }

        // There is no trailing terminalOutcome field in kind 3. Appending one
        // is non-canonical trailing data, not a second interpretation.
        let mut with_outcome = p.bytes();
        let end = with_outcome.len();
        with_outcome.extend_from_slice(&e::u(1));
        assert_eq!(
            AgentRun::decode(&with_outcome, &expect()),
            fail(RecordErrorKind::TrailingBytes, end)
        );
    }

    #[test]
    fn length_prefixes_are_checked_before_allocating() {
        let p = parts();
        for field in ["grant", "start", "terminal", "digest"] {
            assert_eq!(
                dec(&p.with(field, b_len(u32::MAX, b""))),
                fail(RecordErrorKind::Malformed, p.at(field)),
                "{field}"
            );
        }
        let bad_view_digest = [e::b(b"sha384"), b_len(u32::MAX, b"")].concat();
        assert_eq!(
            dec(&p.with("view", bad_view_digest)),
            fail(RecordErrorKind::Malformed, p.at("view") + 10)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = AgentRun::decode(&ok[..cut], &expect()).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_oversized_record_is_malformed_at_zero() {
        let mut bytes = parts().bytes();
        bytes.resize(MAX_RECORD_BYTES + 1, 0);
        assert_eq!(
            AgentRun::decode(&bytes, &expect()),
            fail(RecordErrorKind::Malformed, 0)
        );
    }

    #[test]
    fn admission_refuses_inactive_profiles_and_never_promotes_them() {
        let p = parts();
        let strict = dec(&p).unwrap();
        assert_eq!(
            strict.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        assert_eq!(
            strict.admit(&ProfileSet::singleton(Profile::Default)),
            fail(RecordErrorKind::NotEnabled, p.at("sh") + 4)
        );

        let default_parts = p.with("sh", e::sh_default());
        let default = dec(&default_parts).unwrap();
        assert_eq!(
            default.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );
        assert_eq!(
            default.admit(&ProfileSet::singleton(Profile::Strict)),
            fail(RecordErrorKind::NotEnabled, default_parts.at("sh") + 4)
        );
    }

    #[test]
    fn encoder_refuses_noncanonical_public_fields() {
        let p = parts();
        let valid = dec(&p).unwrap();

        let mut bad = valid.clone();
        bad.grant = vec![7; 47];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("grant"))
        );

        let mut bad = valid.clone();
        bad.start_op = vec![10; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("start"))
        );

        let mut bad = valid.clone();
        bad.terminal_op = vec![13; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("terminal"))
        );

        let mut bad = valid.clone();
        bad.terminal_type = 1;
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7)
        );

        let mut bad = valid.clone();
        bad.order_digest = vec![14; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("digest"))
        );

        let mut bad = valid;
        bad.final_view.digest = vec![9; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("view") + 10)
        );
    }

    #[test]
    fn consumption_key_binds_the_exact_domain_repo_run_grant_and_terminal() {
        let record = dec(&parts()).unwrap();
        let expected = [
            e::d(1),
            e::d(3),
            e::d(5),
            e::b(b"sha384"),
            e::b(&op(7)),
            e::b(b"sha384"),
            e::b(&op(13)),
        ]
        .concat();
        let key = record.consumption_key(HashAlg::Sha384).unwrap();
        assert_eq!(key, expected);

        let mut wrong_run = record.clone();
        wrong_run.run[0] ^= 1;
        assert_ne!(wrong_run.consumption_key(HashAlg::Sha384).unwrap(), key);
        let mut wrong_grant = record.clone();
        wrong_grant.grant[0] ^= 1;
        assert_ne!(wrong_grant.consumption_key(HashAlg::Sha384).unwrap(), key);
        let mut wrong_terminal = record.clone();
        wrong_terminal.terminal_op[0] ^= 1;
        assert_ne!(
            wrong_terminal.consumption_key(HashAlg::Sha384).unwrap(),
            key
        );

        let mut bad = record.clone();
        bad.grant.pop();
        assert_eq!(
            bad.consumption_key(HashAlg::Sha384),
            fail(RecordErrorKind::Malformed, 0)
        );
        let mut no_repo = record;
        no_repo.ctx.repo = None;
        assert_eq!(
            no_repo.consumption_key(HashAlg::Sha384),
            fail(RecordErrorKind::ScopeMismatch, 0)
        );
    }
}
