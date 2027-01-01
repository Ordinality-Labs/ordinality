use super::*;
use pqvcs_wire_proofs::change_proof::RefusalCode;

#[test]
fn create_refusal_formats_human_and_json_modes() {
    let mut refusal = PccRefusal::new(RefusalCode::AcwScope, "warrant.paths");
    refusal.path = Some(b"demo/out-of-scope.txt".to_vec());
    let scope = vec![b"demo/allowed.txt".to_vec()];

    let json = format_create_refusal_styled(&refusal, &scope, true, Style::plain());
    assert!(json.starts_with('{'));
    assert!(json.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(json.contains("\"command\":\"proof create\""));
    assert!(json.contains("\"ok\":false"));
    assert!(json.contains("\"kind\":\"proof_refused\""));
    assert!(json.contains("\"code\":\"ERR_ACW_SCOPE\""));

    let human = format_create_refusal_styled(&refusal, &scope, false, Style::plain());
    assert!(!human.trim_start().starts_with('{'), "{human}");
    assert!(human.contains("ERR_ACW_SCOPE"), "{human}");
    assert!(human.contains("warrant.paths"), "{human}");
    assert!(human.contains("demo/out-of-scope.txt"), "{human}");
    assert!(human.contains("demo/allowed.txt"), "{human}");
    assert!(human.contains("next action:"), "{human}");
}

#[test]
fn verify_refusal_and_incomplete_format_human_and_json_modes() {
    let refusal = PccRefusal::new(RefusalCode::PccCapsuleMismatch, "envelope.bytes");
    let json = format_verify_refusal_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
    );
    assert!(json.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(json.contains("\"kind\":\"proof_refused\""));
    assert!(json.contains("pqvcs/change-proof/v1"));
    assert!(json.contains("\"cause\":null"), "{json}");
    let json_v2 = format_verify_refusal_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V2,
        true,
        Style::plain(),
    );
    assert!(json_v2.contains("pqvcs/change-proof/v2"));
    assert!(json_v2.contains("pqvcs/change-proof/envelope-digest/v2"));
    let human = format_verify_refusal_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        false,
        Style::plain(),
    );
    assert!(!human.trim_start().starts_with('{'), "{human}");
    assert!(human.contains("ERR_PCC_CAPSULE_MISMATCH"), "{human}");
    assert!(human.contains("envelope.bytes"), "{human}");
    assert!(human.contains("next action:"), "{human}");

    let mut scope_refusal = PccRefusal::at_path(
        RefusalCode::AcwScope,
        "warrant.paths",
        b"demo/out-of-scope.txt",
    );
    scope_refusal.offset = None;
    let scope = vec![b"demo/z.txt".to_vec(), b"demo/a.txt".to_vec()];
    let scope_json = format_verify_refusal_styled(
        &scope_refusal,
        Some(&scope),
        None,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
    );
    assert!(
        scope_json.contains("\"code\":\"ERR_ACW_SCOPE\""),
        "{scope_json}"
    );
    assert!(
        scope_json.contains("\"rule\":\"canonical-path-coverage\""),
        "{scope_json}"
    );
    assert!(
        scope_json.contains("\"expected_scope\":[\"demo/a.txt\",\"demo/z.txt\"]"),
        "{scope_json}"
    );
    assert!(scope_json.contains("\"cause\":null"), "{scope_json}");
    assert!(
        scope_json.contains("\"next_action\":\"narrow-change-or-reissue\""),
        "{scope_json}"
    );

    let mut missing = BTreeSet::new();
    missing.insert(MissingDependency::Object {
        field: "proposal.outputObjectIds",
        object_id: vec![0xab; 48],
    });
    let incomplete = IncompleteProof { missing };
    let inc_json =
        format_verify_incomplete_styled(&incomplete, None, ProofVersion::V1, true, Style::plain());
    assert!(inc_json.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(inc_json.contains("\"kind\":\"proof_incomplete\""));
    assert!(
        inc_json.contains("\"code\":\"ERR_PCC_MISSING_OBJECT\""),
        "{inc_json}"
    );
    assert!(
        inc_json.contains("\"field\":\"proposal.outputObjectIds\""),
        "{inc_json}"
    );
    assert!(
        inc_json.contains("\"next_action\":\"supply-evidence-object\""),
        "{inc_json}"
    );
    assert!(inc_json.contains("\"cause\":null"), "{inc_json}");
    let inc_human =
        format_verify_incomplete_styled(&incomplete, None, ProofVersion::V1, false, Style::plain());
    assert!(!inc_human.trim_start().starts_with('{'), "{inc_human}");
    assert!(inc_human.contains("proof incomplete"), "{inc_human}");
    assert!(
        inc_human.contains("proposal.outputObjectIds"),
        "{inc_human}"
    );
    assert!(inc_human.contains("next action:"), "{inc_human}");

    let witness_incomplete = IncompleteProof {
        missing: BTreeSet::from([MissingDependency::WitnessEvidence]),
    };
    let witness_json = format_verify_incomplete_styled(
        &witness_incomplete,
        None,
        ProofVersion::V2,
        true,
        Style::plain(),
    );
    assert!(
        witness_json.contains("\"code\":\"ERR_PCC_WITNESS_REQUIRED\""),
        "{witness_json}"
    );
    assert!(
        witness_json.contains("\"field\":\"publication.witness\""),
        "{witness_json}"
    );
    assert!(
        witness_json.contains("\"next_action\":\"supply-required-witness\""),
        "{witness_json}"
    );
    assert!(
        witness_json.contains(
            "\"missing_dependencies\":[{\"category\":\"witness-evidence\",\"field\":\"publication.witness\"}]"
        ),
        "{witness_json}"
    );

    let capsule_incomplete = IncompleteProof {
        missing: BTreeSet::from([MissingDependency::CapsuleSection(11)]),
    };
    let capsule_json = format_verify_incomplete_styled(
        &capsule_incomplete,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
    );
    assert!(
        capsule_json.contains("\"code\":\"ERR_PCC_CAPSULE_INCOMPLETE\""),
        "{capsule_json}"
    );
    assert!(
        capsule_json.contains("\"field\":\"capsule.sections\""),
        "{capsule_json}"
    );
    assert!(
        capsule_json.contains("\"next_action\":\"supply-complete-capsule\""),
        "{capsule_json}"
    );
    assert!(
        capsule_json.contains(
            "\"missing_dependencies\":[{\"category\":\"capsule-section\",\"section\":11}]"
        ),
        "{capsule_json}"
    );
}

#[test]
fn verify_accepted_reflects_witness_quorum_state() {
    let digests = ProofDigests {
        change_proof_envelope: [0x11; 48],
        proposal: [0x22; 48],
        policy: [0x33; 48],
        warrant: [0x44; 48],
        authorization: [0x55; 48],
        integration: [0x66; 48],
        durability: [0x77; 48],
        publication: [0x88; 48],
        capsule: [0x99; 48],
    };
    let not_req = format_verify_accepted_styled(
        &digests,
        WitnessQuorumState::NotRequired,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
    );
    assert!(
        not_req.contains("\"witness_quorum\":\"not_required\""),
        "{not_req}"
    );
    let verified = format_verify_accepted_styled(
        &digests,
        WitnessQuorumState::Verified,
        Some(150),
        ProofVersion::V2,
        true,
        Style::plain(),
    );
    assert!(
        verified.contains("\"witness_quorum\":\"verified\""),
        "{verified}"
    );
}

#[test]
fn acw_required_refusal_prints_runnable_warrant_command_in_human_mode() {
    use clap::Parser;

    #[derive(Debug)]
    struct WarrantHarness {
        args: super::super::proof_create::ProofWarrantArgs,
    }

    impl clap::CommandFactory for WarrantHarness {
        fn command() -> clap::Command {
            <Self as clap::Args>::augment_args(clap::Command::new("warrant"))
        }

        fn command_for_update() -> clap::Command {
            Self::command()
        }
    }

    impl clap::Parser for WarrantHarness {}

    impl clap::Args for WarrantHarness {
        fn augment_args(cmd: clap::Command) -> clap::Command {
            <super::super::proof_create::ProofWarrantArgs as clap::Args>::augment_args(cmd)
        }

        fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
            Self::augment_args(cmd)
        }
    }

    impl clap::FromArgMatches for WarrantHarness {
        fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
            Self::from_arg_matches_mut(&mut matches.clone())
        }

        fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
            Ok(Self {
                args: <super::super::proof_create::ProofWarrantArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            })
        }

        fn update_from_arg_matches(
            &mut self,
            matches: &clap::ArgMatches,
        ) -> Result<(), clap::Error> {
            *self = Self::from_arg_matches(matches)?;
            Ok(())
        }
    }

    let refusal = PccRefusal::new(RefusalCode::AcwRequired, "warrant");

    let create_json = format_create_refusal_styled(&refusal, &[], true, Style::plain());
    assert!(
        create_json.contains("\"next_action\":\"issue-warrant\""),
        "{create_json}"
    );

    let create_human = format_create_refusal_styled(&refusal, &[], false, Style::plain());
    assert!(
        create_human.contains("next action: ord proof warrant --run <run_id> --output <path>"),
        "{create_human}"
    );

    let verify_json = format_verify_refusal_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
    );
    assert!(
        verify_json.contains("\"next_action\":\"issue-warrant\""),
        "{verify_json}"
    );

    let verify_human = format_verify_refusal_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        false,
        Style::plain(),
    );
    assert!(
        verify_human.contains("next action: ord proof warrant --run <run_id> --output <path>"),
        "{verify_human}"
    );

    let parsed =
        WarrantHarness::try_parse_from(["warrant", "--run", "01234567", "--output", "warrant.acw"])
            .expect("printed ord proof warrant command should parse with clap");
    assert_eq!(parsed.args.run.as_deref(), Some("01234567"));
    assert!(!parsed.args.latest);
}

#[test]
fn styled_proof_formatters_emit_ansi_in_color_mode_and_none_in_plain_or_json() {
    let digests = ProofDigests {
        change_proof_envelope: [0x11; 48],
        proposal: [0x22; 48],
        policy: [0x33; 48],
        warrant: [0x44; 48],
        authorization: [0x55; 48],
        integration: [0x66; 48],
        durability: [0x77; 48],
        publication: [0x88; 48],
        capsule: [0x99; 48],
    };
    let accepted_plain = format_verify_accepted_styled(
        &digests,
        WitnessQuorumState::NotRequired,
        None,
        ProofVersion::V1,
        false,
        Style::plain(),
    );
    assert_eq!(accepted_plain, "proof accepted\n");
    assert!(!accepted_plain.contains('\x1b'));
    let accepted_colored = format_verify_accepted_styled(
        &digests,
        WitnessQuorumState::NotRequired,
        None,
        ProofVersion::V1,
        false,
        Style::colored(),
    );
    assert_eq!(accepted_colored, "\x1b[1;32mproof accepted\x1b[0m\n");
    let accepted_json = format_verify_accepted_styled(
        &digests,
        WitnessQuorumState::NotRequired,
        None,
        ProofVersion::V1,
        true,
        Style::colored(),
    );
    assert!(!accepted_json.contains('\x1b'));

    let mut refusal = PccRefusal::new(RefusalCode::AcwScope, "warrant.paths");
    refusal.path = Some(b"src/\x1b[31mevil.rs".to_vec());
    let scope = vec![b"src/allowed.rs".to_vec()];
    let create_plain = format_create_refusal_styled(&refusal, &scope, false, Style::plain());
    assert!(create_plain.contains("proof refused: ERR_ACW_SCOPE at warrant.paths"));
    assert!(!create_plain.contains('\x1b'));
    let create_colored = format_create_refusal_styled(&refusal, &scope, false, Style::colored());
    assert!(create_colored.contains("\x1b[1;31mproof refused:\x1b[0m"));
    assert!(create_colored.contains("\x1b[1;31mERR_ACW_SCOPE\x1b[0m"));
    assert!(create_colored.contains("\x1b[35msrc/allowed.rs\x1b[0m"));
    assert!(!create_colored.contains("\x1b[31mevil.rs"));
    assert!(
        !format_create_refusal_styled(&refusal, &scope, true, Style::colored()).contains('\x1b')
    );

    let verify_refusal_plain = format_verify_refusal_styled(
        &refusal,
        Some(&scope),
        None,
        None,
        ProofVersion::V1,
        false,
        Style::plain(),
    );
    assert!(verify_refusal_plain.contains("proof refused: ERR_ACW_SCOPE at warrant.paths"));
    assert!(!verify_refusal_plain.contains('\x1b'));
    let verify_refusal_colored = format_verify_refusal_styled(
        &refusal,
        Some(&scope),
        None,
        None,
        ProofVersion::V1,
        false,
        Style::colored(),
    );
    assert!(verify_refusal_colored.contains("\x1b[1;31mproof refused:\x1b[0m"));
    assert!(!format_verify_refusal_styled(
        &refusal,
        Some(&scope),
        None,
        None,
        ProofVersion::V1,
        true,
        Style::colored(),
    )
    .contains('\x1b'));

    let incomplete = IncompleteProof {
        missing: BTreeSet::from([MissingDependency::Object {
            field: "proposal.outputObjectIds",
            object_id: vec![0xab; 48],
        }]),
    };
    let inc_plain =
        format_verify_incomplete_styled(&incomplete, None, ProofVersion::V1, false, Style::plain());
    assert!(inc_plain.contains("proof incomplete:"));
    assert!(inc_plain.contains("missing object:"));
    assert!(!inc_plain.contains('\x1b'));
    let inc_colored = format_verify_incomplete_styled(
        &incomplete,
        None,
        ProofVersion::V1,
        false,
        Style::colored(),
    );
    assert!(inc_colored.contains("\x1b[1;33mproof incomplete:\x1b[0m"));
    assert!(inc_colored.contains("\x1b[1;33mmissing object:\x1b[0m"));
    assert!(!format_verify_incomplete_styled(
        &incomplete,
        None,
        ProofVersion::V1,
        true,
        Style::colored(),
    )
    .contains('\x1b'));
}

#[test]
fn verify_refusal_next_action_detail_preserves_machine_token_in_json_and_overrides_human_mode() {
    let refusal = PccRefusal::new(
        RefusalCode::PccActionSignatureInvalid,
        "authorization.signerKeyId",
    );
    let hint = "trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>";

    let human = format_verify_refusal_with_next_action_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        false,
        Style::plain(),
        Some(hint),
    );
    assert!(
        human.contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{human}"
    );
    assert!(human.contains("next action: "), "{human}");
    assert!(human.contains("--trust-anchors <PATH>"), "{human}");
    assert!(human.contains("--repo <PATH>"), "{human}");
    assert!(!human.contains("resign-action"), "{human}");

    let json = format_verify_refusal_with_next_action_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
        Some(hint),
    );
    assert!(json.contains("\"schema\":\"ordinality.cli.v1\""), "{json}");
    assert!(json.contains("\"command\":\"proof verify\""), "{json}");
    assert!(json.contains("\"ok\":false"), "{json}");
    assert!(json.contains("\"kind\":\"proof_refused\""), "{json}");
    assert!(json.contains("\"accepted\":false"), "{json}");
    assert!(json.contains("\"next_action\":\"resign-action\""), "{json}");
    assert!(
        json.contains(&format!("\"next_action_detail\":\"{hint}\"")),
        "{json}"
    );
    assert!(json.contains(&format!("({hint})")), "{json}");

    let warrant_refusal = PccRefusal::new(RefusalCode::AcwSignatureInvalid, "warrant.signature");
    let warrant_json = format_verify_refusal_with_next_action_styled(
        &warrant_refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
        Some(hint),
    );
    assert!(
        warrant_json.contains("\"next_action\":\"reissue-warrant\""),
        "{warrant_json}"
    );
    assert!(
        warrant_json.contains(&format!("\"next_action_detail\":\"{hint}\"")),
        "{warrant_json}"
    );

    let json_without_detail = format_verify_refusal_with_next_action_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        true,
        Style::plain(),
        None,
    );
    assert!(
        json_without_detail.contains("\"next_action\":\"resign-action\""),
        "{json_without_detail}"
    );
    assert!(
        !json_without_detail.contains("\"next_action_detail\""),
        "{json_without_detail}"
    );
}
