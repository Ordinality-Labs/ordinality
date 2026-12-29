use super::{
    build_scoped_command, build_shallow_top_level_command, is_top_level_help_request,
    match_fast_path, parse_cli_from, scan_stage_one, top_level_help, top_level_usage, validate_cli,
    ClapCommand, Cli, Command, FastPath, KeyArgs, KeyBaseArgs, KeyChild, KeyDispatch, OsString,
    StageOneMatch, TopCommand,
};
use clap::Args;
use clap::CommandFactory;
use clap::FromArgMatches;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn count_subcommands(cmd: &ClapCommand) -> usize {
    cmd.get_subcommands()
        .map(|sub| 1 + count_subcommands(sub))
        .sum()
}

fn parse_full_cli(args: &[OsString]) -> Result<Cli, clap::Error> {
    let mut cmd = Cli::command().override_usage(top_level_usage());
    let matches = cmd.try_get_matches_from_mut(args)?;
    let cli = Cli::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
    validate_cli(&cli, &mut cmd)?;
    Ok(cli)
}

fn assert_parse_matches_full_cli(args: &[&str]) {
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push(OsString::from("pqvcs-sign"));
    full_args.extend(args.iter().map(OsString::from));
    let expected = parse_full_cli(&full_args);
    let actual = parse_cli_from(&full_args);
    match (expected, actual) {
        (Ok(exp), Ok(act)) => {
            assert_eq!(
                format!("{exp:?}"),
                format!("{act:?}"),
                "parsed Cli mismatch for args={args:?}"
            );
        }
        (Err(exp), Err(act)) => {
            assert_eq!(
                exp.kind(),
                act.kind(),
                "clap error kind mismatch for args={args:?}\nexpected:\n{}\nactual:\n{}",
                exp.render(),
                act.render(),
            );
            assert_eq!(
                exp.exit_code(),
                act.exit_code(),
                "exit code mismatch for args={args:?}"
            );
            assert_eq!(
                exp.render().to_string(),
                act.render().to_string(),
                "rendered output mismatch for args={args:?}"
            );
        }
        (Ok(exp), Err(act)) => {
            panic!(
                "expected Ok({exp:?}) for args={args:?}, got Err:\n{}",
                act.render()
            );
        }
        (Err(exp), Ok(act)) => {
            panic!(
                "expected Err({}) for args={args:?}, got Ok({act:?})",
                exp.render()
            );
        }
    }
}

#[test]
fn unified_flags_color_output_alias_and_force_parse() {
    for args in [
        &["pqvcs-sign", "--color", "never", "key"][..],
        &["pqvcs-sign", "--color=always", "key"],
        &["pqvcs-sign", "key", "--color", "auto"],
        &["pqvcs-sign", "keygen", "-o", "ci.key"],
        &["pqvcs-sign", "keygen", "--output", "ci.key"],
        &["pqvcs-sign", "keygen", "--out", "ci.key"],
        &["pqvcs-sign", "sign", "-f", "artifact.tar.gz"],
    ] {
        assert!(
            parse_cli_from(&os_args(args)).is_ok(),
            "expected Ok parse for {args:?}"
        );
    }
}

#[test]
fn two_stage_registry_covers_every_top_and_key_subcommand_and_key_flags() {
    let full = Cli::command();
    let mut top_count = 0usize;
    for top_sub in full.get_subcommands() {
        let top_name = top_sub.get_name();
        if top_name == "help" {
            continue;
        }
        top_count += 1;
        let top = TopCommand::from_name(top_name)
            .unwrap_or_else(|| panic!("TopCommand missing {top_name:?}"));
        assert_eq!(top.cli_name(), top_name);
        if top == TopCommand::Key {
            let mut child_count = 0usize;
            for child_sub in top_sub.get_subcommands() {
                let child_name = child_sub.get_name();
                if child_name == "help" {
                    continue;
                }
                child_count += 1;
                assert!(
                    KeyChild::from_name(child_name).is_some(),
                    "KeyChild missing {child_name:?}"
                );
            }
            assert_eq!(child_count, 3);
            // Verify KeyBaseArgs flags stay in lockstep with KeyArgs flags.
            let canonical_args: Vec<_> = KeyArgs::augment_args(ClapCommand::new("key"))
                .get_arguments()
                .map(|a| {
                    (
                        a.get_id().as_str().to_owned(),
                        a.get_long().map(str::to_owned),
                    )
                })
                .collect();
            let base_args: Vec<_> = KeyBaseArgs::augment_args(ClapCommand::new("key"))
                .get_arguments()
                .map(|a| {
                    (
                        a.get_id().as_str().to_owned(),
                        a.get_long().map(str::to_owned),
                    )
                })
                .collect();
            assert_eq!(canonical_args, base_args);
        }
    }
    assert_eq!(top_count, 7);
}

#[test]
fn stage_one_matches_all_top_and_nested_key_subcommands_and_global_flags() {
    let cases: &[(&[&str], StageOneMatch)] = &[
        (
            &["pqvcs-sign", "sign", "file.bin"],
            StageOneMatch {
                top: TopCommand::Sign,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "sign", "--help"],
            StageOneMatch {
                top: TopCommand::Sign,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "help", "sign"],
            StageOneMatch {
                top: TopCommand::Sign,
                key_dispatch: None,
                via_help: true,
            },
        ),
        (
            &["pqvcs-sign", "--json", "verify", "--key", "00", "file.bin"],
            StageOneMatch {
                top: TopCommand::Verify,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "--color", "never", "inspect", "a.pqsig"],
            StageOneMatch {
                top: TopCommand::Inspect,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &[
                "pqvcs-sign",
                "--color=always",
                "-q",
                "setup-ci",
                "--repo",
                "o/n",
            ],
            StageOneMatch {
                top: TopCommand::SetupCi,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "--quiet", "keygen", "-o", "ci.key"],
            StageOneMatch {
                top: TopCommand::Keygen,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "git-signer", "-bsau", "alice"],
            StageOneMatch {
                top: TopCommand::GitSigner,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "key"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::BaseOnly),
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "key", "--help"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "help", "key"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: true,
            },
        ),
        (
            &["pqvcs-sign", "key", "help"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: true,
            },
        ),
        (
            &["pqvcs-sign", "--json", "key", "--key-file", "ci.key"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::BaseOnly),
                via_help: false,
            },
        ),
        (
            &[
                "pqvcs-sign",
                "key",
                "--key-file=ci.key",
                "--profile=strict",
                "--json",
            ],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::BaseOnly),
                via_help: false,
            },
        ),
        (
            &[
                "pqvcs-sign",
                "key",
                "rotate",
                "--new-key-out",
                "a",
                "--manifest-out",
                "b",
            ],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Rotate)),
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "key", "rotate", "--help"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Rotate)),
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "help", "key", "rotate"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Rotate)),
                via_help: true,
            },
        ),
        (
            &["pqvcs-sign", "key", "help", "rotate"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Rotate)),
                via_help: true,
            },
        ),
        (
            &[
                "pqvcs-sign",
                "--color",
                "never",
                "key",
                "--json",
                "revoke",
                "--out",
                "m.json",
            ],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Revoke)),
                via_help: false,
            },
        ),
        (
            &["pqvcs-sign", "key", "attest-oidc", "--out", "a.json"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::AttestOidc)),
                via_help: false,
            },
        ),
    ];
    for (args, expected) in cases {
        assert_eq!(
            scan_stage_one(&os_args(args)),
            Some(*expected),
            "args={args:?}"
        );
    }
}

#[test]
fn stage_one_falls_back_for_top_help_version_unknowns_and_separators() {
    for args in [
        &["pqvcs-sign"][..],
        &["pqvcs-sign", "-h"],
        &["pqvcs-sign", "--help"],
        &["pqvcs-sign", "-V"],
        &["pqvcs-sign", "--version"],
        &["pqvcs-sign", "--version", "key"],
        &["pqvcs-sign", "--json", "--help"],
        &["pqvcs-sign", "--", "inspect", "a.pqsig"],
        &["pqvcs-sign", "--unknown-flag", "inspect", "a.pqsig"],
        &["pqvcs-sign", "--color"],
        &["pqvcs-sign", "--color", "-h", "key"],
        &["pqvcs-sign", "no-such-command"],
        &["pqvcs-sign", "help"],
        &["pqvcs-sign", "help", "no-such-command"],
        &["pqvcs-sign", "help", "key", "unknown-child"],
        &["pqvcs-sign", "key", "help", "unknown-child"],
        &["pqvcs-sign", "key", "unknown-child"],
        &["pqvcs-sign", "key", "--unknown"],
        &["pqvcs-sign", "key", "--key-file"],
        &["pqvcs-sign", "key", "--key-file", "-h"],
        &["pqvcs-sign", "key", "--"],
    ] {
        assert_eq!(scan_stage_one(&os_args(args)), None, "args={args:?}");
    }
    let shallow = build_shallow_top_level_command();
    assert_eq!(count_subcommands(&shallow), TopCommand::ALL.len());
    for sub in shallow.get_subcommands() {
        assert_eq!(count_subcommands(sub), 0, "sub={:?}", sub.get_name());
        assert_eq!(sub.get_arguments().count(), 0, "sub={:?}", sub.get_name());
    }
    for yes in [
        &["pqvcs-sign"][..],
        &["pqvcs-sign", "-h"],
        &["pqvcs-sign", "--help"],
        &["pqvcs-sign", "help"],
        &["pqvcs-sign", "--color", "never", "--help"],
        &["pqvcs-sign", "--json", "help"],
    ] {
        assert!(is_top_level_help_request(&os_args(yes)), "args={yes:?}");
    }
    for no in [
        &["pqvcs-sign", "help", "sign"][..],
        &["pqvcs-sign", "sign", "--help"],
        &["pqvcs-sign", "--version"],
        &["pqvcs-sign", "-V"],
        &["pqvcs-sign", "--unknown", "--help"],
    ] {
        assert!(!is_top_level_help_request(&os_args(no)), "args={no:?}");
    }
}

#[cfg(unix)]
#[test]
fn stage_one_falls_back_on_non_utf8_flag_tokens() {
    use std::os::unix::ffi::OsStrExt;
    let bad = std::ffi::OsStr::from_bytes(b"--\xff").to_os_string();
    let bad_val = std::ffi::OsStr::from_bytes(b"\xff").to_os_string();

    assert_eq!(
        scan_stage_one(&[
            OsString::from("pqvcs-sign"),
            bad.clone(),
            OsString::from("inspect"),
        ]),
        None
    );
    assert_eq!(
        scan_stage_one(&[
            OsString::from("pqvcs-sign"),
            OsString::from("--color"),
            bad_val.clone(),
            OsString::from("key"),
        ]),
        None
    );
    assert_eq!(
        scan_stage_one(&[OsString::from("pqvcs-sign"), OsString::from("key"), bad,]),
        None
    );
    assert_eq!(
        scan_stage_one(&[OsString::from("pqvcs-sign"), OsString::from("key"), bad_val,]),
        None
    );
}

#[test]
fn scoped_commands_only_build_matched_subcommand_path() {
    let full_count = count_subcommands(&Cli::command());
    assert_eq!(full_count, 10, "expected 7 top + 3 key subcommands");

    for (args, expected_subcommands) in [
        (&["pqvcs-sign", "sign", "file.bin"][..], 1usize),
        (&["pqvcs-sign", "verify", "--key", "00", "file.bin"], 1),
        (&["pqvcs-sign", "inspect", "file.pqsig", "--json"], 1),
        (&["pqvcs-sign", "key", "--key-file", "ci.key", "--json"], 1),
        (&["pqvcs-sign", "setup-ci", "--repo", "o/n"], 1),
        (&["pqvcs-sign", "keygen", "-o", "ci.key"], 1),
        (&["pqvcs-sign", "git-signer", "-bsau", "alice"], 1),
        (
            &[
                "pqvcs-sign",
                "key",
                "rotate",
                "--new-key-out",
                "a",
                "--manifest-out",
                "b",
            ],
            2,
        ),
        (&["pqvcs-sign", "key", "revoke", "--out", "m.json"], 2),
        (&["pqvcs-sign", "key", "attest-oidc", "--out", "a.json"], 2),
    ] {
        let stage_one = scan_stage_one(&os_args(args))
            .unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
        let scoped = build_scoped_command(stage_one);
        let scoped_count = count_subcommands(&scoped);
        assert_eq!(
            scoped_count, expected_subcommands,
            "expected {expected_subcommands} subcommand(s) for {args:?}, got {scoped_count} (full={full_count})"
        );
    }
}

#[test]
fn differential_parity_matches_full_cli_across_commands_flags_help_and_errors() {
    let valid_key_id = "0".repeat(96);
    let cases: Vec<Vec<&str>> = vec![
        // Top-level help, version, and errors
        vec![],
        vec!["-h"],
        vec!["--help"],
        vec!["-V"],
        vec!["--version"],
        vec!["--version", "--json"],
        vec!["--version", "-q"],
        vec!["--version", "key"],
        vec!["--json", "--quiet", "key"],
        vec!["key", "--json", "-q"],
        vec!["--unknown", "key"],
        vec!["no-such-command"],
        vec!["--", "inspect", "a.pqsig"],
        vec!["--color", "invalid", "key"],
        vec!["--color"],
        // All 7 top-level subcommands with leading and trailing global flags
        vec!["sign", "artifact.tar.gz"],
        vec![
            "--json",
            "sign",
            "-f",
            "--hash",
            "sha512",
            "artifact.tar.gz",
        ],
        vec!["sign", "artifact.tar.gz", "--color", "never", "-q"],
        vec!["verify", "--key", &valid_key_id, "artifact.tar.gz"],
        vec![
            "--color=always",
            "verify",
            "--key",
            &valid_key_id,
            "artifact.tar.gz",
            "--json",
        ],
        vec!["inspect", "artifact.tar.gz.pqsig"],
        vec!["--json", "inspect", "artifact.tar.gz.pqsig"],
        vec!["inspect", "artifact.tar.gz.pqsig", "--color=never", "-q"],
        vec!["key"],
        vec!["--json", "key", "--key-file", "ci.key"],
        vec![
            "--color",
            "never",
            "key",
            "--key-file=ci.key",
            "--profile",
            "strict",
            "--quiet",
        ],
        vec!["setup-ci", "--repo", "octo/repo"],
        vec!["setup-ci", "--repo", "octo/repo", "--print-secret"],
        vec![
            "setup-ci",
            "--repo",
            "octo/repo",
            "--print-secret",
            "--json",
        ],
        vec![
            "--quiet",
            "setup-ci",
            "--repo",
            "octo/repo",
            "--print-secret",
        ],
        vec!["keygen", "-o", "ci.key"],
        vec!["--json", "keygen", "--out", "ci.key", "--profile", "strict"],
        vec!["git-signer", "-bsau", "alice"],
        vec![
            "--color=auto",
            "git-signer",
            "--verify",
            "sig.asc",
            "payload.bin",
        ],
        // All 3 nested key lifecycle subcommands
        vec![
            "key",
            "rotate",
            "--new-key-out",
            "new.key",
            "--manifest-out",
            "rot.json",
        ],
        vec![
            "--json",
            "key",
            "rotate",
            "--new-key-out",
            "new.key",
            "--manifest-out",
            "rot.json",
            "--reason",
            "scheduled",
        ],
        vec![
            "key",
            "--key-file",
            "old.key",
            "rotate",
            "--new-key-out",
            "new.key",
            "--manifest-out",
            "rot.json",
        ],
        vec!["key", "revoke", "--out", "rev.json"],
        vec![
            "--color",
            "never",
            "key",
            "--json",
            "revoke",
            "--out",
            "rev.json",
            "--target-key",
            &valid_key_id,
        ],
        vec!["key", "attest-oidc", "--out", "attest.json"],
        vec![
            "--quiet",
            "key",
            "attest-oidc",
            "--out",
            "attest.json",
            "--timestamp-token",
            "ts.der",
        ],
        // Subcommand help and usage errors
        vec!["help"],
        vec!["help", "sign"],
        vec!["help", "verify"],
        vec!["help", "inspect"],
        vec!["help", "key"],
        vec!["help", "key", "rotate"],
        vec!["help", "key", "revoke"],
        vec!["help", "key", "attest-oidc"],
        vec!["help", "setup-ci"],
        vec!["help", "keygen"],
        vec!["help", "git-signer"],
        vec!["key", "help"],
        vec!["key", "help", "rotate"],
        vec!["key", "help", "revoke"],
        vec!["key", "help", "attest-oidc"],
        vec!["sign", "--help"],
        vec!["sign", "-h"],
        vec!["verify", "--help"],
        vec!["inspect", "--help"],
        vec!["key", "--help"],
        vec!["key", "-h"],
        vec!["key", "rotate", "--help"],
        vec!["key", "revoke", "--help"],
        vec!["key", "attest-oidc", "--help"],
        vec!["setup-ci", "--help"],
        vec!["keygen", "--help"],
        vec!["git-signer", "--help"],
        vec!["sign"],
        vec!["sign", "--no-such-flag", "f"],
        vec!["sign", "--version"],
        vec!["verify", "f"],
        vec!["inspect"],
        vec!["key", "bogus"],
        vec!["key", "--unknown"],
        vec!["key", "rotate"],
        vec!["setup-ci"],
        vec!["keygen"],
    ];

    for args in &cases {
        assert_parse_matches_full_cli(args);
    }
}

#[test]
fn stage_one_matches_subcommand_help_and_renders_byte_identical_to_full_cli() {
    let cases: &[(&[&str], StageOneMatch)] = &[
        (
            &["sign", "--help"],
            StageOneMatch {
                top: TopCommand::Sign,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["sign", "-h"],
            StageOneMatch {
                top: TopCommand::Sign,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["--color=never", "verify", "--help"],
            StageOneMatch {
                top: TopCommand::Verify,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["inspect", "--help"],
            StageOneMatch {
                top: TopCommand::Inspect,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["setup-ci", "--help"],
            StageOneMatch {
                top: TopCommand::SetupCi,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["keygen", "--help"],
            StageOneMatch {
                top: TopCommand::Keygen,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["git-signer", "--help"],
            StageOneMatch {
                top: TopCommand::GitSigner,
                key_dispatch: None,
                via_help: false,
            },
        ),
        (
            &["key", "rotate", "--help"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Rotate)),
                via_help: false,
            },
        ),
        (
            &["key", "revoke", "--help"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::Revoke)),
                via_help: false,
            },
        ),
        (
            &["key", "attest-oidc", "--help"],
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::Child(KeyChild::AttestOidc)),
                via_help: false,
            },
        ),
    ];

    for (args, expected_stage_one) in cases {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push(OsString::from("pqvcs-sign"));
        full_args.extend(args.iter().map(OsString::from));

        assert_eq!(
            scan_stage_one(&full_args),
            Some(*expected_stage_one),
            "expected scoped stage_one match for {args:?}"
        );
        assert_parse_matches_full_cli(args);
    }
}

#[test]
fn fast_path_parsed_args_and_output_mode_match_full_cli() {
    let valid_key_id = "0".repeat(96);
    let upper_key_flag = format!("--key={}", "F".repeat(96));
    let cases: &[&[&str]] = &[
        &["inspect", "artifact.tar.gz.pqsig"],
        &["--json", "inspect", "artifact.tar.gz.pqsig"],
        &["inspect", "artifact.tar.gz.pqsig", "--color=never", "-q"],
        &["verify", "--key", &valid_key_id, "artifact.tar.gz"],
        &[
            "--color=always",
            "verify",
            "--key",
            &valid_key_id,
            &upper_key_flag,
            "--key-file",
            "keys.txt",
            "--sig-dir",
            "sigs",
            "--profile",
            "strict",
            "--offline",
            "a.bin",
            "b.bin",
            "--json",
        ],
        &[
            "verify",
            "--key-file=keys.txt",
            "--sig",
            "a.pqsig",
            "--profile=default",
            "-q",
            "a.bin",
        ],
        &["git-signer"],
        &["git-signer", "-bsau", "alice"],
        &["git-signer", "-bsauAlice", "--status-fd=2"],
        &[
            "--color=auto",
            "git-signer",
            "--status-fd=1",
            "--keyid-format=long",
            "--verify",
            "sig.asc",
            "-",
        ],
        &[
            "git-signer",
            "--detach-sign",
            "--sign",
            "--armor",
            "--local-user=bob",
            "--output=out.asc",
            "--batch",
            "--no-tty",
            "--verbose",
            "--yes",
            "--key-file",
            "dev.key",
            "--profile=strict",
            "--json",
            "payload.bin",
        ],
    ];

    for raw in cases {
        let mut full_args = Vec::with_capacity(raw.len() + 1);
        full_args.push(OsString::from("pqvcs-sign"));
        full_args.extend(raw.iter().map(OsString::from));

        let expected = parse_full_cli(&full_args)
            .unwrap_or_else(|e| panic!("full Cli::command() failed for {raw:?}: {e}"));
        let expected_mode = expected.output_mode();
        let matched = match_fast_path(&full_args[1..])
            .unwrap_or_else(|| panic!("expected fast-path match for {raw:?}"));

        match (matched, expected.command) {
            (FastPath::Inspect { mode, args }, Some(Command::Inspect(expected_args))) => {
                assert_eq!(mode, expected_mode, "mode mismatch for {raw:?}");
                assert_eq!(args, expected_args, "InspectArgs mismatch for {raw:?}");
            }
            (FastPath::Verify { mode, args }, Some(Command::Verify(expected_args))) => {
                assert_eq!(mode, expected_mode, "mode mismatch for {raw:?}");
                assert_eq!(args, expected_args, "VerifyArgs mismatch for {raw:?}");
            }
            (FastPath::GitSigner { mode, args }, Some(Command::GitSigner(expected_args))) => {
                assert_eq!(mode, expected_mode, "mode mismatch for {raw:?}");
                assert_eq!(*args, expected_args, "GitSignerArgs mismatch for {raw:?}");
            }
            (other, exp) => panic!("variant mismatch for {raw:?}: fast={other:?}, full={exp:?}"),
        }
    }
}

#[test]
fn static_top_level_help_matches_shallow_and_full_cli_byte_for_byte() {
    use top_level_help::{
        resolve_top_level_help, TopLevelHelpStream, TOP_LEVEL_LONG_HELP_ANSI,
        TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
    };

    let mut full = Cli::command().override_usage(top_level_usage());
    let mut shallow = build_shallow_top_level_command();

    for cmd in [&mut full, &mut shallow] {
        assert_eq!(TOP_LEVEL_SHORT_HELP_PLAIN, cmd.render_help().to_string());
        assert_eq!(
            TOP_LEVEL_LONG_HELP_PLAIN,
            cmd.render_long_help().to_string()
        );
        assert_eq!(
            TOP_LEVEL_SHORT_HELP_ANSI,
            cmd.render_help().ansi().to_string()
        );
        assert_eq!(
            TOP_LEVEL_LONG_HELP_ANSI,
            cmd.render_long_help().ansi().to_string()
        );
    }

    let cases: &[(&[&str], TopLevelHelpStream, u8, bool)] = &[
        (&[], TopLevelHelpStream::Stderr, 2, false),
        (&["-h"], TopLevelHelpStream::Stdout, 0, false),
        (&["--help"], TopLevelHelpStream::Stdout, 0, true),
        (&["help"], TopLevelHelpStream::Stdout, 0, true),
        (
            &["--color=never", "-h"],
            TopLevelHelpStream::Stdout,
            0,
            false,
        ),
        (&["--json", "help"], TopLevelHelpStream::Stdout, 0, true),
        (&["-q", "--help"], TopLevelHelpStream::Stdout, 0, true),
    ];

    for bin in ["pqvcs-sign", "pqvcs-sign.exe"] {
        for &(tail, expected_stream, expected_code, is_long) in cases {
            let (expected_plain, expected_ansi) = if is_long {
                (TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_LONG_HELP_ANSI)
            } else {
                (TOP_LEVEL_SHORT_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI)
            };
            let mut argv = Vec::with_capacity(tail.len() + 1);
            argv.push(bin);
            argv.extend_from_slice(tail);
            let os = os_args(&argv);
            let resolved = resolve_top_level_help(&os, || false, || false)
                .unwrap_or_else(|| panic!("expected static help match for {argv:?}"));
            assert_eq!(
                (resolved.stream, resolved.exit_code, resolved.text),
                (expected_stream, expected_code, expected_plain),
                "args={argv:?}"
            );
            for (label, clap_err) in [
                ("shallow", parse_cli_from(&os).unwrap_err()),
                ("full", parse_full_cli(&os).unwrap_err()),
            ] {
                assert_eq!(
                    (clap_err.use_stderr(), clap_err.exit_code()),
                    (
                        resolved.stream == TopLevelHelpStream::Stderr,
                        i32::from(resolved.exit_code)
                    ),
                    "{label} args={argv:?}"
                );
                assert_eq!(
                    clap_err.render().to_string(),
                    expected_plain,
                    "{label} plain args={argv:?}"
                );
                assert_eq!(
                    clap_err.render().ansi().to_string(),
                    expected_ansi,
                    "{label} ansi args={argv:?}"
                );
            }
        }
    }
}

#[test]
fn subcommand_help_renders_centralized_native_signer_backend_text() {
    for args in [
        &["pqvcs-sign", "sign", "--help"][..],
        &["pqvcs-sign", "key", "--help"][..],
        &["pqvcs-sign", "key", "rotate", "--help"][..],
        &["pqvcs-sign", "key", "revoke", "--help"][..],
        &["pqvcs-sign", "key", "attest-oidc", "--help"][..],
        &["pqvcs-sign", "git-signer", "--help"][..],
    ] {
        let rendered = parse_full_cli(&os_args(args))
            .expect_err(&format!("expected help for {args:?}"))
            .render()
            .to_string();
        let flat = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        for required in [
            "Windows Credential Manager",
            "cryptoki",
            "PQVCS_PKCS11_HELPER",
            "AWS KMS SigV4",
            "--features https-transport",
            "awskms://...",
        ] {
            assert!(
                flat.contains(required),
                "{args:?} missing {required:?}:\n{rendered}"
            );
        }
        for stale in [
            "Unix-only",
            "no native HSM driver",
            "no native cloud SDKs",
            "external-helper",
            "external helper on Windows",
        ] {
            assert!(
                !flat.contains(stale),
                "{args:?} contains stale {stale:?}:\n{rendered}"
            );
        }
    }
}
