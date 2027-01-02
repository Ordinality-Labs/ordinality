use std::ffi::OsString;
use std::path::PathBuf;

use pqvcs_sign_cli_schema::{parse_digest, parse_key_id, SignerBackendArg};

use super::fast_path::{match_fast_path_with_env_and_tty, FastPath};
use super::{parse_cli_from, Command};
use crate::git_signer::GitSignFormat;
use crate::output::OutputMode;

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match_fast_path_with_env_and_tty(args, |_| None, || false, || false)
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn clap_argv(items: &[&str]) -> Vec<OsString> {
    std::iter::once("pqvcs-sign")
        .chain(items.iter().copied())
        .map(OsString::from)
        .collect()
}

#[test]
fn fast_path_matches_verify_bundle_digest_revocation_and_claims() {
    let key_hex = "0".repeat(96);
    let auth_hex_a = "a".repeat(96);
    let auth_hex_b = "B".repeat(96);
    let digest_sha384 = format!("sha384:{}", "1".repeat(96));
    let digest_sha512 = format!("sha512:{}", "f".repeat(128));

    let key = parse_key_id(&key_hex).unwrap();
    let auth_a = parse_key_id(&auth_hex_a).unwrap();
    let auth_b = parse_key_id(&auth_hex_b).unwrap();
    let expected_sha384 = parse_digest(&digest_sha384).unwrap();
    let expected_sha512 = parse_digest(&digest_sha512).unwrap();

    // Space-separated `--flag value` form.
    let spaced = vec![
        "verify",
        "--key",
        &key_hex,
        "--bundle",
        "release.tar.gz.pqbundle",
        "--digest",
        &digest_sha384,
        "--revocation-file",
        "revocations.json",
        "--revocation-authority",
        &auth_hex_a,
        "--revocation-authority",
        &auth_hex_b,
        "--name",
        "release.tar.gz",
        "--repo",
        "Ordinality-Labs/ordinality",
        "--revision",
        "a23a8bac1",
        "--tag",
        "v0.9.0",
        "--run",
        "ci-123",
        "artifact.bin",
    ];
    match match_fast_path(&os_args(&spaced)).expect("expected verify spaced match") {
        FastPath::Verify { mode, args } => {
            assert_eq!(mode, OutputMode::HUMAN);
            assert_eq!(args.keys, vec![key]);
            assert_eq!(args.bundle, Some(PathBuf::from("release.tar.gz.pqbundle")));
            assert_eq!(args.sig, None);
            assert_eq!(args.sig_dir, None);
            assert_eq!(args.digest, Some(expected_sha384));
            assert_eq!(
                args.revocation_file,
                Some(PathBuf::from("revocations.json"))
            );
            assert_eq!(args.revocation_authorities, vec![auth_a, auth_b]);
            assert_eq!(args.name.as_deref(), Some("release.tar.gz"));
            assert_eq!(args.repo.as_deref(), Some("Ordinality-Labs/ordinality"));
            assert_eq!(args.revision.as_deref(), Some("a23a8bac1"));
            assert_eq!(args.tag.as_deref(), Some("v0.9.0"));
            assert_eq!(args.run.as_deref(), Some("ci-123"));
            assert_eq!(args.files, vec![PathBuf::from("artifact.bin")]);

            // Parity check against clap.
            let cli = parse_cli_from(&clap_argv(&spaced)).expect("clap should accept spaced");
            match cli.command {
                Some(Command::Verify(clap_args)) => assert_eq!(*args, *clap_args),
                other => panic!("unexpected clap command: {other:?}"),
            }
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Inline `--flag=value` form (including `=` inside claim values and sha512 digest).
    let bundle_eq = "--bundle=out.pqbundle";
    let digest_eq = format!("--digest={digest_sha512}");
    let rev_file_eq = "--revocation-file=rev.json";
    let auth_a_eq = format!("--revocation-authority={auth_hex_a}");
    let auth_b_eq = format!("--revocation-authority={auth_hex_b}");
    let equals_form = vec![
        "--json",
        "verify",
        "--key-file=keys.txt",
        bundle_eq,
        &digest_eq,
        rev_file_eq,
        &auth_a_eq,
        &auth_b_eq,
        "--name=pkg=v1.tar.gz",
        "--repo=org/repo",
        "--revision=deadbeef",
        "--tag=v1.0.0",
        "--run=job=42",
        "file=1.bin",
    ];
    match match_fast_path(&os_args(&equals_form)).expect("expected verify = match") {
        FastPath::Verify { mode, args } => {
            assert_eq!(mode, OutputMode::JSON);
            assert_eq!(args.key_files, vec![PathBuf::from("keys.txt")]);
            assert_eq!(args.bundle, Some(PathBuf::from("out.pqbundle")));
            assert_eq!(args.digest, Some(expected_sha512));
            assert_eq!(args.revocation_file, Some(PathBuf::from("rev.json")));
            assert_eq!(args.revocation_authorities, vec![auth_a, auth_b]);
            assert_eq!(args.name.as_deref(), Some("pkg=v1.tar.gz"));
            assert_eq!(args.repo.as_deref(), Some("org/repo"));
            assert_eq!(args.revision.as_deref(), Some("deadbeef"));
            assert_eq!(args.tag.as_deref(), Some("v1.0.0"));
            assert_eq!(args.run.as_deref(), Some("job=42"));
            assert_eq!(args.files, vec![PathBuf::from("file=1.bin")]);

            let cli = parse_cli_from(&clap_argv(&equals_form)).expect("clap should accept =");
            match cli.command {
                Some(Command::Verify(clap_args)) => assert_eq!(*args, *clap_args),
                other => panic!("unexpected clap command: {other:?}"),
            }
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn fast_path_rejects_verify_conflicts_duplicates_and_invalid_values() {
    let key_hex = "0".repeat(96);
    let digest_ok = format!("sha384:{}", "1".repeat(96));

    for fallthrough in [
        // --bundle mutual exclusion with --sig and --sig-dir
        vec![
            "verify",
            "--key",
            &key_hex,
            "--bundle",
            "a.pqbundle",
            "--sig",
            "a.pqsig",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--sig",
            "a.pqsig",
            "--bundle",
            "a.pqbundle",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--bundle=a.pqbundle",
            "--sig-dir=sigs",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--sig-dir",
            "sigs",
            "--bundle=a.pqbundle",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--bundle=a.pqbundle",
            "--sig=a.pqsig",
            "a.bin",
        ],
        // Duplicate single-value flags
        vec![
            "verify",
            "--key",
            &key_hex,
            "--bundle",
            "a.pqbundle",
            "--bundle",
            "b.pqbundle",
            "a.bin",
        ],
        vec![
            "verify", "--key", &key_hex, "--digest", &digest_ok, "--digest", &digest_ok, "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--revocation-file",
            "r1.json",
            "--revocation-file=r2.json",
            "a.bin",
        ],
        vec![
            "verify", "--key", &key_hex, "--name", "a", "--name=b", "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--repo",
            "a/b",
            "--repo=c/d",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--revision",
            "1",
            "--revision=2",
            "a.bin",
        ],
        vec![
            "verify", "--key", &key_hex, "--tag", "v1", "--tag=v2", "a.bin",
        ],
        vec![
            "verify", "--key", &key_hex, "--run", "1", "--run=2", "a.bin",
        ],
        // Empty, flag-prefixed, missing, and malformed values
        vec!["verify", "--key", &key_hex, "--bundle=", "a.bin"],
        vec!["verify", "--key", &key_hex, "--bundle", "-h", "a.bin"],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--digest",
            "sha256:abcd",
            "a.bin",
        ],
        vec!["verify", "--key", &key_hex, "--digest=", "a.bin"],
        vec!["verify", "--key", &key_hex, "--revocation-file=", "a.bin"],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--revocation-file",
            "-x",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--revocation-authority",
            "not-hex",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--revocation-authority=",
            "a.bin",
        ],
        vec!["verify", "--key", &key_hex, "--name", "", "a.bin"],
        vec!["verify", "--key", &key_hex, "--name=-bad", "a.bin"],
        vec!["verify", "--key", &key_hex, "--repo=", "a.bin"],
        vec!["verify", "--key", &key_hex, "--revision", "-v", "a.bin"],
        vec!["verify", "--key", &key_hex, "--tag=", "a.bin"],
        vec!["verify", "--key", &key_hex, "--run", "-1", "a.bin"],
        vec!["verify", "--key", &key_hex, "a.bin", "--run"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(&fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}

#[test]
fn fast_path_matches_git_signer_pins_revocation_and_format() {
    let pin_hex_a = "0".repeat(96);
    let pin_hex_b = "f".repeat(96);
    let auth_hex_a = "a".repeat(96);
    let auth_hex_b = "C".repeat(96);

    let pin_a = parse_key_id(&pin_hex_a).unwrap();
    let pin_b = parse_key_id(&pin_hex_b).unwrap();
    let auth_a = parse_key_id(&auth_hex_a).unwrap();
    let auth_b = parse_key_id(&auth_hex_b).unwrap();

    // Space-separated form with repeatable --pin and --revocation-authority.
    let spaced = vec![
        "git-signer",
        "--verify",
        "--pin",
        &pin_hex_a,
        "--pin",
        &pin_hex_b,
        "--pins-file",
        "allowed.keys",
        "--revocation-file",
        "revocations.json",
        "--revocation-authority",
        &auth_hex_a,
        "--revocation-authority",
        &auth_hex_b,
        "--format",
        "pq",
        "sig.asc",
        "-",
    ];
    match match_fast_path(&os_args(&spaced)).expect("expected git-signer spaced match") {
        FastPath::GitSigner { mode, args } => {
            assert_eq!(mode, OutputMode::HUMAN);
            assert!(args.verify);
            assert_eq!(args.pins, vec![pin_a, pin_b]);
            assert_eq!(args.pins_file, Some(PathBuf::from("allowed.keys")));
            assert_eq!(
                args.revocation_file,
                Some(PathBuf::from("revocations.json"))
            );
            assert_eq!(args.revocation_authorities, vec![auth_a, auth_b]);
            assert_eq!(args.format, Some(GitSignFormat::Pq));
            assert_eq!(
                args.files,
                vec![PathBuf::from("sig.asc"), PathBuf::from("-")]
            );

            let cli = parse_cli_from(&clap_argv(&spaced)).expect("clap should accept spaced");
            match cli.command {
                Some(Command::GitSigner(clap_args)) => assert_eq!(*args, clap_args),
                other => panic!("unexpected clap command: {other:?}"),
            }
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Inline `--flag=value` form and all GitSignFormat variants (`pq`, `ssh`, `dual`).
    let pin_a_eq = format!("--pin={pin_hex_a}");
    let pin_b_eq = format!("--pin={pin_hex_b}");
    let auth_a_eq = format!("--revocation-authority={auth_hex_a}");
    let equals_form = vec![
        "git-signer",
        "-bsa",
        &pin_a_eq,
        &pin_b_eq,
        "--pins-file=pins.txt",
        "--revocation-file=rev.json",
        &auth_a_eq,
        "--format=dual",
    ];
    match match_fast_path(&os_args(&equals_form)).expect("expected git-signer = match") {
        FastPath::GitSigner { mode, args } => {
            assert_eq!(mode, OutputMode::HUMAN);
            assert!(args.detach_sign && args.sign && args.armor);
            assert_eq!(args.pins, vec![pin_a, pin_b]);
            assert_eq!(args.pins_file, Some(PathBuf::from("pins.txt")));
            assert_eq!(args.revocation_file, Some(PathBuf::from("rev.json")));
            assert_eq!(args.revocation_authorities, vec![auth_a]);
            assert_eq!(args.format, Some(GitSignFormat::Dual));

            let cli = parse_cli_from(&clap_argv(&equals_form)).expect("clap should accept =");
            match cli.command {
                Some(Command::GitSigner(clap_args)) => assert_eq!(*args, clap_args),
                other => panic!("unexpected clap command: {other:?}"),
            }
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    for (raw, expected) in [
        ("pq", GitSignFormat::Pq),
        ("ssh", GitSignFormat::Ssh),
        ("dual", GitSignFormat::Dual),
    ] {
        let eq = format!("--format={raw}");
        for args in [
            vec!["git-signer", "-bsa", "--format", raw],
            vec!["git-signer", "-bsa", &eq],
        ] {
            match match_fast_path(&os_args(&args)).expect("expected format match") {
                FastPath::GitSigner { args: parsed, .. } => {
                    assert_eq!(parsed.format, Some(expected), "args={args:?}");
                }
                other => panic!("unexpected variant: {other:?}"),
            }
        }
    }
}

#[test]
fn fast_path_rejects_git_signer_duplicates_and_invalid_values() {
    for fallthrough in [
        // Duplicate single-value flags
        &["git-signer", "--pins-file", "a", "--pins-file", "b"][..],
        &["git-signer", "--pins-file=a", "--pins-file=b"],
        &[
            "git-signer",
            "--revocation-file",
            "a",
            "--revocation-file=b",
        ],
        &["git-signer", "--format", "pq", "--format", "ssh"],
        &["git-signer", "--format=pq", "--format=dual"],
        // Invalid, empty, missing, or flag-prefixed values
        &["git-signer", "--pin", "not-a-key-id"],
        &["git-signer", "--pin="],
        &["git-signer", "--pin"],
        &["git-signer", "--pins-file", ""],
        &["git-signer", "--pins-file="],
        &["git-signer", "--pins-file", "-h"],
        &["git-signer", "--pins-file=-h"],
        &["git-signer", "--revocation-file", ""],
        &["git-signer", "--revocation-file="],
        &["git-signer", "--revocation-file", "-v"],
        &["git-signer", "--revocation-authority", "short"],
        &["git-signer", "--revocation-authority="],
        &["git-signer", "--format", "invalid"],
        &["git-signer", "--format=PQ"],
        &["git-signer", "--format="],
        &["git-signer", "--format"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}

#[test]
fn fast_path_matches_verify_oidc_tlog_tsa_and_separator_with_clap_parity() {
    let key_hex = "0".repeat(96);
    let tlog_key_hex = "d".repeat(96);
    let tlog_key = parse_key_id(&tlog_key_hex).unwrap();

    let assert_verify_parity = |args: &[&str]| {
        let matched = match_fast_path(&os_args(args))
            .unwrap_or_else(|| panic!("expected FastPath::Verify for {args:?}"));
        let FastPath::Verify {
            mode: fast_mode,
            args: fast_args,
        } = matched
        else {
            panic!("unexpected variant: {matched:?}");
        };
        let cli = parse_cli_from(&clap_argv(args))
            .unwrap_or_else(|e| panic!("clap failed for {args:?}: {e}"));
        let clap_mode = OutputMode::resolve_with_env_and_tty(
            cli.global.json,
            cli.global.quiet,
            cli.global.color,
            |_| None,
            || false,
            || false,
        );
        assert_eq!(fast_mode, clap_mode, "mode mismatch for {args:?}");
        match cli.command {
            Some(Command::Verify(clap_args)) => {
                assert_eq!(*fast_args, *clap_args, "args={args:?}");
            }
            other => panic!("unexpected clap command: {other:?}"),
        }
    };

    // Space-separated OIDC + tlog + TSA + ca-bundle + `--` with hyphen-prefixed paths.
    let spaced = vec![
        "verify",
        "--oidc-issuer",
        "https://token.actions.githubusercontent.com",
        "--oidc-repo",
        "Ordinality-Labs/ordinality",
        "--oidc-subject",
        "repo:Ordinality-Labs/ordinality:ref:refs/tags/v1.0.0",
        "--oidc-jwks",
        "jwks.json",
        "--oidc-attestation",
        "att.json",
        "--ca-bundle",
        "ca.pem",
        "--tlog-proof",
        "proof.tlog.json",
        "--tlog-key",
        &tlog_key_hex,
        "--tlog-root",
        "deadbeef",
        "--tsa-cert",
        "tsa.pem",
        "--offline",
        "--",
        "-weird.bin",
        "--json",
    ];
    assert_verify_parity(&spaced);
    match match_fast_path(&os_args(&spaced)).unwrap() {
        FastPath::Verify { mode, args } => {
            assert_eq!(mode, OutputMode::HUMAN);
            assert_eq!(args.tlog_key, Some(tlog_key));
            assert_eq!(
                args.files,
                vec![PathBuf::from("-weird.bin"), PathBuf::from("--json")]
            );
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Inline `=` form.
    let tlog_key_eq = format!("--tlog-key={tlog_key_hex}");
    let equals_form = vec![
        "--json",
        "verify",
        "--oidc-issuer=https://issuer.example/v1?a=b",
        "--oidc-repo=org/repo",
        "--oidc-subject=sub=user@example.com",
        "--oidc-jwks=jwks.json",
        "--oidc-attestation=att.json",
        "--ca-bundle=ca.pem",
        "--tlog-proof=proof.json",
        &tlog_key_eq,
        "--tlog-root=abcd1234",
        "--tsa-cert=tsa.der",
        "a.bin",
        "--",
    ];
    assert_verify_parity(&equals_form);

    // Each OIDC anchor satisfies required_unless_present_any without --key / --key-file.
    for oidc_only in [
        &["verify", "--oidc-repo", "org/repo", "a.bin"][..],
        &["verify", "--oidc-issuer", "https://issuer.example", "a.bin"],
        &["verify", "--oidc-subject", "alice@example.com", "a.bin"],
    ] {
        assert_verify_parity(oidc_only);
    }

    for fallthrough in [
        // Missing anchor or missing/empty files after `--`.
        vec!["verify", "--oidc-jwks", "jwks.json", "a.bin"],
        vec!["verify", "--tlog-key", &tlog_key_hex, "a.bin"],
        vec!["verify", "--key", &key_hex, "--"],
        vec!["verify", "--key", &key_hex, "--", ""],
        vec!["verify", "--key", &key_hex, "--", "a.bin", ""],
        // Duplicate single-value flags.
        vec![
            "verify",
            "--oidc-issuer",
            "https://a",
            "--oidc-issuer=https://b",
            "a.bin",
        ],
        vec!["verify", "--oidc-repo", "a/b", "--oidc-repo=c/d", "a.bin"],
        vec!["verify", "--oidc-subject", "a", "--oidc-subject=b", "a.bin"],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--oidc-jwks",
            "a",
            "--oidc-jwks=b",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--oidc-attestation",
            "a",
            "--oidc-attestation=b",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--ca-bundle",
            "a",
            "--ca-bundle=b",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--tlog-proof",
            "a",
            "--tlog-proof=b",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--tlog-key",
            &tlog_key_hex,
            "--tlog-key",
            &tlog_key_hex,
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--tlog-root",
            "a",
            "--tlog-root=b",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex,
            "--tsa-cert",
            "a",
            "--tsa-cert=b",
            "a.bin",
        ],
        // Invalid --tlog-key.
        vec![
            "verify",
            "--key",
            &key_hex,
            "--tlog-key",
            "not-hex",
            "a.bin",
        ],
        vec!["verify", "--key", &key_hex, "--tlog-key=", "a.bin"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(&fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}

#[test]
fn fast_path_matches_git_signer_backend_dual_mode_and_separator_with_clap_parity() {
    let assert_git_signer_parity = |args: &[&str]| {
        let matched = match_fast_path(&os_args(args))
            .unwrap_or_else(|| panic!("expected FastPath::GitSigner for {args:?}"));
        let FastPath::GitSigner {
            mode: fast_mode,
            args: fast_args,
        } = matched
        else {
            panic!("unexpected variant: {matched:?}");
        };
        let cli = parse_cli_from(&clap_argv(args))
            .unwrap_or_else(|e| panic!("clap failed for {args:?}: {e}"));
        let clap_mode = OutputMode::resolve_with_env_and_tty(
            cli.global.json,
            cli.global.quiet,
            cli.global.color,
            |_| None,
            || false,
            || false,
        );
        assert_eq!(fast_mode, clap_mode, "mode mismatch for {args:?}");
        match cli.command {
            Some(Command::GitSigner(clap_args)) => {
                assert_eq!(*fast_args, clap_args, "args={args:?}");
            }
            other => panic!("unexpected clap command: {other:?}"),
        }
    };

    for (raw, expected) in [
        ("software", SignerBackendArg::Software),
        ("os-keychain", SignerBackendArg::OsKeychain),
        ("pkcs11", SignerBackendArg::Pkcs11),
        ("cloud-kms", SignerBackendArg::CloudKms),
    ] {
        let eq = format!("--signer-backend={raw}");
        for args in [
            vec!["git-signer", "-bsa", "--signer-backend", raw],
            vec!["git-signer", "-bsa", &eq],
        ] {
            assert_git_signer_parity(&args);
            match match_fast_path(&os_args(&args)).unwrap() {
                FastPath::GitSigner { args: parsed, .. } => {
                    assert_eq!(parsed.signer_backend, Some(expected), "args={args:?}");
                }
                other => panic!("unexpected variant: {other:?}"),
            }
        }
    }

    for args in [
        &[
            "git-signer",
            "-bsa",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "awskms://arn:aws:kms:us-east-1:123:key/abc",
            "--ca-bundle",
            "/tmp/ca.pem",
            "--format",
            "dual",
            "--ssh-key",
            "id_ed25519",
            "--pqsig-dir",
            "sigs",
            "--",
            "-weird.asc",
            "--json",
            "-",
        ][..],
        &[
            "git-signer",
            "--verify",
            "--signer-backend=pkcs11",
            "--key-uri=pkcs11:token=dev;object=git",
            "--ca-bundle=ca.pem",
            "--ssh-key=id_ed25519",
            "--pqsig-dir=sigs",
            "--",
            "sig.asc",
        ],
        &["git-signer", "-bsa", "--"],
    ] {
        assert_git_signer_parity(args);
    }

    for fallthrough in [
        &["git-signer", "--", ""][..],
        &["git-signer", "--", "sig.asc", ""],
        &["git-signer", "--signer-backend", "invalid"],
        &["git-signer", "--signer-backend=CLOUD-KMS"],
        &["git-signer", "--signer-backend="],
        &[
            "git-signer",
            "--signer-backend",
            "software",
            "--signer-backend=pkcs11",
        ],
        &["git-signer", "--key-uri", ""],
        &["git-signer", "--key-uri="],
        &["git-signer", "--key-uri", "-h"],
        &["git-signer", "--key-uri", "a", "--key-uri=b"],
        &["git-signer", "--ca-bundle="],
        &["git-signer", "--ca-bundle", "a", "--ca-bundle=b"],
        &["git-signer", "--ssh-key="],
        &["git-signer", "--ssh-key", "-x"],
        &["git-signer", "--ssh-key", "a", "--ssh-key=b"],
        &["git-signer", "--pqsig-dir="],
        &["git-signer", "--pqsig-dir", "a", "--pqsig-dir=b"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}
