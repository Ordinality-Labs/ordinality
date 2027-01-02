use std::ffi::OsString;

use pqvcs_sign_cli_schema::SignerBackendArg;

use super::fast_path::{match_fast_path_with_env_and_tty, FastPath};
use super::{parse_cli_from, Command};
use crate::output::OutputMode;

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match_fast_path_with_env_and_tty(args, |_| None, || false, || false)
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn fast_path_matches_key_backend_ca_bundle_and_separator_with_clap_parity() {
    let assert_key_parity = |args: &[&str]| {
        let matched = match_fast_path(&os_args(args))
            .unwrap_or_else(|| panic!("expected FastPath::Key for {args:?}"));
        let FastPath::Key {
            mode: fast_mode,
            key_file,
            signer_backend,
            key_uri,
            ca_bundle,
            profile,
        } = matched
        else {
            panic!("unexpected variant: {matched:?}");
        };
        let mut argv = vec![OsString::from("pqvcs-sign")];
        argv.extend(os_args(args));
        let cli = parse_cli_from(&argv).unwrap_or_else(|e| panic!("clap failed for {args:?}: {e}"));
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
            Some(Command::Key(clap_args)) => {
                assert_eq!(key_file, clap_args.key_file, "args={args:?}");
                assert_eq!(signer_backend, clap_args.signer_backend, "args={args:?}");
                assert_eq!(key_uri, clap_args.key_uri, "args={args:?}");
                assert_eq!(ca_bundle, clap_args.ca_bundle, "args={args:?}");
                assert_eq!(profile, clap_args.profile, "args={args:?}");
                assert!(clap_args.action.is_none(), "args={args:?}");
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
        for args in [vec!["key", "--signer-backend", raw], vec!["key", &eq]] {
            assert_key_parity(&args);
            match match_fast_path(&os_args(&args)).unwrap() {
                FastPath::Key { signer_backend, .. } => {
                    assert_eq!(signer_backend, Some(expected), "args={args:?}");
                }
                other => panic!("unexpected variant: {other:?}"),
            }
        }
    }

    for args in [
        &[
            "--json",
            "--color",
            "never",
            "key",
            "--key-file",
            "k.key",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "awskms://arn:aws:kms:us-east-1:123:key/abc?foo=bar",
            "--ca-bundle",
            "/tmp/ca.pem",
            "--profile",
            "strict",
            "--",
        ][..],
        &[
            "key",
            "--key-file=k.key",
            "--signer-backend=pkcs11",
            "--key-uri=pkcs11:token=hsm;object=sig",
            "--ca-bundle=/tmp/ca.pem",
            "--profile=default",
        ],
        &["key", "--"],
    ] {
        assert_key_parity(args);
    }

    for fallthrough in [
        &["key", "--", "--json"][..],
        &["key", "--", "extra"],
        &["key", "--", ""],
        &["key", "--signer-backend", "invalid"],
        &["key", "--signer-backend=SOFTWARE"],
        &["key", "--signer-backend="],
        &["key", "--signer-backend"],
        &[
            "key",
            "--signer-backend",
            "software",
            "--signer-backend=pkcs11",
        ],
        &["key", "--key-uri"],
        &["key", "--key-uri="],
        &["key", "--key-uri", "-h"],
        &["key", "--key-uri", "a", "--key-uri=b"],
        &["key", "--ca-bundle"],
        &["key", "--ca-bundle="],
        &["key", "--ca-bundle", "-x"],
        &["key", "--ca-bundle", "a", "--ca-bundle=b"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}
