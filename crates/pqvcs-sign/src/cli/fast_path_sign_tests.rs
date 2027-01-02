use std::ffi::OsString;
use std::path::PathBuf;

use pqvcs_sign_cli_schema::SignerBackendArg;

use super::fast_path::{match_fast_path_with_env_and_tty, FastPath, MAX_SIGN_FAST_PATH_ARGS};
use super::{parse_cli_from, Command};
use crate::keys::ProfileArg;
use crate::output::OutputMode;
use crate::sign::HashArg;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match_fast_path_with_env_and_tty(args, |_| None, || false, || false)
}

fn assert_sign_fast_path_matches_clap(args: &[&str]) {
    let cli_args = os_args(args);
    let matched = match_fast_path(&cli_args)
        .unwrap_or_else(|| panic!("expected FastPath::Sign match for {args:?}"));
    let FastPath::Sign {
        mode: fast_mode,
        args: fast_args,
    } = matched
    else {
        panic!("expected FastPath::Sign, got {matched:?} for {args:?}");
    };

    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push(OsString::from("pqvcs-sign"));
    full_args.extend(cli_args);
    let parsed = parse_cli_from(&full_args)
        .unwrap_or_else(|err| panic!("expected clap parse success for {args:?}: {err}"));
    let clap_mode = OutputMode::resolve_with_env_and_tty(
        parsed.global.json,
        parsed.global.quiet,
        parsed.global.color,
        |_| None,
        || false,
        || false,
    );
    assert_eq!(fast_mode, clap_mode, "OutputMode mismatch for {args:?}");
    match parsed.command {
        Some(Command::Sign(clap_args)) => {
            assert_eq!(*fast_args, clap_args, "SignArgs mismatch for {args:?}");
        }
        other => panic!("expected Command::Sign, got {other:?} for {args:?}"),
    }
}

#[test]
fn fast_path_sign_matches_common_combinations_with_clap_parity() {
    let cases: &[&[&str]] = &[
        &["sign", "artifact.tar.gz"],
        &["sign", "-f", "artifact.tar.gz"],
        &["sign", "--force", "artifact.tar.gz"],
        &["--json", "sign", "artifact.tar.gz"],
        &["sign", "--json", "--force", "artifact.tar.gz"],
        &["sign", "-q", "artifact.tar.gz"],
        &["--quiet", "sign", "artifact.tar.gz"],
        &["--color=never", "sign", "artifact.tar.gz"],
        &["sign", "--color", "always", "artifact.tar.gz"],
        &["sign", "--key-file", "/tmp/ci.key", "artifact.tar.gz"],
        &["sign", "--key-file=/tmp/ci.key", "artifact.tar.gz"],
        &[
            "sign",
            "--out-dir",
            "sigs",
            "--hash",
            "sha512",
            "a.bin",
            "b.bin",
        ],
        &[
            "sign",
            "--out-dir=sigs",
            "--hash=sha384",
            "--profile=strict",
            "a.bin",
            "b.bin",
        ],
        &[
            "sign",
            "--name",
            "app-1.0.tar.gz",
            "--repo",
            "https://github.com/o/n",
            "--revision",
            "abc123",
            "--tag",
            "v1.0.0",
            "--run",
            "https://github.com/o/n/actions/runs/1",
            "--profile",
            "default",
            "--tlog-url",
            "https://rekor.sigstore.dev",
            "--ca-bundle",
            "/etc/ssl/ca.pem",
            "artifact.tar.gz",
        ],
        &[
            "--json",
            "sign",
            "--name=app.bin",
            "--repo=o/n",
            "--revision=deadbeef",
            "--tag=v2",
            "--run=42",
            "--tlog-url=https://tlog.example",
            "--ca-bundle=/tmp/ca.pem",
            "--bundle",
            "--oidc-attestation",
            "oidc.json",
            "--revocation-file=rev.json",
            "--timestamp-token",
            "ts.der",
            "-f",
            "artifact.bin",
        ],
        &[
            "sign",
            "a.bin",
            "--force",
            "b.bin",
            "--out-dir",
            "out",
            "c.bin",
        ],
    ];

    for args in cases {
        assert_sign_fast_path_matches_clap(args);
    }

    // Spot-check parsed fields explicitly.
    let matched = match_fast_path(&os_args(&[
        "--json",
        "sign",
        "-f",
        "--hash=sha512",
        "--profile",
        "strict",
        "--key-file",
        "k.key",
        "--out-dir=out",
        "a.bin",
        "b.bin",
    ]))
    .expect("expected FastPath::Sign");
    match matched {
        FastPath::Sign { mode, args } => {
            assert_eq!(mode, OutputMode::JSON);
            assert!(args.force);
            assert_eq!(args.hash, HashArg::Sha512);
            assert_eq!(args.profile, Some(ProfileArg::Strict));
            assert_eq!(args.key_file, Some(PathBuf::from("k.key")));
            assert_eq!(args.out_dir, Some(PathBuf::from("out")));
            assert_eq!(
                args.files,
                vec![PathBuf::from("a.bin"), PathBuf::from("b.bin")]
            );
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn fast_path_sign_falls_back_to_clap_on_edge_and_invalid_cases() {
    let fallbacks: &[&[&str]] = &[
        // Missing files
        &["sign"],
        &["sign", "--force"],
        // Help
        &["sign", "--help"],
        &["sign", "-h"],
        // Empty or missing files after `--`
        &["sign", "--"],
        &["sign", "--", ""],
        &["sign", "--", "file.bin", ""],
        &["sign", "--name", "x", "--", "-a.bin", "-b.bin"],
        // Unknown / unsupported flags and short clusters
        &["sign", "--unknown", "file.bin"],
        &["sign", "-fq", "file.bin"],
        // Duplicate or invalid --signer-backend / --key-uri
        &["sign", "--signer-backend", "invalid", "file.bin"],
        &["sign", "--signer-backend=PKCS11", "file.bin"],
        &["sign", "--signer-backend=", "file.bin"],
        &[
            "sign",
            "--signer-backend",
            "software",
            "--signer-backend=cloud-kms",
            "file.bin",
        ],
        &["sign", "--key-uri", "", "file.bin"],
        &["sign", "--key-uri=", "file.bin"],
        &["sign", "--key-uri", "-f", "file.bin"],
        &["sign", "--key-uri", "a", "--key-uri=b", "file.bin"],
        // Duplicate flags
        &["sign", "-f", "--force", "file.bin"],
        &["sign", "--force", "--force", "file.bin"],
        &["sign", "--bundle", "--bundle", "file.bin"],
        &["sign", "--hash", "sha384", "--hash", "sha512", "file.bin"],
        &["sign", "--hash=sha384", "--hash=sha384", "file.bin"],
        &["sign", "--key-file", "a", "--key-file=b", "file.bin"],
        &["sign", "--out-dir", "a", "--out-dir", "b", "file.bin"],
        &[
            "sign",
            "--profile",
            "default",
            "--profile=strict",
            "file.bin",
        ],
        &["sign", "--name", "a", "--name=b", "file.bin"],
        &["sign", "--repo", "a", "--repo=b", "file.bin"],
        &["sign", "--revision", "a", "--revision=b", "file.bin"],
        &["sign", "--tag", "a", "--tag=b", "file.bin"],
        &["sign", "--run", "a", "--run=b", "file.bin"],
        &["sign", "--tlog-url", "a", "--tlog-url=b", "file.bin"],
        &["sign", "--ca-bundle", "a", "--ca-bundle=b", "file.bin"],
        &["sign", "--json", "-q", "file.bin"],
        &["--json", "sign", "--json", "file.bin"],
        // Invalid enum values
        &["sign", "--hash", "sha256", "file.bin"],
        &["sign", "--hash=SHA384", "file.bin"],
        &["sign", "--profile", "bogus", "file.bin"],
        &["sign", "--color", "invalid", "file.bin"],
        // Missing or empty or flag-like values
        &["sign", "--key-file"],
        &["sign", "--key-file="],
        &["sign", "--key-file", "-f", "file.bin"],
        &["sign", "--repo", "", "file.bin"],
        &["sign", "--repo=", "file.bin"],
        &["sign", ""],
        // --name with multiple files
        &["sign", "--name", "x", "a.bin", "b.bin"],
        // --bundle-dependent flags without --bundle
        &["sign", "--oidc-attestation", "a.json", "file.bin"],
        &["sign", "--revocation-file", "r.json", "file.bin"],
        &["sign", "--timestamp-token", "t.der", "file.bin"],
        &["sign", "--oidc-attestation=a.json", "file.bin"],
    ];

    for args in fallbacks {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }

    // Argument count above fast-path cap falls back to clap.
    let mut over_cap = Vec::with_capacity(MAX_SIGN_FAST_PATH_ARGS + 1);
    over_cap.push(OsString::from("sign"));
    for i in 0..MAX_SIGN_FAST_PATH_ARGS {
        over_cap.push(OsString::from(format!("f{i}.bin")));
    }
    assert!(over_cap.len() > MAX_SIGN_FAST_PATH_ARGS);
    assert_eq!(match_fast_path(&over_cap), None);
}

#[test]
fn fast_path_sign_matches_backend_key_uri_and_separator_with_clap_parity() {
    for (raw, expected) in [
        ("software", SignerBackendArg::Software),
        ("os-keychain", SignerBackendArg::OsKeychain),
        ("pkcs11", SignerBackendArg::Pkcs11),
        ("cloud-kms", SignerBackendArg::CloudKms),
    ] {
        let eq = format!("--signer-backend={raw}");
        for args in [
            vec!["sign", "--signer-backend", raw, "artifact.bin"],
            vec!["sign", &eq, "artifact.bin"],
        ] {
            assert_sign_fast_path_matches_clap(&args);
            match match_fast_path(&os_args(&args)).unwrap() {
                FastPath::Sign { args: parsed, .. } => {
                    assert_eq!(parsed.signer_backend, Some(expected), "args={args:?}");
                }
                other => panic!("unexpected variant: {other:?}"),
            }
        }
    }

    for args in [
        &[
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "awskms://arn:aws:kms:us-east-1:123:key/abc?k=v",
            "--ca-bundle",
            "ca.pem",
            "--",
            "-weird.bin",
            "--json",
            "-",
        ][..],
        &[
            "--json",
            "sign",
            "--signer-backend=pkcs11",
            "--key-uri=pkcs11:token=hsm;object=rel",
            "--name",
            "custom.bin",
            "--",
            "-dash.bin",
        ],
        &["sign", "artifact.bin", "--"],
    ] {
        assert_sign_fast_path_matches_clap(args);
    }
}

#[cfg(unix)]
#[test]
fn fast_path_sign_rejects_non_utf8_arg() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("sign"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[
            OsString::from("sign"),
            OsString::from("--key-file"),
            bad,
            OsString::from("file.bin"),
        ]),
        None
    );
}
