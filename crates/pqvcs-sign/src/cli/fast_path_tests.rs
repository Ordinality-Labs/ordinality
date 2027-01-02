use std::ffi::OsString;
use std::path::PathBuf;

use super::fast_path::{match_fast_path_with_env_and_tty, FastPath};
use pqvcs_sign_cli_schema::KeyIdArg;
fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match_fast_path_with_env_and_tty(args, |_| None, || false, || false)
}
use crate::keys::ProfileArg;
use crate::output::OutputMode;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn fast_path_matches_version_variants_in_any_order() {
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(FastPath::Version(OutputMode::HUMAN))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V"])),
        Some(FastPath::Version(OutputMode::HUMAN))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "--json"])),
        Some(FastPath::Version(OutputMode::JSON))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "--version"])),
        Some(FastPath::Version(OutputMode::JSON))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "--json"])),
        Some(FastPath::Version(OutputMode::JSON))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "-V"])),
        Some(FastPath::Version(OutputMode::JSON))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "-q"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-q", "--version"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "--quiet"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "--version"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "-q"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-q", "-V"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "--quiet"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "-V"])),
        Some(FastPath::Version(OutputMode::QUIET))
    );
}

#[test]
fn fast_path_matches_plain_key_variants_in_valid_positions() {
    assert_eq!(
        match_fast_path(&os_args(&["key"])),
        Some(FastPath::Key {
            mode: OutputMode::HUMAN,
            key_file: None,
            signer_backend: None,
            key_uri: None,
            ca_bundle: None,
            profile: None,
        })
    );
    for args in [&["key", "--json"][..], &["--json", "key"]] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: OutputMode::JSON,
                key_file: None,
                signer_backend: None,
                key_uri: None,
                ca_bundle: None,
                profile: None,
            }),
            "args={args:?}"
        );
    }
    for args in [
        &["key", "-q"][..],
        &["-q", "key"],
        &["key", "--quiet"],
        &["--quiet", "key"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: OutputMode::QUIET,
                key_file: None,
                signer_backend: None,
                key_uri: None,
                ca_bundle: None,
                profile: None,
            }),
            "args={args:?}"
        );
    }
    for args in [
        &["key", "--key-file", "/tmp/ci.key", "--json"][..],
        &["--json", "key", "--key-file=/tmp/ci.key"],
        &["key", "--json", "--key-file=/tmp/ci.key"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: OutputMode::JSON,
                key_file: Some(PathBuf::from("/tmp/ci.key")),
                signer_backend: None,
                key_uri: None,
                ca_bundle: None,
                profile: None,
            }),
            "args={args:?}"
        );
    }
    for args in [
        &["key", "--profile", "strict", "--key-file", "k.txt", "-q"][..],
        &["--quiet", "key", "--key-file=k.txt", "--profile=strict"],
        &["key", "-q", "--profile=strict", "--key-file", "k.txt"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: OutputMode::QUIET,
                key_file: Some(PathBuf::from("k.txt")),
                signer_backend: None,
                key_uri: None,
                ca_bundle: None,
                profile: Some(ProfileArg::Strict),
            }),
            "args={args:?}"
        );
    }
    assert_eq!(
        match_fast_path(&os_args(&["key", "--profile=default"])),
        Some(FastPath::Key {
            mode: OutputMode::HUMAN,
            key_file: None,
            signer_backend: None,
            key_uri: None,
            ca_bundle: None,
            profile: Some(ProfileArg::Default),
        })
    );
}

#[test]
fn fast_path_matches_version_and_key_with_color() {
    for (args, expected) in [
        (&["--version", "--color", "never"][..], OutputMode::HUMAN),
        (
            &["--color=always", "--version"],
            OutputMode::human(true, true),
        ),
        (&["-V", "--color", "auto"], OutputMode::HUMAN),
        (&["--color=never", "-V", "--json"], OutputMode::JSON),
        (
            &["--json", "--version", "--color", "always"],
            OutputMode::JSON,
        ),
        (&["--color", "auto", "-q", "--version"], OutputMode::QUIET),
        (&["--quiet", "--color=never", "-V"], OutputMode::QUIET),
        (
            &["--quiet", "--color=always", "-V"],
            OutputMode::quiet(true),
        ),
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Version(expected)),
            "args={args:?}"
        );
    }

    for (args, expected_mode) in [
        (&["key", "--color", "never"][..], OutputMode::HUMAN),
        (&["--color=always", "key"], OutputMode::human(true, true)),
        (&["--color", "auto", "key"], OutputMode::HUMAN),
        (&["key", "--color=auto"], OutputMode::HUMAN),
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: expected_mode,
                key_file: None,
                signer_backend: None,
                key_uri: None,
                ca_bundle: None,
                profile: None,
            }),
            "args={args:?}"
        );
    }

    assert_eq!(
        match_fast_path(&os_args(&[
            "--color",
            "never",
            "--json",
            "key",
            "--key-file",
            "k.txt",
            "--profile",
            "strict",
        ])),
        Some(FastPath::Key {
            mode: OutputMode::JSON,
            key_file: Some(PathBuf::from("k.txt")),
            signer_backend: None,
            key_uri: None,
            ca_bundle: None,
            profile: Some(ProfileArg::Strict),
        })
    );
}

#[test]
fn fast_path_falls_through_on_conflicts_help_duplicates_and_subcommands() {
    for args in [
        &[][..],
        &["-h"],
        &["--help"],
        &["--version", "--help"],
        &["--version", "--json", "--quiet"],
        &["--version", "--json", "-q"],
        &["-V", "--json", "-q"],
        &["--version", "--version"],
        &["-V", "--version"],
        &["-Vq"],
        &["--json"],
        &["--quiet"],
        &["--version", "key"],
        &["key", "--version"],
        &["key", "-h"],
        &["key", "--help"],
        &["--help", "key"],
        &["key", "--json", "--quiet"],
        &["--json", "key", "-q"],
        &["-q", "key", "--json"],
        &["--json", "key", "--json"],
        &["-q", "key", "--quiet"],
        &["key", "-q", "-q"],
        &["--key-file", "k.txt", "key"],
        &["--key-file=k.txt", "key"],
        &["--profile", "strict", "key"],
        &["--profile=strict", "key"],
        &["key", "--key-file"],
        &["key", "--key-file="],
        &["key", "--key-file", "-h"],
        &["key", "--key-file=-h"],
        &["key", "--key-file", "a", "--key-file", "b"],
        &["key", "--key-file=a", "--key-file=b"],
        &["key", "--profile"],
        &["key", "--profile="],
        &["key", "--profile", "unknown"],
        &["key", "--profile=STRICT"],
        &["key", "--profile", "default", "--profile=strict"],
        &["--color", "never"],
        &["--version", "--color"],
        &["--version", "--color="],
        &["--version", "--color", "invalid"],
        &["--version", "--color=NEVER"],
        &["--version", "--color", "never", "--color=auto"],
        &["key", "--color"],
        &["key", "--color="],
        &["key", "--color", "invalid"],
        &["key", "--color=ALWAYS"],
        &["--color", "never", "key", "--color=auto"],
        &["key", "--color=never", "--color=always"],
        &["key", "--", "--json"],
        &["key", "rotate"],
        &["key", "revoke"],
        &["key", "attest-oidc"],
        &["--json", "key", "rotate"],
        &["key", "--unknown"],
        &["key", "extra"],
        &[
            "key",
            "--json",
            "--key-file",
            "a",
            "--profile",
            "strict",
            "--extra",
        ],
        &["sign"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_arg() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("--version"), bad.clone()]),
        None
    );
    assert_eq!(match_fast_path(&[OsString::from("key"), bad.clone()]), None);
    assert_eq!(
        match_fast_path(&[
            OsString::from("key"),
            OsString::from("--key-file"),
            bad.clone()
        ]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("inspect"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[
            OsString::from("verify"),
            OsString::from("--key-file"),
            OsString::from("keys.txt"),
            bad.clone(),
        ]),
        None
    );
    assert_eq!(match_fast_path(&[OsString::from("git-signer"), bad]), None);
}

#[test]
fn fast_path_matches_inspect_variants_in_any_valid_order() {
    use crate::verify::InspectArgs;

    for (args, expected_mode) in [
        (&["inspect", "a.pqsig"][..], OutputMode::HUMAN),
        (&["inspect", "a.pqsig", "--json"], OutputMode::JSON),
        (&["--json", "inspect", "a.pqsig"], OutputMode::JSON),
        (&["inspect", "--json", "a.pqsig"], OutputMode::JSON),
        (&["inspect", "-q", "a.pqsig"], OutputMode::QUIET),
        (&["--quiet", "inspect", "a.pqsig"], OutputMode::QUIET),
        (
            &["--color", "never", "inspect", "a.pqsig", "--json"],
            OutputMode::JSON,
        ),
        (
            &["inspect", "a.pqsig", "--color=always", "-q"],
            OutputMode::quiet(true),
        ),
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Inspect {
                mode: expected_mode,
                args: InspectArgs {
                    signature: PathBuf::from("a.pqsig"),
                },
            }),
            "args={args:?}"
        );
    }

    for fallthrough in [
        &["inspect"][..],
        &["inspect", "a.pqsig", "b.pqsig"],
        &["inspect", "--help"],
        &["inspect", "-h"],
        &["inspect", "--", "a.pqsig"],
        &["inspect", "--unknown", "a.pqsig"],
        &["inspect", "--json", "-q", "a.pqsig"],
        &["--json", "inspect", "--json", "a.pqsig"],
        &["inspect", "--color=bad", "a.pqsig"],
        &["inspect", ""],
    ] {
        assert_eq!(
            match_fast_path(&os_args(fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}

#[test]
fn fast_path_matches_verify_variants_and_rejects_invalid_or_unsupported() {
    use crate::verify::parse_key_id;

    let key_hex_a = "0".repeat(96);
    let key_hex_b = "A".repeat(96);
    let key_a = parse_key_id(&key_hex_a).unwrap();
    let key_b = parse_key_id(&key_hex_b).unwrap();

    for args in [
        vec!["verify", "--key", &key_hex_a, "release.tar.gz"],
        vec!["verify", "release.tar.gz", "--key", &key_hex_a],
        vec![
            "--color=never",
            "verify",
            &format!("--key={key_hex_a}"),
            "release.tar.gz",
        ],
    ] {
        let matched = match_fast_path(&os_args(&args)).expect("expected verify fast-path match");
        match matched {
            FastPath::Verify { mode, args: parsed } => {
                assert_eq!(mode, OutputMode::HUMAN);
                assert_eq!(parsed.files, vec![PathBuf::from("release.tar.gz")]);
                assert_eq!(parsed.keys, vec![KeyIdArg(key_a.0)]);
                assert!(parsed.key_files.is_empty());
                assert!(!parsed.offline);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    // Batch verify with multiple keys, key-files, --sig-dir, --profile, --offline, and global flags.
    let batch_args = vec![
        "--json",
        "verify",
        "--key",
        &key_hex_a,
        "--key",
        &key_hex_b,
        "--key-file",
        "keys1.txt",
        "--key-file=keys2.txt",
        "--sig-dir",
        "sigs",
        "--profile=strict",
        "--offline",
        "--color",
        "never",
        "a.bin",
        "b.bin",
        "c.bin",
    ];
    match match_fast_path(&os_args(&batch_args)).expect("expected batch verify match") {
        FastPath::Verify { mode, args: parsed } => {
            assert_eq!(mode, OutputMode::JSON);
            assert_eq!(parsed.keys, vec![KeyIdArg(key_a.0), KeyIdArg(key_b.0)]);
            assert_eq!(
                parsed.key_files,
                vec![PathBuf::from("keys1.txt"), PathBuf::from("keys2.txt")]
            );
            assert_eq!(parsed.sig, None);
            assert_eq!(parsed.sig_dir, Some(PathBuf::from("sigs")));
            assert_eq!(parsed.profile, Some(ProfileArg::Strict));
            assert!(parsed.offline);
            assert_eq!(
                parsed.files,
                vec![
                    PathBuf::from("a.bin"),
                    PathBuf::from("b.bin"),
                    PathBuf::from("c.bin"),
                ]
            );
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Single verify with --sig and --key-file.
    let sig_args = vec![
        "verify",
        "--key-file",
        "keys.txt",
        "--sig=custom.pqsig",
        "--profile",
        "default",
        "-q",
        "a.bin",
    ];
    match match_fast_path(&os_args(&sig_args)).expect("expected --sig verify match") {
        FastPath::Verify { mode, args: parsed } => {
            assert_eq!(mode, OutputMode::QUIET);
            assert_eq!(parsed.sig, Some(PathBuf::from("custom.pqsig")));
            assert_eq!(parsed.profile, Some(ProfileArg::Default));
            assert_eq!(parsed.files, vec![PathBuf::from("a.bin")]);
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    for fallthrough in [
        vec!["verify"],
        vec!["verify", "a.bin"],
        vec!["verify", "--key", &key_hex_a],
        vec!["verify", "--key", "not-a-key-id", "a.bin"],
        vec!["verify", "--key=short", "a.bin"],
        vec!["verify", "--key", &key_hex_a, "--help"],
        vec!["verify", "--key", &key_hex_a, "-h"],
        vec![
            "verify",
            "--key",
            &key_hex_a,
            "--sig",
            "a.pqsig",
            "--sig-dir",
            "d",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex_a,
            "--sig-dir",
            "d",
            "--sig",
            "a.pqsig",
            "a.bin",
        ],
        vec![
            "verify", "--key", &key_hex_a, "--sig", "a.pqsig", "--sig", "b.pqsig", "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex_a,
            "--offline",
            "--offline",
            "a.bin",
        ],
        vec![
            "verify",
            "--key",
            &key_hex_a,
            "--profile",
            "default",
            "--profile=strict",
            "a.bin",
        ],
        vec!["verify", "--key", &key_hex_a, "--profile", "bogus", "a.bin"],
        vec!["verify", "--key", &key_hex_a, "--json", "-q", "a.bin"],
        vec!["verify", "--key", &key_hex_a, "--unknown", "a.bin"],
        vec!["verify", "--key-file", "", "a.bin"],
        vec!["verify", "--key-file", "-h", "a.bin"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(&fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}

#[test]
fn fast_path_matches_git_signer_variants_and_rejects_invalid_or_unsupported() {
    // Standard Git commit/tag signing: `-bsau <user> --status-fd=2`
    let sign_args = &[
        "git-signer",
        "--status-fd=2",
        "-bsau",
        "alice@example.com",
        "--key-file",
        "ci.key",
        "--profile",
        "strict",
    ];
    match match_fast_path(&os_args(sign_args)).expect("expected git-signer sign match") {
        FastPath::GitSigner { mode, args } => {
            assert_eq!(mode, OutputMode::HUMAN);
            assert!(args.detach_sign && args.sign && args.armor);
            assert_eq!(args.local_user.as_deref(), Some("alice@example.com"));
            assert_eq!(args.status_fd, Some(2));
            assert_eq!(args.key_file, Some(PathBuf::from("ci.key")));
            assert_eq!(args.profile, Some(ProfileArg::Strict));
            assert!(!args.verify);
            assert!(args.files.is_empty());
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Standard Git verification with stdin `-` payload:
    let verify_args = &[
        "git-signer",
        "--status-fd=1",
        "--keyid-format=long",
        "--verify",
        "/tmp/.git_vtag_tmp123",
        "-",
    ];
    match match_fast_path(&os_args(verify_args)).expect("expected git-signer verify match") {
        FastPath::GitSigner { mode, args } => {
            assert_eq!(mode, OutputMode::HUMAN);
            assert!(args.verify);
            assert_eq!(args.status_fd, Some(1));
            assert_eq!(args.keyid_format.as_deref(), Some("long"));
            assert_eq!(
                args.files,
                vec![PathBuf::from("/tmp/.git_vtag_tmp123"), PathBuf::from("-")]
            );
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Attached short values, long equivalents, and compatibility flags.
    let combo_args = &[
        "--color=never",
        "git-signer",
        "-bsa",
        "-uAlice",
        "-osig.asc",
        "--batch",
        "--no-tty",
        "--verbose",
        "--yes",
        "--status-fd",
        "3",
        "--keyid-format",
        "long",
        "--profile=default",
        "--key-file=dev.key",
        "-q",
        "payload.txt",
    ];
    match match_fast_path(&os_args(combo_args)).expect("expected git-signer combo match") {
        FastPath::GitSigner { mode, args } => {
            assert_eq!(mode, OutputMode::QUIET);
            assert!(args.detach_sign && args.sign && args.armor);
            assert!(args.batch && args.no_tty && args.verbose && args.yes);
            assert_eq!(args.local_user.as_deref(), Some("Alice"));
            assert_eq!(args.output, Some(PathBuf::from("sig.asc")));
            assert_eq!(args.status_fd, Some(3));
            assert_eq!(args.keyid_format.as_deref(), Some("long"));
            assert_eq!(args.profile, Some(ProfileArg::Default));
            assert_eq!(args.key_file, Some(PathBuf::from("dev.key")));
            assert_eq!(args.files, vec![PathBuf::from("payload.txt")]);
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    for fallthrough in [
        &["git-signer", "--help"][..],
        &["git-signer", "-h"],
        &["git-signer", "-bh"],
        &["git-signer", "-bb"],
        &["git-signer", "-b", "--detach-sign"],
        &["git-signer", "-s", "--sign"],
        &["git-signer", "-a", "--armor"],
        &["git-signer", "-v", "--verbose"],
        &["git-signer", "-u", "a", "--local-user", "b"],
        &["git-signer", "-bsau"],
        &["git-signer", "-bsau", "-s"],
        &["git-signer", "-bsau-x"],
        &["git-signer", "-o"],
        &["git-signer", "--status-fd", "abc"],
        &["git-signer", "--status-fd=-1"],
        &["git-signer", "--status-fd=+1"],
        &["git-signer", "--status-fd=1", "--status-fd=2"],
        &["git-signer", "--verify", "--verify"],
        &["git-signer", "--batch", "--batch"],
        &["git-signer", "--no-tty", "--no-tty"],
        &["git-signer", "--yes", "--yes"],
        &["git-signer", "--profile", "invalid"],
        &["git-signer", "--json", "-q", "-bsa"],
        &["git-signer", "--unknown"],
        &["git-signer", "-Y", "sign"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}

#[test]
fn top_level_help_matcher_handles_color_overrides_and_fallthroughs() {
    use super::top_level_help::{
        match_top_level_help_kind, resolve_top_level_help, resolve_top_level_help_with_vt,
        TopLevelHelpKind, TOP_LEVEL_LONG_HELP_ANSI, TOP_LEVEL_LONG_HELP_PLAIN,
        TOP_LEVEL_SHORT_HELP_PLAIN,
    };

    for bin in [
        "pqvcs-sign",
        "/usr/local/bin/pqvcs-sign",
        "pqvcs-sign.exe",
        "PQVCS-SIGN.EXE",
        "/usr/local/bin/pqvcs-sign.exe",
    ] {
        assert_eq!(
            match_top_level_help_kind(&os_args(&[bin])),
            Some(TopLevelHelpKind::ShortStderr),
            "bin={bin}"
        );
        assert_eq!(
            match_top_level_help_kind(&os_args(&[bin, "-h"])),
            Some(TopLevelHelpKind::ShortStdout),
            "bin={bin} -h"
        );
        for long_args in [&[bin, "--help"][..], &[bin, "help"]] {
            assert_eq!(
                match_top_level_help_kind(&os_args(long_args)),
                Some(TopLevelHelpKind::LongStdout),
                "args={long_args:?}"
            );
        }
    }
    #[cfg(windows)]
    for bin in ["PQVCS-SIGN", r"C:\Program Files\Ordinality\pqvcs-sign.exe"] {
        assert_eq!(
            match_top_level_help_kind(&os_args(&[bin, "--help"])),
            Some(TopLevelHelpKind::LongStdout),
            "bin={bin}"
        );
    }
    #[cfg(not(windows))]
    assert_eq!(
        match_top_level_help_kind(&os_args(&["PQVCS-SIGN", "--help"])),
        None
    );
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            match_top_level_help_kind(&[OsString::from_vec(vec![0xff]), OsString::from("--help")]),
            None
        );
    }
    assert_eq!(match_top_level_help_kind(&[]), None);

    for bin in ["pqvcs-sign", "pqvcs-sign.exe"] {
        for (args, tty, expected) in [
            (&[bin, "--help"][..], false, TOP_LEVEL_LONG_HELP_PLAIN),
            (
                &[bin, "--color=always", "--help"],
                false,
                TOP_LEVEL_LONG_HELP_ANSI,
            ),
            (
                &[bin, "--color=always", "--json", "-h"],
                true,
                TOP_LEVEL_SHORT_HELP_PLAIN,
            ),
            (
                &[bin, "--color", "never", "--help"],
                true,
                TOP_LEVEL_LONG_HELP_PLAIN,
            ),
        ] {
            let text = resolve_top_level_help(&os_args(args), || tty, || tty)
                .unwrap()
                .text;
            assert_eq!(text, expected, "args={args:?}");
        }
    }
    if std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && std::env::var_os("TERM").is_none_or(|v| v != "dumb")
        && std::env::var_os("CLICOLOR_FORCE").is_none_or(|v| v.is_empty() || v == "0")
        && std::env::var_os("CLICOLOR").is_none_or(|v| v != "0")
    {
        use pqvcs_platform_signers::win_console::VtEnableResult as Vt;
        let run = |a, o, e, ov, ev| {
            resolve_top_level_help_with_vt(&os_args(a), || o, || e, || ov, || ev)
                .unwrap()
                .text
        };
        assert_eq!(
            run(
                &["pqvcs-sign.exe", "--help"],
                true,
                false,
                Vt::Enabled,
                Vt::Failed
            ),
            TOP_LEVEL_LONG_HELP_ANSI
        );
        assert_eq!(
            run(&["pqvcs-sign.exe"], false, true, Vt::Enabled, Vt::Failed),
            TOP_LEVEL_SHORT_HELP_PLAIN
        );
    }
    for fallthrough in [
        &["other-bin", "--help"][..],
        &["pqvcs-sign.exe.bak", "--help"],
        &["pqvcs-sign-extra.exe", "--help"],
        &["pqvcs-sign", "--color=never"],
        &["pqvcs-sign", "--json", "-q", "--help"],
        &["pqvcs-sign", "--json", "--json", "-h"],
        &["pqvcs-sign", "--color", "invalid", "--help"],
        &["pqvcs-sign", "--color=never", "--color=always", "-h"],
        &["pqvcs-sign", "-h", "extra"],
        &["pqvcs-sign", "--help", "extra"],
        &["pqvcs-sign", "help", "sign"],
        &["pqvcs-sign", "help", "-h"],
        &["pqvcs-sign", "sign", "--help"],
        &["pqvcs-sign", "--unknown", "--help"],
        &["pqvcs-sign", "--version"],
    ] {
        assert_eq!(
            match_top_level_help_kind(&os_args(fallthrough)),
            None,
            "args={fallthrough:?}"
        );
    }
}
