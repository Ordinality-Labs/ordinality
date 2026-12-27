use std::ffi::OsString;
use std::path::PathBuf;

use pqvcs_sign::cli::{match_fast_path, FastPath};
use pqvcs_sign::keys::ProfileArg;
use pqvcs_sign::output::OutputMode;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn fast_path_matches_version_variants_in_any_order() {
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(FastPath::Version(OutputMode::Human))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V"])),
        Some(FastPath::Version(OutputMode::Human))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "--json"])),
        Some(FastPath::Version(OutputMode::Json))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "--version"])),
        Some(FastPath::Version(OutputMode::Json))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "--json"])),
        Some(FastPath::Version(OutputMode::Json))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "-V"])),
        Some(FastPath::Version(OutputMode::Json))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "-q"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-q", "--version"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "--quiet"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "--version"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "-q"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-q", "-V"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "--quiet"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "-V"])),
        Some(FastPath::Version(OutputMode::Quiet))
    );
}

#[test]
fn fast_path_matches_plain_key_variants_in_valid_positions() {
    assert_eq!(
        match_fast_path(&os_args(&["key"])),
        Some(FastPath::Key {
            mode: OutputMode::Human,
            key_file: None,
            profile: None,
        })
    );
    for args in [&["key", "--json"][..], &["--json", "key"]] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: OutputMode::Json,
                key_file: None,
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
                mode: OutputMode::Quiet,
                key_file: None,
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
                mode: OutputMode::Json,
                key_file: Some(PathBuf::from("/tmp/ci.key")),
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
                mode: OutputMode::Quiet,
                key_file: Some(PathBuf::from("k.txt")),
                profile: Some(ProfileArg::Strict),
            }),
            "args={args:?}"
        );
    }
    assert_eq!(
        match_fast_path(&os_args(&["key", "--profile=default"])),
        Some(FastPath::Key {
            mode: OutputMode::Human,
            key_file: None,
            profile: Some(ProfileArg::Default),
        })
    );
}

#[test]
fn fast_path_matches_version_and_key_with_color() {
    for (args, expected) in [
        (&["--version", "--color", "never"][..], OutputMode::Human),
        (&["--color=always", "--version"], OutputMode::Human),
        (&["-V", "--color", "auto"], OutputMode::Human),
        (&["--color=never", "-V", "--json"], OutputMode::Json),
        (
            &["--json", "--version", "--color", "always"],
            OutputMode::Json,
        ),
        (&["--color", "auto", "-q", "--version"], OutputMode::Quiet),
        (&["--quiet", "--color=never", "-V"], OutputMode::Quiet),
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Version(expected)),
            "args={args:?}"
        );
    }

    for args in [
        &["key", "--color", "never"][..],
        &["--color=always", "key"],
        &["--color", "auto", "key"],
        &["key", "--color=auto"],
    ] {
        assert_eq!(
            match_fast_path(&os_args(args)),
            Some(FastPath::Key {
                mode: OutputMode::Human,
                key_file: None,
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
            mode: OutputMode::Json,
            key_file: Some(PathBuf::from("k.txt")),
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
        &["key", "--signer-backend", "software"],
        &["key", "--key-uri", "file:///tmp/k"],
        &["key", "--ca-bundle", "/tmp/ca.pem"],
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
        &["sign", "file.bin"],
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
        match_fast_path(&[OsString::from("key"), OsString::from("--key-file"), bad]),
        None
    );
}
