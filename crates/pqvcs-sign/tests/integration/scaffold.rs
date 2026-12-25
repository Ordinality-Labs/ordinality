//! Checks of the command-line surface and the shared test helpers (on-ramp
//! task 1.2). They stay true as the commands are implemented.

use crate::common;

use common::Tool;

/// Every command in the design's command table, with its flags.
const COMMANDS: &[(&str, &[&str])] = &[
    (
        "sign",
        &[
            "--out-dir",
            "--hash",
            "--name",
            "--repo",
            "--revision",
            "--tag",
            "--run",
            "--force",
            "--key-file",
            "--profile",
        ],
    ),
    (
        "verify",
        &["--key", "--sig", "--digest", "--profile", "--name", "--tag"],
    ),
    ("inspect", &[]),
    ("key", &["--key-file", "--profile"]),
    (
        "setup-ci",
        &[
            "--repo",
            "--secret-name",
            "--profile",
            "--replace",
            "--print-secret",
        ],
    ),
    ("keygen", &["--out", "--profile"]),
];

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn help_lists_every_command_and_flag() {
    let tool = Tool::new("help");
    let out = tool.run(["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let help = stdout(&out);
    assert!(help.contains("--version"), "{help}");
    for (command, flags) in COMMANDS {
        assert!(help.contains(command), "{command} missing from:\n{help}");
        let out = tool.run([command, &"--help"]);
        assert_eq!(out.status.code(), Some(0), "{command} --help");
        let help = stdout(&out);
        for flag in *flags {
            assert!(
                help.contains(flag),
                "{command} {flag} missing from:\n{help}"
            );
        }
    }
}

#[test]
fn help_states_preview_security_caveats_and_command_side_effects() {
    let tool = Tool::new("help-caveats");
    let out = tool.run(["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let help = stdout(&out);
    for needle in [
        "developer preview",
        "OS keychain",
        "PKCS#11",
        "cloud KMS",
        "transparency log",
        "FIPS",
        "CNSA 2.0",
        "creates a laptop key",
        "--print-secret",
    ] {
        assert!(
            help.contains(needle),
            "expected {needle:?} in `pqvcs-sign --help`:\n{help}"
        );
    }
}

#[test]
fn usage_errors_exit_with_status_2() {
    let tool = Tool::new("usage");
    for args in [
        &[][..],
        &["no-such-command"][..],
        &["sign"][..],
        &["sign", "--no-such-flag", "f"][..],
        &["sign", "--hash", "md5", "f"][..],
        &["sign", "--profile", "weak", "f"][..],
        &["verify", "f"][..],
        &["inspect"][..],
        &["setup-ci"][..],
        &["keygen"][..],
        &["--version", "key"][..],
    ] {
        let out = tool.run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[cfg(unix)]
mod stand_in_gh {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::common::{StandInGh, TestDir};

    fn gh(
        stand_in: &StandInGh,
        args: &[&str],
        stdin: &[u8],
        env: &[(&str, &str)],
    ) -> (i32, String) {
        // The full path, so a real gh can never run by mistake.
        let mut cmd = Command::new(stand_in.bin_dir().join("gh"));
        stand_in.apply(&mut cmd);
        cmd.args(args)
            .env_remove("PQVCS_SIGNING_KEY")
            .env_remove("INPUT_KEY")
            .env_remove("STAND_IN_GH_SECRETS")
            .env_remove("STAND_IN_GH_NO_RELEASE")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
        )
    }

    #[test]
    fn records_arguments_environment_and_stdin() {
        let dir = TestDir::new("stand-in-gh");
        let stand_in = StandInGh::install(dir.path());
        assert!(stand_in.calls().is_empty());

        let (code, out) = gh(
            &stand_in,
            &["secret", "list", "--repo", "o/n"],
            b"",
            &[("STAND_IN_GH_SECRETS", "A PQVCS_SIGNING_KEY")],
        );
        assert_eq!((code, out.as_str()), (0, "A\nPQVCS_SIGNING_KEY\n"));

        let secret = "pqvcs-secret-key-v1:00ff";
        let (code, out) = gh(
            &stand_in,
            &["secret", "set", "X", "--repo", "o/n"],
            secret.as_bytes(),
            &[("PQVCS_SIGNING_KEY", "value-must-not-be-recorded")],
        );
        assert_eq!((code, out.as_str()), (0, ""));

        let (code, _) = gh(
            &stand_in,
            &["release", "view", "--", "v1"],
            b"",
            &[("INPUT_KEY", "")],
        );
        assert_eq!(code, 0);
        let (code, _) = gh(
            &stand_in,
            &["release", "view", "--", "v1"],
            b"",
            &[("STAND_IN_GH_NO_RELEASE", "1")],
        );
        assert_eq!(code, 1);

        let calls = stand_in.calls();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0].args, ["secret", "list", "--repo", "o/n"]);
        assert!(!calls[0].signing_key_set && !calls[0].input_key_set);
        assert_eq!(calls[1].args, ["secret", "set", "X", "--repo", "o/n"]);
        assert_eq!(calls[1].stdin, secret.as_bytes());
        assert!(calls[1].signing_key_set && !calls[1].input_key_set);
        // A set-but-empty variable still counts as set.
        assert!(!calls[2].signing_key_set && calls[2].input_key_set);
        assert_eq!(calls[3].args, ["release", "view", "--", "v1"]);

        let record = std::fs::read_to_string(stand_in.record()).unwrap();
        assert!(!record.contains("value-must-not-be-recorded"));
        assert!(!record.contains(secret));
    }
}
