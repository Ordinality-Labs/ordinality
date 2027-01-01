//! Binary vs in-process parity tests for early `--json` CLI error envelopes.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::{stderr, OrdHarness};

use super::cli_json::assert_valid_envelope;

#[test]
fn early_json_errors_match_between_binary_and_in_process() {
    let ord = OrdHarness::shared("json-early-errors-parity");
    // Both sides must resolve the same absolute paths for files under the
    // workspace. The binary resolves its working directory with `getcwd`, which
    // reports the physical path (`/private/var/...` on macOS, where `/var` is a
    // symlink), while `run_in_process` uses the caller's path verbatim. Running
    // both from the canonical workspace root makes the paths they report
    // identical, so the parity assertion below stays an exact comparison.
    let work = ord.canonical_work();
    let cases: &[(&[&str], i32, &str, &str)] = &[
        (&["--json"], 2, "ord", "invalid_usage"),
        (&["--json", "--no-such-flag"], 2, "ord", "invalid_usage"),
        (&["--json", "no-such-cmd"], 2, "ord", "invalid_usage"),
        (&["--json", "status", "--bad"], 2, "status", "invalid_usage"),
        (
            &["proof", "verify", "--json", "--bad"],
            64,
            "proof verify",
            "invalid_usage",
        ),
        (
            &["--json", "--quiet", "status"],
            2,
            "status",
            "invalid_usage",
        ),
        (
            &["proof", "verify", "--json", "missing.ocp"],
            1,
            "proof verify",
            "io",
        ),
    ];
    for &(args, expected_code, expected_cmd, expected_kind) in cases {
        let bin = ord
            .command_in(&work, args.iter().copied())
            .output()
            .unwrap();
        let in_proc = ord.run_in_process_in(&work, args.iter().copied());
        assert_eq!(bin.status.code(), Some(expected_code), "bin {args:?}");
        assert_eq!(in_proc.status.code(), Some(expected_code), "in {args:?}");
        assert!(bin.stdout.is_empty(), "bin stdout {args:?}");
        assert!(in_proc.stdout.is_empty(), "in stdout {args:?}");
        let err_text = stderr(&bin);
        // On Windows, `ord.exe` passes `argv[0]` with `.exe` into `clap` usage
        // strings whereas `run_in_process` uses `ord`.
        assert_eq!(
            err_text.replace("ord.exe", "ord"),
            stderr(&in_proc),
            "stderr parity {args:?}"
        );
        assert_valid_envelope(&err_text, expected_cmd, false);
        assert!(
            err_text.contains(&format!("\"kind\":\"{expected_kind}\"")),
            "{args:?}: {err_text}"
        );
    }

    // Invalid global preferences file during alias expansion with --json -> exit 1, invalid_config.
    let cfg_dir = work.join("bad-cfg-home");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(cfg_dir.join("preferences"), "not.a.valid.key = 1\n").unwrap();
    let mut cmd = ord.command_in(&work, ["--json", "my-custom-alias"]);
    cmd.env("ORD_CONFIG_HOME", &cfg_dir);
    let alias_err = cmd.output().unwrap();
    assert_eq!(alias_err.status.code(), Some(1), "{}", stderr(&alias_err));
    assert!(alias_err.stdout.is_empty());
    let err_text = stderr(&alias_err);
    assert_valid_envelope(&err_text, "ord", false);
    assert!(
        err_text.contains("\"kind\":\"invalid_config\"")
            || err_text.contains("\"kind\":\"unknown_config_key\""),
        "{err_text}"
    );
}
