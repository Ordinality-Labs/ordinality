//! Integration tests for `ord proof protect --json`.

use std::ffi::OsString;
use std::fs;

use crate::m8_protected::{compose_with_ord, prepare_case_shared};
use pqvcs_cli_test_support::TestDir;

#[test]
fn proof_protect_json_emits_success_and_error_envelopes_while_preserving_human_output() {
    let dir = TestDir::new("m8-protect-json");
    let (v1, artifact, trust_anchors) = prepare_case_shared(&dir, "json", true);

    // Human output remains unchanged.
    let human_out = dir.path().join("protected-human.ocp");
    let human = compose_with_ord(&v1, &artifact, &trust_anchors, &human_out, false);
    assert_eq!(
        human.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&human.stdout),
        "protected proof written\n"
    );
    assert!(human.stderr.is_empty());

    // `--json` emits one minified newline-terminated `ordinality.cli.v1` envelope.
    let json_out = dir.path().join("protected-json.ocp");
    let args: Vec<OsString> = vec![
        OsString::from("proof"),
        OsString::from("protect"),
        v1.as_os_str().to_os_string(),
        OsString::from("--descriptor"),
        artifact.join("descriptor.bin").into_os_string(),
        OsString::from("--reconciliation"),
        artifact.join("reconciliation.bin").into_os_string(),
        OsString::from("--evaluation-time"),
        OsString::from("150"),
        OsString::from("--trust-anchors"),
        trust_anchors.as_os_str().to_os_string(),
        OsString::from("--witness-trust-anchors"),
        artifact.join("trust-anchors.bin").into_os_string(),
        OsString::from("--output"),
        json_out.as_os_str().to_os_string(),
        OsString::from("--json"),
    ];
    let ok_json = pqvcs_cli::run_in_process(dir.path(), &args);
    assert_eq!(
        ok_json.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&ok_json.stderr)
    );
    assert!(ok_json.stderr.is_empty());
    let text = String::from_utf8_lossy(&ok_json.stdout);
    assert!(text.ends_with('\n'), "{text:?}");
    assert!(!text.trim_end_matches('\n').contains('\n'), "{text:?}");
    assert!(
        text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"proof protect\",\"ok\":true,\"data\":{"
        ),
        "{text}"
    );
    let written_bytes = fs::read(&json_out).unwrap();
    assert_eq!(written_bytes, fs::read(&human_out).unwrap());
    for expected in [
        "\"output_path\":\"",
        &format!("\"bytes_written\":{}", written_bytes.len()),
        "\"evaluation_time\":150",
        "\"strict_witness\":true",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }

    // Re-running against the existing output path emits a structured error envelope on stderr.
    let err_json = pqvcs_cli::run_in_process(dir.path(), &args);
    assert_eq!(err_json.exit_code, 1);
    assert!(err_json.stdout.is_empty());
    let err_text = String::from_utf8_lossy(&err_json.stderr);
    assert!(err_text.ends_with('\n'), "{err_text:?}");
    assert!(
        !err_text.trim_end_matches('\n').contains('\n'),
        "{err_text:?}"
    );
    assert!(
        err_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"proof protect\",\"ok\":false,\"error\":{"
        ),
        "{err_text}"
    );
    assert!(err_text.contains("\"kind\":\"io\""), "{err_text}");
}
