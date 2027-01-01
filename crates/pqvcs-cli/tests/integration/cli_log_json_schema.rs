//! Live CLI schema validation tests for `ord log --json` against `docs/m9/schemas/log-v1.schema.json`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

use crate::m9_schema::assert_valid_against_schema;

#[test]
fn log_json_modes_validate_against_log_v1_schema() {
    let ord = OrdHarness::shared("log-json-schema");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    std::fs::write(ord.work().join("hello.txt"), b"hello\nworld\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "first change", "--json"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(save.stderr.is_empty(), "{}", stderr(&save));

    let log = ord.run_in_process(["log", "--json"]);
    assert_eq!(log.status.code(), Some(0), "{}", stderr(&log));
    assert!(log.stderr.is_empty(), "{}", stderr(&log));
    let log_text = stdout(&log);
    assert!(log_text.contains("\"trust\":{"), "{log_text}");
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &log_text);

    let log_stat = ord.run_in_process(["log", "--stat", "--json"]);
    assert_eq!(log_stat.status.code(), Some(0), "{}", stderr(&log_stat));
    assert!(log_stat.stderr.is_empty(), "{}", stderr(&log_stat));
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &stdout(&log_stat));

    let log_ns = ord.run_in_process(["log", "--name-status", "--json"]);
    assert_eq!(log_ns.status.code(), Some(0), "{}", stderr(&log_ns));
    assert!(log_ns.stderr.is_empty(), "{}", stderr(&log_ns));
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &stdout(&log_ns));

    let log_ops = ord.run_in_process(["log", "--ops", "--json"]);
    assert_eq!(log_ops.status.code(), Some(0), "{}", stderr(&log_ops));
    assert!(log_ops.stderr.is_empty(), "{}", stderr(&log_ops));
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &stdout(&log_ops));

    let log_sig = ord.run_in_process(["log", "--show-signature", "--json"]);
    assert_eq!(log_sig.status.code(), Some(0), "{}", stderr(&log_sig));
    assert!(log_sig.stderr.is_empty(), "{}", stderr(&log_sig));
    let log_sig_text = stdout(&log_sig);
    assert!(log_sig_text.contains("\"signature\":"), "{log_sig_text}");
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &log_sig_text);

    let log_line_range = ord.run_in_process(["log", "-L", "1,1:hello.txt", "--json"]);
    assert_eq!(
        log_line_range.status.code(),
        Some(0),
        "{}",
        stderr(&log_line_range)
    );
    assert!(
        log_line_range.stderr.is_empty(),
        "{}",
        stderr(&log_line_range)
    );
    let log_line_range_text = stdout(&log_line_range);
    assert!(
        log_line_range_text.contains("\"line_ranges\":["),
        "{log_line_range_text}"
    );
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &log_line_range_text);
}
