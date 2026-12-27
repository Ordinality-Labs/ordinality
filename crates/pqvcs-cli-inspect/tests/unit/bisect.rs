use pqvcs_cli_inspect::commands::bisect::classify_bisect_exit_code;
use pqvcs_cli_inspect::commands::bisect::state::StepVerdict;

#[test]
fn classify_bisect_exit_code_handles_posix_and_negative_windows_crash_codes() {
    assert_eq!(classify_bisect_exit_code(0).unwrap(), StepVerdict::Good);
    assert_eq!(classify_bisect_exit_code(125).unwrap(), StepVerdict::Skip);
    for bad_code in [1, 2, 124, 126, 127] {
        assert_eq!(
            classify_bisect_exit_code(bad_code).unwrap(),
            StepVerdict::Bad,
            "expected Bad for {bad_code}"
        );
    }

    // Negative Windows NTSTATUS crash codes (e.g. STATUS_ACCESS_VIOLATION 0xC0000005).
    let access_violation = i32::from_ne_bytes(0xC000_0005_u32.to_ne_bytes());
    let stack_overflow = i32::from_ne_bytes(0xC000_00FD_u32.to_ne_bytes());
    for crash_code in [-1, access_violation, stack_overflow, i32::MIN] {
        assert_eq!(
            classify_bisect_exit_code(crash_code).unwrap(),
            StepVerdict::Bad,
            "expected Bad for negative Windows crash code {crash_code}"
        );
    }

    // POSIX abort range 128..=255 must abort with an accurate message.
    for abort_code in [128, 130, 139, 255] {
        let err = classify_bisect_exit_code(abort_code).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("abort code {abort_code} (128..=255)")),
            "unexpected abort message for {abort_code}: {msg}"
        );
    }

    // Codes above 255 also abort without misreporting negative codes.
    let err = classify_bisect_exit_code(256).unwrap_err();
    assert!(err.to_string().contains("abort code 256"), "{err}");
}
