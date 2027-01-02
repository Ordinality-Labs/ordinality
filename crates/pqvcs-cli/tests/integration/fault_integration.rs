//! Fault-injection integration tests for `pqvcs-cli`.
//!
//! Built only when the `fault-injection` feature is enabled.

mod backend_prop_git_crash;
mod export_fault_env;
mod export_fault_rollback;
mod in_process_runner;
mod op_restore_fault;
mod prop_checkout_safety;

#[test]
fn fault_injection_ignores_test_no_fsync_and_ci_modes_clears_env() {
    use std::path::PathBuf;
    use std::process::Command;

    const CHILD_ENV: &str = "ORD_FAULT_SYNC_POLICY_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        // Arming any fault hook under `fault-injection` permanently disables
        // the debug fsync bypass process-wide.
        pqvcs_cli::wc::checkout::fault::set(|_| false);
        pqvcs_cli::wc::checkout::fault::clear();
        assert!(
            !pqvcs_kernel::sync_policy::skip_os_fsync(),
            "fault-injection builds must ignore ORD_TEST_NO_FSYNC=1"
        );
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("fault_injection_ignores_test_no_fsync_and_ci_modes_clears_env")
        .env(CHILD_ENV, "1")
        .env(pqvcs_kernel::sync_policy::TEST_NO_FSYNC_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child fault-injection sync policy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Verify scripts/check_ps1/ci_modes.ps1 explicitly clears ORD_TEST_NO_FSYNC
    // in the FaultTests lane before running ci-fault.
    let ci_modes_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("scripts/check_ps1/ci_modes.ps1");
    let ci_modes = std::fs::read_to_string(&ci_modes_path).unwrap();
    let fault_start = ci_modes
        .find("if (Test-StepEnabled \"FaultTests\")")
        .expect("FaultTests block in ci_modes.ps1");
    let fault_end = ci_modes[fault_start..]
        .find("} elseif ($CiShard -ne 0)")
        .map(|offset| fault_start + offset)
        .expect("end of FaultTests block in ci_modes.ps1");
    let fault_block = &ci_modes[fault_start..fault_end];
    assert!(
        fault_block.contains("Remove-Item Env:ORD_TEST_NO_FSYNC"),
        "FaultTests in ci_modes.ps1 must clear ORD_TEST_NO_FSYNC before running ci-fault"
    );
}
