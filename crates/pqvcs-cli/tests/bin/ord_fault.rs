//! Fault-injection `ord-fault` binary entry point for Experiment 2 export fault rows.

#![deny(unsafe_code)]

fn main() -> std::process::ExitCode {
    pqvcs_kernel::sync_policy::disable_test_fsync_bypass_permanently();
    pqvcs_cli::run_binary()
}
