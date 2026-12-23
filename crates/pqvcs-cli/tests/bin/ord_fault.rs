//! Fault-injection `ord-fault` binary entry point for Experiment 2 export fault rows.

#![deny(unsafe_code)]

fn main() -> std::process::ExitCode {
    pqvcs_cli::run_binary()
}
