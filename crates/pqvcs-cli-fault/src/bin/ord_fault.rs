//! Fault-injection `ord-fault` binary entry point for Experiment 2 export fault rows.

#![deny(unsafe_code)]

fn main() -> std::process::ExitCode {
    if let Err(reason) = pqvcs_cli_fault::process::install() {
        eprintln!("ord-fault: {reason}");
        return std::process::ExitCode::FAILURE;
    }
    pqvcs_cli::run_binary()
}
