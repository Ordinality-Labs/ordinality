//! Fault-injection `ord-fault` binary entry point for Experiment 2 export fault rows.

#![deny(unsafe_code)]

#[path = "../../src/main.rs"]
mod ord_main;

fn main() -> std::process::ExitCode {
    ord_main::main()
}
