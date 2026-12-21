#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pqvcs_m8_production::service::run_main()
}
