//! Independent M8 production-adapter executable.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pqvcs_hosted_service::m8_production_adapter::main()
}
