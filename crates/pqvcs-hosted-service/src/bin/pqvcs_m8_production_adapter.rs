//! Independent M8 production-adapter executable.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pqvcs_hosted_service::m8_production_adapter::main()
}
