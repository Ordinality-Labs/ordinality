//! Production TLS hosted-service entrypoint for the local synthetic M8 boundary.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pqvcs_hosted_service::m8_production_service::main()
}
