//! Production TLS hosted-service entrypoint for the local synthetic M8 boundary.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pqvcs_hosted_service::m8_production_service::main()
}
