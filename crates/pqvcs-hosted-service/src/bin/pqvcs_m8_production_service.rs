//! Production TLS hosted-service entrypoint for the local synthetic M8 boundary.
//!
//! Delegates to `pqvcs_hosted_service::m8_production_service::run`.

#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

fn usage() -> String {
    "ERR_M8_SERVICE_ARGS: usage: pqvcs-m8-production-service --config <json>".to_owned()
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [flag, path] if flag == "--config" => {
            pqvcs_hosted_service::m8_production_service::run(Path::new(path))
        }
        _ => Err(usage()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
