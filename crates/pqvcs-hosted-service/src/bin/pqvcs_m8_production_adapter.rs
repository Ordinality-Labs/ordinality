//! Independent M8 production-adapter executable.
//!
//! Delegates `--request <json> --output <json>` execution to
//! `pqvcs_hosted_service::m8_production_adapter::run`.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn parse_args() -> Result<(PathBuf, PathBuf), String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [request_flag, request, output_flag, output]
            if request_flag == "--request" && output_flag == "--output" =>
        {
            Ok((PathBuf::from(request), PathBuf::from(output)))
        }
        [output_flag, output, request_flag, request]
            if request_flag == "--request" && output_flag == "--output" =>
        {
            Ok((PathBuf::from(request), PathBuf::from(output)))
        }
        _ => Err(
            "ERR_M8_ADAPTER_ARGS: usage: pqvcs-m8-production-adapter --request <json> --output <json>"
                .to_owned(),
        ),
    }
}

fn main() -> ExitCode {
    let result = parse_args().and_then(|(request, output)| {
        pqvcs_hosted_service::m8_production_adapter::run(&request, &output)
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
