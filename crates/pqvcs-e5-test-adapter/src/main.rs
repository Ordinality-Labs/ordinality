#![forbid(unsafe_code)]

use pqvcs_e5_test_adapter::{parse_cli_args, verify_execution_with_options};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--help" || arg == "-h")
    {
        println!(
            "Usage: pqvcs-e5-test-adapter [--workspace-build] [--e5-only] [--profile <NAME>] [--archive-file <PATH> [--extract-to <DIR>] | --extracted-archive-dir <DIR>] [CARGO-ARG]...\n       pqvcs-e5-test-adapter --from-evidence <LIST-JSON> <EXECUTION-JSONL>\n\nList, run and compare pqvcs-server-core nextest evidence (defaults to `-p pqvcs-server-core`).\n\nOptions:\n  --workspace-build                       Pass `--workspace` instead of `-p pqvcs-server-core` to keep workspace build fingerprints aligned.\n  --e5-only                               Keep `nextest list` unfiltered, but narrow `nextest run` to the E5 inventory modules.\n  --profile <NAME>                        Pass `--profile <NAME>` to `cargo nextest run` (defaults to `NEXTEST_PROFILE`, or `ci` when `CI` is set).\n  --archive-file <PATH>                   Execute from a prebuilt nextest `.tar.zst` archive instead of compiling crates.\n  --extract-to <DIR>                      Extract `--archive-file` into `<DIR>` once and reuse it for `nextest run`.\n  --extracted-archive-dir <DIR>           Reuse an already-extracted nextest archive directory.\n  --from-evidence <LIST> <EXECUTION>      Verify pre-captured workspace nextest list JSON and execution JSONL without invoking cargo.\n\nRemaining arguments are forwarded to cargo nextest list and run when not using an archive or --from-evidence."
        );
        return;
    }
    let (options, cargo_args) = match parse_cli_args(&args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    match verify_execution_with_options(&options, &cargo_args) {
        Ok(verified) => println!(
            "E5 execution verified: modules={} selectors={} cases={} positive={} mutants={} at_c19={}",
            verified.modules,
            verified.selectors,
            verified.cases,
            verified.positive_cases,
            verified.intended_mutant_cases,
            verified.at_c19_cases
        ),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
