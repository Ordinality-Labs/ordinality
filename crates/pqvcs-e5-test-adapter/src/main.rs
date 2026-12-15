#![forbid(unsafe_code)]

use pqvcs_e5_test_adapter::verify_execution;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Usage: pqvcs-e5-test-adapter [CARGO-ARCHIVE-ARG]...\n\nArchive, list, run and compare unfiltered pqvcs-server-core nextest evidence. Arguments are forwarded to the archiving compilation."
        );
        return;
    }
    match verify_execution(&args) {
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
