#![forbid(unsafe_code)]

use pqvcs_feature_qualification_adapter::verify_execution;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Usage: pqvcs-feature-qualification-adapter [--config build.rustc-wrapper='']\n\nList, run and compare exact nextest evidence directly on the workspace build for the default, no-default/backend, fault-injection, and production-refusal release selectors. The optional Cargo override is forwarded to every nextest list and run invocation."
        );
        return;
    }
    match verify_execution(&args) {
        Ok(verified) => println!(
            "feature qualification verified: runs={} selectors={} executable={} ignored={} feature_refusals={} startup_refusals={}",
            verified.runs,
            verified.selectors,
            verified.executable_tests,
            verified.ignored_tests,
            verified.feature_refusals,
            verified.startup_refusals
        ),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
