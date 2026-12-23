#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
#![forbid(unsafe_code)]

use pqvcs_feature_qualification_adapter::{run_cli, CliOutcome};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Usage:\n  pqvcs-feature-qualification-adapter [--config build.rustc-wrapper='']\n  pqvcs-feature-qualification-adapter --lane <id> [--archive-file <path> [--extract-to <dir>] | --extracted-archive-dir <dir>] [--test-list-json <path>] [--partition <count|hash>:<k>/<n>] --write-evidence <dir> [--config build.rustc-wrapper='']\n  pqvcs-feature-qualification-adapter --verify-evidence <dir>\n\nList, run and compare exact nextest evidence for the default, no-default/backend, fault-injection, and production-refusal release selectors."
        );
        return;
    }
    match run_cli(&args) {
        Ok(CliOutcome::Verified(verified)) => println!(
            "feature qualification verified: runs={} selectors={} executable={} ignored={} feature_refusals={} startup_refusals={}",
            verified.runs,
            verified.selectors,
            verified.executable_tests,
            verified.ignored_tests,
            verified.feature_refusals,
            verified.startup_refusals
        ),
        Ok(CliOutcome::LaneRecorded(summary)) => {
            let partition = summary
                .partition
                .map(|spec| format!(" partition={}/{}", spec.index, spec.total))
                .unwrap_or_default();
            println!(
                "feature qualification lane recorded: lane={}{} listed={} outcomes={} file={}",
                summary.lane.id(),
                partition,
                summary.listed_tests,
                summary.outcomes,
                summary.output_path.display()
            );
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
