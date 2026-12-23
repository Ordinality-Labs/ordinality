//! `pqvcs-bench-compare`: everyday-speed comparison of `ord`, `git` and `jj`.
#![forbid(unsafe_code)]
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use pqvcs_bench::compare::{
    build_fixture, first_five_minutes, run_comparison, to_json, CompareConfig, CompareError,
    FixtureConfig, Host, Tool,
};

/// Times status, log, diff and save for ord, git and jj on one seeded Git
/// fixture and writes `result.json` (`pqvcs/m9-bench-result/v1`) into --out.
/// A tool that cannot run (jj, say) is skipped with the reason recorded.
#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    /// The ord executable.
    #[arg(long, default_value = "ord")]
    ord: PathBuf,
    /// The git executable.
    #[arg(long, default_value = "git")]
    git: PathBuf,
    /// The jj executable.
    #[arg(long, default_value = "jj")]
    jj: PathBuf,
    /// The fixture seed.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Tracked files in the fixture.
    #[arg(long, default_value_t = 2000)]
    files: u64,
    /// Commits in the fixture.
    #[arg(long, default_value_t = 200)]
    commits: u64,
    /// Timed runs per workload (one more, untimed, warms up).
    #[arg(long, default_value_t = 20)]
    iterations: usize,
    /// Also time the first five minutes in an existing .git clone.
    #[arg(long)]
    first_five_minutes: bool,
    /// Directory for result.json. Created if missing.
    #[arg(long)]
    out: PathBuf,
}

fn run(args: Args) -> Result<(), CompareError> {
    std::fs::create_dir_all(&args.out)?;
    let scratch = args
        .out
        .join(format!(".compare-scratch-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let config = CompareConfig {
        fixture: FixtureConfig {
            seed: args.seed,
            files: args.files,
            commits: args.commits.max(1),
        },
        iterations: args.iterations.max(1),
        scratch: scratch.clone(),
    };
    let result = (|| {
        let git = Tool::detect("git", args.git);
        if git.probe.is_err() {
            return Err(CompareError::Command(
                "git is required to build the fixture".into(),
            ));
        }
        let ord = Tool::detect("ord", args.ord);
        let jj = Tool::detect("jj", args.jj);
        for t in [&ord, &jj] {
            if let Err(reason) = &t.probe {
                eprintln!("skipping {}: {reason}", t.name);
            }
        }
        let fixture = scratch.join("fixture");
        eprintln!(
            "building fixture ({} files, {} commits)",
            args.files, args.commits
        );
        let head = build_fixture(&git.program, &config.fixture, &fixture)?;
        let tools = [ord.clone(), git, jj];
        let rows = run_comparison(&tools, &config, &fixture)?;
        let first = if args.first_five_minutes && ord.probe.is_ok() {
            Some(first_five_minutes(&ord, &config, &fixture)?)
        } else {
            None
        };
        let json = to_json(
            &Host::detect(),
            &config,
            &head,
            &tools,
            &rows,
            first.as_deref(),
        );
        std::fs::write(args.out.join("result.json"), json)?;
        Ok(())
    })();
    // Only the scratch directory this run created is removed.
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pqvcs-bench-compare: {e}");
            ExitCode::FAILURE
        }
    }
}
