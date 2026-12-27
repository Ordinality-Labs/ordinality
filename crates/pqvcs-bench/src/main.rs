//! `pqvcs-bench`: the Experiment 1 benchmark harness (task 14).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
#![forbid(unsafe_code)]
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use pqvcs_bench::chunking::run_chunking;
use pqvcs_bench::output::{write_results, Environment};
use pqvcs_bench::runner::{run_all, BenchConfig, BenchError};
use pqvcs_bench::workload::CHANGE_SIZES;

/// Runs the Experiment 1 benchmark and writes results.md, results.csv and
/// environment.json into --out.
#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    /// Concurrent writer counts, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "1,16,128,1024")]
    writers: Vec<usize>,
    /// Change sizes in bytes, comma separated.
    #[arg(long, value_delimiter = ',', default_values_t = CHANGE_SIZES)]
    sizes: Vec<usize>,
    /// Actions in each configuration, split across its writers.
    #[arg(long, default_value_t = 1000)]
    actions_per_config: usize,
    /// Entries per checkpoint batch.
    #[arg(long, default_value_t = 100)]
    batch_size: usize,
    /// Size of the chunking report's file, in MiB.
    #[arg(long, default_value_t = 64)]
    chunking_file_mib: usize,
    /// The workload seed.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Directory for the result files. Created if missing.
    #[arg(long)]
    out: PathBuf,
}

fn run(args: Args) -> Result<(), BenchError> {
    let config = BenchConfig {
        seed: args.seed,
        writers: args.writers,
        sizes: args.sizes,
        actions_per_config: args.actions_per_config,
        batch_size: args.batch_size,
        chunking_file_mib: args.chunking_file_mib,
        out: args.out,
    };
    // Log files and chunking FsStore trials go in a scratch directory under --out,
    // removed afterwards.
    let scratch = config
        .out
        .join(format!(".bench-scratch-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let bench_result = (|| -> Result<_, BenchError> {
        let results = run_all(&config, &scratch, &mut |line| eprintln!("running {line}"))?;
        eprintln!("running chunking report ({} MiB)", config.chunking_file_mib);
        let chunking = run_chunking(config.seed, config.chunking_file_mib, Some(&scratch))?;
        Ok((results, chunking))
    })();
    // Only files this run created are removed.
    let _ = std::fs::remove_dir_all(&scratch);
    let (results, chunking) = bench_result?;
    write_results(
        &config.out,
        &Environment::detect(config.seed),
        &config,
        &results,
        &chunking,
    )?;
    eprintln!("wrote results to {}", config.out.display());
    Ok(())
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pqvcs-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
