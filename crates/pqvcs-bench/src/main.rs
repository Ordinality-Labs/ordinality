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
use pqvcs_bench::output::{write_results_with_storage, Environment};
use pqvcs_bench::runner::{run_all, BenchConfig, BenchError};
use pqvcs_bench::storage::{StorageReports, StorageScale};
use pqvcs_bench::suites::{Suite, SuiteArg};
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
    /// Benchmark suites to run, comma separated
    /// (action-log, chunking, read, packfile, fs-batch, crc32c, all).
    #[arg(long, value_delimiter = ',', value_enum, default_value = "all")]
    suites: Vec<SuiteArg>,
    /// Storage benchmark workload scale (standard or small).
    #[arg(long, value_enum, default_value_t = StorageScale::Standard)]
    storage_scale: StorageScale,
    /// The workload seed.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Directory for the result files. Created if missing.
    #[arg(long)]
    out: PathBuf,
}

fn run(args: Args) -> Result<(), BenchError> {
    let suites = Suite::resolve(&args.suites);
    let config = BenchConfig {
        seed: args.seed,
        writers: args.writers,
        sizes: args.sizes,
        actions_per_config: args.actions_per_config,
        batch_size: args.batch_size,
        chunking_file_mib: args.chunking_file_mib,
        suites,
        out: args.out,
    };
    // Log files and per-trial FsStore fixtures go in a scratch directory under --out,
    // removed afterwards.
    let scratch = config
        .out
        .join(format!(".bench-scratch-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let bench_result = (|| -> Result<_, BenchError> {
        let results = if config.suites.contains(&Suite::ActionLog) {
            run_all(&config, &scratch, &mut |line| eprintln!("running {line}"))?
        } else {
            Vec::new()
        };
        let chunking = if config.suites.contains(&Suite::Chunking) {
            eprintln!("running chunking report ({} MiB)", config.chunking_file_mib);
            run_chunking(config.seed, config.chunking_file_mib, Some(&scratch))?
        } else {
            Vec::new()
        };
        let storage = StorageReports::run_selected(
            &config.suites,
            config.seed,
            args.storage_scale,
            &scratch,
            &mut |line| eprintln!("running {line}"),
        )?;
        Ok((results, chunking, storage))
    })();
    // Only files this run created are removed.
    let _ = std::fs::remove_dir_all(&scratch);
    let (results, chunking, storage) = bench_result?;
    write_results_with_storage(
        &config.out,
        &Environment::detect(config.seed),
        &config,
        &results,
        &chunking,
        &storage,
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
