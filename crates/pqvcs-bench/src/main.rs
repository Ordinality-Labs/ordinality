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

use clap::builder::{EnumValueParser, RangedU64ValueParser, ValueParser};
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command, CommandFactory, FromArgMatches, Parser,
};
use pqvcs_bench::chunking::run_chunking;
use pqvcs_bench::output::{write_results_with_storage, Environment};
use pqvcs_bench::runner::{run_all, BenchConfig, BenchError};
use pqvcs_bench::storage::{StorageReports, StorageScale};
use pqvcs_bench::suites::{Suite, SuiteArg};
use pqvcs_bench::workload::CHANGE_SIZES;

/// Runs the Experiment 1 benchmark and writes results.md, results.csv and
/// environment.json into --out.
#[derive(Debug)]
struct Args {
    /// Concurrent writer counts, comma separated.
    writers: Vec<usize>,
    /// Change sizes in bytes, comma separated.
    sizes: Vec<usize>,
    /// Actions in each configuration, split across its writers.
    actions_per_config: usize,
    /// Entries per checkpoint batch.
    batch_size: usize,
    /// Size of the chunking report's file, in MiB.
    chunking_file_mib: usize,
    /// Benchmark suites to run, comma separated
    /// (action-log, chunking, read, packfile, fs-batch, crc32c, all).
    suites: Vec<SuiteArg>,
    /// Storage benchmark workload scale (standard or small).
    storage_scale: StorageScale,
    /// The workload seed.
    seed: u64,
    /// Directory for the result files. Created if missing.
    out: PathBuf,
}

impl CommandFactory for Args {
    fn command() -> Command {
        <Self as ClapArgs>::augment_args(
            Command::new("pqvcs-bench")
                .version(env!("CARGO_PKG_VERSION"))
                .about(
                    "Runs the Experiment 1 benchmark and writes results.md, results.csv and environment.json into --out",
                ),
        )
    }

    fn command_for_update() -> Command {
        Self::command()
    }
}

impl Parser for Args {}

impl ClapArgs for Args {
    fn augment_args(cmd: Command) -> Command {
        cmd.arg(
            Arg::new("writers")
                .long("writers")
                .action(ArgAction::Append)
                .value_parser(RangedU64ValueParser::<usize>::new())
                .value_delimiter(',')
                .default_value("1,16,128,1024")
                .value_name("WRITERS")
                .help("Concurrent writer counts, comma separated"),
        )
        .arg(
            Arg::new("sizes")
                .long("sizes")
                .action(ArgAction::Append)
                .value_parser(RangedU64ValueParser::<usize>::new())
                .value_delimiter(',')
                .default_values({
                    static DEFAULTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
                    DEFAULTS
                        .get_or_init(|| CHANGE_SIZES.into_iter().map(|v| v.to_string()).collect())
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                })
                .value_name("SIZES")
                .help("Change sizes in bytes, comma separated"),
        )
        .arg(
            Arg::new("actions_per_config")
                .long("actions-per-config")
                .value_parser(RangedU64ValueParser::<usize>::new())
                .default_value("1000")
                .value_name("ACTIONS_PER_CONFIG")
                .help("Actions in each configuration, split across its writers"),
        )
        .arg(
            Arg::new("batch_size")
                .long("batch-size")
                .value_parser(RangedU64ValueParser::<usize>::new())
                .default_value("100")
                .value_name("BATCH_SIZE")
                .help("Entries per checkpoint batch"),
        )
        .arg(
            Arg::new("chunking_file_mib")
                .long("chunking-file-mib")
                .value_parser(RangedU64ValueParser::<usize>::new())
                .default_value("64")
                .value_name("CHUNKING_FILE_MIB")
                .help("Size of the chunking report's file, in MiB"),
        )
        .arg(
            Arg::new("suites")
                .long("suites")
                .action(ArgAction::Append)
                .value_parser(EnumValueParser::<SuiteArg>::new())
                .value_delimiter(',')
                .default_value("all")
                .value_name("SUITES")
                .help(
                    "Benchmark suites to run, comma separated (action-log, chunking, read, packfile, fs-batch, crc32c, all)",
                ),
        )
        .arg(
            Arg::new("storage_scale")
                .long("storage-scale")
                .value_parser(EnumValueParser::<StorageScale>::new())
                .default_value("standard")
                .value_name("STORAGE_SCALE")
                .help("Storage benchmark workload scale (standard or small)"),
        )
        .arg(
            Arg::new("seed")
                .long("seed")
                .value_parser(RangedU64ValueParser::<u64>::new())
                .default_value("1")
                .value_name("SEED")
                .help("The workload seed"),
        )
        .arg(
            Arg::new("out")
                .long("out")
                .value_parser(ValueParser::path_buf())
                .required(true)
                .value_name("OUT")
                .help("Directory for the result files. Created if missing"),
        )
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        Self::augment_args(cmd)
    }
}

fn take_req<T: Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    id: &str,
) -> Result<T, clap::Error> {
    matches
        .try_remove_one::<T>(id)
        .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?
        .ok_or_else(|| {
            clap::Error::raw(
                ErrorKind::MissingRequiredArgument,
                format!("the following required argument was not provided: {id}"),
            )
        })
}

fn take_vec<T: Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    id: &str,
) -> Result<Vec<T>, clap::Error> {
    Ok(matches
        .try_remove_many::<T>(id)
        .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?
        .map(Iterator::collect)
        .unwrap_or_default())
}

impl FromArgMatches for Args {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            writers: take_vec(matches, "writers")?,
            sizes: take_vec(matches, "sizes")?,
            actions_per_config: take_req(matches, "actions_per_config")?,
            batch_size: take_req(matches, "batch_size")?,
            chunking_file_mib: take_req(matches, "chunking_file_mib")?,
            suites: take_vec(matches, "suites")?,
            storage_scale: take_req(matches, "storage_scale")?,
            seed: take_req(matches, "seed")?,
            out: take_req(matches, "out")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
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
