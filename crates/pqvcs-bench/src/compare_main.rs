//! `pqvcs-bench-compare`: everyday-speed comparison of `ord`, `git` and `jj`.
#![forbid(unsafe_code)]
use std::path::PathBuf;
use std::process::ExitCode;

use clap::builder::{RangedU64ValueParser, ValueParser};
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command, CommandFactory, FromArgMatches, Parser,
};
use pqvcs_bench::compare::{
    build_fixture, first_five_minutes, run_comparison, to_json, CompareConfig, CompareError,
    FixtureConfig, Host, Tool,
};

/// Times status, log, diff and save for ord, git and jj on one seeded Git
/// fixture and writes `result.json` (`pqvcs/m9-bench-result/v1`) into --out.
/// A tool that cannot run (jj, say) is skipped with the reason recorded.
#[derive(Debug)]
struct Args {
    /// The ord executable.
    ord: PathBuf,
    /// The git executable.
    git: PathBuf,
    /// The jj executable.
    jj: PathBuf,
    /// The fixture seed.
    seed: u64,
    /// Tracked files in the fixture.
    files: u64,
    /// Commits in the fixture.
    commits: u64,
    /// Timed runs per workload (one more, untimed, warms up).
    iterations: usize,
    /// Also time the first five minutes in an existing .git clone.
    first_five_minutes: bool,
    /// Directory for result.json. Created if missing.
    out: PathBuf,
}

impl CommandFactory for Args {
    fn command() -> Command {
        <Self as ClapArgs>::augment_args(
            Command::new("pqvcs-bench-compare")
                .version(env!("CARGO_PKG_VERSION"))
                .about(
                    "Times status, log, diff and save for ord, git and jj on one seeded Git fixture and writes `result.json` (`pqvcs/m9-bench-result/v1`) into --out. A tool that cannot run (jj, say) is skipped with the reason recorded",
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
            Arg::new("ord")
                .long("ord")
                .value_parser(ValueParser::path_buf())
                .default_value("ord")
                .value_name("ORD")
                .help("The ord executable"),
        )
        .arg(
            Arg::new("git")
                .long("git")
                .value_parser(ValueParser::path_buf())
                .default_value("git")
                .value_name("GIT")
                .help("The git executable"),
        )
        .arg(
            Arg::new("jj")
                .long("jj")
                .value_parser(ValueParser::path_buf())
                .default_value("jj")
                .value_name("JJ")
                .help("The jj executable"),
        )
        .arg(
            Arg::new("seed")
                .long("seed")
                .value_parser(RangedU64ValueParser::<u64>::new())
                .default_value("1")
                .value_name("SEED")
                .help("The fixture seed"),
        )
        .arg(
            Arg::new("files")
                .long("files")
                .value_parser(RangedU64ValueParser::<u64>::new())
                .default_value("2000")
                .value_name("FILES")
                .help("Tracked files in the fixture"),
        )
        .arg(
            Arg::new("commits")
                .long("commits")
                .value_parser(RangedU64ValueParser::<u64>::new())
                .default_value("200")
                .value_name("COMMITS")
                .help("Commits in the fixture"),
        )
        .arg(
            Arg::new("iterations")
                .long("iterations")
                .value_parser(RangedU64ValueParser::<usize>::new())
                .default_value("20")
                .value_name("ITERATIONS")
                .help("Timed runs per workload (one more, untimed, warms up)"),
        )
        .arg(
            Arg::new("first_five_minutes")
                .long("first-five-minutes")
                .action(ArgAction::SetTrue)
                .help("Also time the first five minutes in an existing .git clone"),
        )
        .arg(
            Arg::new("out")
                .long("out")
                .value_parser(ValueParser::path_buf())
                .required(true)
                .value_name("OUT")
                .help("Directory for result.json. Created if missing"),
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

impl FromArgMatches for Args {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            ord: take_req(matches, "ord")?,
            git: take_req(matches, "git")?,
            jj: take_req(matches, "jj")?,
            seed: take_req(matches, "seed")?,
            files: take_req(matches, "files")?,
            commits: take_req(matches, "commits")?,
            iterations: take_req(matches, "iterations")?,
            first_five_minutes: matches.get_flag("first_five_minutes"),
            out: take_req(matches, "out")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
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
