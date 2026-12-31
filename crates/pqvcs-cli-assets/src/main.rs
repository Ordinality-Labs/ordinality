//! Release packaging generator for `ord` and `ordinality` recursive Unix
//! `man1` pages.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::builder::ValueParser;
use clap::error::ErrorKind;
use clap::{
    Arg, ArgMatches, Args as ClapArgs, Command as ClapCommand, CommandFactory, FromArgMatches,
    Parser,
};
use clap_mangen::Man;

const DEFAULT_COMMAND_NAME: &str = "ord";

#[derive(Debug)]
struct Args {
    /// Executable name to embed in generated man pages (e.g. `ord` or `ordinality`).
    command_name: String,
    /// Directory to write recursive Unix manual pages (`*.1`) into.
    man_dir: PathBuf,
}

impl CommandFactory for Args {
    fn command() -> ClapCommand {
        <Self as ClapArgs>::augment_args(
            ClapCommand::new("pqvcs-cli-assets")
                .about("Generate recursive man1 pages for ord and ordinality"),
        )
    }

    fn command_for_update() -> ClapCommand {
        Self::command()
    }
}

impl Parser for Args {}

impl ClapArgs for Args {
    fn augment_args(cmd: ClapCommand) -> ClapCommand {
        cmd.arg(
            Arg::new("command_name")
                .long("command-name")
                .value_name("NAME")
                .default_value(DEFAULT_COMMAND_NAME)
                .value_parser(ValueParser::string())
                .help(
                    "Executable name to embed in generated man pages (e.g. `ord` or `ordinality`)",
                ),
        )
        .arg(
            Arg::new("man_dir")
                .long("man-dir")
                .value_name("DIR")
                .required(true)
                .value_parser(ValueParser::path_buf())
                .help("Directory to write recursive Unix manual pages (`*.1`) into"),
        )
    }

    fn augment_args_for_update(cmd: ClapCommand) -> ClapCommand {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for Args {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        let command_name = matches
            .try_remove_one::<String>("command_name")
            .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?
            .ok_or_else(|| {
                clap::Error::raw(
                    ErrorKind::MissingRequiredArgument,
                    "the following required argument was not provided: command_name",
                )
            })?;
        let man_dir = matches
            .try_remove_one::<PathBuf>("man_dir")
            .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?
            .ok_or_else(|| {
                clap::Error::raw(
                    ErrorKind::MissingRequiredArgument,
                    "the following required argument was not provided: man_dir",
                )
            })?;
        Ok(Self {
            command_name,
            man_dir,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

fn validate_command_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command name must be non-empty ASCII alphanumeric, '-', or '_'",
        ));
    }
    Ok(())
}

fn generate_man_pages(cmd_name: &str, out_dir: &Path) -> io::Result<usize> {
    validate_command_name(cmd_name)?;
    fs::create_dir_all(out_dir)?;
    let mut root = pqvcs_cli::cli_command().bin_name(cmd_name.to_owned());
    root.build();
    let mut written = 0usize;
    let mut segments = vec![cmd_name.to_owned()];
    write_man_pages_recursive(out_dir, &mut segments, &root, &mut written)?;
    Ok(written)
}

fn write_man_pages_recursive(
    out_dir: &Path,
    segments: &mut Vec<String>,
    cmd: &ClapCommand,
    written: &mut usize,
) -> io::Result<()> {
    let page_name = segments.join("-");
    let bin_name = segments.join(" ");
    let rendered = cmd.clone().bin_name(bin_name);
    let mut buf = Vec::new();
    Man::new(rendered)
        .title(page_name.to_ascii_uppercase())
        .render(&mut buf)?;
    fs::write(out_dir.join(format!("{page_name}.1")), buf)?;
    *written = written.saturating_add(1);

    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        segments.push(sub.get_name().to_owned());
        write_man_pages_recursive(out_dir, segments, sub, written)?;
        segments.pop();
    }
    Ok(())
}

fn run(args: &Args) -> io::Result<()> {
    let _ = generate_man_pages(&args.command_name, &args.man_dir)?;
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pqvcs-cli-assets: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
