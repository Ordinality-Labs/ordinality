//! Release packaging generator for `pqvcs-sign` static shell completions
//! (`bash`, `zsh`, `fish`, `powershell`) and recursive Unix `man1` pages.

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
use clap_complete::{generate, Shell};
use clap_mangen::Man;

const BIN_NAME: &str = "pqvcs-sign";

#[derive(Debug)]
struct Args {
    /// Directory to write static shell completion scripts into.
    completions_dir: Option<PathBuf>,
    /// Directory to write recursive Unix manual pages (`*.1`) into.
    man_dir: Option<PathBuf>,
}

impl CommandFactory for Args {
    fn command() -> ClapCommand {
        <Self as ClapArgs>::augment_args(
            ClapCommand::new("pqvcs-sign-assets")
                .about("Generate static shell completions and recursive man1 pages for pqvcs-sign"),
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
            Arg::new("completions_dir")
                .long("completions-dir")
                .value_name("DIR")
                .value_parser(ValueParser::path_buf())
                .help("Directory to write static shell completion scripts into"),
        )
        .arg(
            Arg::new("man_dir")
                .long("man-dir")
                .value_name("DIR")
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
        Ok(Self {
            completions_dir: matches
                .try_remove_one::<PathBuf>("completions_dir")
                .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?,
            man_dir: matches
                .try_remove_one::<PathBuf>("man_dir")
                .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

fn generate_completions(out_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(out_dir)?;
    let shells: [(Shell, &str); 4] = [
        (Shell::Bash, "pqvcs-sign.bash"),
        (Shell::Zsh, "_pqvcs-sign"),
        (Shell::Fish, "pqvcs-sign.fish"),
        (Shell::PowerShell, "_pqvcs-sign.ps1"),
    ];
    for (shell, filename) in shells {
        let mut cmd = pqvcs_sign_cli_schema::build_cli_command();
        let mut buf = Vec::new();
        generate(shell, &mut cmd, BIN_NAME, &mut buf);
        fs::write(out_dir.join(filename), buf)?;
    }
    Ok(())
}

fn generate_man_pages(out_dir: &Path) -> io::Result<usize> {
    fs::create_dir_all(out_dir)?;
    let mut root = pqvcs_sign_cli_schema::build_cli_command().bin_name(BIN_NAME);
    root.build();
    let mut written = 0usize;
    let mut segments = vec![BIN_NAME.to_owned()];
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
    if args.completions_dir.is_none() && args.man_dir.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one of --completions-dir or --man-dir must be specified",
        ));
    }
    if let Some(dir) = &args.completions_dir {
        generate_completions(dir)?;
    }
    if let Some(dir) = &args.man_dir {
        let _ = generate_man_pages(dir)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pqvcs-sign-assets: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
