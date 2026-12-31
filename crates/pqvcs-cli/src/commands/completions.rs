//! `ord completions <shell>`: generates shell completion scripts (static or
//! dynamic) and Unix manual pages (`*.1`) for `ord` or `ordinality` without
//! requiring a repository, and supplies dynamic value completers for branches,
//! revisions, and stashes when invoked via `COMPLETE=<shell>`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Command as ClapCommand;
use clap_complete::env::{Bash, EnvCompleter, Fish, Powershell, Zsh};
use clap_complete::{generate, Shell};
use clap_mangen::Man;
use pqvcs_kernel::KernelError;

use super::RunContext;
use crate::error::CliError;

/// Shells supported by `ord completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionShell {
    /// GNU Bash completion script.
    Bash,
    /// Zsh completion script.
    Zsh,
    /// Fish shell completion script.
    Fish,
    /// PowerShell completion script.
    Powershell,
}

impl CompletionShell {
    const fn to_clap_shell(self) -> Shell {
        match self {
            Self::Bash => Shell::Bash,
            Self::Zsh => Shell::Zsh,
            Self::Fish => Shell::Fish,
            Self::Powershell => Shell::PowerShell,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Powershell => "powershell",
        }
    }

    fn write_dynamic_registration(self, cmd_name: &str, buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Bash => Bash.write_registration("COMPLETE", cmd_name, cmd_name, cmd_name, buf),
            Self::Zsh => Zsh.write_registration("COMPLETE", cmd_name, cmd_name, cmd_name, buf),
            Self::Fish => Fish.write_registration("COMPLETE", cmd_name, cmd_name, cmd_name, buf),
            Self::Powershell => {
                Powershell.write_registration("COMPLETE", cmd_name, cmd_name, cmd_name, buf)
            }
        }
    }
}

/// Arguments of `ord completions`.
#[derive(Debug)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for (omit when using `--man-dir`).
    pub shell: Option<CompletionShell>,
    /// Executable name to embed in generated completion scripts or man pages
    /// (defaults to the invoked binary name, e.g. `ord` or `ordinality`).
    pub command_name: Option<String>,
    /// Emit a static-only completion script without dynamic repository queries.
    pub static_script: bool,
    /// Emit a dynamic completion registration script that queries `ord` at tab-completion time (default).
    #[allow(dead_code)]
    pub dynamic: bool,
    /// Write Unix manual pages (`*.1`) for the command and all visible subcommands into `<DIR>`.
    pub man_dir: Option<PathBuf>,
}

/// Resolves the command name from `--command-name` or `argv[0]`, defaulting to
/// `"ord"` for unrecognized names.
fn resolve_command_name(explicit: Option<&str>) -> Result<String, CliError> {
    if let Some(name) = explicit {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(KernelError::InvalidParams(
                "command name must be non-empty ASCII alphanumeric, '-', or '_'",
            )
            .into());
        }
        return Ok(name.to_owned());
    }
    if let Some(arg0) = std::env::args_os().next()
        && let Some(stem) = Path::new(&arg0).file_stem().and_then(|s| s.to_str())
        && stem.eq_ignore_ascii_case("ordinality")
    {
        return Ok("ordinality".to_owned());
    }
    Ok("ord".to_owned())
}

/// Generates shell completions or Unix man pages to stdout or `--man-dir`.
pub fn completions(args: &CompletionsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let cmd_name = resolve_command_name(args.command_name.as_deref())?;
    if let Some(man_dir) = &args.man_dir {
        return generate_man_pages(&cmd_name, man_dir, ctx);
    }
    let shell = args.shell.ok_or(KernelError::InvalidParams(
        "either <SHELL> or --man-dir <DIR> must be specified",
    ))?;
    let mode = if args.static_script {
        "static"
    } else {
        "dynamic"
    };
    ctx.presentation().verbose(&format!(
        "generating {mode} {} shell completions for {cmd_name}",
        shell.as_str()
    ));

    let mut buf = Vec::new();
    if args.static_script {
        let mut cmd = crate::cli::build_cli_command();
        generate(shell.to_clap_shell(), &mut cmd, &cmd_name, &mut buf);
    } else {
        shell
            .write_dynamic_registration(&cmd_name, &mut buf)
            .map_err(|e| CliError::Io {
                path: PathBuf::from("standard output"),
                source: e,
            })?;
    }

    let mut out = ctx.stdout_writer();
    match out.write_all(&buf).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

/// Generates `<cmd_name>.1` and recursive `<cmd_name>-<subcommand>....1` Unix
/// man pages into `man_dir` using `clap_mangen`.
fn generate_man_pages(cmd_name: &str, man_dir: &Path, ctx: &RunContext) -> Result<(), CliError> {
    let target_dir = ctx.resolve_external(man_dir);
    fs::create_dir_all(&target_dir).map_err(|e| CliError::Io {
        path: target_dir.clone(),
        source: e,
    })?;

    let mut root = crate::cli::build_cli_command().bin_name(cmd_name.to_owned());
    root.build();
    let mut written = 0usize;
    let mut segments = vec![cmd_name.to_owned()];

    write_man_pages_recursive(&target_dir, &mut segments, &root, &mut written)?;

    ctx.presentation().verbose(&format!(
        "generated {written} man page(s) in {}",
        target_dir.display()
    ));
    Ok(())
}

fn write_man_pages_recursive(
    target_dir: &Path,
    segments: &mut Vec<String>,
    cmd: &ClapCommand,
    written: &mut usize,
) -> Result<(), CliError> {
    let page_name = segments.join("-");
    let bin_name = segments.join(" ");
    let rendered = cmd.clone().bin_name(bin_name);
    write_man_file(target_dir, &format!("{page_name}.1"), &page_name, &rendered)?;
    *written = written.saturating_add(1);

    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        segments.push(sub.get_name().to_owned());
        write_man_pages_recursive(target_dir, segments, sub, written)?;
        segments.pop();
    }

    Ok(())
}

fn write_man_file(
    dir: &Path,
    filename: &str,
    title: &str,
    cmd: &ClapCommand,
) -> Result<(), CliError> {
    let path = dir.join(filename);
    let mut buf = Vec::new();
    Man::new(cmd.clone())
        .title(title.to_ascii_uppercase())
        .render(&mut buf)
        .map_err(|e| CliError::Io {
            path: path.clone(),
            source: e,
        })?;
    fs::write(&path, &buf).map_err(|e| CliError::Io { path, source: e })
}

impl clap::ValueEnum for CompletionShell {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Bash, Self::Zsh, Self::Fish, Self::Powershell]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Bash => {
                clap::builder::PossibleValue::new("bash").help("GNU Bash completion script")
            }
            Self::Zsh => clap::builder::PossibleValue::new("zsh").help("Zsh completion script"),
            Self::Fish => {
                clap::builder::PossibleValue::new("fish").help("Fish shell completion script")
            }
            Self::Powershell => {
                clap::builder::PossibleValue::new("powershell").help("PowerShell completion script")
            }
        })
    }
}

impl clap::Args for CompletionsArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<CompletionShell>("shell")
                .value_name("SHELL")
                .required_unless_present("man_dir")
                .help("Target shell to generate completions for (omit when using `--man-dir`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("command_name").long("command-name").value_name("NAME").help("Executable name to embed in generated completion scripts or man pages (defaults to the invoked binary name, e.g. `ord` or `ordinality`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("static_script")
                .long("static")
                .conflicts_with_all(["dynamic", "man_dir"])
                .help("Emit a static-only completion script without dynamic repository queries"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dynamic").long("dynamic").conflicts_with_all(["static_script", "man_dir"]).help("Emit a dynamic completion registration script that queries `ord` at tab-completion time (default)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("man_dir").long("man-dir").value_name("DIR").conflicts_with("shell").help("Write Unix manual pages (`*.1`) for the command and all visible subcommands into `<DIR>`"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for CompletionsArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            shell: pqvcs_cli_runtime::cli_args::take_opt(matches, "shell")?,
            command_name: pqvcs_cli_runtime::cli_args::take_opt(matches, "command_name")?,
            static_script: pqvcs_cli_runtime::cli_args::take_flag(matches, "static_script"),
            dynamic: pqvcs_cli_runtime::cli_args::take_flag(matches, "dynamic"),
            man_dir: pqvcs_cli_runtime::cli_args::take_opt(matches, "man_dir")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
