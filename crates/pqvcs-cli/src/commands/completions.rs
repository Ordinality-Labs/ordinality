//! `ord completions <shell>`: generates shell completion scripts (static or
//! dynamic) for `ord` or `ordinality` without requiring a repository, and
//! supplies dynamic value completers for branches, revisions, and stashes when
//! invoked via `COMPLETE=<shell>`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap_complete::env::{Bash, EnvCompleter, Fish, Powershell, Zsh};
use clap_complete::{generate, Shell};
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
    /// Target shell to generate completions for.
    pub shell: CompletionShell,
    /// Executable name to embed in generated completion scripts
    /// (defaults to the invoked binary name, e.g. `ord` or `ordinality`).
    pub command_name: Option<String>,
    /// Emit a static-only completion script without dynamic repository queries.
    pub static_script: bool,
    /// Emit a dynamic completion registration script that queries `ord` at tab-completion time (default).
    #[allow(dead_code)]
    pub dynamic: bool,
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

/// Generates shell completions to stdout.
pub fn completions(args: &CompletionsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let cmd_name = resolve_command_name(args.command_name.as_deref())?;
    let shell = args.shell;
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
                .required(true)
                .help("Target shell to generate completions for"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("command_name")
                .long("command-name")
                .value_name("NAME")
                .help(
                    "Executable name to embed in generated completion scripts (defaults to the invoked binary name, e.g. `ord` or `ordinality`)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("static_script")
                .long("static")
                .conflicts_with("dynamic")
                .help("Emit a static-only completion script without dynamic repository queries"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dynamic")
                .long("dynamic")
                .conflicts_with("static_script")
                .help(
                    "Emit a dynamic completion registration script that queries `ord` at tab-completion time (default)",
                ),
        );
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
            shell: pqvcs_cli_runtime::cli_args::take_req(matches, "shell")?,
            command_name: pqvcs_cli_runtime::cli_args::take_opt(matches, "command_name")?,
            static_script: pqvcs_cli_runtime::cli_args::take_flag(matches, "static_script"),
            dynamic: pqvcs_cli_runtime::cli_args::take_flag(matches, "dynamic"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
