//! `ord completions <shell>`: generates shell completion scripts for `ord`
//! without requiring a repository.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use clap_complete::env::{Bash, EnvCompleter, Fish, Powershell, Zsh};
use clap_complete::{generate, Shell};

use super::RunContext;
use crate::error::CliError;

/// Shells supported by `ord completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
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

    fn write_dynamic_registration(self, buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Bash => Bash.write_registration("COMPLETE", "ord", "ord", "ord", buf),
            Self::Zsh => Zsh.write_registration("COMPLETE", "ord", "ord", "ord", buf),
            Self::Fish => Fish.write_registration("COMPLETE", "ord", "ord", "ord", buf),
            Self::Powershell => Powershell.write_registration("COMPLETE", "ord", "ord", "ord", buf),
        }
    }
}

/// Arguments of `ord completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for.
    #[arg(value_enum, value_name = "SHELL")]
    pub shell: CompletionShell,
    /// Emit a static-only completion script without dynamic repository queries.
    #[arg(long = "static")]
    pub static_script: bool,
}

/// Generates shell completions for `ord` to standard output.
pub fn completions(args: &CompletionsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mode = if args.static_script {
        "static"
    } else {
        "dynamic"
    };
    ctx.presentation().verbose(&format!(
        "generating {mode} {} shell completions for ord",
        args.shell.as_str()
    ));
    let mut buf = Vec::new();
    if args.static_script {
        let mut cmd = crate::cli::build_cli_command();
        generate(args.shell.to_clap_shell(), &mut cmd, "ord", &mut buf);
    } else {
        args.shell
            .write_dynamic_registration(&mut buf)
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
