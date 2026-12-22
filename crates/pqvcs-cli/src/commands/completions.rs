//! `ord completions <shell>`: generate shell completion scripts to stdout.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use clap_complete::Shell;

use crate::error::CliError;

/// Shells supported by `ord completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// Bourne Again SHell (`bash`).
    Bash,
    /// Z shell (`zsh`).
    Zsh,
    /// Friendly Interactive SHell (`fish`).
    Fish,
    /// PowerShell (`powershell`).
    #[value(name = "powershell")]
    PowerShell,
}

impl CompletionShell {
    fn to_clap_shell(self) -> Shell {
        match self {
            Self::Bash => Shell::Bash,
            Self::Zsh => Shell::Zsh,
            Self::Fish => Shell::Fish,
            Self::PowerShell => Shell::PowerShell,
        }
    }
}

/// Arguments of `ord completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell to generate a completion script for.
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

/// Writes the completion script for `args.shell` to standard output.
pub fn completions(cmd: &mut clap::Command, args: &CompletionsArgs) -> Result<(), CliError> {
    let mut buf = Vec::new();
    clap_complete::generate(args.shell.to_clap_shell(), cmd, "ord", &mut buf);
    let mut out = io::stdout().lock();
    match out.write_all(&buf).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}
