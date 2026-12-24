//! `ord completions <shell>`: generates shell completion scripts for `ord`
//! without requiring a repository.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use clap_complete::{generate, Shell};

use super::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::term::print_direct;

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
}

/// Arguments of `ord completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for.
    #[arg(value_enum, value_name = "SHELL")]
    pub shell: CompletionShell,
}

/// Generates shell completions for `ord` to standard output.
pub fn completions(args: &CompletionsArgs, ctx: &RunContext) -> Result<(), CliError> {
    ctx.presentation().verbose(&format!(
        "generating {} shell completions for ord",
        args.shell.as_str()
    ));
    let mut cmd = crate::cli::build_cli_command();
    let mut buf = Vec::new();
    generate(args.shell.to_clap_shell(), &mut cmd, "ord", &mut buf);

    if ctx.json() {
        let script = String::from_utf8_lossy(&buf);
        let data = Json::Object(vec![
            ("shell", Json::text(args.shell.as_str())),
            ("script", Json::text(script.as_ref())),
        ]);
        return print_direct(&json::success("completions", data));
    }

    let mut out = io::stdout().lock();
    match out.write_all(&buf).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}
