//! Shared CLI message authoring arguments (`-m`/`--message`, `-F`/`--file`,
//! repeatable `--trailer`, and `-s`/`--signoff`) flattened into `ord save`,
//! `ord describe`, `ord squash`, and `ord merge`.

use std::path::{Path, PathBuf};

use clap::{ArgMatches, Args, Command as ClapCommand, FromArgMatches};

use crate::cli_args;
use crate::CliError;

/// Shared message input and trailer arguments for commit-message commands.
#[derive(Debug, Clone, Default)]
pub struct MessageArgs {
    /// Inline description text.
    pub message: Option<String>,
    /// Read the description from a file path, or `-` to read from standard input.
    pub file: Option<PathBuf>,
    /// Append a Git-style trailer (`TOKEN=VALUE` or `TOKEN: VALUE`); repeatable.
    pub trailer: Vec<String>,
    /// Append a `Signed-off-by: Name <email>` trailer using configured user identity.
    pub signoff: bool,
}

impl Args for MessageArgs {
    fn augment_args(cmd: ClapCommand) -> ClapCommand {
        cmd.arg(
            cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .conflicts_with("file")
                .help("Inline description text"),
        )
        .arg(
            cli_args::path("file")
                .short('F')
                .long("file")
                .value_name("PATH")
                .conflicts_with("message")
                .help("Read the description from a file path, or `-` to read from standard input"),
        )
        .arg(
            cli_args::strings("trailer")
                .long("trailer")
                .value_name("TOKEN=VALUE")
                .help("Append a Git-style trailer (`TOKEN=VALUE` or `TOKEN: VALUE`); repeatable"),
        )
        .arg(
            cli_args::flag("signoff").short('s').long("signoff").help(
                "Append a `Signed-off-by: Name <email>` trailer using configured user identity",
            ),
        )
    }

    fn augment_args_for_update(cmd: ClapCommand) -> ClapCommand {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for MessageArgs {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            message: cli_args::take_opt(matches, "message")?,
            file: cli_args::take_opt(matches, "file")?,
            trailer: cli_args::take_vec(matches, "trailer")?,
            signoff: cli_args::take_flag(matches, "signoff"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl From<Option<String>> for MessageArgs {
    fn from(message: Option<String>) -> Self {
        Self::from_message(message)
    }
}

impl MessageArgs {
    /// Constructs a `MessageArgs` containing only an optional inline message.
    pub fn from_message(message: Option<String>) -> Self {
        Self {
            message,
            file: None,
            trailer: Vec::new(),
            signoff: false,
        }
    }

    /// Returns whether an explicit message source (`-m`/`--message` or `-F`/`--file`) was provided.
    pub fn has_explicit_source(&self) -> bool {
        self.message.is_some() || self.file.is_some()
    }

    /// Returns whether any trailer flags (`--trailer` or `-s`/`--signoff`) were provided.
    pub fn has_trailers(&self) -> bool {
        !self.trailer.is_empty() || self.signoff
    }

    /// Returns whether `-F -` / `--file -` was requested to read from stdin.
    pub fn reads_stdin(&self) -> bool {
        self.file.as_deref() == Some(Path::new("-"))
    }

    /// Validates mutually exclusive flag combinations, including `-m` with `-F`
    /// and `-F -` with another stdin-reading flag such as `-p`/`--patch`.
    pub fn validate(
        &self,
        reads_stdin_elsewhere: bool,
        conflict_context: &str,
    ) -> Result<(), CliError> {
        if self.message.is_some() && self.file.is_some() {
            return Err(CliError::Editor(
                "cannot combine -m/--message with -F/--file".to_owned(),
            ));
        }
        if reads_stdin_elsewhere && self.reads_stdin() {
            return Err(CliError::Editor(format!(
                "{conflict_context} cannot be combined with -F/--file - (both read stdin)"
            )));
        }
        Ok(())
    }
}
