//! Shared CLI message authoring arguments (`-m`/`--message`, `-F`/`--file`,
//! repeatable `--trailer`, and `-s`/`--signoff`) flattened into `ord save`,
//! `ord describe`, `ord squash`, and `ord merge`.

use std::path::{Path, PathBuf};

use clap::Args;

use crate::CliError;

/// Shared message input and trailer arguments for commit-message commands.
#[derive(Debug, Clone, Default, Args)]
pub struct MessageArgs {
    /// Inline description text.
    #[arg(
        short = 'm',
        long = "message",
        value_name = "TEXT",
        conflicts_with = "file"
    )]
    pub message: Option<String>,
    /// Read the description from a file path, or `-` to read from standard input.
    #[arg(
        short = 'F',
        long = "file",
        value_name = "PATH",
        conflicts_with = "message"
    )]
    pub file: Option<PathBuf>,
    /// Append a Git-style trailer (`TOKEN=VALUE` or `TOKEN: VALUE`); repeatable.
    #[arg(long = "trailer", value_name = "TOKEN=VALUE")]
    pub trailer: Vec<String>,
    /// Append a `Signed-off-by: Name <email>` trailer using configured user identity.
    #[arg(short = 's', long = "signoff")]
    pub signoff: bool,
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
