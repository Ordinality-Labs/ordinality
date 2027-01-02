//! CLI argument definitions and `clap` parsing for `ord archive`.

use std::path::PathBuf;

use clap::builder::{PossibleValue, TypedValueParser};
use clap::{Arg, ArgAction, Args, Command, Error as ClapError, FromArgMatches};

/// Supported output archive formats for `ord archive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// Uncompressed POSIX PAX/USTAR `.tar` archive.
    Tar,
    /// Gzip-compressed POSIX PAX/USTAR `.tar.gz` archive.
    TarGz,
    /// Standard `.zip` archive with DEFLATE file compression.
    Zip,
}

impl ArchiveFormat {
    /// Canonical lowercase format name used in CLI flags and JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }

    /// Parses a format string (`tar`, `tar.gz`, `tgz`, or `zip`).
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "tar" => Some(Self::Tar),
            "tar.gz" | "tgz" => Some(Self::TarGz),
            "zip" => Some(Self::Zip),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ArchiveFormatParser;

impl TypedValueParser for ArchiveFormatParser {
    type Value = ArchiveFormat;

    fn parse_ref(
        &self,
        cmd: &Command,
        arg: Option<&Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, ClapError> {
        let text = value.to_string_lossy();
        ArchiveFormat::parse_str(&text).ok_or_else(|| {
            let mut err = ClapError::new(clap::error::ErrorKind::InvalidValue).with_cmd(cmd);
            if let Some(a) = arg {
                err.insert(
                    clap::error::ContextKind::InvalidArg,
                    clap::error::ContextValue::String(a.to_string()),
                );
            }
            err.insert(
                clap::error::ContextKind::InvalidValue,
                clap::error::ContextValue::String(text.into_owned()),
            );
            err.insert(
                clap::error::ContextKind::ValidValue,
                clap::error::ContextValue::Strings(vec![
                    "tar".to_owned(),
                    "tar.gz".to_owned(),
                    "zip".to_owned(),
                ]),
            );
            err
        })
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        Some(Box::new(
            [
                PossibleValue::new("tar").help("Uncompressed POSIX PAX/USTAR tarball"),
                PossibleValue::new("tar.gz").help("Gzip-compressed POSIX PAX/USTAR tarball"),
                PossibleValue::new("zip").help("Deterministic ZIP archive"),
            ]
            .into_iter(),
        ))
    }
}

/// Arguments of `ord archive`.
#[derive(Debug, Default)]
pub struct ArchiveArgs {
    /// Target revision or revset to export (default `@`).
    pub rev: Option<String>,
    /// Archive format (`tar`, `tar.gz`, or `zip`); inferred from `-o` when omitted.
    pub format: Option<ArchiveFormat>,
    /// Directory prefix prepended to every archived path (for example `myproj-1.0/`).
    pub prefix: Option<String>,
    /// Destination file path (defaults to writing raw archive bytes to standard output).
    pub output: Option<PathBuf>,
    /// Overwrite an existing `-o`/`--output` destination without prompting.
    pub force: bool,
    /// Confirm overwriting an existing `-o`/`--output` destination without prompting.
    pub yes: bool,
    /// Preview archive target, format, entry count, overwrite status, and omitted submodules without writing files.
    pub dry_run: bool,
    /// Optional repository paths or directories to include in the archive.
    pub paths: Vec<PathBuf>,
}

impl Args for ArchiveArgs {
    fn augment_args(cmd: Command) -> Command {
        cmd.arg(
            Arg::new("rev")
                .short('r')
                .long("rev")
                .visible_alias("revision")
                .value_name("REV")
                .help("Revision or revset to export (default `@`)"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_name("FORMAT")
                .value_parser(ArchiveFormatParser)
                .help("Archive format (`tar`, `tar.gz`, or `zip`); inferred from `-o` when omitted, or `tar` on stdout"),
        )
        .arg(
            Arg::new("prefix")
                .long("prefix")
                .value_name("DIR")
                .help("Directory prefix prepended to every archived path (e.g. `myproj-1.0/`)"),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .help("Write the archive to `<PATH>` instead of standard output"),
        )
        .arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help("Overwrite an existing `-o`/`--output` destination without prompting"),
        )
        .arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .long("yes")
                .help("Confirm overwriting an existing `-o`/`--output` destination without prompting"),
        )
        .arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview archive target, format, entry count, overwrite status, and omitted submodules without writing files"),
        )
        .arg(
            Arg::new("paths")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .action(ArgAction::Append)
                .help("Optional repository paths or directories to include"),
        )
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for ArchiveArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, ClapError> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, ClapError> {
        Ok(Self {
            rev: matches.remove_one::<String>("rev"),
            format: matches.remove_one::<ArchiveFormat>("format"),
            prefix: matches.remove_one::<String>("prefix"),
            output: matches.remove_one::<PathBuf>("output"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: matches
                .remove_many::<PathBuf>("paths")
                .map(Iterator::collect)
                .unwrap_or_default(),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), ClapError> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
