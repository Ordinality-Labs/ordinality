//! Manual `clap` and `serde` implementations for `ord-mcp setup` types.

use std::path::PathBuf;

use clap::builder::{EnumValueParser, PossibleValue, ValueParser};
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command as ClapCommand, FromArgMatches, ValueEnum,
};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use crate::setup::{ClientTarget, ConfigScope, SetupArgs, SetupEnvelope, SetupPlan};
use crate::toolsets::Toolset;

impl ValueEnum for ClientTarget {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::ClaudeCode,
            Self::Codex,
            Self::Cursor,
            Self::Vscode,
            Self::Windsurf,
            Self::ClaudeDesktop,
        ]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(PossibleValue::new(self.as_str()))
    }
}

impl Serialize for ClientTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl ValueEnum for ConfigScope {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Project, Self::User]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(PossibleValue::new(self.as_str()))
    }
}

impl Serialize for ConfigScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl ClapArgs for SetupArgs {
    fn augment_args(cmd: ClapCommand) -> ClapCommand {
        cmd.arg(
            Arg::new("client")
                .required(true)
                .value_name("CLIENT")
                .value_parser(EnumValueParser::<ClientTarget>::new())
                .help("MCP client to configure."),
        )
        .arg(
            Arg::new("scope")
                .long("scope")
                .value_name("SCOPE")
                .value_parser(EnumValueParser::<ConfigScope>::new())
                .help("Configuration scope (`project` or `user`; defaults per client)."),
        )
        .arg(
            Arg::new("dry_run")
                .long("dry-run")
                .action(ArgAction::SetTrue)
                .help("Preview the config diff without writing to disk."),
        )
        .arg(
            Arg::new("print")
                .long("print")
                .action(ArgAction::SetTrue)
                .help("Print the generated configuration snippet to stdout without writing to disk."),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Emit structured JSON output (`ordinality.mcp.v1`)."),
        )
        .arg(
            Arg::new("server_name")
                .long("server-name")
                .value_name("SERVER_NAME")
                .default_value("ordinality")
                .help("MCP server entry name in client configuration."),
        )
        .arg(
            Arg::new("repo")
                .short('C')
                .long("repo")
                .value_name("REPO")
                .value_parser(ValueParser::path_buf())
                .help(
                    "Optional explicit `--repo` flag to embed in the client config (omit for MCP roots discovery).",
                ),
        )
        .arg(
            Arg::new("ord_bin")
                .long("ord-bin")
                .value_name("ORD_BIN")
                .value_parser(ValueParser::path_buf())
                .help("Optional `--ord-bin` path to embed in the client config."),
        )
        .arg(
            Arg::new("lock_timeout")
                .long("lock-timeout")
                .value_name("LOCK_TIMEOUT")
                .help("Optional `--lock-timeout` duration to embed in the client config."),
        )
        .arg(
            Arg::new("command")
                .long("command")
                .value_name("COMMAND")
                .default_value("ord-mcp")
                .help("Optional `ord-mcp` command path to embed in the client config (defaults to `ord-mcp`)."),
        )
        .arg(
            Arg::new("read_only")
                .long("read-only")
                .action(ArgAction::SetTrue)
                .help("Embed `--read-only` in the client config."),
        )
        .arg(
            Arg::new("local_only")
                .long("local-only")
                .action(ArgAction::SetTrue)
                .help("Embed `--local-only` in the client config."),
        )
        .arg(
            Arg::new("toolsets")
                .long("toolset")
                .value_name("TOOLSETS")
                .value_parser(EnumValueParser::<Toolset>::new())
                .value_delimiter(',')
                .action(ArgAction::Append)
                .help("Embed `--toolset` profile(s) in the client config."),
        )
        .arg(
            Arg::new("config_path")
                .long("config-path")
                .value_name("CONFIG_PATH")
                .value_parser(ValueParser::path_buf())
                .help("Override the target configuration file path."),
        )
    }

    fn augment_args_for_update(cmd: ClapCommand) -> ClapCommand {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for SetupArgs {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        let map_err = |err: clap::parser::MatchesError| {
            clap::Error::raw(ErrorKind::ValueValidation, err.to_string())
        };
        Ok(Self {
            client: matches
                .try_remove_one::<ClientTarget>("client")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(ErrorKind::MissingRequiredArgument, "missing client")
                })?,
            scope: matches
                .try_remove_one::<ConfigScope>("scope")
                .map_err(map_err)?,
            dry_run: matches.get_flag("dry_run"),
            print: matches.get_flag("print"),
            json: matches.get_flag("json"),
            server_name: matches
                .try_remove_one::<String>("server_name")
                .map_err(map_err)?
                .unwrap_or_else(|| "ordinality".to_owned()),
            repo: matches.try_remove_one::<PathBuf>("repo").map_err(map_err)?,
            ord_bin: matches
                .try_remove_one::<PathBuf>("ord_bin")
                .map_err(map_err)?,
            lock_timeout: matches
                .try_remove_one::<String>("lock_timeout")
                .map_err(map_err)?,
            command: matches
                .try_remove_one::<String>("command")
                .map_err(map_err)?
                .unwrap_or_else(|| "ord-mcp".to_owned()),
            read_only: matches.get_flag("read_only"),
            local_only: matches.get_flag("local_only"),
            toolsets: matches
                .try_remove_many::<Toolset>("toolsets")
                .map_err(map_err)?
                .map(Iterator::collect)
                .unwrap_or_default(),
            config_path: matches
                .try_remove_one::<PathBuf>("config_path")
                .map_err(map_err)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Serialize for SetupPlan {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("SetupPlan", 12)?;
        state.serialize_field("client", &self.client)?;
        state.serialize_field("scope", &self.scope)?;
        state.serialize_field("server_name", &self.server_name)?;
        state.serialize_field("config_path", &self.config_path)?;
        state.serialize_field("format", self.format)?;
        state.serialize_field("dry_run", &self.dry_run)?;
        state.serialize_field("print_only", &self.print_only)?;
        state.serialize_field("wrote", &self.wrote)?;
        state.serialize_field("changed", &self.changed)?;
        state.serialize_field("snippet", &self.snippet)?;
        state.serialize_field("diff", &self.diff)?;
        state.serialize_field("after", &self.after)?;
        state.end()
    }
}

impl Serialize for SetupEnvelope<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("SetupEnvelope", 4)?;
        state.serialize_field("schema", self.schema)?;
        state.serialize_field("command", self.command)?;
        state.serialize_field("ok", &self.ok)?;
        state.serialize_field("data", self.data)?;
        state.end()
    }
}
