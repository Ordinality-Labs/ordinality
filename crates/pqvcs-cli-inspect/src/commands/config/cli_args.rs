//! Manual `clap` trait implementations for `config`.

use super::{
    ConfigCommand, ConfigGetArgs, ConfigListArgs, ConfigPathArgs, ConfigSetArgs, ConfigUnsetArgs,
};

impl clap::Subcommand for ConfigCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<ConfigListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List configuration keys and values"),
        ));
        cmd = cmd.subcommand(<ConfigGetArgs as clap::Args>::augment_args(
            clap::Command::new("get").about("Read one configuration or preference key"),
        ));
        cmd = cmd.subcommand(<ConfigSetArgs as clap::Args>::augment_args(
            clap::Command::new("set").about("Update a mutable configuration or preference key"),
        ));
        cmd = cmd.subcommand(<ConfigUnsetArgs as clap::Args>::augment_args(
            clap::Command::new("unset")
                .about("Reset a mutable configuration key or remove a preference key"),
        ));
        cmd = cmd.subcommand(<ConfigPathArgs as clap::Args>::augment_args(
            clap::Command::new("path")
                .about("Print the path to the configuration or preferences file"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "list" | "get" | "set" | "unset" | "path")
    }
}

impl clap::FromArgMatches for ConfigCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "list" => Ok(Self::List(
                <ConfigListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "get" => Ok(Self::Get(
                <ConfigGetArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "set" => Ok(Self::Set(
                <ConfigSetArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "unset" => Ok(Self::Unset(
                <ConfigUnsetArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "path" => Ok(Self::Path(
                <ConfigPathArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ConfigListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("global")
                .long("global")
                .conflicts_with("local")
                .help("Operate on user-global preferences (works outside a repository)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .conflicts_with_all(["global", "when_path", "when_remote"])
                .help("Operate on repository-local configuration and preferences"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_path").long("when-path").value_name("PREFIX").conflicts_with_all(["local", "when_remote"]).help("Operate on a `[when.path \"<PREFIX>\"]` conditional block in user-global preferences"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_remote").long("when-remote").value_name("PATTERN").conflicts_with_all(["local", "when_path"]).help("Operate on a `[when.remote \"<PATTERN>\"]` conditional block in user-global preferences"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ConfigListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            global: pqvcs_cli_runtime::cli_args::take_flag(matches, "global"),
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
            when_path: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_path")?,
            when_remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_remote")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ConfigGetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("key")
                .required(true)
                .value_name("KEY")
                .help("Configuration or preference key to read"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("global")
                .long("global")
                .conflicts_with("local")
                .help("Operate on user-global preferences (works outside a repository)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .conflicts_with_all(["global", "when_path", "when_remote"])
                .help("Operate on repository-local configuration and preferences"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_path").long("when-path").value_name("PREFIX").conflicts_with_all(["local", "when_remote"]).help("Operate on a `[when.path \"<PREFIX>\"]` conditional block in user-global preferences"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_remote").long("when-remote").value_name("PATTERN").conflicts_with_all(["local", "when_path"]).help("Operate on a `[when.remote \"<PATTERN>\"]` conditional block in user-global preferences"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ConfigGetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key: pqvcs_cli_runtime::cli_args::take_req(matches, "key")?,
            global: pqvcs_cli_runtime::cli_args::take_flag(matches, "global"),
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
            when_path: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_path")?,
            when_remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_remote")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ConfigSetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("key")
                .required(true)
                .value_name("KEY")
                .help("Configuration or preference key to update"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("value")
                .required(true)
                .value_name("VALUE")
                .allow_hyphen_values(true)
                .help("New value for the key"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("global")
                .long("global")
                .conflicts_with("local")
                .help("Write to user-global preferences (works outside a repository)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .conflicts_with_all(["global", "when_path", "when_remote"])
                .help("Write to repository-local configuration or preferences"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_path").long("when-path").value_name("PREFIX").conflicts_with_all(["local", "when_remote"]).help("Write to a `[when.path \"<PREFIX>\"]` conditional block in user-global preferences"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_remote").long("when-remote").value_name("PATTERN").conflicts_with_all(["local", "when_path"]).help("Write to a `[when.remote \"<PATTERN>\"]` conditional block in user-global preferences"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ConfigSetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key: pqvcs_cli_runtime::cli_args::take_req(matches, "key")?,
            value: pqvcs_cli_runtime::cli_args::take_req(matches, "value")?,
            global: pqvcs_cli_runtime::cli_args::take_flag(matches, "global"),
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
            when_path: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_path")?,
            when_remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_remote")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ConfigUnsetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("key")
                .required(true)
                .value_name("KEY")
                .help("Configuration key to reset or preference key to remove"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("global")
                .long("global")
                .conflicts_with("local")
                .help("Remove from user-global preferences (works outside a repository)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .conflicts_with_all(["global", "when_path", "when_remote"])
                .help("Remove from repository-local configuration or preferences"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_path").long("when-path").value_name("PREFIX").conflicts_with_all(["local", "when_remote"]).help("Remove from a `[when.path \"<PREFIX>\"]` conditional block in user-global preferences"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("when_remote").long("when-remote").value_name("PATTERN").conflicts_with_all(["local", "when_path"]).help("Remove from a `[when.remote \"<PATTERN>\"]` conditional block in user-global preferences"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ConfigUnsetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key: pqvcs_cli_runtime::cli_args::take_req(matches, "key")?,
            global: pqvcs_cli_runtime::cli_args::take_flag(matches, "global"),
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
            when_path: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_path")?,
            when_remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "when_remote")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ConfigPathArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("global")
                .long("global")
                .conflicts_with("local")
                .help("Print the user-global preferences file path (works outside a repository)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .conflicts_with("global")
                .help("Print the repository-local preferences file path"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ConfigPathArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            global: pqvcs_cli_runtime::cli_args::take_flag(matches, "global"),
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
