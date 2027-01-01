//! Manual `clap` trait implementations for `key`.

use super::{
    KeyBackupArgs, KeyCommand, KeyExportArgs, KeyExportManifestArgs, KeyImportArgs, KeyLabelArgs,
    KeyListArgs, KeyRestoreArgs, KeyRevokeArgs, KeyRotateArgs, KeyTrustArgs, KeyUntrustArgs,
};

impl clap::Subcommand for KeyCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<KeyExportArgs as clap::Args>::augment_args(clap::Command::new("export").about("Export the current device public key (or a repository signer) in pqvcs/publickey/v1 format")));
        cmd = cmd.subcommand(<KeyExportManifestArgs as clap::Args>::augment_args(clap::Command::new("export-manifest").about("Export or update a plain-text team signer manifest for the active device key or repository signers")));
        cmd = cmd.subcommand(<KeyImportArgs as clap::Args>::augment_args(
            clap::Command::new("import")
                .about("Import a team signer manifest into the local or user-global trust store"),
        ));
        cmd = cmd.subcommand(<KeyRotateArgs as clap::Args>::augment_args(clap::Command::new("rotate").about("Archive the current device key and generate a fresh device keypair for the active profile")));
        cmd = cmd.subcommand(<KeyRevokeArgs as clap::Args>::augment_args(clap::Command::new("revoke").about("Mark a signer Key_ID as revoked in the trust store without deleting repository signer files")));
        cmd = cmd.subcommand(<KeyListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about(
                "List the active device key, repository signers, and local trust store entries",
            ),
        ));
        cmd = cmd.subcommand(<KeyLabelArgs as clap::Args>::augment_args(
            clap::Command::new("label").about("Assign a human-readable label to a signer Key_ID"),
        ));
        cmd = cmd.subcommand(<KeyTrustArgs as clap::Args>::augment_args(
            clap::Command::new("trust")
                .about("Mark a signer key (by public key file or Key_ID) as locally trusted"),
        ));
        cmd = cmd.subcommand(<KeyUntrustArgs as clap::Args>::augment_args(
            clap::Command::new("untrust").about(
                "Clear local trust for a signer Key_ID without deleting repository signer files",
            ),
        ));
        cmd = cmd.subcommand(<KeyBackupArgs as clap::Args>::augment_args(
            clap::Command::new("backup")
                .about("Write a passphrase-encrypted backup of the active device signing key"),
        ));
        cmd = cmd.subcommand(<KeyRestoreArgs as clap::Args>::augment_args(
            clap::Command::new("restore").about(
                "Restore a device signing key from a passphrase-encrypted backup after verifying its Key_ID",
            ),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "export"
                | "export-manifest"
                | "import"
                | "rotate"
                | "revoke"
                | "list"
                | "label"
                | "trust"
                | "untrust"
                | "backup"
                | "restore"
        )
    }
}

impl clap::FromArgMatches for KeyCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "export" => Ok(Self::Export(
                <KeyExportArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "export-manifest" => Ok(Self::ExportManifest(
                <KeyExportManifestArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "import" => Ok(Self::Import(
                <KeyImportArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "rotate" => Ok(Self::Rotate(
                <KeyRotateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "revoke" => Ok(Self::Revoke(
                <KeyRevokeArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list" => Ok(Self::List(
                <KeyListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "label" => Ok(Self::Label(
                <KeyLabelArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "trust" => Ok(Self::Trust(
                <KeyTrustArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "untrust" => Ok(Self::Untrust(
                <KeyUntrustArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "backup" => Ok(Self::Backup(
                <KeyBackupArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "restore" => Ok(Self::Restore(
                <KeyRestoreArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyExportArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("key_id").value_name("KEY_ID").help("Export this repository signer Key_ID (or unique hex prefix) instead of the current device key"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .short('o')
                .long("output")
                .value_name("PATH")
                .help("Write the public key file to <PATH> instead of standard output"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyExportArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_id: pqvcs_cli_runtime::cli_args::take_opt(matches, "key_id")?,
            output: pqvcs_cli_runtime::cli_args::take_opt(matches, "output")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyRotateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .help(
                    "Store the carried-over or specified label in the repository-local trust store",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("label")
                .long("label")
                .value_name("NAME")
                .allow_hyphen_values(true)
                .help("Optional human-readable label to assign to the newly generated device key"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyRotateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
            label: pqvcs_cli_runtime::cli_args::take_opt(matches, "label")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyRevokeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("key_id").required(true).value_name("KEY_ID").help("Signer Key_ID (full 96-character hex ID or unique hex prefix of at least 4 characters)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .help(
                "Record revocation in the repository-local store instead of the user-global store",
            ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("reason")
                .long("reason")
                .value_name("REASON")
                .allow_hyphen_values(true)
                .help("Optional human-readable revocation reason"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyRevokeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_id: pqvcs_cli_runtime::cli_args::take_req(matches, "key_id")?,
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
            reason: pqvcs_cli_runtime::cli_args::take_opt(matches, "reason")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("full")
                .long("full")
                .help("Print full 96-character hex Key_IDs instead of 12-character prefixes"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            full: pqvcs_cli_runtime::cli_args::take_flag(matches, "full"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyLabelArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("key_id").required(true).value_name("KEY_ID").help("Signer Key_ID (full 96-character hex ID or unique hex prefix of at least 4 characters)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("label")
                .required(true)
                .value_name("LABEL")
                .allow_hyphen_values(true)
                .help("Human-readable label for this signer"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .help(
                "Store the label in the repository-local store instead of the user-global store",
            ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyLabelArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_id: pqvcs_cli_runtime::cli_args::take_req(matches, "key_id")?,
            label: pqvcs_cli_runtime::cli_args::take_req(matches, "label")?,
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyTrustArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("target").required(true).value_name("KEY_FILE_OR_KEY_ID").help("Path to a pqvcs/publickey/v1 file, full 96-character hex Key_ID, or unique hex prefix"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("label")
                .long("label")
                .value_name("NAME")
                .allow_hyphen_values(true)
                .help("Optional human-readable label to assign to this signer"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .help("Store trust in the repository-local store instead of the user-global store"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyTrustArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            target: pqvcs_cli_runtime::cli_args::take_req(matches, "target")?,
            label: pqvcs_cli_runtime::cli_args::take_opt(matches, "label")?,
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyUntrustArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("key_id").required(true).value_name("KEY_ID").help("Signer Key_ID (full 96-character hex ID or unique hex prefix of at least 4 characters)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local")
                .long("local")
                .help("Clear trust in the repository-local store instead of the user-global store"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyUntrustArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_id: pqvcs_cli_runtime::cli_args::take_req(matches, "key_id")?,
            local: pqvcs_cli_runtime::cli_args::take_flag(matches, "local"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyBackupArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .short('o')
                .long("output")
                .required(true)
                .value_name("PATH")
                .help("Destination path for the encrypted device key backup file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("passphrase_env")
                .long("passphrase-env")
                .value_name("VAR")
                .conflicts_with_all(["passphrase_file", "passphrase_stdin"])
                .help("Read the backup passphrase from environment variable <VAR>"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("passphrase_file")
                .long("passphrase-file")
                .value_name("PATH")
                .conflicts_with_all(["passphrase_env", "passphrase_stdin"])
                .help("Read the backup passphrase from the first line of <PATH>"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("passphrase_stdin")
                .long("passphrase-stdin")
                .conflicts_with_all(["passphrase_env", "passphrase_file"])
                .help("Read the backup passphrase from standard input"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyBackupArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            output: pqvcs_cli_runtime::cli_args::take_req(matches, "output")?,
            passphrase_env: pqvcs_cli_runtime::cli_args::take_opt(matches, "passphrase_env")?,
            passphrase_file: pqvcs_cli_runtime::cli_args::take_opt(matches, "passphrase_file")?,
            passphrase_stdin: pqvcs_cli_runtime::cli_args::take_flag(matches, "passphrase_stdin"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyRestoreArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("backup")
                .required(true)
                .value_name("BACKUP_FILE")
                .help("Path to an encrypted device key backup file created by 'ord key backup --output <PATH>'"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("passphrase_env")
                .long("passphrase-env")
                .value_name("VAR")
                .conflicts_with_all(["passphrase_file", "passphrase_stdin"])
                .help("Read the backup passphrase from environment variable <VAR>"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("passphrase_file")
                .long("passphrase-file")
                .value_name("PATH")
                .conflicts_with_all(["passphrase_env", "passphrase_stdin"])
                .help("Read the backup passphrase from the first line of <PATH>"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("passphrase_stdin")
                .long("passphrase-stdin")
                .conflicts_with_all(["passphrase_env", "passphrase_file"])
                .help("Read the backup passphrase from standard input"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyRestoreArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            backup: pqvcs_cli_runtime::cli_args::take_req(matches, "backup")?,
            passphrase_env: pqvcs_cli_runtime::cli_args::take_opt(matches, "passphrase_env")?,
            passphrase_file: pqvcs_cli_runtime::cli_args::take_opt(matches, "passphrase_file")?,
            passphrase_stdin: pqvcs_cli_runtime::cli_args::take_flag(matches, "passphrase_stdin"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
