//! Manual `clap` trait implementations for `hosted`.

use super::{
    parse_evidence, parse_grant, parse_hex16, parse_hex48, parse_transfer, EnrollArgs,
    EnrollmentArgs, HostedCommand, LogoutArgs, OptionalEnrollmentArgs,
    OptionalPreviewEnrollmentArgs, PolicyImportArgs, PreviewArgs, StatusArgs, TrustPublisherArgs,
    UnenrollArgs, FROM_BUNDLE_HELP, HOSTED_COMMAND_ABOUT, HOSTED_COMMAND_LONG_ABOUT,
};
#[cfg(feature = "hosted-client")]
use super::{LoginArgs, PolicyPullArgs, ProofPushArgs, SyncStatusArgs};

impl clap::Subcommand for HostedCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd
            .about(HOSTED_COMMAND_ABOUT)
            .long_about(HOSTED_COMMAND_LONG_ABOUT);
        cmd = cmd.subcommand(<PreviewArgs as clap::Args>::augment_args(
            clap::Command::new("preview").about(
                "Preview the exact enrollment scope and pin digest without writing anything",
            ),
        ));
        cmd = cmd.subcommand(<EnrollArgs as clap::Args>::augment_args(
            clap::Command::new("enroll")
                .about("Install the previewed pin after repeating its digest"),
        ));
        cmd = cmd.subcommand(<UnenrollArgs as clap::Args>::augment_args(
            clap::Command::new("unenroll").about(
                "Remove the local enrollment pin while keeping local proofs and staged policies",
            ),
        ));
        cmd = cmd.subcommand(<StatusArgs as clap::Args>::augment_args(
            clap::Command::new("status").about("Show the installed enrollment pin and sync state"),
        ));
        cmd = cmd.subcommand(<TrustPublisherArgs as clap::Args>::augment_args(
            clap::Command::new("trust-publisher").about(
                "Validate and install a trusted policy publisher public key into `.ord/signers/`",
            ),
        ));
        cmd = cmd.subcommand(<PolicyImportArgs as clap::Args>::augment_args(
            clap::Command::new("policy-import")
                .about("Verify and activate a signed policy release from a local file"),
        ));
        cmd = cmd.subcommand(clap::Command::new("disable-sync").about("Disable the offline local transfer gate without contacting a host or changing policy or local proofs"));
        cmd = cmd.subcommand(clap::Command::new("enable-sync").about("Re-enable the offline local transfer gate for the pinned enrollment without contacting a host"));
        cmd = cmd.subcommand(<LogoutArgs as clap::Args>::augment_args(
            clap::Command::new("logout").about(
                "Remove local hosted credentials and clear credentials_path from `.ord/hosted-transport`",
            ),
        ));
        #[cfg(feature = "hosted-client")]
        {
            cmd = cmd.subcommand(<LoginArgs as clap::Args>::augment_args(clap::Command::new("login").about("Authenticate via OIDC and obtain short-lived per-user mTLS credentials from the pinned appliance")));
            cmd = cmd.subcommand(<PolicyPullArgs as clap::Args>::augment_args(clap::Command::new("policy-pull").about("Fetch, verify, and activate the latest signed policy release from the pinned appliance over TLS")));
            cmd = cmd.subcommand(<ProofPushArgs as clap::Args>::augment_args(
                clap::Command::new("proof-push").about(
                    "Push a local `.ocp` change proof bundle to the pinned appliance over TLS",
                ),
            ));
            cmd = cmd.subcommand(<SyncStatusArgs as clap::Args>::augment_args(
                clap::Command::new("sync-status")
                    .about("Query remote policy sync status from the pinned appliance over TLS"),
            ));
        }
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        #[cfg(feature = "hosted-client")]
        if matches!(name, "login" | "policy-pull" | "proof-push" | "sync-status") {
            return true;
        }
        matches!(
            name,
            "preview"
                | "enroll"
                | "unenroll"
                | "status"
                | "trust-publisher"
                | "policy-import"
                | "disable-sync"
                | "enable-sync"
                | "logout"
        )
    }
}

impl clap::FromArgMatches for HostedCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "preview" => Ok(Self::Preview(
                <PreviewArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "enroll" => Ok(Self::Enroll(
                <EnrollArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "unenroll" => Ok(Self::Unenroll(
                <UnenrollArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "status" => Ok(Self::Status(
                <StatusArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "trust-publisher" => Ok(Self::TrustPublisher(
                <TrustPublisherArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "policy-import" => Ok(Self::PolicyImport(
                <PolicyImportArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "disable-sync" => Ok(Self::DisableSync),
            "enable-sync" => Ok(Self::EnableSync),
            "logout" => Ok(Self::Logout(
                <LogoutArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            #[cfg(feature = "hosted-client")]
            "login" => Ok(Self::Login(
                <LoginArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            #[cfg(feature = "hosted-client")]
            "policy-pull" => Ok(Self::PolicyPull(
                <PolicyPullArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            #[cfg(feature = "hosted-client")]
            "proof-push" => Ok(Self::ProofPush(
                <ProofPushArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            #[cfg(feature = "hosted-client")]
            "sync-status" => Ok(Self::SyncStatus(
                <SyncStatusArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PreviewArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from_bundle")
                .long("from-bundle")
                .value_name("FROM_BUNDLE")
                .help(FROM_BUNDLE_HELP),
        );
        #[cfg(feature = "hosted-client")]
        {
            cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("bundle_ca").long("bundle-ca").value_name("BUNDLE_CA").help("Optional DER root CA certificate path for verifying an HTTPS enrollment bundle URL"));
        }
        cmd = <OptionalPreviewEnrollmentArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("out")
                .short('o')
                .long("output")
                .value_name("PATH")
                .visible_alias("out")
                .help("Optional path to write the canonical `EnrollmentPreview` artifact"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PreviewArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            from_bundle: pqvcs_cli_runtime::cli_args::take_opt(matches, "from_bundle")?,
            #[cfg(feature = "hosted-client")]
            bundle_ca: pqvcs_cli_runtime::cli_args::take_opt(matches, "bundle_ca")?,
            enrollment:
                <OptionalPreviewEnrollmentArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    matches,
                )?,
            out: pqvcs_cli_runtime::cli_args::take_opt(matches, "out")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for EnrollArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("from_preview")
                .long("from-preview")
                .value_name("FROM_PREVIEW")
                .conflicts_with("from_bundle")
                .help("Path to a canonical preview file written by `ord hosted preview --out`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from_bundle")
                .long("from-bundle")
                .value_name("FROM_BUNDLE")
                .conflicts_with("from_preview")
                .help(FROM_BUNDLE_HELP),
        );
        #[cfg(feature = "hosted-client")]
        {
            cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("bundle_ca").long("bundle-ca").value_name("BUNDLE_CA").help("Optional DER root CA certificate path for verifying an HTTPS enrollment bundle URL"));
        }
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("client_credentials").long("client-credentials").value_name("CLIENT_CREDENTIALS").help("Optional path to client mTLS credentials saved alongside the appliance transport profile (used by opt-in `hosted-client` sync)"));
        cmd = <OptionalEnrollmentArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            clap::Arg::new("approve_digest")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("approve-digest")
                .required(true)
                .value_name("APPROVE_DIGEST")
                .help("Hexadecimal digest printed by `ord hosted preview`"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("replace").long("replace").help("Replace an existing different enrollment pin after verifying `--approve-digest`"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for EnrollArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            from_preview: pqvcs_cli_runtime::cli_args::take_opt(matches, "from_preview")?,
            from_bundle: pqvcs_cli_runtime::cli_args::take_opt(matches, "from_bundle")?,
            #[cfg(feature = "hosted-client")]
            bundle_ca: pqvcs_cli_runtime::cli_args::take_opt(matches, "bundle_ca")?,
            client_credentials: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "client_credentials",
            )?,
            enrollment: <OptionalEnrollmentArgs as clap::FromArgMatches>::from_arg_matches_mut(
                matches,
            )?,
            approve_digest: pqvcs_cli_runtime::cli_args::take_req(matches, "approve_digest")?,
            replace: pqvcs_cli_runtime::cli_args::take_flag(matches, "replace"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for UnenrollArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .short('y')
                .long("yes")
                .conflicts_with("confirm_digest")
                .required_unless_present("confirm_digest")
                .help("Confirm removal of the local enrollment pin without repeating its digest"),
        );
        cmd = cmd.arg(
            clap::Arg::new("confirm_digest")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("confirm-digest")
                .value_name("CONFIRM_DIGEST")
                .conflicts_with("yes")
                .required_unless_present("yes")
                .help("Confirm removal by repeating the pinned preview digest (hexadecimal)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("keep_credentials")
                .long("keep-credentials")
                .help("Keep local `.ord/hosted-credentials.conf` and `.ord/hosted-transport` files on disk"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for UnenrollArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
            confirm_digest: pqvcs_cli_runtime::cli_args::take_opt(matches, "confirm_digest")?,
            keep_credentials: pqvcs_cli_runtime::cli_args::take_flag(matches, "keep_credentials"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for LogoutArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for LogoutArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for StatusArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StatusArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for TrustPublisherArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("key_file")
                .required(true)
                .value_name("KEY_FILE")
                .help("Path to a `pqvcs/publickey/v1` publisher public key file"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TrustPublisherArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_file: pqvcs_cli_runtime::cli_args::take_req(matches, "key_file")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PolicyImportArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("release")
                .required(true)
                .value_name("RELEASE")
                .help("Path to a `pqvcs/storedrecord/v1` signed hosted policy release"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Verify signature, chain, and rule delta preview without staging or activating",
                ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PolicyImportArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            release: pqvcs_cli_runtime::cli_args::take_req(matches, "release")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for EnrollmentArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            clap::Arg::new("team")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("team")
                .required(true)
                .value_name("TEAM")
                .help("Hexadecimal 16-byte hosted team identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("authority_journal")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("authority-journal")
                .required(true)
                .value_name("AUTHORITY_JOURNAL")
                .help("Hexadecimal 16-byte authority journal identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("target_log")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("target-log")
                .required(true)
                .value_name("TARGET_LOG")
                .help("Hexadecimal 16-byte target log or ref identifier"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("target")
                .long("target")
                .required(true)
                .value_name("TARGET")
                .help("Exact branch or target-log name bytes pinned for policy activation"),
        );
        cmd = cmd.arg(
            clap::Arg::new("trusted_policy_publisher")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("trusted-policy-publisher")
                .required(true)
                .value_name("TRUSTED_POLICY_PUBLISHER")
                .help("Hexadecimal 48-byte trusted policy publisher key identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("witness_roster_digest")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("witness-roster-digest")
                .required(true)
                .value_name("WITNESS_ROSTER_DIGEST")
                .help("Hexadecimal 48-byte policy-pinned witness roster digest"),
        );
        cmd = cmd.arg(
            clap::Arg::new("grants")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_grant))
                .long("grant")
                .required(true)
                .value_name("GRANTS")
                .help("Independent grant to request; repeat for each grant"),
        );
        cmd = cmd.arg(
            clap::Arg::new("transfers")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_transfer))
                .long("transfer")
                .required(true)
                .value_name("TRANSFERS")
                .help("Transfer class to opt in; repeat for each independent choice"),
        );
        cmd = cmd.arg(
            clap::Arg::new("evidence")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_evidence))
                .long("evidence")
                .required(true)
                .value_name("EVIDENCE")
                .help("Evidence class approved for transfer; repeat for each class"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("retention_ms")
                .long("retention-ms")
                .required(true)
                .value_name("RETENTION_MS")
                .help("Evidence retention term in logical milliseconds"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("cancellation_export_ms")
                .long("cancellation-export-ms")
                .required(true)
                .value_name("CANCELLATION_EXPORT_MS")
                .help("Post-cancellation export window in logical milliseconds"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for EnrollmentArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            team: pqvcs_cli_runtime::cli_args::take_req(matches, "team")?,
            authority_journal: pqvcs_cli_runtime::cli_args::take_req(matches, "authority_journal")?,
            target_log: pqvcs_cli_runtime::cli_args::take_req(matches, "target_log")?,
            target: pqvcs_cli_runtime::cli_args::take_req(matches, "target")?,
            trusted_policy_publisher: pqvcs_cli_runtime::cli_args::take_req(
                matches,
                "trusted_policy_publisher",
            )?,
            witness_roster_digest: pqvcs_cli_runtime::cli_args::take_req(
                matches,
                "witness_roster_digest",
            )?,
            grants: pqvcs_cli_runtime::cli_args::take_vec(matches, "grants")?,
            transfers: pqvcs_cli_runtime::cli_args::take_vec(matches, "transfers")?,
            evidence: pqvcs_cli_runtime::cli_args::take_vec(matches, "evidence")?,
            retention_ms: pqvcs_cli_runtime::cli_args::take_req(matches, "retention_ms")?,
            cancellation_export_ms: pqvcs_cli_runtime::cli_args::take_req(
                matches,
                "cancellation_export_ms",
            )?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
