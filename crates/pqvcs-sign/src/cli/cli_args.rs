//! Manual `clap` trait implementations for `mod`.

use super::{
    AttestArgs, Cli, ColorChoice, Command, GitSignerArgs, GlobalArgs, InspectArgs, KeyArgs,
    KeygenArgs, SetupCiArgs, SignArgs, VerifyArgs, VerifyAttestationArgs, CLI_ABOUT,
    CLI_LONG_ABOUT,
};

impl clap::Args for GlobalArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(crate::cli::args_helper::flag("json").long("json").conflicts_with("quiet").global(true).help("Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose"));
        cmd = cmd.arg(
            crate::cli::args_helper::flag("quiet")
                .short('q')
                .long("quiet")
                .conflicts_with("json")
                .global(true)
                .help("Suppress standard output on success"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ColorChoice>("color")
                .long("color")
                .value_name("WHEN")
                .global(true)
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(ColorChoice::Auto))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("When to emit ANSI color in human-readable output"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for GlobalArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            json: crate::cli::args_helper::take_flag(matches, "json"),
            quiet: crate::cli::args_helper::take_flag(matches, "quiet"),
            color: crate::cli::args_helper::take_req(matches, "color")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::CommandFactory for Cli {
    fn command() -> clap::Command {
        <Self as clap::Args>::augment_args(
            clap::Command::new("pqvcs-sign")
                .about(CLI_ABOUT)
                .long_about(CLI_LONG_ABOUT)
                .arg_required_else_help(true)
                .disable_version_flag(true),
        )
    }

    fn command_for_update() -> clap::Command {
        Self::command()
    }
}

impl clap::Parser for Cli {}

impl clap::Args for Cli {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(crate::cli::args_helper::flag("version").short('V').long("version").help("Print the version, the build kind, the composite algorithm ID, and HTTPS transport status"));
        cmd = <GlobalArgs as clap::Args>::augment_args(cmd);
        cmd = <Command as clap::Subcommand>::augment_subcommands(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for Cli {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            version: crate::cli::args_helper::take_flag(matches, "version"),
            global: <GlobalArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            command: if matches.subcommand().is_some() {
                Some(<Command as clap::FromArgMatches>::from_arg_matches_mut(
                    matches,
                )?)
            } else {
                None
            },
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Subcommand for Command {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<SignArgs as clap::Args>::augment_args(
            clap::Command::new("sign").about("Sign files: writes <file>.pqsig for each one"),
        ));
        cmd = cmd.subcommand(<VerifyArgs as clap::Args>::augment_args(
            clap::Command::new("verify")
                .about("Verify files against Key_IDs the project publishes"),
        ));
        cmd = cmd.subcommand(<InspectArgs as clap::Args>::augment_args(
            clap::Command::new("inspect")
                .about("Show what a .pqsig or .pqbundle file says, without verifying anything"),
        ));
        cmd = cmd.subcommand(<KeyArgs as clap::Args>::augment_args(clap::Command::new("key").about("Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)")));
        cmd = cmd.subcommand(<SetupCiArgs as clap::Args>::augment_args(clap::Command::new("setup-ci").about("Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)")));
        cmd = cmd.subcommand(<KeygenArgs as clap::Args>::augment_args(
            clap::Command::new("keygen")
                .about("Generate a new local or CI signing key and write it to a new file"),
        ));
        cmd = cmd.subcommand(<GitSignerArgs as clap::Args>::augment_args(
            clap::Command::new("git-signer")
                .about("Git gpg.program adapter for signing and verifying commits and tags"),
        ));
        cmd = cmd.subcommand(<AttestArgs as clap::Args>::augment_args(
            clap::Command::new("attest").about(
                "Sign an in-toto Statement v1 DSSE attestation and package it as a .pqbundle",
            ),
        ));
        cmd = cmd.subcommand(<VerifyAttestationArgs as clap::Args>::augment_args(
            clap::Command::new("verify-attestation").about(
                "Verify a DSSE / in-toto Statement v1 .pqbundle attestation against an artifact",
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
            "sign"
                | "verify"
                | "inspect"
                | "key"
                | "setup-ci"
                | "keygen"
                | "git-signer"
                | "attest"
                | "verify-attestation"
        )
    }
}

impl clap::FromArgMatches for Command {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(crate::cli::args_helper::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "sign" => Ok(Self::Sign(
                <SignArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "verify" => Ok(Self::Verify(Box::new(
                <VerifyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            ))),
            "inspect" => Ok(Self::Inspect(
                <InspectArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "key" => Ok(Self::Key(
                <KeyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "setup-ci" => Ok(Self::SetupCi(
                <SetupCiArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "keygen" => Ok(Self::Keygen(
                <KeygenArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "git-signer" => Ok(Self::GitSigner(
                <GitSignerArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "attest" => Ok(Self::Attest(
                <AttestArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "verify-attestation" => Ok(Self::VerifyAttestation(Box::new(
                <VerifyAttestationArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            ))),
            _ => Err(crate::cli::args_helper::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
