//! Manual `clap` trait implementations for `revocation`.

use super::{
    parse_key_id, KeyRevokeArgs, KeyRotateArgs, ProfileArg, SignerBackendArg, KEY_URI_HELP,
    SIGNER_BACKEND_HELP,
};

impl clap::Args for KeyRevokeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::path("out")
                .long("out")
                .required(true)
                .value_name("PATH")
                .help("Path to write or update the signed revocation manifest"),
        );
        cmd = cmd.arg(
            clap::Arg::new("target_key")
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("target-key")
                .value_name("KEY_ID")
                .help("Key_ID to revoke (96 hex chars; defaults to the signing key's own Key_ID)"),
        );
        cmd = cmd.arg(
            clap::Arg::new("replacement_key")
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("replacement-key")
                .value_name("KEY_ID")
                .help("Optional replacement Key_ID (96 hex chars)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("reason")
                .long("reason")
                .value_name("REASON")
                .default_value("key_compromise")
                .help("Human-readable revocation reason"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::cli::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the signing key must have"),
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
            out: crate::cli::args_helper::take_req(matches, "out")?,
            target_key: crate::cli::args_helper::take_opt(matches, "target_key")?,
            replacement_key: crate::cli::args_helper::take_opt(matches, "replacement_key")?,
            reason: crate::cli::args_helper::take_req(matches, "reason")?,
            key_file: crate::cli::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::cli::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::cli::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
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
            crate::cli::args_helper::path("new_key_out")
                .long("new-key-out")
                .required(true)
                .value_name("PATH")
                .help("Path to write the newly generated replacement key (must not exist)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("manifest_out")
                .long("manifest-out")
                .required(true)
                .value_name("PATH")
                .help("Path to write or update the signed rotation/revocation manifest"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("reason")
                .long("reason")
                .value_name("REASON")
                .default_value("superseded")
                .help("Human-readable rotation reason"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Existing key file to rotate instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::cli::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help(
                    "Profile for the new replacement key (defaults to the existing key's profile)",
                ),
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
            new_key_out: crate::cli::args_helper::take_req(matches, "new_key_out")?,
            manifest_out: crate::cli::args_helper::take_req(matches, "manifest_out")?,
            reason: crate::cli::args_helper::take_req(matches, "reason")?,
            key_file: crate::cli::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::cli::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::cli::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
