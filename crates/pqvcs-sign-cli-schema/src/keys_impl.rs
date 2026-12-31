//! Manual `clap` trait implementations for `key`, `key rotate`, `key revoke`, and `key attest-oidc`.

use crate::args::{AttestOidcArgs, KeyArgs, KeyBaseArgs, KeyCommand, KeyRevokeArgs, KeyRotateArgs};
use crate::types::{parse_key_id, ProfileArg, SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP};

impl clap::Args for KeyBaseArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the key must have"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyBaseArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the key must have"),
        );
        cmd = <KeyCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
            action: if matches.subcommand().is_some() {
                Some(<KeyCommand as clap::FromArgMatches>::from_arg_matches_mut(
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

impl clap::Subcommand for KeyCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<KeyRotateArgs as clap::Args>::augment_args(
            clap::Command::new("rotate").about(
                "Rotate a signing key, generating a replacement key and signed rotation manifest",
            ),
        ));
        cmd = cmd.subcommand(<KeyRevokeArgs as clap::Args>::augment_args(
            clap::Command::new("revoke")
                .about("Revoke a signing key, emitting or updating a signed revocation manifest"),
        ));
        cmd = cmd.subcommand(<AttestOidcArgs as clap::Args>::augment_args(clap::Command::new("attest-oidc").about("Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp")));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "rotate" | "revoke" | "attest-oidc")
    }
}

impl clap::FromArgMatches for KeyCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(crate::args_helper::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "rotate" => Ok(Self::Rotate(
                <KeyRotateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "revoke" => Ok(Self::Revoke(
                <KeyRevokeArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "attest-oidc" => Ok(Self::AttestOidc(
                <AttestOidcArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(crate::args_helper::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyRevokeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::path("out")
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
            crate::args_helper::string("reason")
                .long("reason")
                .value_name("REASON")
                .default_value("key_compromise")
                .help("Human-readable revocation reason"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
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
            out: crate::args_helper::take_req(matches, "out")?,
            target_key: crate::args_helper::take_opt(matches, "target_key")?,
            replacement_key: crate::args_helper::take_opt(matches, "replacement_key")?,
            reason: crate::args_helper::take_req(matches, "reason")?,
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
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
            crate::args_helper::path("new_key_out")
                .long("new-key-out")
                .required(true)
                .value_name("PATH")
                .help("Path to write the newly generated replacement key (must not exist)"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("manifest_out")
                .long("manifest-out")
                .required(true)
                .value_name("PATH")
                .help("Path to write or update the signed rotation/revocation manifest"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("reason")
                .long("reason")
                .value_name("REASON")
                .default_value("superseded")
                .help("Human-readable rotation reason"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Existing key file to rotate instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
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
            new_key_out: crate::args_helper::take_req(matches, "new_key_out")?,
            manifest_out: crate::args_helper::take_req(matches, "manifest_out")?,
            reason: crate::args_helper::take_req(matches, "reason")?,
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for AttestOidcArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::path("out")
                .long("out")
                .required(true)
                .value_name("PATH")
                .help("Path to write the signed OIDC attestation JSON file"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("timestamp_token")
                .long("timestamp-token")
                .value_name("PATH")
                .conflicts_with("tsa_url")
                .help("Optional path to a DER-encoded RFC 3161 timestamp response/token to bind"),
        );
        cmd = cmd.arg(crate::args_helper::string("tsa_url").long("tsa-url").value_name("URL").conflicts_with("timestamp_token").help("Fetch an RFC 3161 timestamp token over HTTPS from this TSA URL (or set PQVCS_TSA_URL)"));
        cmd = cmd.arg(crate::args_helper::path("tsa_cert").long("tsa-cert").value_name("PATH").help("Optional trusted RFC 3161 TSA certificate (PEM or DER) to verify the fetched/bound timestamp (or set PQVCS_TSA_CERT_FILE)"));
        cmd = cmd.arg(crate::args_helper::flag("interactive").long("interactive").help("Run an interactive browser OIDC Authorization Code + PKCE (S256) login instead of reading PQVCS_OIDC_TOKEN"));
        cmd = cmd.arg(
            crate::args_helper::string("oidc_issuer")
                .long("oidc-issuer")
                .value_name("URL")
                .help("OIDC issuer URL for interactive PKCE login (or set PQVCS_OIDC_ISSUER)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("oidc_client_id")
                .long("oidc-client-id")
                .value_name("ID")
                .help("OIDC client ID for interactive PKCE login (or set PQVCS_OIDC_CLIENT_ID)"),
        );
        cmd = cmd.arg(crate::args_helper::u16_arg("oidc_redirect_port").long("oidc-redirect-port").value_name("PORT").default_value("0").help("Localhost callback port for interactive PKCE login (0 selects an ephemeral port)"));
        cmd = cmd.arg(
            crate::args_helper::flag("no_browser")
                .long("no-browser")
                .help(
                "Print the interactive OIDC login URL instead of automatically launching a browser",
            ),
        );
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the ephemeral key in this file instead of PQVCS_SIGNING_KEY"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Optional PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`, or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the ephemeral key must have"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AttestOidcArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            out: crate::args_helper::take_req(matches, "out")?,
            timestamp_token: crate::args_helper::take_opt(matches, "timestamp_token")?,
            tsa_url: crate::args_helper::take_opt(matches, "tsa_url")?,
            tsa_cert: crate::args_helper::take_opt(matches, "tsa_cert")?,
            interactive: crate::args_helper::take_flag(matches, "interactive"),
            oidc_issuer: crate::args_helper::take_opt(matches, "oidc_issuer")?,
            oidc_client_id: crate::args_helper::take_opt(matches, "oidc_client_id")?,
            oidc_redirect_port: crate::args_helper::take_req(matches, "oidc_redirect_port")?,
            no_browser: crate::args_helper::take_flag(matches, "no_browser"),
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
