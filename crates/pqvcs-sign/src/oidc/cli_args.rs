//! Manual `clap` trait implementations for `oidc`.

use super::{AttestOidcArgs, ProfileArg, SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP};

impl clap::Args for AttestOidcArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::path("out")
                .long("out")
                .required(true)
                .value_name("PATH")
                .help("Path to write the signed OIDC attestation JSON file"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("timestamp_token")
                .long("timestamp-token")
                .value_name("PATH")
                .conflicts_with("tsa_url")
                .help("Optional path to a DER-encoded RFC 3161 timestamp response/token to bind"),
        );
        cmd = cmd.arg(crate::cli::args_helper::string("tsa_url").long("tsa-url").value_name("URL").conflicts_with("timestamp_token").help("Fetch an RFC 3161 timestamp token over HTTPS from this TSA URL (or set PQVCS_TSA_URL)"));
        cmd = cmd.arg(crate::cli::args_helper::path("tsa_cert").long("tsa-cert").value_name("PATH").help("Optional trusted RFC 3161 TSA certificate (PEM or DER) to verify the fetched/bound timestamp (or set PQVCS_TSA_CERT_FILE)"));
        cmd = cmd.arg(crate::cli::args_helper::flag("interactive").long("interactive").help("Run an interactive browser OIDC Authorization Code + PKCE (S256) login instead of reading PQVCS_OIDC_TOKEN"));
        cmd = cmd.arg(
            crate::cli::args_helper::string("oidc_issuer")
                .long("oidc-issuer")
                .value_name("URL")
                .help("OIDC issuer URL for interactive PKCE login (or set PQVCS_OIDC_ISSUER)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("oidc_client_id")
                .long("oidc-client-id")
                .value_name("ID")
                .help("OIDC client ID for interactive PKCE login (or set PQVCS_OIDC_CLIENT_ID)"),
        );
        cmd = cmd.arg(crate::cli::args_helper::u16_arg("oidc_redirect_port").long("oidc-redirect-port").value_name("PORT").default_value("0").help("Localhost callback port for interactive PKCE login (0 selects an ephemeral port)"));
        cmd = cmd.arg(crate::cli::args_helper::flag("no_browser").long("no-browser").help("Print the interactive OIDC login URL instead of automatically launching a browser"));
        cmd = cmd.arg(
            crate::cli::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the ephemeral key in this file instead of PQVCS_SIGNING_KEY"),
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
        cmd = cmd.arg(crate::cli::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Optional PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`, or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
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
            out: crate::cli::args_helper::take_req(matches, "out")?,
            timestamp_token: crate::cli::args_helper::take_opt(matches, "timestamp_token")?,
            tsa_url: crate::cli::args_helper::take_opt(matches, "tsa_url")?,
            tsa_cert: crate::cli::args_helper::take_opt(matches, "tsa_cert")?,
            interactive: crate::cli::args_helper::take_flag(matches, "interactive"),
            oidc_issuer: crate::cli::args_helper::take_opt(matches, "oidc_issuer")?,
            oidc_client_id: crate::cli::args_helper::take_opt(matches, "oidc_client_id")?,
            oidc_redirect_port: crate::cli::args_helper::take_req(matches, "oidc_redirect_port")?,
            no_browser: crate::cli::args_helper::take_flag(matches, "no_browser"),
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
