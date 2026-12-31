//! Manual `clap` trait implementations for `hosted_online`.

use super::{LoginArgs, PolicyPullArgs, ProofPushArgs, SyncStatusArgs, DEFAULT_TIMEOUT_MS};

impl clap::Args for LoginArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("endpoint").long("endpoint").value_name("ENDPOINT").help("HTTPS URL of the appliance OIDC token exchange endpoint (e.g. `https://appliance.example:8448/v1/oidc/exchange`). When omitted, derived from the pinned appliance endpoint on port 8448"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("id_token").long("id-token").value_name("ID_TOKEN").conflicts_with("id_token_env").help("OIDC ID token (JWT) to exchange directly for short-lived per-user mTLS credentials"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("id_token_env").long("id-token-env").value_name("ID_TOKEN_ENV").conflicts_with("id_token").help("Environment variable containing an OIDC ID token (defaults to `ORD_OIDC_ID_TOKEN` when neither `--id-token` nor `--device-authorization-endpoint` is given)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("device_authorization_endpoint").long("device-authorization-endpoint").value_name("DEVICE_AUTHORIZATION_ENDPOINT").requires_all(["token_endpoint", "client_id"]).help("OIDC RFC 8628 device authorization endpoint URL for interactive corporate SSO login"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("token_endpoint")
                .long("token-endpoint")
                .value_name("TOKEN_ENDPOINT")
                .help("OIDC token endpoint URL paired with `--device-authorization-endpoint`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("client_id")
                .long("client-id")
                .value_name("CLIENT_ID")
                .help("OIDC client identifier paired with `--device-authorization-endpoint`"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("idp_ca").long("idp-ca").value_name("IDP_CA").help("Optional DER root CA certificate path for verifying the OIDC provider HTTPS endpoint"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("ca").long("ca").value_name("CA").help("Optional DER root CA certificate path for verifying the appliance HTTPS endpoint (defaults to the CA pinned in `.ord/hosted-transport`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("server_name").long("server-name").value_name("SERVER_NAME").help("Optional TLS SNI hostname override when connecting to the appliance by IP address"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("output").short('o').long("output").value_name("PATH").help("Optional output path for the issued per-user mTLS credentials file (defaults to `.ord/hosted-credentials.conf` with mode 0600)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("timeout_ms")
                .long("timeout-ms")
                .value_name("TIMEOUT_MS")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_TIMEOUT_MS).to_string())
                        .as_str()
                })
                .help("Network timeout in milliseconds"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for LoginArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            endpoint: pqvcs_cli_runtime::cli_args::take_opt(matches, "endpoint")?,
            id_token: pqvcs_cli_runtime::cli_args::take_opt(matches, "id_token")?,
            id_token_env: pqvcs_cli_runtime::cli_args::take_opt(matches, "id_token_env")?,
            device_authorization_endpoint: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "device_authorization_endpoint",
            )?,
            token_endpoint: pqvcs_cli_runtime::cli_args::take_opt(matches, "token_endpoint")?,
            client_id: pqvcs_cli_runtime::cli_args::take_opt(matches, "client_id")?,
            idp_ca: pqvcs_cli_runtime::cli_args::take_opt(matches, "idp_ca")?,
            ca: pqvcs_cli_runtime::cli_args::take_opt(matches, "ca")?,
            server_name: pqvcs_cli_runtime::cli_args::take_opt(matches, "server_name")?,
            output: pqvcs_cli_runtime::cli_args::take_opt(matches, "output")?,
            timeout_ms: pqvcs_cli_runtime::cli_args::take_req(matches, "timeout_ms")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PolicyPullArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("credentials")
                .long("credentials")
                .value_name("CREDENTIALS")
                .help("Path to a `pqvcs/hosted-client-credentials/v1` mTLS credentials file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("timeout_ms")
                .long("timeout-ms")
                .value_name("TIMEOUT_MS")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_TIMEOUT_MS).to_string())
                        .as_str()
                })
                .help("Network timeout in milliseconds"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Verify the pulled policy release without staging or activating it locally"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PolicyPullArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            credentials: pqvcs_cli_runtime::cli_args::take_opt(matches, "credentials")?,
            timeout_ms: pqvcs_cli_runtime::cli_args::take_req(matches, "timeout_ms")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ProofPushArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("proof")
                .required(true)
                .value_name("PROOF")
                .help("Path to the `.ocp` change proof bundle to push for evidence retention"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("credentials")
                .long("credentials")
                .value_name("CREDENTIALS")
                .help("Path to a `pqvcs/hosted-client-credentials/v1` mTLS credentials file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("timeout_ms")
                .long("timeout-ms")
                .value_name("TIMEOUT_MS")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_TIMEOUT_MS).to_string())
                        .as_str()
                })
                .help("Network timeout in milliseconds"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ProofPushArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            proof: pqvcs_cli_runtime::cli_args::take_req(matches, "proof")?,
            credentials: pqvcs_cli_runtime::cli_args::take_opt(matches, "credentials")?,
            timeout_ms: pqvcs_cli_runtime::cli_args::take_req(matches, "timeout_ms")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for SyncStatusArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("credentials")
                .long("credentials")
                .value_name("CREDENTIALS")
                .help("Path to a `pqvcs/hosted-client-credentials/v1` mTLS credentials file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("timeout_ms")
                .long("timeout-ms")
                .value_name("TIMEOUT_MS")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_TIMEOUT_MS).to_string())
                        .as_str()
                })
                .help("Network timeout in milliseconds"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SyncStatusArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            credentials: pqvcs_cli_runtime::cli_args::take_opt(matches, "credentials")?,
            timeout_ms: pqvcs_cli_runtime::cli_args::take_req(matches, "timeout_ms")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
