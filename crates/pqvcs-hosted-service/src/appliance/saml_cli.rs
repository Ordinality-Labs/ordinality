//! `pqvcs-appliance saml-configure` subcommand implementation.

use std::path::PathBuf;

use super::saml::parse_idp_cert_bytes;
use crate::appliance::{
    configure_saml, remote_configure_saml, OidcGroupBinding, RemoteAdminClientConfig, SamlConfig,
};

/// Advances `idx` and returns the next CLI argument value, or an error if missing.
pub fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Parses a `--group-binding` specification of the form `GROUP=GRANT1,GRANT2[:REPO1,REPO2]`.
pub fn parse_group_binding_spec(spec: &str) -> Result<OidcGroupBinding, String> {
    let (group, rhs) = spec.split_once('=').ok_or_else(|| {
        format!("invalid --group-binding `{spec}`; expected GROUP=GRANT1,GRANT2[:REPO1,REPO2]")
    })?;
    let (grants_part, repos_part) = match rhs.split_once(':') {
        Some((g, r)) => (g, Some(r)),
        None => (rhs, None),
    };
    let grants: Vec<String> = grants_part
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let repository_ids: Vec<String> = repos_part
        .map(|r| {
            r.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(OidcGroupBinding {
        group: group.trim().to_owned(),
        grants,
        repository_ids,
    })
}

/// Shared CLI flags for targeting a remote appliance admin HTTPS endpoint.
#[derive(Default)]
pub struct RemoteFlags {
    admin_endpoint: Option<String>,
    credentials: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    admin_token: Option<String>,
    admin_token_env: Option<String>,
    server_name: Option<String>,
}

impl RemoteFlags {
    /// Returns the shared CLI usage fragment covering all remote-admin flags.
    pub const fn usage() -> &'static str {
        "--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] [--admin-token <TOKEN>] [--admin-token-env <ENV>] [--server-name <HOST>]"
    }

    /// Attempts to parse a remote-admin flag at `args[*i]`, advancing `*i` when matched.
    pub fn try_parse(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
        match args[*i].as_str() {
            "--admin-endpoint" => {
                self.admin_endpoint = Some(next_arg(args, i, "--admin-endpoint")?);
                Ok(true)
            }
            "--credentials" => {
                self.credentials = Some(PathBuf::from(next_arg(args, i, "--credentials")?));
                Ok(true)
            }
            "--ca-cert" => {
                self.ca_cert = Some(PathBuf::from(next_arg(args, i, "--ca-cert")?));
                Ok(true)
            }
            "--admin-token" => {
                self.admin_token = Some(next_arg(args, i, "--admin-token")?);
                Ok(true)
            }
            "--admin-token-env" => {
                self.admin_token_env = Some(next_arg(args, i, "--admin-token-env")?);
                Ok(true)
            }
            "--server-name" => {
                self.server_name = Some(next_arg(args, i, "--server-name")?);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Converts parsed remote flags into a [`RemoteAdminClientConfig`] if `--admin-endpoint` was set.
    pub fn into_client_config(self) -> Result<Option<RemoteAdminClientConfig>, String> {
        let Some(admin_endpoint) = self.admin_endpoint else {
            return Ok(None);
        };
        let admin_token = match (self.admin_token, self.admin_token_env) {
            (Some(_), Some(_)) => {
                return Err(
                    "specify either --admin-token or --admin-token-env, not both".to_owned(),
                );
            }
            (Some(tok), None) => Some(tok),
            (None, Some(env_name)) => Some(
                std::env::var(&env_name)
                    .map_err(|_| format!("environment variable `{env_name}` is not set"))?,
            ),
            (None, None) => std::env::var("PQVCS_ADMIN_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        };
        if self.credentials.is_none() && admin_token.is_none() {
            return Err(
                "remote admin calls require --credentials <FILE>, --admin-token, --admin-token-env, or PQVCS_ADMIN_TOKEN"
                    .to_owned(),
            );
        }
        Ok(Some(RemoteAdminClientConfig {
            admin_endpoint,
            ca_cert_file: self.ca_cert,
            operator_credentials_file: self.credentials,
            admin_token,
            server_name: self.server_name,
        }))
    }
}

/// Runs the `pqvcs-appliance saml-configure` CLI subcommand.
pub fn run_saml_configure_cli(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut remote = RemoteFlags::default();
    let mut sp_entity_id: Option<String> = None;
    let mut acs_url: Option<String> = None;
    let mut idp_entity_id: Option<String> = None;
    let mut idp_sso_url: Option<String> = None;
    let mut idp_cert_files: Vec<PathBuf> = Vec::new();
    let mut groups_attribute = "groups".to_owned();
    let mut email_attribute = "email".to_owned();
    let mut cert_ttl_secs: u64 = 3600;
    let mut clock_skew_secs: u64 = 60;
    let mut allow_idp_initiated = true;
    let mut group_bindings: Vec<OidcGroupBinding> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance saml-configure ({} | --appliance-dir <DIR>)\n\
                     --sp-entity-id <URI> --acs-url <HTTPS_URL> --idp-entity-id <URI> --idp-sso-url <HTTPS_URL>\n\
                     --idp-cert-file <PEM_OR_DER>... --group-binding <GROUP=GRANT1,GRANT2[:REPO1,REPO2]>...\n\
                     [--groups-attribute <ATTR>] [--email-attribute <ATTR>] [--cert-ttl-secs <SECS>]\n\
                     [--clock-skew-secs <SECS>] [--disallow-idp-initiated]",
                    RemoteFlags::usage()
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?));
            }
            "--sp-entity-id" => sp_entity_id = Some(next_arg(args, &mut i, "--sp-entity-id")?),
            "--acs-url" => acs_url = Some(next_arg(args, &mut i, "--acs-url")?),
            "--idp-entity-id" => idp_entity_id = Some(next_arg(args, &mut i, "--idp-entity-id")?),
            "--idp-sso-url" => idp_sso_url = Some(next_arg(args, &mut i, "--idp-sso-url")?),
            "--idp-cert-file" => {
                idp_cert_files.push(PathBuf::from(next_arg(args, &mut i, "--idp-cert-file")?));
            }
            "--groups-attribute" => {
                groups_attribute = next_arg(args, &mut i, "--groups-attribute")?;
            }
            "--email-attribute" => {
                email_attribute = next_arg(args, &mut i, "--email-attribute")?;
            }
            "--cert-ttl-secs" => {
                let raw = next_arg(args, &mut i, "--cert-ttl-secs")?;
                cert_ttl_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --cert-ttl-secs `{raw}`"))?;
            }
            "--clock-skew-secs" => {
                let raw = next_arg(args, &mut i, "--clock-skew-secs")?;
                clock_skew_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --clock-skew-secs `{raw}`"))?;
            }
            "--disallow-idp-initiated" => allow_idp_initiated = false,
            "--group-binding" => {
                let raw = next_arg(args, &mut i, "--group-binding")?;
                group_bindings.push(parse_group_binding_spec(&raw)?);
            }
            other => {
                if !remote.try_parse(args, &mut i)? {
                    return Err(format!("unknown saml-configure flag `{other}`"));
                }
            }
        }
        i += 1;
    }

    if idp_cert_files.is_empty() {
        return Err("at least one --idp-cert-file is required".to_owned());
    }
    let mut idp_signing_certs_der = Vec::with_capacity(idp_cert_files.len());
    for cert_path in &idp_cert_files {
        let bytes = std::fs::read(cert_path)
            .map_err(|err| format!("read IdP cert file {}: {err}", cert_path.display()))?;
        let der = parse_idp_cert_bytes(&bytes)
            .map_err(|err| format!("parse IdP cert file {}: {err}", cert_path.display()))?;
        idp_signing_certs_der.push(der);
    }

    let cfg = SamlConfig {
        sp_entity_id: sp_entity_id.ok_or("--sp-entity-id is required")?,
        acs_url: acs_url.ok_or("--acs-url is required")?,
        idp_entity_id: idp_entity_id.ok_or("--idp-entity-id is required")?,
        idp_sso_url: idp_sso_url.ok_or("--idp-sso-url is required")?,
        idp_signing_certs_der,
        groups_attribute,
        email_attribute,
        cert_ttl_secs,
        clock_skew_secs,
        allow_idp_initiated,
        group_bindings,
    };
    cfg.validate()?;

    match (remote.into_client_config()?, appliance_dir) {
        (Some(_), Some(_)) => {
            return Err("specify either --admin-endpoint or --appliance-dir, not both".to_owned());
        }
        (Some(remote_cfg), None) => {
            remote_configure_saml(&remote_cfg, &cfg)?;
            println!("Configured SAML 2.0 SP on {}", remote_cfg.admin_endpoint);
        }
        (None, Some(dir)) => {
            configure_saml(&dir, cfg, crate::license::current_time_ms())?;
            println!("Configured SAML 2.0 SP on {}", dir.display());
        }
        (None, None) => {
            return Err("either --admin-endpoint or --appliance-dir is required".to_owned());
        }
    }
    Ok(())
}
