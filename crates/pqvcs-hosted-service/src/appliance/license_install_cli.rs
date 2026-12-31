//! `pqvcs-appliance license-install` subcommand implementation.
//!
//! Supports both local atomic file replacement (`--appliance-dir <DIR>`) and
//! remote zero-downtime HTTPS installation (`--admin-endpoint <HTTPS_URL>`
//! via `PUT /v1/admin/license`), as well as `--promote-production` to convert
//! a `--local-evaluation-pilot` appliance to `self-hosted-single-tenant`.

use std::path::PathBuf;

use super::admin_client::remote_install_license;
use super::license_install::install_appliance_license;
use crate::appliance::RemoteAdminClientConfig;
use crate::license::current_time_ms;

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

#[derive(Default)]
struct RemoteFlags {
    admin_endpoint: Option<String>,
    credentials: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    admin_token: Option<String>,
    admin_token_env: Option<String>,
    server_name: Option<String>,
}

impl RemoteFlags {
    fn try_parse(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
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

    fn into_client_config(self) -> Result<Option<RemoteAdminClientConfig>, String> {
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

/// Runs the `pqvcs-appliance license-install` CLI subcommand.
pub fn run_license_install_cli(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut license_file: Option<PathBuf> = None;
    let mut promote_production = false;
    let mut json_output = false;
    let mut remote = RemoteFlags::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance license-install --license-file <FILE> \
                     (--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] \
                     [--admin-token-env <ENV>] [--server-name <HOST>] | --appliance-dir <DIR>) \
                     [--promote-production] [--json]"
                );
                return Ok(());
            }
            "--license-file" | "--license" => {
                license_file = Some(PathBuf::from(next_arg(args, &mut i, "--license-file")?));
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?));
            }
            "--promote-production" => promote_production = true,
            "--json" => json_output = true,
            other => {
                if !remote.try_parse(args, &mut i)? {
                    return Err(format!("unknown license-install flag `{other}`"));
                }
            }
        }
        i += 1;
    }

    let license_path = license_file.ok_or("--license-file is required")?;
    let license_text = std::fs::read_to_string(&license_path)
        .map_err(|err| format!("read license file {}: {err}", license_path.display()))?;

    match (remote.into_client_config()?, appliance_dir) {
        (Some(_), Some(_)) => {
            Err("specify either --admin-endpoint or --appliance-dir, not both".to_owned())
        }
        (Some(remote_cfg), None) => {
            let report = remote_install_license(&remote_cfg, &license_text, promote_production)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|err| format!("encode JSON: {err}"))?
                );
            } else {
                let tier = report
                    .get("tier")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let seats = report
                    .get("maxSeats")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let repos = report
                    .get("maxRepos")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let mode = report
                    .get("deploymentMode")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("self-hosted-single-tenant");
                println!(
                    "Installed offline ML-DSA-87 license on {} (tier={tier}, max_seats={seats}, max_repos={repos}, deployment_mode={mode})",
                    remote_cfg.admin_endpoint
                );
            }
            Ok(())
        }
        (None, Some(dir)) => {
            let installed = install_appliance_license(
                &dir,
                &license_text,
                promote_production,
                current_time_ms(),
            )
            .map_err(|err| err.to_string())?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&installed.report.to_json())
                        .map_err(|err| format!("encode JSON: {err}"))?
                );
            } else {
                println!("{}", installed.report.render_text());
                if installed.promoted_to_production {
                    println!(
                        "Promoted appliance in {} from self-hosted-local-evaluation to self-hosted-single-tenant.",
                        dir.display()
                    );
                }
            }
            Ok(())
        }
        (None, None) => Err("either --admin-endpoint or --appliance-dir is required".to_owned()),
    }
}
