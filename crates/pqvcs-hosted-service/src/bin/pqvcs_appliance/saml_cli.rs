//! `pqvcs-appliance saml-configure` subcommand implementation.

use std::path::PathBuf;

use pqvcs_hosted_service::appliance::{
    configure_saml, parse_idp_cert_bytes, remote_configure_saml, OidcGroupBinding, SamlConfig,
};

use super::{current_unix_ms, next_arg, parse_group_binding_spec, RemoteFlags};

pub(super) fn run_saml_configure(args: &[String]) -> Result<(), String> {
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
                    "pqvcs-appliance saml-configure (--admin-endpoint <HTTPS_URL> [--credentials <FILE>] [--ca-cert <FILE>] | --appliance-dir <DIR>)\n\
                     --sp-entity-id <URI> --acs-url <HTTPS_URL> --idp-entity-id <URI> --idp-sso-url <HTTPS_URL>\n\
                     --idp-cert-file <PEM_OR_DER>... --group-binding <GROUP=GRANT1,GRANT2[:REPO1,REPO2]>...\n\
                     [--groups-attribute <ATTR>] [--email-attribute <ATTR>] [--cert-ttl-secs <SECS>]\n\
                     [--clock-skew-secs <SECS>] [--disallow-idp-initiated]"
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
            configure_saml(&dir, cfg, current_unix_ms())?;
            println!("Configured SAML 2.0 SP on {}", dir.display());
        }
        (None, None) => {
            return Err("either --admin-endpoint or --appliance-dir is required".to_owned());
        }
    }
    Ok(())
}
