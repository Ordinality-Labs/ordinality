use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use pqvcs_hosted_net::tls::{cert_digest, PeerPin, TlsIdentityMaterial, TlsTrust};
use pqvcs_hosted_net::{PeerCredential, PeerRole};

use super::{
    config_error, dns_identity, hex_array, identity_text, parse_daemon_deployment_mode,
    parse_peer_scope, read_limited, resolve, DaemonError, DaemonPeer, DaemonTls, TextConfig,
    MAX_SECRET_BYTES, MAX_TLS_FILE_BYTES,
};

fn parse_leaf_digests(
    values: &[&str],
    field: &'static str,
) -> Result<BTreeSet<[u8; 48]>, DaemonError> {
    let mut out = BTreeSet::new();
    for value in values {
        if !out.insert(hex_array::<48>(value, field)?) {
            return Err(config_error(field));
        }
    }
    if out.is_empty() {
        return Err(config_error(field));
    }
    Ok(out)
}

pub(super) fn load_tls(config: &TextConfig, root: &Path) -> Result<DaemonTls, DaemonError> {
    let deployment_mode = parse_daemon_deployment_mode(config)?;
    let self_hosted_appliance = deployment_mode.is_self_hosted();
    let bind = config
        .one("bind")?
        .parse::<SocketAddr>()
        .map_err(|_| config_error("bind"))?;
    if !self_hosted_appliance
        && !matches!(bind.ip(), IpAddr::V4(ip) if ip.is_loopback())
        && !matches!(bind.ip(), IpAddr::V6(ip) if ip.is_loopback())
    {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_EXTERNAL_ROUTE",
            "daemon bind is not loopback",
        ));
    }
    if bind.port() == 0 {
        return Err(config_error("bind"));
    }
    let tls_identity = dns_identity(config.one("tls_identity")?)?;

    let certificate_values = config.repeated("tls.certificate_chain_der");
    if certificate_values.is_empty() || certificate_values.len() > 8 {
        return Err(config_error("tls.certificate_chain_der"));
    }
    let mut chain = Vec::with_capacity(certificate_values.len());
    for value in certificate_values {
        chain.push(read_limited(
            &resolve(root, value)?,
            MAX_TLS_FILE_BYTES,
            false,
        )?);
    }
    if chain.is_empty() {
        return Err(config_error("tls.certificate_chain_der"));
    }
    let key_path = resolve(root, config.one("tls.private_key_pkcs8_der")?)?;
    let private_key = read_limited(&key_path, MAX_TLS_FILE_BYTES, true)?;
    let material = TlsIdentityMaterial::from_der(chain, private_key);
    if let Some(expected) = config.optional_one("tls.leaf_digest")? {
        let expected = hex_array::<48>(expected, "tls.leaf_digest")?;
        if cert_digest(&material.cert_chain_der[0]) != expected {
            return Err(config_error("tls.leaf_digest"));
        }
    }

    let root_values = config.repeated("tls.trust_root_der");
    if root_values.is_empty() || root_values.len() > 8 {
        return Err(config_error("tls.trust_root_der"));
    }
    let mut roots = Vec::with_capacity(root_values.len());
    for value in root_values {
        roots.push(read_limited(
            &resolve(root, value)?,
            MAX_TLS_FILE_BYTES,
            false,
        )?);
    }
    let mut revoked = BTreeSet::new();
    for value in config.repeated("tls.revoked_leaf_digest") {
        if !revoked.insert(hex_array::<48>(value, "tls.revoked_leaf_digest")?) {
            return Err(config_error("tls.revoked_leaf_digest"));
        }
    }

    let mut indices = BTreeSet::new();
    for key in config.keys() {
        let Some(rest) = key.strip_prefix("peer.") else {
            continue;
        };
        let Some((index, _field)) = rest.split_once('.') else {
            continue;
        };
        let index = index
            .parse::<u32>()
            .map_err(|_| config_error("peer index"))?;
        if index == 0 || index > 64 {
            return Err(config_error("peer index"));
        }
        indices.insert(index);
    }
    if indices.is_empty() {
        return Err(config_error("at least one peer is required"));
    }
    let mut peers = Vec::new();
    let mut pins = BTreeMap::new();
    let mut peer_identities = BTreeSet::new();
    for index in indices {
        let prefix = format!("peer.{index}.");
        let identity = identity_text(config.one(&format!("{prefix}identity"))?, "peer identity")?;
        if identity == tls_identity || !peer_identities.insert(identity.clone()) {
            return Err(config_error("peer identity"));
        }
        let role_text = config.one(&format!("{prefix}role"))?;
        let secret_path = resolve(root, config.one(&format!("{prefix}secret_file"))?)?;
        let secret = read_limited(&secret_path, MAX_SECRET_BYTES, true)?;
        if secret.len() < 32 {
            return Err(config_error("peer secret length"));
        }
        let mut credential = match role_text {
            "client" => PeerCredential::client(identity.clone(), secret),
            "operator" => PeerCredential::operator(identity.clone(), secret),
            _ => return Err(config_error("peer role")),
        };
        let scope_values = config.repeated(&format!("{prefix}scope"));
        if scope_values.len() > 64 {
            return Err(config_error("peer scope"));
        }
        let mut seen_scopes = BTreeSet::new();
        for scope_value in scope_values {
            let scope = parse_peer_scope(scope_value)?;
            if !seen_scopes.insert(scope.clone()) {
                return Err(config_error("peer scope"));
            }
            credential = credential.allow_scope(scope);
        }
        let leaf_values = config.repeated(&format!("{prefix}leaf_digest"));
        let leaf_digests = parse_leaf_digests(&leaf_values, "peer leaf digest")?;
        pins.insert(
            identity,
            PeerPin {
                role: credential.role,
                leaf_digests: leaf_digests.clone(),
            },
        );
        peers.push(DaemonPeer {
            credential,
            leaf_digests,
        });
    }

    let service_leaf = cert_digest(&material.cert_chain_der[0]);
    pins.insert(
        tls_identity.clone(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([service_leaf]),
        },
    );

    let challenge_ms = config
        .optional_one("challenge_lifetime_ms")?
        .unwrap_or("30000")
        .parse::<u64>()
        .map_err(|_| config_error("challenge_lifetime_ms"))?;
    if !(1..=60_000).contains(&challenge_ms) {
        return Err(config_error("challenge_lifetime_ms"));
    }

    Ok(DaemonTls {
        bind,
        tls_identity,
        material,
        trust: TlsTrust {
            root_certs_der: roots,
            pins,
            revoked_leaf_digests: revoked,
        },
        peers,
        challenge_lifetime: Duration::from_millis(challenge_ms),
    })
}
