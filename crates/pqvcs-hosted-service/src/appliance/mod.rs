//! Self-hosted single-tenant appliance bootstrap, policy publication, witness
//! recording, and offline-verifiable evidence export workflows.

mod admin_api;
mod admin_audit;
#[cfg(test)]
mod admin_audit_tests;
mod admin_client;
#[cfg(test)]
mod admin_client_tests;
mod admin_pool;
mod bootstrap;
mod diagnostics;
mod diagnostics_cli;
#[cfg(test)]
mod diagnostics_tests;
mod http_keepalive;
mod http_safety;
mod iam;
mod iam_cache;
mod iam_helpers;
mod iam_license;
#[cfg(test)]
mod iam_license_tests;
#[cfg(test)]
mod iam_offlock_tests;
mod iam_types;
mod jwks_cache;
mod license_install;
mod license_install_cli;
mod license_status_api;
mod observability;
mod oidc;
mod oidc_server;
#[cfg(test)]
mod oidc_server_tests;
mod ops;
#[cfg(test)]
mod private_fs_tests;
mod saml;
mod saml_cli;
#[cfg(test)]
mod saml_cli_tests;
mod saml_request_id;
#[cfg(test)]
mod saml_tests;
mod saml_xml;
mod scim_api;
#[cfg(test)]
mod scim_api_tests;
mod scim_discovery;
mod scim_groups;
#[cfg(test)]
mod scim_groups_tests;
mod siem_forwarder;
mod siem_transport;

pub use admin_api::AdminAuthConfig;
pub use admin_client::{
    remote_configure_oidc, remote_configure_saml, remote_export_audit, remote_install_license,
    remote_register_repository, remote_revoke_user, RemoteAdminClientConfig,
};
pub use bootstrap::bootstrap_appliance;
pub use diagnostics_cli::{run_bugreport_cli, run_doctor_cli};
pub use iam::{
    configure_oidc, configure_saml, exchange_oidc_token, export_audit_jsonl, load_iam_state,
    register_repository, revoke_user_credential, RegisterRepoOptions,
};
pub(crate) use iam_license::count_active_oidc_seats;
#[doc(hidden)]
pub use jwks_cache::{tls_root_store_load_count, tls_root_store_load_count_for_path};
pub use jwks_cache::{with_allowed_private_jwks_hosts, DEFAULT_JWKS_REFRESH_SECS};
pub use license_install::install_appliance_license_with_roots;
pub use license_install_cli::run_license_install_cli;
pub use oidc::{
    generate_es256_signing_key, resolve_grants_for_groups, sign_es256_jwt, verify_oidc_jwt, JwkKey,
    OidcConfig, OidcGroupBinding,
};
pub use oidc_server::OidcExchangeServer;
pub use ops::{export_evidence, publish_policy, record_witness};
pub use saml::{sign_saml_response_ecdsa_p256, SamlConfig};
pub use saml_cli::run_saml_configure_cli;
#[doc(hidden)]
pub use saml_cli::{next_arg, parse_group_binding_spec, RemoteFlags};
pub use siem_forwarder::{SiemPayloadFormat, SiemPushConfig, SiemPushForwarder};

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use pqvcs_hosted_net::tls::cert_digest;
use pqvcs_kernel::crypto::{KeyPair, Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_hosted_ops::hosted_terms::G1Signature;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};

use crate::admission::g1_signature_message;
use crate::daemon_config::DAEMON_CONFIG_SCHEMA;
use crate::license::DeploymentMode;

pub(super) const DEFAULT_TRUSTED_TIME_LO_MS: u64 = 1_750_000_000_000;
pub(super) const DEFAULT_TRUSTED_TIME_HI_MS: u64 = 1_750_000_005_000;
pub(super) const DEFAULT_TERMS_START_MS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_TERMS_END_MS: u64 = 2_200_000_000_000;
pub(super) const DEFAULT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub(super) const DEFAULT_CANCEL_EXPORT_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub(super) const DEFAULT_PURGE_LAG_MS: u64 = 60 * 60 * 1000;
pub(super) const DEFAULT_BACKUP_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;
pub(super) const DEFAULT_NOTIFY_MS: u64 = 4 * 60 * 60 * 1000;
pub(super) const DEFAULT_ESCALATE_MS: u64 = 24 * 60 * 60 * 1000;

/// Options for [`bootstrap_appliance`].
#[derive(Debug, Clone)]
pub struct BootstrapOptions {
    /// Directory where all appliance configuration, TLS material, keys, and bundles are written.
    pub output_dir: PathBuf,
    /// Optional PostgreSQL connection URL. When present and `!skip_db`, installs the hosted schema.
    pub postgres_url: Option<String>,
    /// Skip PostgreSQL schema installation (useful when generating config offline before DB start).
    pub skip_db: bool,
    /// Environment variable name read by `pqvcs-m8-production-service` for the PostgreSQL URL.
    pub postgres_connection_env: String,
    /// Socket address bound by `pqvcs-m8-production-service`.
    pub service_bind: SocketAddr,
    /// Host:port endpoint embedded in the signed enrollment bundle for `ord` clients.
    pub service_endpoint: String,
    /// DNS/TLS identity of `pqvcs-m8-production-service`.
    pub service_identity: String,
    /// Socket address bound by `witness_operator` instance 1.
    pub witness1_bind: SocketAddr,
    /// Socket address bound by `witness_operator` instance 2.
    pub witness2_bind: SocketAddr,
    /// Socket address bound by `backup_custody`.
    pub backup_bind: SocketAddr,
    /// Socket address bound by `telemetry_server`.
    pub telemetry_bind: SocketAddr,
    /// Optional 16-byte team ID (random if `None`).
    pub team_id: Option<[u8; 16]>,
    /// Optional 16-byte repository ID (random if `None`).
    pub repository_id: Option<[u8; 16]>,
    /// Optional 16-byte authority journal ID (random if `None`).
    pub authority_journal_id: Option<[u8; 16]>,
    /// Optional 16-byte target log ID (random if `None`).
    pub target_log_id: Option<[u8; 16]>,
    /// Target ref (default `refs/heads/main`).
    pub target: String,
    /// Client peer TLS/framed identity.
    pub client_identity: String,
    /// Operator peer TLS/framed identity.
    pub operator_identity: String,
    /// Repository format version (default `1`).
    pub repository_format: u64,
    /// Repository object hash algorithm name (default `"sha384"`).
    pub repository_hash_algorithm: String,
    /// Repository signature profile identifier (default `"default"`).
    pub repository_signature_profile: String,
    /// Optional pre-issued offline ML-DSA-87 signed license file to copy into the appliance state.
    pub license_file: Option<PathBuf>,
    /// Optional pinned ML-DSA-87 license issuer public key file corresponding to `license_file`.
    pub license_issuer_public_key: Option<PathBuf>,
    /// Explicit non-production evaluation mode allowing bootstrap to self-mint a
    /// local 30-day pilot license when `license_file` is omitted.
    pub local_evaluation_pilot: bool,
    /// Optional explicit deployment mode override (`self-hosted-single-tenant`
    /// or `self-hosted-local-evaluation`). Combining `self-hosted-single-tenant`
    /// with `local_evaluation_pilot` is rejected fail-closed.
    pub deployment_mode: Option<DeploymentMode>,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("./appliance-state"),
            postgres_url: None,
            skip_db: false,
            postgres_connection_env: "PQVCS_POSTGRES_URL".to_owned(),
            service_bind: SocketAddr::from(([0, 0, 0, 0], 8443)),
            service_endpoint: "127.0.0.1:8443".to_owned(),
            service_identity: "appliance.ordinality.local".to_owned(),
            witness1_bind: SocketAddr::from(([0, 0, 0, 0], 8444)),
            witness2_bind: SocketAddr::from(([0, 0, 0, 0], 8445)),
            backup_bind: SocketAddr::from(([0, 0, 0, 0], 8446)),
            telemetry_bind: SocketAddr::from(([0, 0, 0, 0], 8447)),
            team_id: None,
            repository_id: None,
            authority_journal_id: None,
            target_log_id: None,
            target: "refs/heads/main".to_owned(),
            client_identity: "cli-client.ordinality.local".to_owned(),
            operator_identity: "appliance-operator.ordinality.local".to_owned(),
            repository_format: 1,
            repository_hash_algorithm: "sha384".to_owned(),
            repository_signature_profile: "pqvcs-profile-default-v1".to_owned(),
            license_file: None,
            license_issuer_public_key: None,
            local_evaluation_pilot: false,
            deployment_mode: None,
        }
    }
}

/// Artifacts produced by [`bootstrap_appliance`].
#[derive(Debug, Clone)]
pub struct BootstrapOutput {
    /// Root output directory.
    pub output_dir: PathBuf,
    /// Resolved deployment mode written into `service-config.json` and daemon configs.
    pub deployment_mode: DeploymentMode,
    /// Path to `service-config.json`.
    pub service_config: PathBuf,
    /// Path to `daemons/witness-1.conf`.
    pub witness1_config: PathBuf,
    /// Path to `daemons/witness-2.conf`.
    pub witness2_config: PathBuf,
    /// Path to `daemons/backup.conf`.
    pub backup_config: PathBuf,
    /// Path to `daemons/telemetry.conf`.
    pub telemetry_config: PathBuf,
    /// Path to the signed enrollment bundle (`enrollment-bundle.txt`).
    pub enrollment_bundle: PathBuf,
    /// Path to the trusted publisher public key (`keys/publisher.pub`).
    pub publisher_public_key: PathBuf,
    /// Path to the publisher secret key (`keys/publisher.key`).
    pub publisher_secret_key: PathBuf,
    /// Path to the offline ML-DSA-87 signed appliance license (`license.txt`).
    pub license_file: PathBuf,
    /// Path to the pinned ML-DSA-87 license issuer public key (`keys/license-issuer.pub`).
    pub license_issuer_public_key: PathBuf,
    /// Path to client mTLS credentials (`client-credentials.conf`).
    pub client_credentials: PathBuf,
    /// Path to operator mTLS credentials (`operator-credentials.conf`).
    pub operator_credentials: PathBuf,
    /// Path to the root CA certificate DER (`tls/ca.der`).
    pub ca_cert_der: PathBuf,
    /// Path to the appliance IAM state file (`iam-state.json`).
    pub iam_state_path: PathBuf,
    /// Path to the SIEM JSONL audit log (`data/audit/events.jsonl`).
    pub audit_jsonl_path: PathBuf,
    /// Hex-encoded 48-byte enrollment preview digest required for `--approve-digest`.
    pub preview_digest_hex: String,
    /// Provisioned hosted scope.
    pub scope: CoreScope,
    /// Service leaf certificate SHA-384 digest.
    pub service_leaf_digest: [u8; 48],
    /// Witness-1 leaf certificate SHA-384 digest.
    pub witness1_leaf_digest: [u8; 48],
    /// Witness-2 leaf certificate SHA-384 digest.
    pub witness2_leaf_digest: [u8; 48],
    /// Witness-1 operator 16-byte ID.
    pub witness1_operator_id: [u8; 16],
    /// Witness-2 operator 16-byte ID.
    pub witness2_operator_id: [u8; 16],
    /// Witness epoch 0 roster digest.
    pub witness_roster_digest: [u8; 48],
}

pub(super) struct AwsLcKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl AwsLcKey {
    pub(super) fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(alg, &rng)
            .map_err(|_| "failed to generate ECDSA P-256 keypair".to_owned())?;
        let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8_doc.as_ref())
            .map_err(|_| "failed to parse generated ECDSA P-256 keypair".to_owned())?;
        let public_key = key_pair.public_key().as_ref().to_vec();
        Ok(Self {
            key_pair,
            public_key,
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        })
    }

    pub(super) fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8)
            .map_err(|_| "failed to parse ECDSA P-256 PKCS#8 private key".to_owned())?;
        let public_key = key_pair.public_key().as_ref().to_vec();
        Ok(Self {
            key_pair,
            public_key,
            pkcs8: pkcs8.to_vec(),
        })
    }
}

impl PublicKeyData for AwsLcKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for AwsLcKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let rng = SystemRandom::new();
        self.key_pair
            .sign(&rng, msg)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
}

pub(super) struct ApplianceCa {
    ca_der: Vec<u8>,
    ca_key: AwsLcKey,
    ca_params: CertificateParams,
}

type MintedLeaf = (Vec<u8>, Vec<u8>, [u8; 48]);

impl ApplianceCa {
    pub(super) fn ca_params(cn: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serial_number = Some(SerialNumber::from_slice(&[1]));
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2039, 12, 31);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
    }

    pub(super) fn generate(cn: &str) -> Result<Self, String> {
        let ca_key = AwsLcKey::generate()?;
        let params = Self::ca_params(cn);
        let cert = params
            .self_signed(&ca_key)
            .map_err(|err| format!("failed to self-sign appliance CA: {err}"))?;
        Ok(Self {
            ca_der: cert.der().to_vec(),
            ca_key,
            ca_params: params,
        })
    }

    pub(super) fn from_pkcs8_and_der(
        cn: &str,
        ca_der: Vec<u8>,
        ca_key_pkcs8: &[u8],
    ) -> Result<Self, String> {
        let ca_key = AwsLcKey::from_pkcs8(ca_key_pkcs8)?;
        let ca_params = Self::ca_params(cn);
        Ok(Self {
            ca_der,
            ca_key,
            ca_params,
        })
    }

    pub(super) fn ca_key_pkcs8(&self) -> &[u8] {
        &self.ca_key.pkcs8
    }

    pub(super) fn mint_leaf(
        &self,
        identity: &str,
        extra_sans: &[&str],
        serial: u8,
        eku: ExtendedKeyUsagePurpose,
    ) -> Result<MintedLeaf, String> {
        let key = AwsLcKey::generate()?;
        let mut sans = vec![identity.to_owned()];
        for extra in extra_sans {
            if !sans.iter().any(|existing| existing == extra) {
                sans.push((*extra).to_owned());
            }
        }
        let mut params = CertificateParams::new(sans)
            .map_err(|err| format!("failed to build leaf cert params for {identity}: {err}"))?;
        params.distinguished_name.push(DnType::CommonName, identity);
        params.serial_number = Some(SerialNumber::from_slice(&[serial]));
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2039, 12, 31);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = params
            .signed_by(&key, &issuer)
            .map_err(|err| format!("failed to sign leaf cert for {identity}: {err}"))?;
        let der = cert.der().to_vec();
        let digest = cert_digest(&der);
        Ok((der, key.pkcs8, digest))
    }

    pub(super) fn mint_short_lived_client_leaf_with_key(
        &self,
        identity: &str,
        serial: u64,
        not_before_secs: u64,
        not_after_secs: u64,
        key: AwsLcKey,
    ) -> Result<MintedLeaf, String> {
        if not_after_secs <= not_before_secs {
            return Err("short-lived leaf not_after must be after not_before".to_owned());
        }
        let mut params = CertificateParams::new(vec![identity.to_owned()])
            .map_err(|err| format!("failed to build client cert params for {identity}: {err}"))?;
        params.distinguished_name.push(DnType::CommonName, identity);
        let serial_bytes = serial.to_be_bytes();
        params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));
        params.not_before =
            (std::time::UNIX_EPOCH + std::time::Duration::from_secs(not_before_secs)).into();
        params.not_after =
            (std::time::UNIX_EPOCH + std::time::Duration::from_secs(not_after_secs)).into();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = params.signed_by(&key, &issuer).map_err(|err| {
            format!("failed to sign short-lived client cert for {identity}: {err}")
        })?;
        let der = cert.der().to_vec();
        let digest = cert_digest(&der);
        Ok((der, key.pkcs8, digest))
    }
}

pub(super) fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| "system CSPRNG failure".to_owned())?;
    if out.iter().all(|b| *b == 0) {
        out[0] = 1;
    }
    Ok(out)
}

pub(super) fn create_dir(path: &Path, private: bool) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|err| format!("mkdir {}: {err}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        let metadata =
            fs::metadata(path).map_err(|err| format!("stat {}: {err}", path.display()))?;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|err| format!("chmod {}: {err}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

pub(super) fn write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    if private {
        return write_file_atomic(path, bytes, true);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir(parent, false)?;
    }
    fs::write(path, bytes).map_err(|err| format!("write {}: {err}", path.display()))?;
    Ok(())
}

/// Atomically writes `bytes` to `path` via a unique sibling temp file,
/// durability sync, and crash-safe rename so concurrent readers never observe
/// partial contents.
pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        create_dir(parent, private)?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let prefix = format!(".{file_name}.tmp");
    pqvcs_kernel::atomic_rename::atomic_publish_file(
        path,
        bytes,
        pqvcs_kernel::atomic_rename::AtomicPublishOptions::default()
            .with_temp_prefix(&prefix)
            .with_private_mode(private)
            .with_sync_parent_dir(false),
    )
    .map_err(|err| format!("atomic write {}: {}", path.display(), err.source))
}

pub(super) fn write_pq_keypair(
    pub_path: &Path,
    sec_path: &Path,
    profile: Profile,
) -> Result<(KeyPair, PublicKey), String> {
    let (pair, secret) =
        KeyPair::generate_exportable(profile).map_err(|err| format!("PQ keygen failed: {err}"))?;
    let pk = pair.public().clone();
    let pub_file = PublicKeyFile { key: pk.clone() };
    let pub_bytes = pub_file
        .encode()
        .map_err(|err| format!("encode public key failed: {err}"))?;
    write_file(pub_path, &pub_bytes, false)?;
    let sec_text = secret
        .to_text()
        .map_err(|err| format!("encode secret key failed: {err}"))?;
    write_file(sec_path, sec_text.as_str().as_bytes(), true)?;
    Ok((pair, pk))
}

pub(super) fn sign_g1(
    role: &str,
    identity: &str,
    pair: &KeyPair,
    terms_digest: [u8; 48],
) -> Result<G1Signature, String> {
    let key_id = *pair.key_id().as_bytes();
    let msg = g1_signature_message(role, &key_id, &terms_digest);
    let sig = pair
        .sign(&msg)
        .map_err(|err| format!("sign {role} approval: {err}"))?;
    Ok(G1Signature {
        signer_identity: identity.as_bytes().to_vec(),
        signer_key_id: key_id,
        signed_terms_digest: terms_digest,
        signature: sig.bytes().to_vec(),
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    })
}

pub(super) fn format_scope_colon(scope: &CoreScope) -> Result<String, String> {
    let target = String::from_utf8(scope.target.clone())
        .map_err(|_| "scope target is not valid UTF-8".to_owned())?;
    Ok(format!(
        "{}:{}:{}:{}:{}",
        hex::encode(scope.team_id),
        hex::encode(scope.repository.repository_id),
        hex::encode(scope.authority_journal_id),
        hex::encode(scope.target_log_id),
        target
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_daemon_common(
    daemon_kind: &str,
    deployment_mode: DeploymentMode,
    bind: SocketAddr,
    tls_identity: &str,
    logical_id: &str,
    admin: &str,
    access: &str,
    failure_domain: &str,
    key_custody: &str,
    storage_dir: &str,
    cert_rel: &str,
    key_rel: &str,
    leaf_digest: &[u8; 48],
    ca_rel: &str,
    operator_identity: &str,
    operator_secret_rel: &str,
    operator_leaf_digest: &[u8; 48],
    scope_colon: &str,
) -> String {
    let mode_str = deployment_mode.as_str();
    format!(
        "schema = {DAEMON_CONFIG_SCHEMA}\n\
daemon = {daemon_kind}\n\
deployment_mode = {mode_str}\n\
license.file = ../license.txt\n\
license.issuer_public_key_file = ../keys/license-issuer.pub\n\
bind = {bind}\n\
tls_identity = {tls_identity}\n\
logical_id = {logical_id}\n\
administration = {admin}\n\
access = {access}\n\
failure_domain = {failure_domain}\n\
key_custody = {key_custody}\n\
storage_dir = {storage_dir}\n\
tls.certificate_chain_der = {cert_rel}\n\
tls.private_key_pkcs8_der = {key_rel}\n\
tls.leaf_digest = {}\n\
tls.trust_root_der = {ca_rel}\n\
challenge_lifetime_ms = 30000\n\
peer.1.identity = {operator_identity}\n\
peer.1.role = operator\n\
peer.1.secret_file = {operator_secret_rel}\n\
peer.1.leaf_digest = {}\n\
peer.1.scope = {scope_colon}\n",
        hex::encode(leaf_digest),
        hex::encode(operator_leaf_digest),
    )
}
