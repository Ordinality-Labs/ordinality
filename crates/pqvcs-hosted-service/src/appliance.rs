//! Self-hosted single-tenant appliance bootstrap, policy publication, witness
//! recording, and offline-verifiable evidence export workflows.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use pqvcs_hosted_net::tls::{cert_digest, PeerPin, TlsClient, TlsIdentityMaterial, TlsTrust};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope as WireScope, HostedTransport,
    PeerCredential, PeerRole,
};
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_kernel::crypto::{KeyPair, Profile, PublicKey, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_foundation::rec_codec::{put_b, put_n};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_archive::decode_export_package;
use pqvcs_server_ops::hosted_terms::{
    ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
    TenantConsent,
};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_bundle::{EnrollmentBundlePayload, SignedEnrollmentBundle};
use pqvcs_wire::hosted_enrollment::{
    EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope as CoreScope, RetentionTerms,
    TransferChoices,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::json;

use crate::admission::{
    g1_signature_message, tenant_consent_message, PinnedApprovalKeys, SignedRevisionInputs,
};
use crate::daemon_backup::BACKUP_DAEMON_KIND;
use crate::daemon_config::DAEMON_CONFIG_SCHEMA;
use crate::daemon_telemetry::TELEMETRY_DAEMON_KIND;
use crate::daemon_witness::WITNESS_DAEMON_KIND;
use crate::decode_export_artifact;
use crate::operators::{OperatorNoteComponent, OperatorWitnessChallenge};

const DEFAULT_TRUSTED_TIME_LO_MS: u64 = 1_750_000_000_000;
const DEFAULT_TRUSTED_TIME_HI_MS: u64 = 1_750_000_005_000;
const DEFAULT_TERMS_START_MS: u64 = 1_700_000_000_000;
const DEFAULT_TERMS_END_MS: u64 = 2_200_000_000_000;
const DEFAULT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const DEFAULT_CANCEL_EXPORT_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_PURGE_LAG_MS: u64 = 60 * 60 * 1000;
const DEFAULT_BACKUP_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;
const DEFAULT_NOTIFY_MS: u64 = 4 * 60 * 60 * 1000;
const DEFAULT_ESCALATE_MS: u64 = 24 * 60 * 60 * 1000;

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
        }
    }
}

/// Artifacts produced by [`bootstrap_appliance`].
#[derive(Debug, Clone)]
pub struct BootstrapOutput {
    /// Root output directory.
    pub output_dir: PathBuf,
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
    /// Path to client mTLS credentials (`client-credentials.conf`).
    pub client_credentials: PathBuf,
    /// Path to operator mTLS credentials (`operator-credentials.conf`).
    pub operator_credentials: PathBuf,
    /// Path to the root CA certificate DER (`tls/ca.der`).
    pub ca_cert_der: PathBuf,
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

struct AwsLcKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl AwsLcKey {
    fn generate() -> Result<Self, String> {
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

struct ApplianceCa {
    ca_der: Vec<u8>,
    ca_key: AwsLcKey,
    ca_params: CertificateParams,
}

type MintedLeaf = (Vec<u8>, Vec<u8>, [u8; 48]);

impl ApplianceCa {
    fn generate(cn: &str) -> Result<Self, String> {
        let ca_key = AwsLcKey::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serial_number = Some(SerialNumber::from_slice(&[1]));
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2039, 12, 31);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params
            .self_signed(&ca_key)
            .map_err(|err| format!("failed to self-sign appliance CA: {err}"))?;
        Ok(Self {
            ca_der: cert.der().to_vec(),
            ca_key,
            ca_params: params,
        })
    }

    fn mint_leaf(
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
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| "system CSPRNG failure".to_owned())?;
    if out.iter().all(|b| *b == 0) {
        out[0] = 1;
    }
    Ok(out)
}

fn create_dir(path: &Path, private: bool) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|err| format!("mkdir {}: {err}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("chmod {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        create_dir(parent, false)?;
    }
    fs::write(path, bytes).map_err(|err| format!("write {}: {err}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn write_pq_keypair(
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

fn sign_g1(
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

fn format_scope_colon(scope: &CoreScope) -> Result<String, String> {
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
fn build_daemon_common(
    daemon_kind: &str,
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
    format!(
        "schema = {DAEMON_CONFIG_SCHEMA}\n\
daemon = {daemon_kind}\n\
deployment_mode = self-hosted-single-tenant\n\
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

/// Bootstraps a complete self-hosted single-tenant Ordinality appliance directory,
/// optionally initializing PostgreSQL schema.
pub fn bootstrap_appliance(opts: &BootstrapOptions) -> Result<BootstrapOutput, String> {
    let root = &opts.output_dir;
    create_dir(root, false)?;
    create_dir(&root.join("tls"), true)?;
    create_dir(&root.join("secrets"), true)?;
    create_dir(&root.join("admission"), false)?;
    create_dir(&root.join("keys"), true)?;
    create_dir(&root.join("daemons"), false)?;
    create_dir(&root.join("data").join("backup"), true)?;
    create_dir(&root.join("data").join("backup-daemon"), true)?;
    create_dir(&root.join("data").join("telemetry"), true)?;
    create_dir(&root.join("data").join("witness-1"), true)?;
    create_dir(&root.join("data").join("witness-2"), true)?;
    create_dir(&root.join("data").join("spool"), true)?;

    let team_id = match opts.team_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let repository_id = match opts.repository_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let authority_journal_id = match opts.authority_journal_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let target_log_id = match opts.target_log_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let tenant_id = team_id;
    let fixture_domain = random_bytes::<16>()?;
    let build_digest = sha384(b"pqvcs/self-hosted-appliance-build/v1\0");
    let witness_roster_digest = sha384(b"pqvcs/appliance-witness-roster-e0/v1\0");

    let repo_identity = HostedRepositoryIdentity::new(
        repository_id,
        opts.repository_format,
        opts.repository_hash_algorithm.as_bytes().to_vec(),
        opts.repository_signature_profile.as_bytes().to_vec(),
    )
    .map_err(|err| format!("invalid repository identity: {err}"))?;
    let core_scope = CoreScope::new(
        team_id,
        repo_identity.clone(),
        authority_journal_id,
        target_log_id,
        opts.target.as_bytes().to_vec(),
    )
    .map_err(|err| format!("invalid core scope: {err}"))?;

    // 1. Mint CA and mTLS certificates
    let ca = ApplianceCa::generate("ordinality-appliance-ca")?;
    let ca_der_path = root.join("tls").join("ca.der");
    write_file(&ca_der_path, &ca.ca_der, false)?;

    let (svc_cert, svc_key, svc_leaf) = ca.mint_leaf(
        &opts.service_identity,
        &["hosted-service", "localhost"],
        2,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("service.der"), &svc_cert, false)?;
    write_file(&root.join("tls").join("service.key.der"), &svc_key, true)?;

    let (w1_cert, w1_key, w1_leaf) = ca.mint_leaf(
        "witness-1.ordinality.local",
        &["witness-operator-1", "localhost"],
        3,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("witness-1.der"), &w1_cert, false)?;
    write_file(&root.join("tls").join("witness-1.key.der"), &w1_key, true)?;

    let (w2_cert, w2_key, w2_leaf) = ca.mint_leaf(
        "witness-2.ordinality.local",
        &["witness-operator-2", "localhost"],
        4,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("witness-2.der"), &w2_cert, false)?;
    write_file(&root.join("tls").join("witness-2.key.der"), &w2_key, true)?;

    let (bk_cert, bk_key, bk_leaf) = ca.mint_leaf(
        "backup.ordinality.local",
        &["backup-custody", "localhost"],
        5,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("backup.der"), &bk_cert, false)?;
    write_file(&root.join("tls").join("backup.key.der"), &bk_key, true)?;

    let (tel_cert, tel_key, tel_leaf) = ca.mint_leaf(
        "telemetry.ordinality.local",
        &["telemetry-server", "localhost"],
        6,
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    write_file(&root.join("tls").join("telemetry.der"), &tel_cert, false)?;
    write_file(&root.join("tls").join("telemetry.key.der"), &tel_key, true)?;

    let (cli_cert, cli_key, cli_leaf) = ca.mint_leaf(
        &opts.client_identity,
        &[],
        7,
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    write_file(&root.join("tls").join("client.der"), &cli_cert, false)?;
    write_file(&root.join("tls").join("client.key.der"), &cli_key, true)?;

    let (op_cert, op_key, op_leaf) = ca.mint_leaf(
        &opts.operator_identity,
        &[],
        8,
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    write_file(&root.join("tls").join("operator.der"), &op_cert, false)?;
    write_file(&root.join("tls").join("operator.key.der"), &op_key, true)?;

    // 2. Peer & backup custody secrets (32 bytes each, mode 0600)
    let client_secret = random_bytes::<32>()?;
    let operator_secret = random_bytes::<32>()?;
    let receipt_secret = random_bytes::<32>()?;
    let floor_secret = random_bytes::<32>()?;
    let recovery_key = random_bytes::<32>()?;
    write_file(
        &root.join("secrets").join("client.secret"),
        &client_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("operator.secret"),
        &operator_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("backup-receipt.secret"),
        &receipt_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("backup-floor.secret"),
        &floor_secret,
        true,
    )?;
    write_file(
        &root.join("secrets").join("backup-recovery.key"),
        &recovery_key,
        true,
    )?;

    // 3. PQ keys: publisher + admission approvers + witness operators
    let publisher_pub_path = root.join("keys").join("publisher.pub");
    let publisher_sec_path = root.join("keys").join("publisher.key");
    let (publisher_pair, publisher_pk) =
        write_pq_keypair(&publisher_pub_path, &publisher_sec_path, Profile::Strict)?;

    let (founder_pair, founder_pk) = write_pq_keypair(
        &root.join("admission").join("founder.pub"),
        &root.join("keys").join("founder.key"),
        Profile::Strict,
    )?;
    let (ops_pair, ops_pk) = write_pq_keypair(
        &root.join("admission").join("operations.pub"),
        &root.join("keys").join("operations.key"),
        Profile::Strict,
    )?;
    let (legal_pair, legal_pk) = write_pq_keypair(
        &root.join("admission").join("legal.pub"),
        &root.join("keys").join("legal.key"),
        Profile::Strict,
    )?;
    let (consent_pair, consent_pk) = write_pq_keypair(
        &root.join("admission").join("tenant-consent.pub"),
        &root.join("keys").join("tenant-consent.key"),
        Profile::Strict,
    )?;

    // 4. Signed admission terms & approval
    let allowed_classes: BTreeSet<EvidenceClass> = [
        EvidenceClass::EnrollmentMetadata,
        EvidenceClass::PolicyReleases,
        EvidenceClass::AcceptedProofBytes,
        EvidenceClass::AcwEvidence,
        EvidenceClass::WitnessEvidence,
        EvidenceClass::DependencyObjects,
        EvidenceClass::RefusalReports,
        EvidenceClass::GitMappingObservations,
        EvidenceClass::ReviewEvents,
    ]
    .into_iter()
    .collect();
    let terms = ExternalTermsV1 {
        tenant_id,
        environment: b"production".to_vec(),
        cohort: b"self-hosted-single-tenant".to_vec(),
        scope: core_scope.clone(),
        revision: 1,
        predecessor_digest: [0u8; 48],
        effective_start_ms: DEFAULT_TERMS_START_MS,
        effective_end_ms: DEFAULT_TERMS_END_MS,
        allowed_data_classes: allowed_classes.clone(),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"customer-datacenter-01".to_vec()],
        custodians: vec![b"customer-appliance-custodian".to_vec()],
        key_policy: b"customer-managed-ml-dsa-87-and-mtls-1.3".to_vec(),
        backup_policy: b"local-custody-before-ack-with-portable-export".to_vec(),
        operator_independence: b"distinct-operator-custody-and-failure-domains".to_vec(),
        limits: b"single-tenant-appliance-bounded-frames".to_vec(),
        abuse_rules: b"fail-closed-scope-and-mtls-revocation".to_vec(),
        retention_ms: DEFAULT_RETENTION_MS,
        cancellation_export_ms: DEFAULT_CANCEL_EXPORT_MS,
        purge_lag_ms: DEFAULT_PURGE_LAG_MS,
        backup_deadline_ms: DEFAULT_BACKUP_DEADLINE_MS,
        permitted_residual_markers: vec![b"audit-chain-digest".to_vec()],
        recovery_targets: vec![b"rpo-zero-rto-15m".to_vec()],
        incident_owner: b"appliance-security-lead".to_vec(),
        incident_contact: b"security@ordinality.local".to_vec(),
        notification_deadline_ms: DEFAULT_NOTIFY_MS,
        escalation_deadline_ms: DEFAULT_ESCALATE_MS,
        legal_review: b"self-hosted-customer-governance-approved".to_vec(),
        permitted_claims: b"offline-verifiable-ocp-proofs".to_vec(),
        continue_criteria: b"zero-unverified-mutations".to_vec(),
        revise_criteria: b"policy-or-key-rotation".to_vec(),
        stop_criteria: b"custody-or-key-compromise".to_vec(),
    };
    let terms_bytes = terms
        .encode_vec()
        .map_err(|err| format!("encode admission terms: {err}"))?;
    let terms_digest = sha384(&terms_bytes);

    let founder_sig = sign_g1("founder", "founder-admin", &founder_pair, terms_digest)?;
    let ops_sig = sign_g1("operations", "operations-admin", &ops_pair, terms_digest)?;
    let legal_sig = sign_g1("legal", "legal-admin", &legal_pair, terms_digest)?;
    let mut consent = TenantConsent {
        tenant_id,
        revision: 1,
        accepted_at_ms: DEFAULT_TERMS_START_MS,
        accepted_terms_digest: terms_digest,
        accepted: true,
        signature_valid: true,
        exact_scope: true,
        signature: Vec::new(),
    };
    let consent_msg = tenant_consent_message(&consent, &terms_digest);
    consent.signature = consent_pair
        .sign(&consent_msg)
        .map_err(|err| format!("sign tenant consent: {err}"))?
        .bytes()
        .to_vec();

    let approval = ExternalApprovalV1 {
        tenant_id,
        revision: 1,
        terms_digest,
        founder: founder_sig,
        operations: ops_sig,
        legal: legal_sig,
        tenant_consent: consent,
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: b"self-hosted-single-tenant".to_vec(),
            terms_digest,
            build_digest,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: DEFAULT_TERMS_START_MS,
        expires_at_ms: DEFAULT_TERMS_END_MS,
        revoked_at_ms: None,
    };
    let approval_bytes = approval
        .encode_vec()
        .map_err(|err| format!("encode admission approval: {err}"))?;

    // Self-verify admission inputs immediately
    let pinned_keys = PinnedApprovalKeys::new([founder_pk, ops_pk, legal_pk], consent_pk);
    SignedRevisionInputs::decode_and_verify(&terms_bytes, &approval_bytes, &pinned_keys)
        .map_err(|err| format!("self-check admission inputs failed: {err}"))?;

    write_file(
        &root.join("admission").join("terms.bin"),
        &terms_bytes,
        false,
    )?;
    write_file(
        &root.join("admission").join("approval.bin"),
        &approval_bytes,
        false,
    )?;

    // 5. Signed enrollment bundle + matching EnrollmentPreview
    let all_grants: BTreeSet<HostedGrant> = [
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]
    .into_iter()
    .collect();
    let publisher_pub_bytes = PublicKeyFile {
        key: publisher_pk.clone(),
    }
    .encode()
    .map_err(|err| format!("encode publisher public key: {err}"))?;
    let bundle_payload = EnrollmentBundlePayload {
        team_id,
        repository_id: Some(repository_id),
        authority_journal_id,
        target_log_id,
        target: opts.target.as_bytes().to_vec(),
        trusted_policy_publisher: *publisher_pair.key_id().as_bytes(),
        publisher_public_key: publisher_pub_bytes,
        witness_roster_digest,
        requested_grants: all_grants,
        transfer_choices: TransferChoices {
            policy_distribution: true,
            witness_operations: true,
            evidence_retention: true,
            review_sharing: true,
        },
        selected_evidence: allowed_classes,
        retention_terms: RetentionTerms {
            retention_ms: DEFAULT_RETENTION_MS,
            cancellation_export_ms: DEFAULT_CANCEL_EXPORT_MS,
        },
        endpoint: opts.service_endpoint.clone(),
        service_identity: opts.service_identity.clone(),
        ca_cert_der: ca.ca_der.clone(),
        service_leaf_digest: svc_leaf,
    };
    let preview = bundle_payload
        .to_preview(repo_identity)
        .map_err(|err| format!("build enrollment preview from bundle: {err}"))?;
    let preview_bytes = preview
        .encode_vec()
        .map_err(|err| format!("encode enrollment preview: {err}"))?;
    let preview_digest = preview
        .digest()
        .map_err(|err| format!("compute preview digest: {err}"))?;
    write_file(&root.join("bootstrap-preview.bin"), &preview_bytes, false)?;

    let canonical_bundle_bytes = bundle_payload
        .canonical_bytes()
        .map_err(|err| format!("canonicalize enrollment bundle: {err}"))?;
    let bundle_sig = publisher_pair
        .sign(&canonical_bundle_bytes)
        .map_err(|err| format!("sign enrollment bundle: {err}"))?;
    let signed_bundle = SignedEnrollmentBundle {
        payload: bundle_payload,
        signature_algorithm: publisher_pair.alg().id().to_vec(),
        signature: bundle_sig.bytes().to_vec(),
    };
    let bundle_text = signed_bundle
        .encode_text()
        .map_err(|err| format!("encode signed enrollment bundle: {err}"))?;
    let enrollment_bundle_path = root.join("enrollment-bundle.txt");
    write_file(&enrollment_bundle_path, bundle_text.as_bytes(), false)?;

    // 6. Compute store scope key for recovery config
    let scope_key = {
        let dummy_cfg = StoreConfig::new("postgres://localhost/ordinality")
            .map_err(|err| format!("store config: {err}"))?;
        let store = PgHostedStore::new(dummy_cfg, core_scope.clone())
            .map_err(|err| format!("compute store scope key: {err}"))?;
        store.scope_key()
    };

    // 7. Build 6 independent operators for custody separation
    let mut operators_json = Vec::new();
    for idx in 1..=6u8 {
        let mut op_id = [0u8; 16];
        op_id[0] = idx;
        op_id[15] = 0xA0u8.saturating_add(idx);
        let mut kc = [0u8; 16];
        kc[0] = idx;
        kc[15] = 0xB0u8.saturating_add(idx);
        let mut fd = [0u8; 16];
        fd[0] = idx;
        fd[15] = 0xC0u8.saturating_add(idx);
        operators_json.push(json!({
            "operatorHex": hex::encode(op_id),
            "processIdentity": format!("appliance-op-{idx}.ordinality.local"),
            "keyCustodyHex": hex::encode(kc),
            "failureDomainHex": hex::encode(fd),
        }));
    }

    let scope_json = json!({
        "teamHex": hex::encode(team_id),
        "repositoryHex": hex::encode(repository_id),
        "repositoryFormat": opts.repository_format,
        "repositoryHashAlgorithm": opts.repository_hash_algorithm,
        "repositorySignatureProfile": opts.repository_signature_profile,
        "authorityJournalHex": hex::encode(authority_journal_id),
        "targetLogHex": hex::encode(target_log_id),
        "target": opts.target,
    });
    let tls_scope_json = json!({
        "teamHex": hex::encode(team_id),
        "repositoryHex": hex::encode(repository_id),
        "authorityJournalHex": hex::encode(authority_journal_id),
        "targetLogHex": hex::encode(target_log_id),
        "target": opts.target,
    });
    let bootstrap_req_id = random_bytes::<16>()?;

    let service_config_json = json!({
        "schema": "pqvcs/m8-production-service-config/v1",
        "deploymentMode": "self-hosted-single-tenant",
        "syntheticOnly": false,
        "externalRoute": "none",
        "bind": opts.service_bind.to_string(),
        "serviceIdentity": opts.service_identity,
        "postgres": {
            "connectionEnv": opts.postgres_connection_env,
            "installSchema": true
        },
        "scopes": [scope_json],
        "admission": {
            "termsFile": "admission/terms.bin",
            "approvalFile": "admission/approval.bin",
            "signerPublicKeyFiles": [
                "admission/founder.pub",
                "admission/operations.pub",
                "admission/legal.pub"
            ],
            "tenantConsentPublicKeyFile": "admission/tenant-consent.pub",
            "fixtureDomainHex": hex::encode(fixture_domain),
            "tenantIdHex": hex::encode(tenant_id),
            "buildDigestHex": hex::encode(build_digest),
            "trustedTime": {
                "loMs": DEFAULT_TRUSTED_TIME_LO_MS,
                "hiMs": DEFAULT_TRUSTED_TIME_HI_MS
            },
            "revokedSignerKeyIdsHex": []
        },
        "tls": {
            "serviceCertificateChainDer": ["tls/service.der"],
            "servicePrivateKeyPkcs8Der": "tls/service.key.der",
            "rootCertificatesDer": ["tls/ca.der"],
            "serviceLeafDigestsHex": [hex::encode(svc_leaf)],
            "revokedLeafDigestsHex": [],
            "challengeLifetimeMs": 30000,
            "peers": [
                {
                    "identity": opts.client_identity,
                    "role": "client",
                    "secretFile": "secrets/client.secret",
                    "leafDigestsHex": [hex::encode(cli_leaf)],
                    "scopes": [tls_scope_json.clone()]
                },
                {
                    "identity": opts.operator_identity,
                    "role": "operator",
                    "secretFile": "secrets/operator.secret",
                    "leafDigestsHex": [hex::encode(op_leaf)],
                    "scopes": [tls_scope_json]
                }
            ]
        },
        "operations": {
            "telemetrySpoolFile": "data/spool/telemetry.spool",
            "telemetryMaxBytes": 16_777_216
        },
        "operators": operators_json,
        "recovery": {
            "scopeDigestHex": hex::encode(scope_key),
            "incidentDigestHex": hex::encode(sha384(b"pqvcs/appliance-incident-baseline/v1\0")),
            "recoveryPlanDigestHex": hex::encode(sha384(b"pqvcs/appliance-recovery-plan/v1\0"))
        },
        "backupCustody": {
            "storageDir": "data/backup",
            "receiptSecretFile": "secrets/backup-receipt.secret",
            "floorSecretFile": "secrets/backup-floor.secret",
            "recoveryKeyFile": "secrets/backup-recovery.key",
            "recoveryKeyVersion": 1,
            "floorRevision": 1
        },
        "bootstrapEnrollment": {
            "previewFile": "bootstrap-preview.bin",
            "actor": opts.operator_identity,
            "requestIdHex": hex::encode(bootstrap_req_id),
            "identities": [opts.client_identity, opts.operator_identity]
        }
    });
    let service_config_path = root.join("service-config.json");
    let service_config_bytes = serde_json::to_vec_pretty(&service_config_json)
        .map_err(|err| format!("serialize service-config.json: {err}"))?;
    write_file(&service_config_path, &service_config_bytes, false)?;

    // 8. Companion daemon configs: witness-1, witness-2, backup, telemetry
    let scope_colon = format_scope_colon(&core_scope)?;
    let witness1_operator_id = random_bytes::<16>()?;
    let witness2_operator_id = random_bytes::<16>()?;

    let mut w1_conf = build_daemon_common(
        WITNESS_DAEMON_KIND,
        opts.witness1_bind,
        "witness-1.ordinality.local",
        "WITNESS-OP-01",
        "admin-witness-01",
        "access-witness-01",
        "failure-witness-01",
        "custody-witness-01",
        "../data/witness-1",
        "../tls/witness-1.der",
        "../tls/witness-1.key.der",
        &w1_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    w1_conf.push_str(&format!(
        "witness.operator_id = {}\n",
        hex::encode(witness1_operator_id)
    ));
    for epoch in 0..=2u64 {
        let epoch_roster = if epoch == 0 {
            witness_roster_digest
        } else {
            sha384(format!("pqvcs/appliance-witness-roster-e{epoch}/v1\0").as_bytes())
        };
        let pub_p = root.join("keys").join(format!("witness-1-e{epoch}.pub"));
        let sec_p = root.join("keys").join(format!("witness-1-e{epoch}.key"));
        write_pq_keypair(&pub_p, &sec_p, Profile::Strict)?;
        w1_conf.push_str(&format!(
            "witness.epoch.{epoch}.roster_digest = {}\n\
witness.epoch.{epoch}.key.1.label = witness-1-e{epoch}\n\
witness.epoch.{epoch}.key.1.secret_file = ../keys/witness-1-e{epoch}.key\n",
            hex::encode(epoch_roster)
        ));
    }
    let witness1_config_path = root.join("daemons").join("witness-1.conf");
    write_file(&witness1_config_path, w1_conf.as_bytes(), false)?;

    let mut w2_conf = build_daemon_common(
        WITNESS_DAEMON_KIND,
        opts.witness2_bind,
        "witness-2.ordinality.local",
        "WITNESS-OP-02",
        "admin-witness-02",
        "access-witness-02",
        "failure-witness-02",
        "custody-witness-02",
        "../data/witness-2",
        "../tls/witness-2.der",
        "../tls/witness-2.key.der",
        &w2_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    w2_conf.push_str(&format!(
        "witness.operator_id = {}\n",
        hex::encode(witness2_operator_id)
    ));
    for epoch in 0..=2u64 {
        let epoch_roster = if epoch == 0 {
            witness_roster_digest
        } else {
            sha384(format!("pqvcs/appliance-witness-roster-e{epoch}/v1\0").as_bytes())
        };
        let pub_p = root.join("keys").join(format!("witness-2-e{epoch}.pub"));
        let sec_p = root.join("keys").join(format!("witness-2-e{epoch}.key"));
        write_pq_keypair(&pub_p, &sec_p, Profile::Strict)?;
        w2_conf.push_str(&format!(
            "witness.epoch.{epoch}.roster_digest = {}\n\
witness.epoch.{epoch}.key.1.label = witness-2-e{epoch}\n\
witness.epoch.{epoch}.key.1.secret_file = ../keys/witness-2-e{epoch}.key\n",
            hex::encode(epoch_roster)
        ));
    }
    let witness2_config_path = root.join("daemons").join("witness-2.conf");
    write_file(&witness2_config_path, w2_conf.as_bytes(), false)?;

    let mut bk_conf = build_daemon_common(
        BACKUP_DAEMON_KIND,
        opts.backup_bind,
        "backup.ordinality.local",
        "BACKUP-CUSTODY-01",
        "admin-backup-01",
        "access-backup-01",
        "failure-backup-01",
        "custody-backup-01",
        "../data/backup-daemon",
        "../tls/backup.der",
        "../tls/backup.key.der",
        &bk_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    bk_conf.push_str("backup.receipt_secret_file = ../secrets/backup-receipt.secret\n");
    let backup_config_path = root.join("daemons").join("backup.conf");
    write_file(&backup_config_path, bk_conf.as_bytes(), false)?;

    let tel_conf = build_daemon_common(
        TELEMETRY_DAEMON_KIND,
        opts.telemetry_bind,
        "telemetry.ordinality.local",
        "TELEMETRY-SERVER-01",
        "admin-telemetry-01",
        "access-telemetry-01",
        "failure-telemetry-01",
        "custody-telemetry-01",
        "../data/telemetry",
        "../tls/telemetry.der",
        "../tls/telemetry.key.der",
        &tel_leaf,
        "../tls/ca.der",
        &opts.operator_identity,
        "../secrets/operator.secret",
        &op_leaf,
        &scope_colon,
    );
    let telemetry_config_path = root.join("daemons").join("telemetry.conf");
    write_file(&telemetry_config_path, tel_conf.as_bytes(), false)?;

    // 9. Client & operator credentials files (compatible with pqvcs_hosted_client::ClientCredentials)
    let client_creds = format!(
        "schema = pqvcs/hosted-client-credentials/v1\n\
identity = {}\n\
peer_secret_hex = {}\n\
cert_chain_der_hex = {}\n\
private_key_pkcs8_der_hex = {}\n",
        opts.client_identity,
        hex::encode(client_secret),
        hex::encode(&cli_cert),
        hex::encode(&cli_key),
    );
    let client_credentials_path = root.join("client-credentials.conf");
    write_file(&client_credentials_path, client_creds.as_bytes(), true)?;

    let operator_creds = format!(
        "schema = pqvcs/hosted-client-credentials/v1\n\
identity = {}\n\
peer_secret_hex = {}\n\
cert_chain_der_hex = {}\n\
private_key_pkcs8_der_hex = {}\n",
        opts.operator_identity,
        hex::encode(operator_secret),
        hex::encode(&op_cert),
        hex::encode(&op_key),
    );
    let operator_credentials_path = root.join("operator-credentials.conf");
    write_file(&operator_credentials_path, operator_creds.as_bytes(), true)?;

    // 10. Optional PostgreSQL schema initialization
    if !opts.skip_db {
        if let Some(url) = opts.postgres_url.as_deref() {
            let store_cfg = StoreConfig::new(url.to_owned())
                .map_err(|err| format!("invalid PostgreSQL URL: {err}"))?;
            let store = PgHostedStore::new(store_cfg, core_scope.clone())
                .map_err(|err| format!("failed to initialize PostgreSQL store: {err}"))?;
            store
                .install_schema()
                .map_err(|err| format!("PostgreSQL schema install failed: {err}"))?;
        }
    }

    Ok(BootstrapOutput {
        output_dir: root.clone(),
        service_config: service_config_path,
        witness1_config: witness1_config_path,
        witness2_config: witness2_config_path,
        backup_config: backup_config_path,
        telemetry_config: telemetry_config_path,
        enrollment_bundle: enrollment_bundle_path,
        publisher_public_key: publisher_pub_path,
        publisher_secret_key: publisher_sec_path,
        client_credentials: client_credentials_path,
        operator_credentials: operator_credentials_path,
        ca_cert_der: ca_der_path,
        preview_digest_hex: hex::encode(preview_digest),
        scope: core_scope,
        service_leaf_digest: svc_leaf,
        witness1_leaf_digest: w1_leaf,
        witness2_leaf_digest: w2_leaf,
        witness1_operator_id,
        witness2_operator_id,
        witness_roster_digest,
    })
}

/// Loaded operator credentials used by `pqvcs-appliance` online commands.
#[derive(Debug, Clone)]
struct LoadedOperatorCredentials {
    peer_identity: String,
    peer_secret: Vec<u8>,
    client_cert_der: Vec<u8>,
    client_key_pkcs8_der: Vec<u8>,
}

fn load_operator_credentials(path: &Path) -> Result<LoadedOperatorCredentials, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("read credentials {}: {err}", path.display()))?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err("malformed credentials line".to_owned());
        };
        map.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    let get = |k: &str| -> Result<&str, String> {
        map.get(k)
            .map(String::as_str)
            .ok_or_else(|| format!("missing credentials field {k}"))
    };
    if get("schema")? != "pqvcs/hosted-client-credentials/v1" {
        return Err("unsupported credentials schema".to_owned());
    }
    Ok(LoadedOperatorCredentials {
        peer_identity: get("identity")?.to_owned(),
        peer_secret: hex::decode(get("peer_secret_hex")?)
            .map_err(|_| "invalid peer_secret_hex".to_owned())?,
        client_cert_der: hex::decode(get("cert_chain_der_hex")?)
            .map_err(|_| "invalid cert_chain_der_hex".to_owned())?,
        client_key_pkcs8_der: hex::decode(get("private_key_pkcs8_der_hex")?)
            .map_err(|_| "invalid private_key_pkcs8_der_hex".to_owned())?,
    })
}

fn connect_operator_tls(
    endpoint: &str,
    server_identity: &str,
    server_leaf_digest: [u8; 48],
    ca_cert_der: Vec<u8>,
    creds: &LoadedOperatorCredentials,
) -> Result<TlsClient, String> {
    let addr = endpoint
        .to_socket_addrs()
        .map_err(|err| format!("resolve endpoint {endpoint}: {err}"))?
        .next()
        .ok_or_else(|| format!("endpoint {endpoint} resolved to no addresses"))?;
    let mut pins = BTreeMap::new();
    pins.insert(
        server_identity.to_owned(),
        PeerPin {
            role: PeerRole::Operator,
            leaf_digests: BTreeSet::from([server_leaf_digest]),
        },
    );
    let trust = TlsTrust {
        root_certs_der: vec![ca_cert_der],
        pins,
        revoked_leaf_digests: BTreeSet::new(),
    };
    let material = TlsIdentityMaterial::from_der(
        vec![creds.client_cert_der.clone()],
        creds.client_key_pkcs8_der.clone(),
    );
    let peer_cred =
        PeerCredential::operator(creds.peer_identity.clone(), creds.peer_secret.clone());
    TlsClient::new(addr, peer_cred, &material, trust, server_identity)
        .map_err(|err| format!("configure mTLS operator client: {err}"))
}

fn wire_scope_from_bundle(bundle: &SignedEnrollmentBundle) -> Result<WireScope, String> {
    let p = &bundle.payload;
    let repository_id = p
        .repository_id
        .ok_or_else(|| "enrollment bundle does not pin a repository_id".to_owned())?;
    let target = String::from_utf8(p.target.clone())
        .map_err(|_| "bundle target is not valid UTF-8".to_owned())?;
    WireScope::new(
        p.team_id,
        repository_id,
        p.authority_journal_id,
        p.target_log_id,
        target,
    )
    .map_err(|err| format!("invalid wire scope in bundle: {err}"))
}

/// Signs a `HostedPolicyRelease` using the publisher key and publishes it to the
/// running `pqvcs-m8-production-service` over mTLS.
pub fn publish_policy(
    bundle_path: &Path,
    operator_creds_path: &Path,
    publisher_secret_path: &Path,
    policy_bytes: Vec<u8>,
    epoch: u64,
    version: u64,
    endpoint_override: Option<&str>,
) -> Result<[u8; 48], String> {
    let bundle_text = fs::read_to_string(bundle_path)
        .map_err(|err| format!("read bundle {}: {err}", bundle_path.display()))?;
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text)
        .map_err(|err| format!("decode bundle: {err}"))?;
    let creds = load_operator_credentials(operator_creds_path)?;
    let repository_id = bundle
        .payload
        .repository_id
        .ok_or_else(|| "enrollment bundle does not pin a repository_id".to_owned())?;

    let sec_text = fs::read_to_string(publisher_secret_path)
        .map_err(|err| format!("read publisher secret key: {err}"))?;
    let (_secret, pair) = SecretKey::from_text_with_key_pair(&sec_text)
        .map_err(|err| format!("parse publisher secret key: {err}"))?;

    let policy_digest = sha384(&policy_bytes);
    let policy_id = sha384(b"pqvcs/appliance-policy-id/v1\0");
    let release = HostedPolicyRelease {
        team_id: bundle.payload.team_id.to_vec(),
        repository: repository_id.to_vec(),
        branch_or_target: bundle.payload.target.clone(),
        policy_id: policy_id.to_vec(),
        epoch,
        version,
        policy_digest: policy_digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&release, &pair, Profile::Strict)
        .map_err(|err| format!("sign HostedPolicyRelease: {err}"))?;
    let stored = StoredRecord::from_signed(&signed);
    let payload = stored
        .encode()
        .map_err(|err| format!("encode HostedPolicyRelease: {err}"))?;

    let endpoint = endpoint_override.unwrap_or(&bundle.payload.endpoint);
    let client = connect_operator_tls(
        endpoint,
        &bundle.payload.service_identity,
        bundle.payload.service_leaf_digest,
        bundle.payload.ca_cert_der.clone(),
        &creds,
    )?;
    let scope = wire_scope_from_bundle(&bundle)?;
    let req_id = random_bytes::<16>()?.to_vec();
    let request = HostedRequest {
        scope,
        operation: "policy-publish".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload,
    };
    let response = client
        .exchange(
            request,
            Deadline::after(Duration::from_secs(30)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("policy-publish transport error: {err}"))?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(format!("policy-publish rejected: {}", response.outcome));
    }
    Ok(policy_digest)
}

/// Sends a witness challenge to a running `witness_operator` daemon over mTLS
/// and returns the signed [`OperatorNoteComponent`].
#[allow(clippy::too_many_arguments)]
pub fn record_witness(
    bundle_path: &Path,
    operator_creds_path: &Path,
    witness_endpoint: &str,
    witness_identity: &str,
    witness_leaf_digest: [u8; 48],
    roster_digest: [u8; 48],
    epoch: u64,
    note_text: Vec<u8>,
) -> Result<OperatorNoteComponent, String> {
    let bundle_text = fs::read_to_string(bundle_path)
        .map_err(|err| format!("read bundle {}: {err}", bundle_path.display()))?;
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text)
        .map_err(|err| format!("decode bundle: {err}"))?;
    let creds = load_operator_credentials(operator_creds_path)?;

    let client = connect_operator_tls(
        witness_endpoint,
        witness_identity,
        witness_leaf_digest,
        bundle.payload.ca_cert_der.clone(),
        &creds,
    )?;
    let service_time = TimeIntervalMs::new(DEFAULT_TRUSTED_TIME_LO_MS, DEFAULT_TRUSTED_TIME_HI_MS)
        .map_err(|_| "invalid trusted time interval".to_owned())?;
    let challenge = OperatorWitnessChallenge {
        request_digest: sha384(&note_text),
        roster_epoch: epoch,
        roster_digest,
        note_text,
        strict_head_count: 0,
        service_time,
    };
    let payload = challenge
        .encode_vec()
        .map_err(|err| format!("encode witness challenge: {err}"))?;
    let scope = wire_scope_from_bundle(&bundle)?;
    let req_id = random_bytes::<16>()?.to_vec();
    let request = HostedRequest {
        scope,
        operation: "witness-submit".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload,
    };
    let response = client
        .exchange(
            request,
            Deadline::after(Duration::from_secs(30)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("witness-submit transport error: {err}"))?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(format!("witness-submit rejected: {}", response.outcome));
    }
    OperatorNoteComponent::decode_vec(&response.result)
        .map_err(|err| format!("decode witness receipt: {err}"))
}

/// Summary of an offline-verifiable evidence export from the appliance.
#[derive(Debug, Clone)]
pub struct ExportSummary {
    /// Directory where exported files were written.
    pub out_dir: PathBuf,
    /// Export revision recorded by the service.
    pub export_revision: u64,
    /// Number of proof sets exported.
    pub proof_set_count: usize,
    /// Number of files written to `out_dir`.
    pub files_written: Vec<PathBuf>,
    /// SHA-384 digest of the export package.
    pub export_digest_hex: String,
}

/// Exports archived proofs and evidence objects from the running appliance over
/// mTLS and unpacks them into `out_dir` for offline verification (`ord proof verify`).
pub fn export_evidence(
    bundle_path: &Path,
    operator_creds_path: &Path,
    proof_ids: &[[u8; 48]],
    out_dir: &Path,
    endpoint_override: Option<&str>,
) -> Result<ExportSummary, String> {
    if proof_ids.is_empty() {
        return Err("at least one 48-byte proof ID is required for export".to_owned());
    }
    let bundle_text = fs::read_to_string(bundle_path)
        .map_err(|err| format!("read bundle {}: {err}", bundle_path.display()))?;
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text)
        .map_err(|err| format!("decode bundle: {err}"))?;
    let creds = load_operator_credentials(operator_creds_path)?;

    let endpoint = endpoint_override.unwrap_or(&bundle.payload.endpoint);
    let client = connect_operator_tls(
        endpoint,
        &bundle.payload.service_identity,
        bundle.payload.service_leaf_digest,
        bundle.payload.ca_cert_der.clone(),
        &creds,
    )?;

    let mut payload = Vec::new();
    put_n(&mut payload, proof_ids.len()).map_err(|_| "encode proof id count".to_owned())?;
    for id in proof_ids {
        put_b(&mut payload, id).map_err(|_| "encode proof id".to_owned())?;
    }

    let scope = wire_scope_from_bundle(&bundle)?;
    let req_id = random_bytes::<16>()?.to_vec();
    let request = HostedRequest {
        scope,
        operation: "export".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload,
    };
    let response = client
        .exchange(
            request,
            Deadline::after(Duration::from_secs(30)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("export transport error: {err}"))?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(format!("export rejected: {}", response.outcome));
    }

    let artifact = decode_export_artifact(&response.result)
        .map_err(|err| format!("decode export artifact: {err}"))?;
    let decoded = decode_export_package(&artifact.bytes)
        .map_err(|err| format!("decode export package: {err:?}"))?;

    create_dir(out_dir, false)?;
    let mut files_written = Vec::new();

    // Write raw canonical export package
    let pkg_path = out_dir.join("export-package.bin");
    write_file(&pkg_path, &artifact.bytes, false)?;
    files_written.push(pkg_path);

    let mut manifest_sets = Vec::new();
    for proof_set in &decoded.proof_sets {
        let proof_id_hex = hex::encode(proof_set.proof_id);
        let set_dir = out_dir.join("proofs").join(&proof_id_hex);
        create_dir(&set_dir, false)?;
        let mut object_names = Vec::new();
        for obj in &proof_set.objects {
            let safe_name = Path::new(&obj.name)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("object.bin");
            let dest = set_dir.join(safe_name);
            write_file(&dest, &obj.bytes, false)?;
            files_written.push(dest);
            object_names.push(safe_name.to_owned());
        }
        manifest_sets.push(json!({
            "proofIdHex": proof_id_hex,
            "proofDigestHex": hex::encode(proof_set.proof_digest),
            "target": String::from_utf8_lossy(&proof_set.target),
            "evaluationTimeMs": proof_set.evaluation_time_ms,
            "objects": object_names,
        }));
    }

    let export_digest_hex = hex::encode(artifact.receipt.export_digest);
    let manifest = json!({
        "schema": "pqvcs/appliance-export-manifest/v1",
        "exportRevision": decoded.export_revision,
        "exportDigestHex": export_digest_hex,
        "aggregateBytes": artifact.receipt.aggregate_bytes,
        "objectCount": artifact.receipt.object_count,
        "proofSets": manifest_sets,
    });
    let manifest_path = out_dir.join("export-manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| format!("serialize export manifest: {err}"))?;
    write_file(&manifest_path, &manifest_bytes, false)?;
    files_written.push(manifest_path);

    Ok(ExportSummary {
        out_dir: out_dir.to_path_buf(),
        export_revision: decoded.export_revision,
        proof_set_count: decoded.proof_sets.len(),
        files_written,
        export_digest_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon_config::DaemonConfig;
    use crate::daemon_witness::WitnessOperatorDaemon;
    use pqvcs_kernel::crypto::{verify_signature, SigAlgorithm, Signature};

    #[test]
    fn bootstrap_provisions_valid_configs_and_signed_bundle() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-appliance-test-{}",
            hex::encode(random_bytes::<8>().expect("rng"))
        ));
        let opts = BootstrapOptions {
            output_dir: dir.clone(),
            skip_db: true,
            ..BootstrapOptions::default()
        };
        let out = bootstrap_appliance(&opts).expect("bootstrap should succeed");

        // All 4 companion daemon configs must load cleanly with non-loopback bind in appliance mode.
        let w1_cfg = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
            .expect("witness-1.conf should load");
        let w2_cfg = DaemonConfig::load(&out.witness2_config, WITNESS_DAEMON_KIND)
            .expect("witness-2.conf should load");
        let _bk_cfg = DaemonConfig::load(&out.backup_config, BACKUP_DAEMON_KIND)
            .expect("backup.conf should load");
        let _tel_cfg = DaemonConfig::load(&out.telemetry_config, TELEMETRY_DAEMON_KIND)
            .expect("telemetry.conf should load");

        WitnessOperatorDaemon::load(
            &out.witness1_config,
            w1_cfg.independence.logical_id,
            w1_cfg.independence.key_custody,
            w1_cfg.independence.failure_domain,
            w1_cfg.storage_dir,
        )
        .expect("witness-1 daemon should load");
        WitnessOperatorDaemon::load(
            &out.witness2_config,
            w2_cfg.independence.logical_id,
            w2_cfg.independence.key_custody,
            w2_cfg.independence.failure_domain,
            w2_cfg.storage_dir,
        )
        .expect("witness-2 daemon should load");

        // Signed enrollment bundle must decode and verify against publisher.pub.
        let bundle_text =
            fs::read_to_string(&out.enrollment_bundle).expect("read enrollment-bundle.txt");
        let bundle =
            SignedEnrollmentBundle::decode_text(&bundle_text).expect("decode signed bundle");
        let pub_bytes = fs::read(&out.publisher_public_key).expect("read publisher.pub");
        assert_eq!(pub_bytes, bundle.payload.publisher_public_key);

        let pub_file = PublicKeyFile::decode(&pub_bytes).expect("decode publisher.pub");
        let sig_alg =
            SigAlgorithm::from_id(&bundle.signature_algorithm).expect("valid signature alg");
        assert_eq!(sig_alg, pub_file.key.alg());
        let sig = Signature::new(sig_alg, bundle.signature.clone());
        let canonical = bundle.payload.canonical_bytes().expect("canonical bytes");
        verify_signature(&pub_file.key, &canonical, &sig).expect("bundle signature must verify");

        // Tampering with endpoint must fail verification.
        let mut tampered_payload = bundle.payload.clone();
        tampered_payload.endpoint = "evil.example:9999".to_owned();
        let tampered_bytes = tampered_payload.canonical_bytes().expect("canonical");
        assert!(verify_signature(&pub_file.key, &tampered_bytes, &sig).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
