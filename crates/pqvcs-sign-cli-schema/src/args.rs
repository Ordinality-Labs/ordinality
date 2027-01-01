//! Pure `clap::Args` and `clap::Subcommand` definitions for every `pqvcs-sign`
//! command.

use std::path::PathBuf;

use crate::types::{
    ArtifactDigestArg, GitSignFormat, HashArg, KeyIdArg, ProfileArg, SignerBackendArg,
};

/// Flags for `pqvcs-sign sign`.
#[derive(Debug, PartialEq, Eq)]
pub struct SignArgs {
    /// The files to sign.
    pub files: Vec<PathBuf>,
    /// Write the .pqsig files here instead of next to each file.
    pub out_dir: Option<PathBuf>,
    /// The artifact digest's hash algorithm.
    pub hash: HashArg,
    /// The artifact name to sign, instead of the file name (one input only).
    pub name: Option<String>,
    /// Source repository claim.
    pub repo: Option<String>,
    /// Source revision claim.
    pub revision: Option<String>,
    /// Release tag claim.
    pub tag: Option<String>,
    /// CI run claim.
    pub run: Option<String>,
    /// Replace existing .pqsig files.
    pub force: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Submit signed statements to this HTTPS transparency log and write <FILE>.pqsig.tlog.json (or set PQVCS_TLOG_URL; requires `--features https-transport`).
    pub tlog_url: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints (requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// Write one self-contained `.pqbundle` (`ordinality.bundle.v1`) per file instead of separate `.pqsig` / `.tlog.json` sidecars.
    pub bundle: bool,
    /// Optional OIDC attestation JSON file to embed when `--bundle` is set.
    pub oidc_attestation: Option<PathBuf>,
    /// Optional signed revocation manifest JSON file to embed when `--bundle` is set.
    pub revocation_file: Option<PathBuf>,
    /// Optional RFC 3161 DER timestamp token file to embed when `--bundle` is set.
    pub timestamp_token: Option<PathBuf>,
    /// The profile the key must have.
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign verify`.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyArgs {
    /// The files to verify.
    pub files: Vec<PathBuf>,
    /// A Key_ID the project publishes (96 hex characters). Repeat for several.
    pub keys: Vec<KeyIdArg>,
    /// Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several.
    pub key_files: Vec<PathBuf>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL (default: GitHub Actions; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
    pub oidc_repo: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim).
    pub oidc_subject: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (default: <FILE>.pqsig.oidc.json or oidc-attestation.json).
    pub oidc_attestation: Option<PathBuf>,
    /// Disable online HTTPS OIDC discovery (which requires `--features https-transport`); require explicit --oidc-jwks or cached JWKS.
    pub offline: bool,
    /// Optional PEM CA bundle for HTTPS OIDC discovery (or set PQVCS_CA_BUNDLE; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// Explicit transparency log proof file (requires --tlog-key or --tlog-root; default: <FILE>.pqsig.tlog.json when pinned; one input only).
    pub tlog_proof: Option<PathBuf>,
    /// Require and pin this transparency log operator Key_ID (96 hex characters).
    pub tlog_key: Option<KeyIdArg>,
    /// Require and pin this transparency log checkpoint Merkle root hash (hex).
    pub tlog_root: Option<String>,
    /// Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens (or set PQVCS_TSA_CERT_FILE).
    pub tsa_cert: Option<PathBuf>,
    /// Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline.
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex chars). Repeat for several.
    pub revocation_authorities: Vec<KeyIdArg>,
    /// The signature file (default: FILE.pqsig; one input only).
    pub sig: Option<PathBuf>,
    /// Look for .pqsig files in this directory instead of next to each file.
    pub sig_dir: Option<PathBuf>,
    /// Single-file offline verification bundle (`<FILE>.pqbundle`; one input only).
    pub bundle: Option<PathBuf>,
    /// Also require this digest, as sha384:<hex> or sha512:<hex> (one input only).
    pub digest: Option<ArtifactDigestArg>,
    /// The profile the signature must use.
    pub profile: Option<ProfileArg>,
    /// The signed name to expect, instead of FILE's file name (one input only).
    pub name: Option<String>,
    /// The signed source repository to expect.
    pub repo: Option<String>,
    /// The signed source revision to expect.
    pub revision: Option<String>,
    /// The signed release tag to expect.
    pub tag: Option<String>,
    /// The signed CI run to expect.
    pub run: Option<String>,
}

/// Flags for `pqvcs-sign inspect`.
#[derive(Debug, PartialEq, Eq)]
pub struct InspectArgs {
    /// The .pqsig or .pqbundle file to show.
    pub signature: PathBuf,
}

/// Flags for `pqvcs-sign key` without nested lifecycle subcommands, used by
/// two-stage lazy dispatch so `pqvcs-sign key` avoids constructing child
/// subcommand parsers when no child is requested.
#[derive(Debug)]
pub struct KeyBaseArgs {
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    pub profile: Option<ProfileArg>,
}

impl KeyBaseArgs {
    /// Converts base `key` flags plus an optional lifecycle child into [`KeyArgs`].
    pub fn into_key_args(self, action: Option<KeyCommand>) -> KeyArgs {
        KeyArgs {
            key_file: self.key_file,
            signer_backend: self.signer_backend,
            key_uri: self.key_uri,
            ca_bundle: self.ca_bundle,
            profile: self.profile,
            action,
        }
    }
}

/// Flags for `pqvcs-sign key`.
#[derive(Debug)]
pub struct KeyArgs {
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    pub profile: Option<ProfileArg>,
    /// Optional key lifecycle subcommand (`rotate`, `revoke`, `attest-oidc`).
    pub action: Option<KeyCommand>,
}

impl KeyArgs {
    /// Constructs `KeyArgs` for a plain `pqvcs-sign key` invocation without a
    /// lifecycle subcommand or pluggable signer backend flags.
    pub fn plain(key_file: Option<PathBuf>, profile: Option<ProfileArg>) -> Self {
        Self {
            key_file,
            signer_backend: None,
            key_uri: None,
            ca_bundle: None,
            profile,
            action: None,
        }
    }
}

/// Lifecycle subcommands under `pqvcs-sign key`.
#[derive(Debug)]
pub enum KeyCommand {
    /// Rotate a signing key, generating a replacement key and signed rotation manifest.
    Rotate(KeyRotateArgs),
    /// Revoke a signing key, emitting or updating a signed revocation manifest.
    Revoke(KeyRevokeArgs),
    /// Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp.
    AttestOidc(AttestOidcArgs),
}

/// Flags for `pqvcs-sign key revoke`.
#[derive(Debug)]
pub struct KeyRevokeArgs {
    /// Path to write or update the signed revocation manifest.
    pub out: PathBuf,
    /// Key_ID to revoke (96 hex chars; defaults to the signing key's own Key_ID).
    pub target_key: Option<KeyIdArg>,
    /// Optional replacement Key_ID (96 hex chars).
    pub replacement_key: Option<KeyIdArg>,
    /// Human-readable revocation reason.
    pub reason: String,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// The profile the signing key must have.
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign key rotate`.
#[derive(Debug)]
pub struct KeyRotateArgs {
    /// Path to write the newly generated replacement key (must not exist).
    pub new_key_out: PathBuf,
    /// Path to write or update the signed rotation/revocation manifest.
    pub manifest_out: PathBuf,
    /// Human-readable rotation reason.
    pub reason: String,
    /// Existing key file to rotate instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// Profile for the new replacement key (defaults to the existing key's profile).
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign key attest-oidc`.
#[derive(Debug)]
pub struct AttestOidcArgs {
    /// Path to write the signed OIDC attestation JSON file.
    pub out: PathBuf,
    /// Optional path to a DER-encoded RFC 3161 timestamp response/token to bind.
    pub timestamp_token: Option<PathBuf>,
    /// Fetch an RFC 3161 timestamp token over HTTPS from this TSA URL (or set PQVCS_TSA_URL).
    pub tsa_url: Option<String>,
    /// Optional trusted RFC 3161 TSA certificate (PEM or DER) to verify the fetched/bound timestamp (or set PQVCS_TSA_CERT_FILE).
    pub tsa_cert: Option<PathBuf>,
    /// Run an interactive browser OIDC Authorization Code + PKCE (S256) login instead of reading PQVCS_OIDC_TOKEN.
    pub interactive: bool,
    /// OIDC issuer URL for interactive PKCE login (or set PQVCS_OIDC_ISSUER).
    pub oidc_issuer: Option<String>,
    /// OIDC client ID for interactive PKCE login (or set PQVCS_OIDC_CLIENT_ID).
    pub oidc_client_id: Option<String>,
    /// Localhost callback port for interactive PKCE login (0 selects an ephemeral port).
    pub oidc_redirect_port: u16,
    /// Print the interactive OIDC login URL instead of automatically launching a browser.
    pub no_browser: bool,
    /// Use the ephemeral key in this file instead of PQVCS_SIGNING_KEY.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Optional PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`, or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// The profile the ephemeral key must have.
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign setup-ci`.
#[derive(Debug)]
pub struct SetupCiArgs {
    /// The GitHub repository, as owner/name.
    pub repo: String,
    /// The Actions secret's name (default PQVCS_SIGNING_KEY).
    pub secret_name: Option<String>,
    /// The new key's profile (default: default).
    pub profile: Option<ProfileArg>,
    /// Replace an existing secret of the same name. Destroys the old key for good.
    pub replace: bool,
    /// Print the secret to standard output instead of running gh.
    pub print_secret: bool,
}

/// Flags for `pqvcs-sign keygen`.
#[derive(Debug)]
pub struct KeygenArgs {
    /// The new key file. Must not exist.
    pub out: PathBuf,
    /// The new key's profile (default: default).
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign git-signer` (GPG-compatible `gpg.program` interface).
#[derive(Debug, PartialEq, Eq)]
pub struct GitSignerArgs {
    /// Create a detached signature (Git passes `-b` / `-bsau`).
    pub detach_sign: bool,
    /// Make a signature (Git passes `-s` / `-bsau`).
    pub sign: bool,
    /// Create ASCII-armored output (Git passes `-a` / `-bsau`).
    pub armor: bool,
    /// Signer user ID or key identifier (Git passes `-u <user>`).
    pub local_user: Option<String>,
    /// Verify a detached signature (`--verify <sig-file> [payload-file|-]`).
    pub verify: bool,
    /// File descriptor number for GPG `[GNUPG:]` status lines (e.g. `1` or `2`).
    pub status_fd: Option<u32>,
    /// Accepted for GPG compatibility (`--keyid-format=long`).
    pub keyid_format: Option<String>,
    /// Write signature output to this file instead of stdout.
    pub output: Option<PathBuf>,
    /// Accepted for GPG compatibility.
    pub batch: bool,
    /// Accepted for GPG compatibility.
    pub no_tty: bool,
    /// Accepted for GPG compatibility.
    pub verbose: bool,
    /// Accepted for GPG compatibility.
    pub yes: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// The profile the signing key must have (`default` or `strict`).
    pub profile: Option<ProfileArg>,
    /// Pinned Key_ID allowed when verifying (repeatable).
    pub pins: Vec<KeyIdArg>,
    /// File containing allowed Key_IDs when verifying.
    pub pins_file: Option<PathBuf>,
    /// Signed revocation manifest to check when verifying.
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (repeatable).
    pub revocation_authorities: Vec<KeyIdArg>,
    /// Signature format (`pq`, `ssh`, or `dual`; or set PQVCS_GIT_FORMAT).
    pub format: Option<GitSignFormat>,
    /// OpenSSH Ed25519 private key file for `--format ssh|dual` (or set PQVCS_GIT_SSH_KEY).
    pub ssh_key: Option<PathBuf>,
    /// Directory to store companion `.pqsig` files in `--format dual` mode (or set PQVCS_GIT_PQSIG_DIR).
    pub pqsig_dir: Option<PathBuf>,
    /// Positional files (`<sig_file> <payload_file>` for `--verify`, or `[payload_file]` for sign).
    pub files: Vec<PathBuf>,
}

/// Flags for `pqvcs-sign attest`.
#[derive(Debug)]
pub struct AttestArgs {
    /// Subject artifact file to attest.
    pub file: PathBuf,
    /// Predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
    pub predicate_type: String,
    /// Path to a JSON predicate file (optional for `slsa-provenance`, required for other types).
    pub predicate: Option<PathBuf>,
    /// Output `.pqbundle` path (defaults to `<FILE>.intoto.pqbundle`).
    pub out: Option<PathBuf>,
    /// Subject digest hash algorithm.
    pub hash: HashArg,
    /// Subject name to record (defaults to FILE's file name).
    pub name: Option<String>,
    /// Optional source repository URI for synthesized SLSA provenance.
    pub repo: Option<String>,
    /// Optional source revision for synthesized SLSA provenance.
    pub revision: Option<String>,
    /// Optional CI run URI for synthesized SLSA provenance.
    pub run: Option<String>,
    /// Replace an existing output bundle file.
    pub force: bool,
    /// Optional OIDC attestation JSON file to embed in the `.pqbundle`.
    pub oidc_attestation: Option<PathBuf>,
    /// Optional transparency log proof JSON file to embed in the `.pqbundle`.
    pub tlog_proof: Option<PathBuf>,
    /// Optional signed revocation manifest JSON file to embed in the `.pqbundle`.
    pub revocation_file: Option<PathBuf>,
    /// Optional RFC 3161 DER timestamp token file to embed in the `.pqbundle`.
    pub timestamp_token: Option<PathBuf>,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS endpoints (requires `--features https-transport`).
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign verify-attestation`.
#[derive(Debug)]
pub struct VerifyAttestationArgs {
    /// Subject artifact file whose digest must match the attestation.
    pub file: PathBuf,
    /// Path to the `.pqbundle` attestation file.
    pub bundle: PathBuf,
    /// A pinned Key_ID (96 hex characters). Repeat for several.
    pub keys: Vec<KeyIdArg>,
    /// Read pinned Key_IDs from this file. Repeat for several.
    pub key_files: Vec<PathBuf>,
    /// Expected predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
    pub predicate_type: Option<String>,
    /// Expected subject name (if omitted, any subject matching the file digest is accepted).
    pub name: Option<String>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL.
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`).
    pub oidc_repo: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email`).
    pub oidc_subject: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (otherwise uses embedded bundle material).
    pub oidc_attestation: Option<PathBuf>,
    /// Disable online HTTPS OIDC discovery; require `--oidc-jwks` or cached JWKS.
    pub offline: bool,
    /// Optional PEM CA bundle for HTTPS OIDC discovery.
    pub ca_bundle: Option<PathBuf>,
    /// Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens.
    pub tsa_cert: Option<PathBuf>,
    /// Require and pin this transparency log operator Key_ID (96 hex characters).
    pub tlog_key: Option<KeyIdArg>,
    /// Require and pin this transparency log checkpoint Merkle root hash (hex).
    pub tlog_root: Option<String>,
    /// Signed revocation manifest checked offline (in addition to any manifest embedded in the bundle).
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys.
    pub revocation_authorities: Vec<KeyIdArg>,
}
