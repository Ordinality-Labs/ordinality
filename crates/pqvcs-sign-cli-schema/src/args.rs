//! Pure `clap::Args` and `clap::Subcommand` definitions for every `pqvcs-sign`
//! command.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::types::{
    parse_digest, parse_key_id, parse_repo, parse_secret_name, ArtifactDigestArg, GitSignFormat,
    HashArg, KeyIdArg, ProfileArg, SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP,
};

/// Flags for `pqvcs-sign sign`.
#[derive(Debug, PartialEq, Eq, Args)]
pub struct SignArgs {
    /// The files to sign.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// Write the .pqsig files here instead of next to each file.
    #[arg(long, value_name = "D")]
    pub out_dir: Option<PathBuf>,
    /// The artifact digest's hash algorithm.
    #[arg(long, value_enum, value_name = "ALG", default_value = "sha384")]
    pub hash: HashArg,
    /// The artifact name to sign, instead of the file name (one input only).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,
    /// Source repository claim.
    #[arg(long, value_name = "R")]
    pub repo: Option<String>,
    /// Source revision claim.
    #[arg(long, value_name = "V")]
    pub revision: Option<String>,
    /// Release tag claim.
    #[arg(long, value_name = "T")]
    pub tag: Option<String>,
    /// CI run claim.
    #[arg(long, value_name = "U")]
    pub run: Option<String>,
    /// Replace existing .pqsig files.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Submit signed statements to this HTTPS transparency log and write <FILE>.pqsig.tlog.json (or set PQVCS_TLOG_URL; requires `--features https-transport`).
    #[arg(long = "tlog-url", value_name = "URL")]
    pub tlog_url: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints (requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Write one self-contained `.pqbundle` (`ordinality.bundle.v1`) per file instead of separate `.pqsig` / `.tlog.json` sidecars.
    #[arg(long)]
    pub bundle: bool,
    /// Optional OIDC attestation JSON file to embed when `--bundle` is set.
    #[arg(long = "oidc-attestation", value_name = "PATH", requires = "bundle")]
    pub oidc_attestation: Option<PathBuf>,
    /// Optional signed revocation manifest JSON file to embed when `--bundle` is set.
    #[arg(long = "revocation-file", value_name = "PATH", requires = "bundle")]
    pub revocation_file: Option<PathBuf>,
    /// Optional RFC 3161 DER timestamp token file to embed when `--bundle` is set.
    #[arg(long = "timestamp-token", value_name = "PATH", requires = "bundle")]
    pub timestamp_token: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign verify`.
#[derive(Debug, PartialEq, Eq, Args)]
pub struct VerifyArgs {
    /// The files to verify.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// A Key_ID the project publishes (96 hex characters). Repeat for several.
    #[arg(
        long = "key",
        value_name = "KEY_ID",
        value_parser = parse_key_id,
        required_unless_present_any = ["key_files", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub keys: Vec<KeyIdArg>,
    /// Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present_any = ["keys", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub key_files: Vec<PathBuf>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL (default: GitHub Actions; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
    #[arg(long = "oidc-issuer", value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
    #[arg(long = "oidc-repo", value_name = "OWNER/NAME")]
    pub oidc_repo: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim).
    #[arg(long = "oidc-subject", value_name = "SUBJECT")]
    pub oidc_subject: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    #[arg(long = "oidc-jwks", value_name = "PATH")]
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (default: <FILE>.pqsig.oidc.json or oidc-attestation.json).
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Disable online HTTPS OIDC discovery (which requires `--features https-transport`); require explicit --oidc-jwks or cached JWKS.
    #[arg(long)]
    pub offline: bool,
    /// Optional PEM CA bundle for HTTPS OIDC discovery (or set PQVCS_CA_BUNDLE; requires `--features https-transport`).
    #[arg(long, value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Explicit transparency log proof file (requires --tlog-key or --tlog-root; default: <FILE>.pqsig.tlog.json when pinned; one input only).
    #[arg(long = "tlog-proof", value_name = "PATH")]
    pub tlog_proof: Option<PathBuf>,
    /// Require and pin this transparency log operator Key_ID (96 hex characters).
    #[arg(long = "tlog-key", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub tlog_key: Option<KeyIdArg>,
    /// Require and pin this transparency log checkpoint Merkle root hash (hex).
    #[arg(long = "tlog-root", value_name = "HEX")]
    pub tlog_root: Option<String>,
    /// Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens (or set PQVCS_TSA_CERT_FILE).
    #[arg(long = "tsa-cert", value_name = "PATH")]
    pub tsa_cert: Option<PathBuf>,
    /// Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex chars). Repeat for several.
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyIdArg>,
    /// The signature file (default: FILE.pqsig; one input only).
    #[arg(long, value_name = "S", conflicts_with_all = ["sig_dir", "bundle"])]
    pub sig: Option<PathBuf>,
    /// Look for .pqsig files in this directory instead of next to each file.
    #[arg(long, value_name = "D", conflicts_with_all = ["sig", "bundle"])]
    pub sig_dir: Option<PathBuf>,
    /// Single-file offline verification bundle (`<FILE>.pqbundle`; one input only).
    #[arg(long, value_name = "PATH", conflicts_with_all = ["sig", "sig_dir"])]
    pub bundle: Option<PathBuf>,
    /// Also require this digest, as sha384:<hex> or sha512:<hex> (one input only).
    #[arg(long, value_name = "D", value_parser = parse_digest)]
    pub digest: Option<ArtifactDigestArg>,
    /// The profile the signature must use.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// The signed name to expect, instead of FILE's file name (one input only).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,
    /// The signed source repository to expect.
    #[arg(long, value_name = "R")]
    pub repo: Option<String>,
    /// The signed source revision to expect.
    #[arg(long, value_name = "V")]
    pub revision: Option<String>,
    /// The signed release tag to expect.
    #[arg(long, value_name = "T")]
    pub tag: Option<String>,
    /// The signed CI run to expect.
    #[arg(long, value_name = "U")]
    pub run: Option<String>,
}

/// Flags for `pqvcs-sign inspect`.
#[derive(Debug, PartialEq, Eq, Args)]
pub struct InspectArgs {
    /// The .pqsig or .pqbundle file to show.
    #[arg(value_name = "FILE")]
    pub signature: PathBuf,
}

/// Flags for `pqvcs-sign key` without nested lifecycle subcommands, used by
/// two-stage lazy dispatch so `pqvcs-sign key` avoids constructing child
/// subcommand parsers when no child is requested.
#[derive(Debug, Args)]
pub struct KeyBaseArgs {
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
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
#[derive(Debug, Args)]
pub struct KeyArgs {
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Optional key lifecycle subcommand (`rotate`, `revoke`, `attest-oidc`).
    #[command(subcommand)]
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
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Rotate a signing key, generating a replacement key and signed rotation manifest.
    Rotate(KeyRotateArgs),
    /// Revoke a signing key, emitting or updating a signed revocation manifest.
    Revoke(KeyRevokeArgs),
    /// Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp.
    AttestOidc(AttestOidcArgs),
}

/// Flags for `pqvcs-sign key revoke`.
#[derive(Debug, Args)]
pub struct KeyRevokeArgs {
    /// Path to write or update the signed revocation manifest.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Key_ID to revoke (96 hex chars; defaults to the signing key's own Key_ID).
    #[arg(long, value_name = "KEY_ID", value_parser = parse_key_id)]
    pub target_key: Option<KeyIdArg>,
    /// Optional replacement Key_ID (96 hex chars).
    #[arg(long, value_name = "KEY_ID", value_parser = parse_key_id)]
    pub replacement_key: Option<KeyIdArg>,
    /// Human-readable revocation reason.
    #[arg(long, value_name = "REASON", default_value = "key_compromise")]
    pub reason: String,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the signing key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign key rotate`.
#[derive(Debug, Args)]
pub struct KeyRotateArgs {
    /// Path to write the newly generated replacement key (must not exist).
    #[arg(long, value_name = "PATH")]
    pub new_key_out: PathBuf,
    /// Path to write or update the signed rotation/revocation manifest.
    #[arg(long, value_name = "PATH")]
    pub manifest_out: PathBuf,
    /// Human-readable rotation reason.
    #[arg(long, value_name = "REASON", default_value = "superseded")]
    pub reason: String,
    /// Existing key file to rotate instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Profile for the new replacement key (defaults to the existing key's profile).
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign key attest-oidc`.
#[derive(Debug, Args)]
pub struct AttestOidcArgs {
    /// Path to write the signed OIDC attestation JSON file.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Optional path to a DER-encoded RFC 3161 timestamp response/token to bind.
    #[arg(long, value_name = "PATH", conflicts_with = "tsa_url")]
    pub timestamp_token: Option<PathBuf>,
    /// Fetch an RFC 3161 timestamp token over HTTPS from this TSA URL (or set PQVCS_TSA_URL).
    #[arg(
        long = "tsa-url",
        value_name = "URL",
        conflicts_with = "timestamp_token"
    )]
    pub tsa_url: Option<String>,
    /// Optional trusted RFC 3161 TSA certificate (PEM or DER) to verify the fetched/bound timestamp (or set PQVCS_TSA_CERT_FILE).
    #[arg(long = "tsa-cert", value_name = "PATH")]
    pub tsa_cert: Option<PathBuf>,
    /// Run an interactive browser OIDC Authorization Code + PKCE (S256) login instead of reading PQVCS_OIDC_TOKEN.
    #[arg(long)]
    pub interactive: bool,
    /// OIDC issuer URL for interactive PKCE login (or set PQVCS_OIDC_ISSUER).
    #[arg(long = "oidc-issuer", value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// OIDC client ID for interactive PKCE login (or set PQVCS_OIDC_CLIENT_ID).
    #[arg(long = "oidc-client-id", value_name = "ID")]
    pub oidc_client_id: Option<String>,
    /// Localhost callback port for interactive PKCE login (0 selects an ephemeral port).
    #[arg(long = "oidc-redirect-port", value_name = "PORT", default_value_t = 0)]
    pub oidc_redirect_port: u16,
    /// Print the interactive OIDC login URL instead of automatically launching a browser.
    #[arg(long = "no-browser")]
    pub no_browser: bool,
    /// Use the ephemeral key in this file instead of PQVCS_SIGNING_KEY.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long, value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long, value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Optional PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`, or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`).
    #[arg(long, value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the ephemeral key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign setup-ci`.
#[derive(Debug, Args)]
pub struct SetupCiArgs {
    /// The GitHub repository, as owner/name.
    #[arg(long, value_name = "OWNER/NAME", value_parser = parse_repo)]
    pub repo: String,
    /// The Actions secret's name (default PQVCS_SIGNING_KEY).
    #[arg(long, value_name = "N", value_parser = parse_secret_name)]
    pub secret_name: Option<String>,
    /// The new key's profile (default: default).
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Replace an existing secret of the same name. Destroys the old key for good.
    #[arg(long)]
    pub replace: bool,
    /// Print the secret to standard output instead of running gh.
    #[arg(long, conflicts_with_all = ["json", "quiet"])]
    pub print_secret: bool,
}

/// Flags for `pqvcs-sign keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// The new key file. Must not exist.
    #[arg(
        short = 'o',
        long = "output",
        visible_alias = "out",
        value_name = "PATH"
    )]
    pub out: PathBuf,
    /// The new key's profile (default: default).
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign git-signer` (GPG-compatible `gpg.program` interface).
#[derive(Debug, PartialEq, Eq, Args)]
pub struct GitSignerArgs {
    /// Create a detached signature (Git passes `-b` / `-bsau`).
    #[arg(short = 'b', long = "detach-sign")]
    pub detach_sign: bool,
    /// Make a signature (Git passes `-s` / `-bsau`).
    #[arg(short = 's', long = "sign")]
    pub sign: bool,
    /// Create ASCII-armored output (Git passes `-a` / `-bsau`).
    #[arg(short = 'a', long = "armor")]
    pub armor: bool,
    /// Signer user ID or key identifier (Git passes `-u <user>`).
    #[arg(short = 'u', long = "local-user", value_name = "USER")]
    pub local_user: Option<String>,
    /// Verify a detached signature (`--verify <sig-file> [payload-file|-]`).
    #[arg(long = "verify")]
    pub verify: bool,
    /// File descriptor number for GPG `[GNUPG:]` status lines (e.g. `1` or `2`).
    #[arg(long = "status-fd", value_name = "FD")]
    pub status_fd: Option<u32>,
    /// Accepted for GPG compatibility (`--keyid-format=long`).
    #[arg(long = "keyid-format", value_name = "FMT")]
    pub keyid_format: Option<String>,
    /// Write signature output to this file instead of stdout.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Accepted for GPG compatibility.
    #[arg(long = "batch")]
    pub batch: bool,
    /// Accepted for GPG compatibility.
    #[arg(long = "no-tty")]
    pub no_tty: bool,
    /// Accepted for GPG compatibility.
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
    /// Accepted for GPG compatibility.
    #[arg(long = "yes")]
    pub yes: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long = "key-file", value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the signing key must have (`default` or `strict`).
    #[arg(long = "profile", value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Pinned Key_ID allowed when verifying (repeatable).
    #[arg(long = "pin", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub pins: Vec<KeyIdArg>,
    /// File containing allowed Key_IDs when verifying.
    #[arg(long = "pins-file", value_name = "PATH")]
    pub pins_file: Option<PathBuf>,
    /// Signed revocation manifest to check when verifying.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (repeatable).
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyIdArg>,
    /// Signature format (`pq`, `ssh`, or `dual`; or set PQVCS_GIT_FORMAT).
    #[arg(long = "format", value_enum, value_name = "FMT")]
    pub format: Option<GitSignFormat>,
    /// OpenSSH Ed25519 private key file for `--format ssh|dual` (or set PQVCS_GIT_SSH_KEY).
    #[arg(long = "ssh-key", value_name = "PATH")]
    pub ssh_key: Option<PathBuf>,
    /// Directory to store companion `.pqsig` files in `--format dual` mode (or set PQVCS_GIT_PQSIG_DIR).
    #[arg(long = "pqsig-dir", value_name = "DIR")]
    pub pqsig_dir: Option<PathBuf>,
    /// Positional files (`<sig_file> <payload_file>` for `--verify`, or `[payload_file]` for sign).
    #[arg(value_name = "FILES")]
    pub files: Vec<PathBuf>,
}

/// Flags for `pqvcs-sign attest`.
#[derive(Debug, Args)]
pub struct AttestArgs {
    /// Subject artifact file to attest.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
    #[arg(
        long = "predicate-type",
        value_name = "TYPE",
        default_value = "slsa-provenance"
    )]
    pub predicate_type: String,
    /// Path to a JSON predicate file (optional for `slsa-provenance`, required for other types).
    #[arg(long = "predicate", value_name = "PATH")]
    pub predicate: Option<PathBuf>,
    /// Output `.pqbundle` path (defaults to `<FILE>.intoto.pqbundle`).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Subject digest hash algorithm.
    #[arg(long, value_enum, value_name = "ALG", default_value = "sha384")]
    pub hash: HashArg,
    /// Subject name to record (defaults to FILE's file name).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Optional source repository URI for synthesized SLSA provenance.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Optional source revision for synthesized SLSA provenance.
    #[arg(long, value_name = "REV")]
    pub revision: Option<String>,
    /// Optional CI run URI for synthesized SLSA provenance.
    #[arg(long, value_name = "RUN")]
    pub run: Option<String>,
    /// Replace an existing output bundle file.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Optional OIDC attestation JSON file to embed in the `.pqbundle`.
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Optional transparency log proof JSON file to embed in the `.pqbundle`.
    #[arg(long = "tlog-proof", value_name = "PATH")]
    pub tlog_proof: Option<PathBuf>,
    /// Optional signed revocation manifest JSON file to embed in the `.pqbundle`.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Optional RFC 3161 DER timestamp token file to embed in the `.pqbundle`.
    #[arg(long = "timestamp-token", value_name = "PATH")]
    pub timestamp_token: Option<PathBuf>,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS endpoints (requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign verify-attestation`.
#[derive(Debug, Args)]
pub struct VerifyAttestationArgs {
    /// Subject artifact file whose digest must match the attestation.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Path to the `.pqbundle` attestation file.
    #[arg(long = "bundle", value_name = "PATH")]
    pub bundle: PathBuf,
    /// A pinned Key_ID (96 hex characters). Repeat for several.
    #[arg(
        long = "key",
        value_name = "KEY_ID",
        value_parser = parse_key_id,
        required_unless_present_any = ["key_files", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub keys: Vec<KeyIdArg>,
    /// Read pinned Key_IDs from this file. Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present_any = ["keys", "oidc_repo", "oidc_issuer", "oidc_subject"]
    )]
    pub key_files: Vec<PathBuf>,
    /// Expected predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
    #[arg(long = "predicate-type", value_name = "TYPE")]
    pub predicate_type: Option<String>,
    /// Expected subject name (if omitted, any subject matching the file digest is accepted).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Verify an OIDC-attested ephemeral key issued by this issuer URL.
    #[arg(long = "oidc-issuer", value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`).
    #[arg(long = "oidc-repo", value_name = "OWNER/NAME")]
    pub oidc_repo: Option<String>,
    /// Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email`).
    #[arg(long = "oidc-subject", value_name = "SUBJECT")]
    pub oidc_subject: Option<String>,
    /// Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE).
    #[arg(long = "oidc-jwks", value_name = "PATH")]
    pub oidc_jwks: Option<PathBuf>,
    /// Explicit OIDC attestation file (otherwise uses embedded bundle material).
    #[arg(long = "oidc-attestation", value_name = "PATH")]
    pub oidc_attestation: Option<PathBuf>,
    /// Disable online HTTPS OIDC discovery; require `--oidc-jwks` or cached JWKS.
    #[arg(long)]
    pub offline: bool,
    /// Optional PEM CA bundle for HTTPS OIDC discovery.
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens.
    #[arg(long = "tsa-cert", value_name = "PATH")]
    pub tsa_cert: Option<PathBuf>,
    /// Require and pin this transparency log operator Key_ID (96 hex characters).
    #[arg(long = "tlog-key", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub tlog_key: Option<KeyIdArg>,
    /// Require and pin this transparency log checkpoint Merkle root hash (hex).
    #[arg(long = "tlog-root", value_name = "HEX")]
    pub tlog_root: Option<String>,
    /// Signed revocation manifest checked offline (in addition to any manifest embedded in the bundle).
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys.
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyIdArg>,
}
