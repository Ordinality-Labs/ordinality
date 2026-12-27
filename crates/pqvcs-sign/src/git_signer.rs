//! Git `gpg.program` signing and verification adapter (`pqvcs-sign git-signer`).
//!
//! Implements Git's `gpg.program` CLI contract (`-bsau`, `--verify`,
//! `--status-fd`, `--keyid-format`) so developers can sign and verify Git
//! commits and tags with post-quantum `pqvcs-sign` keys (both `default` and
//! `strict` profiles) and see GPG-compatible verification status in Git.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use pqvcs_kernel::artifact::{
    verify_artifact, ArtifactDigest, Claims, SignatureFile, VerifyOptions,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::base64::{decode_standard_whitespace, encode_standard_wrapped};
use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::keys::{
    profile_name, select_existing_signer_key_id_with_env_and_mode, select_signer_with_env_and_mode,
    ProfileArg, SignerBackendArg,
};
use crate::output::OutputMode;
use crate::revocation::{load_revocation_manifest, RevocationManifest};
use crate::sshsig;
use crate::verify::{load_key_file_public, parse_key_id};

#[doc(hidden)]
pub const PGP_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
#[doc(hidden)]
pub const PGP_END: &str = "-----END PGP SIGNATURE-----";
const GIT_OBJECT_CLAIM_NAME: &[u8] = b"git-object";
const ALLOWED_KEYS_VAR: &str = "PQVCS_GIT_ALLOWED_KEYS";
const ALLOWED_KEYS_FILE_VAR: &str = "PQVCS_GIT_ALLOWED_KEYS_FILE";
const REVOCATION_FILE_VAR: &str = "PQVCS_REVOCATION_FILE";
const REVOCATION_AUTHORITIES_VAR: &str = "PQVCS_REVOCATION_AUTHORITIES";
const GIT_PROFILE_VAR: &str = "PQVCS_GIT_PROFILE";
const GIT_FORMAT_VAR: &str = "PQVCS_GIT_FORMAT";
const GIT_SSH_KEY_VAR: &str = "PQVCS_GIT_SSH_KEY";
const GIT_PQSIG_DIR_VAR: &str = "PQVCS_GIT_PQSIG_DIR";
/// Maximum Git commit/tag payload size accepted (4 MiB).
const MAX_GIT_PAYLOAD_LEN: u64 = 4 * 1024 * 1024;
/// Maximum armored signature size accepted (128 KiB).
const MAX_ARMORED_SIG_LEN: u64 = 128 * 1024;

/// Signature format emitted by `pqvcs-sign git-signer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GitSignFormat {
    /// Post-quantum `.pqsig` armored in a PGP block (`gpg.program` mode).
    Pq,
    /// Forge-compatible OpenSSH `SSHSIG` v1 (`gpg.ssh.program` mode).
    Ssh,
    /// Dual mode: emit OpenSSH `SSHSIG` v1 for Git/forge verification plus a companion `.pqsig` file.
    Dual,
}

/// Flags for `pqvcs-sign git-signer` (GPG-compatible `gpg.program` interface).
#[derive(Debug, Args)]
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
    /// Select a signer backend (`software`, Unix-only `os-keychain`, external-helper `pkcs11`, or external-helper/HTTPS-proxy `cloud-kms`).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND")]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for an external signer bridge or Unix-only keychain (`keychain://...`, `pkcs11:...`, `kms://...`).
    #[arg(long = "key-uri", value_name = "URI")]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the signing key must have (`default` or `strict`).
    #[arg(long = "profile", value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Pinned Key_ID allowed when verifying (repeatable).
    #[arg(long = "pin", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub pins: Vec<KeyId>,
    /// File containing allowed Key_IDs when verifying.
    #[arg(long = "pins-file", value_name = "PATH")]
    pub pins_file: Option<PathBuf>,
    /// Signed revocation manifest to check when verifying.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (repeatable).
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyId>,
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

enum StatusTarget {
    None,
    Stdout,
    Stderr,
    File(File),
    #[cfg(debug_assertions)]
    Recorder(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>),
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct StatusSink {
    target: StatusTarget,
    pub buf: Vec<u8>,
}

impl StatusSink {
    pub fn open(fd: Option<u32>) -> Result<Self, ToolError> {
        let target = match fd {
            None => StatusTarget::None,
            Some(1) => StatusTarget::Stdout,
            Some(2) => StatusTarget::Stderr,
            Some(n) => open_extra_fd(n)?,
        };
        Ok(Self {
            target,
            buf: Vec::new(),
        })
    }

    #[cfg(debug_assertions)]
    pub fn with_recorder(recorder: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) -> Self {
        Self {
            target: StatusTarget::Recorder(recorder),
            buf: Vec::new(),
        }
    }

    pub fn write_line(&mut self, line: &str) {
        if matches!(self.target, StatusTarget::None) {
            return;
        }
        self.buf.extend_from_slice(line.as_bytes());
        self.buf.push(b'\n');
    }

    pub fn flush(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        match &mut self.target {
            StatusTarget::None => {}
            StatusTarget::Stdout => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(&self.buf);
                let _ = out.flush();
            }
            StatusTarget::Stderr => {
                let mut err = io::stderr().lock();
                let _ = err.write_all(&self.buf);
                let _ = err.flush();
            }
            StatusTarget::File(file) => {
                let _ = file.write_all(&self.buf);
                let _ = file.flush();
            }
            #[cfg(debug_assertions)]
            StatusTarget::Recorder(chunks) => {
                chunks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(self.buf.clone());
            }
        }
        self.buf.clear();
    }
}

impl Drop for StatusSink {
    fn drop(&mut self) {
        self.flush();
    }
}

fn open_extra_fd(fd: u32) -> Result<StatusTarget, ToolError> {
    let file = pqvcs_platform_signers::win_fd::open_status_fd(fd)
        .map_err(|e| ToolError::GitSigner(format!("failed to open --status-fd={fd}: {e}")))?;
    Ok(StatusTarget::File(file))
}
/// Armors raw `.pqsig` bytes into a PGP signature block recognized by Git.
#[doc(hidden)]
pub fn armor_signature(sig_bytes: &[u8]) -> String {
    let body = encode_standard_wrapped(sig_bytes, 64);
    format!("{PGP_BEGIN}\nVersion: pqvcs-sign\n\n{body}\n{PGP_END}\n")
}

/// Extracts raw `.pqsig` bytes from a PGP-armored signature block.
#[doc(hidden)]
pub fn dearmor_signature(armored: &str) -> Result<Vec<u8>, String> {
    let mut in_block = false;
    let mut in_body = false;
    let mut b64 = String::new();
    for raw_line in armored.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_block {
            if line == PGP_BEGIN {
                in_block = true;
            }
            continue;
        }
        if line == PGP_END {
            return decode_standard_whitespace(&b64)
                .map_err(|e| format!("invalid armor base64: {e}"));
        }
        if !in_body {
            if line.is_empty() {
                in_body = true;
            }
            continue;
        }
        // Skip optional OpenPGP CRC24 line starting with '=' if present.
        if line.starts_with('=') && line.len() == 5 {
            continue;
        }
        b64.push_str(line);
    }
    Err("missing PGP signature armor block".to_owned())
}

fn read_input_bytes(path: Option<&Path>, max_len: u64) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    match path {
        None => {
            let stdin = io::stdin();
            Read::take(stdin.lock(), max_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|source| ToolError::Io {
                    path: PathBuf::from("<stdin>"),
                    source,
                })?;
        }
        Some(p) if p == Path::new("-") => {
            let stdin = io::stdin();
            Read::take(stdin.lock(), max_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|source| ToolError::Io {
                    path: PathBuf::from("<stdin>"),
                    source,
                })?;
        }
        Some(p) => {
            let file = File::open(p).map_err(|source| ToolError::Io {
                path: p.to_path_buf(),
                source,
            })?;
            Read::take(file, max_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|source| ToolError::Io {
                    path: p.to_path_buf(),
                    source,
                })?;
        }
    }
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_len {
        return Err(ToolError::GitSigner(format!(
            "input exceeds maximum size of {max_len} bytes"
        )));
    }
    Ok(out)
}

fn resolve_profile(arg: Option<ProfileArg>) -> Result<Option<Profile>, ToolError> {
    if let Some(p) = arg {
        return Ok(Some(Profile::from(p)));
    }
    let Some(val) = std::env::var_os(GIT_PROFILE_VAR).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let s = val.to_string_lossy();
    match s.as_ref() {
        "default" => Ok(Some(Profile::Default)),
        "strict" => Ok(Some(Profile::Strict)),
        other => Err(ToolError::GitSigner(format!(
            "invalid {GIT_PROFILE_VAR}='{other}' (expected 'default' or 'strict')"
        ))),
    }
}

fn short_key_id_upper(key_id_hex_upper: &str) -> &str {
    key_id_hex_upper.get(..16).unwrap_or(key_id_hex_upper)
}

fn run_sign(args: &GitSignerArgs, status: &mut StatusSink) -> Result<(), ToolError> {
    let profile = resolve_profile(args.profile)?;
    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        profile,
        |name| std::env::var_os(name),
        OutputMode::Quiet,
    )?;
    let payload_path = args.files.first().map(PathBuf::as_path);
    let payload = read_input_bytes(payload_path, MAX_GIT_PAYLOAD_LEN)?;

    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut payload.as_slice()).map_err(
            |source| ToolError::Io {
                path: PathBuf::from("<git-payload>"),
                source,
            },
        )?;
    let now_ms = SystemClock.now();
    let mut claims = Claims::new(now_ms).with_name(GIT_OBJECT_CLAIM_NAME);
    if let Some(user) = &args.local_user
        && !user.is_empty()
    {
        claims = claims.with_source_repository(user.as_bytes());
    }
    let sig_bytes = SignatureFile::sign_with(
        selected.signer.public_key(),
        digest,
        length,
        claims,
        |msg| selected.signer.sign(msg),
    )?
    .encode()?;
    let armored = armor_signature(&sig_bytes);

    match &args.output {
        Some(path) => {
            fs::write(path, armored.as_bytes()).map_err(|source| ToolError::Io {
                path: path.clone(),
                source,
            })?;
        }
        None => {
            let mut out = io::stdout().lock();
            out.write_all(armored.as_bytes())
                .and_then(|()| out.flush())
                .map_err(|source| ToolError::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
        }
    }

    let unix_secs = now_ms / 1000;
    let key_id_upper = hex::encode(selected.signer.key_id().as_bytes()).to_ascii_uppercase();
    status.write_line(&format!(
        "[GNUPG:] SIG_CREATED D 22 10 00 {unix_secs} {key_id_upper}"
    ));
    Ok(())
}

fn resolve_verify_pins(args: &GitSignerArgs) -> Result<Vec<KeyId>, ToolError> {
    let mut pins = args.pins.clone();
    if let Some(path) = &args.pins_file {
        for id in load_key_file_public(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if let Ok(env_keys) = std::env::var(ALLOWED_KEYS_VAR) {
        for token in env_keys.split(|c: char| c.is_whitespace() || c == ',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let id = parse_key_id(trimmed).map_err(ToolError::GitSigner)?;
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if let Some(env_file) = std::env::var_os(ALLOWED_KEYS_FILE_VAR).filter(|v| !v.is_empty()) {
        for id in load_key_file_public(Path::new(&env_file))? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() {
        let profile = resolve_profile(args.profile)?;
        let key_id = select_existing_signer_key_id_with_env_and_mode(
            args.signer_backend,
            args.key_uri.as_deref(),
            args.key_file.as_deref(),
            args.ca_bundle.as_deref(),
            profile,
            |name| std::env::var_os(name),
            OutputMode::Quiet,
        )?;
        pins.push(key_id);
    }
    Ok(pins)
}

fn resolve_revocation_authorities(args: &GitSignerArgs) -> Result<Vec<KeyId>, ToolError> {
    let mut authorities = args.revocation_authorities.clone();
    match std::env::var(REVOCATION_AUTHORITIES_VAR) {
        Ok(env_keys) => {
            for token in env_keys.split(|c: char| c.is_whitespace() || c == ',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let id = parse_key_id(trimmed).map_err(ToolError::GitSigner)?;
                if !authorities.contains(&id) {
                    authorities.push(id);
                }
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(ToolError::GitSigner(format!(
                "{REVOCATION_AUTHORITIES_VAR} is not valid UTF-8"
            )));
        }
    }
    Ok(authorities)
}

fn load_optional_revocations(
    args: &GitSignerArgs,
) -> Result<Option<RevocationManifest>, ToolError> {
    let manifest_path = if let Some(path) = &args.revocation_file {
        Some(path.clone())
    } else {
        std::env::var_os(REVOCATION_FILE_VAR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let Some(path) = manifest_path else {
        return Ok(None);
    };
    let authorities = resolve_revocation_authorities(args)?;
    load_revocation_manifest(&path, &authorities).map(Some)
}

fn run_verify(args: &GitSignerArgs, status: &mut StatusSink) -> Result<(), ToolError> {
    let sig_file_path = args.files.first().ok_or_else(|| {
        ToolError::GitSigner("--verify requires a signature file path".to_owned())
    })?;
    let payload_path = args.files.get(1).map(PathBuf::as_path);

    let sig_raw = read_input_bytes(Some(sig_file_path), MAX_ARMORED_SIG_LEN)?;
    let payload = read_input_bytes(payload_path, MAX_GIT_PAYLOAD_LEN)?;

    let sig_text = std::str::from_utf8(&sig_raw).map_err(|_| {
        status.write_line("[GNUPG:] NEWSIG");
        status.write_line("[GNUPG:] BADSIG 0000000000000000 invalid-utf8-signature");
        ToolError::GitSigner("signature file is not valid UTF-8".to_owned())
    })?;
    let sig_bytes = match dearmor_signature(sig_text) {
        Ok(b) => b,
        Err(reason) => {
            status.write_line("[GNUPG:] NEWSIG");
            status.write_line("[GNUPG:] BADSIG 0000000000000000 malformed-signature");
            return Err(ToolError::GitSigner(reason));
        }
    };

    let pins = match resolve_verify_pins(args) {
        Ok(p) => p,
        Err(e) => {
            status.write_line("[GNUPG:] NEWSIG");
            status.write_line("[GNUPG:] BADSIG 0000000000000000 no-allowed-keys");
            return Err(e);
        }
    };
    let revocations = match load_optional_revocations(args) {
        Ok(r) => r,
        Err(e) => {
            status.write_line("[GNUPG:] NEWSIG");
            status.write_line("[GNUPG:] BADSIG 0000000000000000 revocation-manifest-error");
            return Err(e);
        }
    };
    let profile = resolve_profile(args.profile)?;
    let opts = VerifyOptions {
        pins: &pins,
        profile,
        digest_pin: None,
        expected_name: GIT_OBJECT_CLAIM_NAME,
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };

    status.write_line("[GNUPG:] NEWSIG");
    let verified = match verify_artifact(&sig_bytes, &mut payload.as_slice(), &opts) {
        Ok(v) => v,
        Err(e) => {
            let bad_key = match &e {
                pqvcs_kernel::ArtifactError::KeyNotPinned { signer } => {
                    let h = hex::encode(signer.as_bytes()).to_ascii_uppercase();
                    short_key_id_upper(&h).to_owned()
                }
                _ => "0000000000000000".to_owned(),
            };
            status.write_line(&format!("[GNUPG:] BADSIG {bad_key} pqvcs-sign"));
            return Err(ToolError::Verify(e));
        }
    };

    let key_id_upper = hex::encode(verified.key_id.as_bytes()).to_ascii_uppercase();
    let short_id = short_key_id_upper(&key_id_upper);
    let signer_label = verified
        .claims
        .source_repository
        .as_deref()
        .map(escape)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pqvcs-sign key {short_id}"));

    if let Some(ref manifest) = revocations
        && let Err(e) = manifest.check_not_revoked(&verified.key_id)
    {
        status.write_line(&format!("[GNUPG:] BADSIG {short_id} {signer_label}"));
        return Err(e);
    }

    let utc = utc_time(verified.claims.signing_time);
    let date_part = utc.get(..10).unwrap_or("1970-01-01");
    let unix_secs = verified.claims.signing_time / 1000;

    status.write_line(&format!("[GNUPG:] GOODSIG {short_id} {signer_label}"));
    status.write_line(&format!(
        "[GNUPG:] VALIDSIG {key_id_upper} {date_part} {unix_secs} 0 4 0 22 10 00 {key_id_upper}"
    ));
    status.write_line("[GNUPG:] TRUST_ULTIMATE 0 pgp");
    status.flush();

    crate::errln!(
        "pqvcs-sign: Good signature from {signer_label} [key {}] ({})",
        hex::encode(verified.key_id.as_bytes()),
        profile_name(verified.profile)
    );
    Ok(())
}

fn resolve_git_format(arg: Option<GitSignFormat>) -> Result<GitSignFormat, ToolError> {
    if let Some(f) = arg {
        return Ok(f);
    }
    let Some(val) = std::env::var_os(GIT_FORMAT_VAR).filter(|v| !v.is_empty()) else {
        return Ok(GitSignFormat::Pq);
    };
    match val.to_string_lossy().as_ref() {
        "pq" => Ok(GitSignFormat::Pq),
        "ssh" => Ok(GitSignFormat::Ssh),
        "dual" => Ok(GitSignFormat::Dual),
        other => Err(ToolError::GitSigner(format!(
            "invalid {GIT_FORMAT_VAR}='{other}' (expected 'pq', 'ssh', or 'dual')"
        ))),
    }
}

#[derive(Default)]
struct CompanionPqSigOptions<'a> {
    local_user: Option<&'a str>,
    signer_backend: Option<SignerBackendArg>,
    key_uri: Option<&'a str>,
    key_file: Option<&'a Path>,
    ca_bundle: Option<&'a Path>,
    profile: Option<Profile>,
}

fn write_companion_pqsig(
    payload: &[u8],
    pqsig_dir: &Path,
    opts: &CompanionPqSigOptions<'_>,
) -> Result<PathBuf, ToolError> {
    let selected = select_signer_with_env_and_mode(
        opts.signer_backend,
        opts.key_uri,
        opts.key_file,
        opts.ca_bundle,
        opts.profile,
        |name| std::env::var_os(name),
        OutputMode::Quiet,
    )?;
    let mut reader = payload;
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut reader).map_err(|source| {
            ToolError::Io {
                path: PathBuf::from("<git-payload>"),
                source,
            }
        })?;
    let now_ms = SystemClock.now();
    let mut claims = Claims::new(now_ms).with_name(GIT_OBJECT_CLAIM_NAME);
    if let Some(user) = opts.local_user
        && !user.is_empty()
    {
        claims = claims.with_source_repository(user.as_bytes());
    }
    let sig_bytes = SignatureFile::sign_with(
        selected.signer.public_key(),
        digest,
        length,
        claims,
        |msg| selected.signer.sign(msg),
    )?
    .encode()?;
    fs::create_dir_all(pqsig_dir).map_err(|source| ToolError::Io {
        path: pqsig_dir.to_path_buf(),
        source,
    })?;
    let name = format!("{}.pqsig", hex::encode(sha256_digest(payload)));
    let out_path = pqsig_dir.join(name);
    fs::write(&out_path, &sig_bytes).map_err(|source| ToolError::Io {
        path: out_path.clone(),
        source,
    })?;
    Ok(out_path)
}

/// Runs `pqvcs-sign git-signer` in `ssh-keygen -Y ...` compatibility mode for
/// Git's `gpg.ssh.program` interface (`sign`, `verify`, `find-principals`,
/// `check-novalidate`).
pub(crate) fn run_ssh_keygen_compat(raw_args: &[OsString]) -> Result<(), ToolError> {
    let mut op: Option<String> = None;
    let mut namespace = "git".to_owned();
    let mut file_arg: Option<PathBuf> = None;
    let mut sig_file: Option<PathBuf> = None;
    let mut principal: Option<String> = None;
    let mut positionals: Vec<PathBuf> = Vec::new();

    let mut idx = 0usize;
    while idx < raw_args.len() {
        let Some(tok) = raw_args.get(idx) else {
            break;
        };
        let s = tok.to_string_lossy();
        match s.as_ref() {
            "-Y" => {
                idx = idx.saturating_add(1);
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| ToolError::GitSigner("missing operation after -Y".to_owned()))?;
                op = Some(val.to_string_lossy().into_owned());
            }
            "-n" => {
                idx = idx.saturating_add(1);
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| ToolError::GitSigner("missing namespace after -n".to_owned()))?;
                namespace = val.to_string_lossy().into_owned();
            }
            "-f" => {
                idx = idx.saturating_add(1);
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| ToolError::GitSigner("missing file path after -f".to_owned()))?;
                file_arg = Some(PathBuf::from(val));
            }
            "-s" => {
                idx = idx.saturating_add(1);
                let val = raw_args.get(idx).ok_or_else(|| {
                    ToolError::GitSigner("missing signature file path after -s".to_owned())
                })?;
                sig_file = Some(PathBuf::from(val));
            }
            "-I" => {
                idx = idx.saturating_add(1);
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| ToolError::GitSigner("missing principal after -I".to_owned()))?;
                principal = Some(val.to_string_lossy().into_owned());
            }
            "-O" => {
                // Ignore ssh-keygen option flags (e.g. -O hashalg=sha512).
                idx = idx.saturating_add(1);
            }
            other if other.starts_with('-') => {
                // Ignore benign flags such as -q / -U.
            }
            _ => {
                positionals.push(PathBuf::from(tok));
            }
        }
        idx = idx.saturating_add(1);
    }

    match op.as_deref() {
        Some("sign") => {
            let key_path = file_arg
                .or_else(|| std::env::var_os(GIT_SSH_KEY_VAR).map(PathBuf::from))
                .ok_or_else(|| {
                    ToolError::GitSigner(
                        "-Y sign requires -f <ssh_private_key> or PQVCS_GIT_SSH_KEY".to_owned(),
                    )
                })?;
            let key = sshsig::load_openssh_ed25519_private_key(&key_path)
                .map_err(ToolError::GitSigner)?;
            let payload_path = positionals.first().map(PathBuf::as_path);
            let payload = read_input_bytes(payload_path, MAX_GIT_PAYLOAD_LEN)?;
            let armored =
                sshsig::sign_sshsig(&key, &namespace, &payload).map_err(ToolError::GitSigner)?;

            match payload_path {
                Some(p) if p != Path::new("-") => {
                    let mut sig_out = p.as_os_str().to_os_string();
                    sig_out.push(".sig");
                    let sig_path = PathBuf::from(sig_out);
                    fs::write(&sig_path, armored.as_bytes()).map_err(|source| ToolError::Io {
                        path: sig_path,
                        source,
                    })?;
                }
                _ => {
                    let mut out = io::stdout().lock();
                    out.write_all(armored.as_bytes())
                        .and_then(|()| out.flush())
                        .map_err(|source| ToolError::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        })?;
                }
            }

            let format = resolve_git_format(None)?;
            let pqsig_dir = std::env::var_os(GIT_PQSIG_DIR_VAR)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            if format == GitSignFormat::Dual || pqsig_dir.is_some() {
                let dir = pqsig_dir.unwrap_or_else(|| PathBuf::from(".git/pqvcs-sigs"));
                let profile = resolve_profile(None)?;
                let _ = write_companion_pqsig(
                    &payload,
                    &dir,
                    &CompanionPqSigOptions {
                        profile,
                        ..CompanionPqSigOptions::default()
                    },
                )?;
            }
            Ok(())
        }
        Some("find-principals") => {
            let allowed_path = file_arg.ok_or_else(|| {
                ToolError::GitSigner("-Y find-principals requires -f <allowed_signers>".to_owned())
            })?;
            let sig_path = sig_file.ok_or_else(|| {
                ToolError::GitSigner("-Y find-principals requires -s <sig_file>".to_owned())
            })?;
            let sig_raw = read_input_bytes(Some(&sig_path), MAX_ARMORED_SIG_LEN)?;
            let sig_text = std::str::from_utf8(&sig_raw)
                .map_err(|_| ToolError::GitSigner("SSH signature is not UTF-8".to_owned()))?;
            let parsed = sshsig::parse_sshsig(sig_text).map_err(ToolError::GitSigner)?;
            let allowed_text =
                fs::read_to_string(&allowed_path).map_err(|source| ToolError::Io {
                    path: allowed_path,
                    source,
                })?;
            let entries = sshsig::parse_allowed_signers(&allowed_text);
            let mut matched = Vec::new();
            for entry in entries {
                if entry.pubkey == parsed.pubkey {
                    for p in entry.principals {
                        if !matched.contains(&p) {
                            matched.push(p);
                        }
                    }
                }
            }
            if matched.is_empty() {
                return Err(ToolError::GitSigner(
                    "no matching principal found in allowed_signers".to_owned(),
                ));
            }
            let mut out = io::stdout().lock();
            for p in matched {
                let _ = writeln!(out, "{p}");
            }
            let _ = out.flush();
            Ok(())
        }
        Some("verify") => {
            let allowed_path = file_arg.ok_or_else(|| {
                ToolError::GitSigner("-Y verify requires -f <allowed_signers>".to_owned())
            })?;
            let sig_path = sig_file.ok_or_else(|| {
                ToolError::GitSigner("-Y verify requires -s <sig_file>".to_owned())
            })?;
            let want_principal = principal.ok_or_else(|| {
                ToolError::GitSigner("-Y verify requires -I <principal>".to_owned())
            })?;
            let sig_raw = read_input_bytes(Some(&sig_path), MAX_ARMORED_SIG_LEN)?;
            let sig_text = std::str::from_utf8(&sig_raw)
                .map_err(|_| ToolError::GitSigner("SSH signature is not UTF-8".to_owned()))?;
            let parsed = sshsig::parse_sshsig(sig_text).map_err(ToolError::GitSigner)?;
            let payload = read_input_bytes(None, MAX_GIT_PAYLOAD_LEN)?;
            sshsig::verify_sshsig(&parsed, &namespace, &payload).map_err(ToolError::GitSigner)?;

            let allowed_text =
                fs::read_to_string(&allowed_path).map_err(|source| ToolError::Io {
                    path: allowed_path,
                    source,
                })?;
            let entries = sshsig::parse_allowed_signers(&allowed_text);
            let authorized = entries.iter().any(|entry| {
                entry.pubkey == parsed.pubkey
                    && entry.principals.iter().any(|p| p == &want_principal)
                    && entry
                        .namespaces
                        .as_ref()
                        .is_none_or(|ns_list| ns_list.iter().any(|n| n == &namespace))
            });
            if !authorized {
                return Err(ToolError::GitSigner(format!(
                    "signer key is not authorized for principal '{want_principal}' in namespace '{namespace}'"
                )));
            }
            let fp = sshsig::ssh_fingerprint_sha256(&parsed.pubkey_blob);
            let mut out = io::stdout().lock();
            let _ = writeln!(
                out,
                "Good \"{namespace}\" signature for {want_principal} with ED25519 key {fp}"
            );
            let _ = out.flush();
            Ok(())
        }
        Some("check-novalidate") => {
            let sig_path = sig_file.ok_or_else(|| {
                ToolError::GitSigner("-Y check-novalidate requires -s <sig_file>".to_owned())
            })?;
            let sig_raw = read_input_bytes(Some(&sig_path), MAX_ARMORED_SIG_LEN)?;
            let sig_text = std::str::from_utf8(&sig_raw)
                .map_err(|_| ToolError::GitSigner("SSH signature is not UTF-8".to_owned()))?;
            let parsed = sshsig::parse_sshsig(sig_text).map_err(ToolError::GitSigner)?;
            let payload = read_input_bytes(None, MAX_GIT_PAYLOAD_LEN)?;
            sshsig::verify_sshsig(&parsed, &namespace, &payload).map_err(ToolError::GitSigner)?;
            let fp = sshsig::ssh_fingerprint_sha256(&parsed.pubkey_blob);
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "Good \"{namespace}\" signature with ED25519 key {fp}");
            let _ = out.flush();
            Ok(())
        }
        other => Err(ToolError::GitSigner(format!(
            "unsupported ssh-keygen -Y operation '{}'",
            other.unwrap_or("(none)")
        ))),
    }
}

/// Runs `pqvcs-sign git-signer`.
pub(crate) fn git_signer_with_mode(
    args: &GitSignerArgs,
    _mode: OutputMode,
) -> Result<(), ToolError> {
    let mut status = StatusSink::open(args.status_fd)?;
    let result = if args.verify {
        run_verify(args, &mut status)
    } else if args.sign || args.detach_sign || args.armor {
        let format = resolve_git_format(args.format)?;
        match format {
            GitSignFormat::Pq => run_sign(args, &mut status),
            GitSignFormat::Ssh | GitSignFormat::Dual => {
                let ssh_key_path = args
                    .ssh_key
                    .clone()
                    .or_else(|| std::env::var_os(GIT_SSH_KEY_VAR).map(PathBuf::from))
                    .ok_or_else(|| {
                        ToolError::GitSigner(
                            "--format ssh|dual requires --ssh-key <PATH> or PQVCS_GIT_SSH_KEY"
                                .to_owned(),
                        )
                    })?;
                let key = sshsig::load_openssh_ed25519_private_key(&ssh_key_path)
                    .map_err(ToolError::GitSigner)?;
                let payload_path = args.files.first().map(PathBuf::as_path);
                let payload = read_input_bytes(payload_path, MAX_GIT_PAYLOAD_LEN)?;
                let armored =
                    sshsig::sign_sshsig(&key, "git", &payload).map_err(ToolError::GitSigner)?;
                match &args.output {
                    Some(path) => {
                        fs::write(path, armored.as_bytes()).map_err(|source| ToolError::Io {
                            path: path.clone(),
                            source,
                        })?;
                    }
                    None => {
                        let mut out = io::stdout().lock();
                        out.write_all(armored.as_bytes())
                            .and_then(|()| out.flush())
                            .map_err(|source| ToolError::Io {
                                path: PathBuf::from("<stdout>"),
                                source,
                            })?;
                    }
                }
                if format == GitSignFormat::Dual {
                    let dir = args
                        .pqsig_dir
                        .clone()
                        .or_else(|| std::env::var_os(GIT_PQSIG_DIR_VAR).map(PathBuf::from))
                        .unwrap_or_else(|| PathBuf::from(".git/pqvcs-sigs"));
                    let profile = resolve_profile(args.profile)?;
                    let _ = write_companion_pqsig(
                        &payload,
                        &dir,
                        &CompanionPqSigOptions {
                            local_user: args.local_user.as_deref(),
                            signer_backend: args.signer_backend,
                            key_uri: args.key_uri.as_deref(),
                            key_file: args.key_file.as_deref(),
                            ca_bundle: args.ca_bundle.as_deref(),
                            profile,
                        },
                    )?;
                }
                Ok(())
            }
        }
    } else {
        Err(ToolError::GitSigner(
            "expected signing flags (-bsau), --verify, or -Y <op>".to_owned(),
        ))
    };
    status.flush();
    result
}
