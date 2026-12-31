//! `ord git setup-signing`: configure forge-compatible SSH (or dual SSH + `.pqsig`)
//! Git commit/tag signing backed by `pqvcs-sign`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_kernel::crypto::jws::{random_bytes, Ed25519SigningKey};

use crate::commands::RunContext;
use crate::CliError;

const OPENSSH_KEY_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_KEY_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const OPENSSH_AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
const KEY_TYPE_ED25519: &str = "ssh-ed25519";
const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Git signing mode configured by `ord git setup-signing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SetupSigningFormat {
    /// Forge-compatible OpenSSH `SSHSIG` commit/tag signatures via `gpg.ssh.program`.
    #[default]
    Ssh,
    /// Dual mode: OpenSSH `SSHSIG` for Git/forge badges plus companion `.pqsig` files.
    Dual,
}

impl SetupSigningFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Dual => "dual",
        }
    }
}

/// Arguments of `ord git setup-signing`.
#[derive(Debug, Default)]
pub struct SetupSigningArgs {
    /// Write Git configuration to the user's global `~/.gitconfig` instead of the current repository.
    pub global: bool,
    /// Show the planned key paths and `git config` settings without modifying files or Git configuration.
    pub dry_run: bool,
    /// Path to an existing OpenSSH Ed25519 private key, or where a new key should be generated.
    pub ssh_key: Option<PathBuf>,
    /// Path to the OpenSSH `allowed_signers` file to create or update.
    pub allowed_signers: Option<PathBuf>,
    /// Signer principal (email or identity) recorded in `allowed_signers` (defaults to `git config user.email`).
    pub principal: Option<String>,
    /// Path to the `pqvcs-sign` executable for `gpg.ssh.program` (auto-detected if omitted).
    pub program: Option<PathBuf>,
    /// Signing format (`ssh` for forge-verified SSHSIG, or `dual` to also emit companion `.pqsig` files).
    pub(crate) format: SetupSigningFormat,
}

fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let idx0 = usize::try_from((triple >> 18) & 0x3f).unwrap_or(0);
        let idx1 = usize::try_from((triple >> 12) & 0x3f).unwrap_or(0);
        let idx2 = usize::try_from((triple >> 6) & 0x3f).unwrap_or(0);
        let idx3 = usize::try_from(triple & 0x3f).unwrap_or(0);
        out.push(char::from(*B64_TABLE.get(idx0).unwrap_or(&b'A')));
        out.push(char::from(*B64_TABLE.get(idx1).unwrap_or(&b'A')));
        if chunk.len() > 1 {
            out.push(char::from(*B64_TABLE.get(idx2).unwrap_or(&b'A')));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(*B64_TABLE.get(idx3).unwrap_or(&b'A')));
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_base64_wrapped(input: &[u8], width: usize) -> String {
    let flat = encode_base64(input);
    let line_breaks = flat.len().checked_div(width).unwrap_or(0).saturating_add(2);
    let mut out = String::with_capacity(flat.len().saturating_add(line_breaks));
    for (idx, chunk) in flat.as_bytes().chunks(width.max(1)).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

fn push_ssh_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    push_ssh_u32(out, len);
    out.extend_from_slice(data);
}

fn encode_ed25519_pubkey_blob(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(51);
    push_ssh_string(&mut out, KEY_TYPE_ED25519.as_bytes());
    push_ssh_string(&mut out, pubkey);
    out
}

fn encode_openssh_ed25519_private_key(
    key: &Ed25519SigningKey,
    comment: &str,
) -> Result<String, CliError> {
    let pubkey = key.public_key_bytes();
    let pubkey_blob = encode_ed25519_pubkey_blob(&pubkey);
    let mut check_bytes = [0u8; 4];
    random_bytes(&mut check_bytes)
        .map_err(|_| CliError::GitData("CSPRNG failure generating OpenSSH key"))?;
    let checkint = u32::from_be_bytes(check_bytes);

    let mut priv_sec = Vec::with_capacity(160);
    push_ssh_u32(&mut priv_sec, checkint);
    push_ssh_u32(&mut priv_sec, checkint);
    push_ssh_string(&mut priv_sec, KEY_TYPE_ED25519.as_bytes());
    push_ssh_string(&mut priv_sec, &pubkey);
    let mut seed_and_pub = [0u8; 64];
    seed_and_pub[..32].copy_from_slice(key.seed());
    seed_and_pub[32..].copy_from_slice(&pubkey);
    push_ssh_string(&mut priv_sec, &seed_and_pub);
    push_ssh_string(&mut priv_sec, comment.as_bytes());
    let mut pad = 1u8;
    while priv_sec.len() % 8 != 0 {
        priv_sec.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut blob = Vec::with_capacity(256);
    blob.extend_from_slice(OPENSSH_AUTH_MAGIC);
    push_ssh_string(&mut blob, b"none");
    push_ssh_string(&mut blob, b"none");
    push_ssh_string(&mut blob, b"");
    push_ssh_u32(&mut blob, 1);
    push_ssh_string(&mut blob, &pubkey_blob);
    push_ssh_string(&mut blob, &priv_sec);

    let body = encode_base64_wrapped(&blob, 70);
    Ok(format!("{OPENSSH_KEY_BEGIN}\n{body}\n{OPENSSH_KEY_END}\n"))
}

fn detect_pqvcs_sign_program(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let bin_name = if cfg!(windows) {
            "pqvcs-sign.exe"
        } else {
            "pqvcs-sign"
        };
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("pqvcs-sign")
}

fn default_ssh_key_path(ctx: &RunContext) -> Result<PathBuf, CliError> {
    if let Some(dir) = ctx.key_store_dir() {
        return Ok(dir.join("git-signing-ed25519"));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or(CliError::GitData(
            "cannot determine default SSH key directory; pass --ssh-key <PATH>",
        ))?;
    Ok(home.join(".ssh").join("ordinality_ed25519"))
}

fn detect_git_email(cwd: &Path, global: bool) -> Option<String> {
    let mut cmd = Command::new("git");
    if !global {
        cmd.current_dir(cwd);
    }
    cmd.arg("config");
    if global {
        cmd.arg("--global");
    }
    cmd.args(["--get", "user.email"]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn write_private_key_file(path: &Path, contents: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| CliError::io(path, e))?;
        f.write_all(contents.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| CliError::io(path, e))?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| CliError::io(path, e))?;
        f.write_all(contents.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| CliError::io(path, e))?;
    }
    Ok(())
}

fn ensure_ssh_keypair(key_path: &Path, principal: &str) -> Result<(String, bool), CliError> {
    let mut pub_os = key_path.as_os_str().to_os_string();
    pub_os.push(".pub");
    let pub_path = PathBuf::from(pub_os);

    if key_path.exists() {
        let pub_line = fs::read_to_string(&pub_path).map_err(|e| CliError::io(&pub_path, e))?;
        return Ok((pub_line.trim().to_owned(), false));
    }

    let key = Ed25519SigningKey::generate()
        .map_err(|_| CliError::GitData("failed to generate Ed25519 SSH signing key"))?;
    let pem = encode_openssh_ed25519_private_key(&key, principal)?;
    write_private_key_file(key_path, &pem)?;

    let pub_blob = encode_ed25519_pubkey_blob(&key.public_key_bytes());
    let pub_line = format!(
        "{KEY_TYPE_ED25519} {} {principal}",
        encode_base64(&pub_blob)
    );
    fs::write(&pub_path, format!("{pub_line}\n")).map_err(|e| CliError::io(&pub_path, e))?;
    Ok((pub_line, true))
}

fn ensure_allowed_signers_entry(
    path: &Path,
    principal: &str,
    pub_line: &str,
) -> Result<(), CliError> {
    let mut parts = pub_line.split_whitespace();
    let ktype = parts.next().unwrap_or(KEY_TYPE_ED25519);
    let kb64 = parts
        .next()
        .ok_or(CliError::GitData("malformed SSH public key line"))?;
    let entry = format!("{principal} namespaces=\"git\" {ktype} {kb64}");

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    }
    let existing = fs::read_to_string(path).unwrap_or_default();
    if existing.lines().any(|l| l.trim() == entry) {
        return Ok(());
    }
    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(&entry);
    next.push('\n');
    fs::write(path, next).map_err(|e| CliError::io(path, e))
}

fn run_git_config_set(cwd: &Path, global: bool, key: &str, value: &str) -> Result<(), CliError> {
    let mut cmd = Command::new("git");
    if !global {
        cmd.current_dir(cwd);
    }
    cmd.arg("config");
    if global {
        cmd.arg("--global");
    }
    cmd.args([key, value]);
    let out = cmd.output().map_err(|e| CliError::io("git", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CliError::Git {
            command: format!("git config {key}"),
            status: out.status.code(),
            stderr,
        });
    }
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Runs `ord git setup-signing`.
pub(super) fn setup_signing(args: &SetupSigningArgs, ctx: &RunContext) -> Result<(), CliError> {
    let cwd = ctx.repo_dir();
    let key_path = match &args.ssh_key {
        Some(p) => p.clone(),
        None => default_ssh_key_path(ctx)?,
    };
    let allowed_signers = match &args.allowed_signers {
        Some(p) => p.clone(),
        None => key_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("allowed_signers"),
    };
    let principal = args
        .principal
        .clone()
        .or_else(|| detect_git_email(cwd, args.global))
        .unwrap_or_else(|| "developer@ordinality.local".to_owned());
    let program = detect_pqvcs_sign_program(args.program.as_deref());

    let scope = if args.global { "global" } else { "local" };
    let settings = [
        ("gpg.format", "ssh".to_owned()),
        ("gpg.ssh.program", program.display().to_string()),
        ("user.signingkey", key_path.display().to_string()),
        (
            "gpg.ssh.allowedSignersFile",
            allowed_signers.display().to_string(),
        ),
        ("commit.gpgsign", "true".to_owned()),
        ("tag.gpgsign", "true".to_owned()),
    ];

    if args.dry_run {
        if ctx.is_json() {
            let line = format!(
                "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"git setup-signing\",\"ok\":true,\"data\":{{\"dry_run\":true,\"scope\":{},\"format\":{},\"ssh_key\":{},\"allowed_signers\":{},\"program\":{},\"principal\":{}}}}}\n",
                json_escape(scope),
                json_escape(args.format.as_str()),
                json_escape(&key_path.display().to_string()),
                json_escape(&allowed_signers.display().to_string()),
                json_escape(&program.display().to_string()),
                json_escape(&principal),
            );
            return crate::commands::save::write_stdout(ctx, &line);
        }
        let mut out = format!(
            "Dry run ({scope} Git config, format={}):\n  ssh_key         = {}\n  allowed_signers = {}\n  principal       = {}\n",
            args.format.as_str(),
            key_path.display(),
            allowed_signers.display(),
            principal,
        );
        for (k, v) in &settings {
            out.push_str(&format!("  git config {k} {v}\n"));
        }
        return crate::commands::save::write_stdout(ctx, &out);
    }

    let (pub_line, generated) = ensure_ssh_keypair(&key_path, &principal)?;
    ensure_allowed_signers_entry(&allowed_signers, &principal, &pub_line)?;

    for (k, v) in &settings {
        run_git_config_set(cwd, args.global, k, v)?;
    }

    if ctx.is_json() {
        let line = format!(
            "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"git setup-signing\",\"ok\":true,\"data\":{{\"dry_run\":false,\"scope\":{},\"format\":{},\"generated_key\":{},\"ssh_key\":{},\"public_key\":{},\"allowed_signers\":{},\"program\":{},\"principal\":{}}}}}\n",
            json_escape(scope),
            json_escape(args.format.as_str()),
            generated,
            json_escape(&key_path.display().to_string()),
            json_escape(&pub_line),
            json_escape(&allowed_signers.display().to_string()),
            json_escape(&program.display().to_string()),
            json_escape(&principal),
        );
        return crate::commands::save::write_stdout(ctx, &line);
    }

    let mut out = format!(
        "Configured {scope} Git SSH signing via pqvcs-sign (format={}).\n\
         \x20 ssh_key         : {}\n\
         \x20 allowed_signers : {}\n\
         \x20 gpg.ssh.program : {}\n\
         \x20 public_key      : {}\n",
        args.format.as_str(),
        key_path.display(),
        allowed_signers.display(),
        program.display(),
        pub_line,
    );
    if args.format == SetupSigningFormat::Dual {
        out.push_str(
            "  dual_mode       : set PQVCS_GIT_FORMAT=dual (and optional PQVCS_GIT_PQSIG_DIR) to emit companion .pqsig files.\n",
        );
    }
    out.push_str("Add the public_key above as a Signing Key in GitHub/GitLab to display Verified commit badges.\n");
    crate::commands::save::write_stdout(ctx, &out)
}

impl clap::ValueEnum for SetupSigningFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Ssh, Self::Dual]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Ssh => clap::builder::PossibleValue::new("ssh").help(
                "Forge-compatible OpenSSH `SSHSIG` commit/tag signatures via `gpg.ssh.program`",
            ),
            Self::Dual => clap::builder::PossibleValue::new("dual").help(
                "Dual mode: OpenSSH `SSHSIG` for Git/forge badges plus companion `.pqsig` files",
            ),
        })
    }
}

impl clap::Args for SetupSigningArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("global").long("global").help("Write Git configuration to the user's global `~/.gitconfig` instead of the current repository"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show the planned key paths and `git config` settings without modifying files or Git configuration"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("ssh_key").long("ssh-key").value_name("PATH").help("Path to an existing OpenSSH Ed25519 private key, or where a new key should be generated"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("allowed_signers")
                .long("allowed-signers")
                .value_name("PATH")
                .help("Path to the OpenSSH `allowed_signers` file to create or update"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("principal").long("principal").value_name("IDENTITY").help("Signer principal (email or identity) recorded in `allowed_signers` (defaults to `git config user.email`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("program").long("program").value_name("PATH").help("Path to the `pqvcs-sign` executable for `gpg.ssh.program` (auto-detected if omitted)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<SetupSigningFormat>("format").long("format").value_name("FMT").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| clap::ValueEnum::to_possible_value(&(SetupSigningFormat::Ssh)).map(|v| v.get_name().to_owned()).unwrap_or_default()).as_str() }).help("Signing format (`ssh` for forge-verified SSHSIG, or `dual` to also emit companion `.pqsig` files)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SetupSigningArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            global: pqvcs_cli_runtime::cli_args::take_flag(matches, "global"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            ssh_key: pqvcs_cli_runtime::cli_args::take_opt(matches, "ssh_key")?,
            allowed_signers: pqvcs_cli_runtime::cli_args::take_opt(matches, "allowed_signers")?,
            principal: pqvcs_cli_runtime::cli_args::take_opt(matches, "principal")?,
            program: pqvcs_cli_runtime::cli_args::take_opt(matches, "program")?,
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_signing_dry_run_and_apply_configures_local_git_repo() {
        let tmp =
            std::env::temp_dir().join(format!("ord-setup-signing-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let init = Command::new("git")
            .current_dir(&tmp)
            .args(["init", "-b", "main"])
            .output()
            .expect("git init");
        assert!(init.status.success());

        let ssh_key = tmp.join("keys").join("id_ed25519");
        let allowed = tmp.join("keys").join("allowed_signers");
        let ctx = RunContext::resolve(std::slice::from_ref(&tmp), None).unwrap();

        // Dry run does not create files.
        let dry_args = SetupSigningArgs {
            global: false,
            dry_run: true,
            ssh_key: Some(ssh_key.clone()),
            allowed_signers: Some(allowed.clone()),
            principal: Some("alice@example.test".to_owned()),
            program: Some(PathBuf::from("/usr/local/bin/pqvcs-sign")),
            format: SetupSigningFormat::Dual,
        };
        setup_signing(&dry_args, &ctx).expect("dry run succeeds");
        assert!(!ssh_key.exists());

        // Real run generates Ed25519 key, writes allowed_signers, and configures git.
        let apply_args = SetupSigningArgs {
            dry_run: false,
            ..dry_args
        };
        setup_signing(&apply_args, &ctx).expect("setup_signing succeeds");
        assert!(ssh_key.is_file());
        assert!(tmp.join("keys").join("id_ed25519.pub").is_file());
        assert!(allowed.is_file());

        let fmt_out = Command::new("git")
            .current_dir(&tmp)
            .args(["config", "--get", "gpg.format"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&fmt_out.stdout).trim(), "ssh");

        let prog_out = Command::new("git")
            .current_dir(&tmp)
            .args(["config", "--get", "gpg.ssh.program"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&prog_out.stdout).trim(),
            "/usr/local/bin/pqvcs-sign"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
