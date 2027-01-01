//! `ord key backup` and `ord key restore`: passphrase-encrypted device key
//! backup and verified atomic restoration backed by `pqvcs-keystore`.
//!
//! Passphrases are never accepted as CLI arguments (avoiding process-list and
//! shell-history leaks) and are held in [`zeroize::Zeroizing`] buffers.

use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal, Write as _};
use std::path::PathBuf;

use pqvcs_kernel::crypto::Profile;
use pqvcs_keystore::{device_entry_name, KEY_BACKUP_SCHEMA};
use zeroize::Zeroizing;

use super::json_out;
use crate::commands::log::device_algorithm;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::repo::LockMode;

const MAX_PASSPHRASE_FILE_LEN: u64 = 4096;
const MAX_BACKUP_FILE_LEN: u64 = 4096;

/// Arguments of `ord key backup`.
#[derive(Debug)]
pub struct KeyBackupArgs {
    /// Destination path for the encrypted backup file (written atomically with mode 0600 on Unix).
    pub output: PathBuf,
    /// Read the backup passphrase from environment variable `<VAR>`.
    pub passphrase_env: Option<String>,
    /// Read the backup passphrase from the first line of `<PATH>`.
    pub passphrase_file: Option<PathBuf>,
    /// Read the backup passphrase from standard input.
    pub passphrase_stdin: bool,
}

/// Arguments of `ord key restore`.
#[derive(Debug)]
pub struct KeyRestoreArgs {
    /// Path to an encrypted backup file created by `ord key backup`.
    pub backup: PathBuf,
    /// Read the backup passphrase from environment variable `<VAR>`.
    pub passphrase_env: Option<String>,
    /// Read the backup passphrase from the first line of `<PATH>`.
    pub passphrase_file: Option<PathBuf>,
    /// Read the backup passphrase from standard input.
    pub passphrase_stdin: bool,
}

pub(super) fn backup(args: &KeyBackupArgs, ctx: &RunContext) -> Result<(), CliError> {
    let profile = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => repo.config().profile,
        Err(CliError::NoRepository) => Profile::Default,
        Err(err) => return Err(err),
    };
    let store = crate::keys::device_key_store()?;
    let entry = device_entry_name(device_algorithm(profile));
    let dest = ctx.resolve_external(&args.output);
    let passphrase = resolve_passphrase(
        args.passphrase_env.as_deref(),
        args.passphrase_file.as_deref(),
        args.passphrase_stdin,
        true,
        ctx,
    )?;

    let key_id = store.backup_entry_to_file(entry, &dest, &passphrase)?;
    drop(passphrase);

    let key_id_hex = hex::encode(key_id.as_bytes());
    if ctx.is_json() {
        return json_out::print_backup_json(ctx, &key_id_hex, entry, &dest, KEY_BACKUP_SCHEMA);
    }
    ctx.print_human(&format!(
        "backed up device key {key_id_hex} ({entry}) to {}\n",
        escape(dest.as_os_str().as_encoded_bytes())
    ))
}

pub(super) fn restore(args: &KeyRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let store = crate::keys::device_key_store()?;
    let backup_path = ctx.resolve_external(&args.backup);
    let backup_bytes = match read_bounded(&backup_path, MAX_BACKUP_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            return Err(CliError::Key(format!(
                "backup file {} exceeds maximum size ({MAX_BACKUP_FILE_LEN} bytes)",
                escape(backup_path.as_os_str().as_encoded_bytes())
            )));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: backup_path,
                source,
            });
        }
    };

    let passphrase = resolve_passphrase(
        args.passphrase_env.as_deref(),
        args.passphrase_file.as_deref(),
        args.passphrase_stdin,
        false,
        ctx,
    )?;
    let restored = store.restore_from_backup_bytes(&backup_bytes, &passphrase)?;
    drop(passphrase);

    let key_id_hex = hex::encode(restored.key_pair.key_id().as_bytes());
    if ctx.is_json() {
        return json_out::print_restore_json(
            ctx,
            &key_id_hex,
            &backup_path,
            &restored,
            store.dir(),
        );
    }

    let mut out = String::new();
    if let Some(archive) = &restored.archive_entry {
        match restored.previous_key_id {
            Some(prev_id) => {
                let _ = writeln!(
                    out,
                    "archived previous device key {} as {}",
                    hex::encode(prev_id.as_bytes()),
                    escape(archive.as_bytes())
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "archived previous damaged device key as {}",
                    escape(archive.as_bytes())
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "restored device key {key_id_hex} ({}) into {}",
        escape(restored.entry.as_bytes()),
        escape(store.dir().as_os_str().as_encoded_bytes())
    );
    ctx.print_human(&out)
}

fn resolve_passphrase(
    env_var: Option<&str>,
    file_path: Option<&std::path::Path>,
    from_stdin: bool,
    confirm: bool,
    ctx: &RunContext,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if let Some(var) = env_var {
        let raw = Zeroizing::new(pqvcs_cli_core::env::var(var).map_err(|_| {
            CliError::Key(format!(
                "passphrase environment variable `{var}` is not set"
            ))
        })?);
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Err(CliError::Key(format!(
                "passphrase environment variable `{var}` is empty"
            )));
        }
        return Ok(Zeroizing::new(trimmed.as_bytes().to_vec()));
    }

    if let Some(path) = file_path {
        let resolved = ctx.resolve_external(path);
        let bytes = Zeroizing::new(read_bounded(&resolved, MAX_PASSPHRASE_FILE_LEN).map_err(
            |source| CliError::Io {
                path: resolved,
                source,
            },
        )?);
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| CliError::Key("passphrase file is not valid UTF-8".to_owned()))?;
        let first_line = text.lines().next().unwrap_or("").trim_end_matches('\r');
        if first_line.is_empty() {
            return Err(CliError::Key("passphrase file is empty".to_owned()));
        }
        return Ok(Zeroizing::new(first_line.as_bytes().to_vec()));
    }

    if from_stdin {
        return read_passphrase_line_from_stdin(None);
    }

    let interactive = io::stdin().is_terminal();
    let prompt = if interactive {
        Some("Enter backup passphrase: ")
    } else {
        None
    };
    let first = read_passphrase_line_from_stdin(prompt)?;
    if confirm && interactive {
        let second = read_passphrase_line_from_stdin(Some("Confirm backup passphrase: "))?;
        if first.as_slice() != second.as_slice() {
            return Err(CliError::Key("backup passphrases do not match".to_owned()));
        }
    }
    Ok(first)
}

fn read_passphrase_line_from_stdin(prompt: Option<&str>) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if let Some(msg) = prompt {
        let mut err = io::stderr();
        let _ = err.write_all(msg.as_bytes());
        let _ = err.flush();
    }
    let mut line = Zeroizing::new(String::new());
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    handle.read_line(&mut line).map_err(|source| CliError::Io {
        path: PathBuf::from("<stdin>"),
        source,
    })?;
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(CliError::Key(
            "passphrase must not be empty; pass --passphrase-env, --passphrase-file, or --passphrase-stdin".to_owned(),
        ));
    }
    Ok(Zeroizing::new(trimmed.as_bytes().to_vec()))
}
