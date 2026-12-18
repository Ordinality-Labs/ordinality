//! Key selection and the Key_Store (Requirements 3, 4.6, 4.7), and the
//! `key` command. Task 5.1.
//!
//! **Selection** (Requirement 4.6): `--key-file`, then `PQVCS_SIGNING_KEY`,
//! then the Laptop_Key. A source that is given but empty or invalid is an
//! error; the next source is never tried (Requirement 4.7). Only the
//! Laptop_Key path creates a key, and not when `CI` is set (Requirement 3.9).
//!
//! **Key_Store** (Requirement 3.2): `PQVCS_SIGN_KEY_DIR`; else
//! `%LOCALAPPDATA%\pqvcs-sign` on Windows; else `$XDG_DATA_HOME/pqvcs-sign`,
//! or `$HOME/.local/share/pqvcs-sign` when `XDG_DATA_HOME` is unset or empty.
//! The key is the file `signing-key` there, holding the Secret_Key_Text and a
//! newline. No command ever rewrites, renames or deletes it (Requirement 3.4,
//! Property 13). The key-file code (modes, owner check, creation without
//! replacing, the race rule, reading) is `pqvcs-keystore`'s, shared with the
//! `ord` CLI (M2 Requirement 17.1); this module keeps the tool's own
//! directory, variable, file name and messages.
//!
//! **Memory** (Requirement 2.11): the environment value is wrapped in
//! `Zeroizing` at once, and key files are read into a `Zeroizing` buffer of
//! fixed size, so no copy of the key text is left uncleared by this module.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::crypto::{KeyPair, Profile, SecretKey};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::error::{DAMAGED, NO_ATOMIC_CREATE, PERMISSIONS, WRONG_OWNER};
use pqvcs_keystore::file::read_private_key_file;
use pqvcs_keystore::{Created, KeyStore, KeyStoreError};
use zeroize::Zeroizing;

use crate::display::{escape, escape_path, format_kv_table};
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::output::{self, OutputMode};
use crate::version::interim_key_note;

pub use pqvcs_cli_common::args::{profile_name, ProfileArg};
pub use pqvcs_keystore::file::MAX_KEY_FILE_LEN;
pub(crate) use pqvcs_keystore::file::{create_private, create_temp, sync_dir, write_key};

/// The preferred environment variable that carries a CI_Key's Secret_Key_Text.
pub const ORD_SIGNING_KEY_VAR: &str = "ORD_SIGNING_KEY";
/// The legacy environment variable that carries a CI_Key's Secret_Key_Text.
pub const SIGNING_KEY_VAR: &str = "PQVCS_SIGNING_KEY";
/// The preferred environment variable that overrides the Key_Store directory.
pub const ORD_KEY_DIR_VAR: &str = "ORD_SIGN_KEY_DIR";
/// The legacy environment variable that overrides the Key_Store directory.
pub const KEY_DIR_VAR: &str = "PQVCS_SIGN_KEY_DIR";
/// The Key_Store directory's name under the per-user data directory.
pub const KEY_DIR_NAME: &str = "pqvcs-sign";
/// The Laptop_Key file's name inside the Key_Store.
pub const KEY_FILE_NAME: &str = "signing-key";

/// `default (id-MLDSA87-ECDSA-P384-SHA512)`: a key's profile and algorithm ID.
pub fn profile_label(pair: &KeyPair) -> String {
    format!(
        "{} ({})",
        profile_name(pair.profile()),
        escape(pair.alg().id())
    )
}

/// Flags for `pqvcs-sign key`.
#[derive(Debug, Args)]
pub struct KeyArgs {
    /// Use the key in this file instead of ORD_SIGNING_KEY, PQVCS_SIGNING_KEY, or the laptop key.
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "PROFILE")]
    pub profile: Option<ProfileArg>,
}

/// Where the signing key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// `--key-file`.
    KeyFile(PathBuf),
    /// `ORD_SIGNING_KEY` or `PQVCS_SIGNING_KEY`.
    Environment(&'static str),
    /// The Laptop_Key file.
    LaptopKey {
        /// The key file.
        path: PathBuf,
        /// Whether this run created it.
        created: bool,
    },
}

impl KeySource {
    /// A short description for output.
    pub fn describe(&self) -> String {
        match self {
            Self::KeyFile(p) => format!("key file {}", p.display()),
            Self::Environment(var) => (*var).to_owned(),
            Self::LaptopKey { path, .. } => format!("laptop key {}", path.display()),
        }
    }
}

/// The key a command signs with.
#[derive(Debug)]
pub struct SelectedKey {
    /// The key pair.
    pub pair: KeyPair,
    /// Where it came from.
    pub source: KeySource,
}

/// Chooses the signing key (Requirements 3.1, 3.6, 3.8, 3.9, 4.6, 4.7).
///
/// A Laptop_Key is created only when no other source is given, none exists
/// and `CI` is unset or empty; it gets `profile`, or the Default_Profile.
/// Whatever the source, a key whose profile differs from `profile` is refused
/// with [`ToolError::ProfileFixed`].
pub fn select_key(
    key_file: Option<&Path>,
    profile: Option<Profile>,
) -> Result<SelectedKey, ToolError> {
    select_key_with_env(key_file, profile, |name| std::env::var_os(name))
}

/// Like [`select_key`], but reads environment variables from `env` instead of
/// the process environment so tests can run in-process without mutating global
/// state.
pub fn select_key_with_env(
    key_file: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<SelectedKey, ToolError> {
    select_key_with_env_and_mode(key_file, profile, env, OutputMode::Human)
}

/// Like [`select_key_with_env`], controlling whether advisory and pre-error
/// notices are written to standard error according to `mode`.
pub fn select_key_with_env_and_mode(
    key_file: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    let selected = if let Some(path) = key_file {
        SelectedKey {
            pair: load_key_file(path, mode)?,
            source: KeySource::KeyFile(path.to_path_buf()),
        }
    } else if let Some((var, text)) = key_from_environment(&env)? {
        let pair = load_text(&text).inspect_err(|_| {
            if !mode.is_json() {
                errln!("pqvcs-sign: the key in {var} can't be used");
            }
        })?;
        SelectedKey {
            pair,
            source: KeySource::Environment(var),
        }
    } else {
        laptop_key(
            profile.unwrap_or(Profile::Default),
            ci_is_set(&env),
            &env,
            mode,
        )?
    };
    if let Some(asked) = profile {
        if selected.pair.profile() != asked {
            return Err(ToolError::ProfileFixed {
                key: selected.pair.profile(),
                asked,
            });
        }
    }
    Ok(selected)
}

/// `pqvcs-sign key [--json]`: prints the Key_ID and Profile it would sign with
/// (Requirement 3.7), creating a Laptop_Key if needed.
pub fn key(args: &KeyArgs) -> Result<(), ToolError> {
    key_with_mode(args, OutputMode::Human)
}

/// Like [`key`], formatting output according to `mode`.
pub fn key_with_mode(args: &KeyArgs, mode: OutputMode) -> Result<(), ToolError> {
    let selected = select_key_with_env_and_mode(
        args.key_file.as_deref(),
        args.profile.map(Profile::from),
        |name| std::env::var_os(name),
        mode,
    )?;
    match mode {
        OutputMode::Human => {
            let key_id = hex::encode(selected.pair.key_id().as_bytes());
            let profile = profile_label(&selected.pair);
            let source = selected.source.describe();
            let rendered = format_kv_table(&[
                ("Key_ID", key_id.as_str()),
                ("Profile", profile.as_str()),
                ("Source", source.as_str()),
            ]);
            outln!("{}", rendered.trim_end_matches('\n'));
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let (source_kind, source_path, created) = match &selected.source {
                KeySource::KeyFile(p) => ("key_file", Some(p.display().to_string()), false),
                KeySource::Environment(_) => ("environment", None, false),
                KeySource::LaptopKey { path, created } => {
                    ("laptop_key", Some(path.display().to_string()), *created)
                }
            };
            let data = Json::Object(vec![
                (
                    "key_id",
                    Json::text(hex::encode(selected.pair.key_id().as_bytes())),
                ),
                ("profile", Json::text(profile_name(selected.pair.profile()))),
                ("algorithm", Json::text(escape(selected.pair.alg().id()))),
                ("source_kind", Json::text(source_kind)),
                ("source_path", Json::opt_text(source_path)),
                ("created", Json::Bool(created)),
            ]);
            output::write_raw_out(&json::success("key", data))
        }
    }
}

/// Whether `CI` is set and non-empty.
fn ci_is_set(env: impl Fn(&str) -> Option<OsString>) -> bool {
    env("CI").is_some_and(|v| !v.is_empty())
}

/// `ORD_SIGNING_KEY` (preferred) or `PQVCS_SIGNING_KEY`, wrapped in `Zeroizing`
/// at once. `None` when both are unset; an error when set but empty or not
/// Unicode (Requirement 4.7).
fn key_from_environment(
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<(&'static str, Zeroizing<String>)>, ToolError> {
    let (var, value) = if let Some(value) = env(ORD_SIGNING_KEY_VAR) {
        (ORD_SIGNING_KEY_VAR, value)
    } else if let Some(value) = env(SIGNING_KEY_VAR) {
        (SIGNING_KEY_VAR, value)
    } else {
        return Ok(None);
    };
    match value.into_string() {
        Ok(text) => {
            let text = Zeroizing::new(text);
            if text.is_empty() {
                let msg = if var == ORD_SIGNING_KEY_VAR {
                    "ORD_SIGNING_KEY is set but empty"
                } else {
                    "PQVCS_SIGNING_KEY is set but empty"
                };
                Err(KernelError::SecretKey(msg).into())
            } else {
                Ok(Some((var, text)))
            }
        }
        Err(raw) => {
            drop(Zeroizing::new(raw.into_encoded_bytes()));
            let msg = if var == ORD_SIGNING_KEY_VAR {
                "ORD_SIGNING_KEY is not a secret key text"
            } else {
                "PQVCS_SIGNING_KEY is not a secret key text"
            };
            Err(KernelError::SecretKey(msg).into())
        }
    }
}

/// Loads a key pair from Secret_Key_Text.
fn load_text(text: &str) -> Result<KeyPair, KernelError> {
    SecretKey::from_text(text)?.key_pair()
}

/// Loads `--key-file` (Requirement 4.7). On Unix the file must be a regular
/// file private to the current user, as a Laptop_Key must.
fn load_key_file(path: &Path, mode: OutputMode) -> Result<KeyPair, ToolError> {
    let bytes = read_private_key_file(path)
        .map_err(|e| store_error(e, path, mode))?
        .ok_or_else(|| ToolError::KeyStore {
            path: path.to_path_buf(),
            reason: "is larger than 512 bytes, so it is not a key file",
        })?;
    std::str::from_utf8(&bytes)
        .map_err(|_| KernelError::SecretKey("not a secret key text"))
        .and_then(load_text)
        .map_err(|e| {
            if !mode.is_json() {
                errln!("pqvcs-sign: the key in {} can't be used", escape_path(path));
            }
            e.into()
        })
}

fn io_error(path: &Path, source: io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The Key_Store from the environment (Requirement 3.2), using
/// `pqvcs-keystore`'s lookup order with this tool's variables and directory.
/// Checks `ORD_SIGN_KEY_DIR` first, then `PQVCS_SIGN_KEY_DIR`. Never reads
/// `ORD_KEY_DIR` or `PQVCS_KEY_DIR`.
fn locate_store(
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<KeyStore, ToolError> {
    KeyStore::locate_any(&[ORD_KEY_DIR_VAR, KEY_DIR_VAR], KEY_DIR_NAME, env)
        .ok_or_else(|| store_error(KeyStoreError::NoLocation, Path::new(KEY_DIR_VAR), mode))
}

/// Loads the Laptop_Key, or creates one with `profile` if none exists and
/// `ci` is false (Requirements 3.1, 3.4 to 3.6, 3.9, 3.10). The key file
/// rules are `pqvcs-keystore`'s.
fn laptop_key(
    profile: Profile,
    ci: bool,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    let store = locate_store(env, mode)?;
    let path = store.path(KEY_FILE_NAME);
    let (secret, created) = match store
        .load(KEY_FILE_NAME)
        .map_err(|e| store_error(e, &path, mode))?
    {
        Some(secret) => {
            store
                .confirm_durability(KEY_FILE_NAME)
                .map_err(|e| store_error(e, &path, mode))?;
            (secret, Created::Existing)
        }
        None if ci => return Err(ToolError::CiNeedsKey),
        None => store
            .load_or_create(KEY_FILE_NAME, profile)
            .map_err(|e| store_error(e, &path, mode))?,
    };
    let pair = secret.key_pair()?;
    let created = created == Created::New;
    if created && !mode.is_json() {
        errln!(
            "Created a laptop signing key {} ({})\n  in {}\n\
             Publish this Key_ID, for example in your README, so others can verify \
             your files.",
            hex::encode(pair.key_id().as_bytes()),
            profile_label(&pair),
            path.display()
        );
        if let Some(note) = interim_key_note(pair.alg()) {
            errln!("{note}");
        }
    }
    Ok(SelectedKey {
        pair,
        source: KeySource::LaptopKey { path, created },
    })
}

/// The on-ramp's error for a key store failure. `key_path` is the key file
/// the failure is about.
fn store_error(e: KeyStoreError, key_path: &Path, mode: OutputMode) -> ToolError {
    match e {
        KeyStoreError::NoLocation => ToolError::KeyStore {
            path: PathBuf::from(KEY_DIR_VAR),
            reason: "no place for the laptop key was found; set this variable to a directory",
        },
        KeyStoreError::Unreadable { source, .. } => io_error(key_path, source),
        KeyStoreError::Damaged { .. } => ToolError::KeyStore {
            path: key_path.to_path_buf(),
            reason: DAMAGED,
        },
        KeyStoreError::Permissions { path } => ToolError::KeyStore {
            path,
            reason: PERMISSIONS,
        },
        KeyStoreError::WrongOwner { path } => ToolError::KeyStore {
            path,
            reason: WRONG_OWNER,
        },
        // An RFC-bound key in an Interim_Build is not damage.
        KeyStoreError::Kernel(KernelError::ContextUnavailable) => {
            if !mode.is_json() {
                errln!(
                    "pqvcs-sign: the laptop key {} uses the RFC 10073 algorithm, which this \
                     interim build can't sign with; use a default build",
                    escape_path(key_path)
                );
            }
            KernelError::ContextUnavailable.into()
        }
        KeyStoreError::Kernel(e) => e.into(),
        KeyStoreError::Io { path, source } => ToolError::Io { path, source },
        KeyStoreError::PublicationUncertain { source, .. } => ToolError::PublicationUncertain {
            path: key_path.to_path_buf(),
            source,
        },
        KeyStoreError::NoAtomicCreate { .. } => ToolError::KeyStore {
            path: key_path.to_path_buf(),
            reason: NO_ATOMIC_CREATE,
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use pqvcs_keystore::file::{fail_next_dir_sync_for_test, DirSyncFault};
    use std::fs;

    /// Loading an existing Laptop_Key for signing repeats the durability
    /// barrier: a key left visible by an uncertain publication must not be
    /// used as if it were already durable.
    #[test]
    fn an_existing_laptop_key_is_confirmed_before_use() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-key-confirm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = KeyStore::file(&dir);
        let (created, _) = store
            .load_or_create(KEY_FILE_NAME, Profile::Strict)
            .unwrap();
        let env = |name: &str| (name == KEY_DIR_VAR).then(|| dir.clone().into_os_string());
        fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);

        let err = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap_err();
        assert!(
            matches!(err, ToolError::PublicationUncertain { ref path, .. } if path == &store.path(KEY_FILE_NAME)),
            "{err:?}"
        );

        let selected = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap();
        assert_eq!(selected.pair.key_id(), created.key_id());
        fs::remove_dir_all(&dir).unwrap();
    }
}
