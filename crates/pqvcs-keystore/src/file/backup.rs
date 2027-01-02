//! Passphrase-encrypted device key backup and verified atomic restore.
//!
//! Backups are versioned, authenticated, self-contained text envelopes using
//! workspace `aws-lc-rs`: PBKDF2-HMAC-SHA256 key derivation with a 32-byte
//! random salt and AES-256-GCM authenticated encryption with a 12-byte random
//! nonce and AAD binding all envelope parameters. All secret key material and
//! derived keys are held in [`zeroize::Zeroizing`] buffers.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_kernel::crypto::{KeyId, KeyPair, SecretKey, SecretText};
use zeroize::Zeroizing;

use super::rotate::key_id_prefix12;
use super::{
    create_private, create_temp, device_entry_name, io_error, rename_with_retry, sync_dir,
    write_key, KeyStore, Written, MAX_KEY_FILE_LEN,
};
use crate::error::KeyStoreError;

/// Versioned schema header for passphrase-encrypted device key backups.
pub const KEY_BACKUP_SCHEMA: &str = "pqvcs/key-backup/v1";

const BACKUP_KDF_ID: &str = "pbkdf2-hmac-sha256";
const BACKUP_AEAD_ID: &str = "aes-256-gcm";
const DEFAULT_KDF_ITERATIONS: u32 = 600_000;
const MIN_KDF_ITERATIONS: u32 = 100_000;
const MAX_KDF_ITERATIONS: u32 = 5_000_000;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const DERIVED_KEY_LEN: usize = 32;
/// Maximum encrypted backup file size accepted when reading from disk.
pub(crate) const MAX_BACKUP_FILE_LEN: usize = 4096;

/// Result of restoring a device key from an encrypted backup via
/// [`KeyStore::restore_from_backup_bytes`].
#[derive(Debug)]
pub struct RestoredKey {
    /// The restored and verified active key pair.
    pub key_pair: KeyPair,
    /// The device key entry name written inside the key store directory.
    pub entry: String,
    /// The `Key_ID` of the archived previous valid key, if one was present.
    pub previous_key_id: Option<KeyId>,
    /// The archive entry name inside the key store directory, if an existing
    /// valid or damaged key file was archived before restoration.
    pub archive_entry: Option<String>,
}

impl KeyStore {
    /// Encrypts the active device key stored at `entry` with `passphrase` and
    /// writes the versioned, authenticated backup file atomically to `dest`
    /// with mode `0600` on Unix.
    ///
    /// Returns the `Key_ID` of the backed-up key. Never logs or returns secret
    /// key bytes or passphrases.
    pub fn backup_entry_to_file(
        &self,
        entry: &str,
        dest: &Path,
        passphrase: &[u8],
    ) -> Result<KeyId, KeyStoreError> {
        if passphrase.is_empty() {
            return Err(KeyStoreError::BackupInvalid {
                reason: "passphrase must not be empty".to_owned(),
            });
        }
        let secret = self
            .load(entry)?
            .ok_or_else(|| KeyStoreError::BackupInvalid {
                reason: format!("device key entry `{entry}` does not exist"),
            })?;
        let key_id = secret.key_id();
        let text = secret.to_text()?;
        drop(secret);
        let envelope = encrypt_secret_text(&text, passphrase, DEFAULT_KDF_ITERATIONS)?;
        drop(text);
        write_private_backup_atomic(dest, envelope.as_bytes())?;
        Ok(key_id)
    }

    /// Decrypts and verifies an encrypted device key backup, then restores it
    /// atomically into the key store directory.
    ///
    /// Decryption and full `Key_ID` verification run before the key directory
    /// is touched: a wrong passphrase, tampered ciphertext/header, or corrupt
    /// decrypted key fails cleanly with no changes to the key directory.
    /// Any existing valid key is archived non-overwritingly as
    /// `<entry>.archived-<key_id_prefix12>` and any existing damaged key file
    /// is archived as `<entry>.archived-damaged`.
    pub fn restore_from_backup_bytes(
        &self,
        backup_bytes: &[u8],
        passphrase: &[u8],
    ) -> Result<RestoredKey, KeyStoreError> {
        if passphrase.is_empty() {
            return Err(KeyStoreError::BackupInvalid {
                reason: "passphrase must not be empty".to_owned(),
            });
        }
        if backup_bytes.len() > MAX_BACKUP_FILE_LEN {
            return Err(KeyStoreError::BackupInvalid {
                reason: format!("backup file exceeds maximum size ({MAX_BACKUP_FILE_LEN} bytes)"),
            });
        }
        let backup_str =
            std::str::from_utf8(backup_bytes).map_err(|_| KeyStoreError::BackupInvalid {
                reason: "backup file is not valid UTF-8".to_owned(),
            })?;
        let plaintext = decrypt_backup_envelope(backup_str, passphrase)?;
        let secret_str =
            std::str::from_utf8(&plaintext).map_err(|_| KeyStoreError::BackupInvalid {
                reason: "decrypted key payload is not valid UTF-8".to_owned(),
            })?;
        // Verify syntax, algorithm, and Key_ID integrity before touching disk.
        let (secret, key_pair) = SecretKey::from_text_with_key_pair(secret_str).map_err(|_| {
            KeyStoreError::BackupInvalid {
                reason: "decrypted key failed syntax or Key_ID verification".to_owned(),
            }
        })?;
        let restored_key_id = secret.key_id();
        let entry = device_entry_name(secret.alg()).to_owned();
        let canonical_text = secret.to_text()?;
        drop(secret);
        drop(plaintext);

        self.install_restored_entry(&entry, &canonical_text, restored_key_id, key_pair)
    }

    fn install_restored_entry(
        &self,
        entry: &str,
        text: &SecretText,
        restored_key_id: KeyId,
        key_pair: KeyPair,
    ) -> Result<RestoredKey, KeyStoreError> {
        enum Existing {
            Missing,
            Valid(KeyId),
            Damaged,
        }

        self.create_dir()?;
        let existing = match self.load_metadata(entry) {
            Ok(Some((prev_id, _alg))) => Existing::Valid(prev_id),
            Ok(None) => Existing::Missing,
            Err(KeyStoreError::Damaged { .. }) => Existing::Damaged,
            Err(err) => return Err(err),
        };

        let path = self.path(entry);
        let (tmp, file) = create_temp(&self.dir, OsStr::new(entry), create_private);
        let mut file = file.map_err(|source| io_error(&tmp, source))?;
        if let Err(source) = write_key(&mut file, text) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(io_error(&tmp, source));
        }
        drop(file);

        match existing {
            Existing::Missing => {
                let published = self.publish(entry, &tmp, &path);
                let _ = fs::remove_file(&tmp);
                match published? {
                    Written::Created => {
                        self.record_durability_confirmation(entry, restored_key_id);
                        Ok(RestoredKey {
                            key_pair,
                            entry: entry.to_owned(),
                            previous_key_id: None,
                            archive_entry: None,
                        })
                    }
                    Written::LostRace => Err(io_error(
                        &path,
                        std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            "another process created the device key concurrently during restore",
                        ),
                    )),
                }
            }
            Existing::Valid(prev_id) => {
                let prefix = key_id_prefix12(prev_id);
                let base = format!("{entry}.archived-{prefix}");
                let archive_entry = match self.archive_existing_entry(entry, &path, &base) {
                    Ok(name) => name,
                    Err(err) => {
                        let _ = fs::remove_file(&tmp);
                        return Err(err);
                    }
                };
                if let Err(source) = rename_with_retry(&tmp, &path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(io_error(&path, source));
                }
                self.finish_publication(entry)?;
                self.record_durability_confirmation(entry, restored_key_id);
                Ok(RestoredKey {
                    key_pair,
                    entry: entry.to_owned(),
                    previous_key_id: Some(prev_id),
                    archive_entry: Some(archive_entry),
                })
            }
            Existing::Damaged => {
                let base = format!("{entry}.archived-damaged");
                let archive_entry = match self.archive_existing_entry(entry, &path, &base) {
                    Ok(name) => name,
                    Err(err) => {
                        let _ = fs::remove_file(&tmp);
                        return Err(err);
                    }
                };
                if let Err(source) = rename_with_retry(&tmp, &path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(io_error(&path, source));
                }
                self.finish_publication(entry)?;
                self.record_durability_confirmation(entry, restored_key_id);
                Ok(RestoredKey {
                    key_pair,
                    entry: entry.to_owned(),
                    previous_key_id: None,
                    archive_entry: Some(archive_entry),
                })
            }
        }
    }
}

fn encrypt_secret_text(
    text: &SecretText,
    passphrase: &[u8],
    iterations: u32,
) -> Result<String, KeyStoreError> {
    let iter_nz = NonZeroU32::new(iterations).ok_or_else(|| KeyStoreError::BackupInvalid {
        reason: "KDF iteration count must be non-zero".to_owned(),
    })?;
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    rng.fill(&mut salt)
        .map_err(|_| KeyStoreError::BackupInvalid {
            reason: "system CSPRNG failure generating backup salt".to_owned(),
        })?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| KeyStoreError::BackupInvalid {
            reason: "system CSPRNG failure generating backup nonce".to_owned(),
        })?;

    let mut derived = Zeroizing::new([0u8; DERIVED_KEY_LEN]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iter_nz,
        &salt,
        passphrase,
        &mut *derived,
    );

    let aad_bytes = build_aad(iterations, &salt, &nonce_bytes);
    let unbound =
        UnboundKey::new(&AES_256_GCM, &*derived).map_err(|_| KeyStoreError::BackupInvalid {
            reason: "failed to initialize AES-256-GCM key".to_owned(),
        })?;
    drop(derived);
    let aead_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = Zeroizing::new(text.as_str().as_bytes().to_vec());
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut *in_out)
        .map_err(|_| KeyStoreError::BackupInvalid {
            reason: "failed to encrypt key backup payload".to_owned(),
        })?;

    let out = format!(
        "schema = {KEY_BACKUP_SCHEMA}\n\
kdf = {BACKUP_KDF_ID}\n\
iterations = {iterations}\n\
aead = {BACKUP_AEAD_ID}\n\
salt_hex = {}\n\
nonce_hex = {}\n\
ciphertext_hex = {}\n",
        hex::encode(salt),
        hex::encode(nonce_bytes),
        hex::encode(in_out.as_slice()),
    );
    Ok(out)
}

const ALLOWED_HEADER_KEYS: [&str; 7] = [
    "schema",
    "kdf",
    "iterations",
    "aead",
    "salt_hex",
    "nonce_hex",
    "ciphertext_hex",
];

fn decode_lowercase_hex(value: &str, field: &'static str) -> Result<Vec<u8>, KeyStoreError> {
    if !value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(KeyStoreError::BackupInvalid {
            reason: format!("invalid `{field}` in backup header: must be lowercase hex"),
        });
    }
    hex::decode(value).map_err(|_| KeyStoreError::BackupInvalid {
        reason: format!("invalid `{field}` in backup header"),
    })
}

fn decrypt_backup_envelope(
    input: &str,
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(KeyStoreError::BackupInvalid {
                reason: "malformed backup header line".to_owned(),
            });
        };
        let key = key.trim();
        let value = value.trim();
        if !ALLOWED_HEADER_KEYS.contains(&key) {
            return Err(KeyStoreError::BackupInvalid {
                reason: "unknown key in backup header".to_owned(),
            });
        }
        if map.insert(key, value).is_some() {
            return Err(KeyStoreError::BackupInvalid {
                reason: "duplicate key in backup header".to_owned(),
            });
        }
    }

    let req = |k: &'static str| -> Result<&str, KeyStoreError> {
        map.get(k)
            .copied()
            .ok_or_else(|| KeyStoreError::BackupInvalid {
                reason: format!("missing `{k}` field in backup header"),
            })
    };

    if req("schema")? != KEY_BACKUP_SCHEMA {
        return Err(KeyStoreError::BackupInvalid {
            reason: "unsupported backup schema".to_owned(),
        });
    }
    if req("kdf")? != BACKUP_KDF_ID {
        return Err(KeyStoreError::BackupInvalid {
            reason: "unsupported backup KDF".to_owned(),
        });
    }
    if req("aead")? != BACKUP_AEAD_ID {
        return Err(KeyStoreError::BackupInvalid {
            reason: "unsupported backup AEAD cipher".to_owned(),
        });
    }
    let iterations_str = req("iterations")?;
    if iterations_str.is_empty() || !iterations_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(KeyStoreError::BackupInvalid {
            reason: "invalid `iterations` value in backup header".to_owned(),
        });
    }
    let iterations: u32 = iterations_str
        .parse()
        .map_err(|_| KeyStoreError::BackupInvalid {
            reason: "invalid `iterations` value in backup header".to_owned(),
        })?;
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(KeyStoreError::BackupInvalid {
            reason: format!(
                "`iterations` out of allowed range ({MIN_KDF_ITERATIONS}..={MAX_KDF_ITERATIONS})"
            ),
        });
    }
    let iter_nz = NonZeroU32::new(iterations).ok_or_else(|| KeyStoreError::BackupInvalid {
        reason: "invalid `iterations` value".to_owned(),
    })?;

    let salt_vec = decode_lowercase_hex(req("salt_hex")?, "salt_hex")?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| KeyStoreError::BackupInvalid {
            reason: "unexpected salt length in backup header".to_owned(),
        })?;

    let nonce_vec = decode_lowercase_hex(req("nonce_hex")?, "nonce_hex")?;
    let nonce_bytes: [u8; NONCE_LEN] =
        nonce_vec
            .try_into()
            .map_err(|_| KeyStoreError::BackupInvalid {
                reason: "unexpected nonce length in backup header".to_owned(),
            })?;

    let mut buf = Zeroizing::new(decode_lowercase_hex(
        req("ciphertext_hex")?,
        "ciphertext_hex",
    )?);
    if buf.len() <= AES_256_GCM.tag_len() || buf.len() > MAX_KEY_FILE_LEN.saturating_add(64) {
        return Err(KeyStoreError::BackupInvalid {
            reason: "unexpected ciphertext length in backup".to_owned(),
        });
    }

    let mut derived = Zeroizing::new([0u8; DERIVED_KEY_LEN]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iter_nz,
        &salt,
        passphrase,
        &mut *derived,
    );

    let aad_bytes = build_aad(iterations, &salt, &nonce_bytes);
    let unbound =
        UnboundKey::new(&AES_256_GCM, &*derived).map_err(|_| KeyStoreError::BackupInvalid {
            reason: "failed to initialize AES-256-GCM key".to_owned(),
        })?;
    drop(derived);
    let aead_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let plaintext_len = aead_key
        .open_in_place(nonce, Aad::from(&aad_bytes), &mut buf)
        .map_err(|_| KeyStoreError::BackupDecrypt)?
        .len();
    buf.truncate(plaintext_len);
    Ok(buf)
}

fn build_aad(iterations: u32, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    aad.extend_from_slice(KEY_BACKUP_SCHEMA.as_bytes());
    aad.push(0);
    aad.extend_from_slice(BACKUP_KDF_ID.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&iterations.to_be_bytes());
    aad.extend_from_slice(BACKUP_AEAD_ID.as_bytes());
    aad.push(0);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

fn write_private_backup_atomic(dest: &Path, bytes: &[u8]) -> Result<(), KeyStoreError> {
    let parent = match dest.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let stem = dest.file_name().unwrap_or_else(|| OsStr::new("key-backup"));
    let (tmp, file) = create_temp(parent, stem, create_private);
    let mut file = file.map_err(|source| io_error(&tmp, source))?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(io_error(&tmp, source));
    }
    if let Err(source) = rename_with_retry(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(io_error(dest, source));
    }
    let _ = sync_dir(parent);
    Ok(())
}
