//! Atomic local device key rotation with non-overwriting archive backups.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};

use super::{
    create_private, create_temp, io_error, read_private_key_file, rename_no_replace,
    rename_with_retry, sync_dir, unreadable, unsupported_rename_error, write_key, KeyStore,
    Written, MAX_TEMP_ATTEMPTS,
};
use crate::error::KeyStoreError;

/// Result of rotating a key entry via [`KeyStore::rotate`].
#[derive(Debug)]
pub struct RotatedKey {
    /// The newly generated active key pair.
    pub new_key: KeyPair,
    /// The `Key_ID` of the archived previous key, if an existing valid key was present.
    pub previous_key_id: Option<KeyId>,
    /// The archive entry name inside the key store directory, if an existing file was archived.
    pub archive_entry: Option<String>,
}

impl KeyStore {
    /// Rotates `entry` to a fresh `profile` key pair, archiving any existing
    /// key file under a unique non-colliding backup name inside the same
    /// private key directory before atomically replacing `entry`.
    ///
    /// Existing valid keys are archived as `<entry>.archived-<key_id_prefix12>`
    /// (with `-<n>` appended on collision); damaged files that pass directory
    /// and file permission checks are archived as `<entry>.archived-damaged`.
    /// Never overwrites or deletes an existing archived key file.
    pub fn rotate(&self, entry: &str, profile: Profile) -> Result<RotatedKey, KeyStoreError> {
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

        let (new_pair, new_secret) = KeyPair::generate_exportable(profile)?;
        let text = new_secret.to_text()?;
        let new_key_id = new_secret.key_id();
        let path = self.path(entry);

        let (tmp, file) = create_temp(&self.dir, OsStr::new(entry), create_private);
        let mut file = file.map_err(|source| io_error(&tmp, source))?;
        if let Err(source) = write_key(&mut file, &text) {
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
                        self.record_durability_confirmation(entry, new_key_id);
                        drop(new_secret);
                        Ok(RotatedKey {
                            new_key: new_pair,
                            previous_key_id: None,
                            archive_entry: None,
                        })
                    }
                    Written::LostRace => {
                        drop(new_secret);
                        #[cfg(unix)]
                        {
                            let (dir_file, expected_uid, (key, pair)) =
                                self.load_existing_with_dir(entry)?;
                            self.confirm_durability_for_in_dir(
                                &dir_file,
                                expected_uid,
                                entry,
                                key.key_id(),
                            )?;
                            drop(key);
                            Ok(RotatedKey {
                                new_key: pair,
                                previous_key_id: None,
                                archive_entry: None,
                            })
                        }
                        #[cfg(not(unix))]
                        {
                            let (key, pair) = self.load_existing(entry)?;
                            drop(key);
                            Ok(RotatedKey {
                                new_key: pair,
                                previous_key_id: None,
                                archive_entry: None,
                            })
                        }
                    }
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
                self.record_durability_confirmation(entry, new_key_id);
                drop(new_secret);
                Ok(RotatedKey {
                    new_key: new_pair,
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
                self.record_durability_confirmation(entry, new_key_id);
                drop(new_secret);
                Ok(RotatedKey {
                    new_key: new_pair,
                    previous_key_id: None,
                    archive_entry: Some(archive_entry),
                })
            }
        }
    }

    pub(super) fn archive_existing_entry(
        &self,
        entry: &str,
        src_path: &Path,
        base_name: &str,
    ) -> Result<String, KeyStoreError> {
        for attempt in 0u32..MAX_TEMP_ATTEMPTS {
            let candidate = if attempt == 0 {
                base_name.to_owned()
            } else {
                format!("{base_name}-{attempt}")
            };
            let dest = self.path(&candidate);
            match self.hard_link(src_path, &dest) {
                Ok(()) => {
                    sync_dir(&self.dir).map_err(|source| io_error(&self.dir, source))?;
                    return Ok(candidate);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    // Hard links unavailable on this volume: copy into a private temp file
                    // and publish with rename_no_replace so existing archives are never overwritten.
                    let bytes = read_private_key_file(src_path)
                        .map_err(|err| match err {
                            KeyStoreError::Io { source, .. } => unreadable(entry, source),
                            other => other,
                        })?
                        .ok_or_else(|| KeyStoreError::Damaged {
                            entry: entry.to_owned(),
                        })?;
                    let (copy_tmp, copy_file) =
                        create_temp(&self.dir, OsStr::new(&candidate), create_private);
                    let mut copy_file = copy_file.map_err(|source| io_error(&copy_tmp, source))?;
                    let write_res = copy_file
                        .write_all(&bytes)
                        .and_then(|()| copy_file.sync_all());
                    drop(copy_file);
                    drop(bytes);
                    if let Err(source) = write_res {
                        let _ = fs::remove_file(&copy_tmp);
                        return Err(io_error(&copy_tmp, source));
                    }
                    let res = rename_no_replace(&copy_tmp, &dest);
                    let _ = fs::remove_file(&copy_tmp);
                    match res {
                        Ok(()) => {
                            sync_dir(&self.dir).map_err(|source| io_error(&self.dir, source))?;
                            return Ok(candidate);
                        }
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(source) if unsupported_rename_error(&source) => {
                            return Err(KeyStoreError::NoAtomicCreate {
                                entry: candidate,
                                dir: self.dir.clone(),
                                source,
                            });
                        }
                        Err(source) => return Err(io_error(&dest, source)),
                    }
                }
            }
        }
        Err(io_error(
            &self.path(base_name),
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a unique archive name for rotated key",
            ),
        ))
    }
}

pub(super) fn key_id_prefix12(id: KeyId) -> String {
    let mut out = String::with_capacity(12);
    for byte in id.as_bytes().iter().take(6) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
