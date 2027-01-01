//! `pqvcs-keystore`: key files, under the signing on-ramp's key-store rules.
//!
//! One copy of those rules serves both tools: `pqvcs-sign` keeps its laptop
//! key here with its own directory, variable and file name, and the `ord` CLI
//! keeps its Device_Keys in the Device_Key_Dir (M2 Requirements 7 and 17).
//! The code was moved from `pqvcs-sign/src/keys.rs` without changing what it
//! does.

// No panics on input data. Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod error;
pub mod file;
mod helper_pool;
pub mod signer;
#[cfg(windows)]
mod windows_acl;

pub use error::KeyStoreError;
pub use file::{
    device_entry_name, durability_marker_name, Created, DeviceKeyDirEnvStatus, DeviceKeyDirSource,
    KeyStore, RestoredKey, RotatedKey, DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_VARS, KEY_BACKUP_SCHEMA,
    LEGACY_DEVICE_KEY_DIR_VAR,
};
pub use signer::{
    CloudKmsSigner, KeyUri, OsKeychainSigner, Pkcs11Signer, SignerBackend, SignerBackendKind,
    SoftwareSigner,
};

#[cfg(test)]
mod backend_file_store_hooks;
#[cfg(test)]
mod backend_prop_keystore;
#[cfg(test)]
mod error_tests;
#[cfg(all(test, unix))]
mod helper_pool_tests;
