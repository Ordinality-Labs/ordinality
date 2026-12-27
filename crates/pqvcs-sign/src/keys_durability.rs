//! Confirmed laptop-key loading helpers and debug-build fault injection hooks.

use pqvcs_kernel::crypto::{KeyId, KeyPair, SigAlgorithm};
use pqvcs_keystore::{KeyStore, KeyStoreError};
#[cfg(all(debug_assertions, unix))]
use std::io;
#[cfg(all(debug_assertions, unix))]
use std::path::{Path, PathBuf};

#[cfg(not(all(debug_assertions, unix)))]
pub(crate) fn load_existing_laptop_key_metadata(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    store.load_metadata_confirmed(entry)
}

#[cfg(all(debug_assertions, unix))]
pub(crate) fn load_existing_laptop_key_metadata(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    if take_confirm_durability_fault(store.dir()) {
        if store.load_metadata(entry)?.is_some() {
            return Err(KeyStoreError::PublicationUncertain {
                entry: entry.to_owned(),
                dir: store.dir().to_path_buf(),
                source: io::Error::other("injected directory flush failure"),
            });
        }
        return Ok(None);
    }
    store.load_metadata_confirmed(entry)
}

#[cfg(not(all(debug_assertions, unix)))]
pub(crate) fn load_confirmed_laptop_key(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<KeyPair>, KeyStoreError> {
    store.load_confirmed_key_pair(entry)
}

#[cfg(all(debug_assertions, unix))]
pub(crate) fn load_confirmed_laptop_key(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<KeyPair>, KeyStoreError> {
    if take_confirm_durability_fault(store.dir()) {
        return Err(KeyStoreError::PublicationUncertain {
            entry: entry.to_owned(),
            dir: store.dir().to_path_buf(),
            source: io::Error::other("injected directory flush failure"),
        });
    }
    store.load_confirmed_key_pair(entry)
}

#[cfg(all(debug_assertions, unix))]
thread_local! {
    static CONFIRM_FAULTS: std::cell::RefCell<std::collections::VecDeque<PathBuf>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn fail_next_confirm_durability(dir: impl Into<PathBuf>) {
    CONFIRM_FAULTS.with(|faults| faults.borrow_mut().push_back(dir.into()));
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn take_confirm_durability_fault(dir: &Path) -> bool {
    CONFIRM_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let Some(index) = faults.iter().position(|target| target == dir) else {
            return false;
        };
        faults.remove(index);
        true
    })
}
