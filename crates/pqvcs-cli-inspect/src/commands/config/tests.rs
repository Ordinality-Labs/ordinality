use pqvcs_cli_core::prefs::STORAGE_KEY_NAMES;

use super::{storage_key_catalog, ConfigKey, ALL_STORAGE_KEYS};

#[test]
fn storage_key_names_match_all_storage_keys_catalog() {
    let inspect_names: Vec<&str> = ALL_STORAGE_KEYS
        .into_iter()
        .map(ConfigKey::as_str)
        .collect();
    assert_eq!(STORAGE_KEY_NAMES, inspect_names.as_slice());

    let catalog_names: Vec<&str> = storage_key_catalog()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(STORAGE_KEY_NAMES, catalog_names.as_slice());
}
