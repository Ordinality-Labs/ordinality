use crate::{KeyStoreError, DEVICE_KEY_DIR_VAR};

#[test]
fn no_location_error_names_ord_key_dir() {
    let msg = KeyStoreError::NoLocation.to_string();
    assert_eq!(
        msg,
        "no place for device keys was found; set ORD_KEY_DIR to a directory"
    );
    assert!(msg.contains(DEVICE_KEY_DIR_VAR), "{msg}");
}
