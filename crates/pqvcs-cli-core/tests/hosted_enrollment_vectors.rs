//! Golden-vector tests for local `.ord/` hosted state inspection
//! (`pqvcs/hosted-transport-profile/v1`, `pqvcs/hosted-client-credentials/v1`,
//! and `pqvcs/hosted-enrollment-pin/v1|v2` headers).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::hosted_state::{inspect_local_hosted_state, HOSTED_CREDENTIALS_FILE};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("pqvcs-kernel")
        .join("vectors")
        .join("hosted-enrollment")
}

fn temp_ord_dir(tag: &str) -> PathBuf {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-cli-core-hosted-vec-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp .ord dir");
    dir
}

#[test]
fn positive_transport_credentials_and_pin_vectors_inspect_cleanly_without_secret_leaks() {
    let vdir = vectors_dir();
    let secret_peer = "2a".repeat(32);
    let secret_key = "3003020100";

    for (tag, pin_file, transport_file) in [
        (
            "v2-full",
            "pin-v2-with-policy.bin",
            "transport-profile-v1.conf",
        ),
        (
            "v2-min",
            "pin-v2-no-policy.bin",
            "transport-profile-v1-minimal.conf",
        ),
        (
            "v1-legacy",
            "pin-v1-legacy.bin",
            "transport-profile-v1.conf",
        ),
    ] {
        let ord_dir = temp_ord_dir(tag);
        fs::copy(vdir.join(pin_file), ord_dir.join("hosted-enrollment")).expect("copy pin");
        fs::copy(vdir.join(transport_file), ord_dir.join("hosted-transport"))
            .expect("copy transport");
        let creds_dest = ord_dir.join(HOSTED_CREDENTIALS_FILE);
        fs::copy(vdir.join("client-credentials-v1.conf"), &creds_dest).expect("copy credentials");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&creds_dest, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }

        let state = inspect_local_hosted_state(&ord_dir, 1_700_000_000_000);
        assert!(
            state.pin.present && state.pin.valid,
            "pin failed for {tag}: {state:?}"
        );
        assert!(
            state.transport.present && state.transport.valid,
            "transport failed for {tag}: {state:?}"
        );
        assert!(
            state.credentials.present && state.credentials.valid,
            "credentials failed for {tag}: {state:?}"
        );
        assert_eq!(
            state.credentials.identity.as_deref(),
            Some("developer-synthetic@example.test")
        );
        assert_eq!(state.credentials.expires_at_ms, Some(1_798_761_599_000));
        assert_eq!(state.credentials.expired, Some(false));
        assert!(state.credentials.permissions_ok);

        let debug_text = format!("{state:?}");
        assert!(
            !debug_text.contains(&secret_peer),
            "peer_secret_hex leaked in Debug output"
        );
        assert!(
            !debug_text.contains(secret_key),
            "private_key_pkcs8_der_hex leaked in Debug output"
        );

        let _ = fs::remove_dir_all(&ord_dir);
    }
}

#[test]
fn negative_transport_and_credentials_vectors_are_rejected_without_secret_leaks() {
    let vdir = vectors_dir();
    let secret_peer = "2a".repeat(32);
    let secret_key = "3003020100";

    for (tag, file, expected_err) in [
        (
            "tp-unknown",
            "neg-transport-v1-unknown-key.conf",
            "hosted-transport contains unknown key",
        ),
        (
            "tp-dup",
            "neg-transport-v1-duplicate-key.conf",
            "duplicate key in config file",
        ),
    ] {
        let ord_dir = temp_ord_dir(tag);
        fs::copy(vdir.join(file), ord_dir.join("hosted-transport")).expect("copy neg transport");
        let state = inspect_local_hosted_state(&ord_dir, 1_700_000_000_000);
        assert!(state.transport.present && !state.transport.valid);
        assert_eq!(state.transport.error.as_deref(), Some(expected_err));
        let _ = fs::remove_dir_all(&ord_dir);
    }

    for (tag, file, expected_err) in [
        (
            "creds-unknown",
            "neg-credentials-v1-unknown-key.conf",
            "credentials file contains unknown key",
        ),
        (
            "creds-dup",
            "neg-credentials-v1-duplicate-key.conf",
            "duplicate key in config file",
        ),
    ] {
        let ord_dir = temp_ord_dir(tag);
        let creds_dest = ord_dir.join(HOSTED_CREDENTIALS_FILE);
        fs::copy(vdir.join(file), &creds_dest).expect("copy neg credentials");
        let state = inspect_local_hosted_state(&ord_dir, 1_700_000_000_000);
        assert!(state.credentials.present && !state.credentials.valid);
        assert_eq!(state.credentials.error.as_deref(), Some(expected_err));
        let debug_text = format!("{state:?}");
        assert!(!debug_text.contains(&secret_peer));
        assert!(!debug_text.contains(secret_key));
        let _ = fs::remove_dir_all(&ord_dir);
    }
}
