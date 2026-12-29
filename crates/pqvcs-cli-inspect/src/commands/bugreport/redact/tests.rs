use std::path::PathBuf;

use super::redact_text;

#[test]
fn redact_text_scrubs_home_and_repo_paths() {
    let repo = PathBuf::from("/tmp/ord-secret-project");
    let raw = "repo=/tmp/ord-secret-project/src/main.rs home=/home/alice/.config/ord win=C:\\Users\\bob\\repo mac=/Users/alice/work";
    let clean = redact_text(raw, &[repo], None);
    assert!(!clean.contains("ord-secret-project"), "{clean}");
    assert!(!clean.contains("/home/alice"), "{clean}");
    assert!(!clean.contains("C:\\Users\\bob"), "{clean}");
    assert!(!clean.contains("/Users/alice"), "{clean}");
    assert!(clean.contains("<REPO>/src/main.rs"), "{clean}");
    assert!(clean.contains("<HOME>/.config/ord"), "{clean}");
    assert!(clean.contains("<HOME>\\repo"), "{clean}");
    assert!(clean.contains("<HOME>/work"), "{clean}");
}

#[test]
fn redact_text_scrubs_ord_key_dir_pqvcs_key_dir_and_explicit_key_dir() {
    let mut env = pqvcs_cli_core::env::EnvGuard::new();
    env.set("ORD_KEY_DIR", "/var/private/ord-keys/");
    env.set("PQVCS_KEY_DIR", "/var/private/legacy-keys");

    let explicit = PathBuf::from("/var/private/explicit-override");
    let raw = "primary=/var/private/ord-keys/device-key-default legacy=/var/private/legacy-keys/key override=/var/private/explicit-override/key";
    let clean = redact_text(raw, &[], Some(&explicit));
    assert!(!clean.contains("/var/private/ord-keys"), "{clean}");
    assert!(!clean.contains("/var/private/legacy-keys"), "{clean}");
    assert!(!clean.contains("/var/private/explicit-override"), "{clean}");
    assert!(
        clean.contains("primary=<KEY_DIR>/device-key-default"),
        "{clean}"
    );
    assert!(clean.contains("legacy=<KEY_DIR>/key"), "{clean}");
    assert!(clean.contains("override=<KEY_DIR>/key"), "{clean}");

    // Explicit key_dir override still redacts when env vars are unset.
    env.remove("ORD_KEY_DIR");
    env.remove("PQVCS_KEY_DIR");
    let only_override = redact_text(
        "ready at /var/private/explicit-override",
        &[],
        Some(&explicit),
    );
    assert_eq!(only_override, "ready at <KEY_DIR>");
}

#[test]
fn redact_text_scrubs_keys_and_tokens() {
    let pem_begin = format!("-----{} {}-----", "BEGIN", "PRIVATE KEY");
    let pem_end = format!("-----{} {}-----", "END", "PRIVATE KEY");
    let pem_body = ["SYNTHETIC", "TEST", "PEM", "BODY", "0123456789"].join("");
    let secret_key_line = format!("Secret_Key_Text: pqvcs/{}/v1/test000", "secretkey");
    let bearer_tok = format!("{}.payload.sig", "eyJhbGciOiJIUzI1NiJ9");
    let gh_tok = format!("{}_{}", "ghp", "1234567890abcdefghijklmnopqrstuvwxyz");
    let raw = format!(
        "{pem_begin}\n{pem_body}\n{pem_end}\n{secret_key_line}\nAuthorization: Bearer {bearer_tok}\ntoken={gh_tok}\nGH_TOKEN=super_secret_value\nurl=https://alice:hunter2@github.com/Ordinality-Labs/ordinality.git\n"
    );
    let clean = redact_text(&raw, &[], None);
    assert!(!clean.contains(&pem_body), "{clean}");
    assert!(!clean.contains("pqvcs/secretkey/v1/test000"), "{clean}");
    assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"), "{clean}");
    assert!(!clean.contains("ghp_1234567890"), "{clean}");
    assert!(!clean.contains("super_secret_value"), "{clean}");
    assert!(!clean.contains("hunter2"), "{clean}");
    assert!(clean.contains("<REDACTED_KEY>"), "{clean}");
    assert!(clean.contains("Bearer <REDACTED_TOKEN>"), "{clean}");
    assert!(clean.contains("https://<REDACTED>@github.com"), "{clean}");
}

#[test]
fn redact_text_scrubs_display_escaped_windows_paths() {
    let mut env = pqvcs_cli_core::env::EnvGuard::new();
    env.remove("ORD_KEY_DIR");
    env.remove("PQVCS_KEY_DIR");
    env.set("USERPROFILE", r"C:\Users\alice");

    let repo = PathBuf::from(r"C:\Users\alice\AppData\Local\Temp\ord-1\work");
    let key_dir = PathBuf::from(r"C:\Users\alice\AppData\Local\Temp\ord-1\device-keys");
    let escaped_repo = pqvcs_cli_core::display::escape(repo.as_os_str().as_encoded_bytes());
    let escaped_key_dir = pqvcs_cli_core::display::escape(key_dir.as_os_str().as_encoded_bytes());
    let raw = format!(
        "device key store directory ready at {escaped_key_dir}\nrepository at {escaped_repo}: ok\nhome=C:\\\\Users\\\\bob\\\\repo"
    );

    let clean = redact_text(&raw, &[repo], Some(&key_dir));
    assert!(!clean.contains("device-keys"), "{clean}");
    assert!(!clean.contains("ord-1"), "{clean}");
    assert!(!clean.contains("alice"), "{clean}");
    assert!(!clean.contains("bob"), "{clean}");
    assert!(
        clean.contains("device key store directory ready at <KEY_DIR>"),
        "{clean}"
    );
    assert!(clean.contains("repository at <REPO>: ok"), "{clean}");
    assert!(clean.contains("home=<HOME>\\\\repo"), "{clean}");
}
