use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{generate_completions, generate_man_pages};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-assets-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn generates_all_four_shell_completions_for_pqvcs_sign() {
    let dir = unique_temp_dir("completions");
    generate_completions(&dir).unwrap();

    let expected = [
        "pqvcs-sign.bash",
        "_pqvcs-sign",
        "pqvcs-sign.fish",
        "_pqvcs-sign.ps1",
    ];
    for name in expected {
        let content = fs::read_to_string(dir.join(name)).unwrap();
        assert!(!content.trim().is_empty(), "{name} should be non-empty");
        assert!(
            content.contains("pqvcs-sign"),
            "{name} should reference pqvcs-sign"
        );
        for sub in [
            "sign",
            "verify",
            "inspect",
            "attest",
            "verify-attestation",
            "key",
            "setup-ci",
            "keygen",
            "git-signer",
            "rotate",
            "revoke",
            "attest-oidc",
        ] {
            assert!(
                content.contains(sub),
                "{name} should include completion for subcommand `{sub}`"
            );
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn generates_recursive_man1_pages_for_all_top_and_key_subcommands() {
    let dir = unique_temp_dir("man1");
    let count = generate_man_pages(&dir).unwrap();

    let expected = [
        "pqvcs-sign.1",
        "pqvcs-sign-sign.1",
        "pqvcs-sign-verify.1",
        "pqvcs-sign-inspect.1",
        "pqvcs-sign-attest.1",
        "pqvcs-sign-verify-attestation.1",
        "pqvcs-sign-key.1",
        "pqvcs-sign-key-rotate.1",
        "pqvcs-sign-key-revoke.1",
        "pqvcs-sign-key-attest-oidc.1",
        "pqvcs-sign-setup-ci.1",
        "pqvcs-sign-keygen.1",
        "pqvcs-sign-git-signer.1",
    ];
    assert_eq!(count, expected.len());
    for name in expected {
        let path = dir.join(name);
        assert!(path.is_file(), "missing expected man page {name}");
        let content = fs::read_to_string(&path).unwrap();
        let stem = name.strip_suffix(".1").unwrap().to_ascii_uppercase();
        assert!(
            content.contains(&format!(".TH {stem} 1")),
            "{name} missing .TH header for {stem}"
        );
    }
    assert!(!dir.join("pqvcs-sign-help.1").exists());
    assert!(!dir.join("pqvcs-sign-key-help.1").exists());
    let _ = fs::remove_dir_all(&dir);
}
