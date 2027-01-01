use std::fs;
use std::path::Path;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{scan_shelves, shelves_dir, validate_shelf_name, write_shelf, ShelfManifest};
use crate::repo::Repo;

fn sample_id(byte: u8) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).expect("valid sha384 digest")
}

#[test]
fn shelf_name_validation_accepts_safe_names_and_rejects_unsafe() {
    for ok in ["wip", "feature-wip", "fix_123", "a.b-c_1"] {
        assert!(validate_shelf_name(ok).is_ok(), "should accept {ok}");
    }
    for bad in [
        "",
        "-flag",
        ".hidden",
        "trailing.",
        "trailing ",
        "a/b",
        "a\\b",
        "a..b",
        "..",
        "CON",
        "con.txt",
        "NUL",
        "com1",
        "LPT9.json",
        "bad space",
        "bad:char",
    ] {
        assert!(validate_shelf_name(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn manifest_encodes_canonically_with_sorted_keys_and_lf() {
    let manifest = ShelfManifest {
        name: "feature-wip".to_owned(),
        message: Some("auth refactor".to_owned()),
        created_at: 1_700_000_000_000,
        base_tree: sample_id(0x11),
        shelf_tree: sample_id(0x22),
        paths: Some(vec!["src/auth.rs".to_owned()]),
    };
    let encoded = manifest.encode();
    assert!(encoded.ends_with('\n'));
    assert!(!encoded.contains("\r\n"));
    assert_eq!(encoded.matches('\n').count(), 1);
    let base_pos = encoded.find("\"base_tree\"").expect("base_tree");
    let created_pos = encoded.find("\"created_at\"").expect("created_at");
    let msg_pos = encoded.find("\"message\"").expect("message");
    let name_pos = encoded.find("\"name\"").expect("name");
    let paths_pos = encoded.find("\"paths\"").expect("paths");
    let schema_pos = encoded.find("\"schema\"").expect("schema");
    let shelf_pos = encoded.find("\"shelf_tree\"").expect("shelf_tree");
    assert!(base_pos < created_pos);
    assert!(created_pos < msg_pos);
    assert!(msg_pos < name_pos);
    assert!(name_pos < paths_pos);
    assert!(paths_pos < schema_pos);
    assert!(schema_pos < shelf_pos);

    let decoded = ShelfManifest::decode(
        encoded.as_bytes(),
        Path::new(".ord/shelves/feature-wip.json"),
        Some("feature-wip"),
    )
    .expect("round-trip decode");
    assert_eq!(decoded, manifest);
}

#[test]
fn manifest_decode_rejects_unknown_version_and_damaged_json_with_path() {
    let path = Path::new(".ord/shelves/bad.json");
    let base = sample_id(0x11).render();
    let shelf = sample_id(0x22).render();
    let future = format!(
        "{{\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"schema\":\"pqvcs/shelf/v99\",\"shelf_tree\":\"{shelf}\"}}\n"
    );
    let err = ShelfManifest::decode(future.as_bytes(), path, Some("bad"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("pqvcs/shelf/v99"), "{err}");
    assert!(err.contains(".ord/shelves/bad.json"), "{err}");

    let broken = ShelfManifest::decode(b"{not json", path, Some("bad"))
        .unwrap_err()
        .to_string();
    assert!(broken.contains(".ord/shelves/bad.json"), "{broken}");

    let dup = format!(
        "{{\"base_tree\":\"{base}\",\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{shelf}\"}}\n"
    );
    let dup_err = ShelfManifest::decode(dup.as_bytes(), path, Some("bad"))
        .unwrap_err()
        .to_string();
    assert!(dup_err.contains("duplicate"), "{dup_err}");
    assert!(dup_err.contains(".ord/shelves/bad.json"), "{dup_err}");

    for bad_paths in [r#"[""]"#, r#"["src/lib.rs",""]"#] {
        let empty_path = format!(
            "{{\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"paths\":{bad_paths},\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{shelf}\"}}\n"
        );
        let err = ShelfManifest::decode(empty_path.as_bytes(), path, Some("bad"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-empty"), "{err}");
        assert!(err.contains(".ord/shelves/bad.json"), "{err}");
    }
}

#[test]
fn manifest_decode_accepts_null_optional_fields_and_sha512_ids() {
    let path = Path::new(".ord/shelves/sha512-shelf.json");
    let base =
        ObjectId::from_digest(HashAlgorithm::Sha512, &[0xAA; 64]).expect("valid sha512 digest");
    let shelf =
        ObjectId::from_digest(HashAlgorithm::Sha512, &[0xBB; 64]).expect("valid sha512 digest");
    let json = format!(
        "{{\"base_tree\":\"{}\",\"created_at\":1700000000000,\"message\":null,\"name\":\"sha512-shelf\",\"paths\":null,\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{}\"}}\n",
        base.render(),
        shelf.render(),
    );
    let decoded =
        ShelfManifest::decode(json.as_bytes(), path, Some("sha512-shelf")).expect("valid decode");
    assert_eq!(decoded.name, "sha512-shelf");
    assert_eq!(decoded.message, None);
    assert_eq!(decoded.paths, None);
    assert_eq!(decoded.base_tree, base);
    assert_eq!(decoded.shelf_tree, shelf);
}

#[test]
fn scan_shelves_collects_valid_and_damaged_entries_separately() {
    let root = std::env::temp_dir().join(format!("ord-shelve-scan-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(
        &root,
        HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::Profile::Default,
    )
    .unwrap();
    let dir = shelves_dir(&repo);
    fs::create_dir_all(&dir).unwrap();

    let valid = ShelfManifest {
        name: "good".to_owned(),
        message: Some("ok".to_owned()),
        created_at: 42,
        base_tree: sample_id(0x01),
        shelf_tree: sample_id(0x02),
        paths: None,
    };
    write_shelf(&repo, &valid).unwrap();
    fs::write(dir.join(".tmp-in-flight"), b"partial").unwrap();
    fs::write(dir.join("broken.json"), b"{truncated").unwrap();
    fs::write(dir.join("Thumbs.db"), b"binary").unwrap();
    fs::create_dir(dir.join("stray-dir")).unwrap();

    let scan = scan_shelves(&repo).unwrap();
    assert_eq!(scan.shelves, vec![valid]);
    assert_eq!(scan.damaged.len(), 3);

    let broken = scan
        .damaged
        .iter()
        .find(|e| e.file_name == "broken.json")
        .expect("broken.json");
    assert_eq!(broken.shelf_name.as_deref(), Some("broken"));

    let thumbs = scan
        .damaged
        .iter()
        .find(|e| e.file_name == "Thumbs.db")
        .expect("Thumbs.db");
    assert_eq!(thumbs.shelf_name, None);

    let stray_dir = scan
        .damaged
        .iter()
        .find(|e| e.file_name == "stray-dir")
        .expect("stray-dir");
    assert_eq!(stray_dir.shelf_name, None);

    let _ = fs::remove_dir_all(&root);
}
