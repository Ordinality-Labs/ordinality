use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::RootEntry;
use crate::roots::{parse_and_validate_file_uri, path_to_file_uri, RootUriError, RootsManager};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("ord-mcp-roots-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn validates_file_uri_and_rejects_invalid_schemes_or_missing_dirs() {
    let dir = temp_dir("valid space");
    let uri = path_to_file_uri(&dir);
    assert!(uri.starts_with("file://"));
    assert!(uri.contains("%20"));

    let resolved = parse_and_validate_file_uri(&uri).expect("valid file URI");
    assert_eq!(resolved, fs::canonicalize(&dir).unwrap());

    // Non-file scheme rejected
    assert!(matches!(
        parse_and_validate_file_uri("https://example.com/repo"),
        Err(RootUriError::UnsupportedScheme(_))
    ));
    assert!(matches!(
        parse_and_validate_file_uri("/tmp/not-a-uri"),
        Err(RootUriError::UnsupportedScheme(_))
    ));

    // Remote host rejected
    assert!(matches!(
        parse_and_validate_file_uri("file://evil.example/etc"),
        Err(RootUriError::UnsupportedHost(_))
    ));

    // Missing directory rejected
    let missing = dir.join("does-not-exist");
    let missing_uri = path_to_file_uri(&missing);
    assert!(matches!(
        parse_and_validate_file_uri(&missing_uri),
        Err(RootUriError::NotFound { .. })
    ));

    // File (non-directory) rejected
    let file_path = dir.join("file.txt");
    fs::write(&file_path, "hi").unwrap();
    let file_uri = path_to_file_uri(&file_path);
    assert!(matches!(
        parse_and_validate_file_uri(&file_uri),
        Err(RootUriError::NotDirectory(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolves_precedence_and_multi_root_error() {
    let repo_a = temp_dir("repo-a");
    let repo_b = temp_dir("repo-b");
    let explicit = temp_dir("explicit");
    let fallback = temp_dir("fallback");

    let uri_a = path_to_file_uri(&repo_a);
    let uri_b = path_to_file_uri(&repo_b);
    let canon_a = fs::canonicalize(&repo_a).unwrap();
    let canon_b = fs::canonicalize(&repo_b).unwrap();

    let mgr = RootsManager::new();
    // No roots -> fallback
    let res = mgr
        .resolve_target_repo(None, None, &fallback, "status")
        .unwrap();
    assert_eq!(res, fallback);

    // Single discovered root
    let g1 = mgr.begin_refresh();
    mgr.apply_roots_response(
        g1,
        vec![RootEntry {
            uri: uri_a.clone(),
            name: Some("repo-a".to_owned()),
        }],
    );
    let res = mgr
        .resolve_target_repo(None, None, &fallback, "status")
        .unwrap();
    assert_eq!(res, canon_a);

    // Explicit --repo beats single discovered root and per-call root
    let res = mgr
        .resolve_target_repo(Some(&explicit), Some(&uri_b), &fallback, "status")
        .unwrap();
    assert_eq!(res, explicit);

    // Multi-root without per-call root returns structured ambiguous_root error
    let g2 = mgr.begin_refresh();
    mgr.apply_roots_response(
        g2,
        vec![
            RootEntry {
                uri: uri_a.clone(),
                name: Some("repo-a".to_owned()),
            },
            RootEntry {
                uri: uri_b.clone(),
                name: Some("repo-b".to_owned()),
            },
        ],
    );
    let err = mgr
        .resolve_target_repo(None, None, &fallback, "status")
        .unwrap_err();
    assert_eq!(err.kind(), "ambiguous_root");
    assert!(err.message().contains(&uri_a));
    assert!(err.message().contains(&uri_b));
    let roots_list = err
        .details()
        .and_then(|d| d.get("roots"))
        .and_then(|v| v.as_array())
        .expect("structured roots list");
    assert_eq!(roots_list.len(), 2);

    // Multi-root WITH per-call root resolves to the selected repo
    let res = mgr
        .resolve_target_repo(None, Some(&uri_b), &fallback, "status")
        .unwrap();
    assert_eq!(res, canon_b);

    // Invalid per-call root rejected
    let err = mgr
        .resolve_target_repo(None, Some("http://bad"), &fallback, "status")
        .unwrap_err();
    assert_eq!(err.kind(), "invalid_root");

    for p in [repo_a, repo_b, explicit, fallback] {
        let _ = fs::remove_dir_all(Path::new(&p));
    }
}
