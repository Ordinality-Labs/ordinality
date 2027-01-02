use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

use super::objects::{resolve_objects_from_roots_with_budget_and_stats, ObjectRootBudget};
use crate::error::CliError;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = crate::test_tmp::temp_root().join(format!(
            "pqvcs-proof-verify-objects-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_object_in_layout(root: &Path, body: &[u8], layout: usize) -> ([u8; 48], PathBuf) {
    let id = pqvcs_wire_proofs::change_proof::sha384(body);
    let hex_id = hex::encode(id);
    let prefix_1 = hex_id.get(..2).unwrap();
    let prefix_2 = hex_id.get(2..4).unwrap();
    let rest_94 = hex_id.get(2..).unwrap();
    let path = match layout {
        0 => root.join(&hex_id),
        1 => root.join(prefix_1).join(&hex_id),
        2 => root.join(prefix_1).join(prefix_2).join(&hex_id),
        3 => root.join("sha384").join(prefix_1).join(rest_94),
        _ => root.join(prefix_1).join(rest_94),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, body).unwrap();
    (id, path)
}

fn pack_all_loose_objects(store: &FsStore) {
    let loose_ids: Vec<_> = store
        .list_loose_objects()
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(!loose_ids.is_empty());
    store.pack_objects(&loose_ids).unwrap();
    store.remove_loose_objects(&loose_ids).unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());
}

fn io_error_path_and_message(err: &CliError) -> (PathBuf, String) {
    match err {
        CliError::Io { path, source } => (path.clone(), source.to_string()),
        other => panic!("expected CliError::Io, got {other:?}"),
    }
}

#[test]
fn memoizes_root_layout_after_first_match_in_serial_and_parallel() {
    let dir = TempDir::new("memoize-layout");
    let object_count: usize = 20;
    let mut required = BTreeSet::new();
    let mut expected = Vec::new();
    for idx in 0..object_count {
        let body = format!("memoized-layout-4-object-{idx:03}").into_bytes();
        // Layout 4 (`root/<p1>/<rest94>`) is the last layout in default probe order.
        let (id, _) = write_object_in_layout(&dir.0, &body, 4);
        required.insert(id);
        expected.push((id, body));
    }

    // Without memoization: 20 * 5 = 100 probes.
    // With memoization: object 0 probes layouts 0..=4 (5 probes), and objects 1..20 probe layout 4 first (1 probe each).
    let expected_probes = 5usize.saturating_add(object_count.saturating_sub(1));

    let (serial_found, serial_stats) = resolve_objects_from_roots_with_budget_and_stats(
        std::slice::from_ref(&dir.0),
        &required,
        ObjectRootBudget::default(),
        Some(1),
    )
    .unwrap();
    assert_eq!(serial_stats.loose_probes, expected_probes);
    assert_eq!(serial_stats.parallel_chunks, 0);

    let (parallel_found, parallel_stats) = resolve_objects_from_roots_with_budget_and_stats(
        std::slice::from_ref(&dir.0),
        &required,
        ObjectRootBudget::default(),
        Some(4),
    )
    .unwrap();
    assert_eq!(parallel_stats.loose_probes, expected_probes);
    assert!(parallel_stats.parallel_chunks >= 1);
    assert_eq!(serial_found, parallel_found);
    for (id, body) in expected {
        assert_eq!(parallel_found.get(id.as_slice()), Some(&body));
    }
}

#[test]
fn mixed_layout_roots_and_packfiles_fall_back_cleanly_in_parallel() {
    let dir = TempDir::new("mixed-layout-pack");
    let loose_root = dir.0.join("loose-root");
    let store_root = dir.0.join("packed-store");
    fs::create_dir_all(&loose_root).unwrap();
    let store = FsStore::new(&store_root, HashAlgorithm::Sha384);

    let mut required = BTreeSet::new();
    let mut expected = Vec::new();

    // Place 15 loose objects across all 5 layouts in loose_root.
    for idx in 0..15usize {
        let body = format!("mixed-loose-{idx:02}").into_bytes();
        let layout = idx % 5;
        let (id, _) = write_object_in_layout(&loose_root, &body, layout);
        required.insert(id);
        expected.push((id, body));
    }

    // Place 6 packed objects in store_root/objects/packs.
    for idx in 0..6usize {
        let body = Blob {
            content: format!("mixed-packed-{idx:02}").into_bytes(),
        }
        .encode()
        .unwrap();
        let id: [u8; 48] = store.put(&body).unwrap().digest().try_into().unwrap();
        required.insert(id);
        expected.push((id, body));
    }
    pack_all_loose_objects(&store);

    // Also include 2 missing objects to verify missing reporting stays deterministic.
    let missing_a = pqvcs_wire_proofs::change_proof::sha384(b"missing-a");
    let missing_b = pqvcs_wire_proofs::change_proof::sha384(b"missing-b");
    required.insert(missing_a);
    required.insert(missing_b);

    let roots = [loose_root, store_root.join("objects")];
    let (serial_found, _) = resolve_objects_from_roots_with_budget_and_stats(
        &roots,
        &required,
        ObjectRootBudget::default(),
        Some(1),
    )
    .unwrap();
    let (parallel_found, parallel_stats) = resolve_objects_from_roots_with_budget_and_stats(
        &roots,
        &required,
        ObjectRootBudget::default(),
        Some(4),
    )
    .unwrap();

    assert!(parallel_stats.parallel_chunks >= 1);
    assert_eq!(serial_found, parallel_found);
    assert_eq!(parallel_found.len(), expected.len());
    assert!(!parallel_found.contains_key(missing_a.as_slice()));
    assert!(!parallel_found.contains_key(missing_b.as_slice()));
    for (id, body) in expected {
        assert_eq!(parallel_found.get(id.as_slice()), Some(&body));
    }
}

#[cfg(unix)]
#[test]
fn symlink_at_memoized_layout_is_rejected_and_falls_back_cleanly() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("symlink-memoized");
    let root = dir.0.join("objects");
    let external = dir.0.join("external");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&external).unwrap();

    let mut required = BTreeSet::new();
    let mut expected_present = Vec::new();

    // Seed 10 real objects in layout 3 (`sha384/<p1>/<rest94>`) so layout 3 is memoized.
    for idx in 0..10usize {
        let body = format!("real-layout3-{idx:02}").into_bytes();
        let (id, _) = write_object_in_layout(&root, &body, 3);
        required.insert(id);
        expected_present.push((id, body));
    }

    // Object whose ONLY copy is behind a symlink at layout 3 must NOT be resolved.
    let symlink_only_body = b"symlink-only-object".to_vec();
    let symlink_only_id = pqvcs_wire_proofs::change_proof::sha384(&symlink_only_body);
    let external_only = external.join("only-target");
    fs::write(&external_only, &symlink_only_body).unwrap();
    let only_hex = hex::encode(symlink_only_id);
    let only_link = root
        .join("sha384")
        .join(only_hex.get(..2).unwrap())
        .join(only_hex.get(2..).unwrap());
    fs::create_dir_all(only_link.parent().unwrap()).unwrap();
    symlink(&external_only, &only_link).unwrap();
    required.insert(symlink_only_id);

    // Object with a symlink at memoized layout 3 AND a real regular file at fallback layout 0
    // must reject the symlink and resolve the real regular file.
    let fallback_body = b"symlink-fallback-object".to_vec();
    let (fallback_id, _) = write_object_in_layout(&root, &fallback_body, 0);
    let external_fallback = external.join("fallback-target");
    fs::write(&external_fallback, &fallback_body).unwrap();
    let fb_hex = hex::encode(fallback_id);
    let fb_link = root
        .join("sha384")
        .join(fb_hex.get(..2).unwrap())
        .join(fb_hex.get(2..).unwrap());
    fs::create_dir_all(fb_link.parent().unwrap()).unwrap();
    symlink(&external_fallback, &fb_link).unwrap();
    required.insert(fallback_id);
    expected_present.push((fallback_id, fallback_body));

    for workers in [1usize, 4usize] {
        let (found, _) = resolve_objects_from_roots_with_budget_and_stats(
            std::slice::from_ref(&root),
            &required,
            ObjectRootBudget::default(),
            Some(workers),
        )
        .unwrap();
        assert!(
            !found.contains_key(symlink_only_id.as_slice()),
            "symlink-only object must not be resolved (workers={workers})"
        );
        assert_eq!(found.len(), expected_present.len());
        for (id, body) in &expected_present {
            assert_eq!(found.get(id.as_slice()), Some(body));
        }
    }
}

#[test]
fn parallel_budget_exhaustion_errors_are_deterministic_and_match_serial() {
    let dir = TempDir::new("deterministic-budgets");
    let mut required = BTreeSet::new();
    for idx in 0..24usize {
        // Fixed 32-byte bodies so cumulative byte accounting is predictable.
        let body = format!("deterministic-budget-object-{idx:04}").into_bytes();
        assert_eq!(body.len(), 32);
        let (id, _) = write_object_in_layout(&dir.0, &body, 3);
        required.insert(id);
    }

    // 1. Total-byte budget exhaustion: 10 objects = 320 bytes; 11th sorted object trips budget.
    let byte_budget = ObjectRootBudget {
        max_file_bytes: 1024,
        max_files: 100,
        max_total_bytes: 320,
    };
    let serial_byte_err = io_error_path_and_message(
        &resolve_objects_from_roots_with_budget_and_stats(
            std::slice::from_ref(&dir.0),
            &required,
            byte_budget,
            Some(1),
        )
        .unwrap_err(),
    );
    assert!(serial_byte_err.1.contains("total bytes exceed budget"));
    for _ in 0..5 {
        let parallel_byte_err = io_error_path_and_message(
            &resolve_objects_from_roots_with_budget_and_stats(
                std::slice::from_ref(&dir.0),
                &required,
                byte_budget,
                Some(4),
            )
            .unwrap_err(),
        );
        assert_eq!(parallel_byte_err, serial_byte_err);
    }

    // 2. File-count budget exhaustion: 9th sorted object trips max_files = 8.
    let file_budget = ObjectRootBudget {
        max_file_bytes: 1024,
        max_files: 8,
        max_total_bytes: 10_000,
    };
    let serial_file_err = io_error_path_and_message(
        &resolve_objects_from_roots_with_budget_and_stats(
            std::slice::from_ref(&dir.0),
            &required,
            file_budget,
            Some(1),
        )
        .unwrap_err(),
    );
    assert!(serial_file_err.1.contains("file count exceeds budget"));
    for _ in 0..5 {
        let parallel_file_err = io_error_path_and_message(
            &resolve_objects_from_roots_with_budget_and_stats(
                std::slice::from_ref(&dir.0),
                &required,
                file_budget,
                Some(4),
            )
            .unwrap_err(),
        );
        assert_eq!(parallel_file_err, serial_file_err);
    }

    // 3. Per-file byte limit exhaustion: 2 oversized objects in the set; must always report
    // the lexicographically smallest oversized object.
    let oversized_a = vec![b'a'; 128];
    let oversized_b = vec![b'b'; 128];
    let (id_a, _) = write_object_in_layout(&dir.0, &oversized_a, 3);
    let (id_b, _) = write_object_in_layout(&dir.0, &oversized_b, 3);
    required.insert(id_a);
    required.insert(id_b);

    let per_file_budget = ObjectRootBudget {
        max_file_bytes: 64,
        max_files: 100,
        max_total_bytes: 10_000,
    };
    let serial_per_file_err = io_error_path_and_message(
        &resolve_objects_from_roots_with_budget_and_stats(
            std::slice::from_ref(&dir.0),
            &required,
            per_file_budget,
            Some(1),
        )
        .unwrap_err(),
    );
    assert!(serial_per_file_err.1.contains("per-file limit"));
    for _ in 0..5 {
        let parallel_per_file_err = io_error_path_and_message(
            &resolve_objects_from_roots_with_budget_and_stats(
                std::slice::from_ref(&dir.0),
                &required,
                per_file_budget,
                Some(4),
            )
            .unwrap_err(),
        );
        assert_eq!(parallel_per_file_err, serial_per_file_err);
    }
}
