use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::test_tmp::temp_root;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::build_tree;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::wc::resolution_cache::bundle::{
    export_bundle, import_bundle, write_bundle_file, BundleFilter, BundleImportOptions,
    BUNDLE_SCHEMA,
};
use crate::wc::resolution_cache::{CachedResolution, ResolutionCache};

struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> TestDir {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = temp_root().join(format!("ord-{prefix}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    TestDir(dir)
}

fn put_file(store: &MemoryStore, bytes: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn make_conflict(store: &MemoryStore, seed: &[u8]) -> MultiConflict {
    let b = ConflictSide::entry(EntryKind::File, put_file(store, seed));
    let mut o_bytes = seed.to_vec();
    o_bytes.extend_from_slice(b"-ours");
    let mut t_bytes = seed.to_vec();
    t_bytes.extend_from_slice(b"-theirs");
    let o = ConflictSide::entry(EntryKind::File, put_file(store, &o_bytes));
    let t = ConflictSide::entry(EntryKind::File, put_file(store, &t_bytes));
    MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![b],
        adds: vec![o, t],
    }
}

#[test]
fn roundtrip_blob_chunked_manifest_tree_gitlink_and_deletion() {
    let dir_a = temp_dir("bundle-rt-a");
    let dir_b = temp_dir("bundle-rt-b");
    let store_a = MemoryStore::new(HashAlgorithm::Sha384);
    let store_b = MemoryStore::new(HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let cache_b = ResolutionCache::open(dir_b.path());
    let now = 2_000_000;

    // 1. Small blob
    let c_blob = make_conflict(&store_a, b"blob-conflict");
    let blob_id = put_file(&store_a, b"small resolved blob\n");
    let res_blob = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: blob_id.clone(),
    });
    cache_a
        .record(&c_blob, Some(b"src/small.txt"), &res_blob, now)
        .unwrap();

    // 2. Chunked FileManifest (> 1 MiB)
    let c_chunked = make_conflict(&store_a, b"chunked-conflict");
    let mut large_bytes = Vec::with_capacity(1_200_000);
    for i in 0u32..300_000 {
        large_bytes.extend_from_slice(&i.to_le_bytes());
    }
    let manifest_id = put_file(&store_a, &large_bytes);
    let res_chunked = CachedResolution::Entry(Entry {
        kind: EntryKind::Executable,
        target: manifest_id.clone(),
    });
    cache_a
        .record(&c_chunked, Some(b"bin/large.bin"), &res_chunked, now)
        .unwrap();

    // 3. Directory Tree containing nested dir + blob + GitLink submodule
    let c_tree = make_conflict(&store_a, b"tree-conflict");
    let nested_blob = put_file(&store_a, b"nested-content\n");
    let gitlink = GitLink {
        id: GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap(),
    };
    let gitlink_id = store_a.put(&gitlink.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"sub/file.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: nested_blob.clone(),
        },
    );
    flat.insert(
        b"vendor/mod".to_vec(),
        Entry {
            kind: EntryKind::Submodule,
            target: gitlink_id.clone(),
        },
    );
    let tree_id = build_tree(&store_a, &flat).unwrap();
    let res_tree = CachedResolution::Entry(Entry {
        kind: EntryKind::Directory,
        target: tree_id.clone(),
    });
    cache_a
        .record(&c_tree, Some(b"dir_entry"), &res_tree, now)
        .unwrap();

    // 4. Deletion (Absent)
    let c_del = make_conflict(&store_a, b"del-conflict");
    cache_a
        .record(
            &c_del,
            Some(b"obsolete.txt"),
            &CachedResolution::Absent,
            now,
        )
        .unwrap();

    // Export from Repo A.
    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), now).unwrap();
    assert_eq!(exported.entries, 4);
    assert_eq!(exported.skipped, 0);
    assert!(exported.objects >= 6);
    assert!(exported.digest.starts_with("sha384:"));
    assert!(exported.json.contains(BUNDLE_SCHEMA));

    let bundle_path = dir_a.path().join("bundle.json");
    write_bundle_file(&bundle_path, &exported.json).unwrap();

    // Dry-run import into Repo B must write nothing.
    let dry = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions {
            dry_run: true,
            overwrite: false,
        },
        now,
    )
    .unwrap();
    assert_eq!(dry.entries, 4);
    assert_eq!(dry.imported, 4);
    assert_eq!(dry.skipped, 0);
    assert_eq!(dry.expired, 0);
    assert_eq!(dry.objects_staged, exported.objects);
    assert!(cache_b.list(now).is_empty());
    assert!(!store_b.contains(&blob_id).unwrap());

    // Real import into Repo B.
    let imported = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    assert_eq!(imported.imported, 4);
    assert_eq!(imported.skipped, 0);
    assert_eq!(imported.overwritten, 0);
    assert_eq!(imported.expired, 0);
    assert_eq!(imported.objects_staged, exported.objects);

    // Verify ResolutionCache::lookup hits for all four entries and full content reads cleanly.
    assert_eq!(
        cache_b.lookup(&store_b, &c_blob.bases, &c_blob.adds, now),
        Some(res_blob)
    );
    assert_eq!(
        read_file(&store_b, &blob_id).unwrap(),
        b"small resolved blob\n"
    );

    assert_eq!(
        cache_b.lookup(&store_b, &c_chunked.bases, &c_chunked.adds, now),
        Some(res_chunked)
    );
    assert_eq!(read_file(&store_b, &manifest_id).unwrap(), large_bytes);

    assert_eq!(
        cache_b.lookup(&store_b, &c_tree.bases, &c_tree.adds, now),
        Some(res_tree)
    );
    assert!(store_b.contains(&tree_id).unwrap());
    assert!(store_b.contains(&nested_blob).unwrap());
    assert!(store_b.contains(&gitlink_id).unwrap());

    assert_eq!(
        cache_b.lookup(&store_b, &c_del.bases, &c_del.adds, now),
        Some(CachedResolution::Absent)
    );

    // Re-importing without overwrite skips all 4 entries and stages 0 objects.
    let second = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    assert_eq!(second.imported, 0);
    assert_eq!(second.skipped, 4);
    assert_eq!(second.objects_staged, 0);

    // Re-importing with overwrite overwrites all 4 entries.
    let overwritten = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions {
            dry_run: false,
            overwrite: true,
        },
        now,
    )
    .unwrap();
    assert_eq!(overwritten.imported, 4);
    assert_eq!(overwritten.overwritten, 4);
    assert_eq!(overwritten.skipped, 0);
}

#[test]
fn single_byte_tamper_in_metadata_or_object_fails_before_any_write() {
    let dir_a = temp_dir("bundle-tamper-a");
    let dir_b = temp_dir("bundle-tamper-b");
    let store_a = MemoryStore::new(HashAlgorithm::Sha384);
    let store_b = MemoryStore::new(HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let cache_b = ResolutionCache::open(dir_b.path());
    let now = 2_000_000;

    let c = make_conflict(&store_a, b"tamper-test");
    let blob_id = put_file(&store_a, b"trusted payload\n");
    cache_a
        .record(
            &c,
            Some(b"file.txt"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::File,
                target: blob_id.clone(),
            }),
            now,
        )
        .unwrap();

    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), now).unwrap();

    // 1. Flip a byte in metadata (`created_at`).
    let tampered_meta =
        exported
            .json
            .replacen("\"created_at\":2000000", "\"created_at\":2000001", 1);
    assert_ne!(tampered_meta, exported.json);
    let meta_path = dir_b.path().join("tampered-meta.json");
    write_bundle_file(&meta_path, &tampered_meta).unwrap();
    let err = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &meta_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("digest mismatch"),
        "expected digest mismatch, got: {err}"
    );
    assert!(cache_b.list(now).is_empty());
    assert!(!store_b.contains(&blob_id).unwrap());

    // 2. Flip a byte in object bytes_hex.
    let needle = "\"bytes_hex\":\"";
    let start = exported.json.find(needle).unwrap() + needle.len();
    let mut tampered_obj_bytes = exported.json.clone().into_bytes();
    tampered_obj_bytes[start] = if tampered_obj_bytes[start] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let obj_path = dir_b.path().join("tampered-obj.json");
    fs::write(&obj_path, &tampered_obj_bytes).unwrap();
    let err = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &obj_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("digest mismatch"),
        "expected digest mismatch, got: {err}"
    );
    assert!(cache_b.list(now).is_empty());
    assert!(!store_b.contains(&blob_id).unwrap());
}

#[test]
fn refuses_conflict_entries_and_missing_dependencies_and_counts_expired() {
    let dir_a = temp_dir("bundle-policy-a");
    let dir_b = temp_dir("bundle-policy-b");
    let store_a = MemoryStore::new(HashAlgorithm::Sha384);
    let store_b = MemoryStore::new(HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let cache_b = ResolutionCache::with_limits(dir_b.path(), 512, 100);

    let c1 = make_conflict(&store_a, b"old-entry");
    let b1 = put_file(&store_a, b"old-data\n");
    cache_a
        .record(
            &c1,
            Some(b"old.txt"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::File,
                target: b1.clone(),
            }),
            1_000,
        )
        .unwrap();

    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), 1_050).unwrap();
    let path = dir_a.path().join("expired.json");
    write_bundle_file(&path, &exported.json).unwrap();

    // Importing at now = 2_000 with max_age_secs = 100 counts 1 expired and writes nothing.
    let report = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &path,
        BundleImportOptions::default(),
        2_000,
    )
    .unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(report.imported, 0);
    assert_eq!(report.objects_staged, 0);
    assert!(!store_b.contains(&b1).unwrap());

    // Path and key filtering on export.
    let c2 = make_conflict(&store_a, b"keep-entry");
    let b2 = put_file(&store_a, b"keep-data\n");
    let k2 = cache_a
        .record(
            &c2,
            Some(b"keep.txt"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::File,
                target: b2,
            }),
            1_050,
        )
        .unwrap();

    let filtered_path = export_bundle(
        &cache_a,
        &store_a,
        &BundleFilter {
            paths: vec![b"keep.txt".to_vec()],
            keys: Vec::new(),
        },
        1_050,
    )
    .unwrap();
    assert_eq!(filtered_path.entries, 1);

    let filtered_key = export_bundle(
        &cache_a,
        &store_a,
        &BundleFilter {
            paths: Vec::new(),
            keys: vec![k2[..12].to_owned()],
        },
        1_050,
    )
    .unwrap();
    assert_eq!(filtered_key.entries, 1);
}

#[test]
fn refuses_conflict_kind_and_missing_target_even_with_valid_digest() {
    use crate::wc::resolution_cache::bundle::{compute_bundle_digest, render_bundle_json};
    use crate::wc::resolution_cache::CachedEntryInfo;

    let dir = temp_dir("bundle-refuse");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());
    let now = 2_000_000;
    let fake_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing-object");
    let key = "a".repeat(96);

    // 1. Missing target object (absent from both bundle and local store).
    let missing_entries = vec![CachedEntryInfo {
        key: key.clone(),
        created_at: now,
        resolution: CachedResolution::Entry(Entry {
            kind: EntryKind::File,
            target: fake_target.clone(),
        }),
        path_hint: Some(b"missing.txt".to_vec()),
    }];
    let missing_digest = compute_bundle_digest(BUNDLE_SCHEMA, &missing_entries, &[]);
    let missing_json = render_bundle_json(&missing_entries, &[], &missing_digest);
    let missing_path = dir.path().join("missing-dep.json");
    write_bundle_file(&missing_path, &missing_json).unwrap();
    let err = import_bundle(
        &cache,
        &store,
        HashAlgorithm::Sha384,
        &missing_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("missing object"),
        "expected missing object error, got: {err}"
    );
    assert!(cache.list(now).is_empty());

    // 2. EntryKind::Conflict entry.
    let conflict_entries = vec![CachedEntryInfo {
        key,
        created_at: now,
        resolution: CachedResolution::Entry(Entry {
            kind: EntryKind::Conflict,
            target: fake_target,
        }),
        path_hint: Some(b"conflict.txt".to_vec()),
    }];
    let conflict_digest = compute_bundle_digest(BUNDLE_SCHEMA, &conflict_entries, &[]);
    let conflict_json = render_bundle_json(&conflict_entries, &[], &conflict_digest);
    let conflict_path = dir.path().join("conflict-entry.json");
    write_bundle_file(&conflict_path, &conflict_json).unwrap();
    let err = import_bundle(
        &cache,
        &store,
        HashAlgorithm::Sha384,
        &conflict_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("Conflict"),
        "expected conflict refusal error, got: {err}"
    );
    assert!(cache.list(now).is_empty());
}
