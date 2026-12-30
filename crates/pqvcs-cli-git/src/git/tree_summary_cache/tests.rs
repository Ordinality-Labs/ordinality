use super::{
    decode_cache, encode_cache, git_entry_encoded_len, BoundedTable, GitId, HashAlgorithm,
    ObjectFormat, ObjectId, PathBuf, TreeAttrSummary, TreeBudget, TreeStats, TreeSummaryCache,
    FRAMING_OVERHEAD, MAX_TREE_SUMMARY_CACHE_BYTES,
};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::git::{git_object_id, GitObjectType};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let unique = format!(
            "ord-tree-summary-cache-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );
        let path = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn test_git_id(format: ObjectFormat, seed: &[u8]) -> GitId {
    git_object_id(format, GitObjectType::Tree, seed)
}

fn test_obj_id(alg: HashAlgorithm, seed: &[u8]) -> ObjectId {
    ObjectId::from_digest(alg, &alg.digest(seed)).unwrap()
}

#[test]
fn round_trip_git_and_ord_summaries() {
    let mut cache = TreeSummaryCache::default();
    let sha1 = test_git_id(ObjectFormat::Sha1, b"tree-1");
    let sha256 = test_git_id(ObjectFormat::Sha256, b"tree-2");
    let stats1 = TreeStats::from_parts(12, 180, 2);
    let stats2 = TreeStats::from_parts(3, 42, 1);

    let ord384 = test_obj_id(HashAlgorithm::Sha384, b"ord-1");
    let ord512 = test_obj_id(HashAlgorithm::Sha512, b"ord-2");
    let attr_blob = test_obj_id(HashAlgorithm::Sha384, b"attrs-blob");
    let summary1 = TreeAttrSummary {
        stats: TreeStats::from_parts(5, 64, 1),
        attr_files: vec![
            (Vec::new(), attr_blob.clone()),
            (b"sub/dir".to_vec(), attr_blob),
        ],
    };
    let summary2 = TreeAttrSummary {
        stats: TreeStats::from_parts(1, 8, 0),
        attr_files: Vec::new(),
    };

    cache.git_trees.insert((sha1.clone(), true), stats1, 16);
    cache.git_trees.insert((sha256.clone(), false), stats2, 16);
    cache.ord_trees.insert(ord384.clone(), summary1.clone(), 16);
    cache.ord_trees.insert(ord512.clone(), summary2.clone(), 16);

    let encoded = encode_cache(&cache.git_trees, &cache.ord_trees, 1024 * 1024);
    let decoded = decode_cache(&encoded, 16, 16).expect("valid cache should decode");
    assert_eq!(decoded.git_trees.map.get(&(sha1, true)), Some(&stats1));
    assert_eq!(decoded.git_trees.map.get(&(sha256, false)), Some(&stats2));
    assert_eq!(decoded.ord_trees.map.get(&ord384), Some(&summary1));
    assert_eq!(decoded.ord_trees.map.get(&ord512), Some(&summary2));
    assert!(!decoded.dirty);
}

#[test]
fn corrupt_truncated_version_and_limit_mismatches_fail_closed() {
    let mut cache = TreeSummaryCache::default();
    let sha1 = test_git_id(ObjectFormat::Sha1, b"tree");
    let stats = TreeStats::from_parts(4, 32, 1);
    cache.git_trees.insert((sha1, true), stats, 16);
    let encoded = encode_cache(&cache.git_trees, &cache.ord_trees, 1024 * 1024);

    // Truncated (missing end marker)
    let truncated = &encoded[..encoded.len() - 4];
    assert!(decode_cache(truncated, 16, 16).is_none());

    // Trailing garbage after end marker
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_cache(&trailing, 16, 16).is_none());

    // Format version mismatch
    let mut bad_version = encoded.clone();
    bad_version[7] = 0x99;
    assert!(decode_cache(&bad_version, 16, 16).is_none());

    // TreeBudget limit mismatch (flip MAX_ENTRIES low byte)
    let mut bad_limit = encoded.clone();
    bad_limit[8] ^= 0x01;
    assert!(decode_cache(&bad_limit, 16, 16).is_none());

    // TreeBudget MAX_DEPTH mismatch
    let mut bad_depth_limit = encoded.clone();
    bad_depth_limit[24] ^= 0x01;
    assert!(decode_cache(&bad_depth_limit, 16, 16).is_none());

    // Invalid TreeStats (exceeding MAX_DEPTH) inside payload
    let mut bad_stats_cache = TreeSummaryCache::default();
    let (_, _, max_depth) = TreeBudget::limits();
    bad_stats_cache.git_trees.insert(
        (test_git_id(ObjectFormat::Sha1, b"bad"), true),
        TreeStats::from_parts(1, 1, max_depth),
        16,
    );
    let bad_stats_bytes = encode_cache(
        &bad_stats_cache.git_trees,
        &bad_stats_cache.ord_trees,
        1024 * 1024,
    );
    assert!(decode_cache(&bad_stats_bytes, 16, 16).is_none());
}

#[test]
fn bounded_entry_count_and_byte_size_evict_oldest_deterministically() {
    let mut table: BoundedTable<(GitId, bool), TreeStats> = BoundedTable::default();
    let ids: Vec<GitId> = (0..5u8)
        .map(|i| test_git_id(ObjectFormat::Sha1, &[i]))
        .collect();
    for (idx, id) in ids.iter().enumerate() {
        table.insert(
            (id.clone(), true),
            TreeStats::from_parts(idx + 1, (idx + 1) * 10, 1),
            3,
        );
    }
    assert_eq!(table.len(), 3);
    assert!(!table.map.contains_key(&(ids[0].clone(), true)));
    assert!(!table.map.contains_key(&(ids[1].clone(), true)));
    assert!(table.map.contains_key(&(ids[2].clone(), true)));
    assert!(table.map.contains_key(&(ids[3].clone(), true)));
    assert!(table.map.contains_key(&(ids[4].clone(), true)));

    // Byte-size cap: only allow enough room for 2 of the 3 entries.
    let one_entry_len = git_entry_encoded_len(&ids[2]);
    let max_bytes = FRAMING_OVERHEAD + one_entry_len * 2;
    let ord_empty: BoundedTable<ObjectId, TreeAttrSummary> = BoundedTable::default();
    let encoded = encode_cache(&table, &ord_empty, max_bytes);
    assert!(encoded.len() <= max_bytes);
    let decoded = decode_cache(&encoded, 16, 16).expect("byte-capped cache must be valid");
    assert_eq!(decoded.git_trees.len(), 2);
    assert!(!decoded.git_trees.map.contains_key(&(ids[2].clone(), true)));
    assert!(decoded.git_trees.map.contains_key(&(ids[3].clone(), true)));
    assert!(decoded.git_trees.map.contains_key(&(ids[4].clone(), true)));
}

#[test]
fn load_missing_or_oversized_file_falls_back_to_empty_cache() {
    let dir = TempDir::new("missing-oversized");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Missing file -> empty cache
    let loaded = TreeSummaryCache::load(&repo);
    assert_eq!(loaded.git_trees.len(), 0);
    assert_eq!(loaded.ord_trees.len(), 0);

    // Oversized file -> empty cache
    let cache_path = TreeSummaryCache::path(&repo);
    std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    let file = std::fs::File::create(&cache_path).unwrap();
    file.set_len(MAX_TREE_SUMMARY_CACHE_BYTES + 1).unwrap();
    drop(file);
    let loaded = TreeSummaryCache::load(&repo);
    assert_eq!(loaded.git_trees.len(), 0);
    assert_eq!(loaded.ord_trees.len(), 0);
}

#[test]
fn save_best_effort_ignores_write_errors() {
    let dir = TempDir::new("write-errors");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    // Replace `.ord/git` with a regular file so creating `.ord/git/tree-summary-cache` fails.
    std::fs::write(repo.dir().join("git"), b"not-a-dir").unwrap();
    let mut cache = TreeSummaryCache::default();
    cache.git_trees.insert(
        (test_git_id(ObjectFormat::Sha1, b"k"), true),
        TreeStats::from_parts(1, 5, 0),
        16,
    );
    cache.dirty = true;
    // Must not panic or propagate error.
    cache.save_best_effort(&repo);
    assert!(cache.dirty);
}
