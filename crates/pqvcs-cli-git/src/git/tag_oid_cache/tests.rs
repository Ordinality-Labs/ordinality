#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;

use super::{
    decode_cache, encode_cache, entry_encoded_len, take_export_tag_load_counts,
    take_stale_tag_load_counts, BoundedTable, TagOidCache, TagOidEntry, FRAMING_OVERHEAD,
    MAX_TAG_OID_CACHE_BYTES,
};
use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig};
use crate::git::export::export_with_config;
use crate::git::import::{has_pending_import, import};
use crate::git::mapping;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let unique = format!(
            "ord-tag-oid-cache-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );
        let path = std::env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_git_id(format: ObjectFormat, kind: GitObjectType, seed: &[u8]) -> GitId {
    git_object_id(format, kind, seed)
}

fn test_obj_id(alg: HashAlgorithm, seed: &[u8]) -> ObjectId {
    ObjectId::from_digest(alg, &alg.digest(seed)).unwrap()
}

fn run_git(root: &std::path::Path, args: &[&str]) -> String {
    let out = real_git(root, args);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn round_trip_annotated_unparseable_and_native_entries_with_format_isolation() {
    let mut cache = TagOidCache::default();
    let tag_id_shared = test_obj_id(HashAlgorithm::Sha384, b"tag-shared");
    let tag_id_unparseable = test_obj_id(HashAlgorithm::Sha512, b"tag-unparseable");
    let tag_id_native = test_obj_id(HashAlgorithm::Sha384, b"tag-native");

    let sha1_entry = TagOidEntry {
        has_git_tag_body: true,
        raw_tag_git_id: Some(test_git_id(ObjectFormat::Sha1, GitObjectType::Tag, b"t1")),
        raw_target_commit: Some(test_git_id(
            ObjectFormat::Sha1,
            GitObjectType::Commit,
            b"c1",
        )),
    };
    let sha256_entry = TagOidEntry {
        has_git_tag_body: true,
        raw_tag_git_id: Some(test_git_id(ObjectFormat::Sha256, GitObjectType::Tag, b"t1")),
        raw_target_commit: Some(test_git_id(
            ObjectFormat::Sha256,
            GitObjectType::Commit,
            b"c1",
        )),
    };
    let unparseable_entry = TagOidEntry {
        has_git_tag_body: true,
        raw_tag_git_id: Some(test_git_id(ObjectFormat::Sha1, GitObjectType::Tag, b"bad")),
        raw_target_commit: None,
    };
    let native_entry = TagOidEntry {
        has_git_tag_body: false,
        raw_tag_git_id: None,
        raw_target_commit: None,
    };

    cache.insert(
        tag_id_shared.clone(),
        ObjectFormat::Sha1,
        sha1_entry.clone(),
    );
    cache.insert(
        tag_id_shared.clone(),
        ObjectFormat::Sha256,
        sha256_entry.clone(),
    );
    cache.insert(
        tag_id_unparseable.clone(),
        ObjectFormat::Sha1,
        unparseable_entry.clone(),
    );
    cache.insert(
        tag_id_native.clone(),
        ObjectFormat::Sha256,
        native_entry.clone(),
    );

    let encoded = encode_cache(&cache.entries, 1024 * 1024);
    let decoded = decode_cache(&encoded, 16).expect("valid cache should decode");

    // SHA-1 and SHA-256 entries for the same ObjectId are isolated.
    assert_eq!(
        decoded.get(&tag_id_shared, ObjectFormat::Sha1),
        Some(&sha1_entry)
    );
    assert_eq!(
        decoded.get(&tag_id_shared, ObjectFormat::Sha256),
        Some(&sha256_entry)
    );
    assert_eq!(
        decoded.get(&tag_id_unparseable, ObjectFormat::Sha1),
        Some(&unparseable_entry)
    );
    assert_eq!(decoded.get(&tag_id_unparseable, ObjectFormat::Sha256), None);
    assert_eq!(
        decoded.get(&tag_id_native, ObjectFormat::Sha256),
        Some(&native_entry)
    );
    assert!(!decoded.dirty);
}

#[test]
fn corrupt_truncated_version_and_invariant_mismatches_fail_closed() {
    let mut cache = TagOidCache::default();
    let tag_id = test_obj_id(HashAlgorithm::Sha384, b"tag-1");
    cache.insert(
        tag_id,
        ObjectFormat::Sha1,
        TagOidEntry {
            has_git_tag_body: true,
            raw_tag_git_id: Some(test_git_id(ObjectFormat::Sha1, GitObjectType::Tag, b"t1")),
            raw_target_commit: Some(test_git_id(
                ObjectFormat::Sha1,
                GitObjectType::Commit,
                b"c1",
            )),
        },
    );
    let encoded = encode_cache(&cache.entries, 1024 * 1024);

    // Truncated (missing end marker)
    assert!(decode_cache(&encoded[..encoded.len() - 4], 16).is_none());

    // Trailing garbage after end marker
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_cache(&trailing, 16).is_none());

    // Format version mismatch
    let mut bad_version = encoded.clone();
    bad_version[7] = 0x99;
    assert!(decode_cache(&bad_version, 16).is_none());

    // Unknown flag bit set (header=8, count=4, alg=1, sha384=48, format=1 -> flags at offset 62)
    let flags_offset = 8 + 4 + 1 + 48 + 1;
    let mut bad_flags = encoded.clone();
    bad_flags[flags_offset] |= 0x80;
    assert!(decode_cache(&bad_flags, 16).is_none());

    // Inconsistent flags: has_git_tag_body=false but raw_tag_git_id=true
    let mut inconsistent = encoded.clone();
    inconsistent[flags_offset] = 0x02;
    assert!(decode_cache(&inconsistent, 16).is_none());

    // Inconsistent flags: has_git_tag_body=true but raw_tag_git_id=false
    let mut missing_raw_id = encoded;
    missing_raw_id[flags_offset] = 0x01;
    assert!(decode_cache(&missing_raw_id, 16).is_none());
}

#[test]
fn bounded_entry_count_and_byte_size_evict_oldest_deterministically() {
    let mut table: BoundedTable<(ObjectId, ObjectFormat), TagOidEntry> = BoundedTable::default();
    let ids: Vec<ObjectId> = (0..5u8)
        .map(|i| test_obj_id(HashAlgorithm::Sha384, &[i]))
        .collect();
    let entry = TagOidEntry {
        has_git_tag_body: true,
        raw_tag_git_id: Some(test_git_id(ObjectFormat::Sha1, GitObjectType::Tag, b"t")),
        raw_target_commit: Some(test_git_id(ObjectFormat::Sha1, GitObjectType::Commit, b"c")),
    };
    for id in &ids {
        table.insert((id.clone(), ObjectFormat::Sha1), entry.clone(), 3);
    }
    assert_eq!(table.len(), 3);
    assert!(table.get(&(ids[0].clone(), ObjectFormat::Sha1)).is_none());
    assert!(table.get(&(ids[1].clone(), ObjectFormat::Sha1)).is_none());
    assert!(table.get(&(ids[2].clone(), ObjectFormat::Sha1)).is_some());
    assert!(table.get(&(ids[3].clone(), ObjectFormat::Sha1)).is_some());
    assert!(table.get(&(ids[4].clone(), ObjectFormat::Sha1)).is_some());

    // Byte-size cap: only allow enough room for 2 of the 3 entries.
    let one_entry_len = entry_encoded_len(&ids[2], ObjectFormat::Sha1, &entry);
    let max_bytes = FRAMING_OVERHEAD + one_entry_len * 2;
    let encoded = encode_cache(&table, max_bytes);
    assert!(encoded.len() <= max_bytes);
    let decoded = decode_cache(&encoded, 16).expect("byte-capped cache must be valid");
    assert_eq!(decoded.entries.len(), 2);
    assert!(decoded.get(&ids[2], ObjectFormat::Sha1).is_none());
    assert!(decoded.get(&ids[3], ObjectFormat::Sha1).is_some());
    assert!(decoded.get(&ids[4], ObjectFormat::Sha1).is_some());
}

#[test]
fn load_missing_or_oversized_file_falls_back_to_empty_cache() {
    let dir = TempDir::new("missing-oversized");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    let loaded = TagOidCache::load(&repo);
    assert_eq!(loaded.entries.len(), 0);

    let cache_path = TagOidCache::path(&repo);
    fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    let file = fs::File::create(&cache_path).unwrap();
    file.set_len(MAX_TAG_OID_CACHE_BYTES + 1).unwrap();
    drop(file);
    let loaded = TagOidCache::load(&repo);
    assert_eq!(loaded.entries.len(), 0);
}

#[test]
fn save_best_effort_ignores_write_errors() {
    let dir = TempDir::new("write-errors");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(repo.dir().join("git"), b"not-a-dir").unwrap();
    let mut cache = TagOidCache::default();
    cache.insert(
        test_obj_id(HashAlgorithm::Sha384, b"k"),
        ObjectFormat::Sha1,
        TagOidEntry {
            has_git_tag_body: false,
            raw_tag_git_id: None,
            raw_target_commit: None,
        },
    );
    cache.save_best_effort(&repo);
    assert!(cache.dirty);
}

#[test]
fn steady_state_cache_hits_cold_batch_fallback_and_read_only_invariants() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);

    let root = f.repo.root().to_path_buf();
    run_git(&root, &["init", "--template=", "-qb", "main"]);
    run_git(&root, &["config", "user.name", "Test User"]);
    run_git(&root, &["config", "user.email", "test@example.com"]);
    run_git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    for i in 0..5 {
        run_git(
            &root,
            &["tag", "-a", &format!("v{i}"), "-m", &format!("release {i}")],
        );
    }
    colocate::colocate(&f.repo).unwrap();

    // Initial import must populate `.ord/git/tag-oid-cache`.
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    let tag_cache_path = TagOidCache::path(&f.repo);
    assert!(
        tag_cache_path.exists(),
        "import_tag_objects must populate .ord/git/tag-oid-cache"
    );

    // Clear ref-state-cache so has_pending_import exercises tag_objects_match_state.
    let ref_cache_path = f.repo.dir().join("git").join("ref-state-cache");
    let _ = fs::remove_file(&ref_cache_path);

    // Steady-state warm cache: tag_objects_match_state performs 0 store batch reads.
    let _ = take_stale_tag_load_counts();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(
        take_stale_tag_load_counts(),
        (0, 0),
        "warm tag-oid-cache must perform zero store reads in tag_objects_match_state"
    );

    // Steady-state warm cache: stage_export_with_batch performs 0 store batch reads.
    let FoundGitConfig::Ready(git, cfg) = config::find_and_read(&f.repo).unwrap() else {
        panic!("expected ready GitConfig");
    };
    let map = mapping::load(&f.repo, &f.idx).unwrap();
    let _ = take_export_tag_load_counts();
    export_with_config(&f.repo, &mut f.idx, &f.device, &map, &git, &cfg, None).unwrap();
    assert_eq!(
        take_export_tag_load_counts(),
        (0, 0),
        "warm tag-oid-cache must perform zero store reads in stage_export_with_batch"
    );

    // Remove tag-oid-cache and ref-state-cache to test cold-cache read-only check.
    fs::remove_file(&tag_cache_path).unwrap();
    let _ = fs::remove_file(&ref_cache_path);
    let _ = take_stale_tag_load_counts();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(
        take_stale_tag_load_counts(),
        (1, 5),
        "cold tag-oid-cache must issue at most one get_batch call for all 5 tags"
    );
    assert!(
        !tag_cache_path.exists(),
        "read-only has_pending_import must never create .ord/git/tag-oid-cache"
    );

    // Corrupt tag-oid-cache: read-only check must fail closed and leave the file untouched.
    let corrupt_bytes = b"corrupt-tag-cache".to_vec();
    fs::write(&tag_cache_path, &corrupt_bytes).unwrap();
    let _ = take_stale_tag_load_counts();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(take_stale_tag_load_counts(), (1, 5));
    assert_eq!(
        fs::read(&tag_cache_path).unwrap(),
        corrupt_bytes,
        "read-only has_pending_import must not overwrite corrupt .ord/git/tag-oid-cache"
    );

    // Cold/corrupt cache during export issues at most one get_batch call and heals cache.
    let _ = take_export_tag_load_counts();
    export_with_config(&f.repo, &mut f.idx, &f.device, &map, &git, &cfg, None).unwrap();
    assert_eq!(
        take_export_tag_load_counts(),
        (1, 5),
        "cold export must issue a single get_batch call for all 5 tags"
    );
    assert_ne!(
        fs::read(&tag_cache_path).unwrap(),
        corrupt_bytes,
        "write-locked export must heal .ord/git/tag-oid-cache"
    );

    // Next export is warm again with 0 store reads.
    let _ = take_export_tag_load_counts();
    export_with_config(&f.repo, &mut f.idx, &f.device, &map, &git, &cfg, None).unwrap();
    assert_eq!(take_export_tag_load_counts(), (0, 0));
}

#[test]
fn native_unsigned_tag_export_works_with_warm_and_cold_cache() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);

    let root = f.repo.root().to_path_buf();
    run_git(&root, &["init", "--template=", "-qb", "main"]);
    run_git(&root, &["config", "user.name", "Test User"]);
    run_git(&root, &["config", "user.email", "test@example.com"]);
    run_git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    // Add a native unsigned Tag object (git_tag_body: None) to the view.
    let view_id = f.idx.current_view().unwrap();
    let view = View::decode(&f.repo.store().get(view_id).unwrap()).unwrap();
    let main_rev = view.branch(b"main").unwrap().clone();
    let native_tag = Tag {
        target: main_rev.clone(),
        tagger: b"Native Tagger <native@ord.invalid>".to_vec(),
        time: 1_700_000_000_000,
        message: b"native unsigned release\n".to_vec(),
        signature: None,
        git_tag_body: None,
    };
    let native_tag_id = f.repo.store().put(&native_tag.encode().unwrap()).unwrap();
    let updated_view = View::new_with_tag_objects(
        view.default_working_copy().clone(),
        view.branches().to_vec(),
        vec![(b"v-native".to_vec(), main_rev)],
        view.workspaces().to_vec(),
        vec![(b"v-native".to_vec(), native_tag_id.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::TAG,
        &updated_view,
        &[],
        None,
    )
    .unwrap();

    let FoundGitConfig::Ready(git, cfg) = config::find_and_read(&f.repo).unwrap() else {
        panic!("expected ready GitConfig");
    };
    let map = mapping::load(&f.repo, &f.idx).unwrap();

    // Cold export builds unsigned Git tag body and populates cache with has_git_tag_body=false.
    let report =
        export_with_config(&f.repo, &mut f.idx, &f.device, &map, &git, &cfg, None).unwrap();
    assert_eq!(report.updates.len(), 1);
    assert_eq!(report.updates[0].name, b"refs/tags/v-native");
    let cache = TagOidCache::load(&f.repo);
    assert_eq!(
        cache.get(&native_tag_id, cfg.object_format),
        Some(&TagOidEntry {
            has_git_tag_body: false,
            raw_tag_git_id: None,
            raw_target_commit: None,
        })
    );

    // Subsequent export with warm cache still builds the exact same unsigned Git tag OID.
    let report2 =
        export_with_config(&f.repo, &mut f.idx, &f.device, &map, &git, &cfg, None).unwrap();
    assert_eq!(report2.updates.len(), 1);
    assert_eq!(report2.updates[0].new, report.updates[0].new);
}
