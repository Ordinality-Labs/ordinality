//! Integration tests for `ord gc` v2 pack consolidation, unreachable packed
//! object pruning, v1-to-v2 pack upgrade, and `--dry-run` parity.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::{write_v1_pack, write_v2_pack};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::OrdHarness;

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn count_pack_pairs(repo_root: &Path) -> (usize, usize) {
    let packs_dir = repo_root.join(".ord/objects/packs");
    let Ok(entries) = fs::read_dir(&packs_dir) else {
        return (0, 0);
    };
    let mut packs = 0usize;
    let mut idxs = 0usize;
    for entry in entries.flatten() {
        match entry.path().extension().and_then(|s| s.to_str()) {
            Some("pack") => packs += 1,
            Some("idx") => idxs += 1,
            _ => {}
        }
    }
    (packs, idxs)
}

#[test]
fn gc_consolidates_multiple_auto_packs_into_one_v2_pack_and_passes_verify() {
    let ord = OrdHarness::shared("gc-consolidate-auto-packs");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    // Lower auto-pack threshold so repeated saves produce multiple packs quickly.
    assert_ok(
        &ord.run_in_process(["config", "set", "auto_pack_loose_objects", "8"]),
        "set auto_pack_loose_objects",
    );

    for i in 0..20 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("initial content for file {i}\n"),
        )
        .unwrap();
    }
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save 0");

    for rev in 1..=12 {
        fs::write(
            ord.work().join(format!("file_{:02}.txt", rev % 20)),
            format!("updated content at rev {rev}\n"),
        )
        .unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("save {rev}")]),
            "incremental save",
        );
    }

    let (packs_before, idxs_before) = count_pack_pairs(&ord.work());
    assert!(
        packs_before >= 2 && packs_before == idxs_before,
        "expected multiple auto-packs before gc, got packs={packs_before} idxs={idxs_before}"
    );

    // Dry-run must report the planned consolidation without modifying packs.
    let dry_out = ord.run_in_process(["gc", "--dry-run", "--json"]);
    assert_ok(&dry_out, "gc --dry-run --json");
    let dry_stdout = String::from_utf8(dry_out.stdout).unwrap();
    assert!(
        dry_stdout.contains(&format!("\"packs_consolidated\":{packs_before}")),
        "{dry_stdout}"
    );
    assert!(
        !dry_stdout.contains("\"pack_bytes_reclaimed\":0"),
        "expected non-zero pack_bytes_reclaimed in dry-run: {dry_stdout}"
    );
    assert_eq!(count_pack_pairs(&ord.work()), (packs_before, idxs_before));

    // Real GC consolidates all packs into one v2 packfile.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc --json");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains(&format!("\"packs_consolidated\":{packs_before}")),
        "{gc_stdout}"
    );
    assert!(
        !gc_stdout.contains("\"pack_bytes_reclaimed\":0"),
        "expected non-zero pack_bytes_reclaimed: {gc_stdout}"
    );

    assert_eq!(count_pack_pairs(&ord.work()), (1, 1));
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let packs = repo.store().list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].format_version, 3);
    drop(repo);

    assert_ok(&ord.run_in_process(["verify"]), "verify after gc");
    assert_ok(&ord.run_in_process(["log"]), "log after gc");
}

#[test]
fn gc_prunes_unreachable_packed_objects_and_upgrades_v1_packs() {
    let ord = OrdHarness::shared("gc-prune-packed-and-upgrade-v1");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"tracked content\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // First GC packs all reachable objects into a v2 pack.
    assert_ok(&ord.run_in_process(["gc"]), "initial gc");
    assert_eq!(count_pack_pairs(&ord.work()), (1, 1));

    // Plant an unreachable object inside a legacy v1 packfile alongside the v2 pack.
    let unreachable_id = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let store = repo.store();
        let unreachable_blob = Blob {
            content: b"unreachable packed payload in v1 pack".repeat(32),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(store.alg(), &unreachable_blob);
        write_v1_pack(
            &store.packs_dir(),
            store.alg(),
            vec![(id.clone(), unreachable_blob)],
        )
        .unwrap();
        id
    };

    assert_eq!(count_pack_pairs(&ord.work()), (2, 2));

    // Confirm the unreachable object is currently readable from the v1 pack.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert!(repo.store().contains(&unreachable_id).unwrap());
    }

    // `ord gc` consolidates both packs into one v2 pack and prunes the unreachable object.
    // Because the first v2 pack already has the exact deterministic content-addressed
    // name for the reachable set, only the superseded v1 pack is removed.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc consolidate & prune");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains("\"packs_consolidated\":1"),
        "{gc_stdout}"
    );
    assert!(
        !gc_stdout.contains("\"pack_bytes_reclaimed\":0"),
        "{gc_stdout}"
    );

    assert_eq!(count_pack_pairs(&ord.work()), (1, 1));
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 3);
        assert!(
            !repo.store().contains(&unreachable_id).unwrap(),
            "unreachable packed object must be pruned during consolidation"
        );
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify after prune");
}

#[test]
fn gc_upgrades_single_v1_pack_even_with_no_new_loose_objects() {
    let ord = OrdHarness::shared("gc-upgrade-single-v1");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("hello.txt"), b"hello v1 pack\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // Replace all loose objects with a single legacy v1 packfile.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let store = repo.store();
        let loose = store.list_loose_objects().unwrap();
        let mut objs = Vec::with_capacity(loose.len());
        let mut ids = Vec::with_capacity(loose.len());
        for (id, _) in loose {
            let bytes = store.get(&id).unwrap();
            ids.push(id.clone());
            objs.push((id, bytes));
        }
        write_v1_pack(&store.packs_dir(), store.alg(), objs).unwrap();
        store.remove_loose_objects(&ids).unwrap();
        let packs = store.list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 1);
    }

    // Verify reads work seamlessly on v1 packs before GC.
    assert_ok(&ord.run_in_process(["verify"]), "verify on v1 pack");

    // `ord gc` upgrades the single v1 pack to v2.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc v1 upgrade");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains("\"packs_consolidated\":1"),
        "{gc_stdout}"
    );

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 3);
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify after v1 upgrade");
}

#[test]
fn gc_upgrades_single_v2_pack_to_v3_even_with_no_new_loose_objects() {
    let ord = OrdHarness::shared("gc-upgrade-single-v2");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("hello.txt"), b"hello v2 pack\n".repeat(64)).unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // Replace all loose objects with a single legacy v2 packfile.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let store = repo.store();
        let loose = store.list_loose_objects().unwrap();
        let mut objs = Vec::with_capacity(loose.len());
        let mut ids = Vec::with_capacity(loose.len());
        for (id, _) in loose {
            let bytes = store.get(&id).unwrap();
            ids.push(id.clone());
            objs.push((id, bytes));
        }
        write_v2_pack(&store.packs_dir(), store.alg(), objs).unwrap();
        store.remove_loose_objects(&ids).unwrap();
        let packs = store.list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 2);
    }

    // Verify reads work seamlessly on v2 packs before GC.
    assert_ok(&ord.run_in_process(["verify"]), "verify on v2 pack");

    // `ord gc` upgrades the single v2 pack to v3.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc v2 upgrade");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains("\"packs_consolidated\":1"),
        "{gc_stdout}"
    );

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 3);
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify after v2 upgrade");
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[test]
fn gc_orders_pack_by_path_and_recency_for_delta_compression_and_determinism() {
    use pqvcs_kernel::store::pack::{
        COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_RAW, COMP_OFS_DELTA_ZSTD, ENTRY_CRC_LEN,
        ENTRY_HEADER_LEN, HEADER_LEN, TRAILER_LEN,
    };

    let ord_a = OrdHarness::shared("gc-locality-det-a");
    let ord_b = OrdHarness::shared("gc-locality-det-b");
    assert_ok(&ord_a.run_in_process(["init", "--no-git"]), "init");
    assert_ok(
        &ord_a.run_in_process(["config", "set", "auto_pack_loose_objects", "0"]),
        "disable auto_pack",
    );

    // 48 distinct ~4 KiB files (exceeds the 16-entry DeltaWindow per size bucket).
    let file_count = 48usize;
    let edited_files = 8usize;
    let saves = 5usize;
    for i in 0..file_count {
        let mut body = String::with_capacity(4096);
        for line in 0..64usize {
            body.push_str(&format!(
                "pub fn mod_{i:03}_fn_{line:03}(x: u64) -> u64 {{ x.wrapping_add({i} + {line}) }}\n"
            ));
        }
        let dir = ord_a.work().join(format!("src/pkg_{:02}", i % 4));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("file_{i:03}.rs")), body).unwrap();
    }
    assert_ok(&ord_a.run_in_process(["save", "-m", "initial"]), "save 0");

    for rev in 1..=saves {
        for i in 0..edited_files {
            let path = ord_a
                .work()
                .join(format!("src/pkg_{:02}/file_{i:03}.rs", i % 4));
            let mut body = fs::read_to_string(&path).unwrap();
            body.push_str(&format!("// revision {rev} edit for file {i}\n"));
            fs::write(&path, body).unwrap();
        }
        assert_ok(
            &ord_a.run_in_process(["save", "-m", &format!("edit rev {rev}")]),
            "save edit",
        );
    }

    // Clone identical repository state into ord_b before running `ord gc` in both.
    copy_dir_recursive(&ord_a.work(), &ord_b.work());

    assert_ok(&ord_a.run_in_process(["gc"]), "gc repo a");
    assert_ok(&ord_b.run_in_process(["gc"]), "gc repo b");
    assert_ok(&ord_a.run_in_process(["verify"]), "verify repo a");
    assert_ok(&ord_b.run_in_process(["verify"]), "verify repo b");

    let repo_a = Repo::open(&ord_a.work(), LockMode::Read).unwrap();
    let repo_b = Repo::open(&ord_b.work(), LockMode::Read).unwrap();
    let packs_a = repo_a.store().list_packs().unwrap();
    let packs_b = repo_b.store().list_packs().unwrap();
    assert_eq!(packs_a.len(), 1);
    assert_eq!(packs_b.len(), 1);
    assert_eq!(
        packs_a[0].pack_path.file_name(),
        packs_b[0].pack_path.file_name()
    );

    let pack_bytes_a = fs::read(&packs_a[0].pack_path).unwrap();
    let pack_bytes_b = fs::read(&packs_b[0].pack_path).unwrap();
    let idx_bytes_a = fs::read(&packs_a[0].idx_path).unwrap();
    let idx_bytes_b = fs::read(&packs_b[0].idx_path).unwrap();
    assert_eq!(
        pack_bytes_a, pack_bytes_b,
        "packfile must be byte-identical"
    );
    assert_eq!(idx_bytes_a, idx_bytes_b, "index must be byte-identical");

    // Count delta-compressed entries in the packfile; with 8 files * 5 edits = 40
    // prior blob revisions plus repeated tree/change objects, we expect high delta usage.
    let body_len = pack_bytes_a.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut delta_entries = 0usize;
    while pos < body_len {
        let comp = pack_bytes_a[pos];
        if comp == COMP_OFS_DELTA_RAW || comp == COMP_OFS_DELTA_LZ4 || comp == COMP_OFS_DELTA_ZSTD {
            delta_entries += 1;
        }
        let stored_len =
            u32::from_be_bytes(pack_bytes_a[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    let expected_edited_revs = edited_files * saves;
    assert!(
        delta_entries >= expected_edited_revs,
        "expected at least {expected_edited_revs} delta entries, got {delta_entries}"
    );
}

#[test]
fn gc_groups_cross_directory_copies_into_v3_offset_deltas() {
    use pqvcs_kernel::store::pack::{
        COMP_OFS_DELTA_RAW, COMP_OFS_DELTA_ZSTD, ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN,
        TRAILER_LEN,
    };

    let ord = OrdHarness::shared("gc-cross-dir-deltas");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run_in_process(["config", "set", "auto_pack_loose_objects", "0"]),
        "disable auto_pack",
    );

    // Create 40 unrelated files across directories to exceed the 16-entry DeltaWindow,
    // plus 8 near-identical copies of `shared.rs` in widely separated directories.
    let mut base_body = String::with_capacity(8192);
    for line in 0..160usize {
        base_body.push_str(&format!(
            "pub fn shared_logic_{line:03}(a: u64, b: u64) -> u64 {{ a.wrapping_mul({line} + 1).wrapping_add(b) }}\n"
        ));
    }

    for i in 0..40usize {
        let dir = ord.work().join(format!("pkg_{i:02}/src"));
        fs::create_dir_all(&dir).unwrap();
        let mut filler = String::with_capacity(8192);
        for line in 0..160usize {
            filler.push_str(&format!(
                "pub fn unique_pkg_{i:02}_fn_{line:03}() -> u64 {{ {} }}\n",
                i * 1000 + line
            ));
        }
        fs::write(dir.join(format!("mod_{i:02}.rs")), filler).unwrap();
        if i % 5 == 0 {
            let mut copy = base_body.clone();
            copy.push_str(&format!("// copy in pkg_{i:02}\n"));
            fs::write(dir.join("shared.rs"), copy).unwrap();
        }
    }

    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");
    assert_ok(&ord.run_in_process(["gc"]), "gc");
    assert_ok(&ord.run_in_process(["verify"]), "verify");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let packs = repo.store().list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].format_version, 3);

    let pack_bytes = fs::read(&packs[0].pack_path).unwrap();
    assert_eq!(&pack_bytes[..8], b"ORDPACK\x03");
    let body_len = pack_bytes.len() - TRAILER_LEN;
    let mut pos = HEADER_LEN;
    let mut delta_entries = 0usize;
    while pos < body_len {
        let comp = pack_bytes[pos];
        if comp == COMP_OFS_DELTA_RAW || comp == COMP_OFS_DELTA_ZSTD {
            delta_entries += 1;
        }
        let stored_len =
            u32::from_be_bytes(pack_bytes[pos + 5..pos + 9].try_into().unwrap()) as usize;
        pos += ENTRY_HEADER_LEN + stored_len + ENTRY_CRC_LEN;
    }
    assert_eq!(pos, body_len);
    assert!(
        delta_entries >= 7,
        "expected at least 7 cross-directory offset-delta entries for 8 shared.rs copies, got {delta_entries}"
    );
}
