//! Integration tests for geometric packfile compaction in `ord gc`,
//! incremental pack preservation, `--full`, dead-object waste threshold,
//! and `--dry-run` parity across all three modes.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::write_pack;

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn json_u64(json: &str, field: &str) -> u64 {
    let needle = format!("\"{field}\":");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing field {field} in json: {json}"))
        + needle.len();
    let rest = &json[start..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("failed to parse {field} from {rest}: {e}"))
}

fn packs_dir_total_bytes(repo_root: &Path) -> u64 {
    let packs_dir = repo_root.join(".ord/objects/packs");
    let Ok(entries) = fs::read_dir(&packs_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

fn init_base_repo_with_single_pack(name: &str, file_count: usize) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run_in_process(["config", "set", "auto_pack_loose_objects", "0"]),
        "disable auto_pack",
    );

    for i in 0..file_count {
        let mut content = String::with_capacity(2048);
        for line in 0..32usize {
            content.push_str(&format!(
                "pub fn mod_{i:03}_fn_{line:02}() -> u64 {{ {} }}\n",
                i * 100 + line
            ));
        }
        fs::write(ord.work().join(format!("file_{i:03}.rs")), content).unwrap();
    }
    assert_ok(&ord.run_in_process(["save", "-m", "initial base"]), "save");
    assert_ok(&ord.run_in_process(["gc"]), "initial gc");
    ord
}

#[test]
fn gc_incremental_after_small_edit_keeps_base_pack_intact_and_matches_dry_run() {
    let ord = init_base_repo_with_single_pack("gc-geometric-incremental", 40);

    let base_pack = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        packs[0].clone()
    };
    let packs_bytes_before = packs_dir_total_bytes(&ord.work());
    #[cfg(unix)]
    let base_ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&base_pack.pack_path).unwrap().ino()
    };

    // Make a one-line edit and save.
    let target = ord.work().join("file_000.rs");
    let mut text = fs::read_to_string(&target).unwrap();
    text.push_str("// one-line edit\n");
    fs::write(&target, text).unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "one-line edit"]),
        "save edit",
    );

    // Dry-run must plan incremental packing with 0 packs consolidated.
    let dry_out = ord.run_in_process(["gc", "--dry-run", "--json"]);
    assert_ok(&dry_out, "gc --dry-run --json");
    let dry_json = String::from_utf8(dry_out.stdout).unwrap();
    let dry_packed = json_u64(&dry_json, "packed_objects");
    let dry_consolidated = json_u64(&dry_json, "packs_consolidated");
    let dry_reclaimed = json_u64(&dry_json, "pack_bytes_reclaimed");
    assert!(dry_packed > 0 && dry_packed < base_pack.object_count);
    assert_eq!(dry_consolidated, 0);
    assert_eq!(dry_reclaimed, 0);

    // Real GC must match dry-run and leave the base pack untouched.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc --json");
    let gc_json = String::from_utf8(gc_out.stdout).unwrap();
    assert_eq!(json_u64(&gc_json, "packed_objects"), dry_packed);
    assert_eq!(json_u64(&gc_json, "packs_consolidated"), dry_consolidated);
    assert_eq!(json_u64(&gc_json, "pack_bytes_reclaimed"), dry_reclaimed);

    let packs_after = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        repo.store().list_packs().unwrap()
    };
    assert_eq!(packs_after.len(), 2);
    assert!(
        packs_after
            .iter()
            .any(|p| p.pack_path == base_pack.pack_path),
        "base packfile filename must remain unchanged"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let base_ino_after = fs::metadata(&base_pack.pack_path).unwrap().ino();
        assert_eq!(
            base_ino_after, base_ino_before,
            "base packfile inode must remain unchanged"
        );
    }

    let packs_bytes_after = packs_dir_total_bytes(&ord.work());
    assert!(
        packs_bytes_after < packs_bytes_before + (packs_bytes_before / 2),
        "incremental gc must not double packs disk usage: before={packs_bytes_before}, after={packs_bytes_after}"
    );

    // A second immediate `ord gc` is a no-op.
    let noop_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&noop_out, "second gc --json");
    let noop_json = String::from_utf8(noop_out.stdout).unwrap();
    assert_eq!(json_u64(&noop_json, "packed_objects"), 0);
    assert_eq!(json_u64(&noop_json, "packs_consolidated"), 0);

    assert_ok(
        &ord.run_in_process(["verify"]),
        "verify after incremental gc",
    );
}

#[test]
fn gc_repeated_small_edits_merge_geometrically_with_dry_run_parity_and_base_preserved() {
    let ord = init_base_repo_with_single_pack("gc-geometric-repeated", 120);

    let base_pack = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        packs[0].clone()
    };
    #[cfg(unix)]
    let base_ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&base_pack.pack_path).unwrap().ino()
    };

    let mut saw_incremental = false;
    let mut saw_subset_merge = false;

    for rev in 1..=6usize {
        let target = ord.work().join(format!("file_{:03}.rs", rev % 10));
        let mut text = fs::read_to_string(&target).unwrap();
        text.push_str(&format!("// edit {rev}\n"));
        fs::write(&target, text).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("edit {rev}")]),
            "save",
        );

        let dry_out = ord.run_in_process(["gc", "--dry-run", "--json"]);
        assert_ok(&dry_out, "gc --dry-run --json");
        let dry_json = String::from_utf8(dry_out.stdout).unwrap();

        let gc_out = ord.run_in_process(["gc", "--json"]);
        assert_ok(&gc_out, "gc --json");
        let gc_json = String::from_utf8(gc_out.stdout).unwrap();

        // Dry-run parity must hold on every incremental and subset-geometric run.
        assert_eq!(
            json_u64(&gc_json, "packed_objects"),
            json_u64(&dry_json, "packed_objects"),
            "packed_objects dry-run mismatch on rev {rev}"
        );
        assert_eq!(
            json_u64(&gc_json, "packs_consolidated"),
            json_u64(&dry_json, "packs_consolidated"),
            "packs_consolidated dry-run mismatch on rev {rev}"
        );
        assert_eq!(
            json_u64(&gc_json, "pack_bytes_reclaimed"),
            json_u64(&dry_json, "pack_bytes_reclaimed"),
            "pack_bytes_reclaimed dry-run mismatch on rev {rev}"
        );

        let consolidated = json_u64(&gc_json, "packs_consolidated");
        if consolidated == 0 {
            saw_incremental = true;
        } else {
            saw_subset_merge = true;
        }

        let packs_now = {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            repo.store().list_packs().unwrap()
        };
        assert!(
            packs_now.len() <= 8,
            "pack count must remain logarithmically bounded, got {}",
            packs_now.len()
        );
        assert!(
            packs_now.iter().any(|p| p.pack_path == base_pack.pack_path),
            "base packfile must remain untouched on rev {rev}"
        );
    }

    assert!(saw_incremental, "expected at least one incremental GC run");
    assert!(
        saw_subset_merge,
        "expected at least one geometric subset merge run"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let base_ino_after = fs::metadata(&base_pack.pack_path).unwrap().ino();
        assert_eq!(base_ino_after, base_ino_before);
    }

    // `ord gc --full` must consolidate everything into a single v3 packfile with dry-run parity.
    let dry_full_out = ord.run_in_process(["gc", "--full", "--dry-run", "--json"]);
    assert_ok(&dry_full_out, "gc --full --dry-run --json");
    let dry_full_json = String::from_utf8(dry_full_out.stdout).unwrap();

    let full_out = ord.run_in_process(["gc", "--full", "--json"]);
    assert_ok(&full_out, "gc --full --json");
    let full_json = String::from_utf8(full_out.stdout).unwrap();

    assert_eq!(
        json_u64(&full_json, "packed_objects"),
        json_u64(&dry_full_json, "packed_objects")
    );
    assert_eq!(
        json_u64(&full_json, "packs_consolidated"),
        json_u64(&dry_full_json, "packs_consolidated")
    );
    assert_eq!(
        json_u64(&full_json, "pack_bytes_reclaimed"),
        json_u64(&dry_full_json, "pack_bytes_reclaimed")
    );
    assert!(json_u64(&full_json, "packs_consolidated") >= 2);

    let final_packs = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        repo.store().list_packs().unwrap()
    };
    assert_eq!(final_packs.len(), 1);
    assert_eq!(final_packs[0].format_version, 3);
    assert_ok(&ord.run_in_process(["verify"]), "verify after gc --full");
}

#[test]
fn gc_triggers_full_consolidation_when_unreachable_packed_waste_exceeds_threshold() {
    let ord = init_base_repo_with_single_pack("gc-geometric-waste-threshold", 10);

    // Plant a v3 packfile containing enough unreachable objects to exceed the
    // 20% dead-object waste threshold.
    let unreachable_ids: Vec<ObjectId> = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let store = repo.store();
        let base_count = store.list_packs().unwrap()[0].object_count as usize;
        let dead_count = base_count.max(10);
        let mut dead_objs = Vec::with_capacity(dead_count);
        let mut ids = Vec::with_capacity(dead_count);
        for i in 0..dead_count {
            let bytes = Blob {
                content: format!("unreachable-v3-payload-{i:04}\n").into_bytes(),
            }
            .encode()
            .unwrap();
            let id = ObjectId::of_encoded(store.alg(), &bytes);
            ids.push(id.clone());
            dead_objs.push((id, bytes));
        }
        write_pack(&store.packs_dir(), store.alg(), dead_objs).unwrap();
        ids
    };

    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc waste consolidation");
    let gc_json = String::from_utf8(gc_out.stdout).unwrap();
    assert!(json_u64(&gc_json, "packs_consolidated") >= 1);

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let packs = repo.store().list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].format_version, 3);
    for id in &unreachable_ids {
        assert!(
            !repo.store().contains(id).unwrap(),
            "unreachable packed object must be reclaimed once waste threshold triggers full consolidation"
        );
    }
    drop(repo);
    assert_ok(&ord.run_in_process(["verify"]), "verify after waste gc");
}
