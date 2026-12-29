#[cfg(unix)]
use super::{
    clean_batch_with_git, clean_with_git, fixture, fs, smudge_with_attributes, stored_tree,
    AttributeScratch, Attributes, EntryKind, Git, GitId, ObjectFormat, TreeEntry,
};
#[cfg(unix)]
use pqvcs_cli_git::git::convert::{
    clean_batch_with_git_with_budget, smudge_batch_with_attributes,
    smudge_batch_with_attributes_with_budget, work_tree_matches_attributes,
};
use pqvcs_cli_git::git::convert::{filter_worker_count_with_budget, MarkerSearcher};

#[test]
fn filter_worker_count_with_budget_respects_thresholds_and_caps() {
    // Below 2 * min_per_worker (or min_per_worker == 0), always stays single-worker.
    assert_eq!(filter_worker_count_with_budget(0, 16, 8), 1);
    assert_eq!(filter_worker_count_with_budget(31, 16, 8), 1);
    assert_eq!(filter_worker_count_with_budget(47, 24, 8), 1);
    assert_eq!(filter_worker_count_with_budget(100, 0, 8), 1);

    // Single-worker budget (as under NEXTEST=1) stays at 1 even for large batches.
    assert_eq!(filter_worker_count_with_budget(64, 16, 1), 1);
    assert_eq!(filter_worker_count_with_budget(192, 24, 1), 1);
    assert_eq!(filter_worker_count_with_budget(64, 16, 0), 1);

    // Multi-worker budget scales with item_count / min_per_worker up to min(budget, 8).
    assert_eq!(filter_worker_count_with_budget(32, 16, 4), 2);
    assert_eq!(filter_worker_count_with_budget(64, 16, 4), 4);
    assert_eq!(filter_worker_count_with_budget(128, 16, 4), 4);
    assert_eq!(filter_worker_count_with_budget(48, 24, 8), 2);
    assert_eq!(filter_worker_count_with_budget(192, 24, 8), 8);
    assert_eq!(filter_worker_count_with_budget(512, 16, 16), 8);
}

#[test]
fn marker_searcher_matches_edge_cases() {
    assert_eq!(MarkerSearcher::new(b"").find(b"anything"), Some(0));
    assert_eq!(MarkerSearcher::new(b"abc").find(b"ab"), None);
    assert_eq!(MarkerSearcher::new(b"abc").find(b"abc"), Some(0));
    assert_eq!(MarkerSearcher::new(b"abc").find(b"zzabc"), Some(2));
    assert_eq!(MarkerSearcher::new(b"abc").find(b"zzabczzabc"), Some(2));
    assert_eq!(MarkerSearcher::new(b"aaab").find(b"aaaaaab"), Some(3));
    assert_eq!(
        MarkerSearcher::new(b"__ord_smudge_end_deadbeef__ missing\n").find(
            b"prefix __ord_smudge_end_deadbeef__ almost\n__ord_smudge_end_deadbeef__ missing\n"
        ),
        Some(42)
    );
    assert_eq!(
        MarkerSearcher::new(b"xyz").find(b"abcdefghijklmnopqrstuvw"),
        None
    );
}

#[cfg(unix)]
#[test]
fn parallel_clean_and_smudge_match_serial_and_clean_up_worker_scratch() {
    let f = fixture();
    let repo = &f.repo;
    let home = repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    let mut env = pqvcs_cli_git::git::binary::test_support::EnvGuard::new();
    pqvcs_cli_git::git::binary::test_support::isolate_git_env(&mut env, &home);
    let root = repo.root().to_owned();
    let store_bytes = |bytes: &[u8]| {
        pqvcs_kernel::chunk::store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &pqvcs_kernel::chunk::ChunkerParams::default(),
        )
        .unwrap()
    };
    let git_output = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git_output(&["init", "--template=", "-qb", "main"]);
    git_output(&["config", "filter.rev.clean", "tr a-z A-Z"]);
    git_output(&["config", "filter.rev.smudge", "tr A-Z a-z"]);
    git_output(&["config", "filter.rev.required", "true"]);

    let count = 64_usize;
    let attr_bytes = b"*.txt filter=rev\n".to_vec();
    let mut payloads: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
    for i in 0..count {
        let rel = format!("dir_{}/file_{i:02}.txt", i % 4);
        let content = if i == 0 {
            Vec::new()
        } else if i % 5 == 0 {
            format!("no trailing newline {i}").into_bytes()
        } else {
            format!("payload line {i}\nsecond line\n").into_bytes()
        };
        let full = root.join(&rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, &content).unwrap();
        payloads.push((rel.into_bytes(), content));
    }

    let git = Git::find(&root).unwrap();
    let cfg = pqvcs_cli_git::git::config::read(&git, repo).unwrap();
    let attr_blob = store_bytes(&attr_bytes);
    let tree_with_attrs = stored_tree(
        repo,
        vec![TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: attr_blob,
        }],
    );
    let attrs = Attributes::from_tree(repo, &tree_with_attrs, &cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, &cfg);

    let items: Vec<(&[u8], &[u8])> = payloads
        .iter()
        .map(|(p, b)| (p.as_slice(), b.as_slice()))
        .collect();

    // Compute serial baseline (clean + smudge).
    let mut serial_clean_ids = Vec::with_capacity(count);
    for (path, bytes) in &items {
        serial_clean_ids.push(
            clean_with_git(&git, &mut scratch, &attrs, ObjectFormat::Sha1, path, bytes).unwrap(),
        );
    }
    let mut serial_smudged = Vec::with_capacity(count);
    for ((path, _), id) in items.iter().zip(serial_clean_ids.iter()) {
        serial_smudged.push(smudge_with_attributes(&git, &mut scratch, &attrs, path, id).unwrap());
    }

    let assert_no_worker_dirs = || {
        let base = repo.dir().join("git").join("attributes");
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                assert!(
                    !name.starts_with('w'),
                    "leftover worker scratch directory in {}: {name}",
                    base.display()
                );
            }
        }
    };

    // Case 1: `.gitattributes` in the working tree MATCHES the target tree
    // (exercises direct work-tree bypass + parallel sharding).
    fs::write(root.join(".gitattributes"), &attr_bytes).unwrap();
    assert!(work_tree_matches_attributes(
        git.work_tree(),
        &attrs,
        items.iter().map(|(p, _)| *p),
    ));

    let parallel_clean_direct =
        clean_batch_with_git_with_budget(&git, &mut scratch, &attrs, ObjectFormat::Sha1, &items, 4)
            .unwrap();
    assert_eq!(parallel_clean_direct, serial_clean_ids);
    assert_no_worker_dirs();

    // Also verify default budget entry point matches serial output.
    let default_clean_direct =
        clean_batch_with_git(&git, &mut scratch, &attrs, ObjectFormat::Sha1, &items).unwrap();
    assert_eq!(default_clean_direct, serial_clean_ids);
    assert_no_worker_dirs();

    let smudge_items: Vec<(&[u8], &GitId)> = payloads
        .iter()
        .zip(serial_clean_ids.iter())
        .map(|((p, _), id)| (p.as_slice(), id))
        .collect();
    let parallel_smudge_direct =
        smudge_batch_with_attributes_with_budget(&git, &mut scratch, &attrs, &smudge_items, 4)
            .unwrap();
    assert_eq!(parallel_smudge_direct, serial_smudged);
    assert_no_worker_dirs();

    let default_smudge_direct =
        smudge_batch_with_attributes(&git, &mut scratch, &attrs, &smudge_items).unwrap();
    assert_eq!(default_smudge_direct, serial_smudged);
    assert_no_worker_dirs();

    // Case 2: `.gitattributes` in the working tree DIFFERS from the target tree
    // (exercises isolated per-worker scratch directories + parallel sharding).
    fs::write(root.join(".gitattributes"), b"*.txt -filter\n").unwrap();
    assert!(!work_tree_matches_attributes(
        git.work_tree(),
        &attrs,
        items.iter().map(|(p, _)| *p),
    ));

    let parallel_clean_scratch =
        clean_batch_with_git_with_budget(&git, &mut scratch, &attrs, ObjectFormat::Sha1, &items, 4)
            .unwrap();
    assert_eq!(parallel_clean_scratch, serial_clean_ids);
    assert_no_worker_dirs();

    let parallel_smudge_scratch =
        smudge_batch_with_attributes_with_budget(&git, &mut scratch, &attrs, &smudge_items, 4)
            .unwrap();
    assert_eq!(parallel_smudge_scratch, serial_smudged);
    assert_no_worker_dirs();

    // Case 3: Failing required filter cleans up isolated worker scratch dirs on error.
    git_output(&["config", "filter.fail.clean", "exit 1"]);
    git_output(&["config", "filter.fail.smudge", "exit 1"]);
    git_output(&["config", "filter.fail.required", "true"]);
    let cfg_fail = pqvcs_cli_git::git::config::read(&git, repo).unwrap();
    let fail_attr_blob = store_bytes(b"*.txt filter=fail\n");
    let fail_tree = stored_tree(
        repo,
        vec![TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: fail_attr_blob,
        }],
    );
    let fail_attrs = Attributes::from_tree(repo, &fail_tree, &cfg_fail).unwrap();
    let mut fail_scratch = AttributeScratch::new(repo, &cfg_fail);

    assert!(clean_batch_with_git_with_budget(
        &git,
        &mut fail_scratch,
        &fail_attrs,
        ObjectFormat::Sha1,
        &items,
        4,
    )
    .is_err());
    assert_no_worker_dirs();

    assert!(smudge_batch_with_attributes_with_budget(
        &git,
        &mut fail_scratch,
        &fail_attrs,
        &smudge_items,
        4,
    )
    .is_err());
    assert_no_worker_dirs();
}
