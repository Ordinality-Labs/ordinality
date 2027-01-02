//! End-to-end integration tests for shareable resolution cache bundles
//! (`ord resolve --cache-export` / `--cache-import`) and `ord rehearse package --resolution-bundle`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::{init_repo, text, write_work, OrdHarness};
use pqvcs_kernel::hash::HashAlgorithm;

use crate::m9_schema::assert_valid_against_schema;

fn run_in_process_ok(ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    let out = ord.run_in_process(args);
    assert!(
        out.status.success(),
        "ord {:?} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out.stdout
}

fn setup_diverged_repo(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    init_repo(&ord);
    write_work(&ord, "conflict.txt", b"base\n");
    run_in_process_ok(&ord, &["save", "-m", "base"]);
    run_in_process_ok(&ord, &["branch", "create", "base-ref"]);

    run_in_process_ok(&ord, &["branch", "create", "feature"]);
    run_in_process_ok(&ord, &["switch", "feature"]);
    write_work(&ord, "conflict.txt", b"feature-change\n");
    run_in_process_ok(&ord, &["save", "-m", "feature edit"]);

    run_in_process_ok(&ord, &["switch", "main"]);
    write_work(&ord, "conflict.txt", b"main-change\n");
    run_in_process_ok(&ord, &["save", "-m", "main edit"]);
    ord
}

fn snapshot_tree_digests(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            // Ignore transient advisory lock file if created during open_repo.
            if rel == "lock" {
                continue;
            }
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file() {
                let bytes = fs::read(&path).unwrap();
                let digest = HashAlgorithm::Sha384.digest(&bytes);
                out.insert(rel, digest);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn cache_export_and_import_replays_cleanly_across_repositories() {
    let repo_a = setup_diverged_repo("resbundle-a");
    let repo_b = setup_diverged_repo("resbundle-b");

    // Resolve the conflict on Repo A to populate `.ord/resolution-cache/`.
    run_in_process_ok(&repo_a, &["merge", "-m", "merge feature", "feature"]);
    write_work(&repo_a, "conflict.txt", b"shared-resolution-from-a\n");
    run_in_process_ok(&repo_a, &["resolve", "--mark-resolved", "conflict.txt"]);

    // Export from Repo A (read-only) with --json and verify .ord/ digests stay identical.
    let bundle_path = repo_a.dir().join("shared-resolutions.json");
    let bundle_arg = bundle_path.to_str().unwrap();
    let ord_dir_a = repo_a.work().join(".ord");
    let before_a = snapshot_tree_digests(&ord_dir_a);

    let export_json = text(&run_in_process_ok(
        &repo_a,
        &["--json", "resolve", "--cache-export", bundle_arg],
    ));
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &export_json);
    let exported_bundle = fs::read_to_string(&bundle_path).unwrap();
    assert_valid_against_schema(
        "docs/m9/schemas/resolution-cache-bundle-v1.schema.json",
        &exported_bundle,
    );
    assert!(export_json.contains("\"mode\":\"cache_export\""));
    assert!(export_json.contains("\"entries\":1"));
    assert!(export_json.contains("\"objects\":1"));

    let after_a = snapshot_tree_digests(&ord_dir_a);
    assert_eq!(
        before_a, after_a,
        "--cache-export must not mutate any files under .ord/"
    );

    // Human-readable export also succeeds.
    let bundle_human = repo_a.dir().join("shared-human.json");
    let export_text = text(&run_in_process_ok(
        &repo_a,
        &[
            "resolve",
            "--cache-export",
            bundle_human.to_str().unwrap(),
            "conflict.txt",
        ],
    ));
    assert!(
        export_text.contains("exported 1 cached resolution(s) and 1 object(s)"),
        "unexpected human export output:\n{export_text}"
    );
    let exported_human_bundle = fs::read_to_string(&bundle_human).unwrap();
    assert_valid_against_schema(
        "docs/m9/schemas/resolution-cache-bundle-v1.schema.json",
        &exported_human_bundle,
    );

    // Dry-run import into fresh Repo B previews counts without mutating `.ord/`.
    let ord_dir_b = repo_b.work().join(".ord");
    let before_b_dry = snapshot_tree_digests(&ord_dir_b);
    let dry_json = text(&run_in_process_ok(
        &repo_b,
        &[
            "--json",
            "resolve",
            "--cache-import",
            bundle_arg,
            "--dry-run",
        ],
    ));
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &dry_json);
    assert!(dry_json.contains("\"mode\":\"cache_import\""));
    assert!(dry_json.contains("\"dry_run\":true"));
    assert!(dry_json.contains("\"imported\":1"));
    assert!(dry_json.contains("\"objects_staged\":1"));
    assert_eq!(
        before_b_dry,
        snapshot_tree_digests(&ord_dir_b),
        "--cache-import --dry-run must not mutate .ord/"
    );

    // Real import into Repo B.
    let import_json = text(&run_in_process_ok(
        &repo_b,
        &["--json", "resolve", "--cache-import", bundle_arg],
    ));
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &import_json);
    assert!(import_json.contains("\"dry_run\":false"));
    assert!(import_json.contains("\"imported\":1"));
    assert!(import_json.contains("\"skipped\":0"));
    assert!(import_json.contains("\"objects_staged\":1"));

    // Re-importing without --overwrite skips existing entries; with --overwrite overwrites them.
    let skip_text = text(&run_in_process_ok(
        &repo_b,
        &["resolve", "--cache-import", bundle_arg],
    ));
    assert!(
        skip_text.contains("imported 0 of 1") && skip_text.contains("1 skipped"),
        "expected skipped summary, got:\n{skip_text}"
    );

    let overwrite_json = text(&run_in_process_ok(
        &repo_b,
        &[
            "--json",
            "resolve",
            "--cache-import",
            bundle_arg,
            "--overwrite",
        ],
    ));
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &overwrite_json);
    assert!(overwrite_json.contains("\"overwrite\":true"));
    assert!(overwrite_json.contains("\"overwritten\":1"));

    // Merging feature on Repo B now auto-resolves conflict.txt from the imported bundle!
    let merge_out = text(&run_in_process_ok(
        &repo_b,
        &["merge", "-m", "merge feature", "feature"],
    ));
    assert!(
        merge_out.contains("auto-resolved conflict.txt from cache"),
        "expected imported resolution to replay automatically:\n{merge_out}"
    );
    assert_eq!(
        fs::read(repo_b.work().join("conflict.txt")).unwrap(),
        b"shared-resolution-from-a\n"
    );
}

#[test]
fn tampered_bundle_fails_verification_and_leaves_target_repo_unchanged() {
    let repo_a = setup_diverged_repo("resbundle-tamper-a");
    let repo_b = setup_diverged_repo("resbundle-tamper-b");

    run_in_process_ok(&repo_a, &["merge", "-m", "merge feature", "feature"]);
    write_work(&repo_a, "conflict.txt", b"resolved-clean\n");
    run_in_process_ok(&repo_a, &["resolve", "--mark-resolved", "conflict.txt"]);

    let bundle_path = repo_a.dir().join("valid.json");
    run_in_process_ok(
        &repo_a,
        &["resolve", "--cache-export", bundle_path.to_str().unwrap()],
    );

    let raw = fs::read_to_string(&bundle_path).unwrap();
    assert_valid_against_schema(
        "docs/m9/schemas/resolution-cache-bundle-v1.schema.json",
        &raw,
    );
    let needle = "\"bytes_hex\":\"";
    let idx = raw.find(needle).unwrap() + needle.len();
    let mut bytes = raw.into_bytes();
    bytes[idx] = if bytes[idx] == b'0' { b'1' } else { b'0' };
    let tampered_path = repo_a.dir().join("tampered.json");
    fs::write(&tampered_path, &bytes).unwrap();

    let ord_dir_b = repo_b.work().join(".ord");
    let before_b = snapshot_tree_digests(&ord_dir_b);

    let out = repo_b.run_in_process(["resolve", "--cache-import", tampered_path.to_str().unwrap()]);
    assert!(!out.status.success(), "tampered bundle must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("digest mismatch"),
        "expected digest mismatch error, got:\n{stderr}"
    );
    assert_eq!(
        before_b,
        snapshot_tree_digests(&ord_dir_b),
        "failed --cache-import must leave target repository unchanged"
    );
}

#[test]
fn rehearse_package_resolution_bundle_handoff_is_read_only_and_opt_in() {
    let repo_a = setup_diverged_repo("resbundle-rehearse-a");
    let repo_b = setup_diverged_repo("resbundle-rehearse-b");

    // Populate Repo A's resolution cache for `conflict.txt`, then undo back to diverged state.
    run_in_process_ok(&repo_a, &["merge", "-m", "merge feature", "feature"]);
    write_work(&repo_a, "conflict.txt", b"handoff-resolution\n");
    run_in_process_ok(&repo_a, &["resolve", "--mark-resolved", "conflict.txt"]);
    run_in_process_ok(&repo_a, &["undo"]);
    run_in_process_ok(&repo_a, &["undo"]);

    // 1. Baseline `ord rehearse package` without --resolution-bundle.
    let baseline_json = text(&run_in_process_ok(
        &repo_a,
        &[
            "--json",
            "rehearse",
            "package",
            "--base",
            "base-ref",
            "--candidate",
            "feature",
        ],
    ));
    assert_valid_against_schema(
        "docs/m9/schemas/repair-package-v1.schema.json",
        &baseline_json,
    );
    assert!(
        !baseline_json.contains("resolution_bundle_sha384"),
        "baseline repair package without --resolution-bundle must not emit resolution_bundle_sha384:\n{baseline_json}"
    );

    // 2. Opt-in `--resolution-bundle` emits companion bundle and records its SHA-384 digest without mutating `.ord/`.
    let companion_path = repo_a.dir().join("handoff-bundle.json");
    let ord_dir_a = repo_a.work().join(".ord");
    let before_a = snapshot_tree_digests(&ord_dir_a);

    let with_bundle_json = text(&run_in_process_ok(
        &repo_a,
        &[
            "--json",
            "rehearse",
            "package",
            "--base",
            "base-ref",
            "--candidate",
            "feature",
            "--resolution-bundle",
            companion_path.to_str().unwrap(),
        ],
    ));
    assert_valid_against_schema(
        "docs/m9/schemas/repair-package-v1.schema.json",
        &with_bundle_json,
    );
    assert_eq!(
        before_a,
        snapshot_tree_digests(&ord_dir_a),
        "ord rehearse package --resolution-bundle must leave .ord/ digests identical"
    );

    let companion_bytes = fs::read(&companion_path).unwrap();
    assert_valid_against_schema(
        "docs/m9/schemas/resolution-cache-bundle-v1.schema.json",
        std::str::from_utf8(&companion_bytes).unwrap(),
    );
    let expected_sha = format!(
        "sha384:{}",
        hex::encode(HashAlgorithm::Sha384.digest(&companion_bytes))
    );
    assert!(
        with_bundle_json.contains(&format!("\"resolution_bundle_sha384\":\"{expected_sha}\"")),
        "expected matching resolution_bundle_sha384 {expected_sha} in:\n{with_bundle_json}"
    );

    // 3. Re-running without --resolution-bundle produces byte-identical output.
    let after_baseline_json = text(&run_in_process_ok(
        &repo_a,
        &[
            "--json",
            "rehearse",
            "package",
            "--base",
            "base-ref",
            "--candidate",
            "feature",
        ],
    ));
    assert_eq!(
        baseline_json, after_baseline_json,
        "ord rehearse package without --resolution-bundle must stay byte-identical"
    );

    // 4. Companion bundle imports cleanly into Repo B and replays automatically on merge.
    run_in_process_ok(
        &repo_b,
        &[
            "resolve",
            "--cache-import",
            companion_path.to_str().unwrap(),
        ],
    );
    let merge_out = text(&run_in_process_ok(
        &repo_b,
        &["merge", "-m", "merge feature", "feature"],
    ));
    assert!(
        merge_out.contains("auto-resolved conflict.txt from cache"),
        "expected companion bundle resolution to replay:\n{merge_out}"
    );
    assert_eq!(
        fs::read(repo_b.work().join("conflict.txt")).unwrap(),
        b"handoff-resolution\n"
    );
}
