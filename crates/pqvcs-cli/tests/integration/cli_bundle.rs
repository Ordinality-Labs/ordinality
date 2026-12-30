//! End-to-end integration tests for `ord bundle {create, verify, import}`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::ops::record;
use pqvcs_cli::wc::scan;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{op_type, PublicKeyFile};

use pqvcs_cli_test_support::{
    agent_signer, ok_output as ok, stderr, stdout, with_write_repo, OrdHarness,
};

/// Recursively copies a directory tree (files and subdirectories).
fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

/// Captures a sorted snapshot of all relative file paths and their lengths under `root`.
fn snapshot_dir_tree(root: &Path) -> BTreeSet<(PathBuf, u64)> {
    let mut out = BTreeSet::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<(PathBuf, u64)>) {
        if !cur.exists() {
            return;
        }
        for entry in fs::read_dir(cur).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                walk(base, &path, out);
            } else if ft.is_file() {
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                let len = entry.metadata().unwrap().len();
                out.insert((rel, len));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

/// Initializes a shared base repository in `alice` and clones its `.ord` + working tree
/// into an air-gapped `bob` harness with an independent device key store.
fn setup_pair_with_shared_base(prefix: &str) -> (OrdHarness, OrdHarness) {
    let alice = OrdHarness::new(&format!("{prefix}-alice"));
    ok(alice.run_in_process(["init", "--no-git"]));
    fs::write(alice.work().join("base.txt"), "base content\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "base"]));

    let bob = OrdHarness::new(&format!("{prefix}-bob"));
    copy_dir_recursive(&alice.work(), &bob.work());
    (alice, bob)
}

/// Extracts a JSON string field value `"<key>":"<value>"` from minified JSON output.
fn extract_json_str(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key:?} in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated string for {key:?} in {json}"));
    rest[..end].to_owned()
}

#[test]
fn roundtrip_multi_revision_merge_and_chunked_file_across_airgapped_repos() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-roundtrip");

    // 1. Create a side branch from main with a file.
    ok(alice.run_in_process(["branch", "create", "side", "-r", "main"]));
    ok(alice.run_in_process(["switch", "side"]));
    fs::write(alice.work().join("side.txt"), "from side branch\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "side work"]));

    // 2. Create `feature` from `main`, add a large binary (>512 KiB) so FastCDC chunking emits
    //    a FileManifest + Chunk objects.
    ok(alice.run_in_process(["branch", "create", "feature", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feature"]));
    let mut big_binary = Vec::with_capacity(600 * 1024);
    for i in 0u32..(150 * 1024) {
        big_binary.extend_from_slice(&i.wrapping_mul(2_654_435_761).to_le_bytes());
    }
    fs::write(alice.work().join("chunked.bin"), &big_binary).unwrap();
    ok(alice.run_in_process(["save", "-m", "add chunked binary"]));

    // 3. Merge `side` into `feature` and save a post-merge follow-up.
    ok(alice.run_in_process(["merge", "side", "-m", "merge side into feature"]));
    fs::write(alice.work().join("post_merge.txt"), "after merge\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "post-merge follow-up"]));

    // Record Alice's `feature` revision ID and Change_ID.
    let alice_show = stdout(&ok(alice.run_in_process(["show", "feature", "--json"])));
    let alice_rev = extract_json_str(&alice_show, "revision");
    let alice_change_id = extract_json_str(&alice_show, "change_id");

    // 4. Create the signed bundle for `main..feature`.
    let bundle_path = alice.dir().join("feature.ordb");
    let create_out = ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feature",
        "-o",
        bundle_path.to_str().unwrap(),
        "--json",
    ]));
    let create_json = stdout(&create_out);
    assert!(
        create_json.contains("\"command\":\"bundle create\"")
            && create_json.contains("\"ok\":true"),
        "{create_json}"
    );
    assert!(bundle_path.is_file());

    // 5. Verify offline OUTSIDE any repository.
    let outside = OrdHarness::new("bundle-outside-verify");
    let verify_out =
        ok(outside.run_in_process(["bundle", "verify", bundle_path.to_str().unwrap(), "--json"]));
    let verify_json = stdout(&verify_out);
    assert!(
        verify_json.contains("\"command\":\"bundle verify\"")
            && verify_json.contains("\"ok\":true")
            && verify_json.contains("\"trusted\":false")
            && verify_json.contains("\"revoked\":false"),
        "{verify_json}"
    );

    // `--trusted-only` fails when Alice's key is not yet trusted.
    let trusted_only_fail = outside.run_in_process([
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--trusted-only",
    ]);
    assert!(
        !trusted_only_fail.status.success(),
        "expected --trusted-only to fail for untrusted signer"
    );

    // 6. On Bob's repo, import without trusting Alice's key and without --allow-untrusted
    //    must fail closed without mutating `.ord/`.
    let bob_ord_before_fail = snapshot_dir_tree(&bob.work().join(".ord"));
    let untrusted_import = bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "feature",
    ]);
    assert!(
        !untrusted_import.status.success(),
        "expected untrusted import to fail without --allow-untrusted"
    );
    assert_eq!(
        snapshot_dir_tree(&bob.work().join(".ord")),
        bob_ord_before_fail,
        "failed untrusted import must not write to .ord/"
    );

    // 7. Transfer Alice's key manifest and import it into Bob's trust store.
    let manifest_path = alice.dir().join("alice-signers.txt");
    ok(alice.run_in_process([
        "key",
        "export-manifest",
        "--output",
        manifest_path.to_str().unwrap(),
    ]));
    ok(bob.run_in_process(["key", "import", "--yes", manifest_path.to_str().unwrap()]));

    // Now `ord bundle verify --trusted-only` succeeds inside Bob's repo.
    let bob_verify = ok(bob.run_in_process([
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--trusted-only",
        "--json",
    ]));
    assert!(
        stdout(&bob_verify).contains("\"trusted\":true"),
        "{}",
        stdout(&bob_verify)
    );

    // Capture Bob's oplog size before import so we can verify foreign ops stay out of oplog.
    let bob_ops_before = stdout(&ok(bob.run_in_process(["op", "log", "--json"])));

    // 8. Import the bundle into Bob's repo and advance `feature`.
    let import_out = ok(bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "feature",
        "--json",
    ]));
    let import_json = stdout(&import_out);
    assert!(
        import_json.contains("\"command\":\"bundle import\"")
            && import_json.contains("\"ok\":true")
            && import_json.contains("\"branch\":\"feature\""),
        "{import_json}"
    );

    // 9. Verify identical Revision ObjectId and Change_ID on Bob.
    let bob_show = stdout(&ok(bob.run_in_process(["show", "feature", "--json"])));
    assert_eq!(extract_json_str(&bob_show, "revision"), alice_rev);
    assert_eq!(extract_json_str(&bob_show, "change_id"), alice_change_id);

    // 10. Switch to `feature` on Bob and check all files including the chunked binary.
    ok(bob.run_in_process(["switch", "feature"]));
    assert_eq!(
        fs::read_to_string(bob.work().join("side.txt")).unwrap(),
        "from side branch\n"
    );
    assert_eq!(
        fs::read_to_string(bob.work().join("post_merge.txt")).unwrap(),
        "after merge\n"
    );
    assert_eq!(
        fs::read(bob.work().join("chunked.bin")).unwrap(),
        big_binary
    );

    // 11. `ord verify` must pass on Bob's target repo.
    ok(bob.run_in_process(["verify"]));

    // 12. Bundle provenance receipt exists under `.ord/bundles/*.json`.
    let bundles_dir = bob.work().join(".ord").join("bundles");
    let receipts: Vec<_> = fs::read_dir(&bundles_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(receipts.len(), 1, "expected one receipt in {bundles_dir:?}");
    let receipt_text = fs::read_to_string(&receipts[0]).unwrap();
    assert!(
        receipt_text.contains("\"schema\":\"ordinality.bundle-receipt.v1\"")
            && receipt_text.contains("\"branch\":\"feature\""),
        "{receipt_text}"
    );

    // 13. Foreign Alice ops were NOT written into Bob's `.ord/oplog`: the only new
    //     operation recorded by `ord bundle import` is Bob's local `BRANCH` op, signed
    //     by Bob's own device key (not Alice's key).
    let bob_pub_bytes = ok(bob.run_in_process(["key", "export"])).stdout;
    let bob_key_id = hex::encode(
        PublicKeyFile::decode(&bob_pub_bytes)
            .unwrap()
            .key
            .key_id()
            .as_bytes(),
    );
    let bob_ops_after = stdout(&ok(bob.run_in_process(["op", "log", "--json"])));
    assert_ne!(bob_ops_after, bob_ops_before);
    assert!(
        bob_ops_after.contains(&bob_key_id),
        "expected Bob's local branch op in oplog: {bob_ops_after}"
    );
    // Count how many times Alice's key_id appears in Bob's oplog: it must be identical
    // to before the import (from the shared base commit only, zero new foreign ops).
    let alice_pub_bytes = ok(alice.run_in_process(["key", "export"])).stdout;
    let alice_key_id = hex::encode(
        PublicKeyFile::decode(&alice_pub_bytes)
            .unwrap()
            .key
            .key_id()
            .as_bytes(),
    );
    assert_eq!(
        bob_ops_after.matches(&alice_key_id).count(),
        bob_ops_before.matches(&alice_key_id).count(),
        "foreign Alice operations must not be appended to Bob's .ord/oplog"
    );
}

#[test]
fn agent_signed_revision_bundle_embeds_and_verifies_delegation_offline() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-agent");

    // Record an agent-signed revision on Alice's repo with a valid DelegationRecord.
    let run_id = [0x42u8; 16];
    with_write_repo(&alice, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"test-agent", true);
        fs::write(alice.work().join("agent_file.txt"), "written by agent\n").unwrap();
        let scan::RevisionScan { changed, state, .. } =
            scan::scan_revision(repo, idx, &[]).unwrap();
        if let Some((view, rev)) = changed {
            record(repo, idx, &agent, op_type::SNAPSHOT, &view, &[rev], None).unwrap();
        }
        state.save(repo).unwrap();
    });
    // Export bundle covering the agent-signed revision `@`.
    let bundle_path = alice.dir().join("agent.ordb");
    let create_out = ok(alice.run_in_process([
        "bundle",
        "create",
        "main..@",
        "-o",
        bundle_path.to_str().unwrap(),
        "--json",
    ]));
    let create_json = stdout(&create_out);
    assert!(
        create_json.contains("\"delegations\":1"),
        "expected 1 embedded delegation: {create_json}"
    );

    // Offline verify outside any repo verifies the embedded agent delegation.
    let outside = OrdHarness::new("bundle-agent-outside");
    let verify_json = stdout(&ok(outside.run_in_process([
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        verify_json.contains("\"role\":\"agent\"") && verify_json.contains(&hex::encode(run_id)),
        "{verify_json}"
    );

    // Trust Alice's device key on Bob -> agent delegation is trusted via its delegator.
    let manifest_path = alice.dir().join("alice-signers.txt");
    ok(alice.run_in_process([
        "key",
        "export-manifest",
        "--output",
        manifest_path.to_str().unwrap(),
    ]));
    ok(bob.run_in_process(["key", "import", "--yes", manifest_path.to_str().unwrap()]));

    ok(bob.run_in_process([
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--trusted-only",
    ]));
    ok(bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "agent-branch",
    ]));
    ok(bob.run_in_process(["switch", "agent-branch"]));
    assert_eq!(
        fs::read_to_string(bob.work().join("agent_file.txt")).unwrap(),
        "written by agent\n"
    );
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn tampered_object_byte_fails_verify_and_import_without_writes() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-tamper");
    ok(alice.run_in_process(["branch", "create", "feat", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat"]));
    fs::write(alice.work().join("feature.txt"), "authentic content\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "authentic"]));

    let bundle_path = alice.dir().join("authentic.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    // Corrupt a byte inside the bundle payload.
    let mut bytes = fs::read(&bundle_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    let tampered_path = alice.dir().join("tampered.ordb");
    fs::write(&tampered_path, &bytes).unwrap();

    // `ord bundle verify` fails closed.
    let verify_res = bob.run_in_process(["bundle", "verify", tampered_path.to_str().unwrap()]);
    assert!(
        !verify_res.status.success(),
        "tampered bundle must fail verify"
    );

    // `ord bundle import --allow-untrusted` fails closed with zero writes to `.ord/`.
    let before = snapshot_dir_tree(&bob.work().join(".ord"));
    let import_res = bob.run_in_process([
        "bundle",
        "import",
        tampered_path.to_str().unwrap(),
        "--branch",
        "feat",
        "--allow-untrusted",
    ]);
    assert!(
        !import_res.status.success(),
        "tampered bundle must fail import even with --allow-untrusted"
    );
    assert_eq!(
        snapshot_dir_tree(&bob.work().join(".ord")),
        before,
        "failed tampered import must not modify .ord/"
    );
}

#[test]
fn revoked_signer_fails_verify_and_import_even_with_allow_untrusted() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-revoked");
    ok(alice.run_in_process(["branch", "create", "feat", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat"]));
    fs::write(alice.work().join("revoked.txt"), "from revoked key\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "from revoked"]));

    let bundle_path = alice.dir().join("revoked.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    // Export Alice's key, import on Bob, then revoke Alice's Key_ID on Bob.
    let alice_pub = ok(alice.run_in_process(["key", "export"])).stdout;
    let alice_key_id = hex::encode(
        PublicKeyFile::decode(&alice_pub)
            .unwrap()
            .key
            .key_id()
            .as_bytes(),
    );
    let manifest_path = alice.dir().join("alice-signers.txt");
    ok(alice.run_in_process([
        "key",
        "export-manifest",
        "--output",
        manifest_path.to_str().unwrap(),
    ]));
    ok(bob.run_in_process(["key", "import", "--yes", manifest_path.to_str().unwrap()]));
    ok(bob.run_in_process(["key", "revoke", &alice_key_id, "--reason", "compromised"]));

    // `ord bundle verify` exits non-zero on revoked signer.
    let verify_res = bob.run_in_process(["bundle", "verify", bundle_path.to_str().unwrap()]);
    assert!(
        !verify_res.status.success(),
        "revoked signer must fail verify"
    );

    // `ord bundle import --allow-untrusted` STILL refuses revoked signer and writes nothing.
    let before = snapshot_dir_tree(&bob.work().join(".ord"));
    let import_res = bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "feat",
        "--allow-untrusted",
    ]);
    assert!(
        !import_res.status.success(),
        "revoked signer must be refused even with --allow-untrusted"
    );
    assert_eq!(
        snapshot_dir_tree(&bob.work().join(".ord")),
        before,
        "refused revoked import must not write to .ord/"
    );
}

#[test]
fn untrusted_signer_succeeds_when_allow_untrusted_is_passed() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-allow-untrusted");
    ok(alice.run_in_process(["branch", "create", "feat", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat"]));
    fs::write(alice.work().join("hello.txt"), "hello world\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "hello"]));

    let bundle_path = alice.dir().join("feat.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    // Refused without `--allow-untrusted`.
    let fail = bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "feat",
    ]);
    assert!(!fail.status.success());

    // Succeeds with `--allow-untrusted`, and `ord verify` passes.
    ok(bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "feat",
        "--allow-untrusted",
    ]));
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn missing_prerequisite_base_refuses_import_before_writing() {
    let (alice, _bob) = setup_pair_with_shared_base("bundle-missing-base");
    ok(alice.run_in_process(["branch", "create", "feat", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat"]));
    fs::write(alice.work().join("delta.txt"), "delta\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "delta"]));

    let bundle_path = alice.dir().join("delta.ordb");
    let create_json = stdout(&ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat",
        "-o",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    // Extract the prerequisite base ID from the JSON output.
    let bases_marker = "\"bases\":[\"";
    let base_start = create_json.find(bases_marker).unwrap() + bases_marker.len();
    let base_end = create_json[base_start..].find('"').unwrap();
    let base_id = &create_json[base_start..base_start + base_end];

    // Create a completely unrelated repository C that does NOT contain `base_id`.
    let unrelated = OrdHarness::new("bundle-unrelated-target");
    ok(unrelated.run_in_process(["init", "--no-git"]));
    fs::write(unrelated.work().join("other.txt"), "unrelated\n").unwrap();
    ok(unrelated.run_in_process(["save", "-m", "unrelated"]));

    let before = snapshot_dir_tree(&unrelated.work().join(".ord"));
    let import_res = unrelated.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "feat",
        "--allow-untrusted",
    ]);
    assert!(
        !import_res.status.success(),
        "import with missing prerequisite base must fail"
    );
    let err_text = stderr(&import_res);
    assert!(
        err_text.contains(base_id),
        "error should name missing base {base_id}, got: {err_text}"
    );
    assert_eq!(
        snapshot_dir_tree(&unrelated.work().join(".ord")),
        before,
        "failed import with missing base must not write any object, op, or receipt to .ord/"
    );
}

#[test]
fn refless_multi_tip_bundle_imports_without_branch() {
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::store::ObjectStore;

    let (alice, bob) = setup_pair_with_shared_base("bundle-multitip-refless");

    ok(alice.run_in_process(["branch", "create", "tip-a", "-r", "main"]));
    ok(alice.run_in_process(["switch", "tip-a"]));
    fs::write(alice.work().join("a.txt"), "branch a\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "commit a"]));
    let rev_a = extract_json_str(
        &stdout(&ok(alice.run_in_process(["show", "tip-a", "--json"]))),
        "revision",
    );

    ok(alice.run_in_process(["branch", "create", "tip-b", "-r", "main"]));
    ok(alice.run_in_process(["switch", "tip-b"]));
    fs::write(alice.work().join("b.txt"), "branch b\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "commit b"]));
    let rev_b = extract_json_str(
        &stdout(&ok(alice.run_in_process(["show", "tip-b", "--json"]))),
        "revision",
    );

    let bundle_path = alice.dir().join("multitip-norefs.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..tip-a | main..tip-b",
        "--no-refs",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    let manifest_path = alice.dir().join("alice-signers.txt");
    ok(alice.run_in_process([
        "key",
        "export-manifest",
        "--output",
        manifest_path.to_str().unwrap(),
    ]));
    ok(bob.run_in_process(["key", "import", "--yes", manifest_path.to_str().unwrap()]));

    let import_json = stdout(&ok(bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        import_json.contains("\"tip\":null")
            && import_json.contains("\"change_id\":null")
            && import_json.contains(&rev_a)
            && import_json.contains(&rev_b)
            && import_json.contains("\"revisions\":2"),
        "expected tip:null with both tips populated in JSON: {import_json}"
    );

    with_write_repo(&bob, |repo, _, _| {
        let id_a = ObjectId::parse(&rev_a).unwrap();
        let id_b = ObjectId::parse(&rev_b).unwrap();
        assert!(repo.store().contains(&id_a).unwrap(), "missing {rev_a}");
        assert!(repo.store().contains(&id_b).unwrap(), "missing {rev_b}");
    });
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn bundle_create_unexpected_object_kind_uses_lowercase_display_label() {
    use pqvcs_kernel::history::{Change, ChangeId};
    use pqvcs_kernel::store::ObjectStore;

    let alice = OrdHarness::new("bundle-create-bad-kind");
    ok(alice.run_in_process(["init", "--no-git"]));
    fs::write(alice.work().join("base.txt"), "base\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "base"]));

    // Synthesize a Change whose `tree` field points to the current `View` object
    // (an unexpected kind during revision closure traversal in `bundle create`).
    let bad_rev_str = with_write_repo(&alice, |repo, idx, device| {
        let view_id = idx.current_view().unwrap().clone();
        let view_bytes = repo.store().get(&view_id).unwrap();
        let view = pqvcs_kernel::history::View::decode(&view_bytes).unwrap();
        let bad_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree: view_id,
            description: b"bad tree pointing to view".to_vec(),
            time: 1_700_000_000_000,
        };
        let bad_change_id = repo.store().put(&bad_change.encode().unwrap()).unwrap();
        record(
            repo,
            idx,
            device,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&bad_change_id),
            None,
        )
        .unwrap();
        bad_change_id.render()
    });

    let bundle_path = alice.dir().join("bad-kind.ordb");
    let res = alice.run_in_process([
        "bundle",
        "create",
        &bad_rev_str,
        "-o",
        bundle_path.to_str().unwrap(),
    ]);
    assert!(!res.status.success(), "expected bundle create to fail");
    let err = stderr(&res);
    assert!(
        err.contains("unexpected object kind view reachable from revision closure")
            && !err.contains("View"),
        "expected lowercase 'view' label without Debug 'View', got: {err}"
    );
}
