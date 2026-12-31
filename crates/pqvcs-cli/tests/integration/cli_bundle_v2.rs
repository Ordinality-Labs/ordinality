//! End-to-end integration tests for `ordinality-bundle/v2` ref tables,
//! `ord bundle list-refs`, atomic multi-ref import, `--prefix`, `--no-refs`,
//! `--no-tags`, conflict refusal, revoked tag signers, and `v1` compatibility.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;

use pqvcs_cli_test_support::{git::git_ok, ok_output as ok, stdout, with_write_repo, OrdHarness};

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

fn setup_pair_with_shared_base(prefix: &str) -> (OrdHarness, OrdHarness) {
    let alice = OrdHarness::new(&format!("{prefix}-alice"));
    ok(alice.run_in_process(["init", "--no-git"]));
    fs::write(alice.work().join("base.txt"), "base content\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "base"]));

    let bob = OrdHarness::new(&format!("{prefix}-bob"));
    copy_dir_recursive(&alice.work(), &bob.work());
    (alice, bob)
}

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

fn trust_alice_on_bob(alice: &OrdHarness, bob: &OrdHarness) {
    let manifest_path = alice.dir().join("alice-signers.txt");
    ok(alice.run_in_process([
        "key",
        "export-manifest",
        "--output",
        manifest_path.to_str().unwrap(),
    ]));
    ok(bob.run_in_process(["key", "import", "--yes", manifest_path.to_str().unwrap()]));
}

fn create_stacked_branches_and_tags(alice: &OrdHarness) -> (String, String) {
    ok(alice.run_in_process(["branch", "create", "feat-a", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat-a"]));
    fs::write(alice.work().join("a.txt"), "feature a\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "feat-a work"]));
    ok(alice.run_in_process(["tag", "set", "lw-a", "-r", "feat-a"]));

    ok(alice.run_in_process(["branch", "create", "feat-b", "-r", "feat-a"]));
    ok(alice.run_in_process(["switch", "feat-b"]));
    fs::write(alice.work().join("b.txt"), "feature b\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "feat-b work"]));
    ok(alice.run_in_process([
        "tag",
        "set",
        "ann-b",
        "-m",
        "annotated tag b",
        "-r",
        "feat-b",
    ]));
    ok(alice.run_in_process([
        "tag",
        "set",
        "v1.0.0",
        "-s",
        "-m",
        "signed release 1.0.0",
        "-r",
        "feat-b",
    ]));

    let rev_a = extract_json_str(
        &stdout(&ok(alice.run_in_process(["show", "feat-a", "--json"]))),
        "revision",
    );
    let rev_b = extract_json_str(
        &stdout(&ok(alice.run_in_process(["show", "feat-b", "--json"]))),
        "revision",
    );
    (rev_a, rev_b)
}

#[test]
fn v2_stacked_branches_and_tags_list_refs_and_atomic_multi_ref_import() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v2-stack");
    let (rev_a, rev_b) = create_stacked_branches_and_tags(&alice);

    let bundle_path = alice.dir().join("release.ordb");
    let create_json = stdout(&ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "-o",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        create_json.contains("\"version\":\"ordinality-bundle/v2\"")
            && create_json.contains("\"branches\":2")
            && create_json.contains("\"tags\":3"),
        "{create_json}"
    );

    // Offline `list-refs` and `verify` outside any repository (human and JSON).
    let outside = OrdHarness::new("bundle-v2-outside");
    let list_json = stdout(&ok(outside.run_in_process([
        "bundle",
        "list-refs",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        list_json.contains("\"command\":\"bundle list-refs\"")
            && list_json.contains("\"version\":\"ordinality-bundle/v2\"")
            && list_json.contains("\"name\":\"feat-a\"")
            && list_json.contains("\"name\":\"feat-b\"")
            && list_json.contains("\"name\":\"lw-a\"")
            && list_json.contains("\"kind\":\"lightweight\"")
            && list_json.contains("\"name\":\"ann-b\"")
            && list_json.contains("\"kind\":\"annotated\"")
            && list_json.contains("\"name\":\"v1.0.0\"")
            && list_json.contains("\"kind\":\"signed\""),
        "{list_json}"
    );
    let list_human = stdout(&ok(outside.run_in_process([
        "bundle",
        "list-refs",
        bundle_path.to_str().unwrap(),
    ])));
    assert!(
        list_human.contains("feat-a")
            && list_human.contains("feat-b")
            && list_human.contains("lw-a")
            && list_human.contains("ann-b")
            && list_human.contains("v1.0.0")
            && list_human.contains("signed"),
        "{list_human}"
    );

    let verify_json = stdout(&ok(outside.run_in_process([
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        verify_json.contains("\"version\":\"ordinality-bundle/v2\"")
            && verify_json.contains("\"name\":\"feat-a\"")
            && verify_json.contains("\"name\":\"v1.0.0\"")
            && verify_json.contains("\"role\":\"tag\""),
        "{verify_json}"
    );

    // Trust Alice on Bob and import all branches and tags in ONE atomic command.
    trust_alice_on_bob(&alice, &bob);
    let ops_before = stdout(&ok(bob.run_in_process(["op", "log", "--json"])));
    let op_count_before = ops_before.matches("\"op_id\":").count();

    let import_json = stdout(&ok(bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        import_json.contains("\"version\":\"ordinality-bundle/v2\"")
            && import_json.contains("\"name\":\"feat-a\"")
            && import_json.contains("\"name\":\"feat-b\"")
            && import_json.contains("\"name\":\"lw-a\"")
            && import_json.contains("\"name\":\"ann-b\"")
            && import_json.contains("\"name\":\"v1.0.0\""),
        "{import_json}"
    );

    // Exactly ONE new local operation was recorded in Bob's oplog.
    let ops_after = stdout(&ok(bob.run_in_process(["op", "log", "--json"])));
    assert_eq!(
        ops_after.matches("\"op_id\":").count(),
        op_count_before + 1,
        "multi-ref import must record a single atomic View operation"
    );

    // Both branches match Alice's Revision IDs.
    assert_eq!(
        extract_json_str(
            &stdout(&ok(bob.run_in_process(["show", "feat-a", "--json"]))),
            "revision"
        ),
        rev_a
    );
    assert_eq!(
        extract_json_str(
            &stdout(&ok(bob.run_in_process(["show", "feat-b", "--json"]))),
            "revision"
        ),
        rev_b
    );

    // All three tags exist on Bob, and `ord tag verify v1.0.0` succeeds.
    let tags_json = stdout(&ok(bob.run_in_process(["tag", "list", "--json"])));
    assert!(
        tags_json.contains("\"name\":\"lw-a\"")
            && tags_json.contains("\"name\":\"ann-b\"")
            && tags_json.contains("\"name\":\"v1.0.0\""),
        "{tags_json}"
    );
    ok(bob.run_in_process(["tag", "verify", "v1.0.0"]));
    ok(bob.run_in_process(["verify"]));

    // Receipt records all imported branches and tags.
    let bundles_dir = bob.work().join(".ord").join("bundles");
    let receipts: Vec<_> = fs::read_dir(&bundles_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(receipts.len(), 1);
    let receipt_text = fs::read_to_string(&receipts[0]).unwrap();
    assert!(
        receipt_text.contains("\"bundle_version\":\"ordinality-bundle/v2\"")
            && receipt_text.contains("\"name\":\"feat-a\"")
            && receipt_text.contains("\"name\":\"feat-b\"")
            && receipt_text.contains("\"name\":\"v1.0.0\""),
        "{receipt_text}"
    );
}

#[test]
fn v2_import_with_prefix_namespaces_branches_and_preserves_local_branches() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v2-prefix");
    let (rev_a, rev_b) = create_stacked_branches_and_tags(&alice);

    let bundle_path = alice.dir().join("release.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    // Bob has a local divergent `feat-a` branch that must remain untouched.
    ok(bob.run_in_process(["branch", "create", "feat-a", "-r", "main"]));
    ok(bob.run_in_process(["switch", "feat-a"]));
    fs::write(bob.work().join("bob_local.txt"), "bob local\n").unwrap();
    ok(bob.run_in_process(["save", "-m", "bob local feat-a"]));
    let bob_local_rev = extract_json_str(
        &stdout(&ok(bob.run_in_process(["show", "feat-a", "--json"]))),
        "revision",
    );

    trust_alice_on_bob(&alice, &bob);
    ok(bob.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--prefix",
        "incoming/",
    ]));

    assert_eq!(
        extract_json_str(
            &stdout(&ok(bob.run_in_process(["show", "feat-a", "--json"]))),
            "revision"
        ),
        bob_local_rev,
        "local feat-a must remain untouched when using --prefix"
    );
    assert_eq!(
        extract_json_str(
            &stdout(&ok(bob.run_in_process([
                "show",
                "incoming/feat-a",
                "--json"
            ]))),
            "revision"
        ),
        rev_a
    );
    assert_eq!(
        extract_json_str(
            &stdout(&ok(bob.run_in_process([
                "show",
                "incoming/feat-b",
                "--json"
            ]))),
            "revision"
        ),
        rev_b
    );
    let tags_json = stdout(&ok(bob.run_in_process(["tag", "list", "--json"])));
    assert!(tags_json.contains("\"name\":\"v1.0.0\""), "{tags_json}");
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn v2_no_refs_and_no_tags_flags_control_packaging_and_import() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v2-flags");
    let _ = create_stacked_branches_and_tags(&alice);
    trust_alice_on_bob(&alice, &bob);

    // 1. `create --no-tags` packages branches only.
    let no_tags_path = alice.dir().join("notags.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "--no-tags",
        "-o",
        no_tags_path.to_str().unwrap(),
    ]));
    let list_no_tags = stdout(&ok(bob.run_in_process([
        "bundle",
        "list-refs",
        no_tags_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        list_no_tags.contains("\"name\":\"feat-a\"") && list_no_tags.contains("\"tags\":[]"),
        "{list_no_tags}"
    );

    // 2. `create --no-refs` packages neither branches nor tags.
    let no_refs_path = alice.dir().join("norefs.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "--no-refs",
        "-o",
        no_refs_path.to_str().unwrap(),
    ]));
    let list_no_refs = stdout(&ok(bob.run_in_process([
        "bundle",
        "list-refs",
        no_refs_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        list_no_refs.contains("\"branches\":[]") && list_no_refs.contains("\"tags\":[]"),
        "{list_no_refs}"
    );

    // 3. `import --no-tags` on a full bundle imports branches while skipping tags.
    let full_path = alice.dir().join("full.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "-o",
        full_path.to_str().unwrap(),
    ]));
    ok(bob.run_in_process(["bundle", "import", full_path.to_str().unwrap(), "--no-tags"]));
    let tags_json = stdout(&ok(bob.run_in_process(["tag", "list", "--json"])));
    assert!(!tags_json.contains("\"name\":\"v1.0.0\""), "{tags_json}");
    ok(bob.run_in_process(["show", "feat-b"]));
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn v2_import_refuses_non_ff_hierarchy_and_tag_overwrite_conflicts_before_writing() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v2-conflicts");
    let _ = create_stacked_branches_and_tags(&alice);
    let bundle_path = alice.dir().join("release.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));
    trust_alice_on_bob(&alice, &bob);

    // 1. Branch hierarchy conflict (`feat-a/sub` collides with `feat-a`).
    ok(bob.run_in_process(["branch", "create", "feat-a/sub", "-r", "main"]));
    let before = snapshot_dir_tree(&bob.work().join(".ord"));
    let res = bob.run_in_process(["bundle", "import", bundle_path.to_str().unwrap()]);
    assert!(!res.status.success(), "hierarchy conflict must fail");
    assert_eq!(snapshot_dir_tree(&bob.work().join(".ord")), before);
    ok(bob.run_in_process(["branch", "delete", "feat-a/sub"]));

    // 2. Non-fast-forward branch conflict (`feat-a` diverged on Bob).
    ok(bob.run_in_process(["branch", "create", "feat-a", "-r", "main"]));
    ok(bob.run_in_process(["switch", "feat-a"]));
    fs::write(bob.work().join("diverge.txt"), "divergent\n").unwrap();
    ok(bob.run_in_process(["save", "-m", "divergent"]));
    let before = snapshot_dir_tree(&bob.work().join(".ord"));
    let res = bob.run_in_process(["bundle", "import", bundle_path.to_str().unwrap()]);
    assert!(
        !res.status.success(),
        "non-ff branch update must fail without --force"
    );
    assert_eq!(snapshot_dir_tree(&bob.work().join(".ord")), before);

    // 3. Existing tag overwrite conflict (`v1.0.0` points to `main` on Bob).
    ok(bob.run_in_process(["switch", "main"]));
    ok(bob.run_in_process(["branch", "delete", "feat-a"]));
    ok(bob.run_in_process(["tag", "set", "v1.0.0", "-r", "main"]));
    let before = snapshot_dir_tree(&bob.work().join(".ord"));
    let res = bob.run_in_process(["bundle", "import", bundle_path.to_str().unwrap()]);
    assert!(
        !res.status.success(),
        "existing tag overwrite must fail without --force"
    );
    assert_eq!(snapshot_dir_tree(&bob.work().join(".ord")), before);

    // 4. With `--force`, existing tag overwrite succeeds atomically.
    ok(bob.run_in_process(["bundle", "import", bundle_path.to_str().unwrap(), "--force"]));
    ok(bob.run_in_process(["tag", "verify", "v1.0.0"]));
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn revoked_tag_signer_is_refused_even_when_exporter_is_trusted() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-revoked-tag-signer");

    let key_a_pub = ok(alice.run_in_process(["key", "export"])).stdout;
    let key_a_id = hex::encode(
        PublicKeyFile::decode(&key_a_pub)
            .unwrap()
            .key
            .key_id()
            .as_bytes(),
    );
    ok(alice.run_in_process(["branch", "create", "feat", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat"]));
    fs::write(alice.work().join("rel.txt"), "release\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "release commit"]));
    ok(alice.run_in_process([
        "tag",
        "set",
        "v1.0.0",
        "-s",
        "-m",
        "signed by key A",
        "-r",
        "feat",
    ]));

    // Rotate Alice's device key to key B and export the bundle signed by key B.
    ok(alice.run_in_process(["key", "rotate"]));
    let bundle_path = alice.dir().join("rotated.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    // Bob trusts Alice's keys (including exporter key B) and revokes key A.
    trust_alice_on_bob(&alice, &bob);
    ok(bob.run_in_process([
        "key",
        "revoke",
        &key_a_id,
        "--reason",
        "tag key compromised",
    ]));

    assert!(!bob
        .run_in_process(["bundle", "verify", bundle_path.to_str().unwrap()])
        .status
        .success());
    assert!(!bob
        .run_in_process(["bundle", "list-refs", bundle_path.to_str().unwrap()])
        .status
        .success());
    let before = snapshot_dir_tree(&bob.work().join(".ord"));
    assert!(!bob
        .run_in_process([
            "bundle",
            "import",
            bundle_path.to_str().unwrap(),
            "--allow-untrusted",
        ])
        .status
        .success());
    assert_eq!(snapshot_dir_tree(&bob.work().join(".ord")), before);
}

#[test]
fn legacy_v1_bundle_verifies_lists_zero_refs_and_imports_with_branch() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v1-compat");
    ok(alice.run_in_process(["branch", "create", "feat", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat"]));
    fs::write(alice.work().join("legacy.txt"), "legacy v1\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "legacy commit"]));

    let v2_path = alice.dir().join("tmp-v2.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat",
        "--no-refs",
        "-o",
        v2_path.to_str().unwrap(),
    ]));
    let v2_bytes = fs::read(&v2_path).unwrap();
    assert!(v2_bytes.starts_with(b"ordinality-bundle/v2\0"));
    let rest = &v2_bytes[b"ordinality-bundle/v2\0".len()..];
    let payload_len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
    let v2_payload = &rest[4..4 + payload_len];
    assert_eq!(&v2_payload[v2_payload.len() - 12..], &[0u8; 12]);
    let v1_payload = &v2_payload[..v2_payload.len() - 12];

    let mut v1_container = Vec::new();
    with_write_repo(&alice, |repo, _idx, device| {
        let alg = repo.config().hash;
        let digest = ArtifactDigest::new(alg, &alg.digest(v1_payload)).unwrap();
        let claims = Claims::new(1_700_000_000_000)
            .with_name(b"ordinality-bundle/v1")
            .with_source_repository(hex::encode(repo.config().repository).into_bytes());
        let sig_bytes = SignatureFile::sign(device.key(), digest, v1_payload.len() as u64, claims)
            .unwrap()
            .encode()
            .unwrap();
        v1_container.extend_from_slice(b"ordinality-bundle/v1\0");
        v1_container.extend_from_slice(&(v1_payload.len() as u32).to_be_bytes());
        v1_container.extend_from_slice(v1_payload);
        v1_container.extend_from_slice(&(sig_bytes.len() as u32).to_be_bytes());
        v1_container.extend_from_slice(&sig_bytes);
    });
    let v1_path = alice.dir().join("legacy-v1.ordb");
    fs::write(&v1_path, &v1_container).unwrap();

    trust_alice_on_bob(&alice, &bob);

    let verify_json = stdout(&ok(bob.run_in_process([
        "bundle",
        "verify",
        v1_path.to_str().unwrap(),
        "--trusted-only",
        "--json",
    ])));
    assert!(
        verify_json.contains("\"version\":\"ordinality-bundle/v1\"")
            && verify_json.contains("\"branches\":[]")
            && verify_json.contains("\"tags\":[]"),
        "{verify_json}"
    );

    let list_json = stdout(&ok(bob.run_in_process([
        "bundle",
        "list-refs",
        v1_path.to_str().unwrap(),
        "--json",
    ])));
    assert!(
        list_json.contains("\"version\":\"ordinality-bundle/v1\"")
            && list_json.contains("\"branches\":[]")
            && list_json.contains("\"tags\":[]"),
        "{list_json}"
    );

    ok(bob.run_in_process([
        "bundle",
        "import",
        v1_path.to_str().unwrap(),
        "--branch",
        "legacy-feat",
    ]));
    ok(bob.run_in_process(["switch", "legacy-feat"]));
    assert_eq!(
        fs::read_to_string(bob.work().join("legacy.txt")).unwrap(),
        "legacy v1\n"
    );
    ok(bob.run_in_process(["verify"]));
}

#[test]
fn v2_import_in_colocated_git_repo_syncs_branches_and_tags_immediately() {
    let alice = OrdHarness::new("bundle-v2-colocated-alice");
    ok(alice.run_in_process(["init"]));
    fs::write(alice.work().join("base.txt"), "base content\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "base"]));

    let bob = OrdHarness::new("bundle-v2-colocated-bob");
    copy_dir_recursive(&alice.work(), &bob.work());

    ok(alice.run_in_process(["branch", "create", "feat-a", "-r", "main"]));
    ok(alice.run_in_process(["switch", "feat-a"]));
    fs::write(alice.work().join("a.txt"), "feature a\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "feat-a work"]));
    ok(alice.run_in_process(["tag", "set", "lw-a", "-r", "feat-a"]));

    ok(alice.run_in_process(["branch", "create", "feat-b", "-r", "feat-a"]));
    ok(alice.run_in_process(["switch", "feat-b"]));
    fs::write(alice.work().join("b.txt"), "feature b\n").unwrap();
    ok(alice.run_in_process(["save", "-m", "feat-b work"]));
    ok(alice.run_in_process([
        "tag",
        "set",
        "ann-b",
        "-m",
        "annotated tag b",
        "-r",
        "feat-b",
    ]));

    let bundle_path = alice.dir().join("colocated.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    trust_alice_on_bob(&alice, &bob);
    ok(bob.run_in_process(["bundle", "import", bundle_path.to_str().unwrap()]));

    // Immediately after `ord bundle import` (without running `ord git sync`),
    // colocated Git branches and tags must be exported to `.git/refs/heads/*` and `.git/refs/tags/*`.
    let heads_refs = String::from_utf8(git_ok(
        &bob,
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
    ))
    .unwrap();
    assert!(
        heads_refs.lines().any(|l| l == "refs/heads/feat-a")
            && heads_refs.lines().any(|l| l == "refs/heads/feat-b"),
        "expected feat-a and feat-b in colocated Git refs/heads: {heads_refs}"
    );

    let tags_refs = String::from_utf8(git_ok(
        &bob,
        &["for-each-ref", "--format=%(refname)", "refs/tags"],
    ))
    .unwrap();
    assert!(
        tags_refs.lines().any(|l| l == "refs/tags/lw-a")
            && tags_refs.lines().any(|l| l == "refs/tags/ann-b"),
        "expected lw-a and ann-b in colocated Git refs/tags: {tags_refs}"
    );

    // Git branch and tag targets match between feat-a/lw-a and feat-b/ann-b.
    let git_feat_a = git_ok(&bob, &["rev-parse", "refs/heads/feat-a^{commit}"]);
    let git_lw_a = git_ok(&bob, &["rev-parse", "refs/tags/lw-a^{commit}"]);
    assert_eq!(git_feat_a, git_lw_a);

    let git_feat_b = git_ok(&bob, &["rev-parse", "refs/heads/feat-b^{commit}"]);
    let git_ann_b = git_ok(&bob, &["rev-parse", "refs/tags/ann-b^{commit}"]);
    assert_eq!(git_feat_b, git_ann_b);

    ok(bob.run_in_process(["verify"]));
}

#[test]
fn v2_import_with_branch_imports_tags_by_default_and_skips_with_no_tags() {
    let (alice, bob_default) = setup_pair_with_shared_base("bundle-v2-branch-tags");
    let bob_no_tags = OrdHarness::new("bundle-v2-branch-notags-bob");
    copy_dir_recursive(&bob_default.work(), &bob_no_tags.work());

    let (_rev_a, rev_b) = create_stacked_branches_and_tags(&alice);
    let bundle_path = alice.dir().join("release.ordb");
    ok(alice.run_in_process([
        "bundle",
        "create",
        "main..feat-b",
        "-o",
        bundle_path.to_str().unwrap(),
    ]));

    // 1. Default `--branch incoming` imports packaged tags as well.
    trust_alice_on_bob(&alice, &bob_default);
    let import_json = stdout(&ok(bob_default.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "incoming",
        "--json",
    ])));
    assert!(
        import_json.contains("\"branch\":\"incoming\"")
            && import_json.contains("\"name\":\"lw-a\"")
            && import_json.contains("\"name\":\"ann-b\"")
            && import_json.contains("\"name\":\"v1.0.0\""),
        "expected --branch import to include packaged tags by default: {import_json}"
    );
    assert_eq!(
        extract_json_str(
            &stdout(&ok(
                bob_default.run_in_process(["show", "incoming", "--json"])
            )),
            "revision"
        ),
        rev_b
    );
    let tags_default = stdout(&ok(bob_default.run_in_process(["tag", "list", "--json"])));
    assert!(
        tags_default.contains("\"name\":\"lw-a\"")
            && tags_default.contains("\"name\":\"ann-b\"")
            && tags_default.contains("\"name\":\"v1.0.0\""),
        "{tags_default}"
    );
    ok(bob_default.run_in_process(["tag", "verify", "v1.0.0"]));
    ok(bob_default.run_in_process(["verify"]));

    // 2. `--branch incoming --no-tags` skips packaged tags.
    trust_alice_on_bob(&alice, &bob_no_tags);
    let import_no_tags_json = stdout(&ok(bob_no_tags.run_in_process([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--branch",
        "incoming",
        "--no-tags",
        "--json",
    ])));
    assert!(
        import_no_tags_json.contains("\"branch\":\"incoming\"")
            && import_no_tags_json.contains("\"tags\":[]"),
        "expected --branch --no-tags to skip tags: {import_no_tags_json}"
    );
    let tags_skipped = stdout(&ok(bob_no_tags.run_in_process(["tag", "list", "--json"])));
    assert!(
        !tags_skipped.contains("\"name\":\"lw-a\"")
            && !tags_skipped.contains("\"name\":\"ann-b\"")
            && !tags_skipped.contains("\"name\":\"v1.0.0\""),
        "{tags_skipped}"
    );
    ok(bob_no_tags.run_in_process(["verify"]));
}

#[test]
fn v2_multi_object_bundle_round_trip_with_shared_blobs_and_nested_dirs() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v2-multi-obj");
    ok(alice.run_in_process(["branch", "create", "multi", "-r", "main"]));
    ok(alice.run_in_process(["switch", "multi"]));
    for commit in 0..3 {
        let dir = alice.work().join(format!("dir-{commit}/sub"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("shared.txt"), "identical blob content\n").unwrap();
        fs::write(dir.join("unique.txt"), format!("unique-{commit}\n")).unwrap();
        ok(alice.run_in_process(["save", "-m", &format!("commit {commit}")]));
    }
    let bp = alice.dir().join("multi.ordb");
    let bp = bp.to_str().unwrap();
    ok(alice.run_in_process(["bundle", "create", "main..multi", "-o", bp]));
    trust_alice_on_bob(&alice, &bob);
    ok(bob.run_in_process(["bundle", "import", bp]));
    ok(bob.run_in_process(["switch", "multi"]));
    let shared = fs::read_to_string(bob.work().join("dir-2/sub/shared.txt")).unwrap();
    let unique = fs::read_to_string(bob.work().join("dir-2/sub/unique.txt")).unwrap();
    assert_eq!(
        (shared.as_str(), unique.as_str()),
        ("identical blob content\n", "unique-2\n")
    );
    ok(bob.run_in_process(["verify"]));
}
