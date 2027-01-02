use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_wire_proofs::change_proof::{PccRefusal, ProofVersion, RefusalCode};

use super::{
    object_ids, proof_output, read_repo_config, resolve_objects_from_roots,
    resolve_objects_from_roots_with_budget, ObjectRootBudget, MAX_OBJECT_ROOT_FILES,
    MAX_REPO_CONFIG_BYTES,
};
use crate::error::CliError;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = crate::test_tmp::temp_root()
            .join(format!("pqvcs-proof-verify-{}-{name}", std::process::id()));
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

fn write_object(dir: &Path, body: &[u8]) -> [u8; 48] {
    let id = pqvcs_wire_proofs::change_proof::sha384(body);
    fs::write(dir.join(hex::encode(id)), body).unwrap();
    id
}

#[test]
fn proof_verify_output_shape_is_stable() {
    let refusal = PccRefusal::new(RefusalCode::PccSchemaUnsupported, "header.schema");
    let output = proof_output::format_verify_refusal_styled(
        &refusal,
        None,
        None,
        None,
        ProofVersion::V1,
        true,
        crate::term::Style::plain(),
    );
    assert!(output.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(output.contains("\"ok\":false"));
    assert!(output.contains("\"kind\":\"proof_refused\""));
    assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
    assert!(output.contains("\"cause\":null"));
    assert!(output.ends_with('\n'));
}

#[test]
fn resolve_objects_probes_all_five_canonical_layouts() {
    let dir = TempDir::new("canonical-layouts");
    let bodies: [&[u8]; 5] = [
        b"flat",
        b"shard1",
        b"shard2",
        b"sha384-rest",
        b"prefix-rest",
    ];
    let mut required = BTreeSet::new();
    let mut ids = Vec::new();
    for (idx, body) in bodies.iter().enumerate() {
        let id = pqvcs_wire_proofs::change_proof::sha384(body);
        let hex_id = hex::encode(id);
        let prefix_1 = &hex_id[..2];
        let prefix_2 = &hex_id[2..4];
        let rest_94 = &hex_id[2..];
        let path = match idx {
            0 => dir.0.join(&hex_id),
            1 => dir.0.join(prefix_1).join(&hex_id),
            2 => dir.0.join(prefix_1).join(prefix_2).join(&hex_id),
            3 => dir.0.join("sha384").join(prefix_1).join(rest_94),
            _ => dir.0.join(prefix_1).join(rest_94),
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        required.insert(id);
        ids.push((id, *body));
    }

    let found = resolve_objects_from_roots(std::slice::from_ref(&dir.0), &required).unwrap();
    for (id, body) in ids {
        assert_eq!(found.get(id.as_slice()).map(Vec::as_slice), Some(body));
    }
}

#[test]
fn object_ids_from_roots_rejects_when_file_count_budget_exceeded() {
    let dir = TempDir::new("file-count");
    let id1 = write_object(&dir.0, b"alpha");
    let id2 = write_object(&dir.0, b"beta");
    let id3 = write_object(&dir.0, b"gamma");
    let required = BTreeSet::from([id1, id2, id3]);
    let err = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&dir.0),
        &required,
        ObjectRootBudget {
            max_file_bytes: 1024,
            max_files: 2,
            max_total_bytes: 1024,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("file count exceeds budget"),
        "unexpected error: {err}"
    );
}

#[test]
fn object_ids_from_roots_rejects_when_total_byte_budget_exceeded() {
    let dir = TempDir::new("total-bytes");
    let id1 = write_object(&dir.0, &[1u8; 20]);
    let id2 = write_object(&dir.0, &[2u8; 20]);
    let required = BTreeSet::from([id1, id2]);
    let err = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&dir.0),
        &required,
        ObjectRootBudget {
            max_file_bytes: 32,
            max_files: 10,
            max_total_bytes: 32,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("total bytes exceed budget"),
        "unexpected error: {err}"
    );
}

#[test]
fn resolve_objects_ignores_unrelated_files_and_does_not_open_them() {
    let dir = TempDir::new("unrelated-ignored");
    let id1 = write_object(&dir.0, b"one");
    let id2 = write_object(&dir.0, b"two");
    let required = BTreeSet::from([id1, id2]);
    fs::write(dir.0.join("notes.txt"), b"x").unwrap();
    // Oversized unrelated file that would fail max_file_bytes if opened.
    let unrelated_oversized = pqvcs_wire_proofs::change_proof::sha384(b"unrelated-oversized");
    fs::write(dir.0.join(hex::encode(unrelated_oversized)), vec![b'z'; 64]).unwrap();
    #[cfg(unix)]
    {
        // Unrelated FIFO whose name is a valid 96-hex object ID would fail or block if opened.
        let unrelated_fifo_id = pqvcs_wire_proofs::change_proof::sha384(b"unrelated-fifo");
        crate::mkfifo_for_test(&dir.0.join(hex::encode(unrelated_fifo_id)), "0600");
    }

    let found = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&dir.0),
        &required,
        ObjectRootBudget {
            max_file_bytes: 16,
            max_files: 2,
            max_total_bytes: 6,
        },
    )
    .unwrap();
    assert_eq!(
        object_ids(&found),
        BTreeSet::from([id1.to_vec(), id2.to_vec()])
    );

    // When a required object is absent, unrelated files must neither count against
    // max_files nor trigger a recursive walk.
    let missing_id = pqvcs_wire_proofs::change_proof::sha384(b"missing");
    let missing_found = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&dir.0),
        &BTreeSet::from([missing_id]),
        ObjectRootBudget {
            max_file_bytes: 16,
            max_files: 2,
            max_total_bytes: 64,
        },
    )
    .unwrap();
    assert!(missing_found.is_empty());
}

#[test]
fn resolve_objects_succeeds_and_reports_missing_above_4096_unrelated_files() {
    let dir = TempDir::new("over-4096-unrelated");
    let target = write_object(&dir.0, b"required-proof-object");
    let unrelated_count = MAX_OBJECT_ROOT_FILES.saturating_add(32);
    for idx in 0..unrelated_count {
        let name = format!("unrelated-{idx:05}");
        fs::write(dir.0.join(name), b"u").unwrap();
    }

    let found = resolve_objects_from_roots(std::slice::from_ref(&dir.0), &BTreeSet::from([target]))
        .unwrap();
    assert_eq!(
        found.get(target.as_slice()).map(Vec::as_slice),
        Some(b"required-proof-object".as_slice())
    );

    let missing_id = pqvcs_wire_proofs::change_proof::sha384(b"absent-object");
    let missing =
        resolve_objects_from_roots(std::slice::from_ref(&dir.0), &BTreeSet::from([missing_id]))
            .unwrap();
    assert!(missing.is_empty());
}

#[test]
fn read_repo_config_returns_none_when_missing_and_rejects_oversized() {
    let dir = TempDir::new("repo-config");
    assert!(read_repo_config(&dir.0).unwrap().is_none());

    let ord_dir = dir.0.join(".ord");
    fs::create_dir_all(&ord_dir).unwrap();
    fs::write(
        ord_dir.join("config"),
        vec![b'a'; (MAX_REPO_CONFIG_BYTES + 1) as usize],
    )
    .unwrap();
    assert!(matches!(
        read_repo_config(&dir.0),
        Err(CliError::Config { ref key, ref value }) if key == "config" && value == "too large"
    ));
}

#[cfg(unix)]
#[test]
fn auxiliary_loaders_reject_fifos_and_symlinks_without_blocking() {
    use std::os::unix::fs::symlink;

    use super::{load_witness_trust_anchors, read_object_root_file};

    let dir = TempDir::new("unix-nonregular");
    let regular = dir.0.join("regular");
    fs::write(&regular, b"data").unwrap();

    let fifo = dir.0.join("input.fifo");
    crate::mkfifo_for_test(&fifo, "0600");
    let link = dir.0.join("input.link");
    symlink(&regular, &link).unwrap();

    // Witness trust anchors reject FIFO and symlink without blocking.
    assert!(matches!(
        load_witness_trust_anchors(&fifo),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
    ));
    assert!(matches!(
        load_witness_trust_anchors(&link),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
    ));

    // Object root reader rejects FIFO and symlink without blocking.
    assert!(matches!(
        read_object_root_file(&fifo, 1024, 0, 1024),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
    ));
    assert!(matches!(
        read_object_root_file(&link, 1024, 0, 1024),
        Err(CliError::Io { .. })
    ));

    // `.ord/config` rejects FIFO and symlink without blocking.
    let repo = dir.0.join("repo");
    let ord_dir = repo.join(".ord");
    fs::create_dir_all(&ord_dir).unwrap();
    let cfg = ord_dir.join("config");
    crate::mkfifo_for_test(&cfg, "0600");
    assert!(matches!(
        read_repo_config(&repo),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
    ));
    fs::remove_file(&cfg).unwrap();

    symlink(&regular, &cfg).unwrap();
    assert!(matches!(
        read_repo_config(&repo),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
    ));
}

#[test]
fn proof_verify_decodes_envelope_and_capsule_once_without_redundant_parses() {
    use pqvcs_cli_git::git::binary::test_support::EnvGuard;
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_keystore::KeyStore;
    use pqvcs_wire_proofs::change_proof::{
        change_proof_bundle_read_count, change_proof_envelope_decode_count,
        projected_envelope_digest_count,
    };
    use pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count;

    use crate::commands::proof_create::{self, ProofCreateArgs};
    use crate::commands::proof_verify::{self, ProofVerifyArgs};
    use crate::commands::RunContext;
    use crate::ops::record;
    use crate::repo::Repo;

    let mut env = EnvGuard::new();
    let dir = TempDir::new("decode-counts");
    let keys_dir = dir.0.join("keys");
    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    env.set("ORD_KEY_DIR", keys_dir.as_os_str());

    {
        let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let mut idx = crate::commands::open_index_write(&repo).unwrap();
        let key_store = KeyStore::file(keys_dir);
        let device = crate::keys::device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let empty = Tree::empty().encode().unwrap();
        let tree = repo.store().put(&empty).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree,
            description: Vec::new(),
            time: 0,
        };
        let rev = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), Vec::new()).unwrap();
        record(&repo, &mut idx, &device, op_type::INIT, &view, &[rev], None).unwrap();
    }

    let ctx = RunContext::resolve_from(&repo_root, &[], None).unwrap();
    fs::write(repo_root.join("hello.txt"), b"single decode proof\n").unwrap();
    let bundle_path = dir.0.join("proof.ocp");
    proof_create::create(
        &ProofCreateArgs {
            message: Some("decode count check".to_owned()),
            revision: None,
            run: None,
            warrant: None,
            output: Some(bundle_path.clone()),
        },
        &ctx,
    )
    .unwrap();

    let bundle_reads_before = change_proof_bundle_read_count();
    let env_decodes_before = change_proof_envelope_decode_count();
    let offline_cap_before = offline_capsule_read_count();
    let cap_decodes_before = pqvcs_wire::capsule::capsule_decode_count();
    let proj_before = projected_envelope_digest_count();

    proof_verify::verify(
        &ProofVerifyArgs {
            path: bundle_path,
            repo: Some(repo_root),
            no_auto_repo: false,
            trust_anchors: Vec::new(),
            object_roots: Vec::new(),
            witness_trust_anchors: None,
            evaluation_time: None,
            format: crate::commands::proof_show::ProofFormat::Text,
        },
        &ctx,
    )
    .unwrap();

    assert_eq!(change_proof_bundle_read_count() - bundle_reads_before, 1);
    assert_eq!(
        change_proof_envelope_decode_count() - env_decodes_before,
        1,
        "ord proof verify must decode the outer .ocp envelope once"
    );
    assert_eq!(
        offline_capsule_read_count() - offline_cap_before,
        1,
        "ord proof verify must scan the embedded capsule once via read_change_proof_bundle"
    );
    assert_eq!(
        pqvcs_wire::capsule::capsule_decode_count() - cap_decodes_before,
        1,
        "ord proof verify must decode the embedded capsule once inside evaluator"
    );
    assert_eq!(projected_envelope_digest_count() - proj_before, 1);
}

fn pack_all_loose_objects(store: &pqvcs_kernel_store::FsStore) {
    let loose_ids: Vec<_> = store
        .list_loose_objects()
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(
        !loose_ids.is_empty(),
        "expected loose objects before packing"
    );
    store.pack_objects(&loose_ids).unwrap();
    store.remove_loose_objects(&loose_ids).unwrap();
    assert!(
        store.list_loose_objects().unwrap().is_empty(),
        "expected all loose objects to be removed after packing"
    );
}

#[test]
fn resolve_objects_reads_packed_objects_and_enforces_budgets() {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel_store::FsStore;

    let dir = TempDir::new("packed-budget");
    let store_root = dir.0.join("store");
    let store = FsStore::new(&store_root, HashAlgorithm::Sha384);
    let body_a = Blob {
        content: b"packed-alpha-0123456789".to_vec(),
    }
    .encode()
    .unwrap();
    let body_b = Blob {
        content: b"packed-beta--0123456789".to_vec(),
    }
    .encode()
    .unwrap();
    let body_c = Blob {
        content: b"packed-gamma-0123456789".to_vec(),
    }
    .encode()
    .unwrap();
    let id_a: [u8; 48] = store.put(&body_a).unwrap().digest().try_into().unwrap();
    let id_b: [u8; 48] = store.put(&body_b).unwrap().digest().try_into().unwrap();
    let id_c: [u8; 48] = store.put(&body_c).unwrap().digest().try_into().unwrap();
    pack_all_loose_objects(&store);

    let objects_root = store_root.join("objects");
    let required = BTreeSet::from([id_a, id_b, id_c]);
    let resolved =
        resolve_objects_from_roots(std::slice::from_ref(&objects_root), &required).unwrap();
    assert_eq!(
        resolved.get(id_a.as_slice()).map(Vec::as_slice),
        Some(body_a.as_slice())
    );
    assert_eq!(
        resolved.get(id_b.as_slice()).map(Vec::as_slice),
        Some(body_b.as_slice())
    );
    assert_eq!(
        resolved.get(id_c.as_slice()).map(Vec::as_slice),
        Some(body_c.as_slice())
    );

    // Reject packed object exceeding per-file byte limit before buffering.
    let err = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&objects_root),
        &BTreeSet::from([id_a]),
        ObjectRootBudget {
            max_file_bytes: (body_a.len() - 1) as u64,
            max_files: 10,
            max_total_bytes: 1024,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("per-file limit"),
        "unexpected error: {err}"
    );

    // Reject packed objects exceeding total byte budget.
    let err = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&objects_root),
        &BTreeSet::from([id_a, id_b]),
        ObjectRootBudget {
            max_file_bytes: 1024,
            max_files: 10,
            max_total_bytes: (body_a.len() + body_b.len() - 1) as u64,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("total bytes exceed budget"),
        "unexpected error: {err}"
    );

    // Reject packed objects exceeding file count budget.
    let err = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&objects_root),
        &required,
        ObjectRootBudget {
            max_file_bytes: 1024,
            max_files: 2,
            max_total_bytes: 1024,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("file count exceeds budget"),
        "unexpected error: {err}"
    );

    // Missing `packs/` and empty `packs/` directories skip cleanly without creating files.
    let missing_packs_root = dir.0.join("no-packs");
    fs::create_dir_all(&missing_packs_root).unwrap();
    let empty_packs_root = dir.0.join("empty-packs");
    fs::create_dir_all(empty_packs_root.join("packs")).unwrap();
    let missing_id = pqvcs_wire_proofs::change_proof::sha384(b"not-present");
    let empty = resolve_objects_from_roots(
        &[missing_packs_root.clone(), empty_packs_root.clone()],
        &BTreeSet::from([missing_id]),
    )
    .unwrap();
    assert!(empty.is_empty());
    assert!(!missing_packs_root.join("packs").exists());
    assert_eq!(
        fs::read_dir(empty_packs_root.join("packs"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn proof_verify_resolves_packed_objects_via_auto_repo_flag_and_object_root() {
    use pqvcs_cli_git::git::binary::test_support::EnvGuard;
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_keystore::KeyStore;

    use crate::commands::proof_create::{self, ProofCreateArgs};
    use crate::commands::proof_verify::{self, ProofVerifyArgs};
    use crate::commands::RunContext;
    use crate::ops::record;
    use crate::repo::Repo;

    let mut env = EnvGuard::new();
    let dir = TempDir::new("packed-verify");
    let keys_dir = dir.0.join("keys");
    let repo_root = dir.0.join("repo");
    let outside_dir = dir.0.join("outside");
    fs::create_dir_all(&repo_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    env.set("ORD_KEY_DIR", keys_dir.as_os_str());

    {
        let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let mut idx = crate::commands::open_index_write(&repo).unwrap();
        let key_store = KeyStore::file(keys_dir);
        let device = crate::keys::device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let empty = Tree::empty().encode().unwrap();
        let tree = repo.store().put(&empty).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree,
            description: Vec::new(),
            time: 0,
        };
        let rev = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), Vec::new()).unwrap();
        record(&repo, &mut idx, &device, op_type::INIT, &view, &[rev], None).unwrap();
    }

    let in_repo_ctx = RunContext::resolve_from(&repo_root, &[], None).unwrap();
    fs::write(repo_root.join("packed.txt"), b"packed proof payload\n").unwrap();
    let bundle_path = dir.0.join("proof.ocp");
    proof_create::create(
        &ProofCreateArgs {
            message: Some("packed proof".to_owned()),
            revision: None,
            run: None,
            warrant: None,
            output: Some(bundle_path.clone()),
        },
        &in_repo_ctx,
    )
    .unwrap();

    // Move all objects into `.ord/objects/packs/*.pack` and remove loose files.
    {
        let repo = Repo::open(&repo_root, crate::repo::LockMode::Write).unwrap();
        pack_all_loose_objects(repo.store());
    }

    // 1. Auto-discovered repository from inside working tree.
    proof_verify::verify(
        &ProofVerifyArgs {
            path: bundle_path.clone(),
            repo: None,
            no_auto_repo: false,
            trust_anchors: Vec::new(),
            object_roots: Vec::new(),
            witness_trust_anchors: None,
            evaluation_time: None,
            format: crate::commands::proof_show::ProofFormat::Text,
        },
        &in_repo_ctx,
    )
    .unwrap();

    // 2. Explicit `--repo` from outside the repository.
    let outside_ctx = RunContext::resolve_from(&outside_dir, &[], None).unwrap();
    proof_verify::verify(
        &ProofVerifyArgs {
            path: bundle_path.clone(),
            repo: Some(repo_root.clone()),
            no_auto_repo: true,
            trust_anchors: Vec::new(),
            object_roots: Vec::new(),
            witness_trust_anchors: None,
            evaluation_time: None,
            format: crate::commands::proof_show::ProofFormat::Text,
        },
        &outside_ctx,
    )
    .unwrap();

    // 3. Explicit `--object-root` + `--trust-anchors` from outside the repository.
    proof_verify::verify(
        &ProofVerifyArgs {
            path: bundle_path.clone(),
            repo: None,
            no_auto_repo: true,
            trust_anchors: vec![repo_root.join(".ord").join("signers")],
            object_roots: vec![repo_root.join(".ord").join("objects")],
            witness_trust_anchors: None,
            evaluation_time: None,
            format: crate::commands::proof_show::ProofFormat::Text,
        },
        &outside_ctx,
    )
    .unwrap();

    // 4. Read-only `packs/` directory remains untouched and verifiable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let packs_dir = repo_root.join(".ord").join("objects").join("packs");
        let entries_before: Vec<_> = fs::read_dir(&packs_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        fs::set_permissions(&packs_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let verify_result = proof_verify::verify(
            &ProofVerifyArgs {
                path: bundle_path,
                repo: Some(repo_root),
                no_auto_repo: true,
                trust_anchors: Vec::new(),
                object_roots: Vec::new(),
                witness_trust_anchors: None,
                evaluation_time: None,
                format: crate::commands::proof_show::ProofFormat::Text,
            },
            &outside_ctx,
        );
        fs::set_permissions(&packs_dir, fs::Permissions::from_mode(0o755)).unwrap();
        verify_result.unwrap();
        let entries_after: Vec<_> = fs::read_dir(&packs_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries_before, entries_after);
    }
}

#[test]
fn proof_verify_html_renders_accepted_refused_incomplete_and_escapes_untrusted_text() {
    use super::html_export::{render_html, VerifyHtmlInput, VerifyHtmlVerdict};
    use pqvcs_wire_proofs::change_proof::{IncompleteProof, MissingDependency, ProofDigests};

    let digests = ProofDigests {
        change_proof_envelope: [0x11; 48],
        proposal: [0x12; 48],
        policy: [0x13; 48],
        warrant: [0x14; 48],
        authorization: [0x15; 48],
        integration: [0x16; 48],
        durability: [0x17; 48],
        publication: [0x18; 48],
        capsule: [0x22; 48],
    };
    let accepted_html = render_html(&VerifyHtmlInput {
        bundle_path: Path::new("ok.ocp"),
        cli_command: "ord proof verify ok.ocp".to_owned(),
        envelope: None,
        evaluation_time: Some(1_700_000_000_000),
        version: ProofVersion::V1,
        verdict: VerifyHtmlVerdict::Accepted {
            digests: &digests,
            witness_quorum: proof_output::WitnessQuorumState::Verified,
        },
    });
    assert!(accepted_html.starts_with("<!DOCTYPE html>"));
    assert!(!accepted_html.contains("http://"));
    assert!(!accepted_html.contains("https://"));
    assert!(accepted_html.contains("ACCEPTED (EXIT 0)"));
    assert!(accepted_html.contains("ord proof verify ok.ocp"));

    let mut refusal = PccRefusal::new(RefusalCode::AcwScope, "warrant.paths");
    refusal.path = Some(b"src/</script>\"'\x07.rs".to_vec());
    let scope = vec![b"src/<allowed>\"'.rs".to_vec()];
    let refused_html = render_html(&VerifyHtmlInput {
        bundle_path: Path::new("bad\"<.ocp"),
        cli_command: "ord proof verify 'bad\"<.ocp'".to_owned(),
        envelope: None,
        evaluation_time: Some(42),
        version: ProofVersion::V1,
        verdict: VerifyHtmlVerdict::Refused {
            refusal: &refusal,
            expected_scope: Some(&scope),
            next_action_detail: Some("reissue warrant with <safe> path"),
        },
    });
    assert!(refused_html.contains("REFUSED (EXIT 1)"));
    assert!(refused_html.contains("ERR_ACW_SCOPE"));
    assert!(!refused_html.contains("</script>\"'"));
    assert!(refused_html.contains("\\x07"));
    assert!(refused_html.contains("reissue warrant with &lt;safe&gt; path"));

    let incomplete = IncompleteProof {
        missing: BTreeSet::from([MissingDependency::CapsuleSection(11)]),
    };
    let incomplete_html = render_html(&VerifyHtmlInput {
        bundle_path: Path::new("partial.ocp"),
        cli_command: "ord proof verify partial.ocp".to_owned(),
        envelope: None,
        evaluation_time: None,
        version: ProofVersion::V2,
        verdict: VerifyHtmlVerdict::Incomplete {
            incomplete: &incomplete,
        },
    });
    assert!(incomplete_html.contains("INCOMPLETE (EXIT 3)"));
    assert!(incomplete_html.contains("capsule section 11"));
    assert!(incomplete_html.contains("--object-root"));
}
