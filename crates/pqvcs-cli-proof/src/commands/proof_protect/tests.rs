use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_git::git::binary::test_support::EnvGuard;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;
use pqvcs_wire_proofs::change_proof::{self, sha384};
use pqvcs_wire_proofs::protected_proof::{EvidenceKind, WITNESS_EVIDENCE_TAG};

use super::super::proof_create::{self, ProofCreateArgs};
use super::super::proof_trust::read_bounded_limit;
use super::super::proof_verify;
use super::super::RunContext;
use super::required_protect_objects;
use crate::ops::record;
use crate::repo::Repo;
use crate::CliError;

fn encode_test_descriptor(entries: &[(EvidenceKind, u64, [u8; 48], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(WITNESS_EVIDENCE_TAG);
    out.extend_from_slice(&1u64.to_be_bytes());
    for digest in [[1u8; 48], [2u8; 48], [3u8; 48], [4u8; 48], [5u8; 48]] {
        out.extend_from_slice(&48u32.to_be_bytes());
        out.extend_from_slice(&digest);
    }
    out.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_be_bytes());
    for (kind, index, content_id, inline) in entries {
        out.extend_from_slice(&kind.as_u64().to_be_bytes());
        out.extend_from_slice(&index.to_be_bytes());
        out.extend_from_slice(&48u32.to_be_bytes());
        out.extend_from_slice(content_id);
        out.extend_from_slice(&u32::try_from(inline.len()).unwrap().to_be_bytes());
        out.extend_from_slice(inline);
    }
    out
}

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = crate::test_tmp::temp_root().join(format!(
            "pqvcs-proof-protect-{}-{label}-{id}",
            std::process::id()
        ));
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

#[test]
fn read_bounded_rejects_oversized_and_missing_files() {
    let dir = TempDir::new("bounded");
    let missing = dir.0.join("missing");
    assert!(matches!(
        read_bounded_limit(&missing, 16, "test file"),
        Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
    ));

    let oversized = dir.0.join("oversized");
    fs::write(&oversized, vec![b'a'; 17]).unwrap();
    let err = read_bounded_limit(&oversized, 16, "trust anchor file").unwrap_err();
    assert!(
        matches!(err, CliError::ProofProtect(ref msg) if msg == "trust anchor file exceeds the input byte limit"),
        "unexpected error: {err}"
    );
}

#[test]
fn required_protect_objects_collects_v1_and_descriptor_dependencies() {
    let mut env = EnvGuard::new();
    let dir = TempDir::new("protect-over-4096");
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
    fs::write(repo_root.join("note.txt"), b"protect object dependency\n").unwrap();
    let v1_path = dir.0.join("source.ocp");
    proof_create::create(
        &ProofCreateArgs {
            message: Some("source v1 proof".to_owned()),
            revision: None,
            run: None,
            warrant: None,
            output: Some(v1_path.clone()),
        },
        &ctx,
    )
    .unwrap();
    let v1_bytes = fs::read(&v1_path).unwrap();
    let envelope = change_proof::decode(&v1_bytes).unwrap();
    let expected_v1_ids = change_proof::object_closure_roots(&envelope);
    assert!(
        !expected_v1_ids.is_empty(),
        "v1 proof should reference at least one proposal output object"
    );

    let witness_ext_obj = b"witness-external-object";
    let witness_inline_obj = b"witness-inline-object";
    let witness_ext_id = sha384(witness_ext_obj);
    let witness_inline_id = sha384(witness_inline_obj);
    let descriptor_bytes = encode_test_descriptor(&[
        (EvidenceKind::Roster, 0, witness_ext_id, &[]),
        (
            EvidenceKind::Receipt,
            0,
            witness_inline_id,
            witness_inline_obj,
        ),
    ]);

    let required = required_protect_objects(&v1_bytes, &descriptor_bytes);
    let mut expected_required = expected_v1_ids.clone();
    expected_required.insert(witness_ext_id);
    assert_eq!(required, expected_required);
    assert!(
        !required.contains(&witness_inline_id),
        "inline witness entries should not be requested as external objects"
    );

    // Malformed inputs degrade gracefully so compose_protected_v2 reports canonical errors.
    assert!(required_protect_objects(b"not-a-proof", b"not-a-descriptor").is_empty());

    // Populate an object root with the required witness object, plus > 4,096 unrelated
    // files (and an unrelated FIFO on Unix), and resolve across both roots.
    let witness_root = dir.0.join("witness-objects");
    fs::create_dir_all(&witness_root).unwrap();
    fs::write(
        witness_root.join(hex::encode(witness_ext_id)),
        witness_ext_obj,
    )
    .unwrap();
    for idx in 0..4_128usize {
        fs::write(witness_root.join(format!("unrelated-{idx:05}")), b"x").unwrap();
    }
    #[cfg(unix)]
    {
        let unrelated_fifo_id = sha384(b"protect-unrelated-fifo");
        crate::mkfifo_for_test(&witness_root.join(hex::encode(unrelated_fifo_id)), "0600");
    }

    let roots = vec![repo_root.join(".ord").join("objects"), witness_root];
    let resolved = proof_verify::resolve_objects_from_roots(&roots, &required).unwrap();
    assert_eq!(resolved.len(), required.len());
    for id in &expected_v1_ids {
        assert!(resolved.contains_key(id.as_slice()));
    }
    assert_eq!(
        resolved.get(witness_ext_id.as_slice()).map(Vec::as_slice),
        Some(witness_ext_obj.as_slice())
    );
}

#[cfg(unix)]
#[test]
fn read_bounded_and_trust_anchors_reject_fifos_and_symlinks_without_blocking() {
    use std::os::unix::fs::symlink;

    use super::super::proof_trust;
    use super::{read_bounded, ProofProtectArgs};

    let dir = TempDir::new("unix-nonregular");
    let regular = dir.0.join("regular.bin");
    fs::write(&regular, b"regular").unwrap();

    let fifo = dir.0.join("input.fifo");
    crate::mkfifo_for_test(&fifo, "0600");

    assert!(matches!(
        read_bounded(&fifo, "source proof"),
        Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::InvalidData
    ));
    assert!(matches!(
        read_bounded_limit(&fifo, 64, "trust anchor file"),
        Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::InvalidData
    ));

    let link = dir.0.join("regular.link");
    symlink(&regular, &link).unwrap();
    assert!(matches!(
        read_bounded(&link, "source proof"),
        Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::InvalidData
    ));

    // Direct symlink trust-anchor path is rejected.
    let mut keys = Vec::new();
    let err = proof_trust::load_trust_anchor_path(&link, &mut keys).unwrap_err();
    assert!(
        matches!(err, CliError::ProofProtect(ref msg) if msg.contains("must not be a symlink")),
        "unexpected error: {err}"
    );

    // Symlinked entry inside a trust-anchor directory is rejected.
    let anchor_dir = dir.0.join("anchors");
    fs::create_dir(&anchor_dir).unwrap();
    symlink(&regular, anchor_dir.join("linked.pub")).unwrap();
    let err = proof_trust::load_trust_anchor_path(&anchor_dir, &mut keys).unwrap_err();
    assert!(
        matches!(err, CliError::ProofProtect(ref msg) if msg.contains("must not be a symlink")),
        "unexpected error: {err}"
    );
    fs::remove_file(anchor_dir.join("linked.pub")).unwrap();

    // FIFO entry inside a trust-anchor directory is rejected without blocking.
    crate::mkfifo_for_test(&anchor_dir.join("entry.fifo"), "0600");
    let err = proof_trust::load_trust_anchor_path(&anchor_dir, &mut keys).unwrap_err();
    assert!(
        matches!(err, CliError::ProofProtect(ref msg) if msg.contains("not a regular file")),
        "unexpected error: {err}"
    );

    // Symlinked `.ord/signers` in `--repo` is rejected.
    let repo_dir = dir.0.join("repo");
    fs::create_dir_all(repo_dir.join(".ord")).unwrap();
    let external_dir = dir.0.join("external-signers");
    fs::create_dir(&external_dir).unwrap();
    symlink(&external_dir, repo_dir.join(".ord").join("signers")).unwrap();
    let args = ProofProtectArgs {
        proof: regular.clone(),
        descriptor: regular.clone(),
        reconciliation: regular,
        evaluation_time: 1,
        object_roots: Vec::new(),
        trust_anchors: Vec::new(),
        repo: Some(repo_dir),
        output: dir.0.join("out.ocp"),
        witness_trust_anchors: None,
        non_strict_witness: false,
    };
    let ctx = RunContext::resolve_from(&dir.0, &[], None).unwrap();
    let err =
        proof_trust::load_required_trust_anchors(&args.trust_anchors, args.repo.as_deref(), &ctx)
            .unwrap_err();
    assert!(
        matches!(err, CliError::ProofProtect(ref msg) if msg.contains("must not be a symlink")),
        "unexpected error: {err}"
    );
}

#[test]
fn protect_resolves_packed_objects_from_object_roots() {
    use pqvcs_kernel_store::FsStore;

    let mut env = EnvGuard::new();
    let dir = TempDir::new("protect-packed");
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
    fs::write(repo_root.join("note.txt"), b"packed protect dependency\n").unwrap();
    let v1_path = dir.0.join("source.ocp");
    proof_create::create(
        &ProofCreateArgs {
            message: Some("packed v1 proof".to_owned()),
            revision: None,
            run: None,
            warrant: None,
            output: Some(v1_path.clone()),
        },
        &ctx,
    )
    .unwrap();

    // Pack all repository objects and remove loose copies.
    {
        let repo = Repo::open(&repo_root, crate::repo::LockMode::Write).unwrap();
        let loose_ids: Vec<_> = repo
            .store()
            .list_loose_objects()
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert!(!loose_ids.is_empty());
        repo.store().pack_objects(&loose_ids).unwrap();
        repo.store().remove_loose_objects(&loose_ids).unwrap();
        assert!(repo.store().list_loose_objects().unwrap().is_empty());
    }

    // Store external witness evidence object only in a packfile.
    let witness_store_root = dir.0.join("witness-store");
    let witness_store = FsStore::new(&witness_store_root, HashAlgorithm::Sha384);
    let witness_ext_obj = pqvcs_kernel::object::Blob {
        content: b"packed-witness-external-object".to_vec(),
    }
    .encode()
    .unwrap();
    let witness_oid = witness_store.put(&witness_ext_obj).unwrap();
    let witness_ext_id: [u8; 48] = witness_oid.digest().try_into().unwrap();
    witness_store
        .pack_objects(std::slice::from_ref(&witness_oid))
        .unwrap();
    witness_store
        .remove_loose_objects(std::slice::from_ref(&witness_oid))
        .unwrap();
    assert!(witness_store.list_loose_objects().unwrap().is_empty());

    let v1_bytes = fs::read(&v1_path).unwrap();
    let descriptor_bytes =
        encode_test_descriptor(&[(EvidenceKind::Roster, 0, witness_ext_id, &[])]);
    let required = required_protect_objects(&v1_bytes, &descriptor_bytes);
    assert!(required.contains(&witness_ext_id));

    let roots = vec![
        repo_root.join(".ord").join("objects"),
        witness_store_root.join("objects"),
    ];
    let resolved = proof_verify::resolve_objects_from_roots(&roots, &required).unwrap();
    assert_eq!(resolved.len(), required.len());
    assert_eq!(
        resolved.get(witness_ext_id.as_slice()).map(Vec::as_slice),
        Some(witness_ext_obj.as_slice())
    );
}
