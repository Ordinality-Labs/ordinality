use std::fs;
use std::path::PathBuf;

use pqvcs_cli::keys::{
    delegation_path, publish_delegation, signer_path, Signer, LOCAL_WORKLOAD_PREFIX,
};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::{checkout, scan};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::object::{Blob, FileManifest};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::git::RepoTemplate;

use super::{Target, TARGETS};

const HASH: HashAlgorithm = HashAlgorithm::Sha384;
const PROFILE: Profile = Profile::Default;
const SMALL_CONTENT: &[u8] = b"small file for no-panic fixture\n";

#[derive(Debug, Clone, Default)]
pub(super) struct TargetPaths {
    pub(super) signer: PathBuf,
    pub(super) delegation: PathBuf,
    pub(super) active: PathBuf,
    pub(super) object_view: PathBuf,
    pub(super) object_change: PathBuf,
    pub(super) object_tree: PathBuf,
    pub(super) object_blob: PathBuf,
    pub(super) object_manifest: PathBuf,
    pub(super) object_chunk: PathBuf,
    pub(super) object_conflict: PathBuf,
}

impl TargetPaths {
    fn encode(&self) -> Vec<u8> {
        let fields = [
            &self.signer,
            &self.delegation,
            &self.active,
            &self.object_view,
            &self.object_change,
            &self.object_tree,
            &self.object_blob,
            &self.object_manifest,
            &self.object_chunk,
            &self.object_conflict,
        ];
        let mut out = Vec::new();
        for field in fields {
            let text = field.to_str().expect("utf-8 target relative path");
            let bytes = text.as_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    fn decode(mut bytes: &[u8]) -> Self {
        let mut next_path = || {
            let (len_bytes, rest) = bytes.split_at(4);
            let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
            let (raw, rest) = rest.split_at(len);
            bytes = rest;
            PathBuf::from(String::from_utf8(raw.to_vec()).unwrap())
        };
        let paths = Self {
            signer: next_path(),
            delegation: next_path(),
            active: next_path(),
            object_view: next_path(),
            object_change: next_path(),
            object_tree: next_path(),
            object_blob: next_path(),
            object_manifest: next_path(),
            object_chunk: next_path(),
            object_conflict: next_path(),
        };
        assert!(bytes.is_empty(), "trailing bytes in TargetPaths metadata");
        paths
    }
}

pub(super) struct Template {
    pub(super) template: RepoTemplate,
    pub(super) paths: TargetPaths,
    valid_targets: [Vec<u8>; TARGETS.len()],
}

impl Template {
    pub(super) fn valid_bytes(&self, target: Target) -> &[u8] {
        &self.valid_targets[target.index()]
    }
}

fn object_rel(repo: &Repo, id: &ObjectId) -> PathBuf {
    repo.store()
        .object_path(id)
        .strip_prefix(repo.dir())
        .unwrap()
        .to_path_buf()
}

pub(super) fn build_template() -> Template {
    let (template, paths) = RepoTemplate::cached_with_metadata(
        "backend-prop-no-panic",
        |ord| {
            let repo = Repo::init(&ord.work(), HASH, PROFILE).unwrap();
            let (mut idx, _) = OpIndex::open(&repo).unwrap();
            let entry = device_entry_name(default_composite_algorithm());
            let (secret, _) = KeyStore::file(ord.key_dir())
                .load_or_create(entry, PROFILE)
                .unwrap();
            let device = Signer::Device(secret.key_pair().unwrap());

            // A real chunked file, so the object corpus has manifests and chunks a
            // checkout command genuinely traverses.
            let big_len = (1 << 20) + 257;
            let mut big = Vec::with_capacity(big_len);
            while big.len() < big_len {
                big.extend_from_slice(b"0123456789abcdef");
            }
            big.truncate(big_len);

            let batch = repo.store().batch();
            let blob_id = batch
                .put(
                    &Blob {
                        content: SMALL_CONTENT.to_vec(),
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap();
            let manifest_id = store_file(&batch, HASH, &big, &ChunkerParams::default()).unwrap();

            // Store every M2 history object kind, including a valid conflict object.
            let conflict = Conflict {
                origin: ConflictOrigin::UndoRun,
                base: ConflictSide::entry(EntryKind::File, blob_id.clone()),
                current: ConflictSide::entry(EntryKind::File, blob_id.clone()),
                other: ConflictSide::absent(),
            };
            let conflict_id = batch.put(&conflict.encode().unwrap()).unwrap();

            let tree = Tree::new(vec![
                TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob_id.clone(),
                },
                TreeEntry {
                    name: b"big.bin".to_vec(),
                    kind: EntryKind::File,
                    target: manifest_id.clone(),
                },
            ])
            .unwrap();
            let tree_id = batch.put(&tree.encode().unwrap()).unwrap();
            let change = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![],
                predecessors: vec![],
                tree: tree_id.clone(),
                description: b"no-panic fixture".to_vec(),
                time: 1,
            };
            let change_id = batch.put(&change.encode().unwrap()).unwrap();
            batch.finish().unwrap();

            let manifest = FileManifest::decode(&repo.store().get(&manifest_id).unwrap()).unwrap();
            let chunk_id = manifest.chunks[0].0.clone();

            let view = View::new(change_id.clone(), vec![]).unwrap();
            record(
                &repo,
                &mut idx,
                &device,
                op_type::INIT,
                &view,
                std::slice::from_ref(&change_id),
                None,
            )
            .unwrap();

            // Scan a matching working copy so `.ord/wc-state` is a real non-empty
            // WC_State file rather than only an empty encoding, then remove the
            // temporary worktree files so instantiating the template copies only `.ord`.
            fs::write(ord.work().join("file.txt"), SMALL_CONTENT).unwrap();
            fs::write(ord.work().join("big.bin"), &big).unwrap();
            scan::snapshot(&repo, &mut idx, &device).unwrap();
            fs::remove_file(ord.work().join("file.txt")).unwrap();
            fs::remove_file(ord.work().join("big.bin")).unwrap();

            // Add a Conflict entry after the scan, so the current View genuinely has
            // one even though the working-copy cache has no conflict record for it.
            // Restoring that path therefore exercises Conflict object decoding.
            let conflict_tree = Tree::new(vec![
                TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob_id.clone(),
                },
                TreeEntry {
                    name: b"big.bin".to_vec(),
                    kind: EntryKind::File,
                    target: manifest_id.clone(),
                },
                TreeEntry {
                    name: b"conflicted.txt".to_vec(),
                    kind: EntryKind::Conflict,
                    target: conflict_id.clone(),
                },
            ])
            .unwrap();
            let batch = repo.store().batch();
            let conflict_tree_id = batch.put(&conflict_tree.encode().unwrap()).unwrap();
            let conflict_change = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![change_id.clone()],
                predecessors: vec![],
                tree: conflict_tree_id.clone(),
                description: b"add conflict fixture".to_vec(),
                time: 2,
            };
            let conflict_change_id = batch.put(&conflict_change.encode().unwrap()).unwrap();
            batch.finish().unwrap();

            let conflict_view = View::new(conflict_change_id.clone(), vec![]).unwrap();
            record(
                &repo,
                &mut idx,
                &device,
                op_type::SNAPSHOT,
                &conflict_view,
                std::slice::from_ref(&conflict_change_id),
                None,
            )
            .unwrap();

            // A dead agent run: real delegation and active files in `.ord/runs`.
            let run = [0x42; 16];
            let agent_key = KeyPair::generate(PROFILE).unwrap();
            let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
            let delegation_record = DelegationRecord {
                delegator: device.key().key_id(),
                agent_public_key: agent_key.public().clone(),
                workload: [LOCAL_WORKLOAD_PREFIX, b"no-panic"].concat(),
                agent_run: run.to_vec(),
                scopes: vec![DelegationScope {
                    repository: repo.config().repository.to_vec(),
                    patterns: vec![b"**".to_vec()],
                    actions: ActionType::ALL.to_vec(),
                }],
                not_before: now.saturating_sub(1_000),
                expiry: now.saturating_add(3_600_000),
            };
            let delegation = SignedRecord::sign(&delegation_record, device.key(), PROFILE).unwrap();
            publish_delegation(&repo, &run, &delegation, device.key().public()).unwrap();
            let active = repo
                .dir()
                .join("runs")
                .join(hex::encode(run))
                .join("active");
            fs::write(&active, b"").unwrap();
            let current_view_id = idx.current_view().unwrap().clone();
            let current_view = View::decode(&repo.store().get(&current_view_id).unwrap()).unwrap();
            let agent = Signer::Agent {
                key: agent_key,
                delegation: delegation.clone(),
                delegation_id: delegation.entry_id(HASH),
                run,
            };
            record(
                &repo,
                &mut idx,
                &agent,
                op_type::RUN_START,
                &current_view,
                &[],
                None,
            )
            .unwrap();

            // A valid interrupted-checkout marker. It names the same Tree twice, so
            // an unmutated marker is a harmless no-op checkout.
            checkout::begin(&repo, &conflict_tree_id, &conflict_tree_id).unwrap();

            TargetPaths {
                signer: signer_path(&repo, &device.key().key_id())
                    .strip_prefix(repo.dir())
                    .unwrap()
                    .to_path_buf(),
                delegation: delegation_path(&repo, &run)
                    .strip_prefix(repo.dir())
                    .unwrap()
                    .to_path_buf(),
                active: active.strip_prefix(repo.dir()).unwrap().to_path_buf(),
                object_view: object_rel(&repo, idx.current_view().unwrap()),
                object_change: object_rel(&repo, &conflict_change_id),
                object_tree: object_rel(&repo, &conflict_tree_id),
                object_blob: object_rel(&repo, &blob_id),
                object_manifest: object_rel(&repo, &manifest_id),
                object_chunk: object_rel(&repo, &chunk_id),
                object_conflict: object_rel(&repo, &conflict_id),
            }
        },
        TargetPaths::encode,
        TargetPaths::decode,
    );
    let template_ord_dir = template.work().join(".ord");
    let valid_targets = TARGETS.map(|target| {
        let rel = target.rel(&paths);
        fs::read(template_ord_dir.join(&rel)).unwrap_or_else(|e| {
            panic!("template repository file {} is missing: {e}", rel.display())
        })
    });
    Template {
        template,
        paths,
        valid_targets,
    }
}
