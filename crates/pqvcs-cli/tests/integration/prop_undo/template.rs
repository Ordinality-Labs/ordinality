use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{OpIndex, PendingOp};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::checkout::{execute_transaction, CheckoutTx};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{op_type, DelegationRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::reference::undo_model::UndoModel;
use pqvcs_cli_test_support::{agent_signer_with_key, key_store};

use super::verify_model;

pub(super) struct InitFixture {
    pub(super) op: ObjectId,
    pub(super) view: ObjectId,
}

pub(super) struct ShardTemplate {
    pub(super) repo: RepoTemplate,
    pub(super) init: InitFixture,
    pub(super) agent: Signer,
}

const AGENT_KEY_ENTRY: &str = "prop-undo-agent";
const AGENT_RUN: [u8; 16] = [15; 16];

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn take_bytes<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let (len_bytes, rest) = input.split_at(4);
    let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    let (raw, rest) = rest.split_at(len);
    *input = rest;
    raw
}

fn encode_template_metadata((init, delegation_bytes): &(InitFixture, Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes(&mut out, init.op.render().as_bytes());
    push_bytes(&mut out, init.view.render().as_bytes());
    push_bytes(&mut out, delegation_bytes);
    out
}

fn decode_template_metadata(mut bytes: &[u8]) -> (InitFixture, Vec<u8>) {
    let op = ObjectId::parse(std::str::from_utf8(take_bytes(&mut bytes)).unwrap()).unwrap();
    let view = ObjectId::parse(std::str::from_utf8(take_bytes(&mut bytes)).unwrap()).unwrap();
    let delegation_bytes = take_bytes(&mut bytes).to_vec();
    assert!(bytes.is_empty(), "trailing bytes in prop_undo metadata");
    (InitFixture { op, view }, delegation_bytes)
}

pub(super) fn build_shard_template() -> ShardTemplate {
    let (repo, (init, delegation_bytes)) = RepoTemplate::cached_with_metadata(
        "prop-undo",
        |ord| {
            let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
            let (mut idx, _) = OpIndex::open(&repo).unwrap();
            let ks = key_store(ord);
            let signer = device_signer(&repo, &ks, &mut Vec::new()).unwrap();
            let (agent_key, _) = ks
                .load_or_create_key_pair(AGENT_KEY_ENTRY, Profile::Default)
                .unwrap();

            let batch = repo.store().batch();
            let empty_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
            let change = Change {
                id: ChangeId::random().unwrap(),
                parents: Vec::new(),
                predecessors: Vec::new(),
                tree: empty_tree.clone(),
                description: Vec::new(),
                time: SystemClock.now(),
            };
            let revision = batch.put(&change.encode().unwrap()).unwrap();
            let view = View::new(revision.clone(), Vec::new()).unwrap();
            batch.put(&view.encode().unwrap()).unwrap();
            let res = execute_transaction(
                &repo,
                &mut idx,
                &signer,
                CheckoutTx {
                    from: &empty_tree,
                    to: &empty_tree,
                    ops: &[PendingOp {
                        op_type: op_type::INIT,
                        view: &view,
                        created: std::slice::from_ref(&revision),
                        second_input: None,
                    }],
                    batch: Some(batch),
                    wc_state: None,
                    cached_trees: None,
                    head_transition: None,
                    skip_checkout: true,
                },
            )
            .unwrap();
            let init_op = res.op;
            let init_view = idx.by_id(&init_op).unwrap().output_view.clone();

            let model = UndoModel::new();
            let mut op_ids = vec![init_op.clone()];
            let mut view_ids = vec![init_view.clone()];
            verify_model(
                ord,
                &repo,
                &idx,
                &model,
                &mut op_ids,
                &mut view_ids,
                &[],
                "initial repository",
            );

            let agent = agent_signer_with_key(
                &repo,
                &signer,
                agent_key,
                AGENT_RUN,
                b"local:undo-property",
                false,
            );
            let Signer::Agent { delegation, .. } = agent else {
                panic!("expected agent signer");
            };
            let delegation_bytes = StoredRecord::from_signed(&delegation).encode().unwrap();
            (
                InitFixture {
                    op: init_op,
                    view: init_view,
                },
                delegation_bytes,
            )
        },
        encode_template_metadata,
        decode_template_metadata,
    );
    let agent_key = KeyStore::file(repo.key_dir())
        .load_key_pair(AGENT_KEY_ENTRY)
        .unwrap()
        .unwrap();
    let delegation = StoredRecord::decode(&delegation_bytes)
        .unwrap()
        .to_signed::<DelegationRecord>()
        .unwrap();
    let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
    let agent = Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run: AGENT_RUN,
    };
    ShardTemplate { repo, init, agent }
}
