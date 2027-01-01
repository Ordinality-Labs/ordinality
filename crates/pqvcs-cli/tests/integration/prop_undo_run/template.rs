use pqvcs_cli::keys::{device_signer, ensure_signer_file, Signer};
use pqvcs_cli::ops::{IndexedOp, OpIndex, PendingOp};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::checkout::{execute_transaction, CheckoutTx};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyId, Profile, SecretText};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{op_type, DelegationRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::reference::undo_run_model::FileState;
use pqvcs_cli_test_support::{agent_signer_with_key, key_store};

use super::{assert_files_in_view, assert_op, disk_files, ViewObjectCache};

pub(super) struct ShardTemplate {
    pub(super) repo: RepoTemplate,
    pub(super) initial: Vec<IndexedOp>,
    pub(super) device: Signer,
    pub(super) device_key: KeyId,
    pub(super) agent: Signer,
    pub(super) agent_secret_text: SecretText,
    pub(super) run: [u8; 16],
    pub(super) run_hex: String,
}

const AGENT_KEY_ENTRY: &str = "prop-undo-run-agent";
const TEMPLATE_RUN: [u8; 16] = 1u128.to_le_bytes();

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn take_u64(input: &mut &[u8]) -> u64 {
    let (raw, rest) = input.split_at(8);
    *input = rest;
    u64::from_le_bytes(raw.try_into().unwrap())
}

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

fn push_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    push_bytes(out, id.render().as_bytes());
}

fn take_object_id(input: &mut &[u8]) -> ObjectId {
    ObjectId::parse(std::str::from_utf8(take_bytes(input)).unwrap()).unwrap()
}

fn encode_opt_object_id(out: &mut Vec<u8>, id: Option<&ObjectId>) {
    match id {
        Some(id) => {
            out.push(1);
            push_object_id(out, id);
        }
        None => out.push(0),
    }
}

fn decode_opt_object_id(input: &mut &[u8]) -> Option<ObjectId> {
    let (&tag, rest) = input.split_first().unwrap();
    *input = rest;
    match tag {
        0 => None,
        1 => Some(take_object_id(input)),
        other => panic!("unexpected option tag {other}"),
    }
}

fn encode_template_metadata((initial, delegation_bytes): &(Vec<IndexedOp>, Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    push_u64(&mut out, initial.len() as u64);
    for op in initial {
        push_u64(&mut out, op.position as u64);
        push_object_id(&mut out, &op.op_id);
        push_bytes(&mut out, op.signer.as_bytes());
        push_u64(&mut out, op.op_type);
        match &op.run {
            Some(run) => {
                out.push(1);
                push_bytes(&mut out, run);
            }
            None => out.push(0),
        }
        encode_opt_object_id(&mut out, op.input_view.as_ref());
        encode_opt_object_id(&mut out, op.second_input.as_ref());
        push_object_id(&mut out, &op.output_view);
        push_u64(&mut out, op.created.len() as u64);
        for id in &op.created {
            push_object_id(&mut out, id);
        }
        push_u64(&mut out, op.client_time);
        out.push(u8::from(op.undone));
    }
    push_bytes(&mut out, delegation_bytes);
    out
}

fn decode_template_metadata(mut bytes: &[u8]) -> (Vec<IndexedOp>, Vec<u8>) {
    let count = usize::try_from(take_u64(&mut bytes)).unwrap();
    let mut initial = Vec::with_capacity(count);
    for _ in 0..count {
        let position = usize::try_from(take_u64(&mut bytes)).unwrap();
        let op_id = take_object_id(&mut bytes);
        let signer = KeyId::from_slice(take_bytes(&mut bytes)).unwrap();
        let op_type = take_u64(&mut bytes);
        let (&run_tag, rest) = bytes.split_first().unwrap();
        bytes = rest;
        let run = match run_tag {
            0 => None,
            1 => Some(take_bytes(&mut bytes).to_vec()),
            other => panic!("unexpected run tag {other}"),
        };
        let input_view = decode_opt_object_id(&mut bytes);
        let second_input = decode_opt_object_id(&mut bytes);
        let output_view = take_object_id(&mut bytes);
        let created_len = usize::try_from(take_u64(&mut bytes)).unwrap();
        let mut created = Vec::with_capacity(created_len);
        for _ in 0..created_len {
            created.push(take_object_id(&mut bytes));
        }
        let client_time = take_u64(&mut bytes);
        let (&undone_byte, rest) = bytes.split_first().unwrap();
        bytes = rest;
        let undone = undone_byte != 0;
        initial.push(IndexedOp {
            position,
            op_id,
            signer,
            op_type,
            run,
            input_view,
            second_input,
            output_view,
            created,
            client_time,
            undone,
        });
    }
    let delegation_bytes = take_bytes(&mut bytes).to_vec();
    assert!(bytes.is_empty(), "trailing bytes in prop_undo_run metadata");
    (initial, delegation_bytes)
}

pub(super) fn build_shard_template() -> ShardTemplate {
    let run = TEMPLATE_RUN;
    let run_hex = hex::encode(run);
    let (repo, (initial, delegation_bytes)) = RepoTemplate::cached_with_metadata(
        "prop-undo-run",
        |ord| {
            let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
            let (mut idx, _) = OpIndex::open(&repo).unwrap();
            let ks = key_store(ord);
            let signer = device_signer(&repo, &ks, &mut Vec::new()).unwrap();
            let (agent_secret, _) = ks
                .load_or_create(AGENT_KEY_ENTRY, Profile::Default)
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
            execute_transaction(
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

            let empty = FileState::new();
            assert_eq!(disk_files(&ord.work()), empty, "disk after init");
            let mut cache = ViewObjectCache::default();
            assert_files_in_view(
                &repo,
                idx.current_view().unwrap(),
                &empty,
                &mut cache,
                "init",
            );
            let initial = idx.ops().to_vec();
            let [init] = initial.as_slice() else {
                panic!("expected one init Operation");
            };
            let device_key = init.signer;
            assert_op(init, op_type::INIT, device_key, None, None, 1);

            let agent = agent_signer_with_key(
                &repo,
                &signer,
                agent_secret.key_pair().unwrap(),
                run,
                b"local:undo-run-property",
                true,
            );
            let Signer::Agent {
                key, delegation, ..
            } = agent
            else {
                panic!("expected agent signer");
            };
            ensure_signer_file(&repo, key.public()).unwrap();
            let delegation_bytes = StoredRecord::from_signed(&delegation).encode().unwrap();
            (initial, delegation_bytes)
        },
        encode_template_metadata,
        decode_template_metadata,
    );

    let [init] = initial.as_slice() else {
        panic!("expected one init Operation");
    };
    let device_key = init.signer;
    let ks = KeyStore::file(repo.key_dir());
    let device_entry = device_entry_name(default_composite_algorithm());
    let device = Signer::Device(ks.load_key_pair(device_entry).unwrap().unwrap());
    let agent_secret = ks.load(AGENT_KEY_ENTRY).unwrap().unwrap();
    let agent_secret_text = agent_secret.to_text().unwrap();
    let delegation = StoredRecord::decode(&delegation_bytes)
        .unwrap()
        .to_signed::<DelegationRecord>()
        .unwrap();
    let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
    let agent = Signer::Agent {
        key: agent_secret.key_pair().unwrap(),
        delegation,
        delegation_id,
        run,
    };

    ShardTemplate {
        repo,
        initial,
        device,
        device_key,
        agent,
        agent_secret_text,
        run,
        run_hex,
    }
}
