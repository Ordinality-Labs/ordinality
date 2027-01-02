use std::fs;

use pqvcs_cli_engine::commands::file_blame::BlameOptions;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    op_type, DelegationRecord, DelegationScope, LocalOperationRecord, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;

use crate::commands::file::{
    annotate_with_listing_options, prepare_annotate, stream_annotate_human, write_annotate_json,
};
use crate::commands::log::Listing;
use crate::json;
use crate::keys::Signer;
use crate::ops::record;
use crate::ops::test_support::{fixture, init};
use crate::term::Presentation;
use crate::trust::{local_store_path, ScopeStore};
use crate::wc::overlay::ScanOverlayStore;

fn put_blob(store: &impl ObjectStore, content: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        content,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn put_tree(store: &impl ObjectStore, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
    let mut tree_entries: Vec<TreeEntry> = entries
        .iter()
        .map(|(name, kind, target)| TreeEntry {
            name: name.to_vec(),
            kind: *kind,
            target: (*target).clone(),
        })
        .collect();
    tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(tree_entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn put_change(
    store: &impl ObjectStore,
    id_byte: u8,
    parents: &[&ObjectId],
    tree: &ObjectId,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId([id_byte; 16]),
        parents: parents.iter().map(|p| (*p).clone()).collect(),
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("rev-{id_byte}").into_bytes(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn parse_json(raw: &str) -> JsonValue {
    let opts = ParseOptions {
        max_depth: 32,
        duplicate_keys: DuplicateKeyPolicy::Overwrite,
        surrogates: SurrogatePolicy::Reject,
        leading_zeros: LeadingZeroPolicy::Allow,
        numbers: NumberMode::IntU64OrI64,
    };
    parse_with_options(raw, opts).unwrap()
}

#[test]
fn annotate_json_and_human_emit_structured_provenance_for_human_agent_revoked_and_unsaved() {
    let mut f = fixture();
    let root = init(&mut f);

    let alice_key = f.device.key().key_id();
    let bob = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let bob_key = bob.key().key_id();
    let charlie = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let charlie_key = charlie.key().key_id();

    // Configure repo-local trust store:
    // - Alice: trusted + label "alice-laptop"
    // - Bob: untrusted (not in store)
    // - Charlie: revoked with reason "compromised-key"
    let trust_path = local_store_path(&f.repo);
    let mut scope_store = ScopeStore::default();
    scope_store
        .set_trusted(alice_key, Some("alice-laptop".to_owned()))
        .unwrap();
    scope_store
        .set_revoked(charlie_key, Some("compromised-key".to_owned()), None)
        .unwrap();
    scope_store.save(&trust_path, false).unwrap();

    // r1: Alice (trusted local device) adds line 1.
    let b1 = put_blob(f.repo.store(), b"line-alice\n");
    let t1 = put_tree(f.repo.store(), &[(b"app.rs", EntryKind::File, &b1)]);
    let r1 = put_change(f.repo.store(), 1, &[&root], &t1, 10_000);
    let v1 = View::new(r1.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    // r2: Bob (untrusted) adds line 2.
    let b2 = put_blob(f.repo.store(), b"line-alice\nline-bob\n");
    let t2 = put_tree(f.repo.store(), &[(b"app.rs", EntryKind::File, &b2)]);
    let r2 = put_change(f.repo.store(), 2, &[&r1], &t2, 20_000);
    let v2 = View::new(r2.clone(), vec![(b"main".to_vec(), r2.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &bob,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();

    // r3: Charlie (revoked) adds line 3.
    let b3 = put_blob(f.repo.store(), b"line-alice\nline-bob\nline-charlie\n");
    let t3 = put_tree(f.repo.store(), &[(b"app.rs", EntryKind::File, &b3)]);
    let r3 = put_change(f.repo.store(), 3, &[&r2], &t3, 30_000);
    let v3 = View::new(r3.clone(), vec![(b"main".to_vec(), r3.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &charlie,
        op_type::SNAPSHOT,
        &v3,
        std::slice::from_ref(&r3),
        None,
    )
    .unwrap();

    // r4: Delegated agent (delegated by trusted Alice) adds line 4.
    let (agent_key, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let agent_key_id = agent_key.public().key_id();
    let run_id = [0x42u8; 16];
    let del_rec = DelegationRecord {
        delegator: alice_key,
        agent_public_key: agent_key.public().clone(),
        agent_run: run_id.to_vec(),
        workload: b"ci-refactor".to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: Vec::new(),
            actions: Vec::new(),
        }],
        not_before: 1_000,
        expiry: 9_999_999_999_999,
    };
    let signed_del = SignedRecord::sign(&del_rec, f.device.key(), Profile::Default).unwrap();
    let del_id = signed_del.entry_id(f.repo.config().hash);
    let del_dir = f.repo.dir().join("runs").join(hex::encode(run_id));
    fs::create_dir_all(&del_dir).unwrap();
    fs::write(
        del_dir.join("delegation"),
        StoredRecord::from_signed(&signed_del).encode().unwrap(),
    )
    .unwrap();

    let b4 = put_blob(
        f.repo.store(),
        b"line-alice\nline-bob\nline-charlie\nline-agent\n",
    );
    let t4 = put_tree(f.repo.store(), &[(b"app.rs", EntryKind::File, &b4)]);
    let r4 = put_change(f.repo.store(), 4, &[&r3], &t4, 40_000);
    let v4 = View::new(r4.clone(), vec![(b"main".to_vec(), r4.clone())]).unwrap();
    let v4_id = f.repo.store().put(&v4.encode().unwrap()).unwrap();
    let op_rec = LocalOperationRecord {
        repository: f.repo.config().repository.to_vec(),
        previous: Vec::new(),
        operation_type: op_type::SNAPSHOT,
        inputs: Vec::new(),
        outputs: vec![v4_id, r4.clone()],
        client_time: 40_000,
        signer: agent_key_id,
        delegation: Some(del_id),
        agent_run: Some(run_id.to_vec()),
    };
    let signed_op = SignedRecord::sign(&op_rec, &agent_key, Profile::Default).unwrap();
    let (mut oplog, _) = OpLogFile::open(f.repo.dir().join("oplog")).unwrap();
    oplog
        .append(&StoredRecord::from_signed(&signed_op))
        .unwrap();
    drop(oplog);
    let idx = crate::ops::OpIndex::open_read_only(&f.repo).unwrap().0;

    let names = vec![b"app.rs".to_vec()];
    let mut listing = Listing::open(&f.repo, &idx, |_| Some(alice_key)).unwrap();

    // 1. JSON output for persisted revisions (lines 1..=4).
    let raw_json = annotate_with_listing_options(
        &f.repo,
        &idx,
        &mut listing,
        &names,
        None,
        None,
        true,
        BlameOptions::default(),
    )
    .unwrap();
    let parsed = parse_json(&raw_json);
    let lines = parsed.as_object().unwrap()["data"].as_object().unwrap()["lines"]
        .as_array()
        .unwrap();
    assert_eq!(lines.len(), 4);

    // Line 1: Trusted human (local device)
    let p1 = lines[0].as_object().unwrap()["provenance"]
        .as_object()
        .unwrap();
    assert_eq!(p1["signer_kind"].as_str(), Some("human"));
    assert_eq!(p1["trust_status"].as_str(), Some("trusted"));
    assert_eq!(p1["is_local_device"].as_bool(), Some(true));
    assert_eq!(p1["label"].as_str(), Some("alice-laptop"));
    assert_eq!(p1["trusted"].as_bool(), Some(true));
    assert_eq!(p1["revoked"].as_bool(), Some(false));
    assert_eq!(
        p1["key_id"].as_str(),
        Some(hex::encode(alice_key.as_bytes()).as_str())
    );
    assert!(matches!(p1["delegator"], JsonValue::Null));

    // Line 2: Untrusted human
    let p2 = lines[1].as_object().unwrap()["provenance"]
        .as_object()
        .unwrap();
    assert_eq!(p2["signer_kind"].as_str(), Some("human"));
    assert_eq!(p2["trust_status"].as_str(), Some("untrusted"));
    assert_eq!(p2["is_local_device"].as_bool(), Some(false));
    assert_eq!(p2["trusted"].as_bool(), Some(false));
    assert_eq!(p2["revoked"].as_bool(), Some(false));
    assert_eq!(
        p2["key_id"].as_str(),
        Some(hex::encode(bob_key.as_bytes()).as_str())
    );

    // Line 3: Revoked human with reason
    let p3 = lines[2].as_object().unwrap()["provenance"]
        .as_object()
        .unwrap();
    assert_eq!(p3["signer_kind"].as_str(), Some("human"));
    assert_eq!(p3["trust_status"].as_str(), Some("revoked"));
    assert_eq!(p3["revoked"].as_bool(), Some(true));
    assert_eq!(p3["revocation_reason"].as_str(), Some("compromised-key"));
    assert_eq!(
        p3["key_id"].as_str(),
        Some(hex::encode(charlie_key.as_bytes()).as_str())
    );

    // Line 4: Delegated agent with workload and trusted delegator
    let p4 = lines[3].as_object().unwrap()["provenance"]
        .as_object()
        .unwrap();
    assert_eq!(p4["signer_kind"].as_str(), Some("agent"));
    assert_eq!(p4["trust_status"].as_str(), Some("trusted"));
    assert_eq!(p4["run_id"].as_str(), Some(hex::encode(run_id).as_str()));
    assert_eq!(p4["workload"].as_str(), Some("ci-refactor"));
    let del = p4["delegator"].as_object().unwrap();
    assert_eq!(
        del["key_id"].as_str(),
        Some(hex::encode(alice_key.as_bytes()).as_str())
    );
    assert_eq!(del["label"].as_str(), Some("alice-laptop"));
    assert_eq!(del["trusted"].as_bool(), Some(true));
    assert_eq!(del["revoked"].as_bool(), Some(false));
    assert_eq!(del["trust_status"].as_str(), Some("trusted"));

    // 2. Human output displays compact markers for each state with aligned columns.
    let human = annotate_with_listing_options(
        &f.repo,
        &idx,
        &mut listing,
        &names,
        None,
        None,
        false,
        BlameOptions::default(),
    )
    .unwrap();
    let human_lines: Vec<&str> = human.lines().collect();
    assert_eq!(human_lines.len(), 4);
    assert!(
        human_lines[0].contains("[H:ok]"),
        "line 1: {}",
        human_lines[0]
    );
    assert!(
        human_lines[1].contains("[H:?]"),
        "line 2: {}",
        human_lines[1]
    );
    assert!(
        human_lines[2].contains("[H:!]"),
        "line 3: {}",
        human_lines[2]
    );
    assert!(
        human_lines[3].contains("[A:ok]"),
        "line 4: {}",
        human_lines[3]
    );

    // 3. Unsaved working-copy overlay edit emits working_copy / unsaved provenance and [WC] marker.
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let b5 = put_blob(
        &overlay,
        b"line-alice\nline-bob\nline-charlie\nline-agent\nline-unsaved\n",
    );
    let t5 = put_tree(&overlay, &[(b"app.rs", EntryKind::File, &b5)]);
    let r5 = put_change(&overlay, 5, &[&r4], &t5, 50_000);
    let mut overlay_listing = Listing::open_with_store_and_presentation(
        &f.repo,
        &overlay,
        &idx,
        |_| Some(alice_key),
        Presentation::plain(),
    )
    .unwrap();
    let prepared = prepare_annotate(
        &f.repo,
        &idx,
        &mut overlay_listing,
        &names,
        r5,
        Some(&r4),
        None,
        BlameOptions::default(),
    )
    .unwrap();
    let wc_json = json::success_stream("file annotate", 256, |w| {
        write_annotate_json(w, &prepared);
    });
    let wc_parsed = parse_json(&wc_json);
    let wc_lines = wc_parsed.as_object().unwrap()["data"].as_object().unwrap()["lines"]
        .as_array()
        .unwrap();
    assert_eq!(wc_lines.len(), 5);
    let p5 = wc_lines[4].as_object().unwrap()["provenance"]
        .as_object()
        .unwrap();
    assert_eq!(p5["signer_kind"].as_str(), Some("working_copy"));
    assert_eq!(p5["trust_status"].as_str(), Some("unsaved"));
    assert!(matches!(p5["key_id"], JsonValue::Null));
    assert_eq!(p5["trusted"].as_bool(), Some(false));
    assert_eq!(p5["revoked"].as_bool(), Some(false));

    let buf = pqvcs_cli_runtime::run_context::OutputBuffer::new();
    let ctx = crate::commands::RunContext::without_directory(Presentation::plain())
        .with_output_buffers(
            buf.clone(),
            pqvcs_cli_runtime::run_context::OutputBuffer::new(),
        );
    let mut writer = ctx.paged_writer();
    stream_annotate_human(
        &prepared,
        Presentation::plain(),
        pqvcs_cli_core::prefs::DiffSyntaxMode::Auto,
        &mut writer,
    )
    .unwrap();
    writer.finish().unwrap();
    let wc_human = String::from_utf8_lossy(&buf.take_bytes()).into_owned();
    let wc_human_lines: Vec<&str> = wc_human.lines().collect();
    assert_eq!(wc_human_lines.len(), 5);
    assert!(
        wc_human_lines[4].contains("[WC]"),
        "unsaved line should show [WC]: {}",
        wc_human_lines[4]
    );
}
