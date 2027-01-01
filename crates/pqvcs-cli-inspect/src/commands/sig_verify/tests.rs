use std::fs;

use pqvcs_cli_engine::commands::RunContext;
use pqvcs_cli_runtime::run_context::OutputBuffer;
use pqvcs_cli_runtime::trust::{local_store_path, ScopeStore};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    op_type, DelegationRecord, DelegationScope, LocalOperationRecord, PublicKeyFile, SignedRecord,
    StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;

use crate::commands::log::{log, GraphStyleArg, LogArgs, LogFormat};
use crate::commands::show::{show, ShowArgs};
use crate::ops::test_support::{fixture, init};
use crate::term::Presentation;

fn parse_json(s: &str) -> JsonValue {
    let opts = ParseOptions {
        max_depth: 32,
        duplicate_keys: DuplicateKeyPolicy::Overwrite,
        surrogates: SurrogatePolicy::Reject,
        leading_zeros: LeadingZeroPolicy::Allow,
        numbers: NumberMode::IntU64OrI64,
    };
    parse_with_options(s, opts).expect("valid JSON")
}

fn run_log(dir: &std::path::Path, show_signature: bool, json: bool) -> String {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::resolve_from(dir, &[], None)
        .expect("resolve context")
        .with_presentation(Presentation::plain())
        .with_output_buffers(stdout.clone(), stderr)
        .with_json(json);
    let args = LogArgs {
        count: Some(5),
        ops: false,
        revision: None,
        all: false,
        no_graph: true,
        graph_style: GraphStyleArg::Auto,
        format: LogFormat::Text,
        grep: None,
        pickaxe: None,
        diff_regex: None,
        author: None,
        template: None,
        op_type: None,
        since: None,
        until: None,
        stat: false,
        name_status: false,
        patch: false,
        whitespace: crate::commands::diff::DiffWhitespaceArgs::default(),
        no_patch: false,
        line_ranges: vec![],
        reverse: false,
        follow: false,
        find_renames: None,
        show_signature,
        ..LogArgs::default()
    };
    log(&args, &ctx).expect("ord log");
    String::from_utf8(stdout.take_bytes()).expect("utf8")
}

fn run_show(dir: &std::path::Path, show_signature: bool, json: bool) -> String {
    run_show_rev(dir, None, show_signature, json)
}

fn run_show_rev(
    dir: &std::path::Path,
    revision: Option<&str>,
    show_signature: bool,
    json: bool,
) -> String {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::resolve_from(dir, &[], None)
        .expect("resolve context")
        .with_presentation(Presentation::plain())
        .with_output_buffers(stdout.clone(), stderr)
        .with_json(json);
    let args = ShowArgs {
        revision: revision.map(str::to_owned),
        show_signature,
        ..ShowArgs::default()
    };
    show(&args, &ctx).expect("ord show");
    String::from_utf8(stdout.take_bytes()).expect("utf8")
}

#[test]
fn valid_commit_verifies_in_log_and_show_human_and_json() {
    let mut f = fixture();
    let _rev = init(&mut f);
    let work_dir = f.repo.root().to_path_buf();
    let trust_path = local_store_path(&f.repo);
    let device_key_id = f.device.key().key_id();
    let _keep_dir = f._dir;
    drop(f.repo);

    // Untrusted by default, --show-signature verifies signature.
    let log_human = run_log(&work_dir, true, false);
    assert!(log_human.contains("[untrusted]"), "got: {log_human}");
    assert!(log_human.contains("[verified]"), "got: {log_human}");

    let show_human = run_show(&work_dir, true, false);
    assert!(show_human.contains("[untrusted]"), "got: {show_human}");
    assert!(show_human.contains("[verified]"), "got: {show_human}");
    assert!(show_human.contains("Signature:"), "got: {show_human}");

    // Mark signer as trusted in repo-local TrustStore.
    let mut store = ScopeStore::default();
    store
        .set_trusted(device_key_id, Some("alice".to_owned()))
        .unwrap();
    store.save(&trust_path, false).unwrap();

    let log_trusted = run_log(&work_dir, true, false);
    assert!(log_trusted.contains("[trusted]"), "got: {log_trusted}");
    assert!(log_trusted.contains("[verified]"), "got: {log_trusted}");

    // JSON output includes structured trust and signature objects.
    let log_json_raw = run_log(&work_dir, true, true);
    let log_json = parse_json(&log_json_raw);
    let revs = log_json
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("revisions"))
        .and_then(JsonValue::as_array)
        .expect("revisions");
    let first = revs[0].as_object().expect("rev object");
    assert_eq!(
        first
            .get("trust")
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("status"))
            .and_then(JsonValue::as_str),
        Some("trusted")
    );
    assert_eq!(
        first
            .get("signature")
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("status"))
            .and_then(JsonValue::as_str),
        Some("verified")
    );

    let show_json_raw = run_show(&work_dir, true, true);
    let show_json = parse_json(&show_json_raw);
    let sdata = show_json
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .expect("show data");
    assert_eq!(
        sdata
            .get("trust")
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("status"))
            .and_then(JsonValue::as_str),
        Some("trusted")
    );
    assert_eq!(
        sdata
            .get("signature")
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("status"))
            .and_then(JsonValue::as_str),
        Some("verified")
    );
}

#[test]
fn revoked_key_surfaces_without_and_with_show_signature() {
    let mut f = fixture();
    let _rev = init(&mut f);
    let work_dir = f.repo.root().to_path_buf();
    let trust_path = local_store_path(&f.repo);
    let device_key_id = f.device.key().key_id();
    let _keep_dir = f._dir;
    drop(f.repo);

    let mut store = ScopeStore::default();
    store
        .set_revoked(device_key_id, Some("laptop-lost".to_owned()), None)
        .unwrap();
    store.save(&trust_path, false).unwrap();

    // Without --show-signature: fast path still surfaces [revoked: laptop-lost] and omits signature JSON.
    let log_fast = run_log(&work_dir, false, false);
    assert!(
        log_fast.contains("[revoked: laptop-lost]"),
        "got: {log_fast}"
    );
    assert!(!log_fast.contains("[verified]"), "got: {log_fast}");

    let log_fast_json = parse_json(&run_log(&work_dir, false, true));
    let rev0 = log_fast_json
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("revisions"))
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .as_object()
        .unwrap();
    assert_eq!(
        rev0.get("trust")
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("status"))
            .and_then(JsonValue::as_str),
        Some("revoked")
    );
    assert!(
        rev0.get("signature").is_none(),
        "fast path must not run signature verification"
    );

    // With --show-signature: surfaces both [revoked: laptop-lost] and [verified].
    let show_sig = run_show(&work_dir, true, false);
    assert!(
        show_sig.contains("[revoked: laptop-lost]"),
        "got: {show_sig}"
    );
    assert!(show_sig.contains("[verified]"), "got: {show_sig}");
}

#[test]
fn tampered_signer_key_or_signature_reports_invalid() {
    let mut f = fixture();
    let _rev = init(&mut f);
    let work_dir = f.repo.root().to_path_buf();
    let signer_path = f
        .repo
        .dir()
        .join("signers")
        .join(hex::encode(f.device.key().key_id().as_bytes()));
    let _keep_dir = f._dir;
    drop(f.repo);

    // Replace the signer's public key file with a different key (tampered fixture).
    let (other_key, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let pk_file = PublicKeyFile {
        key: other_key.public().clone(),
    }
    .encode()
    .unwrap();
    fs::write(&signer_path, pk_file).unwrap();

    let log_out = run_log(&work_dir, true, false);
    assert!(log_out.contains("[invalid]"), "got: {log_out}");

    let show_out = run_show(&work_dir, true, false);
    assert!(show_out.contains("[invalid]"), "got: {show_out}");

    let show_json = parse_json(&run_show(&work_dir, true, true));
    let sig_obj = show_json
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("signature"))
        .and_then(JsonValue::as_object)
        .expect("signature object");
    assert_eq!(
        sig_obj.get("status").and_then(JsonValue::as_str),
        Some("invalid")
    );
    assert!(sig_obj.get("error").and_then(JsonValue::as_str).is_some());
}

#[test]
fn agent_delegated_commit_verifies_chain_and_detects_tampering() {
    let mut f = fixture();
    let parent = init(&mut f);
    let work_dir = f.repo.root().to_path_buf();
    let device_key_id = f.device.key().key_id();

    // Create an agent key + signed DelegationRecord from f.device.
    let (agent_key, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let run_id = [0x42u8; 16];
    let del_rec = DelegationRecord {
        delegator: device_key_id,
        agent_public_key: agent_key.public().clone(),
        agent_run: run_id.to_vec(),
        workload: b"ci-bot".to_vec(),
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
    let del_path = del_dir.join("delegation");
    fs::write(
        &del_path,
        StoredRecord::from_signed(&signed_del).encode().unwrap(),
    )
    .unwrap();

    // Create a revision signed by the agent key referencing the delegation.
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![parent],
        predecessors: Vec::new(),
        tree: empty_tree,
        description: b"agent commit".to_vec(),
        time: 50_000,
    };
    let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![(b"main".to_vec(), rev.clone())]).unwrap();
    let view_id = f.repo.store().put(&view.encode().unwrap()).unwrap();
    let op_rec = LocalOperationRecord {
        repository: f.repo.config().repository.to_vec(),
        previous: Vec::new(),
        operation_type: op_type::SNAPSHOT,
        inputs: Vec::new(),
        outputs: vec![view_id, rev],
        client_time: 50_000,
        signer: agent_key.key_id(),
        delegation: Some(del_id),
        agent_run: Some(run_id.to_vec()),
    };
    let signed_op = SignedRecord::sign(&op_rec, &agent_key, Profile::Default).unwrap();
    let (mut oplog, _) = OpLogFile::open(f.repo.dir().join("oplog")).unwrap();
    oplog
        .append(&StoredRecord::from_signed(&signed_op))
        .unwrap();
    drop(oplog);
    let _keep_dir = f._dir;
    drop(f.repo);

    // Valid agent delegation chain verifies in both ord show and ord log!
    let show_json = parse_json(&run_show_rev(&work_dir, Some("main"), true, true));
    let sig_obj = show_json
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("signature"))
        .and_then(JsonValue::as_object)
        .expect("signature object");
    assert_eq!(
        sig_obj.get("status").and_then(JsonValue::as_str),
        Some("verified")
    );
    assert_eq!(
        sig_obj.get("delegated_by").and_then(JsonValue::as_str),
        Some(hex::encode(device_key_id.as_bytes()).as_str())
    );

    let log_human = run_log(&work_dir, true, false);
    assert!(log_human.contains("[verified]"), "got: {log_human}");

    // Tampering with the delegation file causes [invalid]!
    fs::write(&del_path, b"corrupted delegation bytes").unwrap();
    let bad_show = run_show_rev(&work_dir, Some("main"), true, false);
    assert!(bad_show.contains("[invalid]"), "got: {bad_show}");
}
