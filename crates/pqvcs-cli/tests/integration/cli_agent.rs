//! `ord agent` integration tests (Requirement 13).
//!
//! The repositories are built through the library in the same shape the
//! commands write, and the child records its operation with the real `ord
//! save` through the agent environment. The outer command under test is
//! always the real `ord` binary.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pqvcs_cli::keys::{current_signer, device_signer, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::proof::{self, AuthorityScope, CaptureInput};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{
    default_composite_algorithm, KeyPair, Profile, SecretKey, Signature, SECRET_KEY_TEXT_PREFIX,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    compute_use_key, op_type, sign_warrant, ActionType, AgentChangeWarrant, DelegationRecord,
    LocalOperationRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::common::{binary, git as git_test, Sor};

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn sor_with_private_key_dir(name: &str) -> Sor {
    let sor = Sor::new(name);
    set_mode(&sor.key_dir(), 0o700);
    sor
}

/// Builds a repository in `ord`'s working directory. Its init Operation is
/// signed by the same Device_Key the CLI will load from `PQVCS_KEY_DIR`, as a
/// real `ord init` leaves it.
fn init_repository(sor: &Sor) {
    let keys = KeyStore::file(sor.key_dir());
    let (secret, _) = keys
        .load_or_create(
            device_entry_name(default_composite_algorithm()),
            Profile::Default,
        )
        .unwrap();
    let device = secret.key_pair().unwrap();
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &Signer::Device(device),
        op_type::INIT,
        &view,
        &[rev],
        None,
    )
    .unwrap();
}

/// Every Operation as indexed.
fn indexed_ops(work: &Path) -> Vec<IndexedOp> {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    idx.ops().to_vec()
}

/// Every Local_Operation_Record in the Operation_Log.
fn operation_records(work: &Path) -> Vec<LocalOperationRecord> {
    // Polling must not recover a partially appended frame while the agent
    // holds the write lock. Read a stable snapshot without changing the log.
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (log, _) = OpLogFile::open_read_only(repo.dir().join("oplog")).unwrap();
    log.records()
        .iter()
        .map(|stored| {
            stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap()
        })
        .collect()
}

#[test]
fn reading_operation_records_leaves_an_incomplete_tail_untouched() {
    let sor = sor_with_private_key_dir("agent-log-read");
    init_repository(&sor);
    let work = sor.work();
    let path = work.join(".sor/oplog");
    {
        let _repo = Repo::open(&work, LockMode::Write).unwrap();
        let mut log = fs::OpenOptions::new().append(true).open(&path).unwrap();
        log.write_all(&[0, 0]).unwrap();
        log.sync_all().unwrap();
    }
    let before = fs::read(&path).unwrap();
    let records = operation_records(&work);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].operation_type, op_type::INIT);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!fs::read_dir(work.join(".sor")).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("oplog.discarded-")));
}

/// The Delegation stored for `run_hex`, and its Entry_ID.
fn read_delegation(work: &Path, run_hex: &str) -> (DelegationRecord, Vec<u8>) {
    let path = work.join(".sor/runs").join(run_hex).join("delegation");
    let bytes = fs::read(path).unwrap();
    let stored = StoredRecord::decode(&bytes).unwrap();
    let signed = stored.to_signed::<DelegationRecord>().unwrap();
    let id = signed.entry_id(HashAlgorithm::Sha384);
    (signed.decode_record().unwrap(), id)
}

/// A command running `ord agent` with this test binary as the child. The
/// child runs only `backend_agent::child_helper`, normally ignored so it never
/// runs by itself in the outer test suite.
fn agent_command(sor: &Sor, mode: &str) -> Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "tester", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper.into_os_string());
    for arg in [
        "backend_agent::child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(OsString::from(arg));
    }
    let mut command = sor.command(args);
    command
        .env("ORD_AGENT_CHILD_MODE", mode)
        .env("ORD_AGENT_CHILD_WORK", sor.work())
        .env("ORD_AGENT_CHILD_SCAN", sor.dir());
    command
}

/// Whether any regular file under `path` contains `needle`.
fn tree_contains(path: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.is_dir() {
            tree_contains(&path, needle)
        } else if meta.is_file() {
            fs::read(&path)
                .map(|bytes| {
                    needle.is_empty() || bytes.windows(needle.len()).any(|window| window == needle)
                })
                .unwrap_or(false)
        } else {
            false
        }
    })
}

/// Whether `bytes` contains `needle`.
fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || bytes.windows(needle.len()).any(|window| window == needle)
}

/// The child work expected of an agent: write a file and record it through
/// the agent environment. It also scans the whole test directory for the
/// secret key's hex while the key is still in its own environment, without
/// printing or storing that hex.
fn work_child(work: &Path) {
    let key_text = std::env::var(AGENT_KEY_VAR).unwrap();
    let run_hex = std::env::var(AGENT_RUN_VAR).unwrap();
    assert!(key_text.starts_with(SECRET_KEY_TEXT_PREFIX));
    assert_eq!(run_hex.len(), 32);
    let agent_pair = SecretKey::from_text(&key_text).unwrap().key_pair().unwrap();
    let (delegation, _) = read_delegation(work, &run_hex);
    assert_eq!(agent_pair.key_id(), delegation.agent_public_key.key_id());
    assert_eq!(hex::encode(&delegation.agent_run), run_hex);

    // The environment selects this run's Agent_Key. Check that directly
    // before dropping the read lock so a real `ord save` can take the write
    // lock for itself.
    {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        let store = KeyStore::device_default().unwrap();
        let signer = current_signer(&repo, &store, SystemClock.now()).unwrap();
        match &signer {
            Signer::Agent { key, .. } => assert_eq!(key.key_id(), agent_pair.key_id()),
            other => panic!("expected the agent signer, got {other:?}"),
        }
    }

    fs::write(work.join("agent-file.txt"), b"agent work\n").unwrap();
    let save = Command::new(binary())
        .args(["save", "-m", "child"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        save.status.success(),
        "ord save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    let scan = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let hexpart = key_text.strip_prefix(SECRET_KEY_TEXT_PREFIX).unwrap();
    assert!(
        !tree_contains(&scan, hexpart.as_bytes()),
        "the agent key's hex was written below {}",
        scan.display()
    );
}

/// Waits for `path` to appear, at most ten seconds.
fn wait_for_file(path: &Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A child that can be killed mid-run. It first waits for its write marker,
/// then writes one file and waits for its release marker.
fn sleeping_child() {
    let write_marker = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WRITE").unwrap());
    let release = PathBuf::from(std::env::var("ORD_AGENT_CHILD_RELEASE").unwrap());
    wait_for_file(&write_marker);
    let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
    fs::write(work.join("dead-file.txt"), b"dead run work\n").unwrap();
    wait_for_file(&release);
}

/// Digest the names and contents of every regular file below `root`.
fn tree_digest(root: &Path) -> String {
    fn collect(root: &Path, directory: &Path, rows: &mut Vec<String>) {
        if !directory.exists() {
            return;
        }
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                collect(root, &path, rows);
            } else if meta.is_file() {
                let bytes = if meta.len() == 0 {
                    Vec::new()
                } else {
                    fs::read(&path).unwrap()
                };
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                rows.push(format!(
                    "{relative}:{}",
                    hex::encode(HashAlgorithm::Sha384.digest(&bytes))
                ));
            }
        }
    }
    if !root.exists() {
        return "absent".to_owned();
    }
    let mut rows = Vec::new();
    collect(root, root, &mut rows);
    rows.sort();
    hex::encode(HashAlgorithm::Sha384.digest(rows.join("\n").as_bytes()))
}

fn git_probe(work: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(work)
        .output()
        .unwrap();
    if out.status.success() {
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    } else {
        format!("exit:{}", out.status.code().unwrap_or(-1))
    }
}

/// The durable and Git publication state the out-of-scope attempt must leave untouched.
fn mutation_oracle(work: &Path) -> String {
    let op_types = operation_records(work)
        .iter()
        .map(|record| record.operation_type.to_string())
        .collect::<Vec<_>>()
        .join(",");
    [
        format!("sor={}", tree_digest(&work.join(".sor"))),
        format!("ops={op_types}"),
        format!(
            "head={}",
            git_probe(work, &["rev-parse", "--verify", "HEAD"])
        ),
        format!(
            "refs={}",
            git_probe(work, &["for-each-ref", "--format=%(refname) %(objectname)"])
        ),
        format!(
            "commits={}",
            git_probe(work, &["rev-list", "--count", "--all"])
        ),
    ]
    .join("\n")
}

fn json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Positive then negative proof creation inside one live agent run. The
/// negative attempt reuses the positive warrant as the demo contract's scope
/// oracle and must leave every durable and Git publication byte untouched.
fn proof_scope_child(work: &Path) {
    let demo = work.join("demo");
    fs::create_dir_all(&demo).unwrap();
    fs::write(demo.join("allowed.txt"), b"accepted proof scope change\n").unwrap();
    let positive = Command::new(binary())
        .args(["proof", "create", "--json"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        positive.status.success(),
        "positive proof create failed: {}{}",
        String::from_utf8_lossy(&positive.stdout),
        String::from_utf8_lossy(&positive.stderr)
    );
    let positive_json = String::from_utf8(positive.stdout).unwrap();
    let warrant = json_string_field(&positive_json, "warrant_path")
        .expect("positive proof output carries warrant_path")
        .to_owned();
    assert!(work.join(&warrant).is_file());
    let proof = json_string_field(&positive_json, "proof_path")
        .expect("positive proof output carries proof_path")
        .to_owned();
    let verified = Command::new(binary())
        .args(["proof", "verify", &proof, "--json"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "fresh-process proof verification failed: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );

    let before = mutation_oracle(work);
    fs::write(demo.join("out-of-scope.txt"), b"first refused path\n").unwrap();
    fs::write(demo.join("zz-scope.txt"), b"second refused path\n").unwrap();
    let fault_dir = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let negative = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant", &warrant])
        .current_dir(work)
        // When the binary has fault injection, reaching even the first Git
        // export fault point would prove the refusal happened too late.
        .env("ORD_TEST_FAULT", "index-done")
        .env("ORD_TEST_FAULT_DIR", &fault_dir)
        .output()
        .unwrap();
    let _ = fs::remove_file(demo.join("out-of-scope.txt"));
    let _ = fs::remove_file(demo.join("zz-scope.txt"));
    assert!(
        !negative.status.success(),
        "out-of-scope proof create unexpectedly succeeded"
    );
    let refusal = String::from_utf8(negative.stdout).unwrap();
    for needle in [
        "\"schema\":\"pqvcs/proof-refusal/v1\"",
        "\"accepted\":false",
        "\"code\":\"ERR_ACW_SCOPE\"",
        "\"field\":\"warrant.paths\"",
        "\"path\":\"demo/out-of-scope.txt\"",
        "\"rule\":\"canonical-path-coverage\"",
        "\"expected_scope\":[\"demo/allowed.txt\"]",
        "reissue the agent change warrant with demo/out-of-scope.txt",
        "\"repository\":{\"status\":\"verified\"",
        "\"proposal\":{\"status\":\"verified\"",
        "\"policy\":{\"status\":\"verified\"",
        "\"warrant\":{\"status\":\"refused\"",
        "\"authorization\":{\"status\":\"not_checked\"",
        "\"integration\":{\"status\":\"not_checked\"",
        "\"durability\":{\"status\":\"not_checked\"",
        "\"publication\":{\"status\":\"not_checked\"",
    ] {
        assert!(refusal.contains(needle), "missing {needle}: {refusal}");
    }
    assert!(!refusal.contains("\"proof_path\""), "{refusal}");
    assert!(!refusal.contains("\"proof_digest\""), "{refusal}");
    assert_eq!(mutation_oracle(work), before);
    assert!(!fault_dir.join("index-done.reached").exists());
}

fn assert_warrant_rejected(
    work: &Path,
    warrant_path: &Path,
    out_ocp: &Path,
    before: &str,
    expected_stderr: &str,
    label: &str,
) {
    let out = Command::new(binary())
        .args(["proof", "create", "--json", "--warrant"])
        .arg(warrant_path)
        .arg("--output")
        .arg(out_ocp)
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "{label}: expected rejection, got success: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(expected_stderr),
        "{label}: expected stderr containing {expected_stderr:?}, got: {stderr}"
    );
    assert!(
        !out_ocp.exists(),
        "{label}: proof bundle {} must not be written on rejection",
        out_ocp.display()
    );
    assert_eq!(
        mutation_oracle(work),
        before,
        "{label}: repository mutated on rejection"
    );
}

fn write_warrant(path: &Path, stored: &StoredRecord) {
    fs::write(path, stored.encode().unwrap()).unwrap();
}

/// Tests full kernel warrant enforcement inside a live agent run: corrupted
/// signatures, wrong delegator/agent keys, expired windows, and replayed nonces
/// must all be rejected before any `.sor` mutation or `.ocp` output.
fn proof_warrant_enforcement_child(work: &Path) {
    let demo = work.join("demo");
    fs::create_dir_all(&demo).unwrap();
    fs::write(demo.join("allowed.txt"), b"first accepted change\n").unwrap();

    let positive = Command::new(binary())
        .args(["proof", "create", "--json"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        positive.status.success(),
        "baseline proof create failed: {}{}",
        String::from_utf8_lossy(&positive.stdout),
        String::from_utf8_lossy(&positive.stderr)
    );
    let positive_json = String::from_utf8(positive.stdout).unwrap();
    let baseline_warrant_rel = json_string_field(&positive_json, "warrant_path")
        .expect("baseline proof output carries warrant_path")
        .to_owned();
    let baseline_warrant_path = work.join(&baseline_warrant_rel);
    let baseline_stored = StoredRecord::decode(&fs::read(&baseline_warrant_path).unwrap()).unwrap();
    let baseline_warrant = baseline_stored
        .to_signed::<AgentChangeWarrant>()
        .unwrap()
        .decode_record()
        .unwrap();

    // Create a second pending change to the same allowed path so every negative
    // test below isolates the exact cryptographic/policy check under test.
    fs::write(demo.join("allowed.txt"), b"second pending change\n").unwrap();

    let (profile, device_key, valid_template) = {
        let repo = Repo::open(work, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::device_default().unwrap();
        let now = SystemClock.now();
        let signer = current_signer(&repo, &key_store, now).unwrap();
        let mut notice = Vec::new();
        let Signer::Device(device_key) = device_signer(&repo, &key_store, &mut notice).unwrap()
        else {
            panic!("expected device key");
        };
        let Signer::Agent {
            key: ref agent_key,
            ref delegation,
            ref delegation_id,
            run,
        } = signer
        else {
            panic!("expected agent signer");
        };
        let authority = AuthorityScope {
            authority_domain: repo.config().repository,
            authority_journal_id: repo.config().repository,
            target_log_id: repo.config().repository,
        };
        let input = CaptureInput {
            authority,
            signer: &signer,
            intent: b"ord proof create",
        };
        let (captured, _overlay) =
            proof::capture_working_copy_ephemeral(&repo, &idx, &[], input, repo.store()).unwrap();
        let snapshot = &captured.snapshot;
        let policy_id: [u8; 48] = repo
            .config()
            .hash
            .digest(&repo.config().repository)
            .try_into()
            .unwrap();
        let policy = proof::capture_policy(proof::PolicyEvidenceInput {
            policy_id,
            epoch: 0,
            version: 1,
            bytes: b"pqvcs/local-agent-policy/v1\nallow=Land\n",
            evidence_object_id: None,
            rule_decisions: &[],
        })
        .unwrap();
        let delegation_record = delegation.decode_record().unwrap();
        let target = if snapshot.repository.git.branch.is_empty() {
            b"local".to_vec()
        } else {
            snapshot.repository.git.branch.clone()
        };
        let proposal_id =
            ObjectId::from_digest(HashAlgorithm::Sha384, &snapshot.proposal.proposal_digest)
                .unwrap();
        let nonce = ChangeId::random().unwrap().0.to_vec();
        let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
        let use_key = compute_use_key(
            HashAlgorithm::Sha384,
            &repo.config().repository,
            &warrant_id,
            &proposal_id,
        )
        .unwrap();
        let template = AgentChangeWarrant {
            warrant_id,
            nonce,
            repository: repo.config().repository.to_vec(),
            branch_or_target: target,
            run: run.to_vec(),
            delegation: delegation_id.clone(),
            agent_key: agent_key.key_id(),
            delegator_key: device_key.key_id(),
            action: ActionType::Land,
            paths: snapshot.proposal.paths.clone(),
            previous_revision: ObjectId::from_digest(
                HashAlgorithm::Sha384,
                &snapshot.repository.previous_revision,
            )
            .unwrap(),
            previous_tree: ObjectId::from_digest(
                HashAlgorithm::Sha384,
                &snapshot.repository.previous_tree,
            )
            .unwrap(),
            proposal: proposal_id,
            policy_digest: ObjectId::from_digest(
                HashAlgorithm::Sha384,
                &policy.fields.policy_digest,
            )
            .unwrap(),
            policy_epoch: policy.fields.epoch,
            not_before: now,
            expiry: delegation_record.expiry.min(now.saturating_add(300_000)),
            maximum_one_use_window: 300_000,
            use_key,
        };
        (repo.config().profile, device_key, template)
    };

    let scratch = PathBuf::from(std::env::var("ORD_AGENT_CHILD_SCAN").unwrap());
    let before = mutation_oracle(work);

    // 1. Forged warrant with patched not_before=1, expiry=2 and all-zero signature.
    let mut forged = valid_template.clone();
    forged.not_before = 1;
    forged.expiry = 2;
    let mut forged_stored =
        StoredRecord::from_signed(&sign_warrant(&forged, &device_key, profile).unwrap());
    let zero_sig_len = forged_stored.signature.bytes().len();
    forged_stored.signature =
        Signature::new(forged_stored.signature.alg(), vec![0u8; zero_sig_len]);
    let forged_path = scratch.join("forged-zero-sig.acw");
    write_warrant(&forged_path, &forged_stored);
    assert_warrant_rejected(
        work,
        &forged_path,
        &scratch.join("forged-zero-sig.ocp"),
        &before,
        "warrant device signature verification failed",
        "zeroed signature",
    );

    // 2. Corrupted signature on an otherwise valid warrant.
    let mut bad_sig_stored =
        StoredRecord::from_signed(&sign_warrant(&valid_template, &device_key, profile).unwrap());
    let mut bad_sig_bytes = bad_sig_stored.signature.bytes().to_vec();
    bad_sig_bytes[0] ^= 0xff;
    bad_sig_stored.signature = Signature::new(bad_sig_stored.signature.alg(), bad_sig_bytes);
    let bad_sig_path = scratch.join("corrupted-sig.acw");
    write_warrant(&bad_sig_path, &bad_sig_stored);
    assert_warrant_rejected(
        work,
        &bad_sig_path,
        &scratch.join("corrupted-sig.ocp"),
        &before,
        "warrant device signature verification failed",
        "corrupted signature",
    );

    // 3. Wrong delegator key.
    let wrong_device = KeyPair::generate(profile).unwrap();
    let mut wrong_delegator = valid_template.clone();
    wrong_delegator.delegator_key = wrong_device.key_id();
    let wrong_delegator_stored =
        StoredRecord::from_signed(&sign_warrant(&wrong_delegator, &wrong_device, profile).unwrap());
    let wrong_delegator_path = scratch.join("wrong-delegator.acw");
    write_warrant(&wrong_delegator_path, &wrong_delegator_stored);
    assert_warrant_rejected(
        work,
        &wrong_delegator_path,
        &scratch.join("wrong-delegator.ocp"),
        &before,
        "warrant device signature verification failed",
        "wrong delegator key",
    );

    // 4. Wrong agent key (signed by the real device key).
    let wrong_agent = KeyPair::generate(profile).unwrap();
    let mut wrong_agent_warrant = valid_template.clone();
    wrong_agent_warrant.agent_key = wrong_agent.key_id();
    let wrong_agent_stored = StoredRecord::from_signed(
        &sign_warrant(&wrong_agent_warrant, &device_key, profile).unwrap(),
    );
    let wrong_agent_path = scratch.join("wrong-agent.acw");
    write_warrant(&wrong_agent_path, &wrong_agent_stored);
    assert_warrant_rejected(
        work,
        &wrong_agent_path,
        &scratch.join("wrong-agent.ocp"),
        &before,
        "warrant key binding mismatch",
        "wrong agent key",
    );

    // 5. Expired validity window (signed by the real device key).
    let mut expired = valid_template.clone();
    expired.not_before = 1;
    expired.expiry = 2;
    let expired_stored =
        StoredRecord::from_signed(&sign_warrant(&expired, &device_key, profile).unwrap());
    let expired_path = scratch.join("expired.acw");
    write_warrant(&expired_path, &expired_stored);
    assert_warrant_rejected(
        work,
        &expired_path,
        &scratch.join("expired.ocp"),
        &before,
        "proof creation failed:",
        "expired window",
    );

    // 6. Replayed nonce in a freshly device-signed warrant.
    let mut replayed_nonce = valid_template.clone();
    replayed_nonce.nonce = baseline_warrant.nonce.clone();
    let replayed_nonce_stored =
        StoredRecord::from_signed(&sign_warrant(&replayed_nonce, &device_key, profile).unwrap());
    let replayed_nonce_path = scratch.join("replayed-nonce.acw");
    write_warrant(&replayed_nonce_path, &replayed_nonce_stored);
    assert_warrant_rejected(
        work,
        &replayed_nonce_path,
        &scratch.join("replayed-nonce.ocp"),
        &before,
        "warrant was already used",
        "replayed nonce",
    );

    // 7. Replayed original consumed warrant file directly.
    assert_warrant_rejected(
        work,
        &baseline_warrant_path,
        &scratch.join("replayed-original.ocp"),
        &before,
        "warrant was already used",
        "replayed original warrant",
    );

    // 8. Control check: auto-minted valid agent warrant for the pending change succeeds.
    let valid_ocp = scratch.join("valid.ocp");
    let accepted = Command::new(binary())
        .args(["proof", "create", "--json", "--output"])
        .arg(&valid_ocp)
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        accepted.status.success(),
        "valid auto-minted warrant unexpectedly failed: {}{}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );
    let accepted_json = String::from_utf8(accepted.stdout).unwrap();
    assert!(
        accepted_json.contains("\"accepted\":true"),
        "{accepted_json}"
    );
    assert!(accepted_json.contains("\"code\":\"OK\""), "{accepted_json}");
    assert!(valid_ocp.is_file());
}

fn proof_local_target_child(work: &Path) {
    fs::write(work.join("standalone.txt"), b"standalone agent proof\n").unwrap();
    let out = Command::new(binary())
        .args(["proof", "create", "--json"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "standalone agent proof create failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The agent command's child. It is ignored in the outer run; `ord agent`
/// invokes it through this test binary with `--ignored`.
#[test]
#[ignore]
fn child_helper() {
    let Ok(mode) = std::env::var("ORD_AGENT_CHILD_MODE") else {
        return;
    };
    match mode.as_str() {
        "work" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            work_child(&work);
        }
        "sleep" => sleeping_child(),
        "idle" => {}
        "proof-scope" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_scope_child(&work);
        }
        "proof-warrant-enforcement" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_warrant_enforcement_child(&work);
        }
        "proof-local-target" => {
            let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
            proof_local_target_child(&work);
        }
        other => panic!("unknown child mode {other}"),
    }
    if let Ok(code) = std::env::var("ORD_AGENT_CHILD_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}

#[test]
fn agent_child_operations_are_agent_signed_and_the_delegation_is_stored() {
    let sor = sor_with_private_key_dir("agent-run");
    init_repository(&sor);
    let out = agent_command(&sor, "work").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let work = sor.work();
    let ops = indexed_ops(&work);
    assert_eq!(ops[0].op_type, op_type::INIT);
    assert_eq!(ops[1].op_type, op_type::RUN_START);
    assert_eq!(ops.last().unwrap().op_type, op_type::RUN_END);
    let start = &ops[1];
    let run = start.run.clone().unwrap();
    let middle = &ops[2..ops.len() - 1];
    assert!(!middle.is_empty());
    for op in middle.iter().chain(ops.last()) {
        assert_eq!(op.run, Some(run.clone()));
        assert_eq!(op.signer, start.signer);
    }
    assert!(middle.iter().any(|op| !op.created.is_empty()));
    assert_eq!(middle.len(), 2);
    assert_eq!(middle.first().unwrap().op_type, op_type::SNAPSHOT);
    assert_eq!(middle.last().unwrap().op_type, op_type::SAVE);
    assert!(work
        .join(".sor/signers")
        .join(hex::encode(start.signer.as_bytes()))
        .is_file());

    let run_hex = hex::encode(&run);
    assert!(work
        .join(".sor/runs")
        .join(&run_hex)
        .join("active")
        .is_file());
    let (delegation, delegation_id) = read_delegation(&work, &run_hex);
    assert_eq!(delegation.workload, b"local:tester");
    assert_eq!(delegation.agent_run, run);
    assert_eq!(delegation.expiry - delegation.not_before, 3_600_000);
    assert_eq!(delegation.scopes.len(), 1);
    assert_eq!(delegation.scopes[0].patterns, vec![b"**".to_vec()]);
    assert_eq!(delegation.scopes[0].actions, vec![ActionType::Land]);
    let repo = Repo::open(&work, LockMode::Read).unwrap();
    assert_eq!(delegation.scopes[0].repository, repo.config().repository);
    drop(repo);

    let records = operation_records(&work);
    for (position, record) in records.iter().enumerate().skip(1) {
        assert_eq!(
            record.delegation.as_deref(),
            Some(delegation_id.as_slice()),
            "operation {position}"
        );
        assert_eq!(record.agent_run.as_deref(), Some(run.as_slice()));
        assert!(delegation.not_before <= record.client_time);
        assert!(record.client_time < delegation.expiry);
    }
    let output = [out.stdout, out.stderr].concat();
    assert!(!contains(&output, SECRET_KEY_TEXT_PREFIX.as_bytes()));
}

#[test]
fn agent_exit_status_is_the_childs_and_the_end_is_recorded() {
    let sor = sor_with_private_key_dir("agent-exit");
    init_repository(&sor);
    let mut command = agent_command(&sor, "work");
    command.env("ORD_AGENT_CHILD_EXIT", "7");
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(7));
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
}

/// Waits until `condition` holds, at most ten seconds.
fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_live_run_is_left_alone_and_a_dead_run_is_closed_device_signed() {
    let sor = sor_with_private_key_dir("agent-dead");
    init_repository(&sor);
    let write_marker = sor.dir().join("child-write");
    let release = sor.dir().join("child-release");
    let mut first_command = agent_command(&sor, "sleep");
    first_command
        .env("ORD_AGENT_CHILD_WRITE", &write_marker)
        .env("ORD_AGENT_CHILD_RELEASE", &release);
    first_command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut first = first_command.spawn().unwrap();
    let work = sor.work();
    wait_until("the first run start", || {
        operation_records(&work)
            .iter()
            .any(|op| op.operation_type == op_type::RUN_START)
    });

    // While the wrapper holds `active`, another writing command leaves the
    // run alone.
    let second = agent_command(&sor, "idle").output().unwrap();
    assert_eq!(
        second.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(!indexed_ops(&work)
        .iter()
        .any(|op| op.op_type == op_type::RUN_CLOSED));

    // The child writes only after that live-run check, then the wrapper dies
    // before it can record the end Operation.
    fs::write(&write_marker, b"write\n").unwrap();
    wait_for_file(&work.join("dead-file.txt"));
    first.kill().unwrap();
    first.wait().unwrap();

    fs::write(&release, b"release\n").unwrap();
    let third = sor.run(vec!["status"]);
    assert_eq!(
        third.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&third.stderr)
    );
    let ops = indexed_ops(&work);
    let starts: Vec<&IndexedOp> = ops
        .iter()
        .filter(|op| op.op_type == op_type::RUN_START)
        .collect();
    assert_eq!(starts.len(), 2);
    let closed: Vec<&IndexedOp> = ops
        .iter()
        .filter(|op| op.op_type == op_type::RUN_CLOSED)
        .collect();
    assert_eq!(closed.len(), 1);
    let closed = closed[0];
    assert_eq!(closed.second_input, Some(starts[0].op_id.clone()));
    assert!(
        closed.run.is_none(),
        "a run closed Operation is Device-signed"
    );
    assert_eq!(closed.created.len(), 1, "the dead child's file is recorded");
}

#[test]
fn agent_proof_create_out_of_scope_refuses_before_mutation() {
    let sor = sor_with_private_key_dir("agent-proof-acw-scope");
    git_test::init_git(&sor, "false");
    let init = git_test::sor_command(&sor, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&sor, "proof-scope");
    git_test::isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}
stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let types: Vec<u64> = indexed_ops(&sor.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END));
    assert!(types.contains(&op_type::SAVE));
}

#[test]
fn agent_proof_create_enforces_kernel_warrant_verification_before_mutation() {
    let sor = sor_with_private_key_dir("agent-proof-warrant-enforcement");
    git_test::init_git(&sor, "false");
    let init = git_test::sor_command(&sor, &["init"]).output().unwrap();
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut command = agent_command(&sor, "proof-warrant-enforcement");
    git_test::isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}
stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn agent_proof_create_standalone_local_target_succeeds() {
    let sor = sor_with_private_key_dir("agent-proof-local-target");
    init_repository(&sor);
    let out = agent_command(&sor, "proof-local-target").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}
stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn nested_agent_is_refused_before_touching_the_repository() {
    let sor = sor_with_private_key_dir("agent-nested");
    let mut command = sor.command(vec![
        "agent", "--name", "tester", "--hours", "1", "--", "cmd",
    ]);
    command
        .env(AGENT_RUN_VAR, "00000000000000000000000000000000")
        .env(AGENT_KEY_VAR, "not-a-real-key");
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ord agent cannot start inside an agent run"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn empty_agent_placeholders_allow_a_new_run() {
    let sor = sor_with_private_key_dir("agent-empty-placeholders");
    init_repository(&sor);
    let out = agent_command(&sor, "idle")
        .env(AGENT_RUN_VAR, "")
        .env(AGENT_KEY_VAR, "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hours_zero_and_over_one_week_are_refused_before_anything_is_written() {
    let sor = sor_with_private_key_dir("agent-hours");
    for hours in ["0", "169"] {
        let out = sor.run(vec![
            "agent".to_string(),
            "--hours".to_string(),
            hours.to_string(),
            "--".to_string(),
            "definitely-not-a-program".to_string(),
        ]);
        assert_eq!(out.status.code(), Some(1), "hours {hours}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--hours"),
            "hours {hours}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(fs::read_dir(sor.key_dir()).unwrap().count(), 0);
}
