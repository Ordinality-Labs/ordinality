//! CLI integration tests for `ord provenance` and opt-in Git provenance trailers.

use std::fs;
use std::process::Output;

use pqvcs_cli::commands::provenance::ADVISORY_NOTE;
use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::common::OrdHarness;
use crate::git_common::init_git;

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn key_store(sor: &OrdHarness) -> KeyStore {
    let dir = sor.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    let id = idx.current_view().unwrap();
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16], workload: &[u8]) -> Signer {
    let Signer::Device(device_key) = device else {
        panic!("expected device signer");
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let signed = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    publish_delegation(repo, &run, &signed, device_key.public()).unwrap();
    Signer::Agent {
        key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    }
}

/// Records one saved agent revision modifying `file_name` with `content` and
/// `message` inside a complete `RUN_START` .. `RUN_END` agent run.
fn record_agent_save(
    sor: &OrdHarness,
    run: [u8; 16],
    workload: &[u8],
    file_name: &str,
    content: &[u8],
    message: &[u8],
) -> String {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let agent = agent_signer(&repo, &device, run, workload);
    let agent_key_hex = hex::encode(agent.key().key_id().as_bytes());

    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();

    fs::write(sor.work().join(file_name), content).unwrap();
    scan::snapshot(&repo, &mut idx, &agent).unwrap();

    // Describe the working copy and start a new working-copy change (like `ord save`).
    let view = current_view(&repo, &idx);
    let mut wc = Change::decode(
        &repo
            .store()
            .get(view.working_copy(repo.workspace()).unwrap())
            .unwrap(),
    )
    .unwrap();
    wc.description = message.to_vec();
    let saved_rev = repo.store().put(&wc.encode().unwrap()).unwrap();
    let next_wc = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![saved_rev.clone()],
        predecessors: vec![],
        tree: wc.tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let next_rev = repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), view.branches().to_vec()).unwrap();
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::SAVE,
        &next_view,
        &[saved_rev, next_rev],
        None,
    )
    .unwrap();

    let view = current_view(&repo, &idx);
    record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    agent_key_hex
}

#[test]
fn provenance_summarizes_human_and_agent_revisions_in_text_markdown_and_json() {
    let sor = OrdHarness::new("provenance-range");
    let _ = key_store(&sor);
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Base commit on `main`.
    fs::write(sor.work().join("base.txt"), b"base\n").unwrap();
    let save_base = sor.run(["save", "-m", "base commit"]);
    assert_eq!(save_base.status.code(), Some(0), "{}", stderr(&save_base));

    let base_rev = {
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = current_view(&repo, &idx);
        let wc = Change::decode(
            &repo
                .store()
                .get(view.working_copy(repo.workspace()).unwrap())
                .unwrap(),
        )
        .unwrap();
        wc.parents[0].clone()
    };

    // Human revision after `main`.
    fs::write(sor.work().join("human.txt"), b"human change\n").unwrap();
    let save_human = sor.run(["save", "-m", "human *feature*"]);
    assert_eq!(save_human.status.code(), Some(0), "{}", stderr(&save_human));

    // Point a `main` branch at `base_rev` so `main..@` covers both human and agent work.
    let device_key_hex = {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let keys = key_store(&sor);
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        let view = current_view(&repo, &idx);
        let wc = Change::decode(
            &repo
                .store()
                .get(view.working_copy(repo.workspace()).unwrap())
                .unwrap(),
        )
        .unwrap();
        let next_wc = Change {
            id: ChangeId::random().unwrap(),
            parents: wc.parents,
            predecessors: vec![],
            tree: wc.tree,
            description: vec![],
            time: SystemClock.now(),
        };
        let next_wc_id = repo.store().put(&next_wc.encode().unwrap()).unwrap();
        let updated_view =
            View::new(next_wc_id.clone(), vec![(b"main".to_vec(), base_rev)]).unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::SNAPSHOT,
            &updated_view,
            &[next_wc_id],
            None,
        )
        .unwrap();
        hex::encode(device.key().key_id().as_bytes())
    };
    let device_prefix = &device_key_hex[..12];

    // Agent run revision after `main`.
    let run = [0x42; 16];
    let run_hex = hex::encode(run);
    let agent_key_hex = record_agent_save(
        &sor,
        run,
        b"local:helper_[1]",
        "agent.txt",
        b"agent change\n",
        b"agent `fix`",
    );
    let agent_prefix = &agent_key_hex[..12];

    // Text format (default).
    let text_out = sor.run(["provenance", "main..@"]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr(&text_out));
    let text = stdout(&text_out);
    assert!(text.contains("Provenance for main..@"), "{text}");
    assert!(text.contains("Verification: verified offline"), "{text}");
    assert!(text.contains(ADVISORY_NOTE), "{text}");
    assert!(text.contains(device_prefix), "{text}");
    assert!(text.contains("human.txt"), "{text}");
    assert!(text.contains(&run_hex), "{text}");
    assert!(text.contains(agent_prefix), "{text}");
    assert!(text.contains("local:helper_[1]"), "{text}");
    assert!(text.contains("agent.txt"), "{text}");

    // Markdown format escapes untrusted descriptions and workload names.
    let md_out = sor.run(["provenance", "main..@", "--format", "markdown"]);
    assert_eq!(md_out.status.code(), Some(0), "{}", stderr(&md_out));
    let md = stdout(&md_out);
    assert!(md.contains("## Provenance Summary (main..@)"), "{md}");
    assert!(md.contains("### Human Signers"), "{md}");
    assert!(md.contains("### Agent Runs"), "{md}");
    assert!(md.contains(ADVISORY_NOTE), "{md}");
    assert!(md.contains("human \\*feature\\*"), "{md}");
    assert!(md.contains("agent \\`fix\\`"), "{md}");
    assert!(md.contains("local:helper\\_\\[1\\]"), "{md}");
    assert!(md.contains("human.txt"), "{md}");
    assert!(md.contains("agent.txt"), "{md}");

    // JSON format uses standard ordinality.cli.v1 envelope.
    let json_out = sor.run(["provenance", "main..@", "--format", "json"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let json = stdout(&json_out);
    assert!(
        json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"provenance\",\"ok\":true,\"data\":{"
        ),
        "{json}"
    );
    assert!(json.contains("\"status\":\"verified\""), "{json}");
    assert!(
        json.contains(&format!("\"key_id\":\"{device_key_hex}\"")),
        "{json}"
    );
    assert!(
        json.contains(&format!("\"run_id\":\"{run_hex}\"")),
        "{json}"
    );
    assert!(json.contains("\"human.txt\""), "{json}");
    assert!(json.contains("\"agent.txt\""), "{json}");
}

#[test]
fn provenance_fails_on_tampered_operation_log() {
    let sor = OrdHarness::new("provenance-tampered");
    let _ = key_store(&sor);
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::write(sor.work().join("file.txt"), b"hello\n").unwrap();
    let save = sor.run(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Tamper with a byte inside `.sor/oplog` so signature/frame verification fails.
    let oplog_path = sor.work().join(".sor/oplog");
    let mut bytes = fs::read(&oplog_path).unwrap();
    assert!(bytes.len() > 32);
    let idx = bytes.len() / 2;
    bytes[idx] ^= 0xff;
    fs::write(&oplog_path, &bytes).unwrap();

    let text_out = sor.run(["provenance", "@"]);
    assert_eq!(text_out.status.code(), Some(1));
    assert!(text_out.stdout.is_empty(), "stdout: {}", stdout(&text_out));
    assert!(
        stderr(&text_out).contains("verification failed"),
        "stderr: {}",
        stderr(&text_out)
    );

    let json_out = sor.run(["provenance", "@", "--format", "json"]);
    assert_eq!(json_out.status.code(), Some(1));
    assert!(json_out.stdout.is_empty(), "stdout: {}", stdout(&json_out));
    assert!(
        stderr(&json_out).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"provenance\",\"ok\":false,\"error\":{\"kind\":\"verification_failed\","
        ),
        "stderr: {}",
        stderr(&json_out)
    );
}

#[test]
fn git_provenance_trailers_default_off_and_opt_in_round_trip() {
    let sor = OrdHarness::new("git-trailers");
    let _ = key_store(&sor);
    init_git(&sor, "false");
    ok(ord_command(&sor, &["init"]));

    // Default config keeps git_provenance_trailers = false.
    let default_get = sor.run(["config", "get", "git_provenance_trailers"]);
    assert_eq!(
        default_get.status.code(),
        Some(0),
        "{}",
        stderr(&default_get)
    );
    assert_eq!(stdout(&default_get), "false\n");

    // Export a commit with trailers disabled: no Ord-Signer or Ord-Agent-Run lines.
    fs::write(sor.work().join("plain.txt"), b"plain\n").unwrap();
    ok(ord_command(&sor, &["save", "-m", "plain human commit"]));
    let plain_msg = String::from_utf8(git_ok(&sor, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(plain_msg, "plain human commit\n");
    assert!(!plain_msg.contains("Ord-Signer:"));
    assert!(!plain_msg.contains("Ord-Agent-Run:"));

    // Enable provenance trailers via `ord config set`.
    let enable = sor.run(["config", "set", "git_provenance_trailers", "true"]);
    assert_eq!(enable.status.code(), Some(0), "{}", stderr(&enable));
    assert_eq!(stdout(&enable), "git_provenance_trailers = true\n");

    let device_key_hex = {
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let keys = key_store(&sor);
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        hex::encode(device.key().key_id().as_bytes())
    };

    // Human commit exported with trailers enabled includes Ord-Signer.
    fs::write(sor.work().join("signed.txt"), b"signed\n").unwrap();
    ok(ord_command(&sor, &["save", "-m", "human trailer commit"]));
    let human_msg = String::from_utf8(git_ok(&sor, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(
        human_msg.trim_end(),
        format!("human trailer commit\n\nOrd-Signer: {device_key_hex}")
    );
    let human_trailers =
        String::from_utf8(git_ok(&sor, &["log", "-1", "--format=%(trailers)"])).unwrap();
    assert!(
        human_trailers.contains(&format!("Ord-Signer: {device_key_hex}")),
        "{human_trailers}"
    );
    assert!(!human_trailers.contains("Ord-Agent-Run:"));

    // Agent revision exported with trailers enabled includes Ord-Signer and Ord-Agent-Run.
    let run = [0x77; 16];
    let run_hex = hex::encode(run);
    let agent_key_hex = record_agent_save(
        &sor,
        run,
        b"local:trailer-bot",
        "bot.txt",
        b"bot change\n",
        b"agent trailer commit",
    );
    ok(ord_command(&sor, &["git", "sync"]));

    let agent_msg = String::from_utf8(git_ok(&sor, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(
        agent_msg.trim_end(),
        format!("agent trailer commit\n\nOrd-Signer: {agent_key_hex}\nOrd-Agent-Run: {run_hex}")
    );

    // Round-trip `ord git sync` keeps commit hash and trailers unchanged without duplication.
    let head_before = String::from_utf8(git_ok(&sor, &["rev-parse", "HEAD"])).unwrap();
    ok(ord_command(&sor, &["git", "sync"]));
    let head_after = String::from_utf8(git_ok(&sor, &["rev-parse", "HEAD"])).unwrap();
    assert_eq!(head_before, head_after);
    let agent_msg_after = String::from_utf8(git_ok(&sor, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(agent_msg_after, agent_msg);

    // Offline verification passes on the colocated repository.
    ok(ord_command(&sor, &["verify"]));

    // Unsetting restores false.
    let unset = sor.run(["config", "unset", "git_provenance_trailers"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert_eq!(stdout(&unset), "git_provenance_trailers = false\n");
}
