//! CLI integration tests for `ord provenance` and opt-in Git provenance trailers.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::commands::provenance::ADVISORY_NOTE;
use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::{record::op_type, store::ObjectStore};

use pqvcs_cli_test_support::git::colocated_repo;
use pqvcs_cli_test_support::git::git_ok;
use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, key_store, stderr, stdout, OrdHarness,
};

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16], workload: &[u8]) -> Signer {
    build_agent_signer(repo, device, run, workload, true)
}

/// Records one saved agent revision modifying `file_name` with `content` and
/// `message` inside a complete `RUN_START` .. `RUN_END` agent run.
fn record_agent_save(
    ord: &OrdHarness,
    run: [u8; 16],
    workload: &[u8],
    file_name: &str,
    content: &[u8],
    message: &[u8],
) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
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

    fs::write(ord.work().join(file_name), content).unwrap();
    scan::snapshot(&repo, &mut idx, &agent).unwrap();

    // Describe the working copy and start a new working-copy change (like `ord save`).
    let view = current_view(&repo, &idx);
    let mut wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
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
    let ord = OrdHarness::shared("provenance-range");
    let _ = key_store(&ord);
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Base commit on `main`.
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    let save_base = ord.run_in_process(["save", "-m", "base commit"]);
    assert_eq!(save_base.status.code(), Some(0), "{}", stderr(&save_base));

    let base_rev = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = current_view(&repo, &idx);
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        wc.parents[0].clone()
    };

    // Human revision after `main`.
    fs::write(ord.work().join("human.txt"), b"human change\n").unwrap();
    let save_human = ord.run_in_process(["save", "-m", "human *feature*"]);
    assert_eq!(save_human.status.code(), Some(0), "{}", stderr(&save_human));

    // Point a `main` branch at `base_rev` so `main..@` covers both human and agent work.
    let device_key_hex = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let keys = key_store(&ord);
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        let view = current_view(&repo, &idx);
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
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
        &ord,
        run,
        b"local:helper_[1]",
        "agent.txt",
        b"agent change\n",
        b"agent `fix`",
    );
    let agent_prefix = &agent_key_hex[..12];

    // Text format (default).
    let text_out = ord.run_in_process(["provenance", "main..@"]);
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
    let md_out = ord.run_in_process(["provenance", "main..@", "--format", "markdown"]);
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
    let json_out = ord.run_in_process(["provenance", "main..@", "--format", "json"]);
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
    let ord = OrdHarness::shared("provenance-tampered");
    let _ = key_store(&ord);
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::write(ord.work().join("file.txt"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Tamper with a byte inside `.ord/oplog` so signature/frame verification fails.
    let oplog_path = ord.work().join(".ord/oplog");
    let mut bytes = fs::read(&oplog_path).unwrap();
    assert!(bytes.len() > 32);
    let idx = bytes.len() / 2;
    bytes[idx] ^= 0xff;
    fs::write(&oplog_path, &bytes).unwrap();

    let text_out = ord.run_in_process(["provenance", "@"]);
    assert_eq!(text_out.status.code(), Some(1));
    assert!(text_out.stdout.is_empty(), "stdout: {}", stdout(&text_out));
    assert!(
        stderr(&text_out).contains("verification failed"),
        "stderr: {}",
        stderr(&text_out)
    );

    let json_out = ord.run_in_process(["provenance", "@", "--format", "json"]);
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
    let ord = colocated_repo("git-trailers");

    // Default config keeps git_provenance_trailers = false.
    let default_get = ord.run_in_process(["config", "get", "git_provenance_trailers"]);
    assert_eq!(
        default_get.status.code(),
        Some(0),
        "{}",
        stderr(&default_get)
    );
    assert_eq!(stdout(&default_get), "false\n");

    // Export a commit with trailers disabled: no Ord-Signer or Ord-Agent-Run lines.
    fs::write(ord.work().join("plain.txt"), b"plain\n").unwrap();
    crate::in_process_runner::ok_ord_in_process(&ord, &["save", "-m", "plain human commit"]);
    let plain_msg = String::from_utf8(git_ok(&ord, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(plain_msg, "plain human commit\n");
    assert!(!plain_msg.contains("Ord-Signer:"));
    assert!(!plain_msg.contains("Ord-Agent-Run:"));

    // Enable provenance trailers via `ord config set`.
    let enable = ord.run_in_process(["config", "set", "git_provenance_trailers", "true"]);
    assert_eq!(enable.status.code(), Some(0), "{}", stderr(&enable));
    assert_eq!(stdout(&enable), "git_provenance_trailers = true\n");

    let device_key_hex = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let keys = key_store(&ord);
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        hex::encode(device.key().key_id().as_bytes())
    };

    // Human commit exported with trailers enabled includes Ord-Signer.
    fs::write(ord.work().join("signed.txt"), b"signed\n").unwrap();
    crate::in_process_runner::ok_ord_in_process(&ord, &["save", "-m", "human trailer commit"]);
    let human_msg = String::from_utf8(git_ok(&ord, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(
        human_msg.trim_end(),
        format!("human trailer commit\n\nOrd-Signer: {device_key_hex}")
    );
    let human_trailers =
        String::from_utf8(git_ok(&ord, &["log", "-1", "--format=%(trailers)"])).unwrap();
    assert!(
        human_trailers.contains(&format!("Ord-Signer: {device_key_hex}")),
        "{human_trailers}"
    );
    assert!(!human_trailers.contains("Ord-Agent-Run:"));

    // Agent revision exported with trailers enabled includes Ord-Signer and Ord-Agent-Run.
    let run = [0x77; 16];
    let run_hex = hex::encode(run);
    let agent_key_hex = record_agent_save(
        &ord,
        run,
        b"local:trailer-bot",
        "bot.txt",
        b"bot change\n",
        b"agent trailer commit",
    );
    crate::in_process_runner::ok_ord_in_process(&ord, &["git", "sync"]);

    let agent_msg = String::from_utf8(git_ok(&ord, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(
        agent_msg.trim_end(),
        format!("agent trailer commit\n\nOrd-Signer: {agent_key_hex}\nOrd-Agent-Run: {run_hex}")
    );

    // Round-trip `ord git sync` keeps commit hash and trailers unchanged without duplication.
    let head_before = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"])).unwrap();
    crate::in_process_runner::ok_ord_in_process(&ord, &["git", "sync"]);
    let head_after = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"])).unwrap();
    assert_eq!(head_before, head_after);
    let agent_msg_after = String::from_utf8(git_ok(&ord, &["log", "-1", "--format=%B"])).unwrap();
    assert_eq!(agent_msg_after, agent_msg);

    // Offline verification passes on the colocated repository.
    crate::in_process_runner::ok_ord_in_process(&ord, &["verify"]);

    // Unsetting restores false.
    let unset = ord.run_in_process(["config", "unset", "git_provenance_trailers"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert_eq!(stdout(&unset), "git_provenance_trailers = false\n");
}

#[test]
fn provenance_supports_diff_contains_revset() {
    let ord = OrdHarness::shared("provenance-diff-contains");
    let _ = key_store(&ord);
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("safe.rs"), b"pub fn safe() {}\n").unwrap();
    let save_safe = ord.run_in_process(["save", "-m", "human safe commit"]);
    assert_eq!(save_safe.status.code(), Some(0), "{}", stderr(&save_safe));

    let run = [0x88; 16];
    let _agent_key_hex = record_agent_save(
        &ord,
        run,
        b"local:unsafe-auditor",
        "driver.rs",
        b"pub fn raw() { unsafe { /* audited */ } }\n",
        b"agent unsafe edit",
    );

    let out = ord.run_in_process([
        "provenance",
        r#"agent() & diff_contains("unsafe\\s*\\{", "driver.rs")"#,
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = stdout(&out);
    assert!(report.contains("agent unsafe edit"), "{report}");
    assert!(report.contains("local:unsafe-auditor"), "{report}");
    assert!(!report.contains("human safe commit"), "{report}");
}

#[test]
fn provenance_displays_signer_labels_trust_and_revocation_in_text_markdown_and_json() {
    let ord = OrdHarness::new("provenance-trust-labels");
    let mut h = pqvcs_cli_test_support::fixture::Hist::new(
        &ord.work(),
        pqvcs_kernel::hash::HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::Profile::Default,
    );
    h.init();

    let alice_pair =
        pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default).unwrap();
    let bob_pair =
        pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default).unwrap();
    let anon_pair =
        pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), alice_pair.public()).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), bob_pair.public()).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), anon_pair.public()).unwrap();

    let alice_id = hex::encode(alice_pair.key_id().as_bytes());
    let bob_id = hex::encode(bob_pair.key_id().as_bytes());
    let anon_id = hex::encode(anon_pair.key_id().as_bytes());
    let alice_prefix = &alice_id[..12];
    let bob_prefix = &bob_id[..12];
    let anon_prefix = &anon_id[..12];

    let alice = Signer::Device(alice_pair);
    let bob = Signer::Device(bob_pair);
    let anon = Signer::Device(anon_pair);

    // Create three distinct revisions, each authored by a different signer.
    let save_as = |h: &mut pqvcs_cli_test_support::fixture::Hist,
                   signer: &Signer,
                   filename: &[u8],
                   body: &[u8],
                   msg: &[u8]| {
        h.snapshot_as(
            Some(signer),
            op_type::SNAPSHOT,
            &[(
                filename.to_vec(),
                pqvcs_cli_test_support::fixture::Item::File(body.to_vec()),
            )],
        );
        let view = h.view();
        let current: Change = h.get(&view.working_copy);
        let tree = current.tree.clone();
        let described = h.put(&Change {
            predecessors: vec![view.working_copy.clone()],
            description: msg.to_vec(),
            ..current
        });
        let next = h.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![described.clone()],
            predecessors: vec![],
            tree,
            description: vec![],
            time: 0,
        });
        let next_view =
            View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
        h.record(
            Some(signer),
            op_type::SAVE,
            &next_view,
            &[described, next],
            None,
        )
        .unwrap();
    };
    save_as(&mut h, &alice, b"alice.txt", b"alice\n", b"alice commit");
    save_as(&mut h, &bob, b"bob.txt", b"bob\n", b"bob commit");
    save_as(&mut h, &anon, b"anon.txt", b"anon\n", b"anon commit");
    h.close();

    // Trust and label alice; label and revoke bob; leave anon unlabeled and untrusted.
    assert_eq!(
        ord.run_in_process(["key", "trust", &alice_id, "--label", "alice_dev"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["key", "label", &bob_id, "bob_old"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["key", "revoke", &bob_id, "--reason", "lost laptop"])
            .status
            .code(),
        Some(0)
    );

    // Text output.
    let text_out = ord.run_in_process(["provenance", "all()"]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr(&text_out));
    let text = stdout(&text_out);
    assert!(
        text.contains(&format!("alice_dev {alice_prefix} [trusted]")),
        "{text}"
    );
    assert!(
        text.contains(&format!("bob_old {bob_prefix} [revoked: lost laptop]")),
        "{text}"
    );
    assert!(
        text.contains(&format!("device {anon_prefix} [untrusted]")),
        "{text}"
    );

    // Markdown output (escapes underscores in labels).
    let md_out = ord.run_in_process(["provenance", "all()", "--format", "markdown"]);
    assert_eq!(md_out.status.code(), Some(0), "{}", stderr(&md_out));
    let md = stdout(&md_out);
    assert!(
        md.contains(&format!("**alice\\_dev `{alice_prefix}`** (trusted)")),
        "{md}"
    );
    assert!(
        md.contains(&format!(
            "**bob\\_old `{bob_prefix}`** (revoked: lost laptop)"
        )),
        "{md}"
    );
    assert!(
        md.contains(&format!("**device `{anon_prefix}`** (untrusted)")),
        "{md}"
    );

    // JSON output.
    let json_out = ord.run_in_process(["provenance", "all()", "--format", "json"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let json = stdout(&json_out);
    assert!(
        json.contains(
            "\"label\":\"alice_dev\",\"trusted\":true,\"revoked\":false,\"revocation_reason\":null,\"trust_status\":\"trusted\""
        ),
        "{json}"
    );
    assert!(
        json.contains(
            "\"label\":\"bob_old\",\"trusted\":false,\"revoked\":true,\"revocation_reason\":\"lost laptop\",\"trust_status\":\"revoked\""
        ),
        "{json}"
    );
    assert!(
        json.contains(
            "\"label\":null,\"trusted\":false,\"revoked\":false,\"revocation_reason\":null,\"trust_status\":\"untrusted\""
        ),
        "{json}"
    );
}

#[test]
fn provenance_trust_gating_flags_enforce_human_and_agent_delegator_policies() {
    use pqvcs_cli_test_support::fixture::{Hist, Item};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let ord = OrdHarness::new("provenance-trust-gating");
    let _ = key_store(&ord);
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    // Key A signs historical commit on `main` (outside `main..@`) and will be revoked.
    let key_a_pair = KeyPair::generate(Profile::Default).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), key_a_pair.public()).unwrap();
    let key_a_id = hex::encode(key_a_pair.key_id().as_bytes());
    let key_a = Signer::Device(key_a_pair);

    // Key B signs human commit and delegates an agent run inside `main..@`.
    let key_b_pair = KeyPair::generate(Profile::Default).unwrap();
    pqvcs_cli::keys::ensure_signer_file(h.repo(), key_b_pair.public()).unwrap();
    let key_b_id = hex::encode(key_b_pair.key_id().as_bytes());
    let key_b_prefix = key_b_id[..12].to_owned();
    let key_b = Signer::Device(key_b_pair);

    // Helper to save a commit with an explicit signer and optional `main` branch update.
    let save_as =
        |h: &mut Hist, signer: &Signer, file: &[u8], body: &[u8], msg: &[u8], set_main: bool| {
            h.snapshot_as(
                Some(signer),
                op_type::SNAPSHOT,
                &[(file.to_vec(), Item::File(body.to_vec()))],
            );
            let view = h.view();
            let current: Change = h.get(&view.working_copy);
            let tree = current.tree.clone();
            let described = h.put(&Change {
                predecessors: vec![view.working_copy.clone()],
                description: msg.to_vec(),
                ..current
            });
            let next = h.put(&Change {
                id: ChangeId::random().unwrap(),
                parents: vec![described.clone()],
                predecessors: vec![],
                tree,
                description: vec![],
                time: 0,
            });
            let branches = if set_main {
                vec![(b"main".to_vec(), described.clone())]
            } else {
                view.branches().to_vec()
            };
            let next_view = View::new(next.clone(), branches).unwrap();
            h.record(
                Some(signer),
                op_type::SAVE,
                &next_view,
                &[described, next],
                None,
            )
            .unwrap();
        };

    // Base commit on `main` signed by Key A.
    save_as(&mut h, &key_a, b"base.txt", b"base\n", b"old base", true);
    // Human commit ahead of `main` signed by Key B.
    save_as(
        &mut h,
        &key_b,
        b"feat.txt",
        b"feat\n",
        b"feature human",
        false,
    );
    h.close();

    // Agent run ahead of `main` delegated by Key B.
    let run = [0x77; 16];
    let run_prefix = hex::encode(&run[..4]);
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let agent = agent_signer(&repo, &key_b, run, b"local:agent-ci");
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
        fs::write(ord.work().join("agent_work.txt"), b"agent\n").unwrap();
        scan::snapshot(&repo, &mut idx, &agent).unwrap();
        let view = current_view(&repo, &idx);
        let mut wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        wc.description = b"agent revision".to_vec();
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
    }

    // Revoke historical Key A (only outside `main..@`) in the local trust store.
    assert_eq!(
        ord.run_in_process(["key", "revoke", &key_a_id, "--local", "--reason", "retired"])
            .status
            .code(),
        Some(0)
    );

    let run_without_global_keys = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args.iter().copied(),
            &[
                ("PQVCS_KEY_DIR", None),
                ("HOME", None),
                ("XDG_DATA_HOME", None),
                ("LOCALAPPDATA", None),
            ],
        )
    };

    // 1. Default `ord provenance main..@` still exits 0 and emits delegator trust fields in JSON.
    let default_json = ord.run_in_process(["provenance", "main..@", "--format", "json"]);
    assert_eq!(
        default_json.status.code(),
        Some(0),
        "{}",
        stderr(&default_json)
    );
    let json_body = stdout(&default_json);
    assert!(
        json_body.contains(&format!(
            "\"delegator\":{{\"key_id\":\"{key_b_id}\",\"key_id_prefix\":\"{key_b_prefix}\",\"label\":null,\"trusted\":false,\"revoked\":false,\"revocation_reason\":null,\"trust_status\":\"untrusted\"}}"
        )),
        "{json_body}"
    );

    // 2. `--require-trusted` fails closed on untrusted Key B (human + agent delegator).
    let untrusted = ord.run_in_process([
        "provenance",
        "main..@",
        "--require-trusted",
        "--format",
        "json",
    ]);
    assert_eq!(untrusted.status.code(), Some(1));
    assert!(
        stderr(&untrusted).contains("\"kind\":\"untrusted_signer\""),
        "{}",
        stderr(&untrusted)
    );
    assert!(
        stderr(&untrusted).contains(&key_b_id),
        "{}",
        stderr(&untrusted)
    );

    // Also fails when targeting only the agent run revision (`run:<prefix>`).
    let agent_only_revset = format!("run:{run_prefix}");
    let untrusted_agent = ord.run_in_process([
        "provenance",
        &agent_only_revset,
        "--require-trusted",
        "--local-trust-only",
    ]);
    assert_eq!(untrusted_agent.status.code(), Some(1));
    assert!(
        stderr(&untrusted_agent).contains(&key_b_id),
        "{}",
        stderr(&untrusted_agent)
    );

    // 3. `--fail-on-revoked` succeeds on `main..@` even though Key A outside `main..@` is revoked,
    //    and Key B inside `main..@` is unrevoked untrusted.
    let allow_untrusted = run_without_global_keys(&[
        "provenance",
        "main..@",
        "--fail-on-revoked",
        "--local-trust-only",
    ]);
    assert_eq!(
        allow_untrusted.status.code(),
        Some(0),
        "{}",
        stderr(&allow_untrusted)
    );

    // 4. Trust Key B locally: `--require-trusted --local-trust-only` now exits 0 even though
    //    Key A outside `main..@` is revoked and no global key store is configured.
    assert_eq!(
        ord.run_in_process(["key", "trust", &key_b_id, "--local", "--label", "dev_b"])
            .status
            .code(),
        Some(0)
    );
    let trusted_ok = run_without_global_keys(&[
        "provenance",
        "main..@",
        "--require-trusted",
        "--local-trust-only",
        "--format",
        "json",
    ]);
    assert_eq!(trusted_ok.status.code(), Some(0), "{}", stderr(&trusted_ok));
    let trusted_json = stdout(&trusted_ok);
    assert!(
        trusted_json.contains(&format!(
            "\"delegator\":{{\"key_id\":\"{key_b_id}\",\"key_id_prefix\":\"{key_b_prefix}\",\"label\":\"dev_b\",\"trusted\":true,\"revoked\":false,\"revocation_reason\":null,\"trust_status\":\"trusted\"}}"
        )),
        "{trusted_json}"
    );

    // Text and markdown also display delegator trust status.
    let trusted_text = run_without_global_keys(&["provenance", "main..@", "--local-trust-only"]);
    assert_eq!(
        trusted_text.status.code(),
        Some(0),
        "{}",
        stderr(&trusted_text)
    );
    assert!(
        stdout(&trusted_text).contains(&format!("delegator dev_b ({key_b_prefix})")),
        "{}",
        stdout(&trusted_text)
    );
    let trusted_md = run_without_global_keys(&[
        "provenance",
        "main..@",
        "--local-trust-only",
        "--format",
        "markdown",
    ]);
    assert_eq!(trusted_md.status.code(), Some(0), "{}", stderr(&trusted_md));
    assert!(
        stdout(&trusted_md).contains(&format!("delegator dev\\_b `{key_b_prefix}`, trusted")),
        "{}",
        stdout(&trusted_md)
    );

    // 5. Revoke Key B: both `--fail-on-revoked` and `--require-trusted` fail with `revoked_signer`.
    assert_eq!(
        ord.run_in_process(["key", "revoke", &key_b_id, "--local", "--reason", "rotated"])
            .status
            .code(),
        Some(0)
    );
    for flag in ["--fail-on-revoked", "--require-trusted"] {
        let rev_fail = run_without_global_keys(&[
            "provenance",
            "main..@",
            flag,
            "--local-trust-only",
            "--format",
            "json",
        ]);
        assert_eq!(rev_fail.status.code(), Some(1));
        let err = stderr(&rev_fail);
        assert!(err.contains("\"kind\":\"revoked_signer\""), "{err}");
        assert!(err.contains(&key_b_id), "{err}");
        assert!(err.contains("rotated"), "{err}");
    }

    // Revoked agent delegator alone also fails `--fail-on-revoked`.
    let rev_agent = run_without_global_keys(&[
        "provenance",
        &agent_only_revset,
        "--fail-on-revoked",
        "--local-trust-only",
    ]);
    assert_eq!(rev_agent.status.code(), Some(1));
    assert!(
        stderr(&rev_agent).contains(&key_b_id),
        "{}",
        stderr(&rev_agent)
    );
}
