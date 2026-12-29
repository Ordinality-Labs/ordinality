use std::fs;
use std::time::Duration;

use pqvcs_hosted_client::{ClientCredentials, ClientTransportProfile};

use super::{
    proof_push, proof_push_text, sync_status_text, ProofPushArgs, RunContext,
    TRANSPORT_PROFILE_FILE,
};
use crate::term::Style;

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut bytes = s.bytes().peekable();
    while let Some(b) = bytes.next() {
        if b == 0x1b && bytes.peek() == Some(&b'[') {
            bytes.next();
            for c in bytes.by_ref() {
                if (0x40..=0x7e).contains(&c) {
                    break;
                }
            }
        } else {
            out.push(b as char);
        }
    }
    out
}

#[test]
fn proof_push_text_escapes_fields_and_preserves_strip_ansi_parity() {
    let plain = proof_push_text(
        "proof-\x1b[31mname.ocp",
        [0xaa; 48],
        "host-accepted",
        [0xbb; 48],
        Style::plain(),
    );
    let colored = proof_push_text(
        "proof-\x1b[31mname.ocp",
        [0xaa; 48],
        "host-accepted",
        [0xbb; 48],
        Style::colored(),
    );
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("proof-\\x1b[31mname.ocp"));
    assert!(plain.contains(&hex::encode([0xaa; 48])));
    assert!(plain.contains(&hex::encode([0xbb; 48])));
}

#[test]
fn sync_status_text_styles_all_sync_states_and_preserves_strip_ansi_parity() {
    for state in [
        "in-sync",
        "update-available",
        "local-only",
        "no-policy-published",
    ] {
        let plain = sync_status_text(true, "host-accepted\x1b[1m", state, Style::plain());
        let colored = sync_status_text(true, "host-accepted\x1b[1m", state, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("remote_outcome = host-accepted\\x1b[1m\n"));
        assert!(plain.contains(&format!("policy_sync = {state}\n")));
    }
}

#[test]
fn proof_push_fails_closed_in_agent_run_before_network_io() {
    use std::collections::BTreeSet;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use pqvcs_cli_core::keys::AgentCredentials;
    use pqvcs_cli_core::prefs::{LayeredPreferences, PrefKey, Preferences};
    use pqvcs_cli_core::repo::{LockMode, Repo};
    use pqvcs_cli_runtime::term::Presentation;
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_wire::hosted_enrollment::{
        EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity,
        HostedScope as EnrollmentScope, LocalEnrollmentPin, RetentionTerms, TransferChoices,
        TransferKind,
    };

    let work =
        crate::test_tmp::temp_root().join(format!("hosted-proof-push-gate-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    let repo = Repo::init(&work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_id = repo.config().repository;

    // Bind a local TCP listener to confirm zero network connections occur when blocked.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let stop = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while stop_bg.load(Ordering::SeqCst) == 0 {
            if listener.accept().is_ok() {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
            }
            thread::sleep(Duration::from_millis(2));
        }
    });

    let identity = HostedRepositoryIdentity::new(
        repo_id,
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-default-v1".to_vec(),
    )
    .unwrap();
    let preview = EnrollmentPreview::new(
        EnrollmentScope::new(
            [1; 16],
            identity,
            [2; 16],
            [3; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap(),
        [4; 48],
        BTreeSet::from([HostedGrant::EvidenceWriter]),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([EvidenceClass::AcceptedProofBytes]),
        RetentionTerms {
            retention_ms: 30_000,
            cancellation_export_ms: 5_000,
        },
        [5; 48],
    )
    .unwrap();
    let digest = preview.digest().unwrap();
    let pin = LocalEnrollmentPin::approve(preview, digest).unwrap();
    fs::write(
        repo.dir().join("hosted-enrollment"),
        pin.encode_vec().unwrap(),
    )
    .unwrap();

    let creds_path = work.join("client.conf");
    let creds = ClientCredentials {
        identity: "developer-client".to_owned(),
        peer_secret: vec![0x42; 32],
        cert_chain_der: vec![vec![0x30, 0x01]],
        private_key_pkcs8_der: vec![0x30, 0x02],
    };
    fs::write(&creds_path, creds.encode_text()).unwrap();

    let profile = ClientTransportProfile {
        endpoint: addr.to_string(),
        service_identity: "appliance.ordinality.local".to_owned(),
        ca_cert_der: vec![0x30, 0x82, 0x01, 0x0a],
        service_leaf_digest: [0xab; 48],
        credentials_path: Some(creds_path.to_string_lossy().into_owned()),
    };
    fs::write(
        repo.dir().join(TRANSPORT_PROFILE_FILE),
        profile.encode_text(),
    )
    .unwrap();

    let proof_path = work.join("sample.ocp");
    fs::write(&proof_path, b"placeholder-proof").unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    let args = ProofPushArgs {
        proof: proof_path,
        credentials: None,
        timeout_ms: 100,
    };

    // 1. `agent.remote_actions = deny` fails closed before network I/O.
    let mut local_deny = Preferences::default();
    local_deny
        .set(PrefKey::AgentRemoteActions, "deny".to_owned())
        .unwrap();
    let deny_ctx = RunContext::resolve_from(&work, &[], None)
        .unwrap()
        .with_presentation(Presentation::json())
        .with_non_interactive(true)
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"))
        .with_layered_preferences(
            Some(repo_dir.clone()),
            LayeredPreferences::from_layers(Preferences::default(), local_deny),
        );
    let repo_for_deny = deny_ctx.open_repo(LockMode::Read).unwrap();
    let err = proof_push(repo_for_deny, &args, &deny_ctx)
        .expect_err("deny policy must block hosted proof-push");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");

    // 2. Default `prompt` policy in non-interactive mode fails closed before network I/O.
    let prompt_ctx = RunContext::resolve_from(&work, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_non_interactive(true)
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"))
        .with_layered_preferences(
            Some(repo_dir),
            LayeredPreferences::from_layers(Preferences::default(), Preferences::default()),
        );
    let repo_for_prompt = prompt_ctx.open_repo(LockMode::Read).unwrap();
    let err = proof_push(repo_for_prompt, &args, &prompt_ctx)
        .expect_err("non-interactive prompt must block hosted proof-push");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");

    stop.store(1, Ordering::SeqCst);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&work);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "blocked hosted proof-push must not open any TCP socket"
    );
}
