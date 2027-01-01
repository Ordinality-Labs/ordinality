use std::fs;

use super::super::{signer_with_credentials_and_notice, AgentCredentials, SignerProvider};
use super::{
    agent_key, delegation, fixture, no_env, publish_delegation, CliError, HashAlgorithm, KeyStore,
    LazySigner, Profile, Repo, SignedRecord, TestDir, NOW, RUN,
};

#[test]
fn agent_credentials_debug_redacts_secret_and_supports_explicit_injection() {
    let f = fixture();
    let (agent, secret_text) = agent_key(Profile::Default);
    let del = SignedRecord::sign(&delegation(&f, &agent), &f.device, Profile::Default).unwrap();
    publish_delegation(&f.repo, &RUN, &del, f.device.public()).unwrap();
    let run_hex = hex::encode(RUN);

    let creds = AgentCredentials::from_str_pair(&run_hex, &secret_text);
    let debug = format!("{creds:?}");
    assert!(
        debug.contains("<redacted>"),
        "Debug must show redaction marker: {debug}"
    );
    assert!(
        !debug.contains(&secret_text),
        "Debug must never expose Secret_Key_Text"
    );
    assert_eq!(creds.run(), Some(run_hex.as_str()));
    assert!(creds.has_agent_credentials());

    let device_only = AgentCredentials::device_only();
    assert_eq!(format!("{device_only:?}"), "AgentCredentials::DeviceOnly");
    assert_eq!(device_only.run(), None);
    assert!(!device_only.has_agent_credentials());

    // Explicit Agent credentials resolve the agent key via both LazySigner and signer_with_credentials.
    let lazy_agent = LazySigner::with_credentials(&f.repo, &f.store, NOW, Some(&creds)).unwrap();
    assert!(lazy_agent.is_agent());
    let resolved_agent = lazy_agent.resolve_with_notice(&mut Vec::new()).unwrap();
    assert_eq!(resolved_agent.key().key_id(), agent.key_id());

    let direct_agent =
        signer_with_credentials_and_notice(&f.repo, &f.store, NOW, Some(&creds), &mut Vec::new())
            .unwrap();
    assert_eq!(direct_agent.key().key_id(), agent.key_id());

    // Explicit DeviceOnly resolves the device key.
    let lazy_device =
        LazySigner::with_credentials(&f.repo, &f.store, NOW, Some(&device_only)).unwrap();
    assert!(!lazy_device.is_agent());
    let resolved_device = lazy_device.resolve_with_notice(&mut Vec::new()).unwrap();
    assert_eq!(resolved_device.key().key_id(), f.device.key_id());

    let direct_device = signer_with_credentials_and_notice(
        &f.repo,
        &f.store,
        NOW,
        Some(&device_only),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(direct_device.key().key_id(), f.device.key_id());

    // Empty run or key in AgentCredentials::Agent is rejected with AgentEnv.
    let missing_key = AgentCredentials::from_str_pair(&run_hex, "");
    assert!(matches!(
        LazySigner::with_credentials(&f.repo, &f.store, NOW, Some(&missing_key)),
        Err(CliError::AgentEnv(_))
    ));
    let missing_run = AgentCredentials::from_str_pair("", &secret_text);
    assert!(matches!(
        LazySigner::with_credentials(&f.repo, &f.store, NOW, Some(&missing_run)),
        Err(CliError::AgentEnv(_))
    ));
}

#[test]
fn lazy_signer_into_resolved_returns_owned_signer_and_releases_repo_borrow() {
    let dir = TestDir::new();
    let root = dir.0.join("wc");
    fs::create_dir(&root).unwrap();
    let mut repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let store = KeyStore::file(dir.0.join("keys"));

    let lazy = LazySigner::from_env(&repo, &store, NOW, no_env)
        .unwrap()
        .with_notice(Vec::new());
    let expected_id = lazy.resolve().unwrap().key().key_id();
    let owned = lazy.into_resolved().unwrap();
    assert_eq!(owned.key().key_id(), expected_id);
    assert_eq!(
        SignerProvider::resolve(&owned).unwrap().key().key_id(),
        expected_id
    );

    // Borrow of `repo` was released by `into_resolved`, so `&mut repo` is now allowed.
    let _repo_mut: &mut Repo = &mut repo;

    // Also works when `into_resolved` is called before `resolve`.
    let lazy_fresh = LazySigner::from_env(&repo, &store, NOW, no_env)
        .unwrap()
        .with_notice(Vec::new());
    let owned_fresh = lazy_fresh.into_resolved().unwrap();
    assert_eq!(owned_fresh.key().key_id(), expected_id);
}
