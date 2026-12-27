use super::*;
use pqvcs_kernel::crypto::keys::KeyPair;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::SignedRecord;
use pqvcs_wire_proofs::change_proof::canonical_policy_digest;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = crate::test_tmp::temp_root().join(format!(
            "pqvcs-cli-hosted-test-{name}-{}-{}",
            std::process::id(),
            hex::encode(ChangeId::random().unwrap().0)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn policy_import_refuses_undecodable_policy_bytes_before_staging_or_activation() {
    let dir = TempDir::new("undecodable-policy");
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let key = KeyPair::generate(Profile::Default).unwrap();
    let signer_dir = repo.dir().join("signers");
    fs::create_dir_all(&signer_dir).unwrap();
    fs::write(
        signer_dir.join(hex::encode(key.key_id().as_bytes())),
        PublicKeyFile {
            key: key.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();

    let identity = HostedRepositoryIdentity::new(
        repo.config().repository,
        repo.config().format,
        repo.config().hash.name().as_bytes().to_vec(),
        PROFILE_DEFAULT_ID.to_vec(),
    )
    .unwrap();
    let scope = HostedScope::new(
        [1; 16],
        identity,
        [2; 16],
        [3; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap();
    let preview = EnrollmentPreview::new(
        scope,
        *key.key_id().as_bytes(),
        BTreeSet::from([HostedGrant::EnrolledReader]),
        TransferChoices::none().with(TransferKind::PolicyDistribution),
        BTreeSet::from([EvidenceClass::PolicyReleases]),
        RetentionTerms {
            retention_ms: 100_000,
            cancellation_export_ms: 10_000,
        },
        [4; 48],
    )
    .unwrap();
    let digest = preview.digest().unwrap();
    let pin = LocalEnrollmentPin::approve(preview, digest).unwrap();
    let pin_bytes = pin.encode_vec().unwrap();
    write_atomic(&pin_path(&repo), &pin_bytes).unwrap();

    let invalid_policy_bytes = b"not-a-canonical-policy".to_vec();
    let policy_digest = canonical_policy_digest(&invalid_policy_bytes);
    let record = HostedPolicyRelease {
        team_id: vec![1; 16],
        repository: repo.config().repository.to_vec(),
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 0,
        version: 0,
        policy_digest: policy_digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes: invalid_policy_bytes,
    };
    let signed = SignedRecord::sign(&record, &key, Profile::Default).unwrap();
    let release_path = dir.0.join("bad-policy.bin");
    fs::write(
        &release_path,
        StoredRecord::from_signed(&signed).encode().unwrap(),
    )
    .unwrap();

    let result = policy_import(
        &repo,
        &PolicyImportArgs {
            release: release_path,
            dry_run: false,
        },
        &RunContext::current().unwrap(),
    );
    assert!(
        result.is_err(),
        "undecodable policy_bytes must fail closed before activation"
    );
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("ERR_HOSTED_POLICY_MALFORMED"),
        "expected ERR_HOSTED_POLICY_MALFORMED, got: {err}"
    );
    assert!(
        !repo
            .dir()
            .join(POLICY_DIR)
            .join(hex::encode(policy_digest))
            .exists(),
        "invalid policy release must not be staged"
    );
    assert_eq!(
        fs::read(pin_path(&repo)).unwrap(),
        pin_bytes,
        "enrollment pin must remain unchanged on refusal"
    );
}

#[cfg(not(feature = "hosted-client"))]
#[test]
fn preview_from_https_bundle_returns_local_or_feature_guidance_in_default_builds() {
    let dir = TempDir::new("https-bundle-offline");
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let args = PreviewArgs {
        from_bundle: Some("https://appliance.example.invalid/enrollment-bundle.txt".to_owned()),
        enrollment: OptionalPreviewEnrollmentArgs {
            team: None,
            authority_journal: None,
            target_log: None,
            target: None,
            trusted_policy_publisher: None,
            witness_roster_digest: None,
            grants: Vec::new(),
            transfers: Vec::new(),
            evidence: Vec::new(),
            retention_ms: None,
            cancellation_export_ms: None,
        },
        out: None,
    };
    let err = preview(&repo, &args, &RunContext::current().unwrap())
        .expect_err("default build must reject https:// --from-bundle")
        .to_string();
    assert!(
        err.contains("local file path") && err.contains("--features hosted-client"),
        "expected local file path and --features hosted-client guidance, got: {err}"
    );
}
