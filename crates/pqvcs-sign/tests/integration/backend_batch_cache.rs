//! End-to-end CLI integration tests for batch-scoped transparency log
//! checkpoint and OIDC attestation caching in `pqvcs-sign verify`.

use std::fs;

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::merkle::leaf_hash;
use pqvcs_sign::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

use crate::backend_https_helpers::{
    build_rfc3161_timestamp_resp, cert_to_pem, format_generalized_time, jwk_for_p256, now_secs,
    self_signed_params, sign_es256_jwt, write_private_key, AwsLcP256Key,
};
use crate::common::Tool;

fn merkle_node_hash(alg: HashAlgorithm, left: &[u8], right: &[u8]) -> Vec<u8> {
    alg.digest_slices(&[&[0x01], left, right])
}

fn build_pow2_merkle_tree(alg: HashAlgorithm, leaves: &[Vec<u8>]) -> (Vec<u8>, Vec<Vec<Vec<u8>>>) {
    assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
    let mut levels: Vec<Vec<Vec<u8>>> = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<Vec<u8>> = prev
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| merkle_node_hash(alg, left, right))
            .collect();
        levels.push(next);
    }
    let root = levels.last().unwrap()[0].clone();
    let mut proofs = Vec::with_capacity(leaves.len());
    for leaf_idx in 0..leaves.len() {
        let mut proof = Vec::new();
        let mut idx = leaf_idx;
        for level in &levels[..levels.len() - 1] {
            proof.push(level[idx ^ 1].clone());
            idx /= 2;
        }
        proofs.push(proof);
    }
    (root, proofs)
}

#[test]
fn cli_batch_verify_shared_oidc_attestation_with_tsa_and_per_file_window() {
    let tool = Tool::new("batch-oidc-shared-tsa");
    let issuer = "https://oidc.example.test";
    let repo = "Ordinality-Labs/ordinality";

    // Build offline JWKS and JWT.
    let oidc_key = AwsLcP256Key::generate();
    let jwk = jwk_for_p256(&oidc_key, "kid-batch");
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(&jwks_path, format!(r#"{{"keys":[{jwk}]}}"#)).unwrap();

    let eph_path = tool.dir().join("eph.key");
    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id_hex = hex::encode(eph_pair.key_id().as_bytes());

    let now = now_secs();
    let nbf = now.saturating_sub(60);
    let exp = now + 600;
    let jwt = sign_es256_jwt(&oidc_key, "kid-batch", issuer, repo, &eph_id_hex, nbf, exp);

    // Build self-signed TSA cert and RFC 3161 timestamp response bound to JWT.
    let tsa_key = AwsLcP256Key::generate();
    let tsa_cert = self_signed_params(vec!["tsa.ordinality.example".to_owned()], 7)
        .self_signed(&tsa_key)
        .unwrap();
    let tsa_cert_pem = cert_to_pem(tsa_cert.der().as_ref());
    let tsa_cert_path = tool.dir().join("tsa.pem");
    fs::write(&tsa_cert_path, &tsa_cert_pem).unwrap();

    let gen_time = format_generalized_time(now);
    let tsr_der = build_rfc3161_timestamp_resp(&tsa_key, jwt.as_bytes(), &gen_time, false);
    let tsr_path = tool.dir().join("tsr.der");
    fs::write(&tsr_path, &tsr_der).unwrap();

    // Create shared oidc-attestation.json in the artifact directory.
    let att_path = tool.dir().join("oidc-attestation.json");
    let att_out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            tsr_path.to_str().unwrap(),
            "--out",
            att_path.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap();
    assert!(
        att_out.status.success(),
        "{}",
        String::from_utf8_lossy(&att_out.stderr)
    );

    // Create 6 signed files in the same directory.
    let mut files = Vec::new();
    for i in 0..6usize {
        let name = format!("release-{i:02}.tar.gz");
        let path = tool.dir().join(&name);
        let data = vec![u8::try_from(i + 1).unwrap(); 2048];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig = SignatureFile::sign(
            &eph_pair,
            digest,
            length,
            Claims::new(now * 1000).with_name(name.as_bytes()),
        )
        .unwrap()
        .encode()
        .unwrap();
        fs::write(tool.dir().join(format!("{name}.pqsig")), sig).unwrap();
        files.push(path);
    }

    // 1. Implicit shared oidc-attestation.json verifies all 6 files with TSA cert.
    let mut cmd_args: Vec<String> = vec![
        "--json".to_owned(),
        "verify".to_owned(),
        "--offline".to_owned(),
        "--oidc-issuer".to_owned(),
        issuer.to_owned(),
        "--oidc-repo".to_owned(),
        repo.to_owned(),
        "--oidc-jwks".to_owned(),
        jwks_path.to_str().unwrap().to_owned(),
        "--tsa-cert".to_owned(),
        tsa_cert_path.to_str().unwrap().to_owned(),
    ];
    cmd_args.extend(files.iter().map(|p| p.to_str().unwrap().to_owned()));
    let out = tool.run(&cmd_args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"verified\":true"), "{stdout}");
    assert!(stdout.contains("\"has_timestamp_token\":true"), "{stdout}");

    // 2. Replace file 4's signature with an out-of-window signing_time; batch
    // must fail on file 4 while still verifying the other 5 files.
    let bad_name = "release-04.tar.gz";
    let bad_data = fs::read(tool.dir().join(bad_name)).unwrap();
    let (bad_digest, bad_len) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &bad_data[..]).unwrap();
    let bad_sig = SignatureFile::sign(
        &eph_pair,
        bad_digest,
        bad_len,
        Claims::new((exp + 1000) * 1000).with_name(bad_name.as_bytes()),
    )
    .unwrap()
    .encode()
    .unwrap();
    fs::write(tool.dir().join(format!("{bad_name}.pqsig")), bad_sig).unwrap();

    let mut explicit_args: Vec<String> = vec![
        "--json".to_owned(),
        "verify".to_owned(),
        "--offline".to_owned(),
        "--oidc-issuer".to_owned(),
        issuer.to_owned(),
        "--oidc-repo".to_owned(),
        repo.to_owned(),
        "--oidc-jwks".to_owned(),
        jwks_path.to_str().unwrap().to_owned(),
        "--oidc-attestation".to_owned(),
        att_path.to_str().unwrap().to_owned(),
        "--tsa-cert".to_owned(),
        tsa_cert_path.to_str().unwrap().to_owned(),
    ];
    explicit_args.extend(files.iter().map(|p| p.to_str().unwrap().to_owned()));
    let bad_out = tool.run(&explicit_args);
    assert_eq!(bad_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("release-04.tar.gz"), "{stderr}");
    assert!(stderr.contains("oidc_verification_failed"), "{stderr}");
}

#[test]
fn cli_batch_verify_shared_32_leaf_tlog_checkpoint_and_negative_cases() {
    let tool = Tool::new("batch-tlog-32-leaf");
    let signer = KeyPair::generate(Profile::Default).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let signer_id_hex = hex::encode(signer.key_id().as_bytes());
    let log_id_hex = hex::encode(log_key.key_id().as_bytes());

    let file_count = 32usize;
    let integrated_time_ms = now_secs() * 1000;
    let checkpoint_time_ms = integrated_time_ms + 50;
    let origin = "ordinality.example/tlog/v1";

    let mut files = Vec::with_capacity(file_count);
    let mut statement_ids = Vec::with_capacity(file_count);
    let mut leaves = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("pkg-{i:02}.tar.gz");
        let path = tool.dir().join(&name);
        let data = vec![u8::try_from(i).unwrap(); 2048];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sf = SignatureFile::sign(
            &signer,
            digest,
            length,
            Claims::new(integrated_time_ms).with_name(name.as_bytes()),
        )
        .unwrap();
        let stmt_id = sf.statement_id().unwrap().to_string();
        let leaf = leaf_hash(
            HashAlgorithm::Sha384,
            &tlog_leaf_payload(&sf.signed.payload, integrated_time_ms),
        );
        fs::write(
            tool.dir().join(format!("{name}.pqsig")),
            sf.encode().unwrap(),
        )
        .unwrap();
        files.push(path);
        statement_ids.push(stmt_id);
        leaves.push(leaf);
    }

    let (root, proofs) = build_pow2_merkle_tree(HashAlgorithm::Sha384, &leaves);
    let root_hex = hex::encode(&root);
    let cp_payload = tlog_checkpoint_payload(
        origin,
        file_count as u64,
        HashAlgorithm::Sha384,
        &root,
        checkpoint_time_ms,
    );
    let cp_sig = log_key.sign(&cp_payload).unwrap();

    for (i, (stmt_id, proof)) in statement_ids.iter().zip(proofs.iter()).enumerate() {
        let proof_json = render_tlog_proof_json(
            stmt_id,
            i as u64,
            integrated_time_ms,
            proof,
            origin,
            file_count as u64,
            HashAlgorithm::Sha384,
            &root,
            checkpoint_time_ms,
            log_key.public(),
            &cp_sig,
        );
        fs::write(
            tool.dir()
                .join(format!("pkg-{i:02}.tar.gz.pqsig.tlog.json")),
            proof_json,
        )
        .unwrap();
    }

    // 1. All 32 files verify cleanly with pinned --tlog-key and --tlog-root.
    let mut ok_args: Vec<String> = vec![
        "--json".to_owned(),
        "verify".to_owned(),
        "--offline".to_owned(),
        "--key".to_owned(),
        signer_id_hex.clone(),
        "--tlog-key".to_owned(),
        log_id_hex.clone(),
        "--tlog-root".to_owned(),
        root_hex.clone(),
    ];
    ok_args.extend(files.iter().map(|p| p.to_str().unwrap().to_owned()));
    let ok_out = tool.run(&ok_args);
    assert!(
        ok_out.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(stdout.contains("\"verified\":true"), "{stdout}");
    assert!(stdout.contains(&root_hex), "{stdout}");

    // 2. Tamper checkpoint signature on pkg-03 and Merkle proof on pkg-15.
    let p3_path = tool.dir().join("pkg-03.tar.gz.pqsig.tlog.json");
    let p3_raw = fs::read_to_string(&p3_path).unwrap();
    let sig_hex = hex::encode(cp_sig.bytes());
    let mut bad_sig_bytes = cp_sig.bytes().to_vec();
    bad_sig_bytes[0] ^= 0xff;
    fs::write(
        &p3_path,
        p3_raw.replace(&sig_hex, &hex::encode(&bad_sig_bytes)),
    )
    .unwrap();

    let p15_path = tool.dir().join("pkg-15.tar.gz.pqsig.tlog.json");
    let p15_raw = fs::read_to_string(&p15_path).unwrap();
    let orig_sib = hex::encode(&proofs[15][0]);
    let mut bad_sib = proofs[15][0].clone();
    bad_sib[0] ^= 0xff;
    fs::write(
        &p15_path,
        p15_raw.replace(&orig_sib, &hex::encode(&bad_sib)),
    )
    .unwrap();

    let bad_out = tool.run(&ok_args);
    assert_eq!(bad_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("pkg-03.tar.gz"), "{stderr}");
    assert!(stderr.contains("pkg-15.tar.gz"), "{stderr}");
    assert!(stderr.contains("tlog_verification_failed"), "{stderr}");
}
