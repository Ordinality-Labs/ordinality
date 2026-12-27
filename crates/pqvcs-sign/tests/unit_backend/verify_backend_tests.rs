use pqvcs_kernel::encoding::Canonical;
use pqvcs_sign::sign::SIGNATURE_SUFFIX;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_sign::verify::{verify_batch_with_workers, VerifyArgs, VerifyContext};

#[test]
fn backend_batch_verify_single_and_multi_worker_match_for_mixed_inputs() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-order-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let unpinned_key = KeyPair::generate(Profile::Default).unwrap();
    let pins = vec![key.key_id(), strict_key.key_id()];

    let mut files = Vec::new();
    for i in 0..12usize {
        let name = format!("item-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![u8::try_from(i).unwrap(); 2048 + i * 31];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_path = dir.join(format!("{name}.pqsig"));
        match i {
            // Missing signature file
            2 => {}
            // Malformed signature file
            5 => {
                fs::write(&sig_path, b"not a valid pqsig").unwrap();
            }
            // Unpinned signer key
            8 => {
                let sig = SignatureFile::sign(
                    &unpinned_key,
                    digest,
                    length,
                    Claims::new(100).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
            }
            // Tampered artifact bytes (digest mismatch)
            10 => {
                let sig = SignatureFile::sign(
                    &key,
                    digest,
                    length,
                    Claims::new(100).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
                let mut bad = data;
                bad[0] ^= 0xff;
                fs::write(&path, bad).unwrap();
            }
            // Valid composite or strict artifact
            _ => {
                let signer = if i % 2 == 0 { &key } else { &strict_key };
                let sig = SignatureFile::sign(
                    signer,
                    digest,
                    length,
                    Claims::new(100 + u64::try_from(i).unwrap()).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
            }
        }
        files.push(path);
    }

    let args = VerifyArgs {
        files: files.clone(),
        keys: pins.clone(),
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: None,
        tlog_root: None,
        tsa_cert: None,
        revocation_file: None,
        revocation_authorities: Vec::new(),
        sig: None,
        sig_dir: None,
        digest: None,
        profile: None,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
    };
    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
    };

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(seq.len(), par.len());
    for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
        match (a, b) {
            (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
            }
            (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_large_files_last_and_non_regular_match_single_worker() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-batch-lpt-order-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let pins = vec![key.key_id()];

    let sign_file = |path: &Path, data: &[u8]| {
        fs::write(path, data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let name = path.file_name().unwrap().as_encoded_bytes();
        let sig = SignatureFile::sign(&key, digest, length, Claims::new(200).with_name(name))
            .unwrap()
            .encode()
            .unwrap();
        let mut sig_path = path.as_os_str().to_os_string();
        sig_path.push(SIGNATURE_SUFFIX);
        fs::write(PathBuf::from(sig_path), sig).unwrap();
    };

    let small_a = dir.join("a-small.bin");
    sign_file(&small_a, b"tiny-a");

    let missing = dir.join("b-missing.bin");
    let subdir = dir.join("c-dir");
    fs::create_dir(&subdir).unwrap();

    let small_d = dir.join("d-small.bin");
    sign_file(&small_d, b"tiny-d");

    let large_e = dir.join("e-large.bin");
    sign_file(&large_e, &vec![0x5au8; 128 * 1024]);

    let large_f = dir.join("f-large.bin");
    sign_file(&large_f, &vec![0xa5u8; 256 * 1024]);

    let files = vec![small_a, missing, subdir, small_d, large_e, large_f];
    let args = VerifyArgs {
        files: files.clone(),
        keys: pins.clone(),
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: None,
        tlog_root: None,
        tsa_cert: None,
        revocation_file: None,
        revocation_authorities: Vec::new(),
        sig: None,
        sig_dir: None,
        digest: None,
        profile: None,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
    };

    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
    };

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(seq.len(), files.len());
    assert_eq!(seq.len(), par.len());
    for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
        match (a, b) {
            (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
            }
            (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}
