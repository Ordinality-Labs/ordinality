use std::fs;

use pqvcs_kernel::crypto::{verify_signature, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_wire::hosted_bundle::SignedEnrollmentBundle;

use super::{bootstrap_appliance, random_bytes, BootstrapOptions};
use crate::daemon_backup::BACKUP_DAEMON_KIND;
use crate::daemon_config::DaemonConfig;
use crate::daemon_telemetry::TELEMETRY_DAEMON_KIND;
use crate::daemon_witness::{WitnessOperatorDaemon, WITNESS_DAEMON_KIND};

#[test]
fn bootstrap_provisions_valid_configs_and_signed_bundle() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-appliance-test-{}",
        hex::encode(random_bytes::<8>().expect("rng"))
    ));
    let opts = BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        ..BootstrapOptions::default()
    };
    let out = bootstrap_appliance(&opts).expect("bootstrap should succeed");

    // All 4 companion daemon configs must load cleanly with non-loopback bind in appliance mode.
    let w1_cfg = DaemonConfig::load(&out.witness1_config, WITNESS_DAEMON_KIND)
        .expect("witness-1.conf should load");
    let w2_cfg = DaemonConfig::load(&out.witness2_config, WITNESS_DAEMON_KIND)
        .expect("witness-2.conf should load");
    let _bk_cfg = DaemonConfig::load(&out.backup_config, BACKUP_DAEMON_KIND)
        .expect("backup.conf should load");
    let _tel_cfg = DaemonConfig::load(&out.telemetry_config, TELEMETRY_DAEMON_KIND)
        .expect("telemetry.conf should load");

    WitnessOperatorDaemon::load(
        &out.witness1_config,
        w1_cfg.independence.logical_id,
        w1_cfg.independence.key_custody,
        w1_cfg.independence.failure_domain,
        w1_cfg.storage_dir,
    )
    .expect("witness-1 daemon should load");
    WitnessOperatorDaemon::load(
        &out.witness2_config,
        w2_cfg.independence.logical_id,
        w2_cfg.independence.key_custody,
        w2_cfg.independence.failure_domain,
        w2_cfg.storage_dir,
    )
    .expect("witness-2 daemon should load");

    // Signed enrollment bundle must decode and verify against publisher.pub.
    let bundle_text =
        fs::read_to_string(&out.enrollment_bundle).expect("read enrollment-bundle.txt");
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text).expect("decode signed bundle");
    let pub_bytes = fs::read(&out.publisher_public_key).expect("read publisher.pub");
    assert_eq!(pub_bytes, bundle.payload.publisher_public_key);

    let pub_file = PublicKeyFile::decode(&pub_bytes).expect("decode publisher.pub");
    let sig_alg = SigAlgorithm::from_id(&bundle.signature_algorithm).expect("valid signature alg");
    assert_eq!(sig_alg, pub_file.key.alg());
    let sig = Signature::new(sig_alg, bundle.signature.clone());
    let canonical = bundle.payload.canonical_bytes().expect("canonical bytes");
    verify_signature(&pub_file.key, &canonical, &sig).expect("bundle signature must verify");

    // Tampering with endpoint must fail verification.
    let mut tampered_payload = bundle.payload.clone();
    tampered_payload.endpoint = "evil.example:9999".to_owned();
    let tampered_bytes = tampered_payload.canonical_bytes().expect("canonical");
    assert!(verify_signature(&pub_file.key, &tampered_bytes, &sig).is_err());

    let _ = fs::remove_dir_all(&dir);
}
