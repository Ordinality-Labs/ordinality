//! Integration tests for `pqvcs-build-firewall compare-builds --checksums-out`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const ORD_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SIGN_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const OTHER_DIGEST: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-compare-checksums-{tag}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn firewall_bin() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-build-firewall")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-build-firewall"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-build-firewall")))
}

fn sample_record(env_id: &str, ord_digest: &str, sign_digest: &str) -> String {
    format!(
        "env_id={env_id}\n\
         source_sha256={ORD_DIGEST}\n\
         cargo_lock_sha256={ORD_DIGEST}\n\
         rustc_version=rustc 1.100.1\n\
         cargo_version=cargo 1.100.1\n\
         target=x86_64-pc-windows-msvc\n\
         linker_version=14.44\n\
         sdk_version=10.0.26100.0\n\
         source_date_epoch=1700000000\n\
         rustflags=-C link-arg=/Brepro --remap-path-prefix=<work>=/src\n\
         artifact.pqvcs-sign.exe={sign_digest}\n\
         artifact.ord.exe={ord_digest}\n"
    )
}

#[test]
fn compare_builds_writes_sorted_checksums_on_pass() {
    let dir = tempdir("pass");
    let record_a = dir.join("record-a.txt");
    let record_b = dir.join("record-b.txt");
    let checksums_out = dir.join("out").join("repro-sha256sums.txt");
    fs::write(&record_a, sample_record("env-a", ORD_DIGEST, SIGN_DIGEST)).unwrap();
    fs::write(&record_b, sample_record("env-b", ORD_DIGEST, SIGN_DIGEST)).unwrap();

    let output = Command::new(firewall_bin())
        .arg("compare-builds")
        .arg("--checksums-out")
        .arg(&checksums_out)
        .arg(&record_a)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds");

    assert!(
        output.status.success(),
        "expected success, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("reproducibility: PASS (2 artifacts identical)"),
        "unexpected stdout: {stdout}"
    );
    let written = fs::read_to_string(&checksums_out).unwrap();
    assert_eq!(
        written,
        format!("{ORD_DIGEST}  ord.exe\n{SIGN_DIGEST}  pqvcs-sign.exe\n")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compare_builds_refuses_to_write_checksums_on_mismatch() {
    let dir = tempdir("mismatch");
    let record_a = dir.join("record-a.txt");
    let record_b = dir.join("record-b.txt");
    let checksums_out = dir.join("repro-sha256sums.txt");
    fs::write(&record_a, sample_record("env-a", ORD_DIGEST, SIGN_DIGEST)).unwrap();
    fs::write(&record_b, sample_record("env-b", ORD_DIGEST, OTHER_DIGEST)).unwrap();

    let output = Command::new(firewall_bin())
        .arg("compare-builds")
        .arg("--checksums-out")
        .arg(&checksums_out)
        .arg(&record_a)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ERR_REPRO_ARTIFACT_MISMATCH") && stderr.contains("pqvcs-sign.exe"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !checksums_out.exists(),
        "checksums file must not be written on mismatch"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compare_builds_refuses_to_write_checksums_on_parse_refusal() {
    let dir = tempdir("parse-refusal");
    let record_a = dir.join("record-a.txt");
    let record_b = dir.join("record-b.txt");
    let checksums_out = dir.join("repro-sha256sums.txt");
    fs::write(&record_a, "not-a-valid-line\n").unwrap();
    fs::write(&record_b, sample_record("env-b", ORD_DIGEST, SIGN_DIGEST)).unwrap();

    let output = Command::new(firewall_bin())
        .arg("compare-builds")
        .arg("--checksums-out")
        .arg(&checksums_out)
        .arg(&record_a)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("reproducibility: REFUSED"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !checksums_out.exists(),
        "checksums file must not be written on parse refusal"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compare_builds_rejects_invalid_checksums_out_flags() {
    let dir = tempdir("bad-flags");
    let record_a = dir.join("record-a.txt");
    let record_b = dir.join("record-b.txt");
    let checksums_out = dir.join("repro-sha256sums.txt");
    fs::write(&record_a, sample_record("env-a", ORD_DIGEST, SIGN_DIGEST)).unwrap();
    fs::write(&record_b, sample_record("env-b", ORD_DIGEST, SIGN_DIGEST)).unwrap();

    let missing_value = Command::new(firewall_bin())
        .args(["compare-builds", "--checksums-out"])
        .output()
        .expect("run pqvcs-build-firewall compare-builds");
    assert_eq!(missing_value.status.code(), Some(2));

    let duplicate = Command::new(firewall_bin())
        .arg("compare-builds")
        .arg("--checksums-out")
        .arg(&checksums_out)
        .arg("--checksums-out")
        .arg(&checksums_out)
        .arg(&record_a)
        .arg(&record_b)
        .output()
        .expect("run pqvcs-build-firewall compare-builds");
    assert_eq!(duplicate.status.code(), Some(2));
    assert!(!checksums_out.exists());

    let _ = fs::remove_dir_all(&dir);
}
