//! Unit tests for target-aware reproducible build record validation across
//! Linux GNU, macOS Darwin, and Windows MSVC (x86_64 and aarch64).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use pqvcs_build_firewall::{compare_builds, BuildRecord};

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn linux_record(env_id: &str, target: &str, digest: &str) -> String {
    format!(
        "env_id={env_id}\n\
         source_sha256={DIGEST_A}\n\
         cargo_lock_sha256={DIGEST_A}\n\
         rustc_version=rustc 1.100.1\n\
         cargo_version=cargo 1.100.1\n\
         target={target}\n\
         linker_version=GNU ld 2.42\n\
         sysroot_version=ldd (Ubuntu GLIBC 2.39)\n\
         source_date_epoch=1700000000\n\
         rustflags=--remap-path-prefix=/work=/src -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,pack-relative-relocs\n\
         cflags=-ffile-prefix-map=/work=/src -fdebug-prefix-map=/work=/src\n\
         artifact.ord={digest}\n\
         artifact.pqvcs-sign={digest}\n"
    )
}

fn macos_record(env_id: &str, target: &str, digest: &str) -> String {
    format!(
        "env_id={env_id}\n\
         source_sha256={DIGEST_A}\n\
         cargo_lock_sha256={DIGEST_A}\n\
         rustc_version=rustc 1.100.1\n\
         cargo_version=cargo 1.100.1\n\
         target={target}\n\
         linker_version=Apple clang 16.0.0\n\
         sdk_version=macOS 15.2 (24C101) / SDK 15.2\n\
         source_date_epoch=1700000000\n\
         rustflags=--remap-path-prefix=/work=/src -C link-arg=-Wl,-no_uuid\n\
         cflags=-ffile-prefix-map=/work=/src -fdebug-prefix-map=/work=/src\n\
         zero_ar_date=1\n\
         artifact.ord={digest}\n\
         artifact.pqvcs-sign={digest}\n"
    )
}

fn windows_arm64_record(env_id: &str, digest: &str) -> String {
    format!(
        "env_id={env_id}\n\
         source_sha256={DIGEST_A}\n\
         cargo_lock_sha256={DIGEST_A}\n\
         rustc_version=rustc 1.100.1\n\
         cargo_version=cargo 1.100.1\n\
         target=aarch64-pc-windows-msvc\n\
         linker_version=Microsoft (R) Incremental Linker Version 14.44\n\
         sdk_version=10.0.26100.0\n\
         source_date_epoch=1700000000\n\
         rustflags=--remap-path-prefix=C:\\work=/src -C link-arg=/Brepro -C link-arg=/PDBALTPATH:%_PDB%\n\
         artifact.ord.exe={digest}\n\
         artifact.pqvcs-sign.exe={digest}\n"
    )
}

#[test]
fn linux_gnu_x86_64_and_aarch64_pass_and_refuse_missing_flags_or_sysroot() {
    for target in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let a = BuildRecord::parse(&linux_record("a-runner1", target, DIGEST_A)).unwrap();
        let b = BuildRecord::parse(&linux_record("b-runner2", target, DIGEST_A)).unwrap();
        let release = compare_builds(&a, &b).unwrap();
        assert_eq!(release.artifacts.len(), 2);

        let missing_sysroot = linux_record("a-runner1", target, DIGEST_A)
            .lines()
            .filter(|line| !line.starts_with("sysroot_version="))
            .collect::<Vec<_>>()
            .join("\n");
        let missing_err = BuildRecord::parse(&missing_sysroot).unwrap_err();
        assert_eq!(missing_err.code(), "ERR_REPRO_MISSING_KEY");
        assert!(missing_err.to_string().contains("sysroot_version"));

        let sysroot_drift =
            linux_record("b-runner2", target, DIGEST_A).replace("GLIBC 2.39", "GLIBC 2.40");
        let drift_err =
            compare_builds(&a, &BuildRecord::parse(&sysroot_drift).unwrap()).unwrap_err();
        assert_eq!(drift_err.code(), "ERR_REPRO_INPUT_MISMATCH");
        assert!(drift_err.to_string().contains("sysroot_version"));

        let no_build_id_a =
            linux_record("a-runner1", target, DIGEST_A).replace("--build-id=none", "--as-needed");
        let no_build_id_b =
            linux_record("b-runner2", target, DIGEST_A).replace("--build-id=none", "--as-needed");
        let err = compare_builds(
            &BuildRecord::parse(&no_build_id_a).unwrap(),
            &BuildRecord::parse(&no_build_id_b).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "ERR_REPRO_NO_DETERMINISTIC_LINKER_FLAG");
        assert!(err.to_string().contains("--build-id=none"));

        let mismatch = BuildRecord::parse(&linux_record("b-runner2", target, DIGEST_B)).unwrap();
        assert_eq!(
            compare_builds(&a, &mismatch).unwrap_err().code(),
            "ERR_REPRO_ARTIFACT_MISMATCH"
        );
    }
}

#[test]
fn macos_darwin_x86_64_and_aarch64_pass_and_refuse_missing_flags_or_sdk() {
    for target in ["x86_64-apple-darwin", "aarch64-apple-darwin"] {
        let a = BuildRecord::parse(&macos_record("a-mac1", target, DIGEST_A)).unwrap();
        let b = BuildRecord::parse(&macos_record("b-mac2", target, DIGEST_A)).unwrap();
        let release = compare_builds(&a, &b).unwrap();
        assert_eq!(release.artifacts.len(), 2);

        let missing_sdk = macos_record("a-mac1", target, DIGEST_A)
            .lines()
            .filter(|line| !line.starts_with("sdk_version="))
            .collect::<Vec<_>>()
            .join("\n");
        let missing_err = BuildRecord::parse(&missing_sdk).unwrap_err();
        assert_eq!(missing_err.code(), "ERR_REPRO_MISSING_KEY");
        assert!(missing_err.to_string().contains("sdk_version"));

        let sdk_drift = macos_record("b-mac2", target, DIGEST_A).replace("SDK 15.2", "SDK 15.4");
        let drift_err = compare_builds(&a, &BuildRecord::parse(&sdk_drift).unwrap()).unwrap_err();
        assert_eq!(drift_err.code(), "ERR_REPRO_INPUT_MISMATCH");
        assert!(drift_err.to_string().contains("sdk_version"));

        let no_uuid_a = macos_record("a-mac1", target, DIGEST_A).replace("-no_uuid", "-dead_strip");
        let no_uuid_b = macos_record("b-mac2", target, DIGEST_A).replace("-no_uuid", "-dead_strip");
        let err = compare_builds(
            &BuildRecord::parse(&no_uuid_a).unwrap(),
            &BuildRecord::parse(&no_uuid_b).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "ERR_REPRO_NO_DETERMINISTIC_LINKER_FLAG");
        assert!(err.to_string().contains("-no_uuid"));

        let zero_ar_drift =
            macos_record("b-mac2", target, DIGEST_A).replace("zero_ar_date=1", "zero_ar_date=0");
        let zero_ar_err =
            compare_builds(&a, &BuildRecord::parse(&zero_ar_drift).unwrap()).unwrap_err();
        assert_eq!(zero_ar_err.code(), "ERR_REPRO_INPUT_MISMATCH");
        assert!(zero_ar_err.to_string().contains("zero_ar_date"));
    }
}

#[test]
fn windows_arm64_passes_and_enforces_brepro_and_sdk_version() {
    let a = BuildRecord::parse(&windows_arm64_record("a-arm1", DIGEST_A)).unwrap();
    let b = BuildRecord::parse(&windows_arm64_record("b-arm2", DIGEST_A)).unwrap();
    let release = compare_builds(&a, &b).unwrap();
    assert_eq!(release.artifacts.len(), 2);

    let no_brepro_a = windows_arm64_record("a-arm1", DIGEST_A).replace("/Brepro", "/OPT:REF");
    let no_brepro_b = windows_arm64_record("b-arm2", DIGEST_A).replace("/Brepro", "/OPT:REF");
    let brepro_err = compare_builds(
        &BuildRecord::parse(&no_brepro_a).unwrap(),
        &BuildRecord::parse(&no_brepro_b).unwrap(),
    )
    .unwrap_err();
    assert_eq!(brepro_err.code(), "ERR_REPRO_NO_BREPRO");

    let missing_sdk = windows_arm64_record("a-arm1", DIGEST_A)
        .lines()
        .filter(|line| !line.starts_with("sdk_version="))
        .collect::<Vec<_>>()
        .join("\n");
    let missing_err = BuildRecord::parse(&missing_sdk).unwrap_err();
    assert_eq!(missing_err.code(), "ERR_REPRO_MISSING_KEY");
    assert!(missing_err.to_string().contains("sdk_version"));
}

#[test]
fn unsupported_target_fails_closed() {
    let unknown = linux_record("a-runner1", "x86_64-unknown-linux-gnu", DIGEST_A).replace(
        "target=x86_64-unknown-linux-gnu",
        "target=wasm32-unknown-unknown",
    );
    let err = BuildRecord::parse(&unknown).unwrap_err();
    assert_eq!(err.code(), "ERR_REPRO_UNSUPPORTED_TARGET");
    assert!(err.to_string().contains("wasm32-unknown-unknown"));
}
