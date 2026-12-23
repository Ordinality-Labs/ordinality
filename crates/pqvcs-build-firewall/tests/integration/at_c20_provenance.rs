//! Feature: m4-server-core, Task 1.68, AT-C20 / DF-05: locked graph provenance.
//!
//! Positive case plus intended mutants over a synthetic offline source store.
//! Every refusal must name the exact package and leave the store untouched.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_build_firewall::{
    attest_closure, ClosurePackage, ProvenanceRefusal, SourceArchive, SourceReader,
};

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// SHA-256 of the exact bytes, via the one approved provider.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn package(name: &str, bytes: &[u8]) -> ClosurePackage {
    let sha = sha256_hex(bytes);
    ClosurePackage {
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        lock_sha256: sha.clone(),
        approved_sha256: sha,
        license: "MIT".to_owned(),
        source: REGISTRY.to_owned(),
    }
}

/// Disk-backed reader with the cargo registry-cache layout.
struct DirReader<'a>(&'a Path);

impl SourceReader for DirReader<'_> {
    fn read_archive(&self, name: &str, version: &str) -> Result<Option<SourceArchive>, io::Error> {
        match fs::read(self.0.join(format!("{name}-{version}.crate"))) {
            Ok(bytes) => Ok(Some(SourceArchive::Bytes(bytes))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn count_unused_archives(&self, closure: &BTreeSet<String>) -> Result<usize, io::Error> {
        let mut unused = 0;
        for entry in fs::read_dir(self.0)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.ends_with(".crate") && !closure.contains(&name) {
                unused += 1;
            }
        }
        Ok(unused)
    }
}

fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    entries.sort();
    entries
}

fn store(dir: &Path) -> Vec<ClosurePackage> {
    fs::write(dir.join("alpha-1.0.0.crate"), b"alpha-bytes").unwrap();
    fs::write(dir.join("beta-1.0.0.crate"), b"beta-bytes").unwrap();
    vec![
        package("alpha", b"alpha-bytes"),
        package("beta", b"beta-bytes"),
    ]
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqvcs-prov-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn matching_sources_attest_deterministically() {
    let dir = tempdir("pos");
    let packages = store(&dir);
    fs::write(dir.join("extra-9.9.9.crate"), b"unused").unwrap();
    let first = attest_closure(&packages, &DirReader(&dir)).unwrap();
    let mut shuffled = packages.clone();
    shuffled.reverse();
    let second = attest_closure(&shuffled, &DirReader(&dir)).unwrap();
    assert_eq!(first.closure_digest(), second.closure_digest());
    assert_eq!(first.packages().len(), 2);
    assert_eq!(first.unused_archives(), 1);
    let sbom = first.to_cyclonedx_json();
    assert!(sbom.contains("\"specVersion\": \"1.5\""));
    assert!(sbom.contains("pkg:cargo/alpha@1.0.0"));
    assert!(sbom.contains("pkg:cargo/beta@1.0.0"));
    assert!(sbom.contains(&sha256_hex(b"beta-bytes")));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn flipped_byte_names_the_substituted_package() {
    let dir = tempdir("flip");
    let packages = store(&dir);
    fs::write(dir.join("beta-1.0.0.crate"), b"beta-byteX").unwrap();
    let before = snapshot(&dir);
    let error = attest_closure(&packages, &DirReader(&dir)).unwrap_err();
    match error {
        ProvenanceRefusal::SourceChecksumMismatch {
            name,
            version,
            expected,
            actual,
        } => {
            assert_eq!((name.as_str(), version.as_str()), ("beta", "1.0.0"));
            assert_eq!(expected, sha256_hex(b"beta-bytes"));
            assert_eq!(actual, sha256_hex(b"beta-byteX"));
        }
        other => panic!("unexpected refusal {other:?}"),
    }
    assert_eq!(before, snapshot(&dir), "refusal must not change the store");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_archive_is_refused() {
    let dir = tempdir("missing");
    let packages = store(&dir);
    fs::remove_file(dir.join("alpha-1.0.0.crate")).unwrap();
    let before = snapshot(&dir);
    let error = attest_closure(&packages, &DirReader(&dir)).unwrap_err();
    assert!(matches!(
        &error,
        ProvenanceRefusal::MissingSource { name, .. } if name == "alpha"
    ));
    assert_eq!(error.code(), "ERR_SOURCE_MISSING");
    assert_eq!(before, snapshot(&dir));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lock_and_approved_checksums_must_agree() {
    let dir = tempdir("disagree");
    let mut packages = store(&dir);
    packages[1].lock_sha256 = sha256_hex(b"something else");
    let error = attest_closure(&packages, &DirReader(&dir)).unwrap_err();
    assert!(matches!(
        &error,
        ProvenanceRefusal::LockApprovedChecksumMismatch { name, .. } if name == "beta"
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn swapped_archives_are_refused() {
    let dir = tempdir("swap");
    let packages = store(&dir);
    fs::write(dir.join("alpha-1.0.0.crate"), b"beta-bytes").unwrap();
    fs::write(dir.join("beta-1.0.0.crate"), b"alpha-bytes").unwrap();
    let before = snapshot(&dir);
    let error = attest_closure(&packages, &DirReader(&dir)).unwrap_err();
    assert!(matches!(
        &error,
        ProvenanceRefusal::SourceChecksumMismatch { name, .. } if name == "alpha"
    ));
    assert_eq!(before, snapshot(&dir));
    let _ = fs::remove_dir_all(&dir);
}
