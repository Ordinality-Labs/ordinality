//! Microbenchmark comparing stateless [`verify_checkpoint`] against cached
//! [`CheckpointVerifier::verify`] over 500 composite (Default_Profile) iterations.
//!
//! Run with:
//! `cargo run --release --config 'profile.release.package.pqvcs-dev-feature-unify.debug-assertions=true' -p pqvcs-kernel --features bench-examples --example checkpoint_verify_bench`

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    unsafe_code
)]

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use pqvcs_kernel::clock::FixedClock;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::log::{
    verify_checkpoint, ActionLog, CheckpointVerifier, LogConfig, LogKind, MemoryLogStorage,
    VerifiedLogKeyCertificate,
};
use pqvcs_kernel::root::{
    log_key_certificate_digest, LogKeyCertificate, RootSignature, SignedLogKeyCertificate,
};

const WARMUP: usize = 20;
const ITERATIONS: usize = 500;

fn summarize(samples_ns: &mut [u128]) -> (f64, f64) {
    samples_ns.sort_unstable();
    let mid = samples_ns.len() / 2;
    let p50_ns = samples_ns.get(mid).copied().unwrap_or(0);
    let total_ns: u128 = samples_ns.iter().copied().sum();
    let count = u128::try_from(samples_ns.len()).unwrap_or(1).max(1);
    #[allow(clippy::cast_precision_loss)]
    let p50_us = (p50_ns as f64) / 1_000.0;
    #[allow(clippy::cast_precision_loss)]
    let mean_us = (total_ns as f64) / (count as f64) / 1_000.0;
    (p50_us, mean_us)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(FixedClock::new(1_500));
    let mut log = ActionLog::open(
        MemoryLogStorage::new(),
        LogConfig {
            log_id: b"bench-repo".to_vec(),
            kind: LogKind::Repo,
            profile: Profile::Default,
            alg: HashAlgorithm::Sha384,
        },
        Box::new(clock),
    )?;

    let root_key = KeyPair::generate(Profile::Default)?;
    let log_key = KeyPair::generate(Profile::Default)?;
    let checkpoint = log.close_batch(&log_key)?;

    let cert_bytes = LogKeyCertificate {
        log_public_key: log_key.public().clone(),
        not_before: 0,
        not_after: 10_000,
        root_key_id: root_key.key_id(),
    }
    .encode()?;
    let digest = log_key_certificate_digest(&cert_bytes)?;
    let cert = SignedLogKeyCertificate {
        certificate: cert_bytes,
        signature: RootSignature {
            signature: root_key.sign(&digest)?,
            one_time_index: None,
        },
    };

    // Warmup both paths.
    let mut verifier =
        CheckpointVerifier::from_certificate(&cert, root_key.public(), Profile::Default)?;
    for _ in 0..WARMUP {
        verify_checkpoint(
            black_box(&checkpoint),
            black_box(&cert),
            black_box(root_key.public()),
            Profile::Default,
        )?;
        verifier.verify(black_box(&checkpoint))?;
    }

    // Measure stateless verify_checkpoint (baseline).
    let mut stateless_ns = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let start = Instant::now();
        verify_checkpoint(
            black_box(&checkpoint),
            black_box(&cert),
            black_box(root_key.public()),
            Profile::Default,
        )?;
        stateless_ns.push(start.elapsed().as_nanos());
    }

    // Measure cached CheckpointVerifier::verify.
    let mut cached_ns = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let start = Instant::now();
        verifier.verify(black_box(&checkpoint))?;
        cached_ns.push(start.elapsed().as_nanos());
    }

    // Measure VerifiedLogKeyCertificate::verify_checkpoint (cached cert, per-call scratch).
    let verified_cert =
        VerifiedLogKeyCertificate::verify(&cert, root_key.public(), Profile::Default)?;
    let mut verified_cert_ns = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let start = Instant::now();
        verified_cert.verify_checkpoint(black_box(&checkpoint))?;
        verified_cert_ns.push(start.elapsed().as_nanos());
    }

    let (stateless_p50, stateless_mean) = summarize(&mut stateless_ns);
    let (cached_p50, cached_mean) = summarize(&mut cached_ns);
    let (verified_p50, verified_mean) = summarize(&mut verified_cert_ns);
    let speedup_p50 = stateless_p50 / cached_p50;
    let speedup_mean = stateless_mean / cached_mean;

    println!("iterations: {ITERATIONS} (Profile::Default composite)");
    println!("verify_checkpoint (stateless):                 p50 = {stateless_p50:.2} us, mean = {stateless_mean:.2} us");
    println!("CheckpointVerifier::verify (cached):           p50 = {cached_p50:.2} us, mean = {cached_mean:.2} us");
    println!("VerifiedLogKeyCertificate::verify_checkpoint:  p50 = {verified_p50:.2} us, mean = {verified_mean:.2} us");
    println!("speedup (CheckpointVerifier vs stateless):     p50 = {speedup_p50:.2}x, mean = {speedup_mean:.2}x");
    Ok(())
}
