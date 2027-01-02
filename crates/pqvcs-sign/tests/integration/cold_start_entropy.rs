//! Cold-start latency regression check for AWS-LC CPU jitter entropy opt-out.
//!
//! `aws-lc-sys` compiles CPU jitter entropy unoptimized (`-O0`) by default,
//! causing a deterministic 60-83 ms user-space stall on every cold invocation
//! of `pqvcs-sign sign` and `pqvcs-sign keygen`. `.cargo/config.toml` sets
//! `AWS_LC_SYS_NO_JITTER_ENTROPY = "1"` so non-FIPS workspace builds seed
//! AWS-LC's DRBG directly from the OS CSPRNG plus hardware RNG.
//!
//! This test verifies that cold-start invocations of `pqvcs-sign sign --force`
//! and `pqvcs-sign keygen` complete without that startup stall by comparing
//! their minimum cold-start wall-clock time across interleaved rounds against
//! `pqvcs-sign --version` (which does not initialize AWS-LC's RNG).

use std::time::{Duration, Instant};

use crate::common::Tool;

const ROUNDS: usize = 7;
// With AWS_LC_SYS_NO_JITTER_ENTROPY=1, cold-start sign and keygen add only a
// few milliseconds over `--version` on Unix. Without it, every process burns
// 60-83 ms of unoptimized CPU jitter entropy before the first DRBG seed.
// Taking the minimum across interleaved rounds filters out transient CI
// scheduler spikes while reliably catching the deterministic jitter-entropy
// floor.
#[cfg(not(windows))]
const MAX_COLD_START_OVERHEAD: Duration = Duration::from_millis(40);
// On Windows CI runners, `sign` and `keygen` perform NTFS file creation, read,
// and write operations that `--version` skips, adding higher baseline file-open
// and process-creation overhead variance (40-50 ms observed under shard load).
// Allow 75 ms on Windows so NTFS/process jitter does not flake while still
// catching a multi-tens-of-milliseconds AWS-LC jitter entropy stall on top of
// baseline sign/keygen work.
#[cfg(windows)]
const MAX_COLD_START_OVERHEAD: Duration = Duration::from_millis(75);

fn measure_cmd(tool: &Tool, args: &[&str]) -> Duration {
    let start = Instant::now();
    let out = tool.run(args);
    let elapsed = start.elapsed();
    assert!(
        out.status.success(),
        "pqvcs-sign {:?} failed (status {:?}): {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
    );
    elapsed
}

#[test]
fn cold_start_sign_and_keygen_avoid_jitter_entropy_stall() {
    let tool = Tool::new("cold_start_entropy");
    let key_path = tool.dir().join("bench-key");
    let artifact_path = tool.dir().join("artifact.bin");
    std::fs::write(
        &artifact_path,
        b"ordinality cold-start entropy regression check\n",
    )
    .unwrap();

    let key_str = key_path.to_str().unwrap();
    let artifact_str = artifact_path.to_str().unwrap();

    let init_out = tool.run(["keygen", "--out", key_str]);
    assert!(
        init_out.status.success(),
        "initial keygen failed: {}",
        String::from_utf8_lossy(&init_out.stderr),
    );

    let mut min_version = Duration::MAX;
    let mut min_sign = Duration::MAX;
    let mut min_keygen = Duration::MAX;

    for round in 0..ROUNDS {
        let round_key = tool.dir().join(format!("keygen-round-{round}"));
        let round_key_str = round_key.to_str().unwrap();

        let version_elapsed = measure_cmd(&tool, &["--version"]);
        let sign_elapsed = measure_cmd(
            &tool,
            &["sign", "--key-file", key_str, "--force", artifact_str],
        );
        let keygen_elapsed = measure_cmd(&tool, &["keygen", "--out", round_key_str]);

        min_version = min_version.min(version_elapsed);
        min_sign = min_sign.min(sign_elapsed);
        min_keygen = min_keygen.min(keygen_elapsed);
    }

    let sign_overhead = min_sign.saturating_sub(min_version);
    let keygen_overhead = min_keygen.saturating_sub(min_version);

    assert!(
        sign_overhead < MAX_COLD_START_OVERHEAD,
        "pqvcs-sign sign cold-start overhead {:?} exceeded {:?} \
         (min_sign={:?}, min_version={:?}); verify AWS_LC_SYS_NO_JITTER_ENTROPY=1 \
         is active in .cargo/config.toml and not overridden to 0",
        sign_overhead,
        MAX_COLD_START_OVERHEAD,
        min_sign,
        min_version,
    );
    assert!(
        keygen_overhead < MAX_COLD_START_OVERHEAD,
        "pqvcs-sign keygen cold-start overhead {:?} exceeded {:?} \
         (min_keygen={:?}, min_version={:?}); verify AWS_LC_SYS_NO_JITTER_ENTROPY=1 \
         is active in .cargo/config.toml and not overridden to 0",
        keygen_overhead,
        MAX_COLD_START_OVERHEAD,
        min_keygen,
        min_version,
    );
}
