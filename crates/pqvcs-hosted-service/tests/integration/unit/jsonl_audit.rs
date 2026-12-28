use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_hosted_service::{JsonlAuditExporter, SIEM_AUDIT_SCHEMA};
use serde_json::Value;

fn temp_audit_dir(label: &str) -> PathBuf {
    let mut buf = [0u8; 8];
    SystemRandom::new().fill(&mut buf).expect("rng");
    let dir = std::env::temp_dir().join(format!("pqvcs-jsonl-audit-{label}-{}", hex::encode(buf)));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn read_records(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).expect("read audit jsonl");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl line"))
        .collect()
}

fn assert_linear_chain(records: &[Value], start_revision: u64, initial_prev_digest: &str) {
    let mut expected_prev = initial_prev_digest.to_owned();
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(rec["schema"].as_str(), Some(SIEM_AUDIT_SCHEMA));
        assert_eq!(
            rec["revision"].as_u64(),
            Some(start_revision + idx as u64),
            "revision mismatch at index {idx}"
        );
        assert_eq!(
            rec["prev_digest"].as_str(),
            Some(expected_prev.as_str()),
            "prev_digest mismatch at index {idx}"
        );
        let event_digest = rec["event_digest"]
            .as_str()
            .expect("event_digest must be a string");
        assert_eq!(event_digest.len(), 96);
        expected_prev = event_digest.to_owned();
    }
}

#[test]
fn empty_single_and_multi_line_chains_match_warm_and_cold_exporters() {
    let dir = temp_audit_dir("basic");
    let path = dir.join("nested").join("audit.jsonl");
    let scope = [0x42u8; 48];
    let zero_hex = hex::encode([0u8; 48]);

    // 1. Non-existent file (creates parent dirs lazily) -> revision 1, prev = 0.
    let warm = JsonlAuditExporter::new(&path);
    let r1 = warm
        .append_governance_event(
            1_000,
            "alice@example.com",
            &scope,
            "oidc-login",
            "host-accepted",
        )
        .expect("append r1");
    assert_eq!(r1.revision, 1);
    assert_eq!(r1.prev_digest_hex, zero_hex);

    // 2. Single-line file via cold exporter -> revision 2, prev = r1.event_digest.
    let cold = JsonlAuditExporter::new(&path);
    let r2 = cold
        .append_governance_event(
            2_000,
            "bob@example.com",
            &scope,
            "proof-push",
            "host-accepted",
        )
        .expect("append r2");
    assert_eq!(r2.revision, 2);
    assert_eq!(r2.prev_digest_hex, r1.event_digest_hex);

    // 3. Warm exporter sees file length grew (cache miss -> reverse-tail), then warm cache hit on r4.
    let r3 = warm
        .append_governance_event(
            3_000,
            "carol@example.com",
            &scope,
            "policy-publish",
            "host-accepted",
        )
        .expect("append r3");
    assert_eq!(r3.revision, 3);
    assert_eq!(r3.prev_digest_hex, r2.event_digest_hex);

    let cloned = warm.clone();
    let r4 = cloned
        .append_governance_event(
            4_000,
            "dave@example.com",
            &scope,
            "grant-revoke",
            "host-accepted",
        )
        .expect("append r4");
    assert_eq!(r4.revision, 4);
    assert_eq!(r4.prev_digest_hex, r3.event_digest_hex);

    let records = read_records(&path);
    assert_eq!(records.len(), 4);
    assert_linear_chain(&records, 1, &zero_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn handles_empty_existing_file_and_trailing_blank_lines() {
    let dir = temp_audit_dir("blanks");
    let path = dir.join("audit.jsonl");
    let scope = [0x11u8; 48];
    let zero_hex = hex::encode([0u8; 48]);

    // Pre-create an empty file with only whitespace lines.
    fs::write(&path, "\n   \n\t\r\n").expect("write blank file");

    let exporter = JsonlAuditExporter::new(&path);
    let r1 = exporter
        .append_governance_event(10, "alice", &scope, "oidc-login", "host-accepted")
        .expect("append r1");
    assert_eq!(r1.revision, 1);
    assert_eq!(r1.prev_digest_hex, zero_hex);

    // Externally append multiple trailing blank lines.
    {
        let mut f = OpenOptions::new().append(true).open(&path).expect("open");
        f.write_all(b"\n   \n\r\n\t  \n").expect("write blanks");
    }

    // Both warm (invalidated by size change) and cold exporters must skip trailing blanks.
    let r2 = exporter
        .append_governance_event(20, "bob", &scope, "proof-push", "host-accepted")
        .expect("append r2");
    assert_eq!(r2.revision, 2);
    assert_eq!(r2.prev_digest_hex, r1.event_digest_hex);

    {
        let mut f = OpenOptions::new().append(true).open(&path).expect("open");
        f.write_all(b"\n\n   \n").expect("write blanks");
    }
    let cold = JsonlAuditExporter::new(&path);
    let r3 = cold
        .append_governance_event(30, "carol", &scope, "proof-push", "host-accepted")
        .expect("append r3");
    assert_eq!(r3.revision, 3);
    assert_eq!(r3.prev_digest_hex, r2.event_digest_hex);

    let records = read_records(&path);
    assert_eq!(records.len(), 3);
    assert_linear_chain(&records, 1, &zero_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn expands_reverse_tail_window_for_lines_larger_than_initial_chunk() {
    let dir = temp_audit_dir("large-line");
    let path = dir.join("audit.jsonl");
    let scope = [0x22u8; 48];
    let zero_hex = hex::encode([0u8; 48]);

    let warm = JsonlAuditExporter::new(&path);
    let r1 = warm
        .append_governance_event(
            100,
            "small-principal",
            &scope,
            "oidc-login",
            "host-accepted",
        )
        .expect("append r1");

    // 16 KiB principal identity -> JSONL line > 16 KiB (far larger than 4 KiB initial tail chunk).
    let huge_principal = "p".repeat(16 * 1024);
    let r2 = warm
        .append_governance_event(
            200,
            &huge_principal,
            &scope,
            "policy-publish",
            "host-accepted",
        )
        .expect("append r2");
    assert_eq!(r2.revision, 2);
    assert_eq!(r2.prev_digest_hex, r1.event_digest_hex);

    // Cold exporter must expand its reverse-tail window to capture the entire >16 KiB line.
    let cold = JsonlAuditExporter::new(&path);
    let r3 = cold
        .append_governance_event(
            300,
            "after-large-line",
            &scope,
            "proof-push",
            "host-accepted",
        )
        .expect("append r3");
    assert_eq!(r3.revision, 3);
    assert_eq!(r3.prev_digest_hex, r2.event_digest_hex);

    let records = read_records(&path);
    assert_eq!(records.len(), 3);
    assert_linear_chain(&records, 1, &zero_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_log_rotation_and_truncation_on_warm_exporter() {
    let dir = temp_audit_dir("rotate-truncate");
    let path = dir.join("audit.jsonl");
    let rotated = dir.join("audit.jsonl.1");
    let scope = [0x33u8; 48];
    let zero_hex = hex::encode([0u8; 48]);

    let warm = JsonlAuditExporter::new(&path);
    let r1 = warm
        .append_governance_event(100, "alice", &scope, "oidc-login", "host-accepted")
        .expect("append r1");
    let r2 = warm
        .append_governance_event(200, "bob", &scope, "proof-push", "host-accepted")
        .expect("append r2");
    assert_eq!(r2.revision, 2);
    assert_eq!(r2.prev_digest_hex, r1.event_digest_hex);

    // 1. Rotate file away (external log rotation).
    pqvcs_kernel::atomic_rename::rename_with_retry(&path, &rotated).expect("rotate audit log");
    let r_new_1 = warm
        .append_governance_event(300, "carol", &scope, "oidc-login", "host-accepted")
        .expect("append after rotation");
    assert_eq!(r_new_1.revision, 1);
    assert_eq!(r_new_1.prev_digest_hex, zero_hex);

    // 2. Replace file with a brand-new file of the EXACT SAME byte length (tests Unix inode check).
    let replacement = dir.join("replacement.jsonl");
    let other_exporter = JsonlAuditExporter::new(&replacement);
    let rep_rec = other_exporter
        .append_governance_event(301, "xxxxx", &scope, "oidc-login", "host-accepted")
        .expect("append replacement");
    assert_eq!(
        fs::metadata(&replacement).expect("meta").len(),
        fs::metadata(&path).expect("meta").len(),
        "test setup requires equal byte length to exercise inode invalidation"
    );
    pqvcs_kernel::atomic_rename::rename_with_retry(&replacement, &path).expect("atomic replace");

    let r_after_replace = warm
        .append_governance_event(400, "dave", &scope, "proof-push", "host-accepted")
        .expect("append after same-size replacement");
    assert_eq!(r_after_replace.revision, 2);
    assert_eq!(r_after_replace.prev_digest_hex, rep_rec.event_digest_hex);

    // 3. Truncate file to 0 bytes externally.
    fs::write(&path, "").expect("truncate to empty");
    let r_after_trunc = warm
        .append_governance_event(500, "eve", &scope, "grant-revoke", "host-accepted")
        .expect("append after truncation");
    assert_eq!(r_after_trunc.revision, 1);
    assert_eq!(r_after_trunc.prev_digest_hex, zero_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn falls_back_to_full_scan_when_tail_line_lacks_valid_revision() {
    let dir = temp_audit_dir("fallback");
    let path = dir.join("audit.jsonl");
    let scope = [0x55u8; 48];

    let digest1 = hex::encode([0xAAu8; 48]);
    let digest2 = hex::encode([0xBBu8; 48]);
    // Line 1 has digest1; line 2 has digest2 but omits `revision`; line 3 is malformed JSON.
    let legacy = format!(
        "{{\"event_digest\":\"{digest1}\",\"revision\":1}}\n\
         {{\"event_digest\":\"{digest2}\"}}\n\
         not-valid-json\n"
    );
    fs::write(&path, legacy).expect("write legacy jsonl");

    let exporter = JsonlAuditExporter::new(&path);
    let rec = exporter
        .append_governance_event(999, "alice", &scope, "proof-push", "host-accepted")
        .expect("append after fallback");
    // Prior full-scan behavior: 3 non-empty lines -> revision 4, last valid event_digest = digest2.
    assert_eq!(rec.revision, 4);
    assert_eq!(rec.prev_digest_hex, digest2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_separate_exporters_produce_linear_hash_chain() {
    let dir = temp_audit_dir("concurrent");
    let path = dir.join("audit.jsonl");
    let scope = [0x66u8; 48];
    let zero_hex = hex::encode([0u8; 48]);

    let threads = 8usize;
    let per_thread = 25usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            // Each thread uses its own distinct JsonlAuditExporter instance (separate tail cache).
            let exporter = JsonlAuditExporter::new(&p);
            b.wait();
            for step in 0..per_thread {
                // Mix warm exporter reuse and freshly constructed cold exporters.
                let target = if step % 3 == 0 {
                    JsonlAuditExporter::new(&p)
                } else {
                    exporter.clone()
                };
                target
                    .append_governance_event(
                        (tid * 1000 + step) as u64 + 1,
                        &format!("worker-{tid}"),
                        &scope,
                        "proof-push",
                        "host-accepted",
                    )
                    .expect("concurrent append should succeed");
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let records = read_records(&path);
    assert_eq!(records.len(), threads * per_thread);
    assert_linear_chain(&records, 1, &zero_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_does_not_read_full_file_on_large_audit_log() {
    let dir = temp_audit_dir("no-full-read");
    let path = dir.join("audit.jsonl");
    let scope = [0x77u8; 48];
    let tail_digest = hex::encode([0xCCu8; 48]);

    // Write a 256 KiB prefix containing invalid UTF-8 bytes so any full-file
    // `read_to_string` or full-file scan would immediately fail with a UTF-8 error.
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("create fixture");
        let invalid_line = [0xFFu8; 1024];
        for _ in 0..256 {
            f.write_all(&invalid_line).expect("write invalid prefix");
            f.write_all(b"\n").expect("write newline");
        }
        let valid_tail = serde_json::json!({
            "schema": SIEM_AUDIT_SCHEMA,
            "timestamp_ms": 5000,
            "revision": 5000,
            "principal_identity": "tail-user",
            "actor_alias": hex::encode([0x12u8; 16]),
            "scope_digest": hex::encode(scope),
            "action": "proof-push",
            "outcome": "host-accepted",
            "event_digest": tail_digest,
            "prev_digest": hex::encode([0x00u8; 48]),
        })
        .to_string();
        f.write_all(valid_tail.as_bytes()).expect("write tail");
        f.write_all(b"\n").expect("write tail newline");
        f.sync_data().expect("sync fixture");
    }

    // Cold exporter: reverse-tail reads only the tail chunk and skips the 256 KiB invalid prefix.
    let exporter = JsonlAuditExporter::new(&path);
    let r1 = exporter
        .append_governance_event(5001, "cold-next", &scope, "proof-push", "host-accepted")
        .expect("reverse-tail should not read invalid prefix");
    assert_eq!(r1.revision, 5001);
    assert_eq!(r1.prev_digest_hex, tail_digest);

    // Warm exporter: reuses cached tail state without reading the file at all.
    let r2 = exporter
        .append_governance_event(5002, "warm-next", &scope, "proof-push", "host-accepted")
        .expect("warm cached append should not read file");
    assert_eq!(r2.revision, 5002);
    assert_eq!(r2.prev_digest_hex, r1.event_digest_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn direct_append_record_invalidates_cached_tail_state() {
    let dir = temp_audit_dir("direct-record");
    let path = dir.join("audit.jsonl");
    let scope = [0x88u8; 48];
    let zero_hex = hex::encode([0u8; 48]);

    let exporter = JsonlAuditExporter::new(&path);
    let r1 = exporter
        .append_governance_event(100, "alice", &scope, "oidc-login", "host-accepted")
        .expect("append r1");

    // Append a custom record directly via append_record with revision 2 and a distinct digest.
    let mut manual = r1.clone();
    manual.revision = 2;
    manual.prev_digest_hex = r1.event_digest_hex.clone();
    manual.event_digest_hex = hex::encode([0xDDu8; 48]);
    exporter
        .append_record(&manual)
        .expect("direct append_record");

    // Next append_governance_event must not reuse r1's cached tail state.
    let r3 = exporter
        .append_governance_event(300, "bob", &scope, "proof-push", "host-accepted")
        .expect("append r3");
    assert_eq!(r3.revision, 3);
    assert_eq!(r3.prev_digest_hex, manual.event_digest_hex);

    let records = read_records(&path);
    assert_eq!(records.len(), 3);
    assert_linear_chain(&records, 1, &zero_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "release benchmark; run with --release --ignored --nocapture"]
fn bench_append_latency_scales_o1() {
    use std::time::Instant;

    let scope = [0x99u8; 48];
    let samples = 25usize;
    println!("lines,mode,avg_ms,file_bytes");

    for &initial_lines in &[100usize, 1_000, 10_000] {
        let dir = temp_audit_dir(&format!("bench-{initial_lines}"));
        let path = dir.join("audit.jsonl");

        // Seed `initial_lines` valid chained records quickly via buffered writes.
        {
            let mut f = std::io::BufWriter::new(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&path)
                    .expect("create bench fixture"),
            );
            let mut prev = hex::encode([0u8; 48]);
            for rev in 1..=(initial_lines as u64) {
                let mut digest_bytes = [0u8; 48];
                digest_bytes[..8].copy_from_slice(&rev.to_be_bytes());
                let event_digest = hex::encode(digest_bytes);
                let line = serde_json::json!({
                    "schema": SIEM_AUDIT_SCHEMA,
                    "timestamp_ms": 1_700_000_000_000u64 + rev,
                    "revision": rev,
                    "principal_identity": "bench-operator@example.com",
                    "actor_alias": hex::encode([0x42u8; 16]),
                    "scope_digest": hex::encode(scope),
                    "action": "proof-push",
                    "outcome": "host-accepted",
                    "event_digest": event_digest,
                    "prev_digest": prev,
                })
                .to_string();
                writeln!(f, "{line}").expect("write seed line");
                prev = event_digest;
            }
            f.flush().expect("flush seed");
        }

        let file_bytes = fs::metadata(&path).expect("meta").len();

        // Warm cached exporter benchmark.
        let warm = JsonlAuditExporter::new(&path);
        // Prime the cache once.
        warm.append_governance_event(
            10_000_000,
            "bench-warm",
            &scope,
            "proof-push",
            "host-accepted",
        )
        .expect("prime warm");
        let start = Instant::now();
        for i in 0..samples {
            warm.append_governance_event(
                10_000_001 + i as u64,
                "bench-warm",
                &scope,
                "proof-push",
                "host-accepted",
            )
            .expect("warm append");
        }
        let warm_avg_ms = start.elapsed().as_secs_f64() * 1000.0 / (samples as f64);
        println!("{initial_lines},warm,{warm_avg_ms:.3},{file_bytes}");

        // Cold freshly constructed exporter benchmark.
        let start = Instant::now();
        for i in 0..samples {
            let cold = JsonlAuditExporter::new(&path);
            cold.append_governance_event(
                20_000_000 + i as u64,
                "bench-cold",
                &scope,
                "oidc-login",
                "host-accepted",
            )
            .expect("cold append");
        }
        let cold_avg_ms = start.elapsed().as_secs_f64() * 1000.0 / (samples as f64);
        println!("{initial_lines},cold,{cold_avg_ms:.3},{file_bytes}");

        let _ = fs::remove_dir_all(&dir);
    }
}
