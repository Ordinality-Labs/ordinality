//! Equivalence, regression, and benchmark tests for binary-search audit JSONL
//! queries and `RevisionProbe` pre-filtering.

use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::admin_api::AuthenticatedCaller;
use super::admin_audit::{
    handle_query_audit, last_query_metrics, query_audit_reader_with_metrics, AuditExportFormat,
    AuditQueryResult, RevisionProbe,
};
use super::bootstrap::bootstrap_appliance;
use super::random_bytes;
use super::BootstrapOptions;
use crate::control_plane_audit::JsonlAuditExporter;

struct LinearCountingReader<R> {
    inner: R,
    bytes_read: u64,
}

impl<R: Read> Read for LinearCountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

/// Reference implementation of the pre-fix linear scan from byte zero
/// (deserializing every skipped line into `serde_json::Value` in `Both` and
/// `Events` modes) used for byte-for-byte equivalence checks and before/after
/// benchmarking.
fn legacy_linear_query_audit<R: Read>(
    reader: R,
    since_revision: Option<u64>,
    limit: Option<usize>,
    format: AuditExportFormat,
) -> io::Result<(AuditQueryResult, u64, usize)> {
    let mut counting = BufReader::new(LinearCountingReader {
        inner: reader,
        bytes_read: 0,
    });
    let mut jsonl = String::new();
    let mut events = Vec::new();
    let mut count: usize = 0;
    let mut value_parses: usize = 0;
    let mut line_buf = String::new();

    loop {
        line_buf.clear();
        if counting.read_line(&mut line_buf)? == 0 {
            break;
        }
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if format.include_events() {
            value_parses += 1;
            let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if let Some(min_rev) = since_revision {
                let rev = val.get("revision").and_then(Value::as_u64).unwrap_or(0);
                if rev <= min_rev {
                    continue;
                }
            }
            events.push(val);
            if format.include_jsonl() {
                jsonl.push_str(trimmed);
                jsonl.push('\n');
            }
        } else {
            let Ok(probe) = serde_json::from_str::<RevisionProbe>(trimmed) else {
                continue;
            };
            if let Some(min_rev) = since_revision
                && probe.revision <= min_rev
            {
                continue;
            }
            jsonl.push_str(trimmed);
            jsonl.push('\n');
        }
        count += 1;
        if let Some(max) = limit
            && count >= max
        {
            break;
        }
    }

    let bytes_read = counting.into_inner().bytes_read;
    Ok((
        AuditQueryResult {
            count,
            events,
            jsonl,
        },
        bytes_read,
        value_parses,
    ))
}

fn assert_equivalent_all_modes(
    label: &str,
    data: &[u8],
    since_revisions: &[Option<u64>],
    limits: &[Option<usize>],
) {
    let formats = [
        AuditExportFormat::Both,
        AuditExportFormat::Events,
        AuditExportFormat::Jsonl,
    ];
    for &since_rev in since_revisions {
        for &limit in limits {
            for &format in &formats {
                let (expected, _, _) =
                    legacy_linear_query_audit(Cursor::new(data), since_rev, limit, format)
                        .expect("legacy linear query");
                let (actual, metrics) = query_audit_reader_with_metrics(
                    Cursor::new(data),
                    data.len() as u64,
                    since_rev,
                    limit,
                    format,
                )
                .expect("binary search query");

                assert_eq!(
                    actual.count, expected.count,
                    "count mismatch for {label} (since={since_rev:?}, limit={limit:?}, format={format:?})"
                );
                assert_eq!(
                    actual.events, expected.events,
                    "events mismatch for {label} (since={since_rev:?}, limit={limit:?}, format={format:?})"
                );
                assert_eq!(
                    actual.jsonl, expected.jsonl,
                    "jsonl mismatch for {label} (since={since_rev:?}, limit={limit:?}, format={format:?})"
                );

                // Skipped lines must NEVER be deserialized into serde_json::Value.
                if format.include_events() {
                    if since_rev.is_some() {
                        assert_eq!(
                            metrics.value_parses, actual.count,
                            "skipped lines parsed into Value for {label} (since={since_rev:?}, limit={limit:?}, format={format:?})"
                        );
                    }
                } else {
                    assert_eq!(
                        metrics.value_parses, 0,
                        "jsonl mode must never parse Value for {label}"
                    );
                }
            }
        }
    }
}

#[test]
fn binary_search_matches_linear_scan_for_boundary_and_malformed_cases() {
    let limits = [None, Some(1), Some(2), Some(5), Some(50)];

    // 1. Empty file and whitespace-only file.
    assert_equivalent_all_modes("empty", b"", &[None, Some(0), Some(1), Some(10)], &limits);
    assert_equivalent_all_modes(
        "blank-only",
        b"\n   \n\r\n\t\n",
        &[None, Some(0), Some(1)],
        &limits,
    );

    // 2. Single-record file (with and without trailing newline).
    let single_nl = b"{\"revision\":1,\"action\":\"only\"}\n";
    let single_no_nl = b"{\"revision\":1,\"action\":\"only\"}";
    assert_equivalent_all_modes(
        "single-nl",
        single_nl,
        &[None, Some(0), Some(1), Some(2)],
        &limits,
    );
    assert_equivalent_all_modes(
        "single-no-nl",
        single_no_nl,
        &[None, Some(0), Some(1), Some(2)],
        &limits,
    );

    // 3. Monotonic sequence starting at revision 10 (tests since_revision=0,
    // before first record, exact match on last, beyond last, and mid-file).
    let mut offset_start = String::new();
    for rev in 10u64..=80 {
        let pad = "x".repeat(((rev as usize) * 17) % 120);
        offset_start.push_str(&format!(
            "{{\"revision\":{rev},\"action\":\"ev-{rev}\",\"utf8\":\"caf\u{00e9}-\u{2603}-{pad}\"}}\n"
        ));
    }
    assert_equivalent_all_modes(
        "monotonic-offset-10",
        offset_start.as_bytes(),
        &[
            None,
            Some(0),
            Some(5),
            Some(9),
            Some(10),
            Some(11),
            Some(45),
            Some(79),
            Some(80),
            Some(81),
            Some(10_000),
        ],
        &limits,
    );

    // 4. CRLF line endings + blank lines interspersed + no trailing newline.
    let crlf_and_blanks = concat!(
        "\r\n",
        "{\"revision\":1,\"action\":\"a\"}\r\n",
        "   \r\n",
        "{\"revision\":2,\"action\":\"b\"}\r\n",
        "\n",
        "{\"revision\":3,\"action\":\"c\"}\r\n",
        "{\"revision\":4,\"action\":\"d\"}"
    );
    assert_equivalent_all_modes(
        "crlf-blanks-no-trailing-nl",
        crlf_and_blanks.as_bytes(),
        &[None, Some(0), Some(1), Some(2), Some(3), Some(4), Some(5)],
        &limits,
    );

    // 5. Malformed lines at start, middle, and tail.
    let malformed_start = concat!(
        "{not-json\n",
        "{\"revision\":1,\"action\":\"a\"}\n",
        "{\"revision\":2,\"action\":\"b\"}\n",
        "{\"revision\":3,\"action\":\"c\"}\n",
    );
    assert_equivalent_all_modes(
        "malformed-start",
        malformed_start.as_bytes(),
        &[None, Some(0), Some(1), Some(2), Some(3), Some(4)],
        &limits,
    );

    let mut malformed_middle = String::new();
    for rev in 1u64..=60 {
        if rev == 30 {
            malformed_middle.push_str("corrupted-json-line\n");
        }
        malformed_middle.push_str(&format!(
            "{{\"revision\":{rev},\"action\":\"mid-{rev}\"}}\n"
        ));
    }
    assert_equivalent_all_modes(
        "malformed-middle",
        malformed_middle.as_bytes(),
        &[
            None,
            Some(0),
            Some(1),
            Some(29),
            Some(30),
            Some(59),
            Some(60),
        ],
        &limits,
    );

    let malformed_tail = concat!(
        "{\"revision\":1,\"action\":\"a\"}\n",
        "{\"revision\":2,\"action\":\"b\"}\n",
        "{truncated\n",
        "{\"revision\":3,\"action\":\"c\"}\n",
    );
    assert_equivalent_all_modes(
        "malformed-tail",
        malformed_tail.as_bytes(),
        &[None, Some(0), Some(1), Some(2), Some(3), Some(4)],
        &limits,
    );

    // 6. Non-monotonic revision sequences (decreasing at start, middle, tail).
    let non_monotonic_start = concat!(
        "{\"revision\":50,\"action\":\"high-first\"}\n",
        "{\"revision\":1,\"action\":\"one\"}\n",
        "{\"revision\":2,\"action\":\"two\"}\n",
        "{\"revision\":3,\"action\":\"three\"}\n",
    );
    assert_equivalent_all_modes(
        "non-monotonic-start",
        non_monotonic_start.as_bytes(),
        &[
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(49),
            Some(50),
            Some(60),
        ],
        &limits,
    );

    let mut non_monotonic_mid = String::new();
    for rev in 1u64..=60 {
        let emitted_rev = if rev == 35 { 10 } else { rev };
        non_monotonic_mid.push_str(&format!(
            "{{\"revision\":{emitted_rev},\"action\":\"nm-{rev}\"}}\n"
        ));
    }
    assert_equivalent_all_modes(
        "non-monotonic-mid",
        non_monotonic_mid.as_bytes(),
        &[
            None,
            Some(0),
            Some(9),
            Some(10),
            Some(34),
            Some(35),
            Some(59),
            Some(60),
        ],
        &limits,
    );

    // 7. Duplicate revisions.
    let duplicates = concat!(
        "{\"revision\":1,\"action\":\"a\"}\n",
        "{\"revision\":2,\"action\":\"b1\"}\n",
        "{\"revision\":2,\"action\":\"b2\"}\n",
        "{\"revision\":3,\"action\":\"c1\"}\n",
        "{\"revision\":3,\"action\":\"c2\"}\n",
        "{\"revision\":4,\"action\":\"d\"}\n",
    );
    assert_equivalent_all_modes(
        "duplicate-revisions",
        duplicates.as_bytes(),
        &[None, Some(0), Some(1), Some(2), Some(3), Some(4), Some(5)],
        &limits,
    );
}

fn temp_appliance_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "{prefix}-{}",
        hex::encode(random_bytes::<8>().expect("random_bytes"))
    ))
}

fn write_chained_audit_log(audit_path: &std::path::Path, count: u64) -> u64 {
    let _ = fs::remove_file(audit_path);
    let exporter = JsonlAuditExporter::new(audit_path.to_path_buf());
    let scope_digest = [0x42u8; 48];
    let mut last_rev = 0u64;
    for i in 1..=count {
        let rec = exporter
            .append_governance_event(
                1_750_000_000_000 + i,
                "operator@example.com",
                &scope_digest,
                "policy-publish",
                "host-accepted",
            )
            .expect("append governance event");
        last_rev = rec.revision;
    }
    last_rev
}

#[test]
fn regression_handle_query_audit_avoids_byte_zero_scan_and_skipped_value_parses() {
    let dir = temp_appliance_dir("pqvcs-audit-reg");
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let total_records = 2_000u64;
    let last_rev = write_chained_audit_log(&out.audit_jsonl_path, total_records);
    assert_eq!(last_rev, total_records);
    let original_bytes = fs::read(&out.audit_jsonl_path).expect("read audit log");
    let file_len = original_bytes.len() as u64;
    assert!(file_len > 500_000, "expected >500 KiB log, got {file_len}");

    let caller = AuthenticatedCaller {
        identity: "token:regression-test".to_owned(),
    };

    for (fmt_param, expected_value_parses, expect_events, expect_jsonl) in [
        ("both", 50usize, true, true),
        ("events", 50usize, true, false),
        ("jsonl", 0usize, false, true),
    ] {
        // Restore exact log before each call (handle_query_audit appends an audit-export event).
        fs::write(&out.audit_jsonl_path, &original_bytes).expect("restore log");
        let qs = format!(
            "since_revision={}&limit=50&format={fmt_param}",
            total_records - 50
        );
        let resp = handle_query_audit(&dir, &caller, Some(&qs));
        assert_eq!(resp.status, 200);

        let metrics = last_query_metrics();
        assert!(
            !metrics.used_fallback,
            "monotonic log must not trigger fallback for format={fmt_param}"
        );
        assert!(
            metrics.bytes_read < file_len / 5,
            "handle_query_audit read {} of {} bytes for format={fmt_param}; regressed to linear scan?",
            metrics.bytes_read,
            file_len
        );
        assert_eq!(
            metrics.value_parses, expected_value_parses,
            "unexpected serde_json::Value parse count for format={fmt_param}; skipped lines parsed?"
        );

        let body: Value = serde_json::from_slice(&resp.body).expect("response json");
        assert_eq!(body["schema"].as_str(), Some("pqvcs/admin-audit-export/v1"));
        assert_eq!(body["count"].as_u64(), Some(50));
        assert_eq!(body.get("events").is_some(), expect_events);
        assert_eq!(body.get("jsonl").is_some(), expect_jsonl);
        if expect_events {
            let evs = body["events"].as_array().expect("events array");
            assert_eq!(evs.len(), 50);
            assert_eq!(evs[0]["revision"].as_u64(), Some(total_records - 49));
            assert_eq!(evs[49]["revision"].as_u64(), Some(total_records));
        }
        if expect_jsonl {
            let jl = body["jsonl"].as_str().expect("jsonl str");
            assert_eq!(jl.lines().count(), 50);
        }

        // Verify `audit-export` governance event was appended.
        let after = fs::read_to_string(&out.audit_jsonl_path).expect("read after");
        let last_line = after.lines().last().expect("last line");
        let last_ev: Value = serde_json::from_str(last_line).expect("last event json");
        assert_eq!(last_ev["action"].as_str(), Some("audit-export"));
        assert_eq!(last_ev["revision"].as_u64(), Some(total_records + 1));
    }

    // Verify fallback path (leading malformed line) STILL never parses skipped lines into Value.
    let mut with_malformed = b"{not-valid-json\n".to_vec();
    with_malformed.extend_from_slice(&original_bytes);
    fs::write(&out.audit_jsonl_path, &with_malformed).expect("write malformed log");
    let qs = format!("since_revision={}&limit=50&format=both", total_records - 50);
    let resp = handle_query_audit(&dir, &caller, Some(&qs));
    assert_eq!(resp.status, 200);
    let metrics = last_query_metrics();
    assert!(
        metrics.used_fallback,
        "leading malformed line must trigger fallback"
    );
    assert_eq!(
        metrics.value_parses, 50,
        "fallback sequential scan must still probe before parsing Value"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn percentile(sorted: &[Duration], pct: usize) -> Duration {
    assert!(!sorted.is_empty());
    let idx = ((sorted.len() * pct).saturating_sub(1)) / 100;
    sorted[idx.min(sorted.len() - 1)]
}

#[test]
#[ignore = "generates 10,000 and 100,000 fsynced chained records for before/after latency benchmark"]
fn benchmark_audit_query_10k_and_100k_before_and_after() {
    let dir = temp_appliance_dir("pqvcs-audit-bench-100k");
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let caller = AuthenticatedCaller {
        identity: "token:benchmark".to_owned(),
    };

    let mut post_bytes_10k = 0u64;
    let mut post_bytes_100k = 0u64;

    for &n in &[10_000u64, 100_000u64] {
        let gen_t0 = Instant::now();
        let last_rev = write_chained_audit_log(&out.audit_jsonl_path, n);
        assert_eq!(last_rev, n);
        let gen_elapsed = gen_t0.elapsed();
        let file_len = fs::metadata(&out.audit_jsonl_path).expect("stat").len();
        eprintln!(
            "\n=== Fixture N={n} records ({file_len} bytes, generated in {gen_elapsed:?}) ==="
        );

        let since = n - 50;
        let iterations = 11usize;

        for (fmt_param, fmt_enum) in [
            ("both", AuditExportFormat::Both),
            ("events", AuditExportFormat::Events),
            ("jsonl", AuditExportFormat::Jsonl),
        ] {
            // Baseline (legacy linear scan from byte 0).
            let mut base_durs = Vec::with_capacity(iterations);
            let mut base_bytes = 0u64;
            let mut base_value_parses = 0usize;
            for _ in 0..iterations {
                let file = fs::File::open(&out.audit_jsonl_path).expect("open");
                let t0 = Instant::now();
                let (res, bytes, vparses) =
                    legacy_linear_query_audit(file, Some(since), Some(50), fmt_enum)
                        .expect("legacy");
                base_durs.push(t0.elapsed());
                assert_eq!(res.count, 50);
                base_bytes = bytes;
                base_value_parses = vparses;
            }
            base_durs.sort_unstable();

            // Post-fix (handle_query_audit with binary search + RevisionProbe).
            let qs = format!("since_revision={since}&limit=50&format={fmt_param}");
            let mut post_durs = Vec::with_capacity(iterations);
            let mut post_bytes = 0u64;
            let mut post_value_parses = 0usize;
            for _ in 0..iterations {
                let t0 = Instant::now();
                let resp = handle_query_audit(&dir, &caller, Some(&qs));
                post_durs.push(t0.elapsed());
                assert_eq!(resp.status, 200);
                let metrics = last_query_metrics();
                assert!(!metrics.used_fallback);
                post_bytes = metrics.bytes_read;
                post_value_parses = metrics.value_parses;
            }
            post_durs.sort_unstable();

            eprintln!(
                "  format={fmt_param:<6} | BASELINE p50={:?} p95={:?} bytes_read={} value_parses={} | POST-FIX p50={:?} p95={:?} bytes_read={} value_parses={}",
                percentile(&base_durs, 50),
                percentile(&base_durs, 95),
                base_bytes,
                base_value_parses,
                percentile(&post_durs, 50),
                percentile(&post_durs, 95),
                post_bytes,
                post_value_parses,
            );

            assert!(
                post_bytes < base_bytes / 10,
                "expected >10x reduction in bytes read for N={n} format={fmt_param}"
            );
            if fmt_enum == AuditExportFormat::Both {
                if n == 10_000 {
                    post_bytes_10k = post_bytes;
                } else {
                    post_bytes_100k = post_bytes;
                }
            }
        }
    }

    // Confirm sub-linear scaling: 10x file growth must result in < 2x bytes read.
    assert!(
        post_bytes_100k < post_bytes_10k * 2,
        "expected sub-linear bytes_read scaling from 10k ({post_bytes_10k}) to 100k ({post_bytes_100k})"
    );

    let _ = fs::remove_dir_all(&dir);
}
