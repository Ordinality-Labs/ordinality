use super::*;

#[test]
fn embedded_provider_compiles_ruleset_once_across_multifile_batch() {
    const FILE_COUNT: usize = 40;
    let rules = token_ruleset();
    let token = runtime_token();
    let mut files = Vec::with_capacity(FILE_COUNT);
    for index in 0..FILE_COUNT {
        let path: &'static [u8] = Box::leak(
            format!("src/file_{index:02}.txt")
                .into_bytes()
                .into_boxed_slice(),
        );
        let body = if index == 17 {
            [b"secret=".as_slice(), &token].concat()
        } else {
            format!("clean content for file {index}").into_bytes()
        };
        files.push(leaked_file(path, &body));
    }

    let mut provider = EmbeddedDetectorProvider::default();
    let report = DetectorProviderAdapter::default()
        .scan(&mut provider, selection(), &rules, scan_input(files))
        .unwrap();

    assert_eq!(provider.compile_count(), 1);
    assert_eq!(report.provider_invocations, FILE_COUNT);
    assert_eq!(report.files.len(), FILE_COUNT);
    assert_eq!(report.status, AdapterRunStatus::Matched);
    assert_eq!(report.evidence.verdict, Verdict::HitTier1);
    assert_eq!(report.evidence.findings.len(), 1);
    assert_eq!(report.evidence.findings[0].path, b"src/file_17.txt");
}

fn assert_reports_equal(left: &AdapterRunReport, right: &AdapterRunReport) {
    assert_eq!(
        left.evidence.encode().unwrap(),
        right.evidence.encode().unwrap()
    );
    assert_eq!(left.status, right.status);
    assert_eq!(left.causes, right.causes);
    assert_eq!(left.files, right.files);
    assert_eq!(left.provider_facts, right.provider_facts);
    assert_eq!(left.provider_invocations, right.provider_invocations);
    assert_eq!(left.accounted_input_bytes, right.accounted_input_bytes);
    assert_eq!(left.exact_logical_input, right.exact_logical_input);
    assert_eq!(left.bounded_input_validated, right.bounded_input_validated);
    assert_eq!(left.work_units, right.work_units);
}

#[test]
fn embedded_provider_invalidates_cache_on_manifest_digest_change() {
    let rules_a = ruleset(
        &[
            (b"01-runtime-token", RuleTier::Quarantine, TOKEN_RULE),
            (b"02-unsupported", RuleTier::Advisory, br"unbounded*"),
        ],
        64,
    );
    let rules_b = ruleset(
        &[(b"01-alt-token", RuleTier::Quarantine, br"\balt_[0-9]{6}\b")],
        64,
    );
    assert_ne!(
        rules_a.version().manifest_digest,
        rules_b.version().manifest_digest
    );

    let token_a = runtime_token();
    let combined = [b"a=".as_slice(), &token_a, b" b=alt_123456"].concat();
    let adapter = DetectorProviderAdapter::default();
    let mut provider = EmbeddedDetectorProvider::default();

    // First scan with rules_a: compiles rules_a (count = 1), hits tok_ and records Unknown.
    let report_a1 = adapter
        .scan(
            &mut provider,
            selection(),
            &rules_a,
            scan_input(vec![leaked_file(b"a1.txt", &combined)]),
        )
        .unwrap();
    assert_eq!(provider.compile_count(), 1);
    assert_eq!(report_a1.status, AdapterRunStatus::Unknown);
    assert_eq!(report_a1.evidence.findings.len(), 1);
    assert_eq!(report_a1.evidence.findings[0].rule_id, b"01-runtime-token");
    assert_reports_equal(
        &report_a1,
        &embedded_scan(&rules_a, vec![leaked_file(b"a1.txt", &combined)]),
    );

    // Second scan with rules_a: cache hit (count stays 1).
    let report_a2 = adapter
        .scan(
            &mut provider,
            selection(),
            &rules_a,
            scan_input(vec![leaked_file(b"a2.txt", &combined)]),
        )
        .unwrap();
    assert_eq!(provider.compile_count(), 1);
    assert_reports_equal(
        &report_a2,
        &embedded_scan(&rules_a, vec![leaked_file(b"a2.txt", &combined)]),
    );

    // Third scan rotates to rules_b: cache invalidated (count = 2), no stale matches or unknowns.
    let report_b1 = adapter
        .scan(
            &mut provider,
            selection(),
            &rules_b,
            scan_input(vec![leaked_file(b"b1.txt", &combined)]),
        )
        .unwrap();
    assert_eq!(provider.compile_count(), 2);
    assert_eq!(report_b1.status, AdapterRunStatus::Matched);
    assert_eq!(report_b1.evidence.verdict, Verdict::HitTier1);
    assert_eq!(report_b1.evidence.findings.len(), 1);
    assert_eq!(report_b1.evidence.findings[0].rule_id, b"01-alt-token");
    assert!(report_b1.files[0].unknowns.is_empty());
    assert_reports_equal(
        &report_b1,
        &embedded_scan(&rules_b, vec![leaked_file(b"b1.txt", &combined)]),
    );

    // Fourth scan with rules_b: cache hit (count stays 2).
    let _ = adapter
        .scan(
            &mut provider,
            selection(),
            &rules_b,
            scan_input(vec![leaked_file(b"b2.txt", b"clean")]),
        )
        .unwrap();
    assert_eq!(provider.compile_count(), 2);

    // Fifth scan rotates back to rules_a: single-entry cache recompiles rules_a (count = 3).
    let report_a3 = adapter
        .scan(
            &mut provider,
            selection(),
            &rules_a,
            scan_input(vec![leaked_file(b"a3.txt", &combined)]),
        )
        .unwrap();
    assert_eq!(provider.compile_count(), 3);
    assert_reports_equal(
        &report_a3,
        &embedded_scan(&rules_a, vec![leaked_file(b"a3.txt", &combined)]),
    );
}

#[test]
fn embedded_provider_debug_never_contains_rule_pattern_bytes() {
    let rules = ruleset(
        &[
            (b"runtime-token", RuleTier::Quarantine, TOKEN_RULE),
            (
                b"sentinel-rule",
                RuleTier::Advisory,
                br"PROVIDER_SENTINEL_PATTERN_[0-9]{4}",
            ),
        ],
        64,
    );
    let mut provider = EmbeddedDetectorProvider::default();
    let before = format!("{provider:?}");
    assert!(before.contains("EmbeddedDetectorProvider"));
    assert!(!before.contains("tok_[A-Z0-9]"));
    assert!(!before.contains("PROVIDER_SENTINEL_PATTERN"));

    let token = runtime_token();
    let _ = DetectorProviderAdapter::default()
        .scan(
            &mut provider,
            selection(),
            &rules,
            scan_input(vec![leaked_file(b"secret.txt", &token)]),
        )
        .unwrap();
    let after = format!("{provider:?}");
    assert!(after.contains("EmbeddedDetectorProvider"));
    assert!(after.contains("CompiledRuleSet"));
    assert!(!after.contains("tok_[A-Z0-9]"));
    assert!(!after.contains("PROVIDER_SENTINEL_PATTERN"));
    assert!(!after.contains(std::str::from_utf8(&token).unwrap()));
}

#[test]
#[ignore = "repeatable performance benchmark; run with --ignored --nocapture"]
fn benchmark_multifile_batch_scan() {
    const FILE_COUNT: usize = 100;
    const ITERATIONS: usize = 7;
    const BENCH_RULES: &[(&[u8], RuleTier, &[u8])] = &[
        (
            b"rule-01-aws",
            RuleTier::Quarantine,
            br"\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b",
        ),
        (
            b"rule-02-ghp",
            RuleTier::Quarantine,
            br"\bghp_[A-Za-z0-9]{36}\b",
        ),
        (
            b"rule-03-gho",
            RuleTier::Quarantine,
            br"\bgho_[A-Za-z0-9]{36}\b",
        ),
        (
            b"rule-04-ghs",
            RuleTier::Quarantine,
            br"\bghs_[A-Za-z0-9]{36}\b",
        ),
        (
            b"rule-05-slack-bot",
            RuleTier::Quarantine,
            br"\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}\b",
        ),
        (
            b"rule-06-slack-user",
            RuleTier::Quarantine,
            br"\bxoxp-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}\b",
        ),
        (
            b"rule-07-pem-rsa",
            RuleTier::Advisory,
            br"-{5}BEGIN RSA PRIVATE KEY-{5}",
        ),
        (
            b"rule-08-pem-ec",
            RuleTier::Advisory,
            br"-{5}BEGIN EC PRIVATE KEY-{5}",
        ),
        (
            b"rule-09-pem-openssh",
            RuleTier::Advisory,
            br"-{5}BEGIN OPENSSH PRIVATE KEY-{5}",
        ),
        (
            b"rule-10-stripe-live",
            RuleTier::Quarantine,
            br"\bsk_live_[A-Za-z0-9]{24,32}\b",
        ),
        (
            b"rule-11-stripe-test",
            RuleTier::Advisory,
            br"\bsk_test_[A-Za-z0-9]{24,32}\b",
        ),
        (
            b"rule-12-twilio",
            RuleTier::Quarantine,
            br"\bSK[0-9a-f]{32}\b",
        ),
        (
            b"rule-13-sendgrid",
            RuleTier::Quarantine,
            br"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{32}\b",
        ),
        (
            b"rule-14-npm",
            RuleTier::Quarantine,
            br"\bnpm_[A-Za-z0-9]{36}\b",
        ),
        (
            b"rule-15-pypi",
            RuleTier::Quarantine,
            br"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,36}\b",
        ),
        (
            b"rule-16-gcp-key",
            RuleTier::Quarantine,
            br"\bAIza[0-9A-Za-z_-]{35}\b",
        ),
        (
            b"rule-17-bearer",
            RuleTier::Advisory,
            br"(?i)\bbearer[ \t]{1,4}[A-Za-z0-9._-]{24,40}\b",
        ),
        (
            b"rule-18-jwt-hdr",
            RuleTier::Advisory,
            br"\beyJ[A-Za-z0-9_-]{16,32}\.eyJ[A-Za-z0-9_-]{16,32}\b",
        ),
        (
            b"rule-19-runtime-tok",
            RuleTier::Quarantine,
            br"\btok_[A-Z0-9]{8}\b",
        ),
        (
            b"rule-20-api-hex",
            RuleTier::Advisory,
            br"\bapi_key_[0-9a-f]{32}\b",
        ),
    ];

    let rules = ruleset(BENCH_RULES, 128);
    let token = runtime_token();
    let mut files = Vec::with_capacity(FILE_COUNT);
    for index in 0..FILE_COUNT {
        let path: &'static [u8] = Box::leak(
            format!("src/module_{index:03}.rs")
                .into_bytes()
                .into_boxed_slice(),
        );
        let mut body = Vec::with_capacity(2048);
        for line in 0..32 {
            body.extend_from_slice(
                format!("// module {index} line {line}: ordinary source code payload\n").as_bytes(),
            );
        }
        if index % 25 == 0 {
            body.extend_from_slice(b"let sample = \"");
            body.extend_from_slice(&token);
            body.extend_from_slice(b"\";\n");
        }
        files.push(leaked_file(path, &body));
    }

    let adapter = DetectorProviderAdapter::default();
    let mut durations = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let batch: Vec<_> = files
            .iter()
            .map(|file| AdapterFileInput {
                path: file.path,
                chunks: file.chunks,
            })
            .collect();
        let mut provider = EmbeddedDetectorProvider::default();
        let start = std::time::Instant::now();
        let report = adapter
            .scan(&mut provider, selection(), &rules, scan_input(batch))
            .unwrap();
        durations.push(start.elapsed());
        assert_eq!(provider.compile_count(), 1);
        assert_eq!(report.status, AdapterRunStatus::Matched);
        assert_eq!(report.files.len(), FILE_COUNT);
        assert_eq!(report.evidence.verdict, Verdict::HitTier1);
    }
    durations.sort();
    let median = durations[ITERATIONS / 2];
    eprintln!(
        "benchmark_multifile_batch_scan: files={FILE_COUNT}, rules={}, compiles_per_batch=1, median={median:?}, all={durations:?}",
        BENCH_RULES.len()
    );
}
