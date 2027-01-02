//! Unit tests for `ord context --json` byte-budget enforcement,
//! `CountingWriter` accuracy, and analytical `used_bytes` convergence across
//! power-of-10 decimal digit-width boundaries.

use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

use super::budget::{converged_used_bytes, decimal_digits, render_budgeted_json};
use super::collect::{
    ContextPacket, IdentitySection, LogSection, RevisionSummary, WorkspaceSummary,
    WorkspacesSection,
};

fn parse_budget_json(raw: &str) -> (usize, usize, bool) {
    let val = parse_with_options(
        raw,
        ParseOptions {
            max_depth: 64,
            duplicate_keys: DuplicateKeyPolicy::Reject,
            surrogates: SurrogatePolicy::Decode,
            leading_zeros: LeadingZeroPolicy::Reject,
            numbers: NumberMode::IntU64OrI64,
        },
    )
    .unwrap_or_else(|e| panic!("invalid JSON ({e:?}): {raw}"));
    let JsonValue::Object(root) = val else {
        panic!("expected root object: {raw}");
    };
    let Some(JsonValue::Object(data)) = root.get("data") else {
        panic!("missing data object: {raw}");
    };
    let Some(JsonValue::Object(budget)) = data.get("budget") else {
        panic!("missing budget object: {raw}");
    };
    let max_bytes = match budget.get("max_bytes") {
        Some(JsonValue::U64(n)) => usize::try_from(*n).unwrap(),
        other => panic!("unexpected max_bytes {other:?}: {raw}"),
    };
    let used_bytes = match budget.get("used_bytes") {
        Some(JsonValue::U64(n)) => usize::try_from(*n).unwrap(),
        other => panic!("unexpected used_bytes {other:?}: {raw}"),
    };
    let truncated = match budget.get("truncated") {
        Some(JsonValue::Bool(b)) => *b,
        other => panic!("unexpected truncated {other:?}: {raw}"),
    };
    (max_bytes, used_bytes, truncated)
}

fn packet_with_padded_repo_root(pad_len: usize, extra_revisions: usize) -> ContextPacket {
    let revisions: Vec<RevisionSummary> = (0..extra_revisions)
        .map(|i| RevisionSummary {
            change_id: format!("{i:032x}"),
            change_id_prefix: format!("{i:08x}"),
            revision: format!("sha384:{i:016x}"),
            revision_prefix: format!("sha384:{i:012x}"),
            time_ms: u64::try_from(i).unwrap(),
            description: format!("revision {i} with \"quotes\", \\slash\\, and \nnewline"),
            branches: vec![format!("branch-{i}")],
            is_working_copy: i == 0,
        })
        .collect();

    let workspaces: Vec<WorkspaceSummary> = (0..extra_revisions.min(20))
        .map(|i| WorkspaceSummary {
            name: format!("ws-{i}"),
            current: i == 0,
            change_id: format!("{i:032x}"),
            change_id_prefix: format!("{i:08x}"),
            revision: format!("sha384:{i:016x}"),
            revision_prefix: format!("sha384:{i:012x}"),
            description: format!("workspace {i}"),
            path: None,
            available: true,
            active_runs: Vec::new(),
            has_conflict: false,
            stale: false,
        })
        .collect();

    ContextPacket {
        identity: IdentitySection {
            repo_root: format!("/tmp/{}", "a".repeat(pad_len)),
            workspace: "default".to_owned(),
            working_copy_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            working_copy_prefix: "aaaaaaaa".to_owned(),
            parent: None,
            parent_prefix: None,
            git_colocated: false,
        },
        paths: Vec::new(),
        agent: None,
        status: None,
        diffstat: None,
        branches: None,
        log: if extra_revisions > 0 {
            Some(LogSection {
                limit: extra_revisions,
                revisions,
            })
        } else {
            None
        },
        workspaces: if extra_revisions > 0 {
            Some(WorkspacesSection {
                current: "ws-0".to_owned(),
                workspaces,
            })
        } else {
            None
        },
    }
}

#[test]
fn converged_used_bytes_satisfies_fixed_point_across_power_of_10_boundaries() {
    let mut test_bases: Vec<usize> = (1..=120).collect();
    for power in [100usize, 1_000, 10_000, 100_000, 1_000_000] {
        for base in power.saturating_sub(10)..=power.saturating_add(10) {
            test_bases.push(base);
        }
    }

    for base_len in test_bases {
        let converged = converged_used_bytes(base_len);
        let expected = base_len - 1 + decimal_digits(converged);
        assert_eq!(
            converged, expected,
            "fixed-point mismatch for base_len={base_len}: got {converged}, expected {expected}"
        );
    }

    // Explicit boundary spot-checks around 999 -> 1000 and 9999 -> 10000:
    // base_len = 997 => fixed = 996 => minimal fixed point is 999 (996 + 3).
    assert_eq!(converged_used_bytes(997), 999);
    // base_len = 998 => fixed = 997 => 997 + 3 = 1000 (4 digits) => bumps to 1001 (997 + 4).
    assert_eq!(converged_used_bytes(998), 1001);
    assert_eq!(converged_used_bytes(999), 1002);
    assert_eq!(converged_used_bytes(1000), 1003);

    // base_len = 9996 => fixed = 9995 => minimal fixed point is 9999 (9995 + 4).
    assert_eq!(converged_used_bytes(9996), 9999);
    // base_len = 9997 => fixed = 9996 => 9996 + 4 = 10000 (5 digits) => bumps to 10001 (9996 + 5).
    assert_eq!(converged_used_bytes(9997), 10001);
    assert_eq!(converged_used_bytes(9998), 10002);
    assert_eq!(converged_used_bytes(9999), 10003);
    assert_eq!(converged_used_bytes(10000), 10004);
}

#[test]
fn render_budgeted_json_preserves_exact_used_bytes_across_power_of_10_thresholds() {
    let packet = packet_with_padded_repo_root(8, 80);

    // Even when max_bytes is smaller than the minimal identity + budget
    // envelope, used_bytes must still converge to the exact output length.
    let sub_minimal = render_budgeted_json(&packet, 512);
    let (sub_max, sub_used, sub_truncated) = parse_budget_json(&sub_minimal);
    assert_eq!(sub_max, 512);
    assert_eq!(sub_used, sub_minimal.len());
    assert!(sub_truncated);

    // Sweep budgets right around 10^3 and 10^4 (and intermediate thresholds).
    for max_bytes in [
        995, 996, 997, 998, 999, 1_000, 1_001, 1_002, 1_003, 1_004, 2_048, 9_995, 9_996, 9_997,
        9_998, 9_999, 10_000, 10_001, 10_002, 10_003, 10_004, 65_536,
    ] {
        let rendered = render_budgeted_json(&packet, max_bytes);
        let (parsed_max, used_bytes, _truncated) = parse_budget_json(&rendered);

        assert_eq!(parsed_max, max_bytes, "max_bytes mismatch for {max_bytes}");
        assert_eq!(
            used_bytes,
            rendered.len(),
            "used_bytes ({used_bytes}) != output.len() ({}) for max_bytes={max_bytes}",
            rendered.len()
        );
        assert!(
            rendered.len() <= max_bytes,
            "output.len() ({}) exceeded max_bytes ({max_bytes})",
            rendered.len()
        );
    }
}

#[test]
fn render_budgeted_json_handles_exact_digit_width_transition_on_untruncated_payload() {
    // Measure minimal packet length with zero padding so we can pad repo_root
    // to land on every single byte length across 994..=1006 and 9994..=10006.
    let probe = render_budgeted_json(&packet_with_padded_repo_root(0, 0), 65_536);
    let base_overhead = probe.len();

    for target in (994usize..=1_006).chain(9_994usize..=10_006) {
        let pad = target.saturating_sub(base_overhead);
        let packet = packet_with_padded_repo_root(pad, 0);

        for max_bytes in [
            target.saturating_sub(1),
            target,
            target.saturating_add(1),
            65_536,
        ] {
            let rendered = render_budgeted_json(&packet, max_bytes);
            let (_, used_bytes, truncated) = parse_budget_json(&rendered);
            assert_eq!(
                used_bytes,
                rendered.len(),
                "used_bytes mismatch for target={target}, max_bytes={max_bytes}"
            );
            assert!(
                !truncated,
                "identity-only packet should not report truncated for target={target}"
            );
        }
    }
}

#[test]
fn render_budgeted_json_counting_writer_matches_escaped_and_multibyte_utf8_bytes() {
    let mut packet = packet_with_padded_repo_root(0, 5);
    packet.identity.repo_root = "/tmp/repo-\"quoted\"-\\backslash\\-\n\t\x01-日本語-🚀".to_owned();
    packet.identity.workspace = "ws\x1b[31m-é-🦀".to_owned();

    for max_bytes in [999, 1_000, 1_001, 2_000, 65_536] {
        let rendered = render_budgeted_json(&packet, max_bytes);
        let (_, used_bytes, _) = parse_budget_json(&rendered);
        assert_eq!(
            used_bytes,
            rendered.len(),
            "escaped/UTF-8 used_bytes mismatch for max_bytes={max_bytes}"
        );
        assert!(
            rendered.len() <= max_bytes,
            "escaped/UTF-8 output ({}) exceeded max_bytes ({max_bytes})",
            rendered.len()
        );
    }
}
