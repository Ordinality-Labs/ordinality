#!/usr/bin/env python3
"""Independent M7-1.6 operations-signal contract oracle.

The M7-0.4 qualification harness owns shared fixture validation.  This module
keeps the M7-1.6-specific operations contract validation in an independent
file so the Wave 1 lane can merge with minimal shared registration surface.
Functions return deterministic validation-error strings rather than raising
harness-specific exceptions; ``scripts/m7-qualify.py`` translates a non-empty
result into its frozen ``ERR_M7_PREREQUISITE`` failure shape.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

try:
    from scripts.qualify_common import expect_condition as _expect
except ModuleNotFoundError:
    from qualify_common import expect_condition as _expect

REPO = Path(__file__).resolve().parents[1]
CONTRACT_PATH = REPO / "docs" / "m7" / "operations-contract.json"
RUST_MODULE_PATH = REPO / "crates" / "pqvcs-server-hosted-ops" / "src" / "hosted_operations.rs"
TEST_PATH = REPO / "docs" / "m7" / "test_m7_operations_contract.py"
DOC_PATH = REPO / "docs" / "m7" / "operations-telemetry.md"

CONTRACT_SCHEMA = "pqvcs/m7-operations-contract/v1"
CASE_IDS = [f"M7Q-SIG-{index:03d}" for index in range(1, 9)]

OPERATIONS = [
    "enroll",
    "amend",
    "policy-publish",
    "witness-submit",
    "witness-repair",
    "evidence-write",
    "read",
    "archive",
    "export",
    "download",
    "retire",
    "purge",
    "restore",
    "audit-read",
    "canary",
    "lifecycle",
]
PHASES = ["local", "transport", "storage", "witness", "end-to-end"]
OUTCOMES = [
    "host-accepted",
    "host-inert-retry",
    "host-conflict",
    "host-deny-scope",
    "host-incomplete",
    "host-indeterminate",
    "host-unavailable",
    "host-retention-expired",
]
DEPLOYMENTS = ["control", "readers", "canary", "active", "recovery"]
SEVERITIES = ["none", "sev1", "sev2", "sev3"]
ALARM_KINDS = [
    "integrity-violation",
    "cross-scope-access",
    "fork-evidence",
    "purge-deadline-missed",
    "purge-safety-floor-violation",
    "missing-samples",
    "readiness-failed",
    "unexpected-failure-rate",
    "telemetry-unavailable",
    "capacity-saturation",
    "fair-progress-starved",
]
AUDIT_EVENT_FIELDS = [
    "scope_digest",
    "actor_alias",
    "request_digest",
    "action",
    "subject_digest",
    "revision",
    "outcome",
    "time_ms",
    "prior_event_digest",
]
CANARIES = [
    "enrollment",
    "policy-publish",
    "witness",
    "archive",
    "review",
    "export",
    "download",
    "lifecycle",
]
REDACTION_PATHS = ["normal", "failure", "crash", "backup", "alert"]
DASHBOARD_IDS = [
    "service-availability",
    "latency-phases",
    "saturation-and-lag",
    "alarms-and-readiness",
    "audit-chain",
    "synthetic-canaries",
]

IMMEDIATE_ALARM_KINDS = ALARM_KINDS[:5]
SATURATION_GAUGES = [
    "request-age",
    "retry-age",
    "queue-depth",
    "oldest-job-age",
    "witness-lag",
    "export-time-remaining",
    "backup-lag",
]

RUST_MARKERS = {
    "operations-sink": "pub trait OperationsSink",
    "audit-chain": "pub struct AuditChain",
    "atomic-commit": "pub fn commit_scoped_mutation",
    "readiness": "pub fn evaluate_readiness",
    "liveness": "pub const fn evaluate_liveness",
    "audit-access": "pub struct AuditAccessPermit",
    "audit-retention": "pub struct AuditRetentionPolicy",
    "checkpoint-verify": "pub fn verify_audit_checkpoint",
    "scope-isolation": "pub const fn readiness_requires_scope_isolation",
    "saturation": "pub fn evaluate_saturation",
    "fair-progress": "pub enum FairProgress",
    "alarm-detector": "pub struct AlarmDetector",
    "latency": "pub struct OperationLatencyMeasurement",
    "canary": "pub enum CanaryKind",
    "cardinality": "pub const METRIC_CARDINALITY_BOUND: usize = 12_800",
    "sample-interval": "pub const QUALIFICATION_SAMPLE_INTERVAL_MS: u64 = 15_000",
    "missing-threshold": "pub const MISSING_SAMPLE_ALERT_THRESHOLD: u32 = 2",
    "readiness-threshold": "pub const READINESS_FAILURE_ALERT_THRESHOLD: u32 = 2",
    "failure-bps": "pub const UNEXPECTED_FAILURE_BPS_THRESHOLD: u32 = 100",
    "failure-window": "pub const UNEXPECTED_FAILURE_WINDOW_MS: u64 = 120_000",
    "healthy-clear": "pub const HEALTHY_WINDOWS_TO_CLEAR: u32 = 2",
    "saturation-warning": "pub const CAPACITY_WARNING_MILLIPERCENT: u32 = 80_000",
    "audit-event-tag": "pqvcs/m7/audit-event/v1",
    "checkpoint-tag": "pqvcs/m7/audit-checkpoint/v1",
}

TEST_NAMES = [
    "m7sig_audit_chain_hash_links_and_checkpoint_verify",
    "m7sig_audit_durability_loss_blocks_mutation",
    "m7sig_atomic_commit_advances_chain_once",
    "m7sig_metric_cardinality_is_bounded_and_unique",
    "m7sig_latency_separates_phases_and_end_to_end",
    "m7sig_availability_excludes_expected_negative_faults",
    "m7sig_alert_and_clear_timing_missing_samples",
    "m7sig_missing_sample_shape_cannot_carry_stale_health",
    "m7sig_sample_interval_is_exactly_fifteen_seconds",
    "m7sig_empty_windows_are_unknown_not_healthy",
    "m7sig_immediate_integrity_requires_owner_review_to_clear",
    "m7sig_unexpected_failure_rate_uses_two_minute_window",
    "m7sig_readiness_probe_conservative_failures",
    "m7sig_saturation_warns_at_eighty_percent",
    "m7sig_audit_chain_replay_detects_tamper",
    "m7sig_audit_access_and_retention_are_bounded",
    "m7sig_liveness_is_separate_from_readiness",
    "m7sig_simultaneous_immediate_alarms_all_page",
    "m7sig_fair_progress_starvation_pages_sev2",
    "m7sig_redacted_observations_have_no_raw_content_markers",
    "m7sig_operations_sink_and_canary_contract",
]


def _load_json(path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, [f"cannot load {path.relative_to(REPO)}: {error.__class__.__name__}"]
    if not isinstance(value, dict):
        return None, [f"{path.relative_to(REPO)} is not a JSON object"]
    return value, []


def _expect_equal(errors: list[str], actual: Any, expected: Any, label: str) -> None:
    if actual != expected:
        errors.append(f"{label} mismatch")


def _common_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    _expect_equal(errors, contract.get("schema"), CONTRACT_SCHEMA, "operations contract schema")
    _expect_equal(errors, contract.get("task"), "M7-1.6", "operations contract task")
    _expect_equal(errors, contract.get("status"), "frozen-contract-oracle", "operations contract status")
    _expect_equal(errors, contract.get("revision"), 1, "operations contract revision")
    _expect_equal(errors, contract.get("acceptanceCriteria"), ["AC-11", "AC-13"], "acceptance criteria")
    _expect_equal(errors, contract.get("verificationLabels"), ["SIGNALS", "FIREWALL"], "verification labels")

    implementation = contract.get("implementation", {})
    _expect_equal(errors, implementation.get("rustModule"), "crates/pqvcs-server-hosted-ops/src/hosted_operations.rs", "Rust module path")
    _expect_equal(errors, implementation.get("rustPackage"), "pqvcs-server-hosted-ops", "Rust package")
    _expect_equal(errors, implementation.get("testPrefix"), "m7sig", "Rust test prefix")
    _expect_equal(errors, implementation.get("workerFilter"), "test(m7sig)", "worker filter")
    _expect_equal(errors, implementation.get("sansIo"), True, "sans-I/O implementation flag")

    labels = contract.get("fixedLabels", {})
    _expect_equal(errors, labels.get("operations"), OPERATIONS, "operation labels")
    _expect_equal(errors, labels.get("phases"), PHASES, "phase labels")
    _expect_equal(errors, labels.get("outcomes"), OUTCOMES, "outcome labels")
    _expect_equal(errors, labels.get("deployments"), DEPLOYMENTS, "deployment labels")
    _expect_equal(errors, labels.get("severities"), SEVERITIES, "severity labels")
    _expect_equal(errors, labels.get("alarmKinds"), ALARM_KINDS, "alarm kind labels")

    cardinality = contract.get("metricCardinality", {})
    factors = cardinality.get("factors", {})
    product = 1
    for key in ("operations", "phases", "outcomes", "deployments", "severities"):
        value = factors.get(key)
        if isinstance(value, int):
            product *= value
    _expect_equal(errors, factors, {"operations": 16, "phases": 5, "outcomes": 8, "deployments": 5, "severities": 4}, "cardinality factors")
    _expect_equal(errors, cardinality.get("bound"), 12_800, "cardinality bound")
    _expect_equal(errors, product, cardinality.get("bound"), "cardinality factor product")
    _expect_equal(errors, cardinality.get("duplicateLabelTuples"), "refused", "duplicate label policy")
    _expect_equal(errors, cardinality.get("arbitraryLabels"), "prohibited", "arbitrary label policy")

    cases = contract.get("qualificationCases")
    _expect(errors, isinstance(cases, list), "qualificationCases is not an array")
    if isinstance(cases, list):
        _expect_equal(errors, [case.get("caseId") for case in cases if isinstance(case, dict)], CASE_IDS, "signals case inventory")
        for case in cases:
            if not isinstance(case, dict):
                errors.append("signals case is not an object")
                continue
            _expect_equal(errors, case.get("suite"), "signals", f"{case.get('caseId')} suite")
            _expect_equal(errors, case.get("mode"), "contract", f"{case.get('caseId')} mode")
            _expect_equal(errors, case.get("ownerTask"), "M7-1.6", f"{case.get('caseId')} owner")
            _expect_equal(errors, case.get("status"), "frozen-contract-oracle", f"{case.get('caseId')} status")
            _expect_equal(errors, case.get("acceptanceCriteria"), ["AC-11", "AC-13"], f"{case.get('caseId')} acceptance criteria")
            _expect_equal(errors, case.get("expectedOutcome"), "oracle-passed", f"{case.get('caseId')} expected outcome")
            assertions = case.get("assertions")
            _expect(errors, isinstance(assertions, list) and bool(assertions), f"{case.get('caseId')} has no assertions")
            if isinstance(assertions, list):
                ids = [assertion.get("id") for assertion in assertions if isinstance(assertion, dict)]
                _expect_equal(errors, len(ids), len(set(ids)), f"{case.get('caseId')} assertion uniqueness")
    return errors


def _audit_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    audit = contract.get("audit", {})
    _expect_equal(errors, audit.get("eventTag"), "pqvcs/m7/audit-event/v1", "audit event tag")
    _expect_equal(errors, audit.get("checkpointTag"), "pqvcs/m7/audit-checkpoint/v1", "audit checkpoint tag")
    _expect_equal(errors, audit.get("hashAlgorithm"), "sha384", "audit hash algorithm")
    _expect_equal(errors, audit.get("eventFields"), AUDIT_EVENT_FIELDS, "audit event field order")
    _expect_equal(errors, audit.get("checkpointFields"), ["scope_digest", "head_digest", "event_count", "checkpoint_time_ms"], "checkpoint field order")
    _expect_equal(errors, audit.get("checkpointRequirement"), "independent-of-primary-audit-store", "checkpoint independence")
    _expect_equal(errors, audit.get("mutationCommitRule"), "mutation-and-exact-audit-event-commit-atomically", "atomic audit commit rule")
    _expect_equal(errors, audit.get("auditLossRule"), "mandatory-audit-durability-loss-blocks-mutation", "audit-loss mutation rule")
    _expect_equal(errors, audit.get("indeterminateRule"), "lost-response-is-indeterminate-never-success-or-inert-retry", "indeterminate rule")
    _expect_equal(errors, audit.get("witnessRepairAudited"), True, "witness repair audit flag")
    _expect_equal(errors, audit.get("independentVerification"), "verify-checkpoint-against-independently-replayed-chain", "independent checkpoint verification")
    access = audit.get("access", {})
    _expect_equal(errors, access.get("capabilities"), ["read-events", "read-checkpoint", "export-audit"], "audit access capabilities")
    _expect_equal(errors, access.get("maxReadEvents"), 256, "audit read page bound")
    _expect_equal(errors, access.get("permitShape"), "scoped-pseudonymous-expiring-fixed-capability", "audit permit shape")
    _expect_equal(errors, access.get("unscopedAccess"), "prohibited", "unscoped audit access rule")
    retention = audit.get("retention", {})
    _expect_equal(errors, retention.get("maxEventsPerScope"), 1_048_576, "audit retention event ceiling")
    _expect_equal(errors, retention.get("finiteRetentionRequired"), True, "finite audit retention rule")
    _expect_equal(errors, retention.get("overflowBehavior"), "refuse-before-allocation", "audit retention overflow behavior")
    return errors


def _readiness_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    readiness = contract.get("readiness", {})
    mandatory = [
        "configuration",
        "identity",
        "clock",
        "schema",
        "core-store",
        "mandatory-audit",
        "recovery-coverage",
        "required-witnesses",
    ]
    _expect_equal(errors, readiness.get("mandatoryDependencies"), mandatory, "mandatory readiness dependencies")
    _expect_equal(errors, readiness.get("optionalDependencies"), ["telemetry", "backup-custody"], "optional readiness dependencies")
    _expect_equal(errors, readiness.get("unknownMandatoryState"), "not-ready", "unknown mandatory readiness")
    _expect_equal(errors, readiness.get("unavailableMandatoryState"), "not-ready", "unavailable mandatory readiness")
    _expect_equal(errors, readiness.get("unavailableOptionalState"), "degraded", "unavailable optional readiness")
    _expect_equal(errors, readiness.get("capacityExhaustedState"), "degraded", "capacity readiness")
    _expect_equal(errors, readiness.get("livenessSeparation"), "liveness-reports-process-progress-only-and-never-implies-readiness", "liveness separation")
    _expect_equal(errors, readiness.get("isolateAffectedScope"), "not-ready-requires-scope-isolation-before-new-work", "scope isolation rule")
    liveness = contract.get("liveness", {})
    _expect_equal(errors, liveness.get("reportsProcessProgressOnly"), True, "liveness progress-only rule")
    _expect_equal(errors, liveness.get("unknownClockState"), "unknown", "liveness unknown clock state")
    _expect_equal(errors, liveness.get("readinessInference"), "prohibited", "liveness readiness inference rule")
    return errors


def _alerting_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    alerting = contract.get("alerting", {})
    _expect_equal(errors, alerting.get("sampleIntervalMs"), 15_000, "alert sample interval")
    _expect_equal(errors, alerting.get("missingSamples", {}).get("threshold"), 2, "missing sample threshold")
    _expect_equal(errors, alerting.get("missingSamples", {}).get("severity"), "sev2", "missing sample severity")
    _expect_equal(errors, alerting.get("missingSamples", {}).get("neutralShape"), "no-stale-health-readiness-saturation-or-integrity-fields", "missing sample neutral shape")
    _expect_equal(errors, alerting.get("failedReadiness", {}).get("threshold"), 2, "readiness failure threshold")
    _expect_equal(errors, alerting.get("failedReadiness", {}).get("severity"), "sev2", "readiness failure severity")
    unexpected = alerting.get("unexpectedFailureRate", {})
    _expect_equal(errors, unexpected.get("thresholdBasisPoints"), 100, "unexpected failure threshold")
    _expect_equal(errors, unexpected.get("consecutiveMs"), 120_000, "unexpected failure duration")
    _expect_equal(errors, unexpected.get("severity"), "sev2", "unexpected failure severity")
    immediate = alerting.get("immediatePage", {})
    _expect_equal(errors, immediate.get("severity"), "sev1", "immediate severity")
    _expect_equal(errors, immediate.get("kinds"), IMMEDIATE_ALARM_KINDS, "immediate alarm kinds")
    _expect_equal(errors, alerting.get("telemetryUnavailable", {}).get("severity"), "sev3", "telemetry alarm severity")
    _expect_equal(errors, alerting.get("telemetryUnavailable", {}).get("separateAlarm"), True, "telemetry alarm separation")
    _expect_equal(errors, alerting.get("capacitySaturation", {}).get("warningMillipercent"), 80_000, "capacity warning threshold")
    fair = alerting.get("fairProgress", {})
    _expect_equal(errors, fair.get("severity"), "sev2", "fair-progress severity")
    _expect_equal(errors, fair.get("unknownOrStarvedIsNotHealthy"), True, "fair-progress unknown health rule")
    _expect_equal(errors, fair.get("otherTenantProgress"), "required-while-saturated", "other-tenant progress rule")
    clear = alerting.get("clear", {})
    _expect_equal(errors, clear.get("healthyWindows"), 2, "healthy-window clear threshold")
    _expect_equal(errors, clear.get("integrityOwnerReview"), True, "integrity owner review requirement")
    _expect_equal(errors, clear.get("emptyWindowsCountAsHealthy"), False, "empty-window clear behavior")
    measurement = contract.get("measurement", {})
    _expect_equal(errors, measurement.get("emptyWindows"), "unknown-never-healthy", "empty-window measurement semantics")
    return errors


def _measurement_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    measurement = contract.get("measurement", {})
    _expect_equal(errors, measurement.get("sampleIntervalMs"), 15_000, "measurement sample interval")
    _expect_equal(errors, measurement.get("latencyPercentiles"), ["p50", "p95", "p99"], "latency percentile inventory")
    _expect_equal(errors, measurement.get("phaseAndEndToEndSeparate"), True, "phase/end-to-end separation")
    _expect_equal(errors, measurement.get("availabilityTargetRatio"), 0.99, "availability target")
    _expect_equal(errors, measurement.get("expectedNegativeFaultWindows"), "reported-separately-and-excluded-from-availability-denominator", "expected negative denominator rule")
    _expect_equal(errors, measurement.get("endToEndMustCoverPhaseSum"), True, "end-to-end phase relationship")
    return errors


def _redaction_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    redaction = contract.get("redaction", {})
    telemetry = contract.get("telemetry", {})
    _expect_equal(errors, redaction.get("appliesTo"), REDACTION_PATHS, "redaction path inventory")
    _expect_equal(errors, redaction.get("rawContent"), "prohibited-in-every-sink", "raw-content rule")
    _expect_equal(errors, redaction.get("exceptionText"), "prohibited", "exception text rule")
    _expect_equal(errors, redaction.get("secretScanning"), "m7-qualify-secret-scan/v1", "secret scanner pin")
    _expect_equal(errors, redaction.get("proofRefusalManufacturing"), "prohibited", "proof refusal manufacturing rule")
    _expect_equal(errors, redaction.get("healthySampleManufacturing"), "prohibited", "healthy sample manufacturing rule")
    _expect_equal(errors, telemetry.get("traceIdentity"), "opaque-16-byte-correlation-id-only", "trace identity rule")
    forbidden = telemetry.get("forbiddenLabels", [])
    for label in ("tenant", "path", "key", "token", "payload", "exception"):
        _expect(errors, label in forbidden, f"forbidden label inventory omits {label}")
    _expect_equal(errors, telemetry.get("manufacturedSamples"), "prohibited", "manufactured telemetry sample rule")
    return errors


def _operations_surface_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    saturation = contract.get("saturation", {})
    _expect_equal(errors, saturation.get("warningMillipercent"), 80_000, "saturation warning millipercent")
    _expect_equal(errors, saturation.get("boundedGauges"), SATURATION_GAUGES, "saturation gauge inventory")
    _expect_equal(errors, saturation.get("overflowBehavior"), "refuse-before-allocation", "saturation overflow behavior")
    _expect_equal(errors, contract.get("syntheticCanaries"), CANARIES, "synthetic canary inventory")
    canary_evidence = contract.get("syntheticCanaryEvidence", {})
    _expect_equal(errors, canary_evidence.get("passRequiresProofDigest"), True, "canary pass proof digest requirement")
    _expect_equal(errors, canary_evidence.get("passRequiresAuditEventDigest"), True, "canary pass audit digest requirement")
    _expect_equal(errors, canary_evidence.get("zeroDigestBeforeEvidenceExists"), True, "canary pre-evidence zero digest rule")
    _expect_equal(errors, canary_evidence.get("productionTenantContent"), "prohibited", "canary production content rule")
    dashboards = contract.get("dashboards")
    _expect(errors, isinstance(dashboards, list), "dashboards is not an array")
    if isinstance(dashboards, list):
        _expect_equal(errors, [dashboard.get("id") for dashboard in dashboards if isinstance(dashboard, dict)], DASHBOARD_IDS, "dashboard inventory")
        for dashboard in dashboards:
            if not isinstance(dashboard, dict):
                continue
            if not dashboard.get("panels"):
                errors.append(f"dashboard {dashboard.get('id')} has no panels")
            if not dashboard.get("inputs"):
                errors.append(f"dashboard {dashboard.get('id')} has no inputs")
            if not dashboard.get("denominator"):
                errors.append(f"dashboard {dashboard.get('id')} has no denominator")
        availability = next((dashboard for dashboard in dashboards if isinstance(dashboard, dict) and dashboard.get("id") == "service-availability"), {})
        _expect_equal(
            errors,
            availability.get("denominator"),
            "eligible-operations-excluding-deliberate-fault-windows-and-expected-negative-cases",
            "availability dashboard denominator",
        )
    severities = contract.get("severities", {})
    for severity in ("sev1", "sev2", "sev3"):
        row = severities.get(severity, {})
        for key in ("meaning", "containment", "escalation", "clearance"):
            _expect(errors, bool(row.get(key)), f"{severity} missing {key}")
    _expect_equal(errors, severities.get("sev1", {}).get("acknowledgementDrillMinutes"), 5, "sev1 acknowledgement drill deadline")
    _expect_equal(errors, severities.get("sev2", {}).get("acknowledgementDrillMinutes"), 15, "sev2 acknowledgement drill deadline")
    return errors


def _source_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    try:
        source_parts = [RUST_MODULE_PATH.read_text(encoding="utf-8")]
        submod_dir = RUST_MODULE_PATH.with_suffix("")
        if submod_dir.is_dir():
            source_parts.extend(
                path.read_text(encoding="utf-8")
                for path in sorted(submod_dir.glob("*.rs"))
                if path.name != "tests.rs"
            )
        source = "\n".join(source_parts)
    except OSError:
        return ["hosted operations Rust module is missing"]
    test_source = source
    tests_submodule = RUST_MODULE_PATH.with_suffix("") / "tests.rs"
    relocated_tests = REPO / "crates" / "pqvcs-server-hosted-ops" / "tests" / "unit" / "hosted_operations.rs"
    if tests_submodule.is_file():
        try:
            test_source = source + "\n" + tests_submodule.read_text(encoding="utf-8")
        except OSError:
            return ["hosted operations Rust tests submodule is unreadable"]
    elif relocated_tests.is_file():
        try:
            test_source = source + "\n" + relocated_tests.read_text(encoding="utf-8")
        except OSError:
            return ["hosted operations Rust unit tests file is unreadable"]
    for name, marker in RUST_MARKERS.items():
        _expect(errors, marker in source, f"Rust source missing {name} marker")
    for test_name in TEST_NAMES:
        _expect(errors, test_name in test_source, f"Rust source missing {test_name}")
    production_source = source.split("#[cfg(test)]", 1)[0]
    _expect(errors, "String" not in re.sub(r"&'static str|&str", "", production_source), "Rust operations observations contain owned string fields")
    implementation = contract.get("implementation", {})
    _expect_equal(errors, implementation.get("rustModule"), RUST_MODULE_PATH.relative_to(REPO).as_posix(), "source path pin")
    return errors


def _artifact_errors(contract: dict[str, Any]) -> list[str]:
    errors = _source_errors(contract)
    files = contract.get("contractFiles", {})
    expected = {
        "operationsContract": "docs/m7/operations-contract.json",
        "operationsOracle": "scripts/m7_operations_contract.py",
        "operationsTests": "docs/m7/test_m7_operations_contract.py",
        "documentation": "docs/m7/operations-telemetry.md",
    }
    _expect_equal(errors, files, expected, "operations artifact path inventory")
    for label, relative in expected.items():
        _expect(errors, (REPO / relative).is_file(), f"{label} artifact missing at {relative}")
    telemetry = contract.get("telemetry", {})
    _expect_equal(errors, telemetry.get("logicalIdentity"), "TELEMETRY-01", "telemetry logical identity")
    _expect_equal(errors, telemetry.get("sinkType"), "OperationsSink", "operations sink type")
    _expect_equal(errors, telemetry.get("optional"), True, "operations sink optional flag")
    _expect_equal(errors, telemetry.get("separateFromMandatoryAudit"), True, "operations sink separation")
    _expect_equal(errors, telemetry.get("lossBehavior"), "raise-telemetry-unavailable-alarm-without-changing-proof-or-authorization-verdicts", "telemetry loss behavior")
    return errors


FOCUS_VALIDATORS = {
    "M7Q-SIG-001": (_audit_errors,),
    "M7Q-SIG-002": (_audit_errors,),
    "M7Q-SIG-003": (_readiness_errors,),
    "M7Q-SIG-004": (_alerting_errors,),
    "M7Q-SIG-005": (_measurement_errors,),
    "M7Q-SIG-006": (_redaction_errors,),
    "M7Q-SIG-007": (_operations_surface_errors,),
    "M7Q-SIG-008": (_artifact_errors,),
}


def load_contract(repo: Path = REPO) -> tuple[dict[str, Any] | None, list[str]]:
    """Loads the independent machine-readable operations contract."""
    contract_path = repo / "docs" / "m7" / "operations-contract.json"
    return _load_json(contract_path)


def validate_operations_contract(repo: Path = REPO) -> list[str]:
    """Validates every invariant in the M7-1.6 operations contract."""
    contract, errors = load_contract(repo)
    if contract is None:
        return errors
    errors.extend(_common_errors(contract))
    errors.extend(_audit_errors(contract))
    errors.extend(_readiness_errors(contract))
    errors.extend(_alerting_errors(contract))
    errors.extend(_measurement_errors(contract))
    errors.extend(_redaction_errors(contract))
    errors.extend(_operations_surface_errors(contract))
    errors.extend(_artifact_errors(contract))
    return errors


def validate_signal_case(case_id: str, repo: Path = REPO) -> list[str]:
    """Validates the contract slice owned by one ``M7Q-SIG`` case.

    The return value is a deterministic list of human-reviewable validation
    errors.  An empty list means every assertion pinned by the case is backed
    by the machine contract and by compile-time Rust source markers.
    """
    if case_id not in CASE_IDS:
        return [f"unknown signals contract case {case_id}"]
    contract, errors = load_contract(repo)
    if contract is None:
        return errors
    errors.extend(_common_errors(contract))
    cases = contract.get("qualificationCases", [])
    case = next((item for item in cases if isinstance(item, dict) and item.get("caseId") == case_id), None)
    if case is None:
        errors.append(f"{case_id} missing from operations contract")
        return errors
    for validator in FOCUS_VALIDATORS[case_id]:
        errors.extend(validator(contract))
    if case_id == "M7Q-SIG-008":
        errors.extend(_source_errors(contract))
    return errors


def validate_all_signal_cases(repo: Path = REPO) -> dict[str, list[str]]:
    """Returns validation errors keyed by every registered signals case."""
    return {case_id: validate_signal_case(case_id, repo) for case_id in CASE_IDS}


if __name__ == "__main__":
    all_errors = validate_all_signal_cases()
    failed = {case_id: errors for case_id, errors in all_errors.items() if errors}
    print(json.dumps({"schema": "pqvcs/m7-operations-contract-result/v1", "status": "failed" if failed else "passed", "errors": failed}, sort_keys=True, separators=(",", ":")))
    raise SystemExit(1 if failed else 0)
