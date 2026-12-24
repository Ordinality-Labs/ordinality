#[doc(hidden)]
pub mod backup;
#[doc(hidden)]
pub mod common;
#[doc(hidden)]
pub mod exit;
#[doc(hidden)]
pub mod incident;
#[doc(hidden)]
pub mod lifecycle;
#[doc(hidden)]
pub mod network;
#[doc(hidden)]
pub mod policy;
#[doc(hidden)]
pub mod protected;
#[doc(hidden)]
pub mod restore;
#[doc(hidden)]
pub mod review;
#[doc(hidden)]
pub mod rollout;
#[doc(hidden)]
pub mod store;
#[doc(hidden)]
pub mod witness;

use serde_json::Value;

use common::{error, string, CaseExecution, RuntimeConfig};

pub(crate) fn unsupported_reason(case_id: &str, suite: &str) -> String {
    match (suite, case_id) {
        ("network", "M8Q-NET-001") => "negative-revoked-worker is wired only when a server-enrolled-but-revoked worker credential is explicitly pinned in runtime faults".to_owned(),
        ("network", "M8Q-NET-002") => "nonce-reuse, changed-body and stale-challenge controls require a frame-signing fault-injection endpoint; pqvcs-hosted-net deliberately keeps client challenge signing internal and no such production primitive exists".to_owned(),
        ("network", "M8Q-NET-003") => "the production hosted service has no complete admission-variant corpus endpoint for absent/stale/wrong-scope/expired/revoked/missing-signer/non-Continue-G2/missing-G3 cases".to_owned(),
        ("network", "M8Q-NET-004") => "exact frame-allocation, retry-budget and per-tenant queue saturation controls require production fault-injection hooks that are not present in the service binary".to_owned(),
        ("store", _) => "the production hosted service does not expose controlled pre/post-commit worker loss, duplicate-writer orchestration or audit/custody-loss primitives required by the store cases".to_owned(),
        ("policy", _) => "signed policy-chain construction, forked-lineage input and concurrent policy CAS writers are not exposed as production service primitives".to_owned(),
        ("review", _) => "the production hosted service lacks a complete real review-claim/handoff fixture path and restart-loss control required by review cases".to_owned(),
        ("witness", _) => "strict quorum roster/public-key binding, authorized rotation inputs and fork/time fault controls are not yet exposed as a complete production witness qualification primitive".to_owned(),
        ("protected", _) => "protected publication requires real Git/PCC witness evidence construction and race controls that are not exposed by the production hosted service".to_owned(),
        ("lifecycle", _) => "the production service does not wire the lifecycle archive/export/download/cancel/purge transport handler or time/revocation fault controls required by lifecycle cases".to_owned(),
        ("exit", _) => "disconnected export replay requires a production-created self-contained/object-root export fixture, none of which the current service can produce".to_owned(),
        ("backup", _) => "production service snapshots do not yet exist as sealed end-to-end PostgreSQL/policy/custody artifacts required by backup cases".to_owned(),
        ("restore", _) => "fresh-generation restore, quarantine approval and recovered-traffic controls are not exposed as production primitives".to_owned(),
        ("incident", _) => "SEV containment, owner-review acknowledgement and audit/telemetry-loss fault controls are not exposed as production primitives".to_owned(),
        ("rollout", _) => "reader inventory, shadow activation, 30-minute workload orchestration and cutover/rollback controls are not exposed as production primitives".to_owned(),
        _ => "no complete real production execution is registered".to_owned(),
    }
}

#[doc(hidden)]
pub fn unsupported(case_id: &str, suite: &str) -> Result<CaseExecution, String> {
    error(
        "ERR_M8_ADAPTER_UNSUPPORTED",
        format!("{case_id}: {}", unsupported_reason(case_id, suite)),
    )
}

/// Executes one immutable case against the real topology.
///
/// Case implementations are registered only when every positive effect,
/// negative control and required observation is really executed against
/// independent processes. Unimplemented or missing fault-injection primitives
/// deliberately fail closed and are never converted into PASS evidence.
#[doc(hidden)]
pub fn execute_case(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    match (suite.as_str(), case_id.as_str()) {
        ("network", _) | (_, "M8Q-NET-001" | "M8Q-NET-005") => {
            network::execute(case, request, runtime)
        }
        ("store", _) => store::execute(case, request, runtime),
        ("policy", _) => policy::execute(case, request, runtime),
        ("review", _) => review::execute(case, request, runtime),
        ("witness", _) => witness::execute(case, request, runtime),
        ("protected", _) => protected::execute(case, request, runtime),
        ("lifecycle", _) => lifecycle::execute(case, request, runtime),
        ("exit", _) => exit::execute(case, request, runtime),
        ("backup", _) => backup::execute(case, request, runtime),
        ("restore", _) => restore::execute(case, request, runtime),
        ("incident", _) => incident::execute(case, request, runtime),
        ("rollout", _) => rollout::execute(case, request, runtime),
        _ => unsupported(&case_id, &suite),
    }
}
