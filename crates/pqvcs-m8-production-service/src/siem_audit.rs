//! Optional SIEM JSONL audit export hook for `ProductionMutationGate`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::HostedScope as WireScope;
use pqvcs_hosted_service::license::DeploymentMode;
use pqvcs_hosted_service::JsonlAuditExporter;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;
use serde_json::Value;

pub(crate) fn ensure_configured_scopes_enrolled(
    configured_scopes: &BTreeMap<WireScope, CoreScope>,
    enrolled_scopes: &BTreeMap<WireScope, CoreScope>,
) -> Result<(), String> {
    for (wire, core) in configured_scopes {
        if enrolled_scopes.get(wire) != Some(core) {
            return Err(
                "ERR_M8_SERVICE_CONFIG: every configured scope must be pre-enrolled or enrolled via bootstrapEnrollment"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Optional mutex-guarded SIEM JSONL audit exporter attached to the mutation gate.
pub(crate) struct SiemAuditHook {
    exporter: Option<Mutex<JsonlAuditExporter>>,
}

impl SiemAuditHook {
    pub(crate) fn none() -> Self {
        Self { exporter: None }
    }

    pub(crate) fn open(
        base: &Path,
        operations_config: &Value,
        deployment_mode: DeploymentMode,
        resolve: impl Fn(&Path, &str) -> Result<PathBuf, String>,
    ) -> Result<Self, String> {
        let exporter = operations_config
            .get("auditJsonlFile")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|rel| resolve(base, rel))
            .transpose()?
            .map(|path| JsonlAuditExporter::new(path).with_deployment_mode(deployment_mode))
            .map(Mutex::new);
        Ok(Self { exporter })
    }

    pub(crate) fn record_mutation(
        &self,
        mutating: bool,
        fallback_time_ms: u64,
        identity: &str,
        scope_digest: &[u8; 48],
        operation: &str,
        outcome: &str,
    ) {
        if !mutating {
            return;
        }
        let Some(exporter_lock) = self.exporter.as_ref() else {
            return;
        };
        let Ok(exporter) = exporter_lock.lock() else {
            return;
        };
        let action = match operation {
            "archive" => "proof-push",
            other => other,
        };
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(fallback_time_ms);
        let _ =
            exporter.append_governance_event(timestamp_ms, identity, scope_digest, action, outcome);
    }
}
