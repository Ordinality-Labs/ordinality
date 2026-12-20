use serde_json::Value;

use super::common::{string, CaseExecution, RuntimeConfig};
use super::unsupported;

pub(crate) fn execute(
    case: &Value,
    _request: &Value,
    _runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    unsupported(&case_id, &suite)
}
