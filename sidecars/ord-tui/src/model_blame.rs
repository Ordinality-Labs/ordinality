//! Data models for `ord blame <path> --json` (`file annotate`) with optional
//! cryptographic provenance metadata.

use serde::Deserialize;

/// Payload of `ord blame <path> --json` (`file annotate`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BlameData {
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub lines: Vec<BlameLine>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct BlameDelegator {
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub key_id_prefix: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revocation_reason: Option<String>,
    #[serde(default)]
    pub trust_status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct BlameProvenance {
    #[serde(default)]
    pub signer_kind: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub key_id_prefix: Option<String>,
    #[serde(default)]
    pub is_local_device: bool,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revocation_reason: Option<String>,
    #[serde(default)]
    pub trust_status: String,
    #[serde(default)]
    pub operation_tag: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub run_id_prefix: Option<String>,
    #[serde(default)]
    pub workload: Option<String>,
    #[serde(default)]
    pub delegator: Option<BlameDelegator>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlameLine {
    pub line_number: u64,
    pub change_id: String,
    pub revision: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub provenance: Option<BlameProvenance>,
    #[serde(default)]
    pub origin_path: Option<String>,
    #[serde(default)]
    pub content: String,
}
