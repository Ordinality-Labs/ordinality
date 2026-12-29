//! Merge engine wire identifier constants shared by proof producers and the
//! server merge engine.

/// Stable merge engine identifier recorded in proof integration records.
pub const MERGE_ENGINE_ID: &[u8] = b"pqvcs-exact-merge";
/// Legacy merge engine version using dense dynamic-programming LCS.
pub const MERGE_ENGINE_VERSION_V1: u32 = 1;
/// Linear-space Myers LCS merge engine version.
pub const MERGE_ENGINE_VERSION_V2: u32 = 2;
/// Active default merge engine version stamped on newly created merges and proofs.
pub const MERGE_ENGINE_VERSION: u32 = MERGE_ENGINE_VERSION_V2;

/// Returns whether `version` is a supported merge engine version.
pub const fn is_supported_merge_engine_version(version: u32) -> bool {
    matches!(version, MERGE_ENGINE_VERSION_V1 | MERGE_ENGINE_VERSION_V2)
}
