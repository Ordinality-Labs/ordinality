//! Disk caches for `PilotProduction` and `m6_journey` local baseline summaries.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::m6_export::{hex_bytes, workspace_root, ProducedProof};
use pqvcs_server_proofs::change_proof::sha384;

use super::{
    atomic_write_file, deserialize_produced_proof_fields, file_sha384_hex,
    serialize_produced_proof_fields, unhex_bytes, unhex_digest, SignerKeyPairs,
};

const PILOT_PRODUCTION_CACHE_VERSION: u32 = 1;
const LOCAL_BASELINE_CACHE_VERSION: u32 = 1;
pub(super) const LOCAL_BASELINE_SUMMARY_FILE: &str = "m6-local-baseline-summary.json";

pub(crate) struct PilotProduction {
    pub(crate) produced: ProducedProof,
    pub(crate) positive_create: Value,
    pub(crate) refusal: Value,
    pub(crate) refusal_bytes: Vec<u8>,
    pub(crate) agent_wrapper_exit_code: i32,
    pub(crate) negative_exit_code: i32,
    pub(crate) verify_exit_code: i32,
}

pub(super) fn pilot_production_cache_key(
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
) -> String {
    let key_payload = serde_json::to_vec(&serde_json::json!({
        "version": PILOT_PRODUCTION_CACHE_VERSION,
        "ord_sha384": ord_sha384_hex,
        "agent_helper_sha384": agent_helper_sha384_hex,
    }))
    .unwrap();
    hex_bytes(&sha384(&key_payload))
}

pub(super) fn pilot_production_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "pilot-production-v{PILOT_PRODUCTION_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_pilot_production_cache(
    cache_key: &str,
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
    pilot: &PilotProduction,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "version": PILOT_PRODUCTION_CACHE_VERSION,
        "cache_key": cache_key,
        "ord_sha384": ord_sha384_hex,
        "agent_helper_sha384": agent_helper_sha384_hex,
        "proof_sha384": hex_bytes(&sha384(&pilot.produced.proof_bytes)),
        "produced": serialize_produced_proof_fields(&pilot.produced, signer_keys),
        "positive_create": pilot.positive_create,
        "refusal": pilot.refusal,
        "refusal_bytes": hex_bytes(&pilot.refusal_bytes),
        "refusal_sha384": hex_bytes(&sha384(&pilot.refusal_bytes)),
        "agent_wrapper_exit_code": pilot.agent_wrapper_exit_code,
        "negative_exit_code": pilot.negative_exit_code,
        "verify_exit_code": pilot.verify_exit_code,
    }))
    .unwrap()
}

fn deserialize_pilot_production_cache(
    bytes: &[u8],
    expected_key: &str,
    expected_ord_sha384_hex: &str,
    expected_agent_helper_sha384_hex: &str,
) -> Option<PilotProduction> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(PILOT_PRODUCTION_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_key {
        return None;
    }
    if value.get("ord_sha384")?.as_str()? != expected_ord_sha384_hex {
        return None;
    }
    if value.get("agent_helper_sha384")?.as_str()? != expected_agent_helper_sha384_hex {
        return None;
    }
    let produced = deserialize_produced_proof_fields(value.get("produced")?)?;
    let expected_proof_sha384 = unhex_digest(value.get("proof_sha384")?.as_str()?)?;
    if sha384(&produced.proof_bytes) != expected_proof_sha384 {
        return None;
    }
    let positive_create = value.get("positive_create")?.clone();
    if !positive_create.is_object() {
        return None;
    }
    let refusal = value.get("refusal")?.clone();
    if !refusal.is_object() {
        return None;
    }
    let refusal_bytes = unhex_bytes(value.get("refusal_bytes")?.as_str()?)?;
    let expected_refusal_sha384 = unhex_digest(value.get("refusal_sha384")?.as_str()?)?;
    if sha384(&refusal_bytes) != expected_refusal_sha384 {
        return None;
    }
    let parsed_refusal: Value = serde_json::from_slice(&refusal_bytes).ok()?;
    if parsed_refusal != refusal {
        return None;
    }
    let agent_wrapper_exit_code =
        i32::try_from(value.get("agent_wrapper_exit_code")?.as_i64()?).ok()?;
    let negative_exit_code = i32::try_from(value.get("negative_exit_code")?.as_i64()?).ok()?;
    let verify_exit_code = i32::try_from(value.get("verify_exit_code")?.as_i64()?).ok()?;
    Some(PilotProduction {
        produced,
        positive_create,
        refusal,
        refusal_bytes,
        agent_wrapper_exit_code,
        negative_exit_code,
        verify_exit_code,
    })
}

pub(crate) fn load_or_produce_pilot_production_in<F>(
    cache_dir: &Path,
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
    produce: F,
) -> PilotProduction
where
    F: FnOnce() -> (PilotProduction, SignerKeyPairs),
{
    let cache_key = pilot_production_cache_key(ord_sha384_hex, agent_helper_sha384_hex);
    let cache_path = pilot_production_cache_path(cache_dir, &cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_pilot_production_cache(
            &bytes,
            &cache_key,
            ord_sha384_hex,
            agent_helper_sha384_hex,
        )
    {
        return cached;
    }
    let (pilot, signer_keys) = produce();
    let encoded = serialize_pilot_production_cache(
        &cache_key,
        ord_sha384_hex,
        agent_helper_sha384_hex,
        &pilot,
        &signer_keys,
    );
    let _ = atomic_write_file(&cache_path, &encoded);
    pilot
}

pub(super) fn local_baseline_cache_key(
    ord_sha384_hex: &str,
    local_baseline_py_sha384: &str,
    demo_contract_py_sha384: &str,
    harness_common_py_sha384: &str,
    offline_runner: Option<&str>,
) -> String {
    let key_payload = serde_json::to_vec(&serde_json::json!({
        "version": LOCAL_BASELINE_CACHE_VERSION,
        "ord_sha384": ord_sha384_hex,
        "local_baseline_py_sha384": local_baseline_py_sha384,
        "demo_contract_py_sha384": demo_contract_py_sha384,
        "harness_common_py_sha384": harness_common_py_sha384,
        "offline_runner": offline_runner,
    }))
    .unwrap();
    hex_bytes(&sha384(&key_payload))
}

pub(crate) fn current_local_baseline_cache_key(
    ord_sha384_hex: &str,
    offline_runner: Option<&str>,
) -> String {
    let root = workspace_root();
    local_baseline_cache_key(
        ord_sha384_hex,
        &file_sha384_hex(&root.join("docs/m6/local_baseline.py")),
        &file_sha384_hex(&root.join("docs/m5/demo_contract.py")),
        &file_sha384_hex(&root.join("docs/harness_common.py")),
        offline_runner,
    )
}

pub(super) fn local_baseline_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "local-baseline-v{LOCAL_BASELINE_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_local_baseline_cache(cache_key: &str, summary_bytes: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "version": LOCAL_BASELINE_CACHE_VERSION,
        "cache_key": cache_key,
        "summary_sha384": hex_bytes(&sha384(summary_bytes)),
        "summary_bytes": hex_bytes(summary_bytes),
    }))
    .unwrap()
}

fn deserialize_local_baseline_cache(bytes: &[u8], expected_key: &str) -> Option<(Vec<u8>, Value)> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(LOCAL_BASELINE_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_key {
        return None;
    }
    let summary_bytes = unhex_bytes(value.get("summary_bytes")?.as_str()?)?;
    let expected_sha384 = unhex_digest(value.get("summary_sha384")?.as_str()?)?;
    if sha384(&summary_bytes) != expected_sha384 {
        return None;
    }
    let summary: Value = serde_json::from_slice(&summary_bytes).ok()?;
    if !summary.is_object() {
        return None;
    }
    Some((summary_bytes, summary))
}

pub(crate) fn load_or_produce_local_baseline_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    archive_dir: &Path,
    produce: F,
) -> Value
where
    F: FnOnce(&Path) -> Vec<u8>,
{
    let cache_path = local_baseline_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some((summary_bytes, summary)) = deserialize_local_baseline_cache(&bytes, cache_key)
    {
        fs::create_dir_all(archive_dir).unwrap();
        fs::write(
            archive_dir.join(LOCAL_BASELINE_SUMMARY_FILE),
            &summary_bytes,
        )
        .unwrap();
        return summary;
    }
    let summary_bytes = produce(archive_dir);
    let summary: Value = serde_json::from_slice(&summary_bytes).expect("baseline summary JSON");
    let encoded = serialize_local_baseline_cache(cache_key, &summary_bytes);
    let _ = atomic_write_file(&cache_path, &encoded);
    summary
}
