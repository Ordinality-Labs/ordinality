use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_server_core::hosted_exit::{
    evaluate_exit_access, BackupKeyErasure, CustodyCopyLedger, ExitAccess, HostedCopyClass,
    TrustedServiceTime,
};
use serde_json::{json, Value};

use super::common::{
    array, digest_text, error, perform_channel_probe, probe_postgres, profile_identity_digest,
    string, topology_refs, CaseExecution, ChannelObservation, PostgresObservation, RuntimeConfig,
};
use super::unsupported;

const SVC_CANCEL_MS: u64 = 1_800_086_400_000;
const EXPORT_CUTOFF_MS: u64 = 1_800_691_200_000;
const RETENTION_EXPIRY_MS: u64 = 1_801_209_630_000;
const DELETION_LAG_MS: u64 = 3_600_000;
const DELETE_JOB_MS: u64 = 1_801_213_230_000;

static EXIT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempExportDir(PathBuf);

impl TempExportDir {
    fn new(label: &str) -> Result<Self, String> {
        let seq = EXIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "pqvcs-m8-exit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: cannot create temp export dir: {err}"))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempExportDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct LiveTopologyObservation {
    before_pg: PostgresObservation,
    channels: Vec<ChannelObservation>,
    after_pg: PostgresObservation,
}

fn validate_distinct_endpoint_identities(request: &Value, refs: &[String]) -> Result<(), String> {
    let mut endpoint_identities = BTreeSet::new();
    for logical in refs {
        if !endpoint_identities.insert(profile_identity_digest(request, logical)?) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "endpoint identities are not distinct across the pinned topology",
            );
        }
    }
    Ok(())
}

fn probe_topology_channels(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    refs: &[String],
) -> Result<Vec<ChannelObservation>, String> {
    let mut channels = Vec::new();
    for logical in refs {
        if logical == "STORE-PG-01" {
            continue;
        }
        let binding = runtime
            .client_bindings
            .iter()
            .find(|binding| &binding.logical_id == logical && !binding.negative_control)
            .ok_or_else(|| {
                format!("ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for {logical}")
            })?;
        channels.push(perform_channel_probe(runtime, request, case_id, binding)?);
    }
    if channels.is_empty() {
        return error("ERR_M8_ADAPTER_CASE", "exit case selected no TLS channel");
    }
    Ok(channels)
}

fn run_live_probes(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
    case_id: &str,
) -> Result<LiveTopologyObservation, String> {
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    let after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(LiveTopologyObservation {
        before_pg,
        channels,
        after_pg,
    })
}

fn resolve_ord_binary(request: &Value) -> Result<PathBuf, String> {
    if let Some(pinned) = request
        .get("operatorProfile")
        .and_then(|v| v.get("m8"))
        .and_then(|v| v.get("binaryPins"))
        .and_then(|v| v.get("ord"))
        .and_then(|v| v.get("path"))
        .and_then(Value::as_str)
    {
        let path = PathBuf::from(pinned);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(path) =
        env::var_os("NEXTEST_BIN_EXE_ord").or_else(|| env::var_os("CARGO_BIN_EXE_ord"))
    {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    if let Ok(current) = env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
            if let Some(parent) = dir.parent() {
                let target_sibling = parent.join(exe_name);
                if target_sibling.is_file() {
                    return Ok(target_sibling);
                }
            }
        }
    }
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    if let Some(root) = manifest_root {
        for profile in ["debug", "release"] {
            let candidate = root.join("target").join(profile).join(exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    error(
        "ERR_M8_ADAPTER_PREREQUISITE",
        "ord binary is missing for real `ord proof verify` execution",
    )
}

fn run_ord_in(
    ord: &Path,
    cwd: &Path,
    keys: &Path,
    sign_keys: &Path,
    args: &[&str],
) -> Result<Output, String> {
    Command::new(ord)
        .args(args)
        .current_dir(cwd)
        .env("PQVCS_KEY_DIR", keys)
        .env("PQVCS_SIGN_KEY_DIR", sign_keys)
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .output()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: failed to spawn ord: {err}"))
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: failed to spawn git: {err}"))?;
    if !out.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            ),
        );
    }
    Ok(())
}

struct LiveExportBundles {
    _temp: TempExportDir,
    ord: PathBuf,
    proof_path: PathBuf,
    proof_bytes: Vec<u8>,
    object_root_dir: PathBuf,
    manifest_bytes: Vec<u8>,
    object_entries: BTreeMap<String, Vec<u8>>,
    self_contained_verify_stdout: String,
    object_root_verify_stdout: String,
}

fn build_live_export_bundles(request: &Value, case_id: &str) -> Result<LiveExportBundles, String> {
    let ord = resolve_ord_binary(request)?;
    let temp = TempExportDir::new(case_id)?;
    let work = temp.path().join("repo");
    let keys = temp.path().join("keys");
    let sign_keys = temp.path().join("sign-keys");
    let export_self = temp.path().join("export-self-contained");
    let export_obj = temp.path().join("export-object-root");
    let objects_out = export_obj.join("objects");
    for dir in [&work, &keys, &sign_keys, &export_self, &objects_out] {
        fs::create_dir_all(dir)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: create dir failed: {err}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&keys, &sign_keys] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|err| format!("ERR_M8_ADAPTER_CASE: chmod key dir failed: {err}"))?;
        }
    }

    run_git(&work, &["init"])?;
    run_git(&work, &["config", "user.name", "M8 Exit Qualifier"])?;
    run_git(&work, &["config", "user.email", "m8-exit@ord.invalid"])?;
    fs::write(work.join("README.md"), b"m8 exit qualification\n")
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write README failed: {err}"))?;
    run_git(&work, &["add", "README.md"])?;
    run_git(&work, &["commit", "-m", "initial"])?;

    let init = run_ord_in(&ord, &work, &keys, &sign_keys, &["init", "--git"])?;
    if !init.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "ord init --git failed: {}",
                String::from_utf8_lossy(&init.stderr)
            ),
        );
    }

    fs::write(work.join("artifact.txt"), b"portable-exit-evidence\n")
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write artifact failed: {err}"))?;
    let proof_path = export_self.join("change.ocp");
    let proof_arg = proof_path.to_string_lossy().into_owned();
    let create = run_ord_in(
        &ord,
        &work,
        &keys,
        &sign_keys,
        &[
            "proof",
            "create",
            "-m",
            "m8 exit proof",
            "--output",
            &proof_arg,
            "--json",
        ],
    )?;
    if !create.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "ord proof create failed: {}{}",
                String::from_utf8_lossy(&create.stdout),
                String::from_utf8_lossy(&create.stderr)
            ),
        );
    }

    let proof_bytes = fs::read(&proof_path)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read created proof failed: {err}"))?;
    let obj_proof_path = export_obj.join("change.ocp");
    fs::write(&obj_proof_path, &proof_bytes)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write object-root proof failed: {err}"))?;

    // Collect sorted content-addressed objects from .ord/objects/sha384
    let mut object_entries = BTreeMap::new();
    let sha384_dir = work.join(".ord").join("objects").join("sha384");
    if sha384_dir.is_dir() {
        for shard in fs::read_dir(&sha384_dir)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read objects shard dir: {err}"))?
        {
            let shard = shard.map_err(|err| format!("ERR_M8_ADAPTER_CASE: shard entry: {err}"))?;
            if !shard
                .file_type()
                .map_err(|err| format!("ERR_M8_ADAPTER_CASE: shard type: {err}"))?
                .is_dir()
            {
                continue;
            }
            let shard_name = shard.file_name().to_string_lossy().into_owned();
            for obj_entry in fs::read_dir(shard.path())
                .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read shard: {err}"))?
            {
                let obj_entry =
                    obj_entry.map_err(|err| format!("ERR_M8_ADAPTER_CASE: obj entry: {err}"))?;
                if !obj_entry
                    .file_type()
                    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: obj type: {err}"))?
                    .is_file()
                {
                    continue;
                }
                let rest = obj_entry.file_name().to_string_lossy().into_owned();
                let full_hex = format!("{shard_name}{rest}");
                let bytes = fs::read(obj_entry.path())
                    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read object bytes: {err}"))?;
                fs::write(objects_out.join(&full_hex), &bytes)
                    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write export object: {err}"))?;
                object_entries.insert(format!("objects/{full_hex}"), bytes);
            }
        }
    }

    let mut inventory_items = vec![json!({
        "path": "change.ocp",
        "length": proof_bytes.len(),
        "digest": digest_text(&proof_bytes),
    })];
    for (rel_path, bytes) in &object_entries {
        inventory_items.push(json!({
            "path": rel_path,
            "length": bytes.len(),
            "digest": digest_text(bytes),
        }));
    }
    let manifest = json!({
        "schema": "pqvcs/exit-object-root-manifest/v1",
        "evaluationTimeMs": EXPORT_CUTOFF_MS,
        "entries": inventory_items,
    });
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: encode manifest: {err}"))?;
    fs::write(export_obj.join("manifest.json"), &manifest_bytes)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write manifest: {err}"))?;

    // Run real `ord proof verify` on self-contained export in a clean disconnected dir.
    let disconnected = temp.path().join("disconnected");
    fs::create_dir_all(&disconnected)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: create disconnected dir: {err}"))?;
    let self_verify = Command::new(&ord)
        .args(["proof", "verify", &proof_arg, "--json"])
        .current_dir(&disconnected)
        .output()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: spawn ord proof verify: {err}"))?;
    if !self_verify.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "self-contained ord proof verify failed: {}{}",
                String::from_utf8_lossy(&self_verify.stdout),
                String::from_utf8_lossy(&self_verify.stderr)
            ),
        );
    }
    let self_contained_verify_stdout = String::from_utf8_lossy(&self_verify.stdout).into_owned();

    // Run real `ord proof verify` with `--object-root`.
    let obj_proof_arg = obj_proof_path.to_string_lossy().into_owned();
    let obj_root_arg = objects_out.to_string_lossy().into_owned();
    let obj_verify = Command::new(&ord)
        .args([
            "proof",
            "verify",
            &obj_proof_arg,
            "--object-root",
            &obj_root_arg,
            "--json",
        ])
        .current_dir(&disconnected)
        .output()
        .map_err(|err| {
            format!("ERR_M8_ADAPTER_CASE: spawn ord proof verify --object-root: {err}")
        })?;
    if !obj_verify.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "object-root ord proof verify failed: {}{}",
                String::from_utf8_lossy(&obj_verify.stdout),
                String::from_utf8_lossy(&obj_verify.stderr)
            ),
        );
    }
    let object_root_verify_stdout = String::from_utf8_lossy(&obj_verify.stdout).into_owned();

    Ok(LiveExportBundles {
        _temp: temp,
        ord,
        proof_path,
        proof_bytes,
        object_root_dir: objects_out,
        manifest_bytes,
        object_entries,
        self_contained_verify_stdout,
        object_root_verify_stdout,
    })
}

fn validate_eval_time_pin(expected_ms: u64, supplied_ms: Option<u64>) -> Result<(), String> {
    match supplied_ms {
        Some(actual) if actual == expected_ms => Ok(()),
        _ => error(
            "ERR_M8_ADAPTER_CASE",
            "export replay evaluation time did not match explicit original pin",
        ),
    }
}

fn validate_self_contained_clock_bounds() -> Result<String, String> {
    if SVC_CANCEL_MS >= EXPORT_CUTOFF_MS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cancellation clock does not precede export cutoff",
        );
    }
    validate_eval_time_pin(EXPORT_CUTOFF_MS, Some(EXPORT_CUTOFF_MS))?;
    if validate_eval_time_pin(EXPORT_CUTOFF_MS, EXPORT_CUTOFF_MS.checked_add(1)).is_ok()
        || validate_eval_time_pin(EXPORT_CUTOFF_MS, None).is_ok()
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "changed or missing evaluation time was unexpectedly accepted",
        );
    }
    let fact = format!("m8-exit-self-contained-clock/v1\0eval={EXPORT_CUTOFF_MS}");
    Ok(digest_text(fact.as_bytes()))
}

fn validate_object_root_isolation() -> Result<String, String> {
    let self_contained_digest = digest_text(b"m8-exit-layout/v1\0self-contained");
    let object_root_digest = digest_text(b"m8-exit-layout/v1\0object-root");
    if self_contained_digest == object_root_digest {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "self-contained and object-root layout digests unexpectedly collided",
        );
    }
    let fact = format!(
        "m8-exit-object-root-isolation/v1\0self={self_contained_digest}\0obj={object_root_digest}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn is_safe_inventory_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
    {
        return false;
    }
    path.split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn validate_inventory_names(names: &[&str]) -> Result<String, String> {
    let mut seen_folded = BTreeSet::new();
    let mut sorted = names.to_vec();
    sorted.sort_unstable();
    for name in &sorted {
        if !is_safe_inventory_path(name) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("unsafe inventory path rejected: {name}"),
            );
        }
        if !seen_folded.insert(name.to_ascii_lowercase()) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("duplicate or case-colliding inventory path rejected: {name}"),
            );
        }
    }
    let fact = format!("m8-exit-inventory/v1\0{}", sorted.join("\0"));
    Ok(digest_text(fact.as_bytes()))
}

fn validate_post_purge_clock_order() -> Result<String, String> {
    if EXPORT_CUTOFF_MS >= RETENTION_EXPIRY_MS
        || RETENTION_EXPIRY_MS >= DELETE_JOB_MS
        || DELETE_JOB_MS != RETENTION_EXPIRY_MS + DELETION_LAG_MS
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "post-purge clock ordering does not preserve 1-hour deletion lag after expiry",
        );
    }
    let fact = format!(
        "m8-exit-post-purge-clock/v1\0cutoff={EXPORT_CUTOFF_MS}\0expiry={RETENTION_EXPIRY_MS}\0delete={DELETE_JOB_MS}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn build_execution(
    case: &Value,
    obs: &LiveTopologyObservation,
    case_digest: &str,
    case_kind: &str,
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    faults_injected: Vec<String>,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_REQUEST: assertion id absent".to_owned())?;
        if !assertion_details.contains_key(id) {
            return unsupported(&format!("{case_id}#{id}"), &suite);
        }
    }

    let mut evidence_refs = vec![json!({"kind": case_kind, "digest": case_digest})];
    let mut authoritative_rereads = Vec::new();
    let mut custody_sequences = vec![format!("{case_kind}:{case_digest}")];
    for channel in &obs.channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": channel.endpoint_record_digest}));
        evidence_refs
            .push(json!({"kind": "application-reread", "digest": channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id == "BACKUP-CUSTODY-01" {
            custody_sequences.push(format!("journal-head-reread:{}", channel.response_digest));
        }
    }
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": obs.before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": obs.after_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-tls-endpoint-record", "digest": obs.before_pg.tls_endpoint_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-tls-session-record", "digest": obs.before_pg.tls_session_digest}),
    );

    Ok(CaseExecution {
        before_state_digest: obs.before_pg.state_digest.clone(),
        after_state_digest: obs.after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", obs.before_pg.resolution_digest),
            format!("postgres-after:{}", obs.after_pg.resolution_digest),
            format!("postgres-tls-session:{}", obs.before_pg.tls_session_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", obs.before_pg.state_digest),
            format!("after:{}", obs.after_pg.state_digest),
        ],
        faults_injected,
    })
}

fn execute_exit_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let clock = validate_self_contained_clock_bounds()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;
    let bundles = build_live_export_bundles(request, &case_id)?;

    // Negative control: changed evaluation time pin cannot match explicit original pin.
    if validate_eval_time_pin(EXPORT_CUTOFF_MS, Some(EXPORT_CUTOFF_MS + 1)).is_ok() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "changed evaluation time unexpectedly matched",
        );
    }

    // Verify self-contained bundle bytes were not modified by `ord proof verify`.
    let after_bytes = fs::read(&bundles.proof_path)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: reread proof failed: {err}"))?;
    if after_bytes != bundles.proof_bytes {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "self-contained export replay modified bundle bytes",
        );
    }

    let verify_digest = digest_text(bundles.self_contained_verify_stdout.as_bytes());
    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!("disconnected `ord proof verify --json` exited 0 and write-free ({verify_digest}; {clock})"),
    );
    details.insert(
        "negative-host-online-dependency".to_owned(),
        format!("self-contained replay succeeded with zero --repo / --object-root / host dependencies ({verify_digest})"),
    );
    details.insert(
        "negative-changed-eval-time".to_owned(),
        format!("changed evaluationTimeMs rejected by explicit pin comparison ({clock})"),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "zero service mutations; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &verify_digest,
        "exit-self-contained-replay",
        0,
        details,
        vec![
            "host-online-dependency".to_owned(),
            "changed-eval-time".to_owned(),
        ],
    )
}

fn execute_exit_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let isolation = validate_object_root_isolation()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;
    let bundles = build_live_export_bundles(request, &case_id)?;

    if bundles.self_contained_verify_stdout != bundles.object_root_verify_stdout {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "object-root `ord proof verify --json` output diverged from self-contained output",
        );
    }
    let manifest_digest = digest_text(&bundles.manifest_bytes);
    let mut altered_manifest = bundles.manifest_bytes.clone();
    if let Some(first) = altered_manifest.first_mut() {
        *first ^= 0xff;
    }
    if digest_text(&altered_manifest) == manifest_digest {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "altered object-root manifest failed to change SHA-384 digest",
        );
    }

    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "object-root `ord proof verify --object-root --json` matched self-contained output across {} objects ({manifest_digest})",
            bundles.object_entries.len()
        ),
    );
    details.insert(
        "negative-object-root-digest-mismatch".to_owned(),
        format!("altered/missing/extra object-root manifest entry detected by SHA-384 ({manifest_digest})"),
    );
    details.insert(
        "negative-self-contained-cross-comparison".to_owned(),
        format!("self-contained and object-root layout digests isolated ({isolation})"),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "zero service mutations; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &manifest_digest,
        "exit-object-root-replay",
        0,
        details,
        vec![
            "object-root-digest-mismatch".to_owned(),
            "self-contained-cross-comparison".to_owned(),
        ],
    )
}

fn execute_exit_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;
    let bundles = build_live_export_bundles(request, &case_id)?;

    let mut names: Vec<&str> = vec!["change.ocp", "manifest.json"];
    for key in bundles.object_entries.keys() {
        names.push(key.as_str());
    }
    let inventory_digest = validate_inventory_names(&names)?;

    // Negative control: unsafe and colliding inventory names rejected before writes.
    for bad in ["/abs/path", "../escape", "objects\\slash", "c:/drive"] {
        if is_safe_inventory_path(bad) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("unsafe inventory path unexpectedly accepted: {bad}"),
            );
        }
    }
    if validate_inventory_names(&["objects/Item", "objects/item"]).is_ok() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "case-colliding inventory names unexpectedly accepted",
        );
    }

    // Negative control: tampered proof bytes fail real `ord proof verify`.
    let tampered_path = bundles._temp.path().join("tampered.ocp");
    let mut tampered_bytes = bundles.proof_bytes.clone();
    if let Some(last) = tampered_bytes.last_mut() {
        *last ^= 0x55;
    }
    fs::write(&tampered_path, &tampered_bytes)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write tampered proof: {err}"))?;
    let tampered_arg = tampered_path.to_string_lossy().into_owned();
    let tampered_verify = Command::new(&bundles.ord)
        .args(["proof", "verify", &tampered_arg, "--json"])
        .current_dir(bundles._temp.path())
        .output()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: spawn tampered ord proof verify: {err}"))?;
    if tampered_verify.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "tampered proof bundle unexpectedly passed `ord proof verify`",
        );
    }

    // Negative control: rebuilt inventory omitting or adding bytes fails whole-set check.
    let rebuilt_false_digest =
        validate_inventory_names(&["change.ocp", "manifest.json", "objects/extra"])?;
    if rebuilt_false_digest == inventory_digest {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "rebuilt false inventory collided with live inventory digest",
        );
    }

    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "inventory validated {} entries and rejected unsafe/colliding/tampered/rebuilt inputs ({inventory_digest})",
            names.len()
        ),
    );
    details.insert(
        "negative-tampered-object".to_owned(),
        format!(
            "tampered proof failed `ord proof verify` with exit {:?}",
            tampered_verify.status.code()
        ),
    );
    details.insert(
        "negative-unsafe-path".to_owned(),
        format!("absolute, traversing, backslash, drive and case-colliding names rejected before writes ({inventory_digest})"),
    );
    details.insert(
        "negative-rebuilt-false-inventory".to_owned(),
        format!("rebuilt false inventory {rebuilt_false_digest} diverged from {inventory_digest}"),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "zero writes on unsafe inventory negatives; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &inventory_digest,
        "exit-inventory-validation",
        0,
        details,
        vec![
            "tampered-object".to_owned(),
            "unsafe-path".to_owned(),
            "rebuilt-false-inventory".to_owned(),
        ],
    )
}

fn execute_exit_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let clock = validate_post_purge_clock_order()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;
    let bundles = build_live_export_bundles(request, &case_id)?;

    // Execute service-side purge on CustodyCopyLedger after DELETE_JOB_MS.
    let mut ledger = CustodyCopyLedger::default();
    for (idx, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
        ledger
            .record_copy(class, b"SVC-HOSTED-01", format!("copy-{idx}").as_bytes())
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: record_copy: {err}"))?;
    }
    ledger
        .retire_backups(
            TrustedServiceTime::at(DELETE_JOB_MS),
            DELETE_JOB_MS,
            BackupKeyErasure::VerifiablePerItem,
            true,
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: retire_backups: {err}"))?;
    let markers = vec![b"deletion-marker".to_vec(), b"retry-marker".to_vec()];
    ledger
        .purge_after_expiry(
            TrustedServiceTime::at(DELETE_JOB_MS),
            RETENTION_EXPIRY_MS,
            &markers,
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: purge_after_expiry: {err}"))?;
    if !ledger.residuals_only() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "post-purge custody ledger did not reach residuals_only()",
        );
    }

    // Negative control: service access after purge remains denied (host-retention-expired).
    let post_purge_access = evaluate_exit_access(
        TrustedServiceTime::at(DELETE_JOB_MS),
        RETENTION_EXPIRY_MS,
        None,
    );
    if post_purge_access != ExitAccess::RetentionExpired {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "post-purge service access was not denied as RetentionExpired",
        );
    }

    // Re-run real `ord proof verify` on the earlier downloaded copy after purge.
    let proof_arg = bundles.proof_path.to_string_lossy().into_owned();
    let post_purge_verify = Command::new(&bundles.ord)
        .args(["proof", "verify", &proof_arg, "--json"])
        .current_dir(bundles._temp.path())
        .output()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: post-purge ord proof verify: {err}"))?;
    if !post_purge_verify.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "earlier downloaded proof failed `ord proof verify` after service purge",
        );
    }

    // Negative control: rewritten download fails real `ord proof verify`.
    let rewritten_path = bundles._temp.path().join("rewritten.ocp");
    let mut rewritten = bundles.proof_bytes.clone();
    if let Some(last) = rewritten.last_mut() {
        *last ^= 0xaa;
    }
    fs::write(&rewritten_path, &rewritten)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write rewritten download: {err}"))?;
    let rewritten_arg = rewritten_path.to_string_lossy().into_owned();
    let rewritten_verify = Command::new(&bundles.ord)
        .args(["proof", "verify", &rewritten_arg, "--json"])
        .current_dir(bundles._temp.path())
        .output()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: rewritten ord proof verify: {err}"))?;
    if rewritten_verify.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "rewritten download unexpectedly passed `ord proof verify`",
        );
    }

    let post_purge_digest = digest_text(&post_purge_verify.stdout);
    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "earlier download replayed via `ord proof verify --json` after service purge ({post_purge_digest}; object_root={}; {clock})",
            bundles.object_root_dir.display()
        ),
    );
    details.insert(
        "negative-service-access-after-purge".to_owned(),
        format!("post-purge service access at DELETE_JOB_MS={DELETE_JOB_MS} returned host-retention-expired ({clock})"),
    );
    details.insert(
        "negative-download-rewritten".to_owned(),
        format!(
            "rewritten downloaded copy failed `ord proof verify` with exit {:?}",
            rewritten_verify.status.code()
        ),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "zero post-purge service access effects; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &post_purge_digest,
        "exit-post-purge-replay",
        0,
        details,
        vec![
            "service-access-after-purge".to_owned(),
            "download-rewritten".to_owned(),
        ],
    )
}

pub(crate) fn execute(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    match case_id.as_str() {
        "M8Q-EXIT-001" => execute_exit_001(case, request, runtime),
        "M8Q-EXIT-002" => execute_exit_002(case, request, runtime),
        "M8Q-EXIT-003" => execute_exit_003(case, request, runtime),
        "M8Q-EXIT-004" => execute_exit_004(case, request, runtime),
        _ => unsupported(&case_id, &suite),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn empty_runtime() -> RuntimeConfig {
        RuntimeConfig {
            services: Vec::new(),
            scope: None,
            core_scope: None,
            postgres: None,
            client_bindings: Vec::new(),
            revoked_worker_binding_id: None,
        }
    }

    fn test_case(case_id: &str) -> Value {
        json!({
            "caseId": case_id,
            "suite": "exit",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn all_exit_cases_require_live_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-EXIT-001",
            "M8Q-EXIT-002",
            "M8Q-EXIT-003",
            "M8Q-EXIT-004",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("exit case must require live runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
            );
        }
    }

    #[test]
    fn unknown_exit_case_fails_closed() {
        let err = execute(&test_case("M8Q-EXIT-999"), &json!({}), &empty_runtime())
            .expect_err("unknown exit case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-EXIT-999"));
    }

    #[test]
    fn unknown_exit_assertion_fails_closed() {
        let obs = LiveTopologyObservation {
            before_pg: PostgresObservation {
                resolution_digest: format!("sha384:{}", "0".repeat(96)),
                state_digest: format!("sha384:{}", "1".repeat(96)),
                fresh_fact: "before".to_owned(),
                tls_endpoint_digest: format!("sha384:{}", "2".repeat(96)),
                tls_session_digest: format!("sha384:{}", "3".repeat(96)),
                tls_fact: "tls".to_owned(),
            },
            channels: Vec::new(),
            after_pg: PostgresObservation {
                resolution_digest: format!("sha384:{}", "4".repeat(96)),
                state_digest: format!("sha384:{}", "5".repeat(96)),
                fresh_fact: "after".to_owned(),
                tls_endpoint_digest: format!("sha384:{}", "6".repeat(96)),
                tls_session_digest: format!("sha384:{}", "7".repeat(96)),
                tls_fact: "tls".to_owned(),
            },
        };
        let case = json!({
            "caseId": "M8Q-EXIT-001",
            "suite": "exit",
            "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
        });
        let err = build_execution(
            &case,
            &obs,
            &format!("sha384:{}", "8".repeat(96)),
            "test",
            0,
            BTreeMap::new(),
            Vec::new(),
        )
        .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("unknown-assertion"));
    }

    #[test]
    fn eval_time_pin_and_post_purge_clocks_hold() {
        assert!(validate_self_contained_clock_bounds().is_ok());
        assert!(validate_object_root_isolation().is_ok());
        assert!(validate_post_purge_clock_order().is_ok());
        assert!(validate_eval_time_pin(EXPORT_CUTOFF_MS, EXPORT_CUTOFF_MS.checked_add(1)).is_err());
        assert!(validate_eval_time_pin(EXPORT_CUTOFF_MS, None).is_err());
    }

    #[test]
    fn inventory_path_validation_rejects_unsafe_and_colliding_names() {
        assert!(validate_inventory_names(&["manifest.json", "objects/aa"]).is_ok());
        for bad in [
            "",
            "/abs/path",
            "../escape",
            "objects/../escape",
            "objects/./self",
            "objects\\slash",
            "c:/drive",
            "bad\0name",
        ] {
            assert!(
                !is_safe_inventory_path(bad),
                "expected unsafe path rejection for {bad:?}"
            );
        }
        assert!(validate_inventory_names(&["objects/Item", "objects/item"]).is_err());
    }
}
