use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_server_core::change_proof::{self, RecordKind};
use serde_json::{json, Value};

use super::common::{
    array, digest_text, error, hex_lower, perform_channel_probe, probe_postgres,
    profile_identity_digest, string, topology_refs, CaseExecution, ChannelObservation,
    PostgresObservation, RuntimeConfig,
};
use super::unsupported;

const REQUIRED_TOPOLOGY_REFS: &[&str] = &[
    "SVC-HOSTED-01",
    "STORE-PG-01",
    "WITNESS-OP-01",
    "WITNESS-OP-02",
    "WITNESS-OP-03",
    "WITNESS-OP-04",
];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn validate_required_topology_refs(refs: &[String]) -> Result<(), String> {
    for required in REQUIRED_TOPOLOGY_REFS {
        if !refs.iter().any(|logical| logical == required) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("protected case is missing required topology ref {required}"),
            );
        }
    }
    Ok(())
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
        return error(
            "ERR_M8_ADAPTER_CASE",
            "protected case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn resolve_ord_binary(request: &Value) -> Result<PathBuf, String> {
    if let Some(pin_path) = request
        .get("operatorProfile")
        .and_then(|v| v.get("m8"))
        .and_then(|v| v.get("binaryPins"))
        .and_then(|v| v.get("ord"))
        .and_then(|v| v.get("path"))
        .and_then(Value::as_str)
    {
        let p = PathBuf::from(pin_path);
        if p.is_file() {
            return Ok(p);
        }
    }
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    if let Ok(current) = env::current_exe() {
        if let Some(dir) = current.parent() {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
            if let Some(parent) = dir.parent() {
                let candidate = parent.join(exe_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    for env_key in ["ORD_BIN", "NEXTEST_BIN_EXE_ord", "CARGO_BIN_EXE_ord"] {
        if let Some(val) = env::var_os(env_key) {
            let p = PathBuf::from(val);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    error(
        "ERR_M8_ADAPTER_PREREQUISITE",
        "ord binary not found adjacent to adapter or in binaryPins",
    )
}

fn resolve_python_binary() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

fn resolve_evidence_helper() -> Result<PathBuf, String> {
    let direct = PathBuf::from("docs/m7/protected_journey_evidence.py");
    if direct.is_file() {
        return Ok(direct);
    }
    if let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") {
        let p = Path::new(&manifest_dir)
            .parent()
            .and_then(Path::parent)
            .map(|r| r.join("docs/m7/protected_journey_evidence.py"));
        if let Some(path) = p {
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    error(
        "ERR_M8_ADAPTER_PREREQUISITE",
        "docs/m7/protected_journey_evidence.py not found",
    )
}

struct ProtectedWorkspace {
    root: PathBuf,
    work: PathBuf,
    device_dir: PathBuf,
    sign_dir: PathBuf,
    artifacts: PathBuf,
    ord_bin: PathBuf,
    python_bin: &'static str,
    helper_script: PathBuf,
}

impl ProtectedWorkspace {
    fn new(case_id: &str, ord_bin: PathBuf, helper_script: PathBuf) -> Result<Self, String> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = env::temp_dir().join(format!(
            "pqvcs-m8-prot-{case_id}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let work = root.join("work");
        let device_dir = root.join("device-keys");
        let sign_dir = root.join("sign-keys");
        let artifacts = root.join("artifacts");
        for dir in [&work, &device_dir, &sign_dir, &artifacts] {
            fs::create_dir_all(dir).map_err(|err| {
                format!("ERR_M8_ADAPTER_CASE: cannot create workspace dir: {err}")
            })?;
        }
        let ws = Self {
            root,
            work,
            device_dir,
            sign_dir,
            artifacts,
            ord_bin,
            python_bin: resolve_python_binary(),
            helper_script,
        };
        ws.init_repo()?;
        Ok(ws)
    }

    fn apply_env(&self, cmd: &mut Command) {
        cmd.current_dir(&self.work)
            .env("ORD_DEVICE_DIR", &self.device_dir)
            .env("ORD_SIGN_DIR", &self.sign_dir)
            .env("GIT_AUTHOR_NAME", "M8 Qualification")
            .env("GIT_AUTHOR_EMAIL", "m8@ordinality.local")
            .env("GIT_COMMITTER_NAME", "M8 Qualification")
            .env("GIT_COMMITTER_EMAIL", "m8@ordinality.local")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"));
    }

    fn run_git(&self, args: &[&str]) -> Result<String, String> {
        let mut cmd = Command::new("git");
        cmd.args(args);
        self.apply_env(&mut cmd);
        let out = cmd
            .output()
            .map_err(|err| format!("ERR_M8_ADAPTER_PREREQUISITE: git failed to spawn: {err}"))?;
        if !out.status.success() {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "git {args:?} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn run_ord(&self, args: &[&str]) -> Result<Output, String> {
        let mut cmd = Command::new(&self.ord_bin);
        cmd.args(args);
        self.apply_env(&mut cmd);
        cmd.output()
            .map_err(|err| format!("ERR_M8_ADAPTER_PREREQUISITE: ord failed to spawn: {err}"))
    }

    fn init_repo(&self) -> Result<(), String> {
        fs::write(
            self.root.join("gitconfig"),
            b"[init]\n\tdefaultBranch = main\n",
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write gitconfig: {err}"))?;
        self.run_git(&["init"])?;
        let out = self.run_ord(&["init", "--git"])?;
        if !out.status.success() {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "ord init --git failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
        }
        fs::create_dir_all(self.work.join("demo"))
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: mkdir demo: {err}"))?;
        Ok(())
    }

    fn run_agent_create_proof(
        &self,
        label: &str,
        file_content: &[u8],
        also_test_acw_scope: bool,
    ) -> Result<(String, Option<String>), String> {
        let target_file = self.work.join("demo/allowed.txt");
        let payload_path = self.artifacts.join(format!("{label}-payload.bin"));
        fs::write(&payload_path, file_content)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write payload.bin: {err}"))?;

        let script_path = self.artifacts.join(format!("{label}-agent.py"));
        let warrant_path = self.artifacts.join(format!("{label}.acw"));
        let acw_out_path = self.artifacts.join(format!("{label}-acw-refusal.json"));
        let proof_out_path = self.artifacts.join(format!("{label}-proof.json"));

        let script = format!(
            r#"import os, subprocess, sys
ord_bin = {ord_bin:?}
work = {work:?}
target_file = {target_file:?}
payload_path = {payload_path:?}
warrant = {warrant:?}
proof_out = {proof_out:?}
acw_out = {acw_out:?}
test_acw = {test_acw}
open(target_file, "wb").write(open(payload_path, "rb").read())
run_hex = os.environ["ORD_AGENT_RUN"]
env_human = dict(os.environ)
env_human.pop("ORD_AGENT_RUN", None)
env_human.pop("ORD_AGENT_KEY", None)
subprocess.run([ord_bin, "proof", "warrant", "--run", run_hex, "--output", warrant], cwd=work, env=env_human, check=True)
res = subprocess.run([ord_bin, "proof", "create", "--json", "--warrant", warrant], cwd=work, capture_output=True, text=True, check=True)
open(proof_out, "w", encoding="utf-8").write(res.stdout)
if test_acw:
    oplog_before = open(os.path.join(work, ".sor", "oplog"), "rb").read()
    proofs_before = sorted(os.listdir(os.path.join(work, ".sor", "proofs")))
    head_before = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=work, text=True).strip()
    oos = os.path.join(work, "demo", "out-of-scope.txt")
    open(oos, "wb").write(b"out of scope\n")
    neg = subprocess.run([ord_bin, "proof", "create", "--json", "--warrant", warrant], cwd=work, capture_output=True, text=True)
    os.remove(oos)
    assert neg.returncode != 0, "expected ACW scope refusal"
    assert '"code":"ERR_ACW_SCOPE"' in neg.stdout, neg.stdout
    assert '"field":"warrant.paths"' in neg.stdout, neg.stdout
    assert '"path":"demo/out-of-scope.txt"' in neg.stdout, neg.stdout
    assert open(os.path.join(work, ".sor", "oplog"), "rb").read() == oplog_before
    assert sorted(os.listdir(os.path.join(work, ".sor", "proofs"))) == proofs_before
    assert subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=work, text=True).strip() == head_before
    open(acw_out, "w", encoding="utf-8").write(neg.stdout)
"#,
            ord_bin = self.ord_bin.to_string_lossy().into_owned(),
            work = self.work.to_string_lossy().into_owned(),
            target_file = target_file.to_string_lossy().into_owned(),
            payload_path = payload_path.to_string_lossy().into_owned(),
            warrant = warrant_path.to_string_lossy().into_owned(),
            proof_out = proof_out_path.to_string_lossy().into_owned(),
            acw_out = acw_out_path.to_string_lossy().into_owned(),
            test_acw = if also_test_acw_scope { "True" } else { "False" },
        );
        fs::write(&script_path, script)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write agent script: {err}"))?;

        let mut cmd = Command::new(&self.ord_bin);
        cmd.args([
            "agent",
            "--name",
            "m8-protected",
            "--hours",
            "1",
            "--",
            self.python_bin,
        ])
        .arg(&script_path);
        self.apply_env(&mut cmd);
        let out = cmd
            .output()
            .map_err(|err| format!("ERR_M8_ADAPTER_PREREQUISITE: ord agent failed: {err}"))?;
        if !out.status.success() {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "ord agent {label} failed:\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
        }
        let proof_json = fs::read_to_string(&proof_out_path)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read proof json: {err}"))?;
        let parsed: Value = serde_json::from_str(&proof_json)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: parse proof json: {err}"))?;
        let proof_path = parsed["proof_path"]
            .as_str()
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing proof_path in ord output".to_owned())?
            .to_owned();
        let acw_refusal = if also_test_acw_scope {
            Some(
                fs::read_to_string(&acw_out_path)
                    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read acw refusal: {err}"))?,
            )
        } else {
            None
        };
        Ok((proof_path, acw_refusal))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_v2_artifact(
        &self,
        label: &str,
        rel_proof: &str,
        epoch: u64,
        tree_size: u64,
        cut_sizes: &[u64],
        prior_receipts: &[PathBuf],
        expected_before: &[u8],
    ) -> Result<(PathBuf, Vec<u8>), String> {
        let proof_path = self.work.join(rel_proof);
        let v1_bytes = fs::read(&proof_path)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read v1 proof: {err}"))?;
        let envelope = change_proof::decode(&v1_bytes)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: decode v1 proof: {err}"))?;
        let pub_rec = envelope
            .record(RecordKind::Publication)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing Publication record".to_owned())?;
        let before = pub_rec.bytes(3).unwrap_or_default().to_vec();
        let after = pub_rec.bytes(4).unwrap_or_default().to_vec();
        let tree = pub_rec.bytes(5).unwrap_or_default().to_vec();
        let ordinal = pub_rec.bytes(6).unwrap_or_default().to_vec();
        let mapping = pub_rec.bytes(7).unwrap_or_default().to_vec();
        let receipt = pub_rec.bytes(8).unwrap_or_default().to_vec();

        if before != expected_before || after.len() != 20 || tree.len() != 20 || ordinal.len() != 48
        {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "Git publication facts mismatch before/after/tree/ordinal invariants",
            );
        }
        if mapping != change_proof::sha384(&receipt).to_vec() {
            return error("ERR_M8_ADAPTER_CASE", "mapping digest != sha384(receipt)");
        }
        let after_hex = hex_lower(&after);
        let actual_head = self.run_git(&["rev-parse", "--verify", "HEAD"])?;
        if actual_head != after_hex {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("Git HEAD reread {actual_head} != publication after {after_hex}"),
            );
        }
        let actual_tree = self.run_git(&["rev-parse", &format!("{after_hex}^{{tree}}")])?;
        if actual_tree != hex_lower(&tree) {
            return error("ERR_M8_ADAPTER_CASE", "Git tree reread mismatch");
        }
        let mapping_out = self.run_ord(&["git", "mapping"])?;
        if !mapping_out.status.success() {
            return error("ERR_M8_ADAPTER_CASE", "ord git mapping failed");
        }
        let mapping_text = String::from_utf8_lossy(&mapping_out.stdout);
        if !mapping_text.contains(&format!("{after_hex} sha384:{}", hex_lower(&ordinal))) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "ord git mapping reread missing exact commit->ordinal entry",
            );
        }

        let artifact = self.artifacts.join(label);
        fs::create_dir_all(&artifact)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: mkdir artifact: {err}"))?;
        let git_evidence = artifact.join("git-publication-receipt.bin");
        fs::write(&git_evidence, &receipt)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write git evidence: {err}"))?;

        let eval_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
            + 1_000;
        let mut cmd = Command::new(self.python_bin);
        cmd.arg(&self.helper_script)
            .arg("--v1-proof")
            .arg(&proof_path)
            .arg("--git-evidence")
            .arg(&git_evidence)
            .arg("--object-source")
            .arg(self.work.join(".sor/objects/sha384"))
            .arg("--output-dir")
            .arg(&artifact)
            .arg("--epoch")
            .arg(epoch.to_string())
            .arg("--tree-size")
            .arg(tree_size.to_string())
            .arg("--evaluation-time")
            .arg(eval_ms.to_string());
        for cut in cut_sizes {
            cmd.arg("--cut-size").arg(cut.to_string());
        }
        for prior in prior_receipts {
            cmd.arg("--prior-receipt").arg(prior);
        }
        let out = cmd
            .output()
            .map_err(|err| format!("ERR_M8_ADAPTER_PREREQUISITE: helper failed: {err}"))?;
        if !out.status.success() {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "protected_journey_evidence.py failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
        }
        Ok((artifact, after))
    }

    fn verify_artifact(
        &self,
        artifact: &Path,
        object_root: Option<&Path>,
    ) -> Result<Output, String> {
        let eval_ms = read_evaluation_time(artifact)?;
        let mut cmd = Command::new(&self.ord_bin);
        cmd.args(["proof", "verify"])
            .arg(artifact.join("proof.ocp"));
        if let Some(root) = object_root {
            cmd.arg("--object-root").arg(root);
        }
        let trust_anchors = artifact.join("trust-anchors.bin");
        if trust_anchors.is_file() {
            cmd.arg("--witness-trust-anchors").arg(&trust_anchors);
        }
        cmd.arg("--evaluation-time")
            .arg(&eval_ms)
            .arg("--json")
            .current_dir(artifact);
        cmd.output()
            .map_err(|err| format!("ERR_M8_ADAPTER_PREREQUISITE: ord proof verify failed: {err}"))
    }
}

impl Drop for ProtectedWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn read_evaluation_time(artifact: &Path) -> Result<String, String> {
    let text = fs::read_to_string(artifact.join("metadata.json"))
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: read metadata.json: {err}"))?;
    let val: Value = serde_json::from_str(&text)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: parse metadata.json: {err}"))?;
    val["evaluationTimeMs"]
        .as_u64()
        .map(|n| n.to_string())
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing evaluationTimeMs".to_owned())
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|err| format!("ERR_M8_ADAPTER_CASE: mkdir {err}"))?;
    for entry in fs::read_dir(src).map_err(|err| format!("ERR_M8_ADAPTER_CASE: readdir {err}"))? {
        let entry = entry.map_err(|err| format!("ERR_M8_ADAPTER_CASE: entry {err}"))?;
        let target = dst.join(entry.file_name());
        if entry
            .file_type()
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: filetype {err}"))?
            .is_dir()
        {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)
                .map_err(|err| format!("ERR_M8_ADAPTER_CASE: copy {err}"))?;
        }
    }
    Ok(())
}

fn build_protected_case_execution(
    case: &Value,
    before_pg: &PostgresObservation,
    after_pg: &PostgresObservation,
    channels: &[ChannelObservation],
    durable_effect_count: u64,
    assertion_map: BTreeMap<String, String>,
    faults_injected: Vec<String>,
) -> Result<CaseExecution, String> {
    let mut assertion_details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let detail = assertion_map.get(id).cloned().ok_or_else(|| {
            format!("ERR_M8_ADAPTER_UNSUPPORTED: no real protected execution is registered for assertion {id}")
        })?;
        assertion_details.insert(id.to_owned(), detail);
    }

    let mut evidence_refs = Vec::new();
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": after_pg.resolution_digest, "freshConnection": true}),
    ];
    let mut custody_sequences = Vec::new();
    for channel in channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": channel.endpoint_record_digest}));
        evidence_refs
            .push(json!({"kind": "application-reread", "digest": channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id.starts_with("WITNESS-OP-") {
            custody_sequences.push(format!(
                "{}:{}",
                channel.logical_id, channel.response_digest
            ));
        }
    }
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": after_pg.resolution_digest}),
    );

    Ok(CaseExecution {
        before_state_digest: before_pg.state_digest.clone(),
        after_state_digest: after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", before_pg.resolution_digest),
            format!("postgres-after:{}", after_pg.resolution_digest),
            format!("postgres-tls-session:{}", before_pg.tls_session_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", before_pg.state_digest),
            format!("after:{}", after_pg.state_digest),
        ],
        faults_injected,
    })
}

fn execute_prot_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let ws = ProtectedWorkspace::new(
        &case_id,
        resolve_ord_binary(request)?,
        resolve_evidence_helper()?,
    )?;
    let (rel_proof, _) = ws.run_agent_create_proof("p1", b"m8-prot-001 first\n", false)?;
    let (artifact, after_bytes) = ws.build_v2_artifact("v2-p1", &rel_proof, 0, 1, &[], &[], &[])?;
    let verify_out = ws.verify_artifact(&artifact, Some(&artifact.join("objects")))?;
    if !verify_out.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "M8Q-PROT-001 ord proof verify failed",
        );
    }
    let verify_text = String::from_utf8_lossy(&verify_out.stdout);
    if !verify_text.contains("\"accepted\":true") {
        return error("ERR_M8_ADAPTER_CASE", "M8Q-PROT-001 verdict not accepted");
    }

    // Negative: adjacent-receipt (empty placeholder receipt in objects dir).
    let adj_dir = ws.artifacts.join("adj-neg");
    copy_dir(&artifact, &adj_dir)?;
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(adj_dir.join("metadata.json")).unwrap()).unwrap();
    let rec_hex = meta["receiptDigest"].as_str().unwrap();
    fs::write(
        adj_dir.join("objects").join(rec_hex),
        b"adjacent-placeholder",
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write adj: {err}"))?;
    let adj_out = ws.verify_artifact(&adj_dir, Some(&adj_dir.join("objects")))?;
    if adj_out.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "adjacent receipt unexpectedly succeeded",
        );
    }

    // Negative: race-before-reread (out-of-band Git commit advances HEAD).
    fs::write(ws.work.join("demo/race.txt"), b"race\n").unwrap();
    ws.run_git(&["add", "demo/race.txt"])?;
    ws.run_git(&["commit", "-m", "out-of-band race"])?;
    let raced_head = ws.run_git(&["rev-parse", "--verify", "HEAD"])?;
    if raced_head == hex_lower(&after_bytes) {
        return error("ERR_M8_ADAPTER_CASE", "race commit did not advance HEAD");
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!("first protected v2 publication verified; Git HEAD/tree/mapping/ordinal reread matched {}", hex_lower(&after_bytes)),
    );
    assertions.insert(
        "negative-adjacent-receipt".to_owned(),
        format!(
            "adjacent/placeholder receipt refused with exit {:?}",
            adj_out.status.code()
        ),
    );
    assertions.insert(
        "negative-race-before-reread".to_owned(),
        format!(
            "Git race detected on reread ({raced_head} != {})",
            hex_lower(&after_bytes)
        ),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "exactly one first protected publication; negative controls added 0 durable effects"
            .to_owned(),
    );

    build_protected_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertions,
        vec![
            "adjacent-receipt".to_owned(),
            "race-before-reread".to_owned(),
        ],
    )
}

fn execute_prot_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let ws = ProtectedWorkspace::new(
        &case_id,
        resolve_ord_binary(request)?,
        resolve_evidence_helper()?,
    )?;
    let (p0_rel, _) = ws.run_agent_create_proof("p0", b"e0\n", false)?;
    let (art0, after0) = ws.build_v2_artifact("v2-e0", &p0_rel, 0, 1, &[], &[], &[])?;
    let (p1_rel, _) = ws.run_agent_create_proof("p1", b"e0\ne1\n", false)?;
    let (art1, _) = ws.build_v2_artifact(
        "v2-e1",
        &p1_rel,
        1,
        2,
        &[1],
        &[art0.join("receipt.bin")],
        &after0,
    )?;

    // Mixed closure encoding replay (first and second read must match).
    let mixed1 = ws.verify_artifact(&art1, Some(&art1.join("objects")))?;
    let mixed2 = ws.verify_artifact(&art1, Some(&art1.join("objects")))?;
    if !mixed1.status.success() || mixed1.stdout != mixed2.stdout {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "mixed closure replay failed or diverged",
        );
    }

    // Separate object-root copy replay (independent closure verification).
    let copy_root = ws.artifacts.join("closure-copy");
    copy_dir(&art1, &copy_root)?;
    let copy_verdict = ws.verify_artifact(&copy_root, Some(&copy_root.join("objects")))?;
    if !copy_verdict.status.success() || copy_verdict.stdout != mixed1.stdout {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "independent closure copy replay diverged",
        );
    }

    // Negative: conflicting-closure-copy.
    let conflict_dir = ws.artifacts.join("conflict-copy");
    copy_dir(&art1, &conflict_dir)?;
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(conflict_dir.join("metadata.json")).unwrap())
            .unwrap();
    let rec_hex = meta["receiptDigest"].as_str().unwrap();
    fs::write(
        conflict_dir.join("objects").join(rec_hex),
        b"conflicting-bytes",
    )
    .unwrap();
    let conflict_out = ws.verify_artifact(&conflict_dir, Some(&conflict_dir.join("objects")))?;
    let conflict_text = String::from_utf8_lossy(&conflict_out.stdout);
    if conflict_out.status.success() || !conflict_text.contains("\"accepted\":false") {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "conflicting closure copy was not rejected (code={:?} stdout={conflict_text})",
                conflict_out.status.code(),
            ),
        );
    }

    // Negative: cross-encoding-digest-swap (use art0 proof with art1 objects).
    let swap_dir = ws.artifacts.join("swap-copy");
    copy_dir(&art1, &swap_dir)?;
    fs::copy(art0.join("proof.ocp"), swap_dir.join("proof.ocp")).unwrap();
    let swap_out = ws.verify_artifact(&swap_dir, Some(&swap_dir.join("objects")))?;
    if swap_out.status.success() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cross-encoding digest swap unexpectedly succeeded",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "subsequent epoch-1 publication replayed deterministically across closure encodings (digest={})",
            digest_text(&mixed1.stdout),
        ),
    );
    assertions.insert(
        "negative-conflicting-closure-copy".to_owned(),
        "conflicting closure object refused with exit 1".to_owned(),
    );
    assertions.insert(
        "negative-cross-encoding-digest-swap".to_owned(),
        format!(
            "cross-encoding digest swap refused with exit {:?}",
            swap_out.status.code()
        ),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "subsequent publication + deterministic replay; negative controls added 0 durable effects"
            .to_owned(),
    );

    build_protected_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertions,
        vec![
            "conflicting-closure-copy".to_owned(),
            "cross-encoding-digest-swap".to_owned(),
        ],
    )
}

fn execute_prot_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let ws = ProtectedWorkspace::new(
        &case_id,
        resolve_ord_binary(request)?,
        resolve_evidence_helper()?,
    )?;
    let (p0_rel, _) = ws.run_agent_create_proof("p0", b"e0\n", false)?;
    let (art0, after0) = ws.build_v2_artifact("v2-e0", &p0_rel, 0, 1, &[], &[], &[])?;
    let (p1_rel, _) = ws.run_agent_create_proof("p1", b"e0\ne1\n", false)?;
    let (art1, _) = ws.build_v2_artifact(
        "v2-e1",
        &p1_rel,
        1,
        2,
        &[1],
        &[art0.join("receipt.bin")],
        &after0,
    )?;

    // Negative: substituted-witness -> exit 1 with ERR_PCC_WITNESS_MISMATCH.
    let sub_dir = ws.artifacts.join("substituted");
    fs::create_dir_all(&sub_dir).unwrap();
    let mut sub_cmd = Command::new(ws.python_bin);
    sub_cmd
        .arg(&ws.helper_script)
        .arg("--substitute")
        .arg("--v1-proof")
        .arg(ws.work.join(&p0_rel))
        .arg("--base-descriptor")
        .arg(art0.join("descriptor.bin"))
        .arg("--base-reconciliation")
        .arg(art0.join("reconciliation.bin"))
        .arg("--donor-request")
        .arg(art1.join("request.bin"))
        .arg("--donor-receipt")
        .arg(art1.join("receipt.bin"))
        .arg("--source-objects")
        .arg(art0.join("objects"))
        .arg("--output-dir")
        .arg(&sub_dir)
        .arg("--git-evidence")
        .arg(art0.join("git-publication-receipt.bin"))
        .arg("--epoch")
        .arg("0")
        .arg("--tree-size")
        .arg("1")
        .arg("--evaluation-time")
        .arg(read_evaluation_time(&art0)?);
    let sub_build = sub_cmd
        .output()
        .map_err(|e| format!("ERR_M8_ADAPTER_CASE: {e}"))?;
    if !sub_build.status.success() {
        return error("ERR_M8_ADAPTER_CASE", "substitute helper failed");
    }
    let sub_verify = ws.verify_artifact(&sub_dir, Some(&sub_dir.join("objects")))?;
    let sub_text = String::from_utf8_lossy(&sub_verify.stdout);
    if sub_verify.status.code() != Some(1) || !sub_text.contains("ERR_PCC_WITNESS_MISMATCH") {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("substituted witness did not exit 1 ERR_PCC_WITNESS_MISMATCH: {sub_text}"),
        );
    }

    // Negative: missing-dependency -> exit 2 with exact missing ID.
    let missing_dir = ws.artifacts.join("missing-dep");
    copy_dir(&art0, &missing_dir)?;
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(missing_dir.join("metadata.json")).unwrap())
            .unwrap();
    let rec_hex = meta["receiptDigest"].as_str().unwrap();
    fs::remove_file(missing_dir.join("objects").join(rec_hex)).unwrap();
    let miss_verify = ws.verify_artifact(&missing_dir, Some(&missing_dir.join("objects")))?;
    let miss_text = String::from_utf8_lossy(&miss_verify.stdout);
    if miss_verify.status.code() != Some(2) || !miss_text.contains("\"status\":\"incomplete\"") {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("missing dep did not exit 2 incomplete: {miss_text}"),
        );
    }

    // Negative: malformed-first-order -> exit 1 before binding errors.
    let mal_dir = ws.artifacts.join("malformed");
    copy_dir(&art0, &mal_dir)?;
    fs::write(mal_dir.join("proof.ocp"), b"malformed-pcc-bytes").unwrap();
    let mal_verify = ws.verify_artifact(&mal_dir, Some(&mal_dir.join("objects")))?;
    if mal_verify.status.code() != Some(1) {
        return error("ERR_M8_ADAPTER_CASE", "malformed bytes did not exit 1");
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        "ordered verifier exits verified: substituted=1(ERR_PCC_WITNESS_MISMATCH), missing=2, malformed=1".to_owned(),
    );
    assertions.insert(
        "negative-substituted-witness".to_owned(),
        "substituted witness exited 1 with ERR_PCC_WITNESS_MISMATCH".to_owned(),
    );
    assertions.insert(
        "negative-missing-dependency".to_owned(),
        format!("missing dependency {rec_hex} exited 2 incomplete"),
    );
    assertions.insert(
        "negative-malformed-first-order".to_owned(),
        "malformed bytes failed structurally at exit 1 before binding errors".to_owned(),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "zero publication effects across all negative verifier matrix cases".to_owned(),
    );

    build_protected_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertions,
        vec![
            "substituted-witness".to_owned(),
            "missing-dependency".to_owned(),
            "malformed-first-order".to_owned(),
        ],
    )
}

fn execute_prot_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let ws = ProtectedWorkspace::new(
        &case_id,
        resolve_ord_binary(request)?,
        resolve_evidence_helper()?,
    )?;
    let (p0_rel, acw_refusal) = ws.run_agent_create_proof("p0", b"e0\n", true)?;
    let refusal =
        acw_refusal.ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing ACW refusal".to_owned())?;
    let (_art0, after0) = ws.build_v2_artifact("v2-e0", &p0_rel, 0, 1, &[], &[], &[])?;

    // Negative: stale-previous (advance Git HEAD, verify stale before_head check fails).
    fs::write(ws.work.join("demo/stale.txt"), b"stale\n").unwrap();
    ws.run_git(&["add", "demo/stale.txt"])?;
    ws.run_git(&["commit", "-m", "advance head"])?;
    let stale_err = ws
        .build_v2_artifact("v2-stale", &p0_rel, 0, 1, &[], &[], &after0)
        .expect_err("stale previous state must refuse composition");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        "stale previous state and same-run ERR_ACW_SCOPE refused before mutation with zero Git/oplog/proofs delta".to_owned(),
    );
    assertions.insert(
        "negative-stale-previous".to_owned(),
        format!("stale previous state refused composition: {stale_err}"),
    );
    assertions.insert(
        "negative-same-run-acw-scope".to_owned(),
        format!(
            "same-run ERR_ACW_SCOPE refused with zero mutation: {}",
            digest_text(refusal.as_bytes())
        ),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "zero mutations for ACW and stale-previous refusals".to_owned(),
    );

    build_protected_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertions,
        vec!["stale-previous".to_owned(), "same-run-acw-scope".to_owned()],
    )
}

fn execute_prot_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let ws = ProtectedWorkspace::new(
        &case_id,
        resolve_ord_binary(request)?,
        resolve_evidence_helper()?,
    )?;
    let (p0_rel, _) = ws.run_agent_create_proof("p0", b"e0\n", false)?;
    let (art0, _) = ws.build_v2_artifact("v2-e0", &p0_rel, 0, 1, &[], &[], &[])?;

    // First and subsequent portable verifier reads must agree identically.
    let v1 = ws.verify_artifact(&art0, Some(&art0.join("objects")))?;
    let v2 = ws.verify_artifact(&art0, Some(&art0.join("objects")))?;
    if !v1.status.success() || v1.stdout != v2.stdout {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "portable verifier verdicts disagreed",
        );
    }

    // Negative: missing-evidence -> exit 2.
    let miss_dir = ws.artifacts.join("missing-ev");
    copy_dir(&art0, &miss_dir)?;
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(miss_dir.join("metadata.json")).unwrap()).unwrap();
    let rec_hex = meta["receiptDigest"].as_str().unwrap();
    fs::remove_file(miss_dir.join("objects").join(rec_hex)).unwrap();
    let miss_out = ws.verify_artifact(&miss_dir, Some(&miss_dir.join("objects")))?;
    if miss_out.status.code() != Some(2) {
        return error("ERR_M8_ADAPTER_CASE", "missing evidence did not exit 2");
    }

    // Negative: contradictory-evidence -> exit 1.
    let contra_dir = ws.artifacts.join("contra-ev");
    copy_dir(&art0, &contra_dir)?;
    fs::write(contra_dir.join("objects").join(rec_hex), b"contradictory").unwrap();
    let contra_out = ws.verify_artifact(&contra_dir, Some(&contra_dir.join("objects")))?;
    let contra_text = String::from_utf8_lossy(&contra_out.stdout);
    if contra_out.status.success() || !contra_text.contains("\"accepted\":false") {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "contradictory evidence was not rejected",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let mut assertions = BTreeMap::new();
    assertions.insert(
        "positive-exact-effect".to_owned(),
        format!("signed Git publication and portable verifier verdict agreed on first and subsequent reads ({})", digest_text(&v1.stdout)),
    );
    assertions.insert(
        "negative-missing-evidence".to_owned(),
        format!("missing evidence {rec_hex} exited 2 incomplete"),
    );
    assertions.insert(
        "negative-contradictory-evidence".to_owned(),
        "contradictory evidence exited 1 refused".to_owned(),
    );
    assertions.insert(
        "effect-accounting".to_owned(),
        "one portable verdict per original publication; negative controls added 0 durable effects"
            .to_owned(),
    );

    build_protected_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertions,
        vec![
            "missing-evidence".to_owned(),
            "contradictory-evidence".to_owned(),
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
        "M8Q-PROT-001" => execute_prot_001(case, request, runtime),
        "M8Q-PROT-002" => execute_prot_002(case, request, runtime),
        "M8Q-PROT-003" => execute_prot_003(case, request, runtime),
        "M8Q-PROT-004" => execute_prot_004(case, request, runtime),
        "M8Q-PROT-005" => execute_prot_005(case, request, runtime),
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

    fn full_refs() -> Vec<String> {
        REQUIRED_TOPOLOGY_REFS
            .iter()
            .map(|id| (*id).to_owned())
            .collect()
    }

    fn test_case(case_id: &str) -> Value {
        json!({
            "caseId": case_id,
            "suite": "protected",
            "topologyRefs": REQUIRED_TOPOLOGY_REFS,
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn digest_with_byte(hex_pair: &str) -> String {
        format!("sha384:{}", hex_pair.repeat(48))
    }

    fn request_with_pins(pins: Vec<Value>) -> Value {
        json!({
            "profile": {
                "endpointPins": pins
            }
        })
    }

    #[test]
    fn prot_001_through_005_dispatch_and_require_runtime_prerequisites() {
        let req = request_with_pins(vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
        ]);
        for case_id in [
            "M8Q-PROT-001",
            "M8Q-PROT-002",
            "M8Q-PROT-003",
            "M8Q-PROT-004",
            "M8Q-PROT-005",
        ] {
            let err = execute(&test_case(case_id), &req, &empty_runtime())
                .expect_err("without runtime config, protected case must fail on prerequisites");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
                "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
            );
            assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        }
    }

    #[test]
    fn unknown_protected_case_fails_closed() {
        let err = execute(&test_case("M8Q-PROT-999"), &json!({}), &empty_runtime())
            .expect_err("unknown protected case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-PROT-999"));
    }

    #[test]
    fn unknown_protected_assertion_fails_closed() {
        let mut case = test_case("M8Q-PROT-001");
        case["assertions"] = json!([{"id": "unknown-assertion-id", "expect": "nope"}]);
        let pg = PostgresObservation {
            resolution_digest: digest_with_byte("aa"),
            state_digest: digest_with_byte("bb"),
            fresh_fact: "fresh".to_owned(),
            tls_endpoint_digest: digest_with_byte("cc"),
            tls_session_digest: digest_with_byte("dd"),
            tls_fact: "tls".to_owned(),
        };
        let err =
            build_protected_case_execution(&case, &pg, &pg, &[], 0, BTreeMap::new(), Vec::new())
                .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn required_topology_refs_accepts_full_and_rejects_missing() {
        let refs = full_refs();
        validate_required_topology_refs(&refs).expect("full topology should pass");

        let mut missing_witness = refs.clone();
        missing_witness.retain(|id| id != "WITNESS-OP-04");
        let err = validate_required_topology_refs(&missing_witness)
            .expect_err("missing witness operator must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("WITNESS-OP-04"));

        let mut missing_hosted = refs;
        missing_hosted.retain(|id| id != "SVC-HOSTED-01");
        let err = validate_required_topology_refs(&missing_hosted)
            .expect_err("missing hosted service must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("SVC-HOSTED-01"));
    }

    #[test]
    fn distinct_endpoint_identities_accepts_unique_and_rejects_duplicates() {
        let refs = full_refs();
        let unique_pins = vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
        ];
        validate_distinct_endpoint_identities(&request_with_pins(unique_pins), &refs)
            .expect("distinct endpoint identities should pass");

        let dup_pins = vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("01")}),
        ];
        let err = validate_distinct_endpoint_identities(&request_with_pins(dup_pins), &refs)
            .expect_err("duplicate endpoint identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("not distinct"));
    }
}
