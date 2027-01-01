"""Dynamic browser simulator engine schema-parity audit for site/site-try-engine.js."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from site_audit_try_envelope import _validate_cli_v1_envelope

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

_SIMULATOR_PROBE_JS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const [enginePath, fixturesPath] = process.argv.slice(1);
const code = fs.readFileSync(enginePath, 'utf8');
const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
const ctx = vm.createContext({});
vm.runInContext(code, ctx, { filename: enginePath });
const engine = ctx.createTrySimulatorEngine(fixtures);
const out = { envelopes: {} };
const env = out.envelopes;
env.diff_dirty = engine.executeCommand('ord diff --json').json;
env.diff_stat = engine.executeCommand('ord diff --stat --json').json;
env.log_ops = engine.executeCommand('ord log --ops --json').json;
env.log_revisions = engine.executeCommand('ord log --json').json;
env.restore_dry_run = engine.executeCommand('ord restore --dry-run --json').json;
env.restore_apply = engine.executeCommand('ord restore --json').json;
env.diff_clean = engine.executeCommand('ord diff --json').json;
env.undo_needs_yes = engine.executeCommand('ord undo --run 8f2a --json').json;
env.undo_preview_text = engine.executeCommand('ord undo --run 8f2a').json;
env.undo_apply = engine.executeCommand('ord undo --run 8f2a --yes --json').json;
env.undo_noop = engine.executeCommand('ord undo --run 8f2a --yes --json').json;
engine.executeCommand('ord init --no-git');
env.status_standalone = engine.executeCommand('ord status --json').json;
env.err_undo_missing = engine.executeCommand('ord undo --run deadbeef --json').json;
env.err_proof_missing = engine.executeCommand('ord proof verify missing.ocp --json').json;
env.err_proof_usage = engine.executeCommand('ord proof bogus --json').json;
env.err_parse_usage = engine.executeCommand('git status').json;
env.err_unsupported = engine.executeCommand('ord bisect --json').json;
out.parse_eval_time = engine.parseCommand(
  'ord proof verify change.ocp --trust-anchors signers --evaluation-time 1768478400000 --json'
);
process.stdout.write(JSON.stringify(out));
"""


def _check_diff_payloads(results: dict[str, Any], errors: list[str]) -> None:
    for diff_key, expect_patch in (("diff_dirty", True), ("diff_stat", False), ("diff_clean", False)):
        payload = results.get(diff_key)
        label = f"site/site-try-engine.js[{diff_key}]"
        if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("data"), dict):
            errors.append(f"{label}: expected ok:true diff object payload")
            continue
        data = payload["data"]
        if "revision" in data:
            errors.append(f"{label}: forbidden drifted key 'revision' in diff payload")
        for req_str in ("from", "to", "to_tree"):
            if not isinstance(data.get(req_str), str) or not data[req_str]:
                errors.append(f"{label}: diff payload missing non-empty string {req_str!r}")
        files = data.get("files")
        if not isinstance(files, list):
            errors.append(f"{label}: diff payload 'files' must be a list")
        else:
            for idx, entry in enumerate(files):
                if not isinstance(entry, dict):
                    errors.append(f"{label}: files[{idx}] must be an object")
                    continue
                for fkey in ("path", "change", "before_kind", "after_kind", "binary", "insertions", "deletions"):
                    if fkey not in entry:
                        errors.append(f"{label}: files[{idx}] missing canonical key {fkey!r}")
                if expect_patch:
                    if not isinstance(entry.get("patch"), str) or not entry["patch"]:
                        errors.append(f"{label}: files[{idx}] missing non-empty string 'patch'")
                elif "patch" in entry:
                    errors.append(f"{label}: files[{idx}] must omit 'patch' when --stat/--name-only/--name-status is set")
        summary = data.get("summary")
        if not isinstance(summary, dict) or any(not isinstance(summary.get(k), int) for k in ("files", "insertions", "deletions")):
            errors.append(f"{label}: diff payload 'summary' must include integer files, insertions, deletions")


def _check_log_payloads(results: dict[str, Any], errors: list[str]) -> None:
    log_ops = results.get("log_ops")
    label = "site/site-try-engine.js[log_ops]"
    if not isinstance(log_ops, dict) or log_ops.get("ok") is not True or not isinstance(log_ops.get("data"), dict):
        errors.append(f"{label}: expected ok:true log --ops payload")
    else:
        data = log_ops["data"]
        if data.get("schema") != "pqvcs/log/v1":
            errors.append(f"{label}: expected schema='pqvcs/log/v1', got {data.get('schema')!r}")
        if data.get("mode") != "operations":
            errors.append(f"{label}: expected mode='operations', got {data.get('mode')!r}")
        if "revisions" in data:
            errors.append(f"{label}: log --ops must not emit 'revisions'")
        ops = data.get("operations")
        if not isinstance(ops, list) or not ops:
            errors.append(f"{label}: log --ops must emit a non-empty 'operations' array")
        else:
            for req_key in ("op_id", "position", "time", "timestamp", "op_type", "signer", "signer_key_id", "output_view", "created", "undone"):
                if req_key not in ops[0]:
                    errors.append(f"{label}: operations[0] missing canonical key {req_key!r}")

    log_revs = results.get("log_revisions")
    label = "site/site-try-engine.js[log_revisions]"
    if not isinstance(log_revs, dict) or log_revs.get("ok") is not True or not isinstance(log_revs.get("data"), dict):
        errors.append(f"{label}: expected ok:true log revisions payload")
        return
    data = log_revs["data"]
    revs = data.get("revisions")
    if data.get("schema") != "pqvcs/log/v1" or data.get("mode") != "revisions" or not isinstance(revs, list) or not revs:
        errors.append(f"{label}: expected pqvcs/log/v1 revisions list")
        return
    req_rev_keys = (
        "change_id", "revision", "parents", "effective_parents", "time", "timestamp",
        "signer", "signer_key_id", "agent_run", "trust", "tag", "description",
        "working_copy", "has_conflict", "branches", "remotes", "tags", "files", "stat",
    )
    for idx, rev in enumerate(revs):
        if not isinstance(rev, dict):
            errors.append(f"{label}: revisions[{idx}] must be an object")
            continue
        for req_key in req_rev_keys:
            if req_key not in rev:
                errors.append(f"{label}: revisions[{idx}] missing canonical key {req_key!r}")
        trust = rev.get("trust")
        if not isinstance(trust, dict) or not isinstance(trust.get("status"), str) or "revocation_reason" not in trust:
            errors.append(f"{label}: revisions[{idx}] invalid 'trust' object")
    oldest = revs[-1]
    if isinstance(oldest, dict) and (oldest.get("parents") != [] or oldest.get("effective_parents") != []):
        errors.append(f"{label}: oldest revision must emit empty parents and effective_parents arrays")


def _check_restore_and_undo_payloads(results: dict[str, Any], errors: list[str]) -> None:
    for restore_key, expect_dry in (("restore_dry_run", True), ("restore_apply", False)):
        payload = results.get(restore_key)
        label = f"site/site-try-engine.js[{restore_key}]"
        if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("data"), dict):
            errors.append(f"{label}: expected ok:true restore payload")
            continue
        data = payload["data"]
        if data.get("schema") != "pqvcs/restore/v1":
            errors.append(f"{label}: expected schema='pqvcs/restore/v1', got {data.get('schema')!r}")
        if data.get("dry_run") is not expect_dry:
            errors.append(f"{label}: expected dry_run={expect_dry!r}, got {data.get('dry_run')!r}")
        if "restored_paths" in data:
            errors.append(f"{label}: forbidden drifted key 'restored_paths' in restore payload")
        if not isinstance(data.get("from"), str) or not data["from"]:
            errors.append(f"{label}: restore payload missing string 'from'")
        if not isinstance(data.get("paths"), list):
            errors.append(f"{label}: restore payload missing list 'paths'")
        if expect_dry:
            if not isinstance(data.get("working_copy_changes"), list):
                errors.append(f"{label}: dry-run restore missing 'working_copy_changes' list")
            wc_sum = data.get("working_copy_summary")
            if not isinstance(wc_sum, dict) or any(not isinstance(wc_sum.get(k), int) for k in ("total", "revert", "remove", "restore")):
                errors.append(f"{label}: dry-run restore missing integer 'working_copy_summary' counts")
        else:
            for req_str in ("op_id", "working_copy"):
                if not isinstance(data.get(req_str), str) or not data[req_str]:
                    errors.append(f"{label}: restore payload missing string {req_str!r}")
            co = data.get("checkout")
            if not isinstance(co, dict) or any(not isinstance(co.get(k), int) for k in ("written", "removed", "rescued", "unmaterialized", "pending")):
                errors.append(f"{label}: restore payload missing integer 'checkout' counts")

    needs_yes = results.get("undo_needs_yes")
    label = "site/site-try-engine.js[undo_needs_yes]"
    if not isinstance(needs_yes, dict) or needs_yes.get("ok") is not False:
        errors.append(f"{label}: expected ok:false confirmation_required error when --json omits --yes")
    else:
        err = needs_yes.get("error") if isinstance(needs_yes.get("error"), dict) else {}
        if err.get("kind") != "confirmation_required":
            errors.append(f"{label}: expected error.kind='confirmation_required', got {err.get('kind')!r}")
        if err.get("message") != "refusing to apply without confirmation: pass --yes":
            errors.append(f"{label}: unexpected confirmation_required message {err.get('message')!r}")

    preview = results.get("undo_preview_text")
    if not isinstance(preview, dict) or preview.get("ok") is not True or not isinstance(preview.get("data"), dict) or preview["data"].get("dry_run") is not True:
        errors.append("site/site-try-engine.js[undo_preview_text]: non-JSON undo without --yes must preserve dry-run preview")

    undo_apply = results.get("undo_apply")
    label = "site/site-try-engine.js[undo_apply]"
    if not isinstance(undo_apply, dict) or undo_apply.get("ok") is not True or not isinstance(undo_apply.get("data"), dict):
        errors.append(f"{label}: expected ok:true applied undo payload")
    else:
        data = undo_apply["data"]
        if data.get("dry_run") is not False or data.get("noop") is not False:
            errors.append(f"{label}: applied undo must set dry_run=false and noop=false")
        for req_str in ("op_id", "working_copy"):
            if not isinstance(data.get(req_str), str) or not data[req_str]:
                errors.append(f"{label}: applied undo missing non-empty string {req_str!r}")
        co = data.get("checkout")
        if not isinstance(co, dict) or any(not isinstance(co.get(k), int) for k in ("written", "removed", "rescued", "unmaterialized", "pending")):
            errors.append(f"{label}: applied undo missing integer 'checkout' counts")

    undo_noop = results.get("undo_noop")
    label = "site/site-try-engine.js[undo_noop]"
    if not isinstance(undo_noop, dict) or undo_noop.get("ok") is not True or not isinstance(undo_noop.get("data"), dict):
        errors.append(f"{label}: expected ok:true noop undo payload")
    else:
        data = undo_noop["data"]
        if data.get("noop") is not True or data.get("plans") != [] or data.get("op_id") is not None:
            errors.append(f"{label}: noop undo must emit noop=true, plans=[], op_id=null")
        if "working_copy" in data or "checkout" in data:
            errors.append(f"{label}: noop undo must omit 'working_copy' and 'checkout'")


def audit_try_simulator_engine(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Execute site/site-try-engine.js dynamically and verify Rust CLI JSON schema parity."""
    del repo_root
    engine_path = site_dir / "site-try-engine.js"
    fixtures_path = site_dir / "try-fixtures.generated.json"
    if not engine_path.is_file():
        return ["missing site/site-try-engine.js"]
    if not fixtures_path.is_file():
        return ["missing site/try-fixtures.generated.json"]

    proc = subprocess.run(
        ["node", "-e", _SIMULATOR_PROBE_JS, str(engine_path), str(fixtures_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return [f"site/site-try-engine.js: dynamic simulator probe failed (exit {proc.returncode}): {detail}"]

    try:
        probe = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"site/site-try-engine.js: invalid probe JSON output ({exc})"]
    if not isinstance(probe, dict) or not isinstance(probe.get("envelopes"), dict):
        return ["site/site-try-engine.js: probe output must contain an 'envelopes' object"]

    results = probe["envelopes"]
    errors: list[str] = []
    for name, payload in results.items():
        errors.extend(_validate_cli_v1_envelope(payload, f"site/site-try-engine.js[{name}]"))

    _check_diff_payloads(results, errors)
    _check_log_payloads(results, errors)
    _check_restore_and_undo_payloads(results, errors)

    standalone = results.get("status_standalone")
    label = "site/site-try-engine.js[status_standalone]"
    if not isinstance(standalone, dict) or standalone.get("ok") is not True or not isinstance(standalone.get("data"), dict):
        errors.append(f"{label}: expected ok:true standalone status payload")
    elif "git" not in standalone["data"] or standalone["data"]["git"] is not None:
        errors.append(f"{label}: standalone status must emit git: null, got {standalone['data'].get('git')!r}")

    parsed_eval = probe.get("parse_eval_time")
    label = "site/site-try-engine.js[parse_eval_time]"
    if not isinstance(parsed_eval, dict):
        errors.append(f"{label}: missing parseCommand output for --evaluation-time")
    else:
        flags = parsed_eval.get("flags") if isinstance(parsed_eval.get("flags"), dict) else {}
        positionals = parsed_eval.get("positionals")
        if flags.get("evaluation-time") != "1768478400000":
            errors.append(f"{label}: --evaluation-time must bind '1768478400000', got {flags.get('evaluation-time')!r}")
        if positionals != ["change.ocp"]:
            errors.append(f"{label}: --evaluation-time value leaked into positionals: {positionals!r}")

    for err_key in ("err_undo_missing", "err_proof_missing", "err_proof_usage", "err_parse_usage", "err_unsupported"):
        payload = results.get(err_key)
        label = f"site/site-try-engine.js[{err_key}]"
        if not isinstance(payload, dict) or payload.get("ok") is not False:
            errors.append(f"{label}: expected ok:false error envelope")

    return errors
