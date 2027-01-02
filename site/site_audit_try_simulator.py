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
env.save_dry_run = engine.executeCommand('ord save --dry-run --json').json;
env.log_ops = engine.executeCommand('ord log --ops --json').json;
env.log_revisions = engine.executeCommand('ord log --json').json;
env.log_count_1 = engine.executeCommand('ord log -n 1 --json').json;
env.err_log_count_missing = engine.executeCommand('ord log -n --json').json;
env.err_log_count_zero = engine.executeCommand('ord log -n 0 --json').json;
env.restore_dry_run = engine.executeCommand('ord restore --dry-run --json').json;
env.restore_apply = engine.executeCommand('ord restore --json').json;
env.diff_clean = engine.executeCommand('ord diff --json').json;
env.save_empty_err = engine.executeCommand('ord save --json').json;
env.save_allow_empty = engine.executeCommand('ord save --allow-empty -m "Empty checkpoint" --json').json;
env.undo_bare_err = engine.executeCommand('ord undo --json').json;
env.undo_needs_yes = engine.executeCommand('ord undo --run 8f2a --json').json;
env.undo_preview_text = engine.executeCommand('ord undo --run 8f2a').json;
env.undo_apply = engine.executeCommand('ord undo --run 8f2a -y --json').json;
env.log_ops_after_undo = engine.executeCommand('ord log --ops --json').json;
env.undo_noop = engine.executeCommand('ord undo --run 8f2a --yes --json').json;
env.proof_create_human = engine.executeCommand('ord proof create --output human.ocp --json').json;
env.proof_create_warranted = engine.executeCommand('ord proof create --warrant allowed.acw --output agent.ocp --json').json;
env.err_proof_show_missing = engine.executeCommand('ord proof show missing.ocp --json').json;
engine.getState().workingCopyChanges.push({
  path: 'charts/Sales.tsx',
  kind: 'modified',
  added: 2,
  removed: 1
});
env.status_modified = engine.executeCommand('ord status --json').json;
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
out.parse_save_short_n = engine.parseCommand('ord save -n --json');
out.parse_log_short_n = engine.parseCommand('ord log -n 2 --json');
out.parse_restore_short_n = engine.parseCommand('ord restore -n --json');
out.parse_undo_short_n = engine.parseCommand('ord undo --run 8f2a -n --json');
out.parse_undo_short_y = engine.parseCommand('ord undo --run 8f2a -y --json');
out.parse_log_limit = engine.parseCommand('ord log --limit 1 --json');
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

    log_count_1 = results.get("log_count_1")
    label = "site/site-try-engine.js[log_count_1]"
    if not isinstance(log_count_1, dict) or log_count_1.get("ok") is not True or not isinstance(log_count_1.get("data"), dict):
        errors.append(f"{label}: expected ok:true log -n 1 payload")
    else:
        revs_1 = log_count_1["data"].get("revisions")
        if not isinstance(revs_1, list) or len(revs_1) != 1:
            errors.append(f"{label}: ord log -n 1 must return exactly 1 revision, got {revs_1!r}")

    for bad_key in ("err_log_count_missing", "err_log_count_zero"):
        bad_payload = results.get(bad_key)
        label = f"site/site-try-engine.js[{bad_key}]"
        err = bad_payload.get("error") if isinstance(bad_payload, dict) and isinstance(bad_payload.get("error"), dict) else {}
        if not isinstance(bad_payload, dict) or bad_payload.get("ok") is not False or err.get("kind") != "invalid_usage":
            errors.append(f"{label}: expected ok:false invalid_usage error for invalid -n count")

    log_after_undo = results.get("log_ops_after_undo")
    label = "site/site-try-engine.js[log_ops_after_undo]"
    if not isinstance(log_after_undo, dict) or log_after_undo.get("ok") is not True or not isinstance(log_after_undo.get("data"), dict):
        errors.append(f"{label}: expected ok:true log --ops payload after undo")
    else:
        ops = log_after_undo["data"].get("operations")
        if not isinstance(ops, list) or not ops or ops[0].get("op_type") != "undo run":
            got = ops[0].get("op_type") if isinstance(ops, list) and ops and isinstance(ops[0], dict) else None
            errors.append(f"{label}: undo operation must emit op_type='undo run', got {got!r}")


def _check_save_payloads(results: dict[str, Any], errors: list[str]) -> None:
    dry = results.get("save_dry_run")
    label = "site/site-try-engine.js[save_dry_run]"
    if not isinstance(dry, dict) or dry.get("ok") is not True or not isinstance(dry.get("data"), dict):
        errors.append(f"{label}: expected ok:true save --dry-run payload")
    else:
        data = dry["data"]
        if data.get("schema") != "pqvcs/save/v1":
            errors.append(f"{label}: expected schema='pqvcs/save/v1', got {data.get('schema')!r}")
        if data.get("dry_run") is not True:
            errors.append(f"{label}: expected dry_run=true")
        if data.get("op_id") is not None:
            errors.append(f"{label}: dry-run save must emit op_id=null, got {data.get('op_id')!r}")
        if data.get("action") != "save":
            errors.append(f"{label}: dry-run save must emit action='save', got {data.get('action')!r}")
        if data.get("target_branch") != "main":
            errors.append(f"{label}: dry-run save must emit target_branch='main', got {data.get('target_branch')!r}")
        for req_key in ("change_id", "description", "summary", "added", "modified", "deleted", "warnings", "replayed_descendants", "moved_branches", "conflicts"):
            if req_key not in data:
                errors.append(f"{label}: dry-run save missing canonical key {req_key!r}")
        for forbidden_key in ("revision", "working_copy", "proof_path"):
            if forbidden_key in data:
                errors.append(f"{label}: dry-run save must omit {forbidden_key!r}")

    empty_err = results.get("save_empty_err")
    label = "site/site-try-engine.js[save_empty_err]"
    err = empty_err.get("error") if isinstance(empty_err, dict) and isinstance(empty_err.get("error"), dict) else {}
    if not isinstance(empty_err, dict) or empty_err.get("ok") is not False or err.get("kind") != "nothing_to_save":
        errors.append(f"{label}: empty ord save without --allow-empty must return error.kind='nothing_to_save'")

    allow_empty = results.get("save_allow_empty")
    label = "site/site-try-engine.js[save_allow_empty]"
    if not isinstance(allow_empty, dict) or allow_empty.get("ok") is not True or not isinstance(allow_empty.get("data"), dict):
        errors.append(f"{label}: ord save --allow-empty must succeed")
    elif allow_empty["data"].get("summary") != {"added": 0, "modified": 0, "deleted": 0}:
        errors.append(f"{label}: unexpected summary for --allow-empty save: {allow_empty['data'].get('summary')!r}")


def _check_proof_and_status_payloads(results: dict[str, Any], errors: list[str]) -> None:
    human = results.get("proof_create_human")
    label = "site/site-try-engine.js[proof_create_human]"
    if not isinstance(human, dict) or human.get("ok") is not True or not isinstance(human.get("data"), dict):
        errors.append(f"{label}: expected ok:true human proof create payload")
    else:
        data = human["data"]
        if data.get("warrant_id") is not None or data.get("warrant_path") is not None:
            errors.append(f"{label}: human proof create without --warrant must set warrant_id=null and warrant_path=null")
        warrant_ev = data.get("evidence", {}).get("warrant") if isinstance(data.get("evidence"), dict) else None
        expected_warrant = {"status": "verified", "present": False, "absence": "explicit_human_device"}
        if warrant_ev != expected_warrant:
            errors.append(f"{label}: human proof create evidence.warrant must be {expected_warrant!r}, got {warrant_ev!r}")

    warranted = results.get("proof_create_warranted")
    label = "site/site-try-engine.js[proof_create_warranted]"
    if not isinstance(warranted, dict) or warranted.get("ok") is not True or not isinstance(warranted.get("data"), dict):
        errors.append(f"{label}: expected ok:true warranted proof create payload")
    else:
        data = warranted["data"]
        if not isinstance(data.get("warrant_id"), str) or not data["warrant_id"]:
            errors.append(f"{label}: warranted proof create must preserve non-empty warrant_id")
        if not isinstance(data.get("warrant_path"), str) or not data["warrant_path"]:
            errors.append(f"{label}: warranted proof create must preserve non-empty warrant_path")

    show_missing = results.get("err_proof_show_missing")
    label = "site/site-try-engine.js[err_proof_show_missing]"
    err = show_missing.get("error") if isinstance(show_missing, dict) and isinstance(show_missing.get("error"), dict) else {}
    if not isinstance(show_missing, dict) or show_missing.get("ok") is not False or err.get("kind") != "io":
        errors.append(f"{label}: missing proof show target must return ok:false with error.kind='io'")

    status_mod = results.get("status_modified")
    label = "site/site-try-engine.js[status_modified]"
    if not isinstance(status_mod, dict) or status_mod.get("ok") is not True or not isinstance(status_mod.get("data"), dict):
        errors.append(f"{label}: expected ok:true modified status payload")
    else:
        changes = status_mod["data"].get("changes")
        mod_entries = [c for c in (changes or []) if isinstance(c, dict) and c.get("kind") == "modified"]
        if not mod_entries or mod_entries[0].get("line_endings") != "none":
            errors.append(f"{label}: modified status entry must include line_endings='none', got {mod_entries!r}")


def _check_flag_parsing(probe: dict[str, Any], errors: list[str]) -> None:
    save_n = probe.get("parse_save_short_n")
    if not isinstance(save_n, dict) or save_n.get("flags", {}).get("dry-run"):
        errors.append("site/site-try-engine.js[parse_save_short_n]: ord save -n must not map to dry-run")
    log_n = probe.get("parse_log_short_n")
    if not isinstance(log_n, dict) or log_n.get("flags", {}).get("count") != "2" or log_n.get("flags", {}).get("dry-run"):
        errors.append(f"site/site-try-engine.js[parse_log_short_n]: ord log -n 2 must bind flags.count='2', got {log_n!r}")
    restore_n = probe.get("parse_restore_short_n")
    if not isinstance(restore_n, dict) or restore_n.get("flags", {}).get("dry-run") is not True:
        errors.append("site/site-try-engine.js[parse_restore_short_n]: ord restore -n must map to dry-run=true")
    undo_n = probe.get("parse_undo_short_n")
    if not isinstance(undo_n, dict) or undo_n.get("flags", {}).get("dry-run") is not True:
        errors.append("site/site-try-engine.js[parse_undo_short_n]: ord undo -n must map to dry-run=true")
    undo_y = probe.get("parse_undo_short_y")
    if not isinstance(undo_y, dict) or undo_y.get("flags", {}).get("yes") is not True:
        errors.append("site/site-try-engine.js[parse_undo_short_y]: ord undo -y must map to flags.yes=true")
    log_limit = probe.get("parse_log_limit")
    if not isinstance(log_limit, dict) or log_limit.get("flags", {}).get("limit") == "1":
        errors.append("site/site-try-engine.js[parse_log_limit]: nonexistent --limit must not consume a value")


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

    bare_undo = results.get("undo_bare_err")
    label = "site/site-try-engine.js[undo_bare_err]"
    bare_err = bare_undo.get("error") if isinstance(bare_undo, dict) and isinstance(bare_undo.get("error"), dict) else {}
    if not isinstance(bare_undo, dict) or bare_undo.get("ok") is not False or bare_err.get("kind") != "unsupported_in_sandbox" or "--run" not in str(bare_err.get("message", "")):
        errors.append(f"{label}: bare ord undo must return unsupported_in_sandbox asking for --run <prefix>")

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
    _check_save_payloads(results, errors)
    _check_log_payloads(results, errors)
    _check_restore_and_undo_payloads(results, errors)
    _check_proof_and_status_payloads(results, errors)
    _check_flag_parsing(probe, errors)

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
