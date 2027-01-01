"""CLI JSON envelope validation and orphaned-fixture audit helpers for site/."""

from __future__ import annotations

import importlib.util
import shlex
import sys
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

_CLI_CONTRACT_JSON_CACHE: dict[Path, Any] = {}
_KNOWN_ORPHANED_FIXTURES_ROLLOUT = frozenset({"cli-fixtures.json"})


def load_cli_contract_json(repo_root: Path = REPO_ROOT) -> Any:
    """Load scripts/cli_contract_json.py for Rust-derived CLI JSON contract checks."""
    resolved = repo_root.resolve()
    cached = _CLI_CONTRACT_JSON_CACHE.get(resolved)
    if cached is not None:
        return cached
    if resolved == REPO_ROOT.resolve():
        try:
            from scripts import cli_contract_json

            _CLI_CONTRACT_JSON_CACHE[resolved] = cli_contract_json
            return cli_contract_json
        except ModuleNotFoundError:
            pass
    module_path = resolved / "scripts" / "cli_contract_json.py"
    if not module_path.is_file():
        module_path = REPO_ROOT / "scripts" / "cli_contract_json.py"
    spec = importlib.util.spec_from_file_location("_ord_cli_contract_json", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load cli_contract_json from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    scripts_dir_str = str(module_path.parent)
    added_path = scripts_dir_str not in sys.path
    if added_path:
        sys.path.insert(0, scripts_dir_str)
    try:
        spec.loader.exec_module(module)
    finally:
        if added_path and scripts_dir_str in sys.path:
            sys.path.remove(scripts_dir_str)
    _CLI_CONTRACT_JSON_CACHE[resolved] = module
    return module


def parse_ord_example_cmd_and_flags(example: str) -> tuple[tuple[str, ...], set[str]]:
    """Parse an `ord ...` command example into (command_path, flag_set)."""
    try:
        tokens = shlex.split(example)
    except ValueError:
        tokens = example.split()
    if tokens and tokens[0] == "ord":
        tokens = tokens[1:]
    cmd_parts: list[str] = []
    flags: set[str] = set()
    seen_flag_after_cmd = False
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            break
        if tok.startswith("-"):
            flags.add(tok.split("=", 1)[0])
            if cmd_parts:
                seen_flag_after_cmd = True
        elif not seen_flag_after_cmd and (
            not cmd_parts
            or (
                len(cmd_parts) == 1
                and cmd_parts[0]
                in (
                    "agent",
                    "proof",
                    "git",
                    "config",
                    "key",
                    "hosted",
                    "pr",
                    "rehearse",
                    "bisect",
                    "workspace",
                    "branch",
                    "stash",
                    "shelve",
                    "tag",
                    "file",
                    "op",
                    "bundle",
                    "sparse",
                )
            )
        ):
            if not any(ch in tok for ch in ("/", ".", ":")):
                cmd_parts.append(tok)
        idx += 1
    return tuple(cmd_parts), flags


def validate_cli_v1_envelope(
    payload: Any,
    label: str,
    *,
    repo_root: Path = REPO_ROOT,
    strict: bool = True,
    check_inner: bool = True,
) -> list[str]:
    """Validate an `ordinality.cli.v1` JSON envelope against Rust command_name.rs & metadata.rs."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{label}: JSON payload must be an object"]

    ccj = load_cli_contract_json(repo_root)
    contract = ccj.load_json_contract(repo_root)

    if "schema_version" in payload:
        errors.append(f"{label}: forbidden legacy key 'schema_version' (use 'schema')")
    if "result" in payload:
        errors.append(f"{label}: forbidden legacy top-level key 'result' (use 'data' or 'error')")

    if payload.get("schema") != contract.envelope_schema:
        errors.append(
            f"{label}: expected schema={contract.envelope_schema!r}, got {payload.get('schema')!r}"
        )

    command = payload.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(f"{label}: 'command' must be a non-empty string")
        command_str = ""
    else:
        command_str = command.strip()
        if not ccj.is_valid_command_tag(command_str, contract):
            errors.append(
                f"{label}: invalid command tag {command_str!r} (not in crates/pqvcs-cli/src/cli/command_name.rs)"
            )

    ok = payload.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"{label}: 'ok' must be a boolean")
        return errors

    expected_keys = {"schema", "command", "ok", "data" if ok else "error"}
    actual_keys = set(payload.keys())
    extra = sorted(actual_keys - expected_keys - {"schema_version", "result"})
    missing = sorted(expected_keys - actual_keys)
    if missing:
        errors.append(f"{label}: missing required envelope key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{label}: unexpected top-level envelope key(s): {', '.join(extra)}")

    is_known_wf_rollout = not strict and label == "docs/prototypes/HowItWorks.html#wf-proof-json"

    if ok:
        if command_str:
            cmd_parts = tuple(command_str.replace(".", " ").split())
            if not ccj.command_supports_json(cmd_parts, set(), contract):
                errors.append(
                    f"{label}: `ord {command_str}` does not support --json (per crates/pqvcs-cli/src/cli/metadata.rs)"
                )
        if "data" in payload and not isinstance(payload["data"], dict):
            errors.append(f"{label}: 'data' must be an object when ok is true")
        elif "data" in payload and command_str and check_inner and not is_known_wf_rollout:
            for _rule, msg in ccj.validate_inner_payload(command_str, True, payload["data"], contract):
                errors.append(f"{label}: {msg}")
    else:
        err_obj = payload.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: 'error' must be an object when ok is false")
        else:
            if not isinstance(err_obj.get("kind"), str) or not err_obj["kind"].strip():
                errors.append(f"{label}: error.kind must be a non-empty string")
            if not isinstance(err_obj.get("message"), str) or not err_obj["message"].strip():
                errors.append(f"{label}: error.message must be a non-empty string")
            if command_str and check_inner:
                for _rule, msg in ccj.validate_inner_payload(command_str, False, err_obj, contract):
                    errors.append(f"{label}: {msg}")

    return errors


def audit_orphaned_fixtures(site_dir: Path, *, strict: bool = False) -> list[str]:
    """Flag *fixture*.json files in site/ that are not consumed by site/build.mjs."""
    errors: list[str] = []
    build_mjs = site_dir / "build.mjs"
    if not build_mjs.is_file():
        return ["missing site/build.mjs"]

    build_sources = [build_mjs] + sorted(site_dir.glob("build_*.mjs"))
    combined_build_text = "\n".join(
        p.read_text(encoding="utf-8", errors="ignore") for p in build_sources if p.is_file()
    )
    is_live_site = site_dir.resolve() == SITE_DIR.resolve()

    for path in sorted(site_dir.iterdir()):
        if not path.is_file() or path.suffix.lower() != ".json":
            continue
        if "fixture" not in path.name.lower():
            continue
        if path.name not in combined_build_text:
            if not strict and is_live_site and path.name in _KNOWN_ORPHANED_FIXTURES_ROLLOUT:
                continue
            errors.append(
                f"site/{path.name}: orphaned fixture file is not consumed by site/build.mjs"
            )
    return errors
