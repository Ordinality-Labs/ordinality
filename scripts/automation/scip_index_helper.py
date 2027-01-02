"""Helpers for Rust root SCIP scoping and pre-publish SCIP path verification.

Pure-stdlib utilities invoked by `.github/workflows/spannercg-scip-index.yml`:
- `prepare-rust-root` / `restore-rust-root`: ephemerally scopes root `Cargo.toml`
  workspace `members` to `default-members` and generates a `rust-analyzer` JSON
  config excluding non-default crates.
- `filter-rust-root`: filters any residual non-default-member documents from
  `rust-root.scip` using lossless Protobuf wire-format rewriting.
- `verify-and-normalize`: inspects all expected `.scip` artifacts, normalizes
  subdirectory-generated document paths (`sidecars/*`, `editors/vscode`,
  `infra/pulumi`, `infra/pulumi/policy`) to repo-root relative paths, and fails
  closed if any document path does not resolve to a tracked repo-root file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

try:
    from scripts.automation.agent_navigation_hygiene_support import (
        is_ignored_by_patterns,
        parse_spannercg_json_excludes,
    )
except ModuleNotFoundError:
    from agent_navigation_hygiene_support import (
        is_ignored_by_patterns,
        parse_spannercg_json_excludes,
    )

SCIP_INPUT_HASH_SCHEMA = "scip-input-hash-v2"
GLOBAL_HASH_INPUTS: tuple[str, ...] = (
    "spannercg.json",
    "scripts/automation/scip_index_helper.py",
)
RUST_HASH_INPUTS: tuple[str, ...] = ("rust-toolchain.toml",)
NPM_TOOLS_LOCKFILE_REL = ".github/npm-tools/package-lock.json"
TARGET_NPM_INDEXER_PACKAGES: dict[str, str] = {
    "python": "@sourcegraph/scip-python",
    "ts-vscode": "@sourcegraph/scip-typescript",
    "ts-pulumi": "@sourcegraph/scip-typescript",
    "ts-pulumi-policy": "@sourcegraph/scip-typescript",
    "js-repo": "@sourcegraph/scip-typescript",
}
SCIP_HASH_TARGETS: tuple[str, ...] = (
    "rust-root",
    "rust-ord-mcp",
    "rust-ord-tui",
    "rust-sentry-telemetry",
    "python",
    "ts-vscode",
    "ts-pulumi",
    "ts-pulumi-policy",
    "js-repo",
)

EXPECTED_SCIP_ARTIFACTS: dict[str, str] = {
    "rust-root.scip": "",
    "rust-ord-mcp.scip": "sidecars/ord-mcp",
    "rust-ord-tui.scip": "sidecars/ord-tui",
    "rust-sentry-telemetry.scip": "sidecars/sentry-telemetry",
    "python-scripts.scip": "",
    "python-docs.scip": "",
    "python-site.scip": "",
    "ts-vscode.scip": "editors/vscode",
    "ts-pulumi.scip": "infra/pulumi",
    "ts-pulumi-policy.scip": "infra/pulumi/policy",
    "js-repo.scip": "",
}

_WIRE_VARINT = 0
_WIRE_FIXED64 = 1
_WIRE_LEN = 2
_WIRE_FIXED32 = 5

_INDEX_DOCUMENTS_FIELD = 2
_DOC_RELATIVE_PATH_FIELD = 1


def _read_varint(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    length = len(buf)
    while pos < length:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("malformed protobuf varint (too many bytes)")
    raise ValueError("truncated protobuf varint")


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"negative varint value: {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _skip_field(buf: bytes | memoryview, pos: int, wire_type: int) -> int:
    if wire_type == _WIRE_VARINT:
        _, pos = _read_varint(buf, pos)
        return pos
    if wire_type == _WIRE_FIXED64:
        end = pos + 8
        if end > len(buf):
            raise ValueError("truncated protobuf fixed64 field")
        return end
    if wire_type == _WIRE_LEN:
        size, pos = _read_varint(buf, pos)
        end = pos + size
        if end > len(buf):
            raise ValueError("truncated protobuf length-delimited field")
        return end
    if wire_type == _WIRE_FIXED32:
        end = pos + 4
        if end > len(buf):
            raise ValueError("truncated protobuf fixed32 field")
        return end
    raise ValueError(f"unsupported protobuf wire type: {wire_type}")


def encode_length_delimited_field(field_number: int, payload: bytes) -> bytes:
    tag = (field_number << 3) | _WIRE_LEN
    return _encode_varint(tag) + _encode_varint(len(payload)) + payload


def build_minimal_scip_index(document_paths: list[str]) -> bytes:
    """Build a valid minimal SCIP Index protobuf containing the given document paths."""
    chunks: list[bytes] = []
    for rel_path in document_paths:
        doc = encode_length_delimited_field(_DOC_RELATIVE_PATH_FIELD, rel_path.encode("utf-8"))
        chunks.append(encode_length_delimited_field(_INDEX_DOCUMENTS_FIELD, doc))
    return b"".join(chunks)


def extract_document_relative_path(doc_bytes: bytes | memoryview) -> str:
    pos = 0
    length = len(doc_bytes)
    rel_path = ""
    while pos < length:
        tag, pos = _read_varint(doc_bytes, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if field_num == _DOC_RELATIVE_PATH_FIELD and wire_type == _WIRE_LEN:
            size, pos = _read_varint(doc_bytes, pos)
            end = pos + size
            if end > length:
                raise ValueError("truncated Document.relative_path field")
            rel_path = bytes(doc_bytes[pos:end]).decode("utf-8")
            pos = end
        else:
            pos = _skip_field(doc_bytes, pos, wire_type)
    return rel_path


def rewrite_document_relative_path(doc_bytes: bytes | memoryview, new_path: str) -> bytes:
    pos = 0
    length = len(doc_bytes)
    out: list[bytes] = []
    replaced = False
    encoded_new = encode_length_delimited_field(_DOC_RELATIVE_PATH_FIELD, new_path.encode("utf-8"))
    while pos < length:
        field_start = pos
        tag, payload_pos = _read_varint(doc_bytes, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        field_end = _skip_field(doc_bytes, payload_pos, wire_type)
        if field_num == _DOC_RELATIVE_PATH_FIELD and wire_type == _WIRE_LEN:
            if not replaced:
                out.append(encoded_new)
                replaced = True
        else:
            out.append(bytes(doc_bytes[field_start:field_end]))
        pos = field_end
    if not replaced:
        out.append(encoded_new)
    return b"".join(out)


def inspect_scip_documents(scip_bytes: bytes) -> list[str]:
    view = memoryview(scip_bytes)
    pos = 0
    length = len(view)
    paths: list[str] = []
    while pos < length:
        tag, payload_pos = _read_varint(view, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if field_num == _INDEX_DOCUMENTS_FIELD and wire_type == _WIRE_LEN:
            size, body_start = _read_varint(view, payload_pos)
            body_end = body_start + size
            if body_end > length:
                raise ValueError("truncated Index.documents entry")
            paths.append(extract_document_relative_path(view[body_start:body_end]))
            pos = body_end
        else:
            pos = _skip_field(view, payload_pos, wire_type)
    return paths


def transform_scip_documents(
    scip_bytes: bytes,
    transform: Callable[[str], str | None],
) -> tuple[bytes, int, int, int]:
    """Transform or filter Document.relative_path entries losslessly.

    Returns ``(new_bytes, kept_count, rewritten_count, dropped_count)``.
    """
    view = memoryview(scip_bytes)
    pos = 0
    length = len(view)
    out: list[bytes] = []
    kept = 0
    rewritten = 0
    dropped = 0
    while pos < length:
        field_start = pos
        tag, payload_pos = _read_varint(view, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if field_num == _INDEX_DOCUMENTS_FIELD and wire_type == _WIRE_LEN:
            size, body_start = _read_varint(view, payload_pos)
            body_end = body_start + size
            if body_end > length:
                raise ValueError("truncated Index.documents entry")
            doc_view = view[body_start:body_end]
            old_path = extract_document_relative_path(doc_view)
            new_path = transform(old_path)
            if new_path is None:
                dropped += 1
            elif new_path == old_path:
                kept += 1
                out.append(bytes(view[field_start:body_end]))
            else:
                kept += 1
                rewritten += 1
                new_doc = rewrite_document_relative_path(doc_view, new_path)
                out.append(encode_length_delimited_field(_INDEX_DOCUMENTS_FIELD, new_doc))
            pos = body_end
        else:
            field_end = _skip_field(view, payload_pos, wire_type)
            out.append(bytes(view[field_start:field_end]))
            pos = field_end
    return b"".join(out), kept, rewritten, dropped


def normalize_rel_path(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def read_workspace_crate_sets(repo_root: Path) -> tuple[list[str], list[str], list[str]]:
    cargo_toml = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    ws = cargo_toml["workspace"]
    members = list(ws["members"])
    default_members = list(ws["default-members"])
    default_set = set(default_members)
    excluded = [m for m in members if m not in default_set]
    return members, default_members, excluded


def prepare_rust_root(repo_root: Path, ra_config_path: Path, backup_cargo_toml: Path) -> dict[str, int]:
    cargo_toml_path = repo_root / "Cargo.toml"
    orig_text = cargo_toml_path.read_text(encoding="utf-8")
    members, default_members, excluded = read_workspace_crate_sets(repo_root)

    backup_cargo_toml.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cargo_toml_path, backup_cargo_toml)

    members_line = "members = [" + ", ".join(f'"{m}"' for m in default_members) + "]"
    lines = orig_text.splitlines()
    replaced = False
    new_lines: list[str] = []
    for line in lines:
        if not replaced and line.startswith("members = "):
            new_lines.append(members_line)
            replaced = True
        else:
            new_lines.append(line)
    if not replaced:
        raise ValueError("failed to locate workspace `members = ` line in Cargo.toml")
    cargo_toml_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    ra_config = {
        "cargo": {"allTargets": False, "features": "all"},
        "cfg": {"setTest": False},
        "files": {"excludeDirs": excluded},
    }
    ra_config_path.parent.mkdir(parents=True, exist_ok=True)
    ra_config_path.write_text(json.dumps(ra_config, indent=2) + "\n", encoding="utf-8")
    return {
        "total_members": len(members),
        "default_members": len(default_members),
        "excluded_members": len(excluded),
    }


def prepare_rust_sidecar(ra_config_path: Path) -> dict[str, object]:
    ra_config: dict[str, object] = {
        "cargo": {"allTargets": False, "features": "all"},
        "cfg": {"setTest": False},
    }
    ra_config_path.parent.mkdir(parents=True, exist_ok=True)
    ra_config_path.write_text(json.dumps(ra_config, indent=2) + "\n", encoding="utf-8")
    return ra_config


def restore_rust_root(repo_root: Path, backup_cargo_toml: Path) -> None:
    if backup_cargo_toml.is_file():
        shutil.copyfile(backup_cargo_toml, repo_root / "Cargo.toml")
        backup_cargo_toml.unlink()


def filter_rust_root_scip(scip_path: Path, repo_root: Path) -> dict[str, int]:
    _, default_members, _ = read_workspace_crate_sets(repo_root)
    allowed_prefixes = tuple(f"{m.rstrip('/')}/" for m in default_members)
    raw = scip_path.read_bytes()

    def _keep_default(rel_path: str) -> str | None:
        norm = normalize_rel_path(rel_path)
        if norm.startswith(allowed_prefixes):
            return norm
        return None

    new_bytes, kept, rewritten, dropped = transform_scip_documents(raw, _keep_default)
    if kept == 0:
        raise ValueError(f"{scip_path.name} contains 0 documents inside Cargo.toml default-members")
    if dropped > 0 or rewritten > 0:
        scip_path.write_bytes(new_bytes)
    return {"kept": kept, "rewritten": rewritten, "dropped": dropped}


def list_tracked_files(repo_root: Path) -> set[str]:
    out = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files"],
        text=True,
    )
    return {normalize_rel_path(line) for line in out.splitlines() if line}


def _is_rust_or_cargo_source(rel: str) -> bool:
    return rel.endswith(".rs") or rel.rsplit("/", 1)[-1] == "Cargo.toml"


def _extract_npm_indexer_lock_bytes(repo_root: Path, package_name: str) -> bytes:
    lock_path = repo_root / NPM_TOOLS_LOCKFILE_REL
    if not lock_path.is_file():
        return b""
    try:
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {NPM_TOOLS_LOCKFILE_REL}: {exc.msg}") from None
    packages = lock_data.get("packages") if isinstance(lock_data, dict) else None
    pkg_entry = None
    root_spec = None
    if isinstance(packages, dict):
        pkg_entry = packages.get(f"node_modules/{package_name}")
        root_pkg = packages.get("")
        if isinstance(root_pkg, dict):
            root_deps = root_pkg.get("dependencies")
            if isinstance(root_deps, dict):
                root_spec = root_deps.get(package_name)
    payload = {"package": package_name, "spec": root_spec, "entry": pkg_entry}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def collect_target_hash_inputs(
    target: str,
    repo_root: Path,
    *,
    tracked_files: set[str] | None = None,
) -> list[str]:
    """Return sorted repo-relative input paths that determine a SCIP target's output."""
    if target not in SCIP_HASH_TARGETS:
        raise ValueError(
            f"unknown SCIP hash target {target!r}; expected one of: {', '.join(SCIP_HASH_TARGETS)}"
        )
    tracked = tracked_files if tracked_files is not None else list_tracked_files(repo_root)
    spannercg_pats = parse_spannercg_json_excludes(
        (repo_root / "spannercg.json").read_text(encoding="utf-8")
    )

    inputs: set[str] = {p for p in GLOBAL_HASH_INPUTS if (repo_root / p).is_file()}

    if target == "rust-root":
        _, default_members, _ = read_workspace_crate_sets(repo_root)
        default_prefixes = tuple(f"{m.rstrip('/')}/" for m in default_members)
        for rel in (*RUST_HASH_INPUTS, "Cargo.toml", "Cargo.lock"):
            if (repo_root / rel).is_file():
                inputs.add(rel)
        for rel in tracked:
            if rel.startswith(".cargo/") and not is_ignored_by_patterns(rel, spannercg_pats):
                inputs.add(rel)
            elif (
                rel.startswith(default_prefixes)
                and _is_rust_or_cargo_source(rel)
                and not is_ignored_by_patterns(rel, spannercg_pats)
            ):
                inputs.add(rel)
    elif target in {"rust-ord-mcp", "rust-ord-tui", "rust-sentry-telemetry"}:
        sidecar_prefix = f"sidecars/{target.removeprefix('rust-')}/"
        for rel in (*RUST_HASH_INPUTS, f"{sidecar_prefix}Cargo.toml", f"{sidecar_prefix}Cargo.lock"):
            if (repo_root / rel).is_file():
                inputs.add(rel)
        for rel in tracked:
            if rel.startswith(".cargo/") and not is_ignored_by_patterns(rel, spannercg_pats):
                inputs.add(rel)
            elif (
                rel.startswith(sidecar_prefix)
                and _is_rust_or_cargo_source(rel)
                and not is_ignored_by_patterns(rel, spannercg_pats)
            ):
                inputs.add(rel)
    elif target == "python":
        if (repo_root / "pyproject.toml").is_file():
            inputs.add("pyproject.toml")
        for rel in tracked:
            if (
                rel.endswith(".py")
                and (rel.startswith(("scripts/", "docs/")) or rel == "site/deploy_alert_issue.py")
                and not is_ignored_by_patterns(rel, spannercg_pats)
            ):
                inputs.add(rel)
    elif target in {"ts-vscode", "ts-pulumi", "ts-pulumi-policy"}:
        ts_cwds = {
            "ts-vscode": "editors/vscode",
            "ts-pulumi": "infra/pulumi",
            "ts-pulumi-policy": "infra/pulumi/policy",
        }
        cwd = ts_cwds[target]
        prefix = f"{cwd}/"
        for cfg in ("package.json", "package-lock.json", "tsconfig.json"):
            cfg_rel = f"{prefix}{cfg}"
            if (repo_root / cfg_rel).is_file():
                inputs.add(cfg_rel)
        for rel in tracked:
            if not rel.startswith(prefix):
                continue
            if target == "ts-pulumi" and rel.startswith("infra/pulumi/policy/"):
                continue
            if rel.endswith((".ts", ".tsx", ".d.ts")) and not is_ignored_by_patterns(
                rel, spannercg_pats
            ):
                inputs.add(rel)
    elif target == "js-repo":
        tsconfig_rel = ".github/scip/js/tsconfig.json"
        if (repo_root / tsconfig_rel).is_file():
            inputs.add(tsconfig_rel)
        for rel in tracked:
            in_js_scope = (
                (rel.startswith("site/") and rel.count("/") == 1 and rel.endswith((".js", ".mjs")))
                or rel == "editors/vscode/media/commitGraph.js"
                or rel == "actions/export-gha-cache-env/index.js"
                or (rel.startswith("actions/batch-upload-artifacts/src/") and rel.endswith(".mjs"))
            )
            if in_js_scope and not is_ignored_by_patterns(rel, spannercg_pats):
                inputs.add(rel)

    return sorted(inputs)


def compute_target_input_hash(
    target: str,
    repo_root: Path,
    *,
    tracked_files: set[str] | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest over all inputs for a SCIP target."""
    input_paths = collect_target_hash_inputs(target, repo_root, tracked_files=tracked_files)
    hasher = hashlib.sha256()
    hasher.update(f"{SCIP_INPUT_HASH_SCHEMA}\0{target}\0".encode("utf-8"))
    for rel in input_paths:
        file_path = repo_root / rel
        if not file_path.is_file():
            continue
        data = file_path.read_bytes()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(str(len(data)).encode("ascii"))
        hasher.update(b"\0")
        hasher.update(data)
        hasher.update(b"\0")
    indexer_pkg = TARGET_NPM_INDEXER_PACKAGES.get(target)
    if indexer_pkg is not None:
        lock_bytes = _extract_npm_indexer_lock_bytes(repo_root, indexer_pkg)
        if lock_bytes:
            hasher.update(f"npm-indexer:{indexer_pkg}".encode("utf-8"))
            hasher.update(b"\0")
            hasher.update(str(len(lock_bytes)).encode("ascii"))
            hasher.update(b"\0")
            hasher.update(lock_bytes)
            hasher.update(b"\0")
    return hasher.hexdigest()


def verify_and_normalize_scip_dir(
    scip_dir: Path,
    repo_root: Path,
    *,
    expected_artifacts: dict[str, str] | None = None,
    tracked_files: set[str] | None = None,
) -> dict[str, dict[str, int]]:
    artifacts = expected_artifacts if expected_artifacts is not None else EXPECTED_SCIP_ARTIFACTS
    missing = [name for name in artifacts if not (scip_dir / name).is_file()]
    if missing:
        raise ValueError(f"missing expected SCIP artifact(s): {', '.join(missing)}")

    tracked = tracked_files if tracked_files is not None else list_tracked_files(repo_root)
    _, _, excluded_crates = read_workspace_crate_sets(repo_root)
    excluded_prefixes = tuple(f"{crate.rstrip('/')}/" for crate in excluded_crates)

    summary: dict[str, dict[str, int]] = {}
    errors: list[str] = []

    for filename, prefix in artifacts.items():
        scip_path = scip_dir / filename
        raw = scip_path.read_bytes()
        unresolved: list[str] = []
        excluded_hits: list[str] = []
        clean_prefix = prefix.strip("/")

        def _resolve(rel_path: str) -> str:
            norm = normalize_rel_path(rel_path)
            resolved: str | None = None
            if norm in tracked:
                resolved = norm
            elif clean_prefix:
                candidate = f"{clean_prefix}/{norm}"
                if candidate in tracked:
                    resolved = candidate
            if resolved is None:
                unresolved.append(rel_path)
                return rel_path
            if filename == "rust-root.scip" and resolved.startswith(excluded_prefixes):
                excluded_hits.append(resolved)
            return resolved

        new_bytes, kept, rewritten, _ = transform_scip_documents(raw, _resolve)
        if kept == 0:
            errors.append(f"{filename}: contains 0 SCIP documents")
        if unresolved:
            sample = ", ".join(unresolved[:5])
            errors.append(
                f"{filename}: {len(unresolved)} document path(s) do not resolve to tracked repo-root files "
                f"(sample: {sample})"
            )
        if excluded_hits:
            sample = ", ".join(excluded_hits[:5])
            errors.append(
                f"{filename}: {len(excluded_hits)} document(s) belong to excluded non-default crates "
                f"(sample: {sample})"
            )
        if not unresolved and not excluded_hits and rewritten > 0:
            scip_path.write_bytes(new_bytes)
        summary[filename] = {"documents": kept, "rebased": rewritten}

    if errors:
        raise ValueError("SCIP pre-publish verification failed:\n- " + "\n- ".join(errors))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SCIP Rust root scoping and pre-publish path verifier.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare-rust-root")
    p_prep.add_argument("--repo", type=Path, default=Path("."))
    p_prep.add_argument("--ra-config", type=Path, required=True)
    p_prep.add_argument("--backup-cargo-toml", type=Path, required=True)

    p_sidecar = sub.add_parser("prepare-rust-sidecar")
    p_sidecar.add_argument("--ra-config", type=Path, required=True)

    p_rest = sub.add_parser("restore-rust-root")
    p_rest.add_argument("--repo", type=Path, default=Path("."))
    p_rest.add_argument("--backup-cargo-toml", type=Path, required=True)

    p_filt = sub.add_parser("filter-rust-root")
    p_filt.add_argument("--scip", type=Path, required=True)
    p_filt.add_argument("--repo", type=Path, default=Path("."))

    p_ver = sub.add_parser("verify-and-normalize")
    p_ver.add_argument("--scip-dir", type=Path, required=True)
    p_ver.add_argument("--repo", type=Path, default=Path("."))

    p_hash = sub.add_parser("compute-input-hash")
    p_hash.add_argument("--target", required=True, choices=SCIP_HASH_TARGETS)
    p_hash.add_argument("--repo", type=Path, default=Path("."))

    args = parser.parse_args(argv)
    try:
        if args.command == "prepare-rust-root":
            stats = prepare_rust_root(args.repo, args.ra_config, args.backup_cargo_toml)
            print(json.dumps(stats, sort_keys=True))
        elif args.command == "prepare-rust-sidecar":
            cfg = prepare_rust_sidecar(args.ra_config)
            print(json.dumps(cfg, sort_keys=True))
        elif args.command == "restore-rust-root":
            restore_rust_root(args.repo, args.backup_cargo_toml)
        elif args.command == "filter-rust-root":
            stats = filter_rust_root_scip(args.scip, args.repo)
            print(json.dumps(stats, sort_keys=True))
        elif args.command == "verify-and-normalize":
            summary = verify_and_normalize_scip_dir(args.scip_dir, args.repo)
            for name, counts in summary.items():
                print(f"verified {name}: {counts['documents']} documents ({counts['rebased']} rebased)")
        elif args.command == "compute-input-hash":
            print(compute_target_input_hash(args.target, args.repo))
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
