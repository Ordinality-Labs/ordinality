"""Workflow proof fixture helpers for /how-it-works/ offline proof scenarios."""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

FIXED_WORKFLOW_TAMPER_OFFSETS = {"composite": 28068, "strict": 27389}


def _rewrite_scope_ocp(raw: bytes, new_paths: list[bytes]) -> bytes:
    """Narrow warrant.paths (record 5, field 13) in a v1 .ocp bundle and recompute digests."""
    tag = b"pqvcs/change-proof/v1\x00"
    if not raw.startswith(tag):
        raise RuntimeError("expected pqvcs/change-proof/v1 bundle")
    pos = len(tag)
    (rec_count,) = struct.unpack_from(">I", raw, pos)
    pos += 4
    if rec_count != 11:
        raise RuntimeError(f"expected 11 proof records, got {rec_count}")
    records: list[tuple[int, list[list[Any]]]] = []
    for _ in range(rec_count):
        (rlen,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        rbody = raw[pos : pos + rlen]
        pos += rlen
        (rkind,) = struct.unpack_from(">Q", rbody, 0)
        (flen,) = struct.unpack_from(">I", rbody, 8)
        fbytes = rbody[12 : 12 + flen]
        fpos = 0
        (fcount,) = struct.unpack_from(">I", fbytes, fpos)
        fpos += 4
        fields: list[list[Any]] = []
        for _ in range(fcount):
            fid, vtype = struct.unpack_from(">QQ", fbytes, fpos)
            fpos += 16
            (plen,) = struct.unpack_from(">I", fbytes, fpos)
            fpos += 4
            fields.append([fid, vtype, fbytes[fpos : fpos + plen]])
            fpos += plen
        records.append((rkind, fields))

    def _enc_record(rkind: int, fields: list[list[Any]]) -> bytes:
        fbuf = bytearray(struct.pack(">I", len(fields)))
        for fid, vtype, payload in fields:
            fbuf += struct.pack(">QQI", fid, vtype, len(payload)) + payload
        return struct.pack(">QI", rkind, len(fbuf)) + bytes(fbuf)

    encoded_paths = bytearray(struct.pack(">I", len(new_paths)))
    for item in new_paths:
        encoded_paths += struct.pack(">I", len(item)) + item
    for rkind, fields in records:
        if rkind == 5:
            for field in fields:
                if field[0] == 13:
                    field[2] = bytes(encoded_paths)

    prefix = bytearray(tag + struct.pack(">I", rec_count))
    for rkind, fields in records[:10]:
        body = _enc_record(rkind, fields)
        prefix += struct.pack(">I", len(body)) + body
    transport_digest = hashlib.sha384(prefix).digest()
    for field in records[10][1]:
        if field[0] == 6:
            field[2] = transport_digest
    res_body = _enc_record(records[10][0], records[10][1])
    return bytes(prefix) + struct.pack(">I", len(res_body)) + res_body + struct.pack(">I", 48) + transport_digest


def _run_warranted_agent(
    ord_str: str,
    repo: Path,
    env: dict[str, str],
    scopes: list[str],
    edit_sh: str,
    warrant_path: Path,
    *,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]],
) -> Path:
    agent_sh = f'{edit_sh} && printf "READY\\n" && read _go && "{ord_str}" proof create --warrant "{warrant_path}" --json'
    scope_args = [arg for scope in scopes for arg in ("--scope", scope)]
    proc = subprocess.Popen(
        [ord_str, "agent", "--name", "agent", *scope_args, "--", "sh", "-c", agent_sh],
        cwd=str(repo),
        env=env,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stdin is not None
    if proc.stdout.readline().strip() != "READY":
        out, err = proc.communicate(timeout=15)
        raise RuntimeError(f"warranted agent did not signal READY:\nstdout:\n{out}\nstderr:\n{err}")
    run_cmd([ord_str, "proof", "warrant", "--latest", "--output", str(warrant_path), "--json"], repo, env)
    out, err = proc.communicate("go\n", timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(f"warranted agent failed (exit {proc.returncode}):\nstdout:\n{out}\nstderr:\n{err}")
    for line in reversed(out.splitlines()):
        if line.strip().startswith("{"):
            return repo / json.loads(line)["data"]["proof_path"]
    raise RuntimeError(f"missing proof_path JSON in agent stdout:\n{out}")


def _normalize_workflow_envelope(
    value: Any,
    norm: Any,
    tamper_offset: int,
    *,
    fixed_timestamp_ms: int,
) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if k == "evaluation_time" and isinstance(v, int):
                out[k] = fixed_timestamp_ms
            elif k == "offset" and isinstance(v, int):
                out[k] = tamper_offset
            else:
                out[k] = _normalize_workflow_envelope(
                    v, norm, tamper_offset, fixed_timestamp_ms=fixed_timestamp_ms
                )
        return out
    if isinstance(value, list):
        return [
            _normalize_workflow_envelope(item, norm, tamper_offset, fixed_timestamp_ms=fixed_timestamp_ms)
            for item in value
        ]
    if isinstance(value, str):
        return norm.normalize_str(value)
    return value


def generate_workflow_proof_fixtures(
    ord_bin: Path,
    *,
    normalizer_cls: Callable[[list[tuple[str, str]]], Any],
    build_env: Callable[[Path], dict[str, str]],
    parse_cli_json: Callable[[str, str], dict[str, Any]],
    run_cmd: Callable[..., subprocess.CompletedProcess[str]],
    fixed_timestamp_ms: int,
) -> dict[str, dict[str, Any]]:
    """Run real `ord proof verify --json` for /how-it-works/ valid, tamper, and scope scenarios."""
    ord_str = str(ord_bin)
    norm = normalizer_cls([(ord_str, "ord")])
    out: dict[str, dict[str, Any]] = {}
    for profile in ("composite", "strict"):
        with tempfile.TemporaryDirectory(prefix=f"ord-wf-proof-{profile}-") as tmp_root:
            tp = Path(tmp_root)
            env = build_env(tp)
            repo = tp / "repo"
            vdir = tp / "verify"
            repo.mkdir()
            vdir.mkdir()
            init_args = [ord_str, "init", "--no-git"] + (["--strict"] if profile == "strict" else [])
            run_cmd(init_args, repo, env)
            (repo / "charts").mkdir()
            (repo / "charts" / "Sales.tsx").write_text(
                "export const SalesChart = () => <BarChart />;\n", encoding="utf-8"
            )
            run_cmd([ord_str, "save", "-m", "Save dashboard"], repo, env)

            valid_ocp = _run_warranted_agent(
                ord_str,
                repo,
                env,
                ["charts/**"],
                'printf "export const SalesChart = () => <LineChart />;\\n" > charts/Sales.tsx',
                tp / "tmp" / "allowed.acw",
                run_cmd=run_cmd,
            )
            eval_ms = str(int(time.time() * 1000))
            shutil.copy2(valid_ocp, vdir / "change.ocp")
            shutil.copytree(repo / ".ord" / "signers", vdir / "signers")
            valid_env = parse_cli_json(
                run_cmd(
                    [
                        ord_str,
                        "proof",
                        "verify",
                        "change.ocp",
                        "--trust-anchors",
                        "signers",
                        "--evaluation-time",
                        eval_ms,
                        "--json",
                    ],
                    vdir,
                    env,
                ).stdout,
                f"workflow-{profile}-valid",
            )

            tampered = bytearray((vdir / "change.ocp").read_bytes())
            tampered[-1] ^= 0x01
            (vdir / "tampered.ocp").write_bytes(tampered)
            tamper_proc = run_cmd(
                [
                    ord_str,
                    "proof",
                    "verify",
                    "tampered.ocp",
                    "--trust-anchors",
                    "signers",
                    "--evaluation-time",
                    eval_ms,
                    "--json",
                ],
                vdir,
                env,
                expect_ok=False,
            )
            tamper_env = json.loads(tamper_proc.stderr)
            if tamper_proc.returncode != 1 or tamper_env.get("error", {}).get("code") != "ERR_PCC_DIGEST_MISMATCH":
                raise RuntimeError(f"{profile} tamper expected ERR_PCC_DIGEST_MISMATCH, got: {tamper_proc.stderr!r}")

            scope_base = _run_warranted_agent(
                ord_str,
                repo,
                env,
                ["charts/**", "toolbar/**"],
                'mkdir -p toolbar && printf "export const SalesChart = () => <LineChart v2 />;\\n" > charts/Sales.tsx && printf "export function ExportCsv() { return null; }\\n" > toolbar/Export.tsx',
                tp / "tmp" / "allowed-scope.acw",
                run_cmd=run_cmd,
            )
            eval_ms2 = str(int(time.time() * 1000))
            (vdir / "scope.ocp").write_bytes(_rewrite_scope_ocp(scope_base.read_bytes(), [b"charts/Sales.tsx"]))
            scope_proc = run_cmd(
                [
                    ord_str,
                    "proof",
                    "verify",
                    "scope.ocp",
                    "--trust-anchors",
                    "signers",
                    "--evaluation-time",
                    eval_ms2,
                    "--json",
                ],
                vdir,
                env,
                expect_ok=False,
            )
            scope_env = json.loads(scope_proc.stderr)
            if scope_proc.returncode != 1 or scope_env.get("error", {}).get("code") != "ERR_ACW_SCOPE":
                raise RuntimeError(f"{profile} scope expected ERR_ACW_SCOPE, got: {scope_proc.stderr!r}")

            offset = FIXED_WORKFLOW_TAMPER_OFFSETS[profile]
            out[profile] = {
                "valid": _normalize_workflow_envelope(valid_env, norm, offset, fixed_timestamp_ms=fixed_timestamp_ms),
                "tamper": _normalize_workflow_envelope(
                    tamper_env, norm, offset, fixed_timestamp_ms=fixed_timestamp_ms
                ),
                "scope": _normalize_workflow_envelope(scope_env, norm, offset, fixed_timestamp_ms=fixed_timestamp_ms),
            }
    return out
