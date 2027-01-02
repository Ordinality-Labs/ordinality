#!/usr/bin/env python3
"""Sub-job diff-hunk allowlist analyzers for `scope` and platform gate jobs.

Inspects unified diff hunks wholly inside `scope`, `linux`, `windows`, or
`macos` in `.github/workflows/check.yml`:
  - `scope`: allows edits restricted to `outputs:` entries mapping to valid
    scope flags; any edit outside `outputs:` fails closed globally.
  - `linux` / `windows` / `macos`: maps isolated lane wiring (`needs:`,
    `SCOPE_*`, `*_RESULT`, lane checks) to affected lane flags; any
    unrecognized edit falls back to platform-only fail-closed flags.
"""

from __future__ import annotations

import re
from typing import Protocol

_SCOPE_OUTPUTS_KEY_RE = re.compile(r"^    outputs:\s*(?:#.*)?$")
_SCOPE_OUTPUT_LINE_RE = re.compile(
    r"^      ([a-z0-9_]+):\s*\$\{\{\s*steps\.scope\.outputs\.([a-z0-9_]+)\s*\}\}\s*(?:#.*)?$"
)
_GATE_NEEDS_LINE_RE = re.compile(r"^    needs:\s*\[([^\]]+)\]\s*(?:#.*)?$")
_GATE_ENV_SCOPE_RE = re.compile(
    r"^          SCOPE_([A-Z0-9_]+):\s*\$\{\{\s*needs\.scope\.outputs\.([a-z0-9_]+)\s*\}\}\s*(?:#.*)?$"
)
_GATE_ENV_RESULT_RE = re.compile(
    r"^          ([A-Z0-9_]+)_RESULT:\s*\$\{\{\s*needs\.([a-z0-9_]+)\.result\s*\}\}\s*(?:#.*)?$"
)
_GATE_DEFAULT_SCOPE_RE = re.compile(r'^SCOPE_([A-Z0-9_]+)="\$\{SCOPE_([A-Z0-9_]+):-false\}"$')
_GATE_DEFAULT_RESULT_RE = re.compile(r'^([A-Z0-9_]+)_RESULT="\$\{([A-Z0-9_]+)_RESULT:-skipped\}"$')
_GATE_ECHO_SCOPE_RE = re.compile(r'^(echo "scope result: \$SCOPE_RESULT \()([^)]+)(\)")$')
_GATE_ECHO_SCOPE_ITEM_RE = re.compile(r"^([a-z0-9_]+)=\$SCOPE_([A-Z0-9_]+)$")
_GATE_ECHO_RESULT_RE = re.compile(r'^echo "([a-z0-9_]+) result: \$([A-Z0-9_]+)_RESULT"$')
_GATE_DRAFT_SKIP_RE = re.compile(
    r'^\(\s*"\$([A-Z0-9_]+)_RESULT"\s*==\s*"skipped"\s*\|\|\s*"\$([A-Z0-9_]+)_RESULT"\s*==\s*"success"\s*\)\s*&&$'
)
_GATE_OK_COND_RE = re.compile(r'^"\$([a-z0-9_]+)_ok"\s*==\s*"true"\s*&&$')
_GATE_NEED_START_RE = re.compile(r"^need_([a-z0-9_]+)=false$")
_GATE_NEED_IF_RE = re.compile(r'^if \[\[ "\$SCOPE_([A-Z0-9_]+)" == "true" \]\]; then$')
_GATE_NEED_RES_RE = re.compile(r'^if \[\[ "\$([A-Z0-9_]+)_RESULT" == "success" \]\]; then$')
_GATE_FAIL_START_RE = re.compile(r'^if \[\[ "\$([a-z0-9_]+)_ok" != "true" \]\]; then$')
_GATE_FAIL_ECHO_RE = re.compile(
    r'^echo "([a-z0-9_]+) failed, was cancelled, or did not complete \(result=\$([A-Z0-9_]+)_RESULT, required=\$need_([a-z0-9_]+)\)\."$'
)

_GATE_LANE_VAR_OVERRIDES: dict[str, tuple[str, ...]] = {
    "sign_action": ("sign_action", "action_cold"),
    "verify_proof_action": ("verify_proof_action", "action_cold"),
    "verify_provenance_action": ("verify_provenance_action", "action_cold"),
    "windows_secondary_fault": ("windows_fault",),
    "windows_secondary_no_default": ("windows_no_default",),
}


class _SpanLike(Protocol):
    start_line: int
    end_line: int


class _HunkLike(Protocol):
    old_start: int
    old_count: int
    new_start: int
    new_count: int


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def build_scope_output_flag_map(valid_scope_flags: frozenset[str]) -> dict[str, tuple[str, ...]]:
    return {
        **{flag: (flag,) for flag in valid_scope_flags},
        "rust": ("linux_rust", "windows_rust", "macos_rust"),
        "linux_rust_static": ("linux_rust", "static_scripts"),
        "cli_smoke": ("linux_rust", "cli_smoke"),
        "binary_replay": ("e5",),
        "automation_modules": ("automation", "automation_all"),
        "fault": ("linux_fault", "windows_fault", "macos_fault"),
        "no_default": ("linux_no_default", "windows_no_default", "macos_no_default"),
        "linux_secondary_lanes": ("linux_fault", "linux_no_default"),
        "windows_secondary_lanes": ("windows_fault", "windows_no_default"),
        "macos_secondary_lanes": ("macos_fault", "macos_no_default"),
        "static_clippy_packages": ("linux_rust",),
        "no_default_clippy": ("linux_rust", "linux_no_default"),
        "sign_https_clippy": ("linux_rust",),
        "firewall_provenance_clippy": ("linux_rust",),
        "linux_test_packages": ("linux_rust",),
        "linux_shard_matrix": ("linux_rust",),
        "linux_shard_count": ("linux_rust",),
        "windows_pr_core_packages": ("windows_rust", "windows_pr_core"),
        "windows_pr_core_shard_matrix": ("windows_rust", "windows_pr_core"),
        "windows_pr_core_shard_count": ("windows_rust", "windows_pr_core"),
        "macos_pr_core_packages": ("macos_rust", "macos_pr_core"),
        "macos_pr_core_shard_matrix": ("macos_rust", "macos_pr_core"),
        "macos_pr_core_shard_count": ("macos_rust", "macos_pr_core"),
    }


def build_platform_gate_fallback_flags(
    job_scope_map: dict[str, tuple[str, ...] | None],
) -> dict[str, tuple[str, ...]]:
    def _collect(prefix: str, extra_jobs: tuple[str, ...] = ()) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    flag
                    for jid, jflags in job_scope_map.items()
                    if jflags and (jid.startswith(prefix) or jid in extra_jobs)
                    for flag in jflags
                }
            )
        )

    return {
        "linux": _collect("linux_", extra_jobs=("prune_target_caches_dry_run",)),
        "windows": _collect("windows_"),
        "macos": _collect("macos_"),
    }


def _find_scope_outputs_span(lines: list[str], span: _SpanLike) -> tuple[int, int] | None:
    out_start: int | None = None
    out_end = span.end_line
    for lineno in range(span.start_line + 1, span.end_line + 1):
        line = lines[lineno - 1]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(line)
        if indent == 4:
            if _SCOPE_OUTPUTS_KEY_RE.match(line):
                if out_start is not None:
                    return None
                out_start = lineno + 1
            elif out_start is not None and out_end == span.end_line:
                out_end = lineno - 1
        elif indent < 4 and out_start is not None and out_end == span.end_line:
            out_end = lineno - 1
    return None if out_start is None or out_start > out_end else (out_start, out_end)


def classify_scope_hunks(
    base_lines: list[str],
    head_lines: list[str],
    base_span: _SpanLike | None,
    head_span: _SpanLike | None,
    hunks: list[_HunkLike],
    scope_output_flag_map: dict[str, tuple[str, ...]],
) -> set[str] | None:
    base_out = _find_scope_outputs_span(base_lines, base_span) if base_span else None
    head_out = _find_scope_outputs_span(head_lines, head_span) if head_span else None
    flags: set[str] = set()
    for hunk in hunks:
        for lines_src, out_span, start, count in (
            (base_lines, base_out, hunk.old_start, hunk.old_count),
            (head_lines, head_out, hunk.new_start, hunk.new_count),
        ):
            if count <= 0:
                continue
            if out_span is None:
                return None
            for lineno in range(start, start + count):
                if not (out_span[0] <= lineno <= out_span[1]):
                    return None
                match = _SCOPE_OUTPUT_LINE_RE.match(lines_src[lineno - 1])
                if match is None or match.group(1) != match.group(2):
                    return None
                mapped = scope_output_flag_map.get(match.group(1))
                if not mapped:
                    return None
                flags.update(mapped)
    return flags if flags else None


def _resolve_gate_lane_var(
    var: str,
    job_scope_map: dict[str, tuple[str, ...] | None],
    valid_scope_flags: frozenset[str],
) -> tuple[str, ...] | None:
    if var in _GATE_LANE_VAR_OVERRIDES:
        return _GATE_LANE_VAR_OVERRIDES[var]
    if var in job_scope_map and job_scope_map[var] is not None:
        return job_scope_map[var]
    return (var,) if var in valid_scope_flags else None


def _match_gate_lines(
    lines: list[str],
    job_scope_map: dict[str, tuple[str, ...] | None],
    scope_output_flag_map: dict[str, tuple[str, ...]],
    valid_scope_flags: frozenset[str],
) -> set[str] | None:
    flags: set[str] = set()
    i, n = 0, len(lines)
    while i < n:
        raw = lines[i]
        if _line_indent(raw) < 10:
            return None
        s = raw.strip()
        if m := _GATE_ENV_SCOPE_RE.match(raw):
            if m.group(1).lower() != m.group(2) or m.group(2) not in scope_output_flag_map:
                return None
            flags.update(scope_output_flag_map[m.group(2)])
            i += 1
        elif m := _GATE_ENV_RESULT_RE.match(raw):
            mapped = job_scope_map.get(m.group(2))
            if m.group(1).lower() != m.group(2) or not mapped:
                return None
            flags.update(mapped)
            i += 1
        elif m := _GATE_DEFAULT_SCOPE_RE.match(s):
            key = m.group(1).lower()
            if m.group(1) != m.group(2) or key not in scope_output_flag_map:
                return None
            flags.update(scope_output_flag_map[key])
            i += 1
        elif m := _GATE_DEFAULT_RESULT_RE.match(s):
            jid = m.group(1).lower()
            mapped = job_scope_map.get(jid)
            if m.group(1) != m.group(2) or not mapped:
                return None
            flags.update(mapped)
            i += 1
        elif m := _GATE_ECHO_RESULT_RE.match(s):
            mapped = job_scope_map.get(m.group(1))
            if m.group(1).upper() != m.group(2) or not mapped:
                return None
            flags.update(mapped)
            i += 1
        elif m := _GATE_DRAFT_SKIP_RE.match(s):
            jid = m.group(1).lower()
            mapped = job_scope_map.get(jid)
            if m.group(1) != m.group(2) or not mapped:
                return None
            flags.update(mapped)
            i += 1
        elif m := _GATE_OK_COND_RE.match(s):
            mapped = _resolve_gate_lane_var(m.group(1), job_scope_map, valid_scope_flags)
            if not mapped:
                return None
            flags.update(mapped)
            i += 1
        elif i + 14 <= n and (m := _GATE_NEED_START_RE.match(s)):
            var = m.group(1)
            blk = [ln.strip() for ln in lines[i : i + 14]]
            m_if, m_res = _GATE_NEED_IF_RE.match(blk[1]), _GATE_NEED_RES_RE.match(blk[6])
            if not m_if or not m_res or any(_line_indent(ln) < 10 for ln in lines[i : i + 14]):
                return None
            flag_key, res_var = m_if.group(1).lower(), m_res.group(1)
            expected = [
                f"need_{var}=false",
                blk[1],
                f"need_{var}=true",
                "fi",
                f"{var}_ok=false",
                f'if [[ "$need_{var}" == "true" ]]; then',
                blk[6],
                f"{var}_ok=true",
                "fi",
                "else",
                f'if [[ "${res_var}_RESULT" == "skipped" || "${res_var}_RESULT" == "success" ]]; then',
                f"{var}_ok=true",
                "fi",
                "fi",
            ]
            f_mapped = scope_output_flag_map.get(flag_key)
            j_mapped = job_scope_map.get(res_var.lower())
            if blk != expected or not f_mapped or not j_mapped:
                return None
            flags.update(f_mapped)
            flags.update(j_mapped)
            i += 14
        elif i + 3 <= n and (m := _GATE_FAIL_START_RE.match(s)):
            var = m.group(1)
            m_echo = _GATE_FAIL_ECHO_RE.match(lines[i + 1].strip())
            if not m_echo or m_echo.group(3) != var or m_echo.group(1).upper() != m_echo.group(2):
                return None
            j_mapped = job_scope_map.get(m_echo.group(1))
            v_mapped = _resolve_gate_lane_var(var, job_scope_map, valid_scope_flags)
            if not j_mapped or not v_mapped:
                return None
            if lines[i + 2].strip() == "fi":
                step = 3
            elif i + 4 <= n and lines[i + 2].strip() == "failed=1" and lines[i + 3].strip() == "fi":
                step = 4
            else:
                return None
            if any(_line_indent(ln) < 10 for ln in lines[i : i + step]):
                return None
            flags.update(j_mapped)
            flags.update(v_mapped)
            i += step
        else:
            return None
    return flags if flags else None


def classify_gate_hunks(
    base_lines: list[str],
    head_lines: list[str],
    hunks: list[_HunkLike],
    job_scope_map: dict[str, tuple[str, ...] | None],
    scope_output_flag_map: dict[str, tuple[str, ...]],
    valid_scope_flags: frozenset[str],
) -> set[str] | None:
    flags: set[str] = set()
    for hunk in hunks:
        old_lines = base_lines[hunk.old_start - 1 : hunk.old_start - 1 + hunk.old_count] if hunk.old_count else []
        new_lines = head_lines[hunk.new_start - 1 : hunk.new_start - 1 + hunk.new_count] if hunk.new_count else []
        if len(old_lines) == 1 and len(new_lines) == 1:
            om_n, nm_n = _GATE_NEEDS_LINE_RE.match(old_lines[0]), _GATE_NEEDS_LINE_RE.match(new_lines[0])
            if om_n and nm_n:
                diff_jobs = {j.strip() for j in om_n.group(1).split(",") if j.strip()} ^ {
                    j.strip() for j in nm_n.group(1).split(",") if j.strip()
                }
                if not diff_jobs:
                    return None
                for jid in diff_jobs:
                    mapped = job_scope_map.get(jid)
                    if not mapped:
                        return None
                    flags.update(mapped)
                continue
            om_e, nm_e = _GATE_ECHO_SCOPE_RE.match(old_lines[0].strip()), _GATE_ECHO_SCOPE_RE.match(new_lines[0].strip())
            if om_e and nm_e and _line_indent(old_lines[0]) >= 10 and _line_indent(new_lines[0]) >= 10:
                if om_e.group(1) != nm_e.group(1) or om_e.group(3) != nm_e.group(3):
                    return None
                diff_items = {x.strip() for x in om_e.group(2).split(",")} ^ {
                    x.strip() for x in nm_e.group(2).split(",")
                }
                if not diff_items:
                    return None
                for item in diff_items:
                    im = _GATE_ECHO_SCOPE_ITEM_RE.match(item)
                    if not im or im.group(1).upper() != im.group(2) or im.group(1) not in scope_output_flag_map:
                        return None
                    flags.update(scope_output_flag_map[im.group(1)])
                continue
        for side in (old_lines, new_lines):
            if side:
                side_flags = _match_gate_lines(side, job_scope_map, scope_output_flag_map, valid_scope_flags)
                if side_flags is None:
                    return None
                flags.update(side_flags)
    return flags if flags else None
