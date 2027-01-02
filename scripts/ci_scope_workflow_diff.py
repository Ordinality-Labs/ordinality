#!/usr/bin/env python3
"""Diff-aware YAML job-section analyzer for `.github/workflows/check.yml`.

Maps unified git diff hunks (`-U0`) in `.github/workflows/check.yml` to the
exact top-level `jobs:` IDs touched in both the base and head revisions, and
emits the minimal CI scope flags required by those jobs.

Fails closed (`fail_closed=true`) on any edit outside `jobs:`, any edit to
`scope` outside allowlisted `outputs:`, any unmapped job ID, any YAML
structural ambiguity, or any git error. Edits to platform gate jobs (`linux`,
`windows`, `macos`) scope to affected lanes when allowlisted or fail closed
per-platform.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import re
import subprocess
from collections.abc import Iterable, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts.ci_scope_workflow_subjob import (
        build_platform_gate_fallback_flags,
        build_scope_output_flag_map,
        classify_gate_hunks,
        classify_scope_hunks,
    )
except ModuleNotFoundError:
    from ci_scope_workflow_subjob import (
        build_platform_gate_fallback_flags,
        build_scope_output_flag_map,
        classify_gate_hunks,
        classify_scope_hunks,
    )

DEFAULT_WORKFLOW_PATH = ".github/workflows/check.yml"

ALWAYS_ENABLED_FLAGS: tuple[str, ...] = ("actions", "action_pins", "automation")

VALID_SCOPE_FLAGS: frozenset[str] = frozenset(
    {
        "actions", "action_pins", "automation", "automation_all",
        "linux_rust", "cli_smoke",
        "windows_rust", "windows_pr_core", "windows_static",
        "macos_rust", "macos_specific", "macos_pr_core", "macos_clippy",
        "linux_fault", "linux_no_default",
        "windows_fault", "windows_no_default",
        "macos_fault", "macos_no_default",
        "e5", "doctest",
        "prototype_browser", "pulumi", "site", "appliance_container",
        "sentry_sidecar", "ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin",
        "sign_action", "verify_proof_action", "verify_provenance_action", "action_cold",
        "static_scripts", "conformance_static", "docs_static",
        "m8_lab", "cache_pruning", "deps",
    }
)

# Explicit mapping for all 51 top-level job IDs in `.github/workflows/check.yml`.
# `None` denotes a fail-closed job (the `scope` router or a required gate job).
CHECK_WORKFLOW_JOB_SCOPE_MAP: dict[str, tuple[str, ...] | None] = {
    "scope": None,
    "linux_automation": ("automation", "m8_lab", "automation_all"),
    "linux_conformance_static": ("conformance_static",),
    "linux_prototype_browser": ("prototype_browser",),
    "linux_docs_static": ("docs_static",),
    "linux_pulumi": ("pulumi",),
    "linux_site": ("site",),
    "linux_appliance_container": ("appliance_container",),
    "linux_build": ("linux_rust",), "linux_static": ("linux_rust", "static_scripts", "doctest"),
    "linux_secondary": ("linux_fault", "linux_no_default"), "linux_shard": ("linux_rust",),
    "linux_e5": ("linux_rust", "e5"), "linux_cli_smoke": ("linux_rust", "cli_smoke"),
    "linux_action_tests": ("sign_action", "verify_proof_action", "verify_provenance_action", "action_cold"),
    "linux_satellites": ("appliance_container", "sentry_sidecar", "ord_tui", "ord_mcp", "vscode_extension"),
    "linux_sign_action": ("sign_action",),
    "linux_sign_action_cold": ("sign_action", "action_cold"),
    "linux_verify_proof_action": ("verify_proof_action",),
    "linux_verify_proof_action_cold": ("verify_proof_action", "action_cold"),
    "linux_verify_provenance_action": ("verify_provenance_action",),
    "linux_verify_provenance_action_cold": ("verify_provenance_action", "action_cold"),
    "linux_sentry_sidecar": ("sentry_sidecar",),
    "linux_ord_tui": ("ord_tui",),
    "linux_ord_mcp": ("ord_mcp",),
    "linux_vscode_extension": ("vscode_extension",),
    "linux_neovim_plugin": ("neovim_plugin",),
    "linux": None,
    "windows_checks": ("windows_rust", "windows_pr_core", "windows_static", "windows_fault", "windows_no_default", "e5", "doctest", "sentry_sidecar", "ord_tui", "vscode_extension"),
    "windows_build": ("windows_rust",),
    "windows_static": ("windows_rust", "windows_static", "doctest"),
    "windows_e5": ("windows_rust", "e5"),
    "windows_secondary_fault_build": ("windows_fault",),
    "windows_secondary_fault_shard": ("windows_fault",),
    "windows_secondary_no_default_build": ("windows_no_default",),
    "windows_secondary_no_default_shard": ("windows_no_default",),
    "windows_shard": ("windows_rust",),
    "windows_sentry_sidecar": ("sentry_sidecar",),
    "windows_ord_tui": ("ord_tui",),
    "windows_vscode_extension": ("vscode_extension",),
    "windows_pr_core_build": ("windows_rust", "windows_pr_core"),
    "windows_pr_core_shard": ("windows_rust", "windows_pr_core"),
    "windows": None,
    "macos_checks": ("macos_rust", "macos_specific", "macos_pr_core", "macos_clippy", "macos_fault", "macos_no_default", "ord_tui", "vscode_extension"),
    "macos_build": ("macos_rust", "macos_specific"),
    "macos_clippy": ("macos_rust", "macos_clippy"),
    "macos_pr_core_build": ("macos_rust", "macos_pr_core"),
    "macos_pr_core_shard": ("macos_rust", "macos_pr_core"),
    "macos_secondary": ("macos_specific", "macos_fault", "macos_no_default"),
    "macos_shard": ("macos_rust", "macos_specific"),
    "macos_ord_tui": ("ord_tui",),
    "macos_vscode_extension": ("vscode_extension",),
    "macos": None,
    "cancel_failed_mq_batch": ("automation",),
    "prune_target_caches": ("cache_pruning",),
    "prune_target_caches_dry_run": ("cache_pruning",),
}

_OID_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_JOBS_KEY_RE = re.compile(r"^jobs:\s*(?:#.*)?$")
_JOB_ID_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
_BLOCK_SCALAR_RE = re.compile(r":\s*[|>](?:[+-][1-9]?|[1-9][+-]?)?\s*(?:#.*)?$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

SCOPE_OUTPUT_FLAG_MAP: dict[str, tuple[str, ...]] = build_scope_output_flag_map(VALID_SCOPE_FLAGS)
PLATFORM_GATE_FALLBACK_FLAGS: dict[str, tuple[str, ...]] = build_platform_gate_fallback_flags(
    CHECK_WORKFLOW_JOB_SCOPE_MAP
)


@dataclass(frozen=True)
class JobSpan:
    job_id: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int


@dataclass(frozen=True)
class WorkflowDiffResult:
    fail_closed: bool
    touched_jobs: tuple[str, ...]
    flags: frozenset[str]
    reason: str = ""


class WorkflowParseError(ValueError):
    """Raised when a workflow YAML file cannot be safely parsed into job spans."""


def _is_valid_oid(oid: str) -> bool:
    return bool(_OID_RE.match(oid)) and set(oid) != {"0"}


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def parse_workflow_job_spans(workflow_text: str) -> tuple[JobSpan, ...]:
    """Parse top-level `jobs:` entries into 1-indexed inclusive `JobSpan` records.

    Raises `WorkflowParseError` on missing/duplicate `jobs:`, duplicate job IDs,
    tabs at structural indentation levels, or malformed 2-space entries under
    `jobs:`.
    """
    lines = workflow_text.splitlines()
    jobs_start: int | None = None
    jobs_end: int = len(lines)
    raw_jobs: list[tuple[str, int]] = []
    seen_jobs: set[str] = set()

    in_jobs = False
    block_scalar_parent_indent: int | None = None
    block_scalar_search = _BLOCK_SCALAR_RE.search
    jobs_key_match = _JOBS_KEY_RE.match
    job_id_match = _JOB_ID_RE.match

    for lineno, line in enumerate(lines, 1):
        lstrip_spaces = line.lstrip(" ")
        if not lstrip_spaces:
            continue

        first_ch = lstrip_spaces[0]
        if first_ch == "\t":
            if not lstrip_spaces.strip():
                continue
            raise WorkflowParseError(f"Tab indentation at line {lineno}")
        if first_ch in "\r\v\f" and not lstrip_spaces.strip():
            continue

        indent = len(line) - len(lstrip_spaces)

        if block_scalar_parent_indent is not None:
            if indent > block_scalar_parent_indent:
                continue
            block_scalar_parent_indent = None

        if first_ch == "#":
            continue

        if indent == 0:
            if jobs_key_match(line):
                if jobs_start is not None:
                    raise WorkflowParseError(f"Duplicate top-level jobs: at line {lineno}")
                jobs_start = lineno
                in_jobs = True
                continue
            if line.startswith("jobs:"):
                raise WorkflowParseError(f"Inline or malformed jobs: entry at line {lineno}")
            if in_jobs:
                jobs_end = lineno - 1
                in_jobs = False
            if ("|" in lstrip_spaces or ">" in lstrip_spaces) and ":" in lstrip_spaces and block_scalar_search(lstrip_spaces):
                block_scalar_parent_indent = 0
            continue

        if not in_jobs:
            if ("|" in lstrip_spaces or ">" in lstrip_spaces) and ":" in lstrip_spaces and block_scalar_search(lstrip_spaces):
                block_scalar_parent_indent = indent
            continue

        if indent == 1:
            raise WorkflowParseError(f"Unexpected 1-space indentation under jobs: at line {lineno}")

        if indent == 2:
            match = job_id_match(line)
            if match is None:
                raise WorkflowParseError(f"Malformed job header under jobs: at line {lineno}")
            job_id = match.group(1)
            if job_id in seen_jobs:
                raise WorkflowParseError(f"Duplicate job ID {job_id!r} at line {lineno}")
            seen_jobs.add(job_id)
            raw_jobs.append((job_id, lineno))
            continue

        if not raw_jobs:
            raise WorkflowParseError(f"Content under jobs: before first job at line {lineno}")

        if ("|" in lstrip_spaces or ">" in lstrip_spaces) and ":" in lstrip_spaces and block_scalar_search(lstrip_spaces):
            block_scalar_parent_indent = indent

    if jobs_start is None or not raw_jobs:
        raise WorkflowParseError("No top-level jobs: definitions found")

    spans: list[JobSpan] = []
    for idx, (job_id, start_line) in enumerate(raw_jobs):
        end_line = raw_jobs[idx + 1][1] - 1 if idx + 1 < len(raw_jobs) else jobs_end
        # Exclude trailing column-0 comments so top-level comment edits fail closed.
        while end_line > start_line and lines[end_line - 1].startswith("#"):
            end_line -= 1
        spans.append(JobSpan(job_id=job_id, start_line=start_line, end_line=end_line))

    return tuple(spans)


def extract_workflow_job_ids(workflow_text: str) -> tuple[str, ...]:
    """Return top-level job IDs from `workflow_text` in definition order."""
    return tuple(span.job_id for span in parse_workflow_job_spans(workflow_text))


def _find_job_for_line(spans: tuple[JobSpan, ...], lineno: int, lines: list[str]) -> str | None:
    if lineno < 1 or lineno > len(lines):
        return None
    # Column-0 comments are treated as outside any individual job.
    if lines[lineno - 1].startswith("#"):
        return None
    for span in spans:
        if span.start_line <= lineno <= span.end_line:
            return span.job_id
    return None


def parse_unified_diff_hunks(diff_text: str) -> tuple[DiffHunk, ...]:
    """Parse `git diff -U0` hunk headers; raises `WorkflowParseError` on unsafe diffs."""
    if not diff_text.strip():
        raise WorkflowParseError("Empty diff output")

    hunks: list[DiffHunk] = []
    for line in diff_text.splitlines():
        if line.startswith(
            ("Binary files ", "GIT binary patch", "new file mode ", "deleted file mode ", "rename from ", "rename to ")
        ):
            raise WorkflowParseError(f"Unsupported diff header: {line}")
        if line.startswith("@@ "):
            match = _HUNK_RE.match(line)
            if match is None:
                raise WorkflowParseError(f"Malformed hunk header: {line}")
            old_start = int(match.group(1))
            old_count = 1 if match.group(2) is None else int(match.group(2))
            new_start = int(match.group(3))
            new_count = 1 if match.group(4) is None else int(match.group(4))
            hunks.append(
                DiffHunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                )
            )

    if not hunks:
        raise WorkflowParseError("No diff hunks found")
    return tuple(hunks)


def _parse_or_get_spans(
    workflow_text: str,
    span_cache: MutableMapping[str, tuple[JobSpan, ...]] | None,
    cache_key: str | None = None,
) -> tuple[JobSpan, ...]:
    if span_cache is None:
        return parse_workflow_job_spans(workflow_text)
    key = cache_key or f"sha256:{hashlib.sha256(workflow_text.encode('utf-8')).hexdigest()}"
    cached = span_cache.get(key)
    if cached is not None:
        return cached
    spans = parse_workflow_job_spans(workflow_text)
    span_cache[key] = spans
    return spans


def classify_workflow_diff_texts(
    base_text: str,
    head_text: str,
    diff_text: str,
    *,
    job_scope_map: dict[str, tuple[str, ...] | None] = CHECK_WORKFLOW_JOB_SCOPE_MAP,
    span_cache: MutableMapping[str, tuple[JobSpan, ...]] | None = None,
    base_cache_key: str | None = None,
    head_cache_key: str | None = None,
) -> WorkflowDiffResult:
    """Classify a workflow diff given base text, head text, and unified `-U0` diff."""
    try:
        base_spans = _parse_or_get_spans(base_text, span_cache, base_cache_key)
        head_spans = _parse_or_get_spans(head_text, span_cache, head_cache_key)
        hunks = parse_unified_diff_hunks(diff_text)
    except WorkflowParseError as exc:
        return WorkflowDiffResult(
            fail_closed=True,
            touched_jobs=(),
            flags=frozenset(),
            reason=str(exc),
        )

    base_lines = base_text.splitlines()
    head_lines = head_text.splitlines()
    touched_jobs: set[str] = set()
    job_hunks: dict[str, list[DiffHunk]] = {}
    cross_job_touched: set[str] = set()

    for hunk in hunks:
        hunk_jobs: set[str] = set()
        if hunk.old_count > 0:
            for lineno in range(hunk.old_start, hunk.old_start + hunk.old_count):
                job_id = _find_job_for_line(base_spans, lineno, base_lines)
                if job_id is None:
                    return WorkflowDiffResult(
                        fail_closed=True,
                        touched_jobs=(),
                        flags=frozenset(),
                        reason=f"Base line {lineno} is outside mapped job spans",
                    )
                touched_jobs.add(job_id)
                hunk_jobs.add(job_id)
        if hunk.new_count > 0:
            for lineno in range(hunk.new_start, hunk.new_start + hunk.new_count):
                job_id = _find_job_for_line(head_spans, lineno, head_lines)
                if job_id is None:
                    return WorkflowDiffResult(
                        fail_closed=True,
                        touched_jobs=(),
                        flags=frozenset(),
                        reason=f"Head line {lineno} is outside mapped job spans",
                    )
                touched_jobs.add(job_id)
                hunk_jobs.add(job_id)
        if len(hunk_jobs) == 1:
            job_hunks.setdefault(next(iter(hunk_jobs)), []).append(hunk)
        else:
            cross_job_touched.update(hunk_jobs)

    if not touched_jobs:
        return WorkflowDiffResult(
            fail_closed=True,
            touched_jobs=(),
            flags=frozenset(),
            reason="No job spans matched diff hunks",
        )

    base_span_map = {s.job_id: s for s in base_spans}
    head_span_map = {s.job_id: s for s in head_spans}
    flags: set[str] = set(ALWAYS_ENABLED_FLAGS)
    sorted_jobs = tuple(sorted(touched_jobs))
    for job_id in sorted_jobs:
        if job_id not in job_scope_map:
            return WorkflowDiffResult(
                fail_closed=True,
                touched_jobs=sorted_jobs,
                flags=frozenset(),
                reason=f"Unmapped job ID {job_id!r}",
            )
        mapped_flags = job_scope_map[job_id]
        if mapped_flags is None:
            if job_id == "scope":
                sub_flags = (
                    None
                    if job_id in cross_job_touched
                    else classify_scope_hunks(
                        base_lines,
                        head_lines,
                        base_span_map.get("scope"),
                        head_span_map.get("scope"),
                        job_hunks.get("scope", []),
                        SCOPE_OUTPUT_FLAG_MAP,
                    )
                )
                if not sub_flags:
                    return WorkflowDiffResult(
                        fail_closed=True,
                        touched_jobs=sorted_jobs,
                        flags=frozenset(),
                        reason="Fail-closed edit in 'scope' outside allowlisted outputs",
                    )
                mapped_flags = tuple(sorted(sub_flags))
            elif job_id in PLATFORM_GATE_FALLBACK_FLAGS:
                sub_flags = (
                    None
                    if job_id in cross_job_touched
                    else classify_gate_hunks(
                        base_lines,
                        head_lines,
                        job_hunks.get(job_id, []),
                        job_scope_map,
                        SCOPE_OUTPUT_FLAG_MAP,
                        VALID_SCOPE_FLAGS,
                    )
                )
                mapped_flags = (
                    tuple(sorted(sub_flags))
                    if sub_flags
                    else PLATFORM_GATE_FALLBACK_FLAGS[job_id]
                )
            else:
                return WorkflowDiffResult(
                    fail_closed=True,
                    touched_jobs=sorted_jobs,
                    flags=frozenset(),
                    reason=f"Fail-closed job ID {job_id!r}",
                )
        for flag in mapped_flags:
            if flag not in VALID_SCOPE_FLAGS:
                return WorkflowDiffResult(
                    fail_closed=True,
                    touched_jobs=sorted_jobs,
                    flags=frozenset(),
                    reason=f"Invalid scope flag {flag!r} for job {job_id!r}",
                )
            flags.add(flag)

    return WorkflowDiffResult(
        fail_closed=False,
        touched_jobs=sorted_jobs,
        flags=frozenset(flags),
    )


def _run_git(
    repo_root: Path, args: Iterable[str], *, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_root,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        check=False,
    )


def _read_git_blobs_batch_with_oids(repo_root: Path, specs: Sequence[str]) -> list[tuple[str, str]] | None:
    """Read multiple git blobs and their OIDs in a single `git cat-file --batch` subprocess."""
    payload = "".join(f"{spec}\n" for spec in specs).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=repo_root,
        input=payload,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout
    pos = 0
    total = len(raw)
    blobs: list[tuple[str, str]] = []
    for _ in specs:
        nl = raw.find(b"\n", pos)
        if nl < 0:
            return None
        parts = raw[pos:nl].split()
        if len(parts) != 3 or parts[1] != b"blob":
            return None
        try:
            oid = parts[0].decode("ascii")
            size = int(parts[2])
        except (UnicodeDecodeError, ValueError):
            return None
        start = nl + 1
        end = start + size
        if size < 0 or end >= total or raw[end : end + 1] != b"\n":
            return None
        blob_bytes = raw[start:end]
        if b"\x00" in blob_bytes:
            return None
        blobs.append((oid, blob_bytes.decode("utf-8", errors="strict")))
        pos = end + 1
    if pos != total:
        return None
    return blobs


def _read_git_blobs_batch(repo_root: Path, specs: Sequence[str]) -> list[str] | None:
    """Read multiple git blobs in a single `git cat-file --batch` subprocess."""
    blobs = _read_git_blobs_batch_with_oids(repo_root, specs)
    return None if blobs is None else [text for _, text in blobs]


def _format_unified_range(start: int, stop: int) -> str:
    length = stop - start
    if length == 1:
        return str(start + 1)
    return f"{start if length == 0 else start + 1},{length}"


def _compute_unified0_diff(base_text: str, head_text: str, workflow_path: str) -> str:
    """Compute unified-0 hunk headers in-process, matching git's downward hunk compaction."""
    base_lines = base_text.splitlines()
    head_lines = head_text.splitlines()
    if base_lines == head_lines:
        return ""
    n_base, n_head = len(base_lines), len(head_lines)
    prefix = 0
    lim = min(n_base, n_head)
    while prefix < lim and base_lines[prefix] == head_lines[prefix]:
        prefix += 1
    suffix = 0
    lim_s = min(n_base - prefix, n_head - prefix)
    while suffix < lim_s and base_lines[n_base - 1 - suffix] == head_lines[n_head - 1 - suffix]:
        suffix += 1
    base_mid = base_lines[prefix : n_base - suffix]
    head_mid = head_lines[prefix : n_head - suffix]
    if not base_mid or not head_mid:
        raw_hunks = [(prefix, n_base - suffix, prefix, n_head - suffix)]
    else:
        sm = difflib.SequenceMatcher(None, base_mid, head_mid, autojunk=False)
        raw_hunks = [
            (g[0][1] + prefix, g[-1][2] + prefix, g[0][3] + prefix, g[-1][4] + prefix)
            for g in sm.get_grouped_opcodes(0)
        ]
    if not raw_hunks:
        return ""
    out = [f"--- a/{workflow_path}", f"+++ b/{workflow_path}"]
    for idx, (i1, i2, j1, j2) in enumerate(raw_hunks):
        next_i1 = raw_hunks[idx + 1][0] if idx + 1 < len(raw_hunks) else n_base
        next_j1 = raw_hunks[idx + 1][2] if idx + 1 < len(raw_hunks) else n_head
        if i1 == i2 and j1 < j2:
            while j2 < next_j1 and head_lines[j1] == head_lines[j2]:
                i1 += 1
                i2 += 1
                j1 += 1
                j2 += 1
        elif j1 == j2 and i1 < i2:
            while i2 < next_i1 and base_lines[i1] == base_lines[i2]:
                i1 += 1
                i2 += 1
                j1 += 1
                j2 += 1
        out.append(f"@@ -{_format_unified_range(i1, i2)} +{_format_unified_range(j1, j2)} @@")
    return "\n".join(out) + "\n"


def classify_staged_workflow_diff(
    repo_root: Path,
    *,
    workflow_path: str = DEFAULT_WORKFLOW_PATH,
    job_scope_map: dict[str, tuple[str, ...] | None] = CHECK_WORKFLOW_JOB_SCOPE_MAP,
    git_index_file: str | None = None,
    span_cache: MutableMapping[str, tuple[JobSpan, ...]] | None = None,
) -> WorkflowDiffResult:
    """Inspect the staged git diff for `workflow_path` (`HEAD` vs index).

    Preserves the caller's git environment (including `GIT_INDEX_FILE`) so
    partial commits (`git commit <path>`, `git add -p`) classify the exact
    staged index blob rather than the working tree.
    """
    git_env: dict[str, str] | None = None
    if git_index_file is not None:
        git_env = {k: v for k, v in os.environ.items() if k != "GIT_INDEX_FILE"}
        if git_index_file:
            git_env["GIT_INDEX_FILE"] = git_index_file
    try:
        head_check = _run_git(repo_root, ["rev-parse", "--verify", "-q", "HEAD"], env=git_env)
        if head_check.returncode != 0:
            return WorkflowDiffResult(
                fail_closed=True,
                touched_jobs=(),
                flags=frozenset(),
                reason="Unable to resolve HEAD for staged diff",
            )
        base_blob = _run_git(repo_root, ["show", f"HEAD:{workflow_path}"], env=git_env)
        head_blob = _run_git(repo_root, ["show", f":{workflow_path}"], env=git_env)
        diff_proc = _run_git(
            repo_root,
            [
                "diff",
                "--cached",
                "--unified=0",
                "--no-renames",
                "--no-ext-diff",
                "--",
                workflow_path,
            ],
            env=git_env,
        )
    except (OSError, UnicodeDecodeError) as exc:
        return WorkflowDiffResult(
            fail_closed=True,
            touched_jobs=(),
            flags=frozenset(),
            reason=f"Git read error: {exc}",
        )

    if base_blob.returncode != 0 or head_blob.returncode != 0 or diff_proc.returncode != 0:
        return WorkflowDiffResult(
            fail_closed=True,
            touched_jobs=(),
            flags=frozenset(),
            reason="Git show or cached diff failed",
        )

    return classify_workflow_diff_texts(
        base_blob.stdout,
        head_blob.stdout,
        diff_proc.stdout,
        job_scope_map=job_scope_map,
        span_cache=span_cache,
    )


def classify_git_workflow_diff(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    event_name: str | None = None,
    *,
    diff_mode: str | None = None,
    workflow_path: str = DEFAULT_WORKFLOW_PATH,
    job_scope_map: dict[str, tuple[str, ...] | None] = CHECK_WORKFLOW_JOB_SCOPE_MAP,
    span_cache: MutableMapping[str, tuple[JobSpan, ...]] | None = None,
) -> WorkflowDiffResult:
    """Inspect a git diff for `workflow_path` between `base_sha` and `head_sha`."""
    if not _is_valid_oid(base_sha) or not _is_valid_oid(head_sha):
        return WorkflowDiffResult(fail_closed=True, touched_jobs=(), flags=frozenset(), reason="Invalid base or head SHA")

    if diff_mode is not None:
        if diff_mode == "three-dot":
            mb = _run_git(repo_root, ["merge-base", base_sha, head_sha])
            effective_base = mb.stdout.strip()
            if mb.returncode != 0 or not _is_valid_oid(effective_base):
                return WorkflowDiffResult(fail_closed=True, touched_jobs=(), flags=frozenset(), reason="Unable to resolve merge-base for three-dot diff")
        elif diff_mode == "two-dot":
            effective_base = base_sha
        else:
            return WorkflowDiffResult(fail_closed=True, touched_jobs=(), flags=frozenset(), reason=f"Unsupported diff_mode {diff_mode!r}")
    elif event_name == "pull_request":
        mb = _run_git(repo_root, ["merge-base", base_sha, head_sha])
        effective_base = mb.stdout.strip()
        if mb.returncode != 0 or not _is_valid_oid(effective_base):
            return WorkflowDiffResult(fail_closed=True, touched_jobs=(), flags=frozenset(), reason="Unable to resolve merge-base for pull_request diff")
    elif event_name == "push":
        anc = _run_git(repo_root, ["merge-base", "--is-ancestor", base_sha, head_sha])
        if anc.returncode != 0:
            return WorkflowDiffResult(fail_closed=True, touched_jobs=(), flags=frozenset(), reason="base_sha is not an ancestor of head_sha for push diff")
        effective_base = base_sha
    else:
        return WorkflowDiffResult(fail_closed=True, touched_jobs=(), flags=frozenset(), reason=f"Unsupported event_name {event_name!r}")

    try:
        blobs = _read_git_blobs_batch_with_oids(
            repo_root,
            (f"{effective_base}:{workflow_path}", f"{head_sha}:{workflow_path}"),
        )
    except (OSError, UnicodeDecodeError) as exc:
        return WorkflowDiffResult(
            fail_closed=True,
            touched_jobs=(),
            flags=frozenset(),
            reason=f"Git read error: {exc}",
        )

    if blobs is None:
        return WorkflowDiffResult(
            fail_closed=True,
            touched_jobs=(),
            flags=frozenset(),
            reason="Git cat-file batch read failed",
        )

    (base_oid, base_text), (head_oid, head_text) = blobs
    diff_text = _compute_unified0_diff(base_text, head_text, workflow_path)
    return classify_workflow_diff_texts(
        base_text,
        head_text,
        diff_text,
        job_scope_map=job_scope_map,
        span_cache=span_cache,
        base_cache_key=f"blob:{base_oid}",
        head_cache_key=f"blob:{head_oid}",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify touched `.github/workflows/check.yml` jobs into CI scope flags."
    )
    parser.add_argument("--repo-root", default=".", help="Path to git repository root.")
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Diff HEAD against the staged index blob (preserving GIT_INDEX_FILE).",
    )
    parser.add_argument("--base-sha", default=None, help="Base commit SHA.")
    parser.add_argument("--head-sha", default=None, help="Head commit SHA.")
    parser.add_argument(
        "--event-name",
        default=None,
        help="GitHub Actions event name (pull_request or push).",
    )
    parser.add_argument(
        "--diff-mode",
        choices=("two-dot", "three-dot"),
        default=None,
        help="Commit-range diff mode (two-dot for base..head, three-dot for base...head).",
    )
    parser.add_argument(
        "--workflow-path",
        default=DEFAULT_WORKFLOW_PATH,
        help=f"Repo-relative workflow path (default: {DEFAULT_WORKFLOW_PATH}).",
    )
    args = parser.parse_args(argv)

    if args.staged:
        if any(v is not None for v in (args.base_sha, args.head_sha, args.event_name, args.diff_mode)):
            parser.error("--staged cannot be combined with --base-sha, --head-sha, --event-name, or --diff-mode")
        result = classify_staged_workflow_diff(
            Path(args.repo_root),
            workflow_path=args.workflow_path,
        )
    else:
        if not args.base_sha or not args.head_sha:
            parser.error("--base-sha and --head-sha are required unless --staged is set")
        if args.diff_mode is None and args.event_name is None:
            parser.error("either --diff-mode or --event-name is required unless --staged is set")
        if args.diff_mode is not None and args.event_name is not None:
            parser.error("--diff-mode and --event-name cannot both be set")
        result = classify_git_workflow_diff(
            Path(args.repo_root),
            args.base_sha,
            args.head_sha,
            args.event_name,
            diff_mode=args.diff_mode,
            workflow_path=args.workflow_path,
        )
    if result.fail_closed:
        print("fail_closed=true")
        return 0

    print("fail_closed=false")
    for flag in sorted(result.flags):
        print(f"{flag}=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
