"""Workflow contract validator for live scripts/prune-gha-target-caches.py jobs."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import extract_indented_block, strip_yaml_scalar
except ModuleNotFoundError:
    from harness_helpers import extract_indented_block, strip_yaml_scalar

EXPECTED_PRUNE_CONCURRENCY_GROUP = "prune-target-caches-${{ github.ref }}"
EXPECTED_PRUNE_ISOLATED_CONCURRENCY_GROUP = "prune-target-caches-${{ github.run_id }}"
ISOLATED_PRUNE_WORKFLOWS = frozenset(
    {
        ".github/workflows/check.yml",
        ".github/workflows/codeql.yml",
    }
)
EXPECTED_PRUNE_CANCEL_IN_PROGRESS = "false"
EXPECTED_PRUNE_HEAD_ENV = "${{ github.sha }}"
EXPECTED_PRUNE_HEAD_FLAG = '--expected-head "$EXPECTED_HEAD"'
PRUNER_SCRIPT = "scripts/prune-gha-target-caches.py"
_DRY_RUN_FLAG_RE = re.compile(r"(?:^|\s)--dry-run(?:\s|$)")


def _parse_job_concurrency(job_block: list[str]) -> tuple[str | None, str | None]:
    for idx, line in enumerate(job_block):
        if not re.match(r"^    concurrency:\s*", line):
            continue
        after_colon = line.split(":", 1)[1].strip()
        if after_colon and not after_colon.startswith("#"):
            return strip_yaml_scalar(after_colon), None
        sub_block = extract_indented_block(job_block, idx, 4)
        group_val: str | None = None
        cancel_val: str | None = None
        for sub_line in sub_block:
            stripped = sub_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key_match = re.match(r"^\s*(group|cancel-in-progress):\s*(?P<value>.+?)\s*$", sub_line)
            if not key_match:
                continue
            val = strip_yaml_scalar(key_match.group("value"))
            if key_match.group(1) == "group":
                group_val = val
            else:
                cancel_val = val
        return group_val, cancel_val
    return None, None


def _iter_job_steps(job_block: list[str]) -> list[tuple[str | None, dict[str, str], str | None]]:
    steps: list[tuple[str | None, dict[str, str], str | None]] = []
    idx = 0
    while idx < len(job_block):
        steps_match = re.match(r"^(?P<indent> *)steps:\s*(?:#.*)?$", job_block[idx])
        if not steps_match:
            idx += 1
            continue
        steps_indent = len(steps_match.group("indent"))
        block_lines = extract_indented_block(job_block, idx, steps_indent)
        item_indent: int | None = None
        for b_line in block_lines:
            stripped = b_line.strip()
            if stripped and not stripped.startswith("#"):
                item_indent = len(b_line) - len(b_line.lstrip(" "))
                break
        if item_indent is None:
            idx += 1
            continue
        item_prefix = " " * item_indent + "- "
        b_idx = 0
        while b_idx < len(block_lines):
            if not block_lines[b_idx].startswith(item_prefix):
                b_idx += 1
                continue
            step_lines = [block_lines[b_idx]]
            b_idx += 1
            while b_idx < len(block_lines):
                nxt = block_lines[b_idx]
                stripped = nxt.strip()
                if stripped and not stripped.startswith("#"):
                    if len(nxt) - len(nxt.lstrip(" ")) <= item_indent:
                        break
                step_lines.append(nxt)
                b_idx += 1
            steps.append(_parse_step_env_and_run(step_lines, item_indent))
        idx += 1 + len(block_lines)
    return steps


def _parse_step_env_and_run(
    step_lines: list[str],
    item_indent: int,
) -> tuple[str | None, dict[str, str], str | None]:
    field_indent = item_indent + 2
    normalized = [" " * field_indent + step_lines[0][field_indent:], *step_lines[1:]]
    name: str | None = None
    env_map: dict[str, str] = {}
    run_val: str | None = None
    i = 0
    while i < len(normalized):
        line = normalized[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or len(line) - len(line.lstrip(" ")) != field_indent:
            i += 1
            continue
        key_match = re.match(r"^ *(?P<key>[A-Za-z0-9_-]+):(?P<rest>.*)$", line)
        if not key_match:
            i += 1
            continue
        key = key_match.group("key")
        rest = key_match.group("rest").strip()
        if key == "name":
            name = strip_yaml_scalar(rest)
        elif key == "run":
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                run_block = extract_indented_block(normalized, i, field_indent)
                run_val = "\n".join(s.strip() for s in run_block if s.strip())
                i += 1 + len(run_block)
                continue
            run_val = strip_yaml_scalar(rest)
        elif key == "env":
            env_block = extract_indented_block(normalized, i, field_indent)
            for e_line in env_block:
                e_stripped = e_line.strip()
                if not e_stripped or e_stripped.startswith("#"):
                    continue
                e_match = re.match(r"^ *(?P<ekey>[A-Za-z0-9_]+):(?P<erest>.*)$", e_line)
                if e_match:
                    env_map[e_match.group("ekey")] = strip_yaml_scalar(e_match.group("erest"))
            i += 1 + len(env_block)
            continue
        i += 1
    return name, env_map, run_val


def validate_live_cache_pruner_jobs(rel_path: str, text: str) -> tuple[list[str], list[str]]:
    """Return (live_job_labels, violations) for non-dry-run prune-gha-target-caches.py jobs."""
    lines = text.splitlines()
    jobs_idx = next((i for i, line in enumerate(lines) if re.match(r"^jobs:\s*(?:#.*)?$", line)), None)
    if jobs_idx is None:
        return [], []
    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    live_jobs: list[str] = []
    violations: list[str] = []
    for idx, line in enumerate(jobs_block):
        job_match = re.match(r"^  (?P<job_id>[A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
        if not job_match:
            continue
        job_id = job_match.group("job_id")
        job_block = extract_indented_block(jobs_block, idx, 2)
        group_val, cancel_val = _parse_job_concurrency(job_block)
        job_has_live_pruner = False
        for step_name, env_map, run_val in _iter_job_steps(job_block):
            if not run_val or PRUNER_SCRIPT not in run_val or _DRY_RUN_FLAG_RE.search(run_val):
                continue
            job_has_live_pruner = True
            label = f"{rel_path}:{job_id}" + (f" ({step_name})" if step_name else "")
            expected_group = (
                EXPECTED_PRUNE_ISOLATED_CONCURRENCY_GROUP
                if rel_path in ISOLATED_PRUNE_WORKFLOWS
                else EXPECTED_PRUNE_CONCURRENCY_GROUP
            )
            if group_val != expected_group:
                violations.append(
                    f"{label}: live cache pruner must set concurrency.group to "
                    f"{expected_group!r}, got {group_val!r}"
                )
            if cancel_val != EXPECTED_PRUNE_CANCEL_IN_PROGRESS:
                violations.append(
                    f"{label}: live cache pruner must set concurrency.cancel-in-progress to "
                    f"{EXPECTED_PRUNE_CANCEL_IN_PROGRESS!r}, got {cancel_val!r}"
                )
            expected_head_env = env_map.get("EXPECTED_HEAD")
            if expected_head_env != EXPECTED_PRUNE_HEAD_ENV:
                violations.append(
                    f"{label}: live cache pruner step must set env.EXPECTED_HEAD to "
                    f"{EXPECTED_PRUNE_HEAD_ENV!r}, got {expected_head_env!r}"
                )
            if EXPECTED_PRUNE_HEAD_FLAG not in run_val:
                violations.append(
                    f"{label}: live cache pruner step must pass {EXPECTED_PRUNE_HEAD_FLAG} "
                    f"to {PRUNER_SCRIPT}"
                )
        if job_has_live_pruner:
            live_jobs.append(f"{rel_path}:{job_id}")
    return live_jobs, violations


def assert_all_workflows_guard_live_cache_pruner_jobs(
    test_case: unittest.TestCase,
    root: Path,
) -> None:
    workflows_dir = root / ".github" / "workflows"
    workflow_files = sorted(workflows_dir.glob("*.yml"))
    test_case.assertTrue(workflow_files, "expected workflow YAML files under .github/workflows")
    live_jobs: list[str] = []
    all_violations: list[str] = []
    for path in workflow_files:
        rel_path = path.relative_to(root).as_posix()
        found_jobs, violations = validate_live_cache_pruner_jobs(
            rel_path,
            path.read_text(encoding="utf-8"),
        )
        live_jobs.extend(found_jobs)
        all_violations.extend(violations)
    expected_live_jobs = {
        ".github/workflows/bencher.yml:prune_caches",
        ".github/workflows/check.yml:prune_target_caches",
        ".github/workflows/codeql.yml:prune_caches",
        ".github/workflows/spannercg-scip-index.yml:prune_caches",
    }
    test_case.assertTrue(
        expected_live_jobs.issubset(live_jobs),
        f"missing expected live cache pruner jobs: {sorted(expected_live_jobs - set(live_jobs))}",
    )
    test_case.assertEqual(all_violations, [], "\n".join(all_violations))


def assert_cache_pruner_validator_rejects_unguarded_live_jobs(
    test_case: unittest.TestCase,
) -> None:
    unguarded_yaml = (
        "jobs:\n"
        "  prune_unguarded:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Prune without guards\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "        run: python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1\n"
        "  prune_wrong_concurrency:\n"
        "    concurrency:\n"
        "      group: wrong-group-${{ github.ref }}\n"
        "      cancel-in-progress: true\n"
        "    steps:\n"
        "      - name: Prune with wrong concurrency\n"
        "        env:\n"
        "          EXPECTED_HEAD: ${{ github.sha }}\n"
        '        run: python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --expected-head "$EXPECTED_HEAD"\n'
        "  prune_dry_run:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Dry-run prune\n"
        "        run: python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --dry-run\n"
    )
    live_jobs, violations = validate_live_cache_pruner_jobs(
        ".github/workflows/synthetic.yml",
        unguarded_yaml,
    )
    test_case.assertEqual(
        live_jobs,
        [
            ".github/workflows/synthetic.yml:prune_unguarded",
            ".github/workflows/synthetic.yml:prune_wrong_concurrency",
        ],
    )
    joined = "\n".join(violations)
    test_case.assertIn("concurrency.group", joined)
    test_case.assertIn("concurrency.cancel-in-progress", joined)
    test_case.assertIn("env.EXPECTED_HEAD", joined)
    test_case.assertIn(EXPECTED_PRUNE_HEAD_FLAG, joined)
    test_case.assertNotIn("prune_dry_run", joined)
