"""YAML parsing and test helpers shared by scripts/automation/test_required_checks.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any

try:
    from scripts.automation import ruleset_sync
    from scripts.automation.harness_helpers import (
        extract_indented_block,
        serve_http_server,
        strip_yaml_scalar,
    )
except ModuleNotFoundError:
    from harness_helpers import (
        extract_indented_block,
        serve_http_server,
        strip_yaml_scalar,
    )
    import ruleset_sync


def extract_mergify_block(text: str, section_name: str) -> list[str]:
    lines = text.splitlines()
    pattern = re.compile(rf"^(?P<indent>\s*){re.escape(section_name)}:\s*(?:#.*)?$")
    for idx, line in enumerate(lines):
        match = pattern.match(line)
        if match:
            return extract_indented_block(lines, idx, len(match.group("indent")))
    raise AssertionError(f"missing {section_name} section in .mergify.yml")


def extract_mergify_queue_rules(text: str) -> dict[str, str]:
    block = extract_mergify_block(text, "queue_rules")
    rules: dict[str, str] = {}
    for idx, line in enumerate(block):
        match = re.fullmatch(r"  - name: (.+)", line)
        if match:
            name = strip_yaml_scalar(match.group(1))
            if name in rules:
                raise AssertionError(f"duplicate queue rule {name!r} in .mergify.yml")
            rules[name] = "\n".join(extract_indented_block(block, idx, 2))
        elif line.strip() and not line.lstrip().startswith("#") and not line.startswith("    "):
            raise AssertionError(f"unexpected queue_rules entry in .mergify.yml: {line!r}")
    if not rules:
        raise AssertionError("no queue rules in .mergify.yml")
    return rules


def extract_mergify_conditions(text: str, section_name: str) -> list[str]:
    items = [
        line for line in extract_mergify_block(text, section_name)
        if line.lstrip().startswith("- ")
    ]
    if not items:
        return []
    item_indent = min(len(line) - len(line.lstrip()) for line in items)
    return [
        strip_yaml_scalar(line[item_indent + 2 :])
        for line in items
        if line[item_indent:].startswith("- ")
    ]


def extract_mergify_check_names(conditions: list[str]) -> list[str]:
    names: list[str] = []
    for cond in conditions:
        match = re.match(r"^check-success\s*=\s*(.+)$", cond)
        if match:
            names.append(match.group(1).strip())
    return names


def assert_mergify_queue_policy(test_case: Any, text: str) -> None:
    rules = extract_mergify_queue_rules(text)
    test_case.assertEqual(list(rules), ["core-solo", "default"])
    test_case.assertRegex(rules["core-solo"], r"(?m)^    batch_size: 1$")
    queue_conditions = "\n".join(extract_mergify_block(rules["core-solo"], "queue_conditions"))
    test_case.assertEqual(
        extract_mergify_conditions(queue_conditions, "- or"),
        [
            "files~=^crates/pqvcs-kernel/",
            "files~=^crates/pqvcs-keystore/",
            "files=.github/workflows/check.yml",
            "files=.github/workflows/full-ci.yml",
            "files=.github/workflows/gitleaks.yml",
            "files=.github/workflows/privacy-guard.yml",
            "files=.github/workflows/trunk-integrity-guard.yml",
            "files=.mergify.yml",
        ],
    )
    batch_size = extract_mergify_block(rules["default"], "batch_size")
    test_case.assertEqual([line.strip() for line in batch_size], ["min: 1", "max: 6"])
    test_case.assertRegex(rules["default"], r"(?m)^    batch_max_wait_time: 3 min$")
    test_case.assertIn("  max_parallel_checks: 6", extract_mergify_block(text, "merge_queue"))
    test_case.assertNotRegex(text, r"(?m)^\s*allow_inplace_checks\s*:")
    test_case.assertNotRegex(text, r"(?m)^\s*disallow_checks_interruption_from_queues\s*:")


def assert_mergify_full_ci_guards(test_case: Any, text: str) -> None:
    expected_checks = (
        "full-ci / check (linux)",
        "full-ci / check (windows)",
        "full-ci / check (macos apple silicon)",
    )
    condition_sections = [
        (name, section, extract_mergify_conditions(rule, section))
        for name, rule in extract_mergify_queue_rules(text).items()
        for section in ("queue_conditions", "merge_conditions")
    ]
    condition_sections.append((
        "merge_protections",
        "success_conditions",
        extract_mergify_conditions(text, "success_conditions"),
    ))
    for name, section, conditions in condition_sections:
        with test_case.subTest(rule=name, section=section):
            negated_failures = [
                re.sub(r"\s*=\s*", "=", cond)
                for cond in conditions
                if re.match(r"^-check-failure\s*=", cond)
            ]
            for check_name in expected_checks:
                test_case.assertIn(
                    f"-check-failure={check_name}",
                    negated_failures,
                    f".mergify.yml {section} must block auto-merge when {check_name!r} fails",
                )


def extract_workflow_job_ids(text: str) -> list[str]:
    lines = text.splitlines()
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        raise AssertionError("missing top-level jobs: section in workflow")

    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    job_pattern = re.compile(r"^  (?P<job_id>[A-Za-z0-9_-]+):\s*(?:#.*)?$")
    job_ids: list[str] = []
    for line in jobs_block:
        match = job_pattern.match(line)
        if match:
            job_ids.append(match.group("job_id"))
    return job_ids


def extract_workflow_job_block(text: str, job_id: str) -> list[str]:
    lines = text.splitlines()
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        raise AssertionError("missing top-level jobs: section in workflow")

    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    job_pattern = re.compile(rf"^(?P<indent> +){re.escape(job_id)}:\s*(?:#.*)?$")
    for idx, line in enumerate(jobs_block):
        match = job_pattern.match(line)
        if not match:
            continue
        indent = len(match.group("indent"))
        if indent != 2:
            continue
        return extract_indented_block(jobs_block, idx, indent)
    raise AssertionError(f"missing job {job_id!r} in workflow")


def extract_job_property(job_block: list[str], key: str) -> str | None:
    pattern = re.compile(rf"^    {re.escape(key)}:\s*(?P<value>.+?)\s*$")
    for line in job_block:
        match = pattern.match(line)
        if match:
            return strip_yaml_scalar(match.group("value"))
    return None


_PERMISSION_LEVEL_RANK = {"none": 0, "read": 1, "write": 2}


def extract_job_permissions(job_block: list[str]) -> dict[str, str] | None:
    """Parse a job's `permissions:` mapping from a 4-space-indented job block."""
    header_re = re.compile(r"^    permissions:(?P<inline>.*)$")
    for idx, line in enumerate(job_block):
        match = header_re.match(line)
        if not match:
            continue
        inline = match.group("inline").split("#", 1)[0].strip()
        if inline == "{}":
            return {}
        if inline:
            raise AssertionError(
                f"unsupported shorthand job permissions value: {inline!r}"
            )
        block = extract_indented_block(job_block, idx, 4)
        permissions: dict[str, str] = {}
        for entry in block:
            cleaned = entry.split("#", 1)[0].strip()
            if not cleaned:
                continue
            kv = re.match(r"^(?P<scope>[A-Za-z0-9_-]+):\s*(?P<level>\S+)$", cleaned)
            if not kv:
                raise AssertionError(
                    f"could not parse job permission line: {entry!r}"
                )
            scope = kv.group("scope")
            level = strip_yaml_scalar(kv.group("level"))
            if level not in _PERMISSION_LEVEL_RANK:
                raise AssertionError(
                    f"unknown permission level {level!r} for scope {scope!r}"
                )
            permissions[scope] = level
        return permissions
    return None


def find_reusable_workflow_permission_gaps(
    caller_text: str,
    caller_job_id: str,
    callee_text: str,
    *,
    caller_name: str,
    callee_name: str,
) -> list[str]:
    """Return violations where callee job permissions exceed caller job permissions."""
    caller_job = extract_workflow_job_block(caller_text, caller_job_id)
    caller_perms = extract_job_permissions(caller_job)
    if caller_perms is None:
        return [
            f"{caller_name} job {caller_job_id!r} must declare a permissions: block "
            f"covering all job-level permissions in {callee_name}"
        ]

    gaps: list[str] = []
    for callee_job_id in extract_workflow_job_ids(callee_text):
        callee_job = extract_workflow_job_block(callee_text, callee_job_id)
        callee_perms = extract_job_permissions(callee_job)
        if not callee_perms:
            continue
        for scope, required_level in sorted(callee_perms.items()):
            granted_level = caller_perms.get(scope, "none")
            if _PERMISSION_LEVEL_RANK[granted_level] < _PERMISSION_LEVEL_RANK[required_level]:
                gaps.append(
                    f"{caller_name} job {caller_job_id!r} grants {scope}: {granted_level}, "
                    f"but {callee_name} job {callee_job_id!r} requires {scope}: {required_level}"
                )
    return gaps


def assert_reusable_workflow_permissions_superset(
    test_case: Any,
    caller_text: str,
    caller_job_id: str,
    callee_text: str,
    *,
    caller_name: str,
    callee_name: str,
) -> None:
    callee_jobs_with_perms = [
        job_id
        for job_id in extract_workflow_job_ids(callee_text)
        if extract_job_permissions(extract_workflow_job_block(callee_text, job_id))
    ]
    test_case.assertTrue(
        callee_jobs_with_perms,
        f"expected at least one job with permissions: in {callee_name}",
    )
    gaps = find_reusable_workflow_permission_gaps(
        caller_text,
        caller_job_id,
        callee_text,
        caller_name=caller_name,
        callee_name=callee_name,
    )
    test_case.assertEqual(gaps, [], "\n".join(gaps))


def assert_reusable_workflow_permission_gap_detection(test_case: Any) -> None:
    caller = (
        "name: Caller\non:\n  pull_request:\njobs:\n  call:\n"
        "    permissions:\n      actions: write\n      contents: read\n"
        "    uses: ./.github/workflows/callee.yml\n"
    )
    callee_bad = (
        "name: Callee\non:\n  workflow_call:\njobs:\n  a:\n"
        "    permissions:\n      actions: read\n      contents: write\n      packages: write\n"
    )
    gaps = find_reusable_workflow_permission_gaps(
        caller, "call", callee_bad, caller_name="caller.yml", callee_name="callee.yml"
    )
    test_case.assertEqual(len(gaps), 2)
    test_case.assertIn("contents: read", gaps[0])
    test_case.assertIn("packages: none", gaps[1])
    callee_ok = (
        "name: Callee\non:\n  workflow_call:\njobs:\n  a:\n"
        "    permissions:\n      actions: read\n      contents: read\n      packages: none\n"
    )
    test_case.assertEqual(
        find_reusable_workflow_permission_gaps(
            caller, "call", callee_ok, caller_name="caller.yml", callee_name="callee.yml"
        ),
        [],
    )


def extract_trigger_block(text: str, trigger_name: str) -> list[str]:
    lines = text.splitlines()
    on_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_idx = idx
            break
    if on_idx is None:
        raise AssertionError("missing top-level on: section in workflow")

    on_block = extract_indented_block(lines, on_idx, 0)
    trigger_pattern = re.compile(
        rf"^(?P<indent> +){re.escape(trigger_name)}:\s*(?:#.*)?$"
    )
    for idx, line in enumerate(on_block):
        match = trigger_pattern.match(line)
        if not match:
            continue
        return extract_indented_block(on_block, idx, len(match.group("indent")))
    raise AssertionError(f"missing {trigger_name} trigger under on:")


def extract_pull_request_trigger_block(text: str) -> list[str]:
    return extract_trigger_block(text, "pull_request")


def extract_trigger_paths(trigger_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+paths:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)paths:\s*(?:#.*)?$")
    for idx, line in enumerate(trigger_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            paths_block = extract_indented_block(
                trigger_block, idx, len(block_match.group("indent"))
            )
            paths: list[str] = []
            for item_line in paths_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    paths.append(strip_yaml_scalar(stripped[2:]))
            return paths
    return []


def extract_trigger_branches(pr_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+branches:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)branches:\s*(?:#.*)?$")
    for idx, line in enumerate(pr_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            branches_block = extract_indented_block(
                pr_block, idx, len(block_match.group("indent"))
            )
            branches: list[str] = []
            for item_line in branches_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    branches.append(strip_yaml_scalar(stripped[2:]))
            return branches
    return []


def extract_trigger_types(pr_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+types:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)types:\s*(?:#.*)?$")
    for idx, line in enumerate(pr_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            types_block = extract_indented_block(
                pr_block, idx, len(block_match.group("indent"))
            )
            types: list[str] = []
            for item_line in types_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    types.append(strip_yaml_scalar(stripped[2:]))
            return types
    return []


def has_path_filters(pr_block: list[str]) -> bool:
    for line in pr_block:
        if re.match(r"^\s+paths(?:-ignore)?:\s*", line):
            return True
    return False


def sample_compliant_ruleset() -> dict[str, Any]:
    return {
        "id": ruleset_sync.DEFAULT_RULESET_ID,
        "node_id": "RRS_example",
        "name": "main",
        "target": "branch",
        "source_type": "Repository",
        "source": ruleset_sync.DEFAULT_REPO,
        "enforcement": "active",
        "bypass_actors": [
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "always",
            }
        ],
        "conditions": {
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": [],
            }
        },
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": False,
                    "do_not_enforce_on_create": False,
                    "required_status_checks": [
                        {
                            "context": name,
                            "integration_id": ruleset_sync.GITHUB_ACTIONS_INTEGRATION_ID,
                        }
                        for name in ruleset_sync.EXPECTED_REQUIRED_CHECKS
                    ],
                },
            },
        ],
        "_links": {"self": {"href": "https://api.github.com/repos/danielrwhitaker/ordinality/rulesets/29454572"}},
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-12-20T00:00:00Z",
    }


def extract_workflow_step_script(job_text: str, step_name: str) -> tuple[str, str]:
    match = re.search(
        rf"^      - name: {re.escape(step_name)}\n"
        r"(.*?)"
        r"^        run: \|\n"
        r"(.*?)"
        r"(?=^      - (?:name|uses): |\Z)",
        job_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"could not extract run script for step {step_name!r}")
    step_header, run_block = match.group(1), match.group(2)
    script_lines = [
        line[10:] if line.startswith(" " * 10) else line
        for line in run_block.splitlines()
    ]
    return step_header, "\n".join(script_lines) + "\n"


def run_bash_script_with_mock_api(
    script: str,
    *,
    status_code: int,
    env_overrides: dict[str, str],
) -> tuple[subprocess.CompletedProcess[str], str, list[tuple[str, str | None]]]:
    requests_seen: list[tuple[str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            requests_seen.append((self.path, self.headers.get("Authorization")))
            raw = json.dumps({"status": status_code}).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with (
        serve_http_server(HTTPServer(("127.0.0.1", 0), Handler)) as server,
        tempfile.TemporaryDirectory() as tmpdir,
    ):
        summary_file = Path(tmpdir) / "step-summary.md"
        env = {
            **os.environ,
            "GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}",
            "GITHUB_REPOSITORY": ruleset_sync.DEFAULT_REPO,
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "PYTHON": sys.executable,
            **env_overrides,
        }
        proc = subprocess.run(
            ["bash", "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        summary_text = (
            summary_file.read_text(encoding="utf-8")
            if summary_file.exists()
            else ""
        )
        return proc, summary_text, requests_seen


def assert_ruleset_plan_preflight_behavior(test_case: Any, script: str) -> None:
    env_path = "/repos/Ordinality-Labs/ordinality/environments/ruleset-remediation"
    audit_tok = "audit-read-only-secret"
    proc_ok, summary_ok, reqs_ok = run_bash_script_with_mock_api(
        script,
        status_code=200,
        env_overrides={"RULESET_AUDIT_TOKEN": audit_tok, "GITHUB_TOKEN": ""},
    )
    test_case.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
    test_case.assertEqual(reqs_ok, [(env_path, f"Bearer {audit_tok}")])
    test_case.assertIn("ruleset-remediation", summary_ok)
    test_case.assertNotIn(audit_tok, proc_ok.stdout + proc_ok.stderr + summary_ok)

    proc_404, summary_404, _ = run_bash_script_with_mock_api(
        script,
        status_code=404,
        env_overrides={"RULESET_AUDIT_TOKEN": audit_tok, "GITHUB_TOKEN": ""},
    )
    test_case.assertEqual(proc_404.returncode, 0, proc_404.stderr)
    test_case.assertIn("::warning::", proc_404.stderr)
    for expected in (
        "ruleset-remediation",
        "Settings -> Environments",
        "Required reviewers",
        "docs/github-storefront-and-branch-hygiene.md",
        "ruleset_sync.py --apply --dry-run",
    ):
        test_case.assertIn(expected, summary_404)
    test_case.assertNotIn(audit_tok, proc_404.stdout + proc_404.stderr + summary_404)

    gh_tok = "fallback-github-token"
    proc_403, summary_403, reqs_403 = run_bash_script_with_mock_api(
        script,
        status_code=403,
        env_overrides={"RULESET_AUDIT_TOKEN": "  ", "GITHUB_TOKEN": gh_tok},
    )
    test_case.assertEqual(proc_403.returncode, 0, proc_403.stderr)
    test_case.assertEqual(reqs_403, [(env_path, f"Bearer {gh_tok}")])
    test_case.assertIn("::warning::", proc_403.stderr)
    test_case.assertIn("HTTP 403", summary_403)
    test_case.assertIn("docs/github-storefront-and-branch-hygiene.md", summary_403)


def assert_ruleset_apply_preflight_behavior(test_case: Any, script: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        for label, token_val in (("empty", ""), ("whitespace", "   \t  ")):
            with test_case.subTest(case=label):
                summary_file = Path(tmp) / f"summary-{label}.md"
                proc = subprocess.run(
                    ["bash", "-c", script],
                    env={
                        **os.environ,
                        "RULESET_SYNC_TOKEN": token_val,
                        "GITHUB_STEP_SUMMARY": str(summary_file),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                test_case.assertNotEqual(proc.returncode, 0)
                test_case.assertIn("::error::", proc.stderr)
                summary_text = summary_file.read_text(encoding="utf-8")
                for expected in (
                    "RULESET_SYNC_TOKEN",
                    "ruleset-remediation",
                    "Required reviewers",
                    "docs/github-storefront-and-branch-hygiene.md",
                ):
                    test_case.assertIn(expected, proc.stderr)
                    test_case.assertIn(expected, summary_text)

        summary_ok = Path(tmp) / "summary-ok.md"
        secret_value = "test-ruleset-sync-token-value"
        proc_ok = subprocess.run(
            ["bash", "-c", script],
            env={
                **os.environ,
                "RULESET_SYNC_TOKEN": secret_value,
                "GITHUB_STEP_SUMMARY": str(summary_ok),
            },
            capture_output=True,
            text=True,
            check=False,
        )
        test_case.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        test_case.assertNotIn(secret_value, proc_ok.stdout + proc_ok.stderr)
        test_case.assertFalse(summary_ok.exists())


_COUNT_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight"}


def assert_contributor_docs_align_with_queue_and_checks(test_case: Any, root: Path) -> None:
    try:
        from scripts.automation import trunk_fix_labeler
    except ModuleNotFoundError:
        import trunk_fix_labeler  # type: ignore[no-redef]
    mergify_text = (root / ".mergify.yml").read_text(encoding="utf-8")
    agents_text = (root / "AGENTS.md").read_text(encoding="utf-8")
    contributing_text = (root / "CONTRIBUTING.md").read_text(encoding="utf-8")
    expected_required_checks = ruleset_sync.EXPECTED_REQUIRED_CHECKS
    main_required_checks = trunk_fix_labeler.MAIN_REQUIRED_CHECKS
    pr_checks_docstring = trunk_fix_labeler.pr_passes_required_checks.__doc__
    rules = extract_mergify_queue_rules(mergify_text)
    core_batch_match = re.search(r"(?m)^    batch_size:\s*(\d+)\s*$", rules["core-solo"])
    test_case.assertIsNotNone(core_batch_match, "core-solo must define scalar batch_size in .mergify.yml")
    assert core_batch_match is not None
    core_batch = core_batch_match.group(1)

    default_batch_lines = [line.strip() for line in extract_mergify_block(rules["default"], "batch_size")]
    default_min_match = re.search(r"(?m)^min:\s*(\d+)$", "\n".join(default_batch_lines))
    default_max_match = re.search(r"(?m)^max:\s*(\d+)$", "\n".join(default_batch_lines))
    test_case.assertIsNotNone(default_min_match, "default queue must define batch_size.min in .mergify.yml")
    test_case.assertIsNotNone(default_max_match, "default queue must define batch_size.max in .mergify.yml")
    assert default_min_match is not None and default_max_match is not None
    default_min, default_max = default_min_match.group(1), default_max_match.group(1)

    wait_match = re.search(r"(?m)^    batch_max_wait_time:\s*(.+?)\s*$", rules["default"])
    test_case.assertIsNotNone(wait_match, "default queue must define batch_max_wait_time in .mergify.yml")
    assert wait_match is not None
    wait_time = strip_yaml_scalar(wait_match.group(1))

    parallel_match = re.search(
        r"(?m)^\s*max_parallel_checks:\s*(\d+)\s*$",
        "\n".join(extract_mergify_block(mergify_text, "merge_queue")),
    )
    test_case.assertIsNotNone(parallel_match, "merge_queue must define max_parallel_checks in .mergify.yml")
    assert parallel_match is not None
    max_parallel = parallel_match.group(1)

    queue_bullet_match = re.search(r"^- .*?\.mergify\.yml.*$", agents_text, flags=re.MULTILINE)
    test_case.assertIsNotNone(queue_bullet_match, "AGENTS.md must document .mergify.yml merge-queue settings")
    assert queue_bullet_match is not None
    queue_bullet = queue_bullet_match.group(0)
    test_case.assertRegex(
        queue_bullet,
        rf"`default` batches `{re.escape(default_min)}[–-]{re.escape(default_max)}`",
        f"AGENTS.md default batch range must match .mergify.yml ({default_min}-{default_max})",
    )
    test_case.assertIn(
        f"`{wait_time}` max wait",
        queue_bullet,
        f"AGENTS.md batch wait time must match .mergify.yml ({wait_time!r})",
    )
    test_case.assertIn(
        f"`max_parallel_checks: {max_parallel}`",
        queue_bullet,
        f"AGENTS.md max_parallel_checks must match .mergify.yml ({max_parallel})",
    )
    test_case.assertRegex(
        queue_bullet,
        rf"`core-solo` uses {re.escape(core_batch)}-PR batches",
        f"AGENTS.md core-solo batch size must match .mergify.yml ({core_batch})",
    )

    labeler_para_match = re.search(
        r"When one or more of the .*?trunk_fix_labeler\.py.*?(?:\n\n|\Z)",
        contributing_text,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(
        labeler_para_match,
        "CONTRIBUTING.md must document trunk_fix_labeler.py eligibility and main-branch checks",
    )
    assert labeler_para_match is not None
    labeler_para = " ".join(labeler_para_match.group(0).split())
    pr_count_word = _COUNT_WORDS[len(expected_required_checks)]
    main_count_word = _COUNT_WORDS[len(main_required_checks)]
    test_case.assertRegex(
        labeler_para,
        rf"one or more of the (?:{main_count_word}|{len(main_required_checks)}) push-triggered required checks fail on `main`",
        "CONTRIBUTING.md must keep the push-triggered main-branch check count distinct from PR eligibility",
    )
    test_case.assertRegex(
        labeler_para,
        rf"repair PRs .*?pass all (?:{pr_count_word}|{len(expected_required_checks)}) required checks",
        "CONTRIBUTING.md must state that eligible repair PRs pass all EXPECTED_REQUIRED_CHECKS",
    )
    test_case.assertNotRegex(
        labeler_para,
        rf"repair PRs .*?pass all (?:{main_count_word}|{len(main_required_checks)}) required checks",
        "CONTRIBUTING.md must not claim repair PRs only pass MAIN_REQUIRED_CHECKS",
    )
    test_case.assertIn(
        "`Trunk integrity guard`",
        labeler_para,
        "CONTRIBUTING.md repair-PR eligibility should call out Trunk integrity guard",
    )

    doc_text = pr_checks_docstring or ""
    test_case.assertRegex(
        doc_text,
        rf"\ball (?:{pr_count_word}|{len(expected_required_checks)})\b",
        "pr_passes_required_checks docstring must match len(EXPECTED_REQUIRED_CHECKS)",
    )
    test_case.assertIn("EXPECTED_REQUIRED_CHECKS", doc_text)
    test_case.assertNotRegex(
        doc_text,
        rf"\ball (?:{main_count_word}|{len(main_required_checks)})\b",
        "pr_passes_required_checks docstring must not cite the stale main-branch check count",
    )
