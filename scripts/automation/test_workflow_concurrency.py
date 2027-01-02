import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation.harness_helpers import extract_indented_block, strip_yaml_scalar
except ModuleNotFoundError:
    from harness_helpers import extract_indented_block, strip_yaml_scalar

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"

PR_HEAVY_WORKFLOWS = (
    "check.yml", "repro.yml", "bencher.yml",
    "gitleaks.yml", "privacy-guard.yml", "trunk-integrity-guard.yml",
)

# Workflows whose job-level concurrency on `push` to `main` is explicitly
# allowlisted to coalesce stale runs (`cancel-in-progress: true`) because the
# job publishes idempotent latest-commit snapshots.
MAIN_PUSH_COALESCING_ALLOWLIST: frozenset[str] = frozenset(
    {
        "spannercg-scip-index.yml", "stitch-loop-sync.yml",
    }
)

# Workflows whose top-level concurrency on `push` to `main` is explicitly
# allowlisted to coalesce stale runs (`cancel-in-progress: true` on a shared
# `refs/heads/main` group) because `scripts/ci-scope.sh` resolves cumulative
# diffs from the last completed non-cancelled run across all cancelled commits.
MAIN_PUSH_CUMULATIVE_COALESCING_WORKFLOW_ALLOWLIST: frozenset[str] = frozenset()

# Workflows whose top-level concurrency on `push` to `main` is explicitly
# allowlisted to share a serialized group (`cancel-in-progress: false`) so
# CI validation, deployments, security scans, and drift audits queue cleanly
# without aborting in-progress runs.
MAIN_PUSH_SERIALIZED_WORKFLOW_ALLOWLIST: frozenset[str] = frozenset(
    {
        "bencher.yml",
        "gitleaks.yml", "privacy-guard.yml", "trunk-integrity-guard.yml",
        "pages.yml", "pulumi-delivery.yml", "site-deploy.yml",
        "ruleset-drift.yml",
        "storefront-drift.yml", "wif-vars-drift.yml",
    }
)

EXPR_PATTERN = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
TOKEN_PATTERN = re.compile(
    r"""
    \s*(?:
        (?P<LPAREN>\() |
        (?P<RPAREN>\)) |
        (?P<EQ>==) |
        (?P<NE>!=) |
        (?P<AND>&&) |
        (?P<OR>\|\|) |
        (?P<NOT>!) |
        (?P<STRING>'(?:''|[^'])*'|"(?:\\.|[^"])*") |
        (?P<IDENT>[A-Za-z_][A-Za-z0-9_.-]*)
    )
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class ConcurrencyConfig:
    scope: str
    group: str | None
    cancel_in_progress: str | None


def extract_concurrency_configs(text: str) -> list[ConcurrencyConfig]:
    """Extract top-level and job-level concurrency blocks from a workflow YAML."""
    lines = text.splitlines()
    configs: list[ConcurrencyConfig] = []

    def parse_concurrency_at(block_lines: list[str], idx: int, indent: int, scope: str) -> None:
        line = block_lines[idx]
        after_colon = line.split(":", 1)[1].strip()
        if after_colon and not after_colon.startswith("#"):
            # Shorthand form: `concurrency: group-name` (cancel-in-progress defaults to false)
            configs.append(
                ConcurrencyConfig(
                    scope=scope,
                    group=strip_yaml_scalar(after_colon),
                    cancel_in_progress=None,
                )
            )
            return

        sub_block = extract_indented_block(block_lines, idx, indent)
        group_val: str | None = None
        cancel_val: str | None = None
        for sub_line in sub_block:
            stripped = sub_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key_match = re.match(r"^\s*(group|cancel-in-progress):\s*(?P<value>.+?)\s*$", sub_line)
            if not key_match:
                continue
            key = key_match.group(1)
            val = strip_yaml_scalar(key_match.group("value"))
            if key == "group":
                group_val = val
            elif key == "cancel-in-progress":
                cancel_val = val
        configs.append(
            ConcurrencyConfig(
                scope=scope,
                group=group_val,
                cancel_in_progress=cancel_val,
            )
        )

    # Top-level concurrency
    for idx, line in enumerate(lines):
        if re.match(r"^concurrency:\s*", line):
            parse_concurrency_at(lines, idx, 0, "workflow")

    # Job-level concurrency
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is not None:
        jobs_block = extract_indented_block(lines, jobs_idx, 0)
        for idx, line in enumerate(jobs_block):
            job_match = re.match(r"^  (?P<job_id>[A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
            if not job_match:
                continue
            job_id = job_match.group("job_id")
            job_block = extract_indented_block(jobs_block, idx, 2)
            for j_idx, j_line in enumerate(job_block):
                if re.match(r"^    concurrency:\s*", j_line):
                    parse_concurrency_at(job_block, j_idx, 4, f"job:{job_id}")

    return configs


def extract_on_triggers(text: str) -> dict[str, list[str]]:
    """Return mapping of trigger event names under top-level `on:` to their indented blocks."""
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        inline_list = re.match(r"^on:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$", line)
        if inline_list:
            return {
                strip_yaml_scalar(item): []
                for item in inline_list.group("items").split(",")
                if item.strip()
            }
        inline_scalar = re.match(r"^on:\s*(?P<event>[A-Za-z0-9_]+)\s*(?:#.*)?$", line)
        if inline_scalar:
            return {inline_scalar.group("event"): []}
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_block = extract_indented_block(lines, idx, 0)
            triggers: dict[str, list[str]] = {}
            for sub_idx, sub_line in enumerate(on_block):
                match = re.match(r"^  (?P<event>[A-Za-z0-9_]+):\s*(?:#.*)?$", sub_line)
                if match:
                    event = match.group("event")
                    triggers[event] = extract_indented_block(on_block, sub_idx, 2)
            return triggers
    return {}


def trigger_targets_main(trigger_block: list[str]) -> bool:
    """Return True if a push/pull_request trigger block can run on branch `main`."""
    inline_re = re.compile(r"^\s+branches:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)branches:\s*(?:#.*)?$")
    for idx, line in enumerate(trigger_block):
        inline_match = inline_re.match(line)
        if inline_match:
            branches = [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
            return "main" in branches or "*" in branches or "**" in branches
        block_match = block_re.match(line)
        if block_match:
            branches_block = extract_indented_block(
                trigger_block, idx, len(block_match.group("indent"))
            )
            branches = [
                strip_yaml_scalar(item_line.strip()[2:])
                for item_line in branches_block
                if item_line.strip().startswith("- ")
            ]
            return "main" in branches or "*" in branches or "**" in branches
    # No branches filter means all branches (including main) match.
    return True


def _tokenize_gha_expr(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        match = TOKEN_PATTERN.match(expr, pos)
        if not match:
            raise ValueError(f"Unsupported token in GitHub Actions expression: {expr[pos:]!r}")
        kind = match.lastgroup
        assert kind is not None
        tokens.append((kind, match.group(kind)))
        pos = match.end()
    return tokens


class _GhaExprParser:
    def __init__(self, tokens: list[tuple[str, str]], context: dict[str, Any]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.context = context

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected end of GitHub Actions expression")
        if expected is not None and tok[0] != expected:
            raise ValueError(f"Expected {expected}, got {tok}")
        self.pos += 1
        return tok

    def parse(self) -> Any:
        val = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"Unexpected trailing token: {self.peek()}")
        return val

    def parse_or(self) -> Any:
        left = self.parse_and()
        while (tok := self.peek()) is not None and tok[0] == "OR":
            self.consume("OR")
            right = self.parse_and()
            left = left if bool(left) else right
        return left

    def parse_and(self) -> Any:
        left = self.parse_equality()
        while (tok := self.peek()) is not None and tok[0] == "AND":
            self.consume("AND")
            right = self.parse_equality()
            left = right if bool(left) else left
        return left

    def parse_equality(self) -> Any:
        left = self.parse_unary()
        while (tok := self.peek()) is not None and tok[0] in ("EQ", "NE"):
            op = self.consume()[0]
            right = self.parse_unary()
            left = (left == right) if op == "EQ" else (left != right)
        return left

    def parse_unary(self) -> Any:
        tok = self.peek()
        if tok is not None and tok[0] == "NOT":
            self.consume("NOT")
            return not bool(self.parse_unary())
        return self.parse_primary()

    def parse_primary(self) -> Any:
        tok = self.consume()
        kind, text = tok
        if kind == "LPAREN":
            val = self.parse_or()
            self.consume("RPAREN")
            return val
        if kind == "STRING":
            if text[0] == "'":
                return text[1:-1].replace("''", "'")
            return text[1:-1]
        if kind == "IDENT":
            lower = text.lower()
            if lower == "true":
                return True
            if lower == "false":
                return False
            if lower == "null":
                return None
            if text in self.context:
                return self.context[text]
            if text.startswith("github.event."):
                return None
            raise ValueError(f"Unknown identifier in expression: {text!r}")
        raise ValueError(f"Unexpected token in expression: {tok}")


def eval_gha_expr(expr: str, context: dict[str, Any]) -> Any:
    tokens = _tokenize_gha_expr(expr)
    return _GhaExprParser(tokens, context).parse()


def eval_cancel_in_progress(raw: str | None, context: dict[str, Any]) -> bool:
    if raw is None:
        return False
    stripped = raw.strip()
    lower = stripped.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    full_match = re.fullmatch(r"\$\{\{(.*)\}\}", stripped, re.DOTALL)
    if full_match:
        return bool(eval_gha_expr(full_match.group(1), context))
    raise ValueError(f"Unsupported cancel-in-progress value: {raw!r}")


def eval_group(raw: str | None, context: dict[str, Any]) -> str | None:
    if raw is None:
        return None

    def replace_expr(match: re.Match[str]) -> str:
        val = eval_gha_expr(match.group(1), context)
        return "" if val is None else str(val)

    return EXPR_PATTERN.sub(replace_expr, raw)


def _workflow_uses_cumulative_ci_scope(text: str) -> bool:
    """Return True if a workflow wires scripts/ci-scope.sh for cumulative main-push diffing."""
    return (
        "scripts/ci-scope.sh" in text
        and "WORKFLOW_FILE:" in text
        and "REF_NAME:" in text
        and "CURRENT_RUN_ID:" in text
    )


def check_workflow_main_push_safety(workflow_name: str, text: str) -> list[str]:
    """Return a list of contract violation messages for main push concurrency."""
    violations: list[str] = []
    triggers = extract_on_triggers(text)
    configs = extract_concurrency_configs(text)

    main_push_run_a = {
        "github.event_name": "push",
        "github.ref": "refs/heads/main",
        "github.run_id": "1001",
        "github.workflow": workflow_name,
        "github.event.action": None,
        "github.event.pull_request.draft": None,
        "github.event.label.name": None,
    }
    main_push_run_b = {
        "github.event_name": "push",
        "github.ref": "refs/heads/main",
        "github.run_id": "1002",
        "github.workflow": workflow_name,
        "github.event.action": None,
        "github.event.pull_request.draft": None,
        "github.event.label.name": None,
    }

    allow_main_coalescing = workflow_name in MAIN_PUSH_COALESCING_ALLOWLIST
    allow_workflow_cumulative_coalescing = (
        workflow_name in MAIN_PUSH_CUMULATIVE_COALESCING_WORKFLOW_ALLOWLIST
        and _workflow_uses_cumulative_ci_scope(text)
    )
    allow_main_serialized = workflow_name in MAIN_PUSH_SERIALIZED_WORKFLOW_ALLOWLIST

    for config in configs:
        cancels_main = eval_cancel_in_progress(config.cancel_in_progress, main_push_run_a)
        allowed_job_coalesce = allow_main_coalescing and config.scope.startswith("job:")
        allowed_wf_coalesce = allow_workflow_cumulative_coalescing and config.scope == "workflow"
        if cancels_main and not (allowed_job_coalesce or allowed_wf_coalesce):
            violations.append(
                f"{workflow_name} ({config.scope}): cancel-in-progress evaluates to true "
                f"for push events on refs/heads/main ({config.cancel_in_progress!r})"
            )

    if (
        not allow_main_serialized
        and not allow_workflow_cumulative_coalescing
        and "push" in triggers
        and trigger_targets_main(triggers["push"])
    ):
        checked_configs = [
            c for c in configs
            if c.scope == "workflow" or (not allow_main_coalescing and c.scope.startswith("job:"))
        ]
        for config in checked_configs:
            group_a = eval_group(config.group, main_push_run_a)
            group_b = eval_group(config.group, main_push_run_b)
            if group_a is not None and group_a == group_b:
                violations.append(
                    f"{workflow_name} ({config.scope}): push events on refs/heads/main share "
                    f"the same concurrency group {group_a!r} instead of scoping by github.run_id"
                )

    return violations


class WorkflowConcurrencyContractTest(unittest.TestCase):
    def test_draft_fast_exit_runs_the_suite_for_mergify_queue_drafts(self):
        step = (ROOT / ".github/workflows/check.yml").read_text(encoding="utf-8").split("- name: Draft PR fast-exit", 1)[1].split("- name:", 1)[0]
        self.assertIn("HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}", step)
        script = textwrap.dedent(step.split("run: |\n", 1)[1])
        cases = (("feature/x", "Ordinality-Labs/ordinality", "skip=true"), ("mergify/merge-queue/batch-1", "Ordinality-Labs/ordinality", "skip=false"),
                 ("mergify/merge-queue/probe", "external-fork/ordinality", "skip=true"), ("mergify/merge-queue/probe", "", "skip=true"))
        for head_ref, head_repo, expected in cases:
            with tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "out"
                env = {**os.environ, "EVENT_NAME": "pull_request", "IS_DRAFT": "true", "HEAD_REF": head_ref,
                       "HEAD_REPO": head_repo, "GH_REPO": "Ordinality-Labs/ordinality", "GITHUB_OUTPUT": str(output)}
                subprocess.run(["bash", "-c", script], env=env, check=True, capture_output=True)
                self.assertEqual(output.read_text(encoding="utf-8").strip(), expected, (head_ref, head_repo))

    def test_all_workflows_never_cancel_main_push_runs(self) -> None:
        workflow_files = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertTrue(workflow_files, "expected workflow files under .github/workflows/")

        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                violations = check_workflow_main_push_safety(workflow_path.name, text)
                self.assertEqual(
                    violations,
                    [],
                    "\n".join(violations),
                )

    def test_pr_heavy_workflows_group_by_ref_and_cancel_superseded_prs(self) -> None:
        pr_run_a = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/42/merge",
            "github.run_id": "2001",
            "github.event.action": "synchronize",
            "github.event.pull_request.draft": False,
            "github.event.label.name": None,
        }
        pr_run_b = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/42/merge",
            "github.run_id": "2002",
            "github.event.action": "synchronize",
            "github.event.pull_request.draft": False,
            "github.event.label.name": None,
        }
        pr_other = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/99/merge",
            "github.run_id": "2003",
            "github.event.action": "synchronize",
            "github.event.pull_request.draft": False,
            "github.event.label.name": None,
        }

        for filename in PR_HEAVY_WORKFLOWS:
            workflow_path = WORKFLOWS_DIR / filename
            with self.subTest(workflow=filename):
                text = workflow_path.read_text(encoding="utf-8")
                triggers = extract_on_triggers(text)
                self.assertIn(
                    "pull_request",
                    triggers,
                    f"{filename}: expected pull_request trigger",
                )
                workflow_configs = [
                    c for c in extract_concurrency_configs(text) if c.scope == "workflow"
                ]
                self.assertEqual(
                    len(workflow_configs),
                    1,
                    f"{filename}: expected exactly one top-level concurrency block",
                )
                config = workflow_configs[0]

                self.assertTrue(
                    eval_cancel_in_progress(config.cancel_in_progress, pr_run_a),
                    f"{filename}: pull_request runs must enable cancel-in-progress",
                )
                group_a = eval_group(config.group, pr_run_a)
                group_b = eval_group(config.group, pr_run_b)
                group_other = eval_group(config.group, pr_other)

                self.assertIsNotNone(group_a, f"{filename}: concurrency.group must be set")
                self.assertEqual(
                    group_a,
                    group_b,
                    f"{filename}: pull_request runs on the same ref must share a concurrency group",
                )
                self.assertIn(
                    "refs/pull/42/merge",
                    group_a or "",
                    f"{filename}: pull_request concurrency group must include github.ref",
                )
                self.assertNotEqual(
                    group_a,
                    group_other,
                    f"{filename}: different pull_request refs must use distinct concurrency groups",
                )

    def test_opt_in_labeled_workflows_isolate_unrelated_and_draft_label_events(self) -> None:
        cases = (
            ("repro.yml", "repro", "run-repro"),
            ("bencher.yml", "bencher", "run-bench"),
        )
        for filename, prefix, target_label in cases:
            workflow_path = WORKFLOWS_DIR / filename
            with self.subTest(workflow=filename):
                text = workflow_path.read_text(encoding="utf-8")
                workflow_configs = [
                    c for c in extract_concurrency_configs(text) if c.scope == "workflow"
                ]
                self.assertEqual(len(workflow_configs), 1)
                config = workflow_configs[0]

                active_sync = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4001",
                    "github.event.action": "synchronize",
                    "github.event.pull_request.draft": False,
                    "github.event.label.name": None,
                }
                target_labeled = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4002",
                    "github.event.action": "labeled",
                    "github.event.pull_request.draft": False,
                    "github.event.label.name": target_label,
                }
                unrelated_labeled = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4003",
                    "github.event.action": "labeled",
                    "github.event.pull_request.draft": False,
                    "github.event.label.name": "hold",
                }
                draft_target_labeled = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4004",
                    "github.event.action": "labeled",
                    "github.event.pull_request.draft": True,
                    "github.event.label.name": target_label,
                }

                sync_group = eval_group(config.group, active_sync)
                self.assertEqual(sync_group, f"{prefix}-refs/pull/42/merge")
                self.assertEqual(eval_group(config.group, target_labeled), sync_group)
                self.assertEqual(eval_group(config.group, unrelated_labeled), f"{prefix}-4003")
                self.assertNotEqual(eval_group(config.group, unrelated_labeled), sync_group)
                self.assertEqual(eval_group(config.group, draft_target_labeled), f"{prefix}-4004")
                self.assertNotEqual(eval_group(config.group, draft_target_labeled), sync_group)

        full_ci_text = (WORKFLOWS_DIR / "full-ci.yml").read_text(encoding="utf-8")
        full_ci_configs = [
            c for c in extract_concurrency_configs(full_ci_text) if c.scope == "workflow"
        ]
        self.assertEqual(len(full_ci_configs), 1)
        full_ci_cfg = full_ci_configs[0]
        full_ci_labeled_a = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/42/merge",
            "github.run_id": "4101",
            "github.event.action": "labeled",
            "github.event.pull_request.draft": False,
            "github.event.label.name": "full-ci",
        }
        full_ci_labeled_b = {**full_ci_labeled_a, "github.run_id": "4102"}
        full_ci_other_pr = {**full_ci_labeled_a, "github.ref": "refs/pull/99/merge", "github.run_id": "4103"}
        full_ci_unrelated = {**full_ci_labeled_a, "github.run_id": "4104", "github.event.label.name": "hold"}
        full_ci_draft = {**full_ci_labeled_a, "github.run_id": "4105", "github.event.pull_request.draft": True}

        self.assertTrue(eval_cancel_in_progress(full_ci_cfg.cancel_in_progress, full_ci_labeled_a))
        self.assertEqual(eval_group(full_ci_cfg.group, full_ci_labeled_a), "full-ci-refs/pull/42/merge")
        self.assertEqual(eval_group(full_ci_cfg.group, full_ci_labeled_b), "full-ci-refs/pull/42/merge")
        self.assertEqual(eval_group(full_ci_cfg.group, full_ci_other_pr), "full-ci-refs/pull/99/merge")
        self.assertEqual(eval_group(full_ci_cfg.group, full_ci_unrelated), "full-ci-4104")
        self.assertEqual(eval_group(full_ci_cfg.group, full_ci_draft), "full-ci-4105")

    def test_check_workflow_isolates_main_pushes_and_prune_target_caches(self) -> None:
        text = (WORKFLOWS_DIR / "check.yml").read_text(encoding="utf-8")
        configs = extract_concurrency_configs(text)
        push_a = {
            "github.event_name": "push",
            "github.ref": "refs/heads/main",
            "github.run_id": "5001",
            "github.event.action": None,
            "github.event.pull_request.draft": None,
            "github.event.label.name": None,
        }
        push_b = {**push_a, "github.run_id": "5002"}
        other_branch_push = {**push_a, "github.ref": "refs/heads/release", "github.run_id": "5003"}
        dispatch_a = {**push_a, "github.event_name": "workflow_dispatch", "github.run_id": "5004"}
        dispatch_b = {**push_a, "github.event_name": "workflow_dispatch", "github.run_id": "5005"}
        pr_run = {
            **push_a,
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/42/merge",
            "github.run_id": "5006",
        }

        workflow_configs = [c for c in configs if c.scope == "workflow"]
        self.assertEqual(len(workflow_configs), 1)
        wf_cfg = workflow_configs[0]
        self.assertFalse(eval_cancel_in_progress(wf_cfg.cancel_in_progress, push_a))
        self.assertFalse(eval_cancel_in_progress(wf_cfg.cancel_in_progress, push_b))
        self.assertEqual(eval_group(wf_cfg.group, push_a), "check-5001")
        self.assertEqual(eval_group(wf_cfg.group, push_b), "check-5002")
        self.assertNotEqual(eval_group(wf_cfg.group, push_a), eval_group(wf_cfg.group, push_b))
        self.assertTrue(eval_cancel_in_progress(wf_cfg.cancel_in_progress, pr_run))
        self.assertEqual(eval_group(wf_cfg.group, pr_run), "check-refs/pull/42/merge")
        self.assertFalse(eval_cancel_in_progress(wf_cfg.cancel_in_progress, other_branch_push))
        self.assertEqual(eval_group(wf_cfg.group, other_branch_push), "check-5003")
        self.assertFalse(eval_cancel_in_progress(wf_cfg.cancel_in_progress, dispatch_a))
        self.assertEqual(eval_group(wf_cfg.group, dispatch_a), "check-5004")
        self.assertEqual(eval_group(wf_cfg.group, dispatch_b), "check-5005")

        prune_configs = [c for c in configs if c.scope == "job:prune_target_caches"]
        self.assertEqual(len(prune_configs), 1)
        prune_cfg = prune_configs[0]
        self.assertFalse(eval_cancel_in_progress(prune_cfg.cancel_in_progress, push_a))
        self.assertEqual(eval_group(prune_cfg.group, push_a), "prune-target-caches-5001")
        self.assertEqual(eval_group(prune_cfg.group, push_b), "prune-target-caches-5002")

    def test_check_workflow_cache_saves_are_contention_safe(self) -> None:
        lines = (WORKFLOWS_DIR / "check.yml").read_text(encoding="utf-8").splitlines()
        save_count = 0
        missing: list[str] = []
        for idx, line in enumerate(lines):
            if "actions/cache/save@" not in line:
                continue
            save_count += 1
            start = idx
            while start > 0 and not re.match(r"^\s*- ", lines[start]):
                start -= 1
            step_indent = len(lines[start]) - len(lines[start].lstrip())
            end = idx + 1
            while end < len(lines):
                if lines[end].strip() and (len(lines[end]) - len(lines[end].lstrip())) <= step_indent:
                    break
                end += 1
            step_lines = lines[start:end]
            if not any(re.match(r"^\s+continue-on-error:\s*true\s*(?:#.*)?$", s) for s in step_lines):
                missing.append(f"L{idx + 1}: {lines[start].strip()}")
        self.assertGreater(save_count, 0, "expected actions/cache/save steps in check.yml")
        self.assertEqual(
            missing,
            [],
            "all actions/cache/save steps in check.yml must set continue-on-error: true:\n"
            + "\n".join(missing),
        )

    def test_codeql_isolates_main_pushes_and_non_pr_runs_without_cancellation(self) -> None:
        text = (WORKFLOWS_DIR / "codeql.yml").read_text(encoding="utf-8")
        configs = extract_concurrency_configs(text)
        workflow_configs = [c for c in configs if c.scope == "workflow"]
        self.assertEqual(len(workflow_configs), 1)
        config = workflow_configs[0]

        push_a = {"github.event_name": "push", "github.ref": "refs/heads/main", "github.run_id": "3001"}
        push_b = {**push_a, "github.run_id": "3002"}
        other_branch_push = {**push_a, "github.ref": "refs/heads/release", "github.run_id": "3005"}
        self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, push_a))
        self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, push_b))
        self.assertEqual(eval_group(config.group, push_a), "codeql-3001")
        self.assertEqual(eval_group(config.group, push_b), "codeql-3002")
        self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, other_branch_push))
        self.assertEqual(eval_group(config.group, other_branch_push), "codeql-3005")

        for event_name in ("schedule", "workflow_dispatch"):
            with self.subTest(event_name=event_name):
                ctx_a = {"github.event_name": event_name, "github.ref": "refs/heads/main", "github.run_id": "3003"}
                ctx_b = {"github.event_name": event_name, "github.ref": "refs/heads/main", "github.run_id": "3004"}
                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, ctx_a))
                self.assertEqual(eval_group(config.group, ctx_a), "codeql-3003")
                self.assertEqual(eval_group(config.group, ctx_b), "codeql-3004")

        prune_configs = [c for c in configs if c.scope == "job:prune_caches"]
        self.assertEqual(len(prune_configs), 1)
        prune_cfg = prune_configs[0]
        self.assertFalse(eval_cancel_in_progress(prune_cfg.cancel_in_progress, push_a))
        self.assertEqual(eval_group(prune_cfg.group, push_a), "prune-target-caches-3001")
        self.assertEqual(eval_group(prune_cfg.group, push_b), "prune-target-caches-3002")

    def test_repro_isolates_non_pr_runs_by_run_id_without_cancellation(self) -> None:
        text = (WORKFLOWS_DIR / "repro.yml").read_text(encoding="utf-8")
        workflow_configs = [c for c in extract_concurrency_configs(text) if c.scope == "workflow"]
        self.assertEqual(len(workflow_configs), 1)
        config = workflow_configs[0]

        for event_name, ref in (
            ("push", "refs/heads/main"),
            ("push", "refs/heads/release"),
            ("workflow_dispatch", "refs/heads/main"),
            ("schedule", "refs/heads/main"),
        ):
            with self.subTest(event_name=event_name, ref=ref):
                ctx_a = {
                    "github.event_name": event_name,
                    "github.ref": ref,
                    "github.run_id": "3051",
                    "github.event.action": None,
                    "github.event.pull_request.draft": None,
                    "github.event.label.name": None,
                }
                ctx_b = {**ctx_a, "github.run_id": "3052"}
                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, ctx_a))
                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, ctx_b))
                self.assertEqual(eval_group(config.group, ctx_a), "repro-3051")
                self.assertEqual(eval_group(config.group, ctx_b), "repro-3052")

    def test_serialized_main_workflows_share_groups_without_cancellation(self) -> None:
        cases = (
            ("bencher.yml", ("push",), "bencher-refs/heads/main"),
            ("gitleaks.yml", ("push",), "gitleaks-refs/heads/main"),
            ("privacy-guard.yml", ("push",), "privacy-guard-refs/heads/main"),
            ("trunk-integrity-guard.yml", ("push",), "trunk-integrity-guard-refs/heads/main"),
            ("pages.yml", ("push", "workflow_dispatch"), "pages"),
            (
                "ruleset-drift.yml",
                ("push", "schedule", "workflow_dispatch"),
                "ruleset-drift-refs/heads/main",
            ),
            (
                "storefront-drift.yml",
                ("push", "schedule", "workflow_dispatch"),
                "storefront-drift-refs/heads/main",
            ),
        )
        for filename, events, expected_group in cases:
            workflow_path = WORKFLOWS_DIR / filename
            text = workflow_path.read_text(encoding="utf-8")
            workflow_configs = [
                c for c in extract_concurrency_configs(text) if c.scope == "workflow"
            ]
            self.assertEqual(len(workflow_configs), 1, filename)
            config = workflow_configs[0]

            for event_name in events:
                with self.subTest(workflow=filename, event_name=event_name):
                    ctx_a = {
                        "github.event_name": event_name,
                        "github.ref": "refs/heads/main",
                        "github.run_id": "3101",
                    }
                    ctx_b = {
                        "github.event_name": event_name,
                        "github.ref": "refs/heads/main",
                        "github.run_id": "3102",
                    }
                    self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, ctx_a))
                    self.assertEqual(eval_group(config.group, ctx_a), expected_group)
                    self.assertEqual(eval_group(config.group, ctx_b), expected_group)

    def test_serialized_main_workflows_isolate_other_branches_and_dispatch(self) -> None:
        cases = (
            ("bencher.yml", "bencher", ("workflow_dispatch", "schedule")),
            ("gitleaks.yml", "gitleaks", ("workflow_dispatch",)),
            ("privacy-guard.yml", "privacy-guard", ("workflow_dispatch",)),
            ("trunk-integrity-guard.yml", "trunk-integrity-guard", ("workflow_dispatch",)),
        )
        for filename, prefix, isolated_events in cases:
            with self.subTest(workflow=filename):
                text = (WORKFLOWS_DIR / filename).read_text(encoding="utf-8")
                workflow_configs = [
                    c for c in extract_concurrency_configs(text) if c.scope == "workflow"
                ]
                self.assertEqual(len(workflow_configs), 1)
                config = workflow_configs[0]

                main_push_a = {
                    "github.event_name": "push",
                    "github.ref": "refs/heads/main",
                    "github.run_id": "5001",
                    "github.event.action": None,
                    "github.event.pull_request.draft": None,
                    "github.event.label.name": None,
                }
                main_push_b = {**main_push_a, "github.run_id": "5002"}
                other_branch_push = {
                    **main_push_a,
                    "github.ref": "refs/heads/release",
                    "github.run_id": "5003",
                }

                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, main_push_a))
                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, main_push_b))
                self.assertEqual(eval_group(config.group, main_push_a), f"{prefix}-refs/heads/main")
                self.assertEqual(eval_group(config.group, main_push_b), f"{prefix}-refs/heads/main")

                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, other_branch_push))
                self.assertEqual(eval_group(config.group, other_branch_push), f"{prefix}-5003")

                for event_name in isolated_events:
                    ev_a = {**main_push_a, "github.event_name": event_name, "github.run_id": "5004"}
                    ev_b = {**main_push_a, "github.event_name": event_name, "github.run_id": "5005"}
                    self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, ev_a))
                    self.assertEqual(eval_group(config.group, ev_a), f"{prefix}-5004")
                    self.assertEqual(eval_group(config.group, ev_b), f"{prefix}-5005")
                    self.assertNotEqual(eval_group(config.group, ev_a), f"{prefix}-refs/heads/main")

    def test_contract_detects_main_push_cancellation_regressions(self) -> None:
        regressed_expr = (
            "name: Regressed\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "  pull_request:\n"
            "concurrency:\n"
            "  group: demo-${{ (github.event_name == 'pull_request' || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main')) "
            "&& github.ref || github.run_id }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'pull_request' || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main') }}\n"
        )
        violations = check_workflow_main_push_safety("regressed.yml", regressed_expr)
        joined = "\n".join(violations)
        self.assertIn("regressed.yml", joined)
        self.assertIn("cancel-in-progress evaluates to true", joined)
        self.assertIn("share the same concurrency group", joined)

        always_cancel = (
            "name: AlwaysCancel\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "concurrency:\n"
            "  group: demo-${{ github.ref }}\n"
            "  cancel-in-progress: true\n"
        )
        violations = check_workflow_main_push_safety("always-cancel.yml", always_cancel)
        self.assertTrue(any("always-cancel.yml" in v for v in violations))

        safe_shorthand = (
            "name: Shorthand\n"
            "on:\n"
            "  schedule:\n"
            "    - cron: '0 0 * * *'\n"
            "concurrency: demo-${{ github.ref }}\n"
        )
        self.assertEqual(
            check_workflow_main_push_safety("shorthand.yml", safe_shorthand),
            [],
        )

        job_level_coalesce = (
            "name: Coalesce\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "jobs:\n"
            "  sync:\n"
            "    concurrency:\n"
            "      group: stitch-loop-sync-${{ github.ref }}\n"
            "      cancel-in-progress: true\n"
        )
        self.assertEqual(
            check_workflow_main_push_safety("stitch-loop-sync.yml", job_level_coalesce),
            [],
        )
        non_allowlisted_violations = check_workflow_main_push_safety(
            "other-sync.yml", job_level_coalesce
        )
        self.assertTrue(
            any("cancel-in-progress evaluates to true" in v for v in non_allowlisted_violations)
        )

        serialized_no_cancel = (
            "name: Serialized\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "concurrency:\n"
            "  group: pages\n"
            "  cancel-in-progress: false\n"
        )
        self.assertEqual(
            check_workflow_main_push_safety("pages.yml", serialized_no_cancel),
            [],
        )
        non_allowlisted_shared_group = check_workflow_main_push_safety(
            "other-main.yml", serialized_no_cancel
        )
        self.assertTrue(
            any("share the same concurrency group" in v for v in non_allowlisted_shared_group)
        )

        serialized_with_cancel = (
            "name: SerializedCancel\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "concurrency:\n"
            "  group: pages\n"
            "  cancel-in-progress: true\n"
        )
        allowlisted_cancel_violations = check_workflow_main_push_safety(
            "pages.yml", serialized_with_cancel
        )
        self.assertTrue(
            any(
                "cancel-in-progress evaluates to true" in v
                for v in allowlisted_cancel_violations
            )
        )

        serialized_check = (
            "name: check\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "  pull_request:\n"
            "concurrency:\n"
            "  group: check-${{ (github.event_name == 'pull_request' || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main')) "
            "&& github.ref || github.run_id }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n"
            "jobs:\n"
            "  scope:\n"
            "    steps:\n"
            "      - name: Classify changed paths\n"
            "        env:\n"
            "          WORKFLOW_FILE: check.yml\n"
            "          REF_NAME: ${{ github.ref_name }}\n"
            "          CURRENT_RUN_ID: ${{ github.run_id }}\n"
            "        run: scripts/ci-scope.sh\n"
        )
        for badged_wf in ("check.yml", "codeql.yml", "repro.yml"):
            shared_violations = check_workflow_main_push_safety(badged_wf, serialized_check)
            self.assertTrue(
                any("share the same concurrency group" in v for v in shared_violations),
                f"{badged_wf}: expected shared main-push concurrency group to be rejected",
            )
        # Cancelling main pushes in check.yml must be rejected even with ci-scope.sh wiring.
        cancelling_check_with_scope = serialized_check.replace(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            "cancel-in-progress: ${{ github.event_name == 'pull_request' || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main') }}",
        )
        check_cancel_violations = check_workflow_main_push_safety(
            "check.yml", cancelling_check_with_scope
        )
        self.assertTrue(
            any("cancel-in-progress evaluates to true" in v for v in check_cancel_violations)
        )
        # Non-allowlisted workflow cannot coalesce main pushes even if it invokes ci-scope.sh.
        non_allowlisted_cumulative = check_workflow_main_push_safety(
            "other-ci.yml", cancelling_check_with_scope
        )
        self.assertTrue(
            any("cancel-in-progress evaluates to true" in v for v in non_allowlisted_cumulative)
        )
        # Job-level cancellation inside check.yml (e.g. prune_target_caches) remains forbidden.
        check_with_job_cancel = (
            serialized_check
            + "  prune_target_caches:\n"
            + "    concurrency:\n"
            + "      group: prune-target-caches-${{ github.ref }}\n"
            + "      cancel-in-progress: true\n"
        )
        job_cancel_violations = check_workflow_main_push_safety(
            "check.yml", check_with_job_cancel
        )
        self.assertTrue(
            any(
                "job:prune_target_caches" in v and "cancel-in-progress evaluates to true" in v
                for v in job_cancel_violations
            )
        )


if __name__ == "__main__":
    unittest.main()
