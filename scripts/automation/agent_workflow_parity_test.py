"""SCIP/sync workflow trigger parity and corpus alignment tests.

Split into a dedicated mixin module to keep ``test_agent_navigation_hygiene.py``
and ``agent_corpus_budget_support.py`` below repository file-size ratchets while
running as part of ``python3 -m unittest scripts.automation.test_agent_navigation_hygiene``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

try:
    from scripts.automation.agent_corpus_budget_support import compile_ignore_patterns
except ModuleNotFoundError:
    from agent_corpus_budget_support import compile_ignore_patterns

ROOT = Path(__file__).resolve().parents[2]
SCIP_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "spannercg-scip-index.yml"
SYNC_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "stitch-loop-sync.yml"

SCIP_INDEXED_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".rs",
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
    }
)
MAX_SITE_POST_PRUNE_BYTES = 260_000


def _strip_yaml_scalar(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] in ("'", '"') and val[0] in val[1:]:
        end = val.find(val[0], 1)
        return val[1:end].strip()
    if "#" in val:
        val = val.split("#", 1)[0].strip()
    return val


def extract_push_path_filter(workflow_text: str, key: str) -> list[str]:
    """Extract `on.push.<key>` (e.g. `paths` or `paths-ignore`) from a GitHub Actions workflow."""
    lines = workflow_text.splitlines()
    in_on = False
    push_indent: int | None = None
    key_indent: int | None = None
    inline_re = re.compile(rf"^\s+{re.escape(key)}:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    collected: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            if stripped == "on:" or stripped.startswith("on:"):
                in_on = True
                push_indent = None
                key_indent = None
                continue
            if in_on:
                break
            continue
        if not in_on:
            continue

        if push_indent is None:
            if stripped == "push:" or stripped.startswith("push:"):
                push_indent = indent
            continue

        if indent <= push_indent:
            break

        if key_indent is None:
            inline_match = inline_re.match(line)
            if inline_match:
                return [
                    _strip_yaml_scalar(item)
                    for item in inline_match.group("items").split(",")
                    if item.strip()
                ]
            if stripped == f"{key}:" or stripped.startswith(f"{key}:"):
                key_indent = indent
            continue

        if indent <= key_indent:
            break
        if stripped.startswith("- "):
            item = _strip_yaml_scalar(stripped[2:])
            if item:
                collected.append(item)

    return collected


def find_scip_workflow_parity_violations(
    scip_workflow_text: str,
    sync_workflow_text: str,
    unignored_files: Sequence[tuple[str, int]],
    *,
    scip_extensions: frozenset[str] = SCIP_INDEXED_SOURCE_EXTENSIONS,
) -> list[str]:
    """Verify SCIP `paths:`, sync `paths-ignore:`, and unignored SCIP-indexed source coverage."""
    violations: list[str] = []
    scip_paths = extract_push_path_filter(scip_workflow_text, "paths")
    sync_paths_ignore = extract_push_path_filter(sync_workflow_text, "paths-ignore")

    if not scip_paths:
        violations.append("spannercg-scip-index.yml is missing non-empty on.push.paths")
    if not sync_paths_ignore:
        violations.append("stitch-loop-sync.yml is missing non-empty on.push.paths-ignore")
    if scip_paths != sync_paths_ignore:
        only_in_scip = [p for p in scip_paths if p not in sync_paths_ignore]
        only_in_sync = [p for p in sync_paths_ignore if p not in scip_paths]
        violations.append(
            "spannercg-scip-index.yml on.push.paths does not match "
            "stitch-loop-sync.yml on.push.paths-ignore "
            f"(only_in_scip={only_in_scip!r}, only_in_sync={only_in_sync!r})"
        )

    if scip_paths:
        compiled = compile_ignore_patterns(scip_paths)
        uncovered: list[str] = []
        for rel_path, _ in unignored_files:
            normalized = rel_path.replace("\\", "/").lstrip("/")
            if Path(normalized).suffix.lower() not in scip_extensions:
                continue
            if not compiled.is_ignored(normalized):
                uncovered.append(normalized)
        if uncovered:
            sample = ", ".join(sorted(uncovered)[:10])
            violations.append(
                f"{len(uncovered)} unignored SCIP-indexed source file(s) are not covered by "
                f"spannercg-scip-index.yml on.push.paths: {sample}"
            )

    return violations


class AgentWorkflowParityMixin:
    """Mixin verifying SCIP/sync workflow trigger parity and corpus alignment."""

    def test_scip_and_sync_workflow_trigger_parity_and_corpus_coverage(self) -> None:
        self.assertTrue(SCIP_WORKFLOW_PATH.is_file(), "missing spannercg-scip-index.yml")
        self.assertTrue(SYNC_WORKFLOW_PATH.is_file(), "missing stitch-loop-sync.yml")
        scip_text = SCIP_WORKFLOW_PATH.read_text(encoding="utf-8")
        sync_text = SYNC_WORKFLOW_PATH.read_text(encoding="utf-8")
        unignored_files = self._root_unignored_files()

        violations = find_scip_workflow_parity_violations(
            scip_text,
            sync_text,
            unignored_files,
        )
        self.assertEqual(violations, [], "\n".join(violations))

        site_bytes = sum(size for rel, size in unignored_files if rel.startswith("site/"))
        self.assertLessEqual(
            site_bytes,
            MAX_SITE_POST_PRUNE_BYTES,
            f"unignored site/ corpus ({site_bytes} bytes) exceeds {MAX_SITE_POST_PRUNE_BYTES} bytes",
        )
        unignored_examples = [rel for rel, _ in unignored_files if rel.startswith("examples/")]
        self.assertEqual(unignored_examples, [], f"expected zero unignored files under examples/: {unignored_examples}")
        unignored_neovim = [rel for rel, _ in unignored_files if rel.startswith("editors/neovim/")]
        self.assertEqual(
            unignored_neovim,
            [],
            f"expected zero unignored files under editors/neovim/: {unignored_neovim}",
        )

    def test_scip_workflow_parity_helper_catches_mutations_and_uncovered_areas(self) -> None:
        scip_text = SCIP_WORKFLOW_PATH.read_text(encoding="utf-8")
        sync_text = SYNC_WORKFLOW_PATH.read_text(encoding="utf-8")
        sample_files = [
            ("crates/pqvcs-kernel/src/lib.rs", 1024),
            ("scripts/automation/run_tests.py", 512),
            ("site/build.mjs", 512),
            ("site/site.js", 512),
            ("site/deploy_alert_issue.py", 512),
        ]
        self.assertEqual(
            find_scip_workflow_parity_violations(scip_text, sync_text, sample_files),
            [],
        )

        # Mutation 1: mutate paths: in spannercg-scip-index.yml.
        mutated_scip = scip_text.replace("      - 'site/*.mjs'\n", "")
        scip_violations = find_scip_workflow_parity_violations(mutated_scip, sync_text, sample_files)
        self.assertTrue(
            any("does not match" in msg for msg in scip_violations),
            f"expected mismatch violation when mutating spannercg-scip-index.yml: {scip_violations}",
        )
        self.assertTrue(
            any("site/build.mjs" in msg for msg in scip_violations),
            f"expected uncovered file violation for site/build.mjs: {scip_violations}",
        )

        # Mutation 2: mutate paths-ignore: in stitch-loop-sync.yml.
        mutated_sync = sync_text.replace("      - 'site/*.js'\n", "      - 'site/**'\n")
        sync_violations = find_scip_workflow_parity_violations(scip_text, mutated_sync, sample_files)
        self.assertTrue(
            any("does not match" in msg for msg in sync_violations),
            f"expected mismatch violation when mutating stitch-loop-sync.yml: {sync_violations}",
        )

        # Mutation 3: add an unignored SCIP-indexed area omitted from both triggers.
        uncovered_files = [
            *sample_files,
            ("examples/parallel-agents-demo/starter/src/lib.rs", 116),
        ]
        area_violations = find_scip_workflow_parity_violations(scip_text, sync_text, uncovered_files)
        self.assertTrue(
            any("examples/parallel-agents-demo/starter/src/lib.rs" in msg for msg in area_violations),
            f"expected uncovered SCIP-indexed area violation: {area_violations}",
        )

        # Verify negation patterns are present and mirrored across both workflows.
        scip_paths = extract_push_path_filter(scip_text, "paths")
        sync_paths_ignore = extract_push_path_filter(sync_text, "paths-ignore")
        for expected_neg in (
            "!docs/prototypes/**",
            "!**/test_*.py",
            "!**/*_test.py",
            "!scripts/**/check_*.py",
            "!site/*smoke*.mjs",
            "!crates/*/tests/**",
            "!sidecars/*/tests/**",
        ):
            self.assertIn(expected_neg, scip_paths)
            self.assertIn(expected_neg, sync_paths_ignore)
        mutated_neg = sync_text.replace("      - '!docs/prototypes/**'\n", "")
        neg_violations = find_scip_workflow_parity_violations(scip_text, mutated_neg, sample_files)
        self.assertTrue(
            any("does not match" in msg for msg in neg_violations),
            f"expected mismatch violation when dropping negation pattern: {neg_violations}",
        )
