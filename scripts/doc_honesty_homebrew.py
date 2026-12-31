#!/usr/bin/env python3
"""Homebrew stable-only workflow gating and install-guide honesty checks."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import re
import tempfile
import unittest

RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/release.yml")
PREVIEW_RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/preview-release.yml")

_STEP_NAME_RE = re.compile(r"^(\s*)-\s+name:\s*(.+?)\s*$")
_IF_LINE_RE = re.compile(r"^(\s*)if:\s*(.+?)\s*$")
_IS_PRERELEASE_NOT_TRUE_RE = re.compile(
    r"\bis_prerelease\s*!=\s*['\"]true['\"]"
)
_PREVIEW_HOMEBREW_PUBLISH_RE = re.compile(
    r"(?:\bHOMEBREW_TAP_REPO\b|\bhomebrew-tap\b|\bUpdate\s+Homebrew\s+tap\b)",
    re.IGNORECASE,
)

# Bare `brew install ordinality` / `brew install ord` without the `Ordinality-Labs/tap` tap prefix.
BARE_BREW_INSTALL_RE = re.compile(
    r"\bbrew\s+install\s+(?:--[a-z0-9-]+\s+)*(?:ordinality|ord)\b",
    re.IGNORECASE,
)
HOMEBREW_TAP_PREFIX_RE = re.compile(r"\bOrdinality-Labs/tap\b", re.IGNORECASE)

# Active Homebrew install commands or instructions.
HOMEBREW_INSTALL_CLAIM_RE = re.compile(
    r"(?:"
    r"\bbrew\s+(?:install|tap)\b"
    r"|\binstall(?:ing|ed)?\s+(?:via|with|from|using)\s+Homebrew\b"
    r"|\bHomebrew\s+installation\b"
    r"|\bvia\s+Homebrew\b"
    r")",
    re.IGNORECASE,
)

# Stable-only caveats matching README.md:L107-L109 and site/try.html:L76.
HOMEBREW_STABLE_ONLY_QUALIFIER_RE = re.compile(
    r"(?:"
    r"\bnumbered\s+stable\s+releases?\b"
    r"|\bstable\s+releases?\s+only\b"
    r"|\breserved\s+for\s+(?:numbered\s+)?stable\s+releases?\b"
    r"|\bapplies\s+only\s+to\s+(?:numbered\s+)?stable\s+releases?\b"
    r"|\bnot\s+(?:yet\s+)?(?:populated|published|available)\s+for\s+[^\n.]{0,60}(?:preview|prerelease)\b"
    r")",
    re.IGNORECASE,
)

_HOMEBREW_NEGATION_RE = re.compile(
    r"(?:"
    r"\bno\s+Homebrew\b"
    r"|\bHomebrew\s+(?:formulae?|tap|packages?)\s+(?:is|are)\s+not\s+(?:yet\s+)?(?:published|supported|offered|provided|shipped|populated)\b"
    r"|\bnot\s+(?:yet\s+)?(?:published|supported|offered|provided|shipped|populated)\s+(?:via|on|in)\s+Homebrew\b"
    r")",
    re.IGNORECASE,
)


def release_workflow_gates_homebrew_on_stable(workflow_text: str) -> bool:
    """Return True if release.yml gates its Homebrew tap update step on `is_prerelease != 'true'`."""
    lines = workflow_text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        match = _STEP_NAME_RE.match(line)
        if not match or "homebrew" not in match.group(2).lower():
            continue
        step_indent = len(match.group(1))
        for sub_line in lines[idx + 1 :]:
            sub_stripped = sub_line.strip()
            if not sub_stripped or sub_stripped.startswith("#"):
                continue
            sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
            if sub_indent <= step_indent:
                break
            if_match = _IF_LINE_RE.match(sub_line)
            if if_match and _IS_PRERELEASE_NOT_TRUE_RE.search(if_match.group(2)):
                return True
    return False


def preview_workflow_omits_homebrew(workflow_text: str) -> bool:
    """Return True if preview-release.yml defines no Homebrew tap publishing step."""
    for line in workflow_text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if _PREVIEW_HOMEBREW_PUBLISH_RE.search(line):
            return False
    return True


def repo_homebrew_is_stable_only(repo_root: Path) -> bool:
    """Return True when release.yml gates Homebrew to stable releases and preview-release.yml omits it."""
    release_path = repo_root / RELEASE_WORKFLOW_REL_PATH
    if not release_path.is_file():
        return False
    if not release_workflow_gates_homebrew_on_stable(release_path.read_text(encoding="utf-8")):
        return False
    preview_path = repo_root / PREVIEW_RELEASE_WORKFLOW_REL_PATH
    if preview_path.is_file():
        return preview_workflow_omits_homebrew(preview_path.read_text(encoding="utf-8"))
    return True


def block_qualifies_homebrew_stable_only(joined: str) -> bool:
    """Return True if a logical block states the stable-only Homebrew caveat."""
    return bool(HOMEBREW_STABLE_ONLY_QUALIFIER_RE.search(joined))


def _first_matching_line(
    block: list[tuple[int, str]], pattern: re.Pattern[str]
) -> int:
    for lineno, line in block:
        if pattern.search(line):
            return lineno
    return block[0][0]


def check_homebrew_markdown_block(
    rel_path: str,
    block: list[tuple[int, str]],
    joined: str,
    *,
    homebrew_stable_only: bool = False,
    current_heading: str = "",
    prev_block_qualified: bool = False,
    in_non_goal_section: bool = False,
) -> list[str]:
    """Check a logical block for bare `brew install` or unqualified preview Homebrew claims."""
    if not homebrew_stable_only or in_non_goal_section:
        return []

    violations: list[str] = []
    first_line = block[0][1].lstrip()
    is_fenced_code = first_line.startswith(("```", "~~~"))

    if BARE_BREW_INSTALL_RE.search(joined) and not HOMEBREW_TAP_PREFIX_RE.search(joined):
        lineno = _first_matching_line(block, BARE_BREW_INSTALL_RE)
        violations.append(
            f"{rel_path}:{lineno}: bare `brew install` command omits the `Ordinality-Labs/tap` tap prefix"
        )

    if HOMEBREW_INSTALL_CLAIM_RE.search(joined):
        qualified = (
            block_qualifies_homebrew_stable_only(joined)
            or block_qualifies_homebrew_stable_only(current_heading)
            or (is_fenced_code and prev_block_qualified)
            or bool(_HOMEBREW_NEGATION_RE.search(joined))
        )
        if not qualified:
            lineno = _first_matching_line(block, HOMEBREW_INSTALL_CLAIM_RE)
            violations.append(
                f"{rel_path}:{lineno}: unqualified Homebrew install instruction while release workflows gate Homebrew to numbered stable releases only; add a stable-only caveat (not populated for `v0.1.0-preview.N` prereleases)"
            )

    return violations


def make_homebrew_honesty_test_case(
    scan_markdown_text: Callable[..., list[str]],
    scan_repository: Callable[[Path], list[str]],
    scan_paths: Callable[[Path, list[str]], list[str]],
) -> type[unittest.TestCase]:
    """Build unit tests for stable-only Homebrew gating and tap-prefix honesty."""

    GATED_RELEASE_YML = (
        "name: release\n"
        "jobs:\n"
        "  publish:\n"
        "    steps:\n"
        "      - name: Update Homebrew tap repository\n"
        "        if: needs.package.outputs.publish == 'true' && needs.package.outputs.is_prerelease != 'true'\n"
        "        run: echo ok\n"
    )
    PREVIEW_WITHOUT_BREW_YML = (
        "name: preview-release\n"
        "jobs:\n"
        "  publish:\n"
        "    steps:\n"
        "      - name: Publish GitHub Prerelease\n"
        "        run: echo ok\n"
    )

    class HomebrewHonestyTests(unittest.TestCase):
        def test_detects_stable_only_homebrew_workflow_gating(self) -> None:
            self.assertTrue(release_workflow_gates_homebrew_on_stable(GATED_RELEASE_YML))
            self.assertTrue(preview_workflow_omits_homebrew(PREVIEW_WITHOUT_BREW_YML))
            self.assertFalse(
                preview_workflow_omits_homebrew(
                    "jobs:\n  publish:\n    steps:\n      - name: Update Homebrew tap repository\n"
                )
            )
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / ".github/workflows").mkdir(parents=True)
                (root / ".github/workflows/release.yml").write_text(GATED_RELEASE_YML, encoding="utf-8")
                (root / ".github/workflows/preview-release.yml").write_text(
                    PREVIEW_WITHOUT_BREW_YML, encoding="utf-8"
                )
                self.assertTrue(repo_homebrew_is_stable_only(root))

                (root / ".github/workflows/preview-release.yml").write_text(
                    "jobs:\n  publish:\n    env:\n      HOMEBREW_TAP_REPO: Ordinality-Labs/homebrew-tap\n",
                    encoding="utf-8",
                )
                self.assertFalse(repo_homebrew_is_stable_only(root))

        def test_rejects_unqualified_homebrew_and_bare_brew_install(self) -> None:
            unqualified_cmd = (
                "- **Homebrew (macOS and Linux)**:\n\n"
                "  ```console\n"
                "  $ brew install Ordinality-Labs/tap/ordinality\n"
                "  ```\n"
            )
            v1 = scan_markdown_text(
                "docs/guides/agent-workflows.md",
                unqualified_cmd,
                release_distribution_present=True,
                homebrew_formula_present=True,
                homebrew_stable_only=True,
            )
            self.assertEqual(len(v1), 1, v1)
            self.assertIn("numbered stable releases only", v1[0])

            bare_cmd = (
                "- **Homebrew (numbered stable releases only)**:\n"
                "  ```bash\n"
                "  brew install ordinality\n"
                "  ```\n"
            )
            v2 = scan_markdown_text(
                "sidecars/ord-tui/README.md",
                bare_cmd,
                release_distribution_present=True,
                homebrew_formula_present=True,
                homebrew_stable_only=True,
            )
            self.assertTrue(
                any(
                    "bare `brew install` command omits the `Ordinality-Labs/tap` tap prefix" in v
                    for v in v2
                ),
                v2,
            )
            self.assertFalse(
                any("numbered stable releases only" in v for v in v2),
                v2,
            )

            preview_claim = "Early developer preview: install via Homebrew or download a release archive.\n"
            v3 = scan_markdown_text(
                "docs/prototypes/TryIt.html",
                preview_claim,
                release_distribution_present=True,
                homebrew_formula_present=True,
                homebrew_stable_only=True,
            )
            self.assertEqual(len(v3), 1, v3)
            self.assertIn("numbered stable releases only", v3[0])

        def test_accepts_readme_and_site_try_stable_only_wording_and_preserves_stale_check(self) -> None:
            readme_block = (
                "### Homebrew (numbered stable releases only)\n\n"
                "Homebrew installation via `Ordinality-Labs/tap` (`brew tap Ordinality-Labs/tap && brew install ordinality`) "
                "is reserved for numbered stable releases published by `.github/workflows/release.yml` and is not populated "
                "for `v0.1.0-preview.N` prereleases.\n"
            )
            site_try_block = (
                "Homebrew note: brew tap Ordinality-Labs/tap applies only to numbered stable releases "
                "published via .github/workflows/release.yml and is not populated for v0.1.0-preview.N prereleases.\n"
            )
            self.assertEqual(
                scan_markdown_text(
                    "README.md",
                    readme_block,
                    release_distribution_present=True,
                    homebrew_formula_present=True,
                    homebrew_stable_only=True,
                ),
                [],
            )
            self.assertEqual(
                scan_markdown_text(
                    "site/try.html",
                    site_try_block,
                    release_distribution_present=True,
                    homebrew_formula_present=True,
                    homebrew_stable_only=True,
                ),
                [],
            )

            stale_no_brew = "Ordinality has no Homebrew formula.\n"
            stale_v = scan_markdown_text(
                "README.md",
                stale_no_brew,
                release_distribution_present=True,
                homebrew_formula_present=True,
                homebrew_stable_only=True,
            )
            self.assertTrue(any("no-Homebrew" in v for v in stale_v), stale_v)

        def test_scan_repository_and_scan_paths_enforce_homebrew_gating(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel in (".github/workflows", "packaging/homebrew", "sidecars/ord-tui", "docs/prototypes"):
                    (root / rel).mkdir(parents=True)
                (root / ".github/workflows/release.yml").write_text(GATED_RELEASE_YML, encoding="utf-8")
                (root / ".github/workflows/preview-release.yml").write_text(
                    PREVIEW_WITHOUT_BREW_YML, encoding="utf-8"
                )
                (root / "packaging/homebrew/ordinality.rb.tmpl").write_text(
                    "class Ordinality < Formula\nend\n", encoding="utf-8"
                )
                (root / "sidecars/ord-tui/README.md").write_text(
                    "- **Homebrew (macOS & Linux)**:\n  ```bash\n  brew install ordinality\n  ```\n",
                    encoding="utf-8",
                )
                (root / "docs/prototypes/TryIt.html").write_text(
                    "<html><body><p>Early developer preview: install via Homebrew.</p></body></html>\n",
                    encoding="utf-8",
                )
                repo_v = scan_repository(root)
                self.assertTrue(
                    any(v.startswith("sidecars/ord-tui/README.md:") and "Ordinality-Labs/tap" in v for v in repo_v),
                    repo_v,
                )
                self.assertTrue(
                    any(v.startswith("sidecars/ord-tui/README.md:") and "numbered stable releases only" in v for v in repo_v),
                    repo_v,
                )
                self.assertTrue(
                    any(v.startswith("docs/prototypes/TryIt.html:1:") and "numbered stable releases only" in v for v in repo_v),
                    repo_v,
                )
                self.assertEqual(
                    sorted(scan_paths(root, ["sidecars/ord-tui/README.md", "docs/prototypes/TryIt.html"])),
                    sorted(repo_v),
                )

    return HomebrewHonestyTests
