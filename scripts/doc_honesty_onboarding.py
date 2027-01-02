#!/usr/bin/env python3
"""Onboarding documentation hygiene checks and unit tests."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

ORD_MCP_README_REL_PATH = Path("sidecars/ord-mcp/README.md")
ORD_MCP_ENTRY_POINT_FILES = (Path("README.md"), Path("docs/README.md"), Path("CONTRIBUTING.md"))
INTERNAL_M8_SERVICE_RE = re.compile(r"\bpqvcs-m8-[a-z0-9-]*\b", re.IGNORECASE)
LEGACY_PQVCS_KEY_DIR_RE = re.compile(r"\bPQVCS_KEY_DIR\b")
BREW_INSTALL_ORDINALITY_RE = re.compile(r"\bbrew\s+install\s+ordinality(?![-/\w])", re.IGNORECASE)
BREW_TAP_ORDINALITY_RE = re.compile(r"\bbrew\s+tap\s+Ordinality-Labs/tap\b", re.IGNORECASE)
STALE_NO_OS_SANDBOX_RE = re.compile(
    r"\bnot\s+OS(?:(?:-level)?\s+sandboxing|\s+process\s+containment)\b",
    re.IGNORECASE,
)
OS_SANDBOX_QUALIFICATION_RE = re.compile(
    r"(?:`?--sandbox(?:=|\s+)off`?|\bWindows\b[^.\n]{0,80}\b(?:preview|AppContainer)\b|\bpreview\s+Windows\b)",
    re.IGNORECASE,
)
WINDOWS_APPCONTAINER_RE = re.compile(r"(?:\bWindows\s+AppContainer\b|\bwindows-appcontainer\b)", re.IGNORECASE)
WINDOWS_PREVIEW_QUALIFICATION_RE = re.compile(r"\bpreview\b", re.IGNORECASE)
FALSE_PROOF_VERIFY_AMBIENT_RE = re.compile(
    r"(?:\bwithout\s+ambient\s+`?\.ord/signers`?\s+discovery\b|\bwithout\s+ambient\s+(?:repository|repo)\s+discovery\b)",
    re.IGNORECASE,
)
FALSE_PROOF_VERIFY_REQUIRED_RE = re.compile(
    r"\bat\s+least\s+one\s+(?:explicit\s+signer\s+trust-anchor\s+source\s*\([^)]+\)|of\s+`?--trust-anchors`?\s+or\s+`?--repo`?)\s+is\s+required\b",
    re.IGNORECASE,
)
PROOF_VERIFY_AUTO_REPO_QUALIFICATION_RE = re.compile(r"(?:`?--no-auto-repo`?|\boutside\s+a\s+matching\b)", re.IGNORECASE)


def _is_public_guide_path(rel_path: str) -> bool:
    return (
        rel_path in ("README.md", "docs/m2/README.md", "docs/m3/README.md")
        or rel_path.startswith(("docs/guides/", "docs/onramp/", "examples/"))
    )


def check_os_sandbox_block(
    rel_path: str,
    block: list[tuple[int, str]],
    joined: str,
    *,
    in_non_goal_section: bool = False,
) -> list[str]:
    """Flag unqualified stale no-OS-sandboxing claims or uncaveated Windows AppContainer claims."""
    if in_non_goal_section:
        return []
    violations: list[str] = []
    stale_match = STALE_NO_OS_SANDBOX_RE.search(joined)
    if stale_match and not OS_SANDBOX_QUALIFICATION_RE.search(joined):
        lineno = block[0][0]
        matched_phrase = re.sub(r"\s+", " ", stale_match.group(0))
        for cand_lineno, cand_line in block:
            line_match = STALE_NO_OS_SANDBOX_RE.search(cand_line)
            if line_match:
                lineno = cand_lineno
                matched_phrase = re.sub(r"\s+", " ", line_match.group(0))
                break
        violations.append(
            f"{rel_path}:{lineno}: unqualified `{matched_phrase}` claim; scope to `--sandbox off` or preview Windows containment"
        )
    if _is_public_guide_path(rel_path) and WINDOWS_APPCONTAINER_RE.search(joined) and not WINDOWS_PREVIEW_QUALIFICATION_RE.search(joined):
        lineno = block[0][0]
        for cand_lineno, cand_line in block:
            if WINDOWS_APPCONTAINER_RE.search(cand_line):
                lineno = cand_lineno
                break
        violations.append(
            f"{rel_path}:{lineno}: Windows AppContainer sandboxing claim in public guide must include a preview disclaimer"
        )
    return violations


def scan_onboarding_hygiene(rel_path: str, text: str) -> list[str]:
    """Check public onboarding, guide, support, and prototype docs for internal leaks and Homebrew tap parity."""
    violations: list[str] = []
    check_m8_label = (
        rel_path in ("README.md", "SUPPORT.md", "docs/prototypes/README.md", "docs/m2/README.md", "docs/m3/README.md")
        or rel_path.startswith(("docs/guides/", "docs/onramp/"))
    )
    check_legacy_key_dir = (
        rel_path in ("README.md", "docs/README.md", "SUPPORT.md", "docs/prototypes/README.md")
        or rel_path.startswith(("docs/guides/", "docs/onramp/"))
    )
    first_tap_pos: int | None = None
    tap_match = BREW_TAP_ORDINALITY_RE.search(text)
    if tap_match is not None:
        first_tap_pos = tap_match.start()

    offset = 0
    for lineno, line in enumerate(text.splitlines(keepends=True), start=1):
        if check_m8_label:
            m8_match = INTERNAL_M8_SERVICE_RE.search(line)
            if m8_match:
                violations.append(
                    f"{rel_path}:{lineno}: internal milestone service name `{m8_match.group(0)}` in public doc"
                )
        if check_legacy_key_dir and LEGACY_PQVCS_KEY_DIR_RE.search(line):
            violations.append(
                f"{rel_path}:{lineno}: legacy `PQVCS_KEY_DIR` in public doc; use `ORD_KEY_DIR`"
            )
        install_match = BREW_INSTALL_ORDINALITY_RE.search(line)
        if install_match is not None:
            install_abs_pos = offset + install_match.start()
            if first_tap_pos is None or first_tap_pos > install_abs_pos:
                violations.append(
                    f"{rel_path}:{lineno}: mentions `brew install ordinality` without preceding `brew tap Ordinality-Labs/tap`"
                )
        offset += len(line)

    if rel_path == "docs/guides/proofs-and-hosted.md":
        for lineno, line in enumerate(text.splitlines(), start=1):
            if FALSE_PROOF_VERIFY_AMBIENT_RE.search(line) or (
                FALSE_PROOF_VERIFY_REQUIRED_RE.search(line)
                and not PROOF_VERIFY_AUTO_REPO_QUALIFICATION_RE.search(line)
            ):
                violations.append(
                    f"{rel_path}:{lineno}: falsely claims `ord proof verify` fails closed without ambient repository discovery; document enclosing `.ord` auto-discovery and `--no-auto-repo`"
                )
    return violations


def check_ord_mcp_entry_points(repo_root: Path) -> list[str]:
    """Verify top-level entry points reference sidecars/ord-mcp/README.md when present."""
    if not (repo_root / ORD_MCP_README_REL_PATH).is_file():
        return []
    violations: list[str] = []
    for rel in ORD_MCP_ENTRY_POINT_FILES:
        abs_path = repo_root / rel
        if abs_path.is_file():
            content = abs_path.read_text(encoding="utf-8")
            if "sidecars/ord-mcp/README.md" not in content:
                violations.append(
                    f"{rel.as_posix()}:1: omits link to `sidecars/ord-mcp/README.md` while the ord-mcp sidecar is present"
                )
    return violations


def make_onboarding_honesty_test_case(scan_repository):
    """Build a unittest.TestCase base covering onboarding discoverability and terminology hygiene."""

    class OnboardingHonestyTests(unittest.TestCase):
        def test_entry_points_index_ord_mcp_readme(self) -> None:
            self.assertTrue((REPO_ROOT / ORD_MCP_README_REL_PATH).is_file())
            for rel in ORD_MCP_ENTRY_POINT_FILES:
                content = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn("sidecars/ord-mcp/README.md", content, f"{rel.as_posix()} must link to sidecars/ord-mcp/README.md")
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "sidecars/ord-mcp").mkdir(parents=True)
                (root / "docs").mkdir(parents=True)
                (root / ORD_MCP_README_REL_PATH).write_text("# ord-mcp\n", encoding="utf-8")
                (root / "README.md").write_text("# Ordinality\n", encoding="utf-8")
                (root / "docs/README.md").write_text("# Docs\n", encoding="utf-8")
                (root / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
                violations = scan_repository(root)
                for rel in ORD_MCP_ENTRY_POINT_FILES:
                    self.assertTrue(any(v.startswith(f"{rel.as_posix()}:1:") and "sidecars/ord-mcp/README.md" in v for v in violations), violations)

        def test_rejects_internal_milestone_labels_and_pqvcs_key_dir_in_public_docs(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel_dir in ("docs/guides", "docs/prototypes", "docs/m8"):
                    (root / rel_dir).mkdir(parents=True)
                (root / "SUPPORT.md").write_text(
                    "Runs `pqvcs-m8-production-service` while M8 external rollout gates remain closed.\n"
                    "Set `PQVCS_KEY_DIR` before starting.\n",
                    encoding="utf-8",
                )
                (root / "docs/prototypes/README.md").write_text(
                    "Built for M9 with `pqvcs-m8-production-service` and `PQVCS_KEY_DIR`.\n", encoding="utf-8"
                )
                (root / "docs/guides/five-minute-demo.md").write_text(
                    "Points `PQVCS_KEY_DIR` at a temporary directory.\n", encoding="utf-8"
                )
                # Archived internal milestone docs remain unaffected.
                (root / "docs/m8/notes.md").write_text(
                    "M8 gate notes for `pqvcs-m8-production-service` and `PQVCS_KEY_DIR`.\n", encoding="utf-8"
                )
                violations = scan_repository(root)
                for prefix, needle in (
                    ("SUPPORT.md:1:", "M1"),
                    ("SUPPORT.md:1:", "pqvcs-m8-production-service"),
                    ("SUPPORT.md:2:", "PQVCS_KEY_DIR"),
                    ("docs/prototypes/README.md:1:", "M1"),
                    ("docs/prototypes/README.md:1:", "pqvcs-m8-production-service"),
                    ("docs/prototypes/README.md:1:", "PQVCS_KEY_DIR"),
                    ("docs/guides/five-minute-demo.md:1:", "PQVCS_KEY_DIR"),
                ):
                    self.assertTrue(any(v.startswith(prefix) and needle in v for v in violations), f"expected {prefix} containing {needle!r} in {violations}")
                self.assertFalse(any(v.startswith("docs/m8/") for v in violations), violations)

        def test_rejects_brew_install_ordinality_without_preceding_tap(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "sidecars/ord-tui").mkdir(parents=True)
                (root / "packaging/homebrew").mkdir(parents=True)
                (root / "packaging/homebrew/ordinality.rb.tmpl").write_text("# formula\n", encoding="utf-8")
                tui_readme = root / "sidecars/ord-tui/README.md"
                tui_readme.write_text("```bash\nbrew install ordinality\n```\n", encoding="utf-8")
                violations = scan_repository(root)
                self.assertTrue(any(v.startswith("sidecars/ord-tui/README.md:2:") and "brew tap Ordinality-Labs/tap" in v for v in violations), violations)
                tui_readme.write_text("```bash\nbrew tap Ordinality-Labs/tap\nbrew install ordinality\n```\n", encoding="utf-8")
                self.assertEqual(scan_repository(root), [])
                tui_readme.write_text("```bash\nbrew install Ordinality-Labs/tap/ordinality\n```\n", encoding="utf-8")
                self.assertEqual(scan_repository(root), [])

        def test_rejects_unqualified_not_os_level_sandboxing_and_allows_scoped(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "docs/guides").mkdir(parents=True)
                demo = root / "docs/guides/five-minute-demo.md"
                demo.write_text("Local agent attribution is cooperative within the same OS user account and is not OS-level sandboxing.\n", encoding="utf-8")
                violations = scan_repository(root)
                self.assertTrue(any("not OS-level sandboxing" in v for v in violations), violations)
                demo.write_text("Passing `--sandbox off` opts out to cooperative-only attribution (not OS-level sandboxing).\n", encoding="utf-8")
                self.assertEqual(scan_repository(root), [])
                demo.write_text("Preview Windows AppContainer containment is not OS-level sandboxing yet.\n", encoding="utf-8")
                self.assertEqual(scan_repository(root), [])
                demo.write_text("Local `ord agent` attribution is cooperative (not OS process containment).\n", encoding="utf-8")
                violations = scan_repository(root)
                self.assertTrue(any("not OS process containment" in v for v in violations), violations)
                demo.write_text("Passing `--sandbox off` opts out to cooperative-only attribution (not OS process containment).\n", encoding="utf-8")
                self.assertEqual(scan_repository(root), [])
                demo.write_text("Local `ord agent` attribution is cooperative and not OS sandboxing.\n", encoding="utf-8")
                violations = scan_repository(root)
                self.assertTrue(any("not OS sandboxing" in v for v in violations), violations)
                demo.write_text("Passing `--sandbox off` opts out to cooperative-only attribution (not OS sandboxing).\n", encoding="utf-8")
                self.assertEqual(scan_repository(root), [])

        def test_rejects_uncaveated_windows_appcontainer_and_false_proof_verify_fail_closed_claims(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "docs/guides").mkdir(parents=True)
                agent_guide = root / "docs/guides/agent-workflows.md"
                proof_guide = root / "docs/guides/proofs-and-hosted.md"
                agent_guide.write_text(
                    "- **Windows:** Uses Windows AppContainer isolation paired with a Windows Job Object (`windows-appcontainer`).\n",
                    encoding="utf-8",
                )
                proof_guide.write_text(
                    "At least one explicit signer trust-anchor source (`--trust-anchors` or `--repo`) is required; "
                    "verification fails closed without ambient `.ord/signers` discovery.\n",
                    encoding="utf-8",
                )
                violations = scan_repository(root)
                self.assertTrue(
                    any(v.startswith("docs/guides/agent-workflows.md:1:") and "Windows AppContainer" in v for v in violations),
                    violations,
                )
                self.assertTrue(
                    any(v.startswith("docs/guides/proofs-and-hosted.md:1:") and "ambient repository discovery" in v for v in violations),
                    violations,
                )
                agent_guide.write_text(
                    "- **Windows (preview):** Windows AppContainer containment remains in preview (`windows-appcontainer`).\n",
                    encoding="utf-8",
                )
                proof_guide.write_text(
                    "When `--trust-anchors` and `--repo` are omitted, `ord proof verify` auto-discovers a matching enclosing `.ord` repository; "
                    "outside a matching repository or with `--no-auto-repo`, at least one of `--trust-anchors` or `--repo` is required.\n",
                    encoding="utf-8",
                )
                self.assertEqual(scan_repository(root), [])

    return OnboardingHonestyTests
