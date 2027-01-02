#!/usr/bin/env python3
"""Onboarding documentation hygiene checks and unit tests."""

from __future__ import annotations

import re
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

APPLIANCE_README_REL_PATH = Path("deploy/appliance/README.md")
APPLIANCE_ENTRY_POINT_FILES = (Path("README.md"), Path("docs/README.md"), Path("CONTRIBUTING.md"))
ORD_MCP_README_REL_PATH = Path("sidecars/ord-mcp/README.md")
ORD_MCP_ENTRY_POINT_FILES = (Path("README.md"), Path("docs/README.md"), Path("CONTRIBUTING.md"))
HOSTED_SERVICE_MAIN_REL_PATH = "crates/pqvcs-hosted-service/src/main.rs"
HOSTED_SERVICE_BIN_PREFIX = "crates/pqvcs-hosted-service/src/bin/"
RUST_INNER_DOC_COMMENT_RE = re.compile(r"^\s*//!(?:\s?(.*))?$")
_HELP_TRIGGER_RE = re.compile(r'(?:\bfn\s+print_usage\b|"--help")')
_PRINTLN_RE = re.compile(r"\be?println!\s*\(")
INTERNAL_M8_SERVICE_RE = re.compile(r"\bpqvcs-m8-[a-z0-9-]*\b", re.IGNORECASE)
LEGACY_PQVCS_KEY_DIR_RE = re.compile(r"\bPQVCS_KEY_DIR\b")
BREW_INSTALL_ORDINALITY_RE = re.compile(r"\bbrew\s+install\s+ordinality(?![-/\w])", re.IGNORECASE)
BREW_TAP_ORDINALITY_RE = re.compile(r"\bbrew\s+tap\s+Ordinality-Labs/tap\b", re.IGNORECASE)
STALE_NO_OS_SANDBOX_RE = re.compile(r"\bnot\s+OS-level\s+sandboxing\b", re.IGNORECASE)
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
    """Flag unqualified `not OS-level sandboxing` or uncaveated Windows AppContainer claims."""
    if in_non_goal_section:
        return []
    violations: list[str] = []
    if STALE_NO_OS_SANDBOX_RE.search(joined) and not OS_SANDBOX_QUALIFICATION_RE.search(joined):
        lineno = block[0][0]
        for cand_lineno, cand_line in block:
            if STALE_NO_OS_SANDBOX_RE.search(cand_line):
                lineno = cand_lineno
                break
        violations.append(
            f"{rel_path}:{lineno}: unqualified `not OS-level sandboxing` claim; scope to `--sandbox off` or preview Windows containment"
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


def check_entry_point_links(
    repo_root: Path,
    changed_paths: Sequence[Path] | set[Path] | frozenset[Path] | None = None,
) -> list[str]:
    """Verify top-level entry points reference appliance and ord-mcp READMEs when present."""
    changed_set = set(changed_paths) if changed_paths is not None else None
    violations: list[str] = []
    checks = (
        (
            APPLIANCE_README_REL_PATH,
            APPLIANCE_ENTRY_POINT_FILES,
            "deploy/appliance/README.md",
            "while the self-hosted governance appliance is present",
        ),
        (
            ORD_MCP_README_REL_PATH,
            ORD_MCP_ENTRY_POINT_FILES,
            "sidecars/ord-mcp/README.md",
            "while the ord-mcp sidecar is present",
        ),
    )
    for target_rel, entry_points, link_text, reason in checks:
        if not (repo_root / target_rel).is_file():
            continue
        if changed_set is None or target_rel in changed_set:
            selected = entry_points
        else:
            selected = tuple(rel for rel in entry_points if rel in changed_set)
        for rel in selected:
            abs_path = repo_root / rel
            if abs_path.is_file() and link_text not in abs_path.read_text(encoding="utf-8"):
                violations.append(f"{rel.as_posix()}:1: omits link to `{link_text}` {reason}")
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


def is_hosted_service_binary(rel_path: str) -> bool:
    """Return True for hosted service binary entrypoints whose inner docs and --help blocks are scanned."""
    return rel_path == HOSTED_SERVICE_MAIN_REL_PATH or (
        rel_path.startswith(HOSTED_SERVICE_BIN_PREFIX) and rel_path.endswith(".rs")
    )


def _skip_rust_literal_or_comment(text: str, idx: int) -> int | None:
    length = len(text)
    if text.startswith("//", idx):
        nl = text.find("\n", idx + 2)
        return length if nl == -1 else nl + 1
    if text.startswith("/*", idx):
        depth, pos = 1, idx + 2
        while pos < length and depth > 0:
            if text.startswith("/*", pos):
                depth += 1
                pos += 2
            elif text.startswith("*/", pos):
                depth -= 1
                pos += 2
            else:
                pos += 1
        return pos
    if text[idx] == '"':
        pos = idx + 1
        while pos < length:
            if text[pos] == "\\":
                pos += 2
            elif text[pos] == '"':
                return pos + 1
            else:
                pos += 1
        return length
    if text[idx] == "r" and (idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] == "_")):
        hashes, pos = 0, idx + 1
        while pos < length and text[pos] == "#":
            hashes += 1
            pos += 1
        if pos < length and text[pos] == '"':
            end_delim = '"' + "#" * hashes
            end_pos = text.find(end_delim, pos + 1)
            return length if end_pos == -1 else end_pos + len(end_delim)
    return None


def _extract_brace_span(text: str, open_brace_idx: int) -> tuple[int, int] | None:
    if open_brace_idx < 0 or open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        return None
    depth, idx, length = 0, open_brace_idx, len(text)
    while idx < length:
        skipped = _skip_rust_literal_or_comment(text, idx)
        if skipped is not None:
            idx = skipped
            continue
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return open_brace_idx + 1, idx
        idx += 1
    return None


def _emit_rust_string_lines(
    raw: str, start_line: int, *, is_raw: bool, out: list[tuple[int, str]]
) -> None:
    for offset, raw_line in enumerate(raw.splitlines()):
        cleaned = raw_line if is_raw else raw_line.rstrip()
        if not is_raw:
            if cleaned.endswith("\\"):
                cleaned = cleaned[:-1]
            cleaned = cleaned.replace("\\n", " ").replace("\\t", " ").replace('\\"', '"')
        cleaned = cleaned.strip()
        if cleaned:
            out.append((start_line + offset, cleaned))


def extract_hosted_binary_help_lines(text: str) -> list[tuple[int, str]]:
    """Extract `//!` inner doc comments and printed `--help` / `print_usage` lines with 1-based line numbers."""
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = RUST_INNER_DOC_COMMENT_RE.match(line)
        if match:
            body = (match.group(1) or "").strip()
            if body:
                out.append((lineno, body))

    seen_spans: set[tuple[int, int]] = set()
    length = len(text)
    for trigger in _HELP_TRIGGER_RE.finditer(text):
        pos = trigger.end()
        brace_idx = -1
        while pos < length:
            if text[pos] == "{":
                brace_idx = pos
                break
            if text[pos] == ";":
                break
            pos += 1
        if brace_idx != -1:
            span = _extract_brace_span(text, brace_idx)
            if span is None:
                continue
        else:
            semi = text.find(";", trigger.end())
            if semi == -1:
                continue
            span = (trigger.end(), semi)
        if span in seen_spans:
            continue
        seen_spans.add(span)
        block_text = text[span[0] : span[1]]
        for pm in _PRINTLN_RE.finditer(block_text):
            idx = span[0] + pm.end()
            paren_depth = 1
            while idx < span[1] and paren_depth > 0:
                if text.startswith("//", idx) or text.startswith("/*", idx):
                    skipped = _skip_rust_literal_or_comment(text, idx)
                    idx = length if skipped is None else skipped
                    continue
                ch = text[idx]
                if ch == "(":
                    paren_depth += 1
                    idx += 1
                elif ch == ")":
                    paren_depth -= 1
                    idx += 1
                elif ch == '"':
                    str_end = _skip_rust_literal_or_comment(text, idx)
                    if str_end is None:
                        break
                    start_line = text[: idx + 1].count("\n") + 1
                    _emit_rust_string_lines(text[idx + 1 : str_end - 1], start_line, is_raw=False, out=out)
                    idx = str_end
                elif ch == "r" and (idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] == "_")):
                    hashes, qpos = 0, idx + 1
                    while qpos < span[1] and text[qpos] == "#":
                        hashes += 1
                        qpos += 1
                    if qpos < span[1] and text[qpos] == '"':
                        str_end = _skip_rust_literal_or_comment(text, idx)
                        if str_end is None:
                            break
                        start_line = text[: qpos + 1].count("\n") + 1
                        raw_end = str_end - 1 - hashes
                        _emit_rust_string_lines(text[qpos + 1 : raw_end], start_line, is_raw=True, out=out)
                        idx = str_end
                    else:
                        idx += 1
                else:
                    idx += 1
    return out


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


def make_incremental_parity_test_case(
    scan_repository: Callable[[Path], list[str]],
    scan_paths: Callable[[Path, Sequence[str | Path]], list[str]],
    scan_rust_cli_doc_comments: Callable[..., list[str]],
) -> type[unittest.TestCase]:
    """Build a unittest.TestCase verifying full-vs-incremental parity and expanded scanner surfaces."""

    class IncrementalParityAndSurfaceTests(unittest.TestCase):
        def test_entry_point_link_parity_between_scan_repository_and_scan_paths(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel_dir in ("deploy/appliance", "sidecars/ord-mcp", "docs"):
                    (root / rel_dir).mkdir(parents=True)
                (root / "deploy/appliance/README.md").write_text(
                    "# Appliance\n\n> **Early developer preview.**\n", encoding="utf-8"
                )
                (root / "sidecars/ord-mcp/README.md").write_text("# ord-mcp\n", encoding="utf-8")

                # Removing appliance and MCP links from README.md, docs/README.md, and CONTRIBUTING.md
                # must fail both scan_repository and scan_paths identically.
                for rel in ("README.md", "docs/README.md", "CONTRIBUTING.md"):
                    (root / rel).write_text(f"# {rel}\n", encoding="utf-8")

                repo_v = scan_repository(root)
                all_entry_v = scan_paths(root, ["README.md", "docs/README.md", "CONTRIBUTING.md"])
                self.assertEqual(sorted(all_entry_v), sorted(repo_v))
                for rel in ("README.md", "docs/README.md", "CONTRIBUTING.md"):
                    single_v = scan_paths(root, [rel])
                    self.assertTrue(
                        any(v.startswith(f"{rel}:1:") and "deploy/appliance/README.md" in v for v in single_v),
                        single_v,
                    )
                    self.assertTrue(
                        any(v.startswith(f"{rel}:1:") and "sidecars/ord-mcp/README.md" in v for v in single_v),
                        single_v,
                    )
                    self.assertTrue(all(v.startswith(f"{rel}:1:") for v in single_v), single_v)

                # Touching a target README triggers checks across all its entry points.
                appliance_trigger_v = scan_paths(root, ["deploy/appliance/README.md"])
                for rel in ("README.md", "docs/README.md", "CONTRIBUTING.md"):
                    self.assertTrue(
                        any(v.startswith(f"{rel}:1:") and "deploy/appliance/README.md" in v for v in appliance_trigger_v),
                        appliance_trigger_v,
                    )
                mcp_trigger_v = scan_paths(root, ["sidecars/ord-mcp/README.md"])
                for rel in ("README.md", "docs/README.md", "CONTRIBUTING.md"):
                    self.assertTrue(
                        any(v.startswith(f"{rel}:1:") and "sidecars/ord-mcp/README.md" in v for v in mcp_trigger_v),
                        mcp_trigger_v,
                    )

                # Restoring all links passes both full and incremental modes cleanly.
                for rel in ("README.md", "docs/README.md", "CONTRIBUTING.md"):
                    (root / rel).write_text(
                        "See deploy/appliance/README.md and sidecars/ord-mcp/README.md.\n",
                        encoding="utf-8",
                    )
                self.assertEqual(scan_repository(root), [])
                self.assertEqual(
                    scan_paths(
                        root,
                        [
                            "README.md",
                            "docs/README.md",
                            "CONTRIBUTING.md",
                            "deploy/appliance/README.md",
                            "sidecars/ord-mcp/README.md",
                        ],
                    ),
                    [],
                )

        def test_scans_agent_context_guides_while_allowing_internal_milestone_labels(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "docs/agent-context").mkdir(parents=True)
                (root / "docs/agent-context/m5-map.md").write_text(
                    "# M5 document and code map\n\nCovers M5 and M8 internal references.\n",
                    encoding="utf-8",
                )
                (root / "docs/agent-context/conventions.md").write_text(
                    "Ordinality ships a FIPS 140-3 validated build.\n",
                    encoding="utf-8",
                )
                repo_v = scan_repository(root)
                self.assertEqual(len(repo_v), 1, repo_v)
                self.assertTrue(repo_v[0].startswith("docs/agent-context/conventions.md:1:"), repo_v)
                self.assertIn("FIPS", repo_v[0])
                self.assertEqual(scan_paths(root, ["docs/agent-context/m5-map.md"]), [])
                self.assertEqual(scan_paths(root, ["docs/agent-context/conventions.md"]), repo_v)

        def test_scans_hosted_service_help_blocks_and_sentry_telemetry_cli_parity(self) -> None:
            bad_billing = (
                "//! Loads the ML-DSA-87 vendor root signing key from a KMS/HSM-mounted secret path.\n"
                "\n"
                "fn run() {\n"
                '    if args.iter().any(|a| a == "--help" || a == "-h") {\n'
                "        println!(\n"
                '            "pqvcs-billing-service\\n\\n\\\n'
                '             PQVCS_LICENSE_SIGNING_KEY_FILE   Path to KMS/HSM-mounted ML-DSA-87 secret key\\n\\\n'
                '             CLOUD_KMS                        Uses cloud KMS directly"\n'
                "        );\n"
                "    }\n"
                "}\n"
            )
            direct_v = scan_rust_cli_doc_comments(
                "crates/pqvcs-hosted-service/src/bin/pqvcs_billing_service.rs", bad_billing
            )
            self.assertTrue(
                any(v.startswith("crates/pqvcs-hosted-service/src/bin/pqvcs_billing_service.rs:1:") and "HSM" in v for v in direct_v),
                direct_v,
            )
            self.assertTrue(
                any(v.startswith("crates/pqvcs-hosted-service/src/bin/pqvcs_billing_service.rs:7:") and "HSM" in v for v in direct_v),
                direct_v,
            )
            self.assertTrue(
                any(v.startswith("crates/pqvcs-hosted-service/src/bin/pqvcs_billing_service.rs:8:") and "cloud KMS" in v for v in direct_v),
                direct_v,
            )

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "crates/pqvcs-hosted-service/src/bin").mkdir(parents=True)
                (root / "sidecars/sentry-telemetry/src").mkdir(parents=True)
                billing_rel = "crates/pqvcs-hosted-service/src/bin/pqvcs_billing_service.rs"
                telemetry_rel = "sidecars/sentry-telemetry/src/cli.rs"
                (root / billing_rel).write_text(bad_billing, encoding="utf-8")
                (root / telemetry_rel).write_text(
                    "/// Ships a background daemon and is CNSA 2.0 compliant.\n"
                    "pub struct Cli {}\n",
                    encoding="utf-8",
                )
                repo_v = scan_repository(root)
                path_v = scan_paths(root, [billing_rel, telemetry_rel])
                self.assertEqual(sorted(path_v), sorted(repo_v))
                self.assertTrue(any(v.startswith(f"{billing_rel}:7:") and "HSM" in v for v in path_v), path_v)
                self.assertTrue(any(v.startswith(f"{telemetry_rel}:1:") and "CNSA 2.0" in v for v in path_v), path_v)
                self.assertTrue(any(v.startswith(f"{telemetry_rel}:1:") and "daemon" in v for v in path_v), path_v)

    return IncrementalParityAndSurfaceTests
