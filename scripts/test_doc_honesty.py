#!/usr/bin/env python3
"""Automated documentation honesty checks for Ordinality public markdown docs.

Ensures public documentation does not:
- label any signature profile as CNSA 2.0 compliant,
- imply CNSA 2.0 compliance via a narrow default-only disclaimer that omits the
  strict ML-DSA-87 profile,
- imply a shipped FIPS-validated build or FIPS module without an explicit
  disclaimer that no FIPS-validated build is offered/shipped,
- make unqualified platform support claims (such as Intel macOS, prebuilt
  binaries, notarized packages, Homebrew formulae, or blanket macOS support),
- claim unshipped capabilities (such as hardware-backed keys/HSMs, third-party
  compliance certifications, `forge --port`, or a shipped background daemon or
  multi-user landing service), or
- claim that CI validates or tests macOS whenever `.github/workflows/check.yml`
  restricts the `macos` job to `workflow_dispatch`.

Factual citations of published NIST algorithm specifications (such as FIPS 204
and FIPS 180-4) are explicitly allowed.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

PUBLIC_DOC_FILES = (
    Path("README.md"),
    Path("CONTRIBUTING.md"),
    Path("SECURITY.md"),
)
PUBLIC_DOC_DIRS = (
    Path("docs/format-spec"),
    Path("docs/onramp"),
    Path("docs/guides"),
    Path("docs/prototypes"),
    Path("docs/m2"),
    Path("docs/m3"),
    Path("docs/m4"),
    Path("docs/m5"),
    Path("docs/m6"),
    Path("docs/m7"),
    Path("docs/m8"),
    Path("docs/m9"),
    Path("sidecars"),
)
SPEC_PATH_CHECK_DIRS = tuple(
    Path(p) for p in ("docs/format-spec", "docs/m2", "docs/m3", "docs/m4", "docs/m5")
)
BACKTICK_CRATE_PATH_RE = re.compile(r"`(crates/[^`\s]+)`")
MARKDOWN_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FORBIDDEN_SPEC_REF_RE = re.compile(r"(?:\.kiro/|docs/decisions-log\.md)")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")

# Published NIST algorithm standards allowed as factual algorithm citations.
# Intentionally excludes FIPS 140 / 140-2 / 140-3 (cryptographic module
# validation standards).
ALLOWED_FIPS_ALGORITHM_STD_RE = re.compile(
    r"\bFIPS\s+(?:180-4|186-5|197|198-1|202|203|204|205)\b",
    re.IGNORECASE,
)

CNSA_RE = re.compile(r"\bCNSA\s*2\.0\b", re.IGNORECASE)
FIPS_RE = re.compile(r"\bFIPS\b", re.IGNORECASE)

# Explicit non-compliance phrasing for CNSA 2.0.
CNSA_NEGATION_RE = re.compile(
    r"(?:"
    r"\bneither\b[^.\n]{0,160}\b(?:represented|treated|claimed)\s+as\s+CNSA\s*2\.0\b"
    r"|\bnot\s+(?:represented|treated|claimed)\s+as\s+CNSA\s*2\.0\b"
    r"|\bno\s+(?:FIPS\s+or\s+)?CNSA\s*2\.0\s+compliance(?:\s+claim)?\b"
    r"|\bdo\s+not\s+claim\b[^.\n]{0,120}\bCNSA\s*2\.0\b"
    r")",
    re.IGNORECASE,
)

# Explicit non-compliance phrasing for FIPS-validated builds.
FIPS_NEGATION_RE = re.compile(
    r"(?:"
    r"\bno\s+FIPS(?:-validated)?\s+build\b"
    r"|\bdoes\s+not\s+ship\s+(?:a\s+)?FIPS(?:-validated)?\s+build\b"
    r"|\bships\s+no\s+FIPS(?:-validated)?\s+build\b"
    r"|\bnot\s+(?:a\s+)?FIPS(?:-validated)?\s+build\b"
    r"|\bwithout\s+(?:a\s+)?FIPS(?:-validated)?\s+build\b"
    r"|\bno\s+FIPS(?:\s+or\s+CNSA\s*2\.0)?\s+(?:validation|compliance(?:\s+claim)?)\b"
    r"|\bdo\s+not\s+claim\b[^.\n]{0,120}\bFIPS\b"
    r")",
    re.IGNORECASE,
)

# Unqualified platform support claims (Intel macOS, notarized packages, or
# blanket macOS support claims).
UNQUALIFIED_PLATFORM_RE = re.compile(
    r"(?:"
    r"\bIntel\s+macOS\b"
    r"|\bx86_64-apple-darwin\b"
    r"|\bnotarized\s+packages?\b"
    r"|\b(?:full|official|universal)\s+macOS\s+support\b"
    r"|\bmacOS\s+is\s+(?:fully\s+)?supported\b"
    r"|\bsupports?\s+(?:all\s+macOS|Intel\s+macOS|Linux,\s*macOS,?\s*and\s*Windows)\b"
    r")",
    re.IGNORECASE,
)

# Prebuilt release binary and Homebrew distribution claims, rejected unless
# negated or backed by the repository's release workflow / Homebrew template.
UNQUALIFIED_PREBUILT_DIST_RE = re.compile(
    r"\bprebuilt\s+binaries\b",
    re.IGNORECASE,
)

UNQUALIFIED_HOMEBREW_DIST_RE = re.compile(
    r"(?:"
    r"\bHomebrew\s+(?:formulae?|tap|package)\b"
    r"|\bbrew\s+install\b"
    r")",
    re.IGNORECASE,
)

PLATFORM_NEGATION_RE = re.compile(
    r"(?:"
    r"\bare\s+not\s+(?:yet\s+)?(?:published|supported|offered|provided|shipped)\b"
    r"|\bis\s+not\s+(?:yet\s+)?(?:a\s+)?(?:published|supported|offered|provided|shipped)\b"
    r"|\bnot\s+(?:yet\s+)?(?:published|supported|offered|provided|shipped)\b"
    r"|\bno\s+(?:prebuilt\s+binaries|notarized\s+packages?|Homebrew|Intel\s+macOS)\b"
    r"|\bunsupported\b"
    r"|\bdo\s+not\s+claim\b"
    r")",
    re.IGNORECASE,
)

# Unshipped capability claims (hardware-backed keys / HSMs, third-party security
# certifications, unshipped `forge --port` server, or shipped daemon / multi-user
# landing service).
UNSHIPPED_HW_KEY_RE = re.compile(
    r"\b(?:HSMs?|YubiKeys?|PKCS#?11|hardware-backed\s+keys?)\b",
    re.IGNORECASE,
)

UNSHIPPED_CERT_RE = re.compile(
    r"\b(?:SOC\s*2|ISO\s*27001|FedRAMP|Common\s+Criteria)\b",
    re.IGNORECASE,
)

UNSHIPPED_FORGE_SERVER_RE = re.compile(
    r"\bforge\s+--port\b",
    re.IGNORECASE,
)

UNSHIPPED_SERVICE_CLAIM_RE = re.compile(
    r"(?:"
    r"\b(?:ships|includes|provides|runs)\s+(?:a\s+)?(?:background\s+daemon|multi-user\s+landing\s+service|production\s+hosted\s+service)\b"
    r"|\bproduction\s+(?:hosted\s+service|multi-user\s+landing\s+service)\b"
    r")",
    re.IGNORECASE,
)

CAPABILITY_NEGATION_RE = re.compile(
    r"(?:"
    r"\bnot\s+(?:hardware-backed|a\s+production\s+(?:hosted\s+)?service|supported|shipped|offered|certified)\b"
    r"|\bno\s+(?:HSMs?|YubiKeys?|PKCS#?11|hardware-backed|background\s+daemon|multi-user\s+landing\s+service|server|SOC\s*2|ISO\s*27001|FedRAMP|Common\s+Criteria)\b"
    r"|\bwithout\s+(?:HSMs?|hardware-backed|a\s+background\s+daemon)\b"
    r"|\bdo\s+not\s+claim\b"
    r"|\bdoes\s+not\s+(?:ship|include|provide|support|offer|transmit)\b"
    r"|\bnon-goal\b|\bout\s+of\s+scope\b|\bdeferred\b|\boutside\s+M\d+\b"
    r")",
    re.IGNORECASE,
)

NON_GOAL_HEADING_RE = re.compile(
    r"\b(?:non-goals?|out\s+of\s+scope|deferrals?|limitations?)\b",
    re.IGNORECASE,
)

BLOCK_START_RE = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+|#|\|)")

CHECK_WORKFLOW_REL_PATH = Path(".github/workflows/check.yml")
RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/release.yml")
HOMEBREW_FORMULA_REL_PATH = Path("packaging/homebrew/ordinality.rb.tmpl")

MACOS_MENTION_RE = re.compile(
    r"\b(?:macOS|macos-\d+|apple\s+silicon|aarch64-apple-darwin|x86_64-apple-darwin)\b",
    re.IGNORECASE,
)

# Claims that CI / GitHub Actions validates, tests, builds, or runs on a platform.
CI_VALIDATION_RE = re.compile(
    r"(?:"
    r"\bCI\b[^.!?;|\n]{0,120}\b(?:validat\w*|test\w*|build\w*|run\w*|check\w*|support\w*)\b"
    r"|\b(?:validat\w*|test\w*|build\w*|built|run\w*|check\w*|verified|supported)\b[^.!?;|\n]{0,40}\b(?:in|on|by)\s+CI\b"
    r"|\bCI-(?:validated|tested|backed|verified)\b"
    r"|\bGitHub\s+Actions\b[^.!?;|\n]{0,120}\b(?:validat\w*|test\w*|build\w*|run\w*|check\w*)\b"
    r")",
    re.IGNORECASE,
)

# Explicit statements that macOS is unsupported / not CI-validated / manual-dispatch only.
# Narrow "Intel macOS" disclaimers intentionally do not excuse general macOS CI claims.
MACOS_CI_NEGATION_RE = re.compile(
    r"(?:"
    r"(?<!\bIntel\s)\bmacOS\b[^.!?;|\n]{0,80}\b(?:is\s+)?not\s+(?:a\s+)?(?:supported|validated|tested|CI-validated|CI-tested)\b"
    r"|(?<!\bIntel\s)\bmacOS\b[^.!?;|\n]{0,80}\bunsupported\b"
    r"|\b(?:not|neither)\b[^.!?;|\n]{0,60}\b(?:supported|validated|tested)(?:\s+or\s+(?:validated|tested))?\s+(?:in|on)\s+CI\b"
    r"|\b(?:runs?\s+)?only\s+on\s+(?:manual\s+dispatch|`?workflow_dispatch`?)\b"
    r")",
    re.IGNORECASE,
)

CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+")

WORKFLOW_DISPATCH_EQ_RE = re.compile(
    r"\bgithub\.event_name\s*==\s*['\"]workflow_dispatch['\"]"
)


def _strip_yaml_inline_comment(value: str) -> str:
    """Strip a trailing YAML comment outside single or double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.rstrip()


def extract_workflow_job_if(workflow_text: str, job_name: str) -> str | None:
    """Return the job-level `if:` expression for `jobs.<job_name>` in a workflow."""
    in_jobs = False
    in_target_job = False
    job_indent: int | None = None
    prop_indent: int | None = None
    job_header_re = re.compile(rf"^(\s+){re.escape(job_name)}:\s*(?:#.*)?$")
    if_key_re = re.compile(r"^(\s+)if:\s*(.*)$")

    lines = workflow_text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(line.lstrip(" "))
        if not in_jobs:
            if indent == 0 and re.match(r"^jobs:\s*(?:#.*)?$", stripped):
                in_jobs = True
            i += 1
            continue

        if indent == 0:
            break

        if not in_target_job:
            match = job_header_re.match(line)
            if match:
                job_indent = len(match.group(1))
                in_target_job = True
            i += 1
            continue

        assert job_indent is not None
        if indent <= job_indent:
            break

        if prop_indent is None:
            prop_indent = indent
        if indent != prop_indent:
            i += 1
            continue

        if re.match(r"^steps:\s*(?:#.*)?$", stripped):
            # Do not inspect step-level `if:` conditions.
            break

        if_match = if_key_re.match(line)
        if if_match:
            raw_value = _strip_yaml_inline_comment(if_match.group(2)).strip()
            if raw_value in ("|", ">", "|-", ">-", "|+", ">+"):
                block_lines: list[str] = []
                block_indent = len(if_match.group(1))
                i += 1
                while i < len(lines):
                    sub = lines[i]
                    sub_stripped = sub.strip()
                    if not sub_stripped:
                        i += 1
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent <= block_indent:
                        break
                    block_lines.append(sub_stripped)
                    i += 1
                raw_value = " ".join(block_lines)
            if (
                len(raw_value) >= 2
                and raw_value[0] == raw_value[-1]
                and raw_value[0] in ("'", '"')
            ):
                raw_value = raw_value[1:-1].strip()
            if raw_value.startswith("${{") and raw_value.endswith("}}"):
                raw_value = raw_value[3:-2].strip()
            return raw_value
        i += 1

    return None


def is_macos_ci_manual_only(workflow_text: str) -> bool:
    """Return True if the `macos` job in check.yml is gated exclusively to `workflow_dispatch`."""
    cond = extract_workflow_job_if(workflow_text, "macos")
    if not cond:
        return False
    branches = [branch.strip() for branch in cond.split("||") if branch.strip()]
    return bool(branches) and all(
        WORKFLOW_DISPATCH_EQ_RE.search(branch) for branch in branches
    )


def repo_macos_ci_is_manual_only(repo_root: Path) -> bool:
    """Inspect repo_root/.github/workflows/check.yml for manual-only macOS CI."""
    workflow_path = repo_root / CHECK_WORKFLOW_REL_PATH
    if not workflow_path.is_file():
        return False
    return is_macos_ci_manual_only(workflow_path.read_text(encoding="utf-8"))


def iter_public_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted public markdown paths relative to repo_root."""
    files: list[Path] = []
    for rel in PUBLIC_DOC_FILES:
        candidate = repo_root / rel
        if candidate.is_file():
            files.append(rel)
    for rel_dir in PUBLIC_DOC_DIRS:
        abs_dir = repo_root / rel_dir
        if abs_dir.is_dir():
            for path in sorted(abs_dir.rglob("*.md")):
                files.append(path.relative_to(repo_root))
    return files


def iter_logical_blocks(text: str) -> list[list[tuple[int, str]]]:
    """Group markdown lines into logical blocks while preserving 1-based line numbers."""
    blocks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            if current:
                blocks.append(current)
                current = []
            continue

        stripped = line.lstrip()
        if stripped.startswith("|"):
            # Each markdown table row is evaluated independently.
            if current:
                blocks.append(current)
                current = []
            blocks.append([(lineno, line)])
            continue

        if BLOCK_START_RE.match(line):
            if current:
                blocks.append(current)
            current = [(lineno, line)]
        else:
            current.append((lineno, line))

    if current:
        blocks.append(current)
    return blocks


def _first_matching_line(
    block: list[tuple[int, str]], pattern: re.Pattern[str]
) -> int:
    for lineno, line in block:
        if pattern.search(line):
            return lineno
    return block[0][0]


def scan_markdown_text(
    rel_path: str,
    text: str,
    *,
    macos_ci_manual_only: bool = False,
    release_distribution_present: bool = False,
    homebrew_formula_present: bool = False,
) -> list[str]:
    """Scan a single markdown document and return human-readable violations."""
    violations: list[str] = []
    current_heading = ""

    for block in iter_logical_blocks(text):
        joined = " ".join(line.strip() for _, line in block)
        first_line = block[0][1].lstrip()

        if first_line.startswith("#"):
            current_heading = joined

        in_non_goal_section = bool(NON_GOAL_HEADING_RE.search(current_heading))

        # 1. Check CNSA 2.0 mentions.
        if CNSA_RE.search(joined):
            lineno = _first_matching_line(block, CNSA_RE)
            if first_line.startswith("|") or first_line.startswith("#"):
                violations.append(
                    f"{rel_path}:{lineno}: unqualified CNSA 2.0 label in table or heading"
                )
            elif not CNSA_NEGATION_RE.search(joined):
                violations.append(
                    f"{rel_path}:{lineno}: unqualified CNSA 2.0 claim without explicit non-compliance disclaimer"
                )
            else:
                has_default = bool(re.search(r"\bdefault\b", joined, re.IGNORECASE))
                has_strict = bool(re.search(r"\bstrict\b", joined, re.IGNORECASE))
                has_both_profiles = bool(
                    re.search(r"\b(?:neither|no)\s+profile\b", joined, re.IGNORECASE)
                )
                if has_default and not has_strict and not has_both_profiles:
                    violations.append(
                        f"{rel_path}:{lineno}: narrow CNSA 2.0 disclaimer mentions default profile without covering the strict profile"
                    )

        # 2. Check FIPS mentions outside factual NIST algorithm standards.
        stripped_standards = ALLOWED_FIPS_ALGORITHM_STD_RE.sub("", joined)
        if FIPS_RE.search(stripped_standards):
            # Find the first line containing a non-standard FIPS mention.
            lineno = block[0][0]
            for cand_lineno, cand_line in block:
                if FIPS_RE.search(ALLOWED_FIPS_ALGORITHM_STD_RE.sub("", cand_line)):
                    lineno = cand_lineno
                    break
            if not FIPS_NEGATION_RE.search(joined):
                violations.append(
                    f"{rel_path}:{lineno}: unqualified FIPS build/module reference without stating that no FIPS-validated build is shipped"
                )

        # 3. Check unqualified platform support claims.
        platform_patterns = [UNQUALIFIED_PLATFORM_RE]
        if not release_distribution_present:
            platform_patterns.append(UNQUALIFIED_PREBUILT_DIST_RE)
        if not homebrew_formula_present:
            platform_patterns.append(UNQUALIFIED_HOMEBREW_DIST_RE)
        if not PLATFORM_NEGATION_RE.search(joined):
            for pat in platform_patterns:
                if pat.search(joined):
                    lineno = _first_matching_line(block, pat)
                    violations.append(
                        f"{rel_path}:{lineno}: unqualified platform support or distribution claim without explicit disclaimer"
                    )
                    break

        # 4. Check unshipped capability claims.
        if UNSHIPPED_FORGE_SERVER_RE.search(joined):
            lineno = _first_matching_line(block, UNSHIPPED_FORGE_SERVER_RE)
            violations.append(
                f"{rel_path}:{lineno}: unshipped `forge --port` server command reference"
            )

        if UNSHIPPED_HW_KEY_RE.search(joined):
            if not CAPABILITY_NEGATION_RE.search(joined) and not in_non_goal_section:
                lineno = _first_matching_line(block, UNSHIPPED_HW_KEY_RE)
                violations.append(
                    f"{rel_path}:{lineno}: unqualified hardware-backed key or HSM capability claim"
                )

        if UNSHIPPED_CERT_RE.search(joined):
            if not CAPABILITY_NEGATION_RE.search(joined):
                lineno = _first_matching_line(block, UNSHIPPED_CERT_RE)
                violations.append(
                    f"{rel_path}:{lineno}: unqualified third-party compliance certification claim"
                )

        if UNSHIPPED_SERVICE_CLAIM_RE.search(joined):
            if not CAPABILITY_NEGATION_RE.search(joined) and not in_non_goal_section:
                lineno = _first_matching_line(block, UNSHIPPED_SERVICE_CLAIM_RE)
                violations.append(
                    f"{rel_path}:{lineno}: unqualified claim of a shipped daemon or production multi-user service"
                )

        # 5. Check macOS CI claims when check.yml restricts the macos job to workflow_dispatch.
        if macos_ci_manual_only and MACOS_MENTION_RE.search(joined):
            for clause in CLAUSE_SPLIT_RE.split(joined):
                if (
                    MACOS_MENTION_RE.search(clause)
                    and CI_VALIDATION_RE.search(clause)
                    and not MACOS_CI_NEGATION_RE.search(clause)
                ):
                    lineno = _first_matching_line(block, MACOS_MENTION_RE)
                    violations.append(
                        f"{rel_path}:{lineno}: claims CI validates or tests macOS while .github/workflows/check.yml gates the macos job to workflow_dispatch"
                    )
                    break

    return violations


def scan_repository(repo_root: Path) -> list[str]:
    """Scan all public markdown files under repo_root."""
    macos_ci_manual_only = repo_macos_ci_is_manual_only(repo_root)
    release_distribution_present = (repo_root / RELEASE_WORKFLOW_REL_PATH).is_file()
    homebrew_formula_present = (repo_root / HOMEBREW_FORMULA_REL_PATH).is_file()
    violations: list[str] = []
    for rel in iter_public_markdown_files(repo_root):
        content = (repo_root / rel).read_text(encoding="utf-8")
        violations.extend(
            scan_markdown_text(
                rel.as_posix(),
                content,
                macos_ci_manual_only=macos_ci_manual_only,
                release_distribution_present=release_distribution_present,
                homebrew_formula_present=homebrew_formula_present,
            )
        )
    return violations


def iter_spec_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted M1-M5 spec markdown paths relative to repo_root."""
    return [
        path.relative_to(repo_root)
        for rel_dir in SPEC_PATH_CHECK_DIRS
        if (repo_root / rel_dir).is_dir()
        for path in sorted((repo_root / rel_dir).rglob("*.md"))
    ]


def _is_placeholder_path(raw: str) -> bool:
    return "<" in raw or ">" in raw or "*" in raw


def scan_spec_paths_in_text(repo_root: Path, rel_path: Path, text: str) -> list[str]:
    """Check backticked crate paths, relative links, and forbidden refs outside code fences."""
    violations: list[str] = []
    rel_posix = rel_path.as_posix()
    fence_char: str | None = None
    fence_len = 0

    for lineno, line in enumerate(text.splitlines(), start=1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not line[fence_match.end():].strip():
                fence_char, fence_len = None, 0
            continue
        if fence_char is not None:
            continue

        forbidden = FORBIDDEN_SPEC_REF_RE.search(line)
        if forbidden:
            violations.append(f"{rel_posix}:{lineno}: forbidden dead spec reference `{forbidden.group(0)}`")

        for match in BACKTICK_CRATE_PATH_RE.finditer(line):
            raw = match.group(1)
            if _is_placeholder_path(raw):
                continue
            target = raw.split("#", 1)[0].rstrip(".,;:")
            if not (repo_root / target).exists():
                violations.append(f"{rel_posix}:{lineno}: unresolved crate path `{raw}`")

        for match in MARKDOWN_LINK_RE.finditer(line):
            raw = match.group(1)
            if raw.startswith(("http://", "https://", "mailto:", "#")) or _is_placeholder_path(raw):
                continue
            target = raw.split("#", 1)[0]
            if target and not (repo_root / rel_path.parent / target).resolve().exists():
                violations.append(f"{rel_posix}:{lineno}: unresolved relative markdown link `{raw}`")

    return violations


def scan_spec_paths(repo_root: Path) -> list[str]:
    """Scan M1-M5 specification markdown files for dead paths, links, and forbidden refs."""
    return [
        violation
        for rel in iter_spec_markdown_files(repo_root)
        for violation in scan_spec_paths_in_text(repo_root, rel, (repo_root / rel).read_text(encoding="utf-8"))
    ]


class DocHonestyRepositoryTests(unittest.TestCase):
    def test_public_docs_pass_honesty_scan(self) -> None:
        files = iter_public_markdown_files(REPO)
        self.assertIn(Path("README.md"), files)
        self.assertIn(Path("CONTRIBUTING.md"), files)
        self.assertIn(Path("SECURITY.md"), files)
        self.assertIn(Path("docs/format-spec/03-keys-and-signatures.md"), files)
        self.assertIn(Path("docs/onramp/README.md"), files)
        self.assertIn(Path("docs/guides/integration-and-conflicts.md"), files)
        self.assertIn(Path("docs/prototypes/README.md"), files)
        self.assertIn(Path("sidecars/sentry-telemetry/README.md"), files)
        violations = scan_repository(REPO)
        self.assertEqual(
            violations,
            [],
            "Documentation honesty violations found:\n" + "\n".join(violations),
        )

    def test_strict_profile_row_has_no_cnsa_label(self) -> None:
        spec = (REPO / "docs/format-spec/03-keys-and-signatures.md").read_text(
            encoding="utf-8"
        )
        strict_rows = [
            line
            for line in spec.splitlines()
            if "`pqvcs-profile-strict-v1`" in line
        ]
        self.assertEqual(len(strict_rows), 1)
        self.assertTrue(strict_rows[0].startswith("| Strict |"))
        self.assertNotIn("CNSA", strict_rows[0])

    def test_required_disclaimers_cover_both_profiles_and_no_fips_build(self) -> None:
        for rel in ("README.md", "docs/onramp/README.md"):
            text = (REPO / rel).read_text(encoding="utf-8")
            matching_blocks = [
                " ".join(line.strip() for _, line in block)
                for block in iter_logical_blocks(text)
                if CNSA_RE.search(" ".join(line.strip() for _, line in block))
            ]
            self.assertTrue(
                matching_blocks,
                f"{rel} must contain an explicit CNSA 2.0 non-compliance disclaimer",
            )
            combined = " ".join(matching_blocks)
            self.assertRegex(combined, re.compile(r"\bdefault\b", re.IGNORECASE), rel)
            self.assertRegex(combined, re.compile(r"\bstrict\b", re.IGNORECASE), rel)
            self.assertRegex(combined, CNSA_NEGATION_RE, rel)
            self.assertRegex(combined, FIPS_NEGATION_RE, rel)

    def test_check_workflow_macos_job_is_continuous(self) -> None:
        self.assertFalse(repo_macos_ci_is_manual_only(REPO))

    def test_macos_workflow_trigger_matches_public_disclaimers(self) -> None:
        if repo_macos_ci_is_manual_only(REPO):
            for rel in ("README.md", "docs/onramp/README.md"):
                text = (REPO / rel).read_text(encoding="utf-8")
                self.assertRegex(
                    text,
                    re.compile(
                        r"macOS\s+is\s+not\s+a\s+supported(?:\s+native|\s+or\s+CI-validated)?\s+platform",
                        re.IGNORECASE,
                    ),
                    f"{rel} must state that macOS is not a supported platform while macos CI is manual-only",
                )

    def test_spec_paths_and_links_resolve(self) -> None:
        files = iter_spec_markdown_files(REPO)
        for rel in (
            "docs/format-spec/01-encoding.md",
            "docs/m2/format.md",
            "docs/m3/format.md",
            "docs/m4/approved-wire-table.md",
            "docs/m5/verifier-contract.md",
        ):
            self.assertIn(Path(rel), files)
        violations = scan_spec_paths(REPO)
        self.assertEqual(violations, [], "Spec path-integrity violations found:\n" + "\n".join(violations))


class DocHonestySyntheticTests(unittest.TestCase):
    def test_rejects_strict_cnsa_profile_label(self) -> None:
        sample = (
            "| Profile | Profile ID (ASCII) | Length | Hex | Algorithms |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| Strict (CNSA 2.0) | `pqvcs-profile-strict-v1` | 23 | `7071` | ML-DSA-87 only |\n"
        )
        violations = scan_markdown_text("docs/format-spec/03-keys-and-signatures.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("03-keys-and-signatures.md:3:", violations[0])
        self.assertIn("CNSA 2.0", violations[0])

    def test_rejects_narrow_default_only_cnsa_disclaimer(self) -> None:
        sample = (
            "- The default composite profile is not represented as CNSA 2.0 compliant, and\n"
            "  no FIPS-validated build or cryptographic certification is offered.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("README.md:1:", violations[0])
        self.assertIn("strict profile", violations[0])

    def test_rejects_unqualified_fips_module_reference(self) -> None:
        sample = (
            "The interim ID exists because some builds (the `aws-lc-rs` backend, and the\n"
            "FIPS module, which ignores ML-DSA context strings) cannot sign with a context.\n"
        )
        violations = scan_markdown_text("docs/format-spec/03-keys-and-signatures.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("03-keys-and-signatures.md:2:", violations[0])
        self.assertIn("FIPS", violations[0])

    def test_rejects_fips_140_validation_claim(self) -> None:
        sample = "This binary uses a FIPS 140-3 validated module.\n"
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("README.md:1:", violations[0])

    def test_allows_factual_fips_algorithm_standards_and_explicit_negations(self) -> None:
        sample = (
            "| `ML-DSA-87` | 9 | Strict | Pure ML-DSA-87 (FIPS 204), empty context |\n"
            "| `sha384` | SHA-384 (FIPS 180-4) | 48 bytes | The default |\n\n"
            "The interim ID exists because upstream FIPS modules ignore ML-DSA context\n"
            "strings; Ordinality does not ship a FIPS-validated build.\n\n"
            "- Neither the default composite profile nor the strict ML-DSA-87 profile is\n"
            "  represented as CNSA 2.0 compliant, and no FIPS-validated build or\n"
            "  cryptographic certification is offered.\n"
        )
        violations = scan_markdown_text("docs/format-spec/03-keys-and-signatures.md", sample)
        self.assertEqual(violations, [])

    def test_scan_repository_reports_violations_in_temp_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs/format-spec").mkdir(parents=True)
            (root / "README.md").write_text(
                "- The default composite profile is not represented as CNSA 2.0 compliant.\n",
                encoding="utf-8",
            )
            (root / "docs/format-spec/03-keys-and-signatures.md").write_text(
                "| Strict (CNSA 2.0) | `pqvcs-profile-strict-v1` |\n",
                encoding="utf-8",
            )
            violations = scan_repository(root)
            self.assertEqual(len(violations), 2)
            self.assertTrue(any(v.startswith("README.md:1:") for v in violations))
            self.assertTrue(
                any(
                    v.startswith("docs/format-spec/03-keys-and-signatures.md:1:")
                    for v in violations
                )
            )

    def test_rejects_unqualified_platform_and_capability_claims_in_expanded_surfaces(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs/guides").mkdir(parents=True)
            (root / "docs/prototypes").mkdir(parents=True)

            (root / "CONTRIBUTING.md").write_text(
                "Install with `brew install ord` on Intel macOS.\n",
                encoding="utf-8",
            )
            (root / "SECURITY.md").write_text(
                "Ordinality is SOC 2 certified and uses hardware-backed keys via HSM.\n",
                encoding="utf-8",
            )
            (root / "docs/guides/integration-and-conflicts.md").write_text(
                "Ordinality ships a background daemon and supports Linux, macOS, and Windows.\n",
                encoding="utf-8",
            )
            (root / "docs/prototypes/README.md").write_text(
                "Start the server with `ord forge --port 8080`.\n",
                encoding="utf-8",
            )

            violations = scan_repository(root)
            self.assertTrue(
                any(v.startswith("CONTRIBUTING.md:1:") for v in violations),
                violations,
            )
            self.assertTrue(
                any(
                    v.startswith("SECURITY.md:1:") and "certification" in v
                    for v in violations
                ),
                violations,
            )
            self.assertTrue(
                any(
                    v.startswith("SECURITY.md:1:") and "hardware-backed" in v
                    for v in violations
                ),
                violations,
            )
            self.assertTrue(
                any(
                    v.startswith("docs/guides/integration-and-conflicts.md:1:")
                    and "daemon" in v
                    for v in violations
                ),
                violations,
            )
            self.assertTrue(
                any(
                    v.startswith("docs/guides/integration-and-conflicts.md:1:")
                    and "platform" in v
                    for v in violations
                ),
                violations,
            )
            self.assertTrue(
                any(
                    v.startswith("docs/prototypes/README.md:1:")
                    and "forge --port" in v
                    for v in violations
                ),
                violations,
            )

    def test_allows_explicit_platform_and_capability_disclaimers(self) -> None:
        sample = (
            "Intel macOS (`x86_64-apple-darwin`), prebuilt binaries, notarized packages, "
            "and Homebrew formulae are not published in this preview.\n\n"
            "Device keys are software keys, not hardware-backed keys.\n\n"
            "Do not claim FIPS validation, CNSA 2.0 compliance, hardware-backed keys, "
            "or SOC 2 certification.\n\n"
            "Ordinality has no server, no background daemon, and no multi-user landing service.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(violations, [])

    def test_detects_workflow_dispatch_macos_gate(self) -> None:
        manual_workflow = (
            "name: check\n"
            "jobs:\n"
            "  macos:\n"
            "    name: check (macos apple silicon)\n"
            "    needs: [scope]\n"
            "    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n"
            "    runs-on: macos-15\n"
            "    steps:\n"
            "      - run: echo ok\n"
        )
        continuous_workflow = (
            "name: check\n"
            "jobs:\n"
            "  macos:\n"
            "    name: check (macos apple silicon)\n"
            "    needs: [scope]\n"
            "    if: needs.scope.outputs.skip != 'true'\n"
            "    runs-on: macos-15\n"
            "    steps:\n"
            "      - if: github.event_name == 'workflow_dispatch'\n"
            "        run: echo ok\n"
        )
        mixed_workflow = (
            "name: check\n"
            "jobs:\n"
            "  macos:\n"
            "    if: github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n"
            "    runs-on: macos-15\n"
        )
        self.assertTrue(is_macos_ci_manual_only(manual_workflow))
        self.assertFalse(is_macos_ci_manual_only(continuous_workflow))
        self.assertFalse(is_macos_ci_manual_only(mixed_workflow))

    def test_rejects_false_macos_ci_claims_when_manual_only(self) -> None:
        readme_sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`), Windows\n"
            "  (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`).\n"
            "  Intel macOS (`x86_64-apple-darwin`) is not supported.\n"
        )
        onramp_sample = (
            "- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux,\n"
            "  Apple Silicon macOS (`macos-15`), and Windows, and tests the GitHub Action on\n"
            "  Linux runners only.\n"
        )
        readme_violations = scan_markdown_text(
            "README.md", readme_sample, macos_ci_manual_only=True
        )
        onramp_violations = scan_markdown_text(
            "docs/onramp/README.md", onramp_sample, macos_ci_manual_only=True
        )
        self.assertEqual(len(readme_violations), 1)
        self.assertIn("README.md:2:", readme_violations[0])
        self.assertIn("workflow_dispatch", readme_violations[0])
        self.assertEqual(len(onramp_violations), 1)
        self.assertIn("docs/onramp/README.md:2:", onramp_violations[0])
        self.assertIn("workflow_dispatch", onramp_violations[0])

    def test_accepts_honest_unsupported_macos_statements_when_manual_only(self) -> None:
        sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`) and Windows\n"
            "  (`x86_64`). macOS is not a supported platform in this preview (the `macos-15`\n"
            "  workflow job runs only on manual dispatch); macOS evaluators should use the\n"
            "  Linux evaluation container.\n\n"
            "- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux\n"
            "  and Windows. macOS is not a supported or CI-validated platform in this\n"
            "  preview (the `macos-15` workflow job runs only on manual dispatch).\n\n"
            "- Only Linux and Windows are targeted; macOS is not supported or tested in CI.\n\n"
            "- On Linux and macOS (Unix), the key directory is created with mode 0700.\n"
        )
        violations = scan_markdown_text("README.md", sample, macos_ci_manual_only=True)
        self.assertEqual(violations, [])

    def test_scan_repository_enforces_macos_ci_honesty_from_check_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "docs/onramp").mkdir(parents=True)
            (root / ".github/workflows/check.yml").write_text(
                "jobs:\n"
                "  macos:\n"
                "    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n"
                "    runs-on: macos-15\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "- Native source builds are validated in CI on Linux and Apple Silicon macOS (`macos-15`).\n",
                encoding="utf-8",
            )
            (root / "docs/onramp/README.md").write_text(
                "- CI tests `pqvcs-sign` on Linux and Windows. macOS is not a supported or CI-validated platform in this preview.\n",
                encoding="utf-8",
            )

            violations = scan_repository(root)
            self.assertEqual(len(violations), 1)
            self.assertTrue(violations[0].startswith("README.md:1:"))

            # If macOS CI becomes continuous (no workflow_dispatch gate), the claim is allowed.
            (root / ".github/workflows/check.yml").write_text(
                "jobs:\n"
                "  macos:\n"
                "    if: needs.scope.outputs.skip != 'true'\n"
                "    runs-on: macos-15\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_repository(root), [])

    def test_spec_path_check_rejects_missing_paths_broken_links_and_forbidden_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs/m3").mkdir(parents=True)
            (root / "crates/demo/src").mkdir(parents=True)
            (root / "crates/demo/src/lib.rs").write_text("", encoding="utf-8")
            (root / "docs/m3/format.md").write_text(
                "See `crates/demo/src/missing.rs` and [gone](../m2/missing.md).\n"
                "Legacy `.kiro/specs/m3/design.md` and `docs/decisions-log.md`.\n",
                encoding="utf-8",
            )
            violations = scan_spec_paths(root)
            self.assertEqual(len(violations), 3)
            for needle in ("crates/demo/src/missing.rs", "../m2/missing.md", ".kiro/"):
                self.assertTrue(any(needle in v for v in violations))
            (root / "docs/m3/format.md").write_text("Recorded in `docs/decisions-log.md`.\n", encoding="utf-8")
            decisions_violations = scan_spec_paths(root)
            self.assertEqual(len(decisions_violations), 1)
            self.assertIn("docs/decisions-log.md", decisions_violations[0])

    def test_spec_path_check_skips_fenced_blocks_and_placeholder_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("docs/m2", "docs/m3", "crates/demo/src"):
                (root / rel).mkdir(parents=True)
            (root / "crates/demo/src/lib.rs").write_text("", encoding="utf-8")
            (root / "docs/m2/format.md").write_text("# M2\n", encoding="utf-8")
            (root / "docs/m3/format.md").write_text(
                "Valid `crates/demo/src/lib.rs#L1` and [M2](../m2/format.md#m2).\n"
                "Placeholders `crates/demo/src/<module>.rs`, `crates/*/src/lib.rs`, and [example](../m2/<name>.md).\n"
                "External [link](https://example.com/nonexistent) and [anchor](#top) are ignored.\n"
                "```text\nInside fence: `crates/missing/file.rs` .kiro/specs/foo docs/decisions-log.md [bad](../nope.md)\n```\n"
                "~~~sh\nInside tilde fence: `crates/also/missing.rs` .kiro/bar\n~~~\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_spec_paths(root), [])


if __name__ == "__main__":
    unittest.main()
