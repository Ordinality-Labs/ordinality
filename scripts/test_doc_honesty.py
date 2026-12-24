#!/usr/bin/env python3
"""Automated documentation honesty checks for Ordinality public markdown docs.

Ensures public documentation does not:
- label any signature profile as CNSA 2.0 compliant,
- imply CNSA 2.0 compliance via a narrow default-only disclaimer that omits the
  strict ML-DSA-87 profile, or
- imply a shipped FIPS-validated build or FIPS module without an explicit
  disclaimer that no FIPS-validated build is offered/shipped.

Factual citations of published NIST algorithm specifications (such as FIPS 204
and FIPS 180-4) are explicitly allowed.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

PUBLIC_DOC_FILES = (Path("README.md"),)
PUBLIC_DOC_DIRS = (
    Path("docs/format-spec"),
    Path("docs/onramp"),
    Path("docs/m2"),
    Path("docs/m3"),
)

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
    r"|\bno\s+CNSA\s*2\.0\s+compliance\b"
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
    r")",
    re.IGNORECASE,
)

BLOCK_START_RE = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+|#|\|)")

CI_WORKFLOW_PATH = Path(".github/workflows/check.yml")

WORKFLOW_DISPATCH_EQ_RE = re.compile(
    r"\bgithub\.event_name\s*==\s*['\"]workflow_dispatch['\"]",
)

MACOS_RE = re.compile(
    r"\b(?:macOS|Apple\s+Silicon|aarch64-apple-darwin|x86_64-apple-darwin|macos-\d+)\b",
    re.IGNORECASE,
)

CI_VALIDATION_RE = re.compile(
    r"(?:"
    r"\bCI\b"
    r"|\bGitHub\s+Actions?\b"
    r"|\bmacos-\d+\b"
    r"|\btested\s+runners?\b"
    r")",
    re.IGNORECASE,
)

MACOS_UNSUPPORTED_OR_MANUAL_RE = re.compile(
    r"(?:"
    r"\bnot\s+(?:a\s+)?(?:yet\s+)?supported\b"
    r"|\bunsupported\b"
    r"|\buntested\b"
    r"|\bnot\s+(?:yet\s+)?(?:tested|validated|built|run)\b"
    r"|\bnot\s+supported\s+or\s+tested\b"
    r"|\bdoes\s+not\s+(?:run|test|validate|build|support)\b"
    r"|\bskip(?:s|ped)?\b"
    r"|\bworkflow_dispatch\b"
    r"|\bmanual(?:-only|\s+dispatch)?\b"
    r")",
    re.IGNORECASE,
)

CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+")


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
    """Return the `if:` expression for `jobs.<job_name>` in a GitHub Actions workflow."""
    in_jobs = False
    job_indent: int | None = None
    in_target_job = False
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
            if indent == 0 and re.match(r"^jobs:\s*(?:#.*)?$", line):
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

        if_match = if_key_re.match(line)
        if if_match and len(if_match.group(1)) > job_indent:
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


def is_workflow_job_manual_only(workflow_text: str, job_name: str = "macos") -> bool:
    """Return True if `jobs.<job_name>` is gated exclusively on `workflow_dispatch`."""
    cond = extract_workflow_job_if(workflow_text, job_name)
    if not cond:
        return False
    branches = [branch.strip() for branch in cond.split("||") if branch.strip()]
    return bool(branches) and all(
        WORKFLOW_DISPATCH_EQ_RE.search(branch) for branch in branches
    )


def is_macos_ci_manual_only(repo_root: Path) -> bool:
    """Return True when `.github/workflows/check.yml` gates `macos` to `workflow_dispatch`."""
    workflow_path = repo_root / CI_WORKFLOW_PATH
    if not workflow_path.is_file():
        return False
    return is_workflow_job_manual_only(
        workflow_path.read_text(encoding="utf-8"),
        job_name="macos",
    )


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
) -> list[str]:
    """Scan a single markdown document and return human-readable violations."""
    violations: list[str] = []

    for block in iter_logical_blocks(text):
        joined = " ".join(line.strip() for _, line in block)
        first_line = block[0][1].lstrip()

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

        # 3. Check macOS CI validation claims when the macOS CI job is manual-only.
        if macos_ci_manual_only and MACOS_RE.search(joined):
            for clause in CLAUSE_SPLIT_RE.split(joined):
                if (
                    MACOS_RE.search(clause)
                    and CI_VALIDATION_RE.search(clause)
                    and not MACOS_UNSUPPORTED_OR_MANUAL_RE.search(clause)
                ):
                    lineno = _first_matching_line(block, MACOS_RE)
                    violations.append(
                        f"{rel_path}:{lineno}: claims CI validates or tests macOS while "
                        f"{CI_WORKFLOW_PATH.as_posix()} restricts the macos job to workflow_dispatch"
                    )
                    break

    return violations


def scan_repository(repo_root: Path) -> list[str]:
    """Scan all public markdown files under repo_root."""
    macos_manual_only = is_macos_ci_manual_only(repo_root)
    violations: list[str] = []
    for rel in iter_public_markdown_files(repo_root):
        content = (repo_root / rel).read_text(encoding="utf-8")
        violations.extend(
            scan_markdown_text(
                rel.as_posix(),
                content,
                macos_ci_manual_only=macos_manual_only,
            )
        )
    return violations


class DocHonestyRepositoryTests(unittest.TestCase):
    def test_public_docs_pass_honesty_scan(self) -> None:
        files = iter_public_markdown_files(REPO)
        self.assertIn(Path("README.md"), files)
        self.assertIn(Path("docs/format-spec/03-keys-and-signatures.md"), files)
        self.assertIn(Path("docs/onramp/README.md"), files)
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

    def test_macos_workflow_trigger_matches_public_disclaimers(self) -> None:
        workflow_path = REPO / CI_WORKFLOW_PATH
        self.assertTrue(workflow_path.is_file(), f"Missing {CI_WORKFLOW_PATH}")
        workflow_text = workflow_path.read_text(encoding="utf-8")
        self.assertIsNotNone(extract_workflow_job_if(workflow_text, "macos"))
        if is_workflow_job_manual_only(workflow_text, "macos"):
            for rel in ("README.md", "docs/onramp/README.md"):
                text = (REPO / rel).read_text(encoding="utf-8")
                self.assertRegex(
                    text,
                    re.compile(
                        r"macOS\s+is\s+not\s+a\s+supported(?:\s+native)?\s+platform",
                        re.IGNORECASE,
                    ),
                    f"{rel} must state that macOS is not a supported platform while macos CI is manual-only",
                )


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

    def test_parses_macos_workflow_manual_only_trigger(self) -> None:
        manual_workflow = (
            "name: check\n"
            "jobs:\n"
            "  macos:\n"
            "    name: check (macos apple silicon)\n"
            "    needs: [scope]\n"
            "    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n"
            "    runs-on: macos-15\n"
        )
        self.assertTrue(is_workflow_job_manual_only(manual_workflow, "macos"))

        auto_workflow = (
            "name: check\n"
            "jobs:\n"
            "  macos:\n"
            "    name: check (macos apple silicon)\n"
            "    if: needs.scope.outputs.skip != 'true'\n"
            "    runs-on: macos-15\n"
        )
        self.assertFalse(is_workflow_job_manual_only(auto_workflow, "macos"))

        mixed_workflow = (
            "name: check\n"
            "jobs:\n"
            "  macos:\n"
            "    if: github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n"
            "    runs-on: macos-15\n"
        )
        self.assertFalse(is_workflow_job_manual_only(mixed_workflow, "macos"))

    def test_rejects_false_macos_ci_claim_when_workflow_is_manual_only(self) -> None:
        readme_sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`), Windows\n"
            "  (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`).\n"
        )
        onramp_sample = (
            "- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux, "
            "Apple Silicon macOS (`macos-15`), and Windows, and tests the GitHub Action on Linux runners only.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "docs/onramp").mkdir(parents=True)
            (root / ".github/workflows/check.yml").write_text(
                "name: check\n"
                "jobs:\n"
                "  macos:\n"
                "    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n"
                "    runs-on: macos-15\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(readme_sample, encoding="utf-8")
            (root / "docs/onramp/README.md").write_text(onramp_sample, encoding="utf-8")

            violations = scan_repository(root)
            self.assertEqual(len(violations), 2)
            self.assertTrue(any(v.startswith("README.md:2:") for v in violations))
            self.assertTrue(
                any(v.startswith("docs/onramp/README.md:1:") for v in violations)
            )
            self.assertTrue(all("workflow_dispatch" in v for v in violations))

    def test_allows_unsupported_macos_disclaimer_when_workflow_is_manual_only(self) -> None:
        readme_sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`) and Windows\n"
            "  (`x86_64`) only. macOS is not a supported native platform in this preview;\n"
            "  macOS evaluators should run the Linux CLI inside the evaluation container.\n"
        )
        onramp_sample = (
            "- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux "
            "and Windows runners, and tests the GitHub Action on Linux runners only. "
            "macOS is not a supported platform in this preview.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "docs/onramp").mkdir(parents=True)
            (root / ".github/workflows/check.yml").write_text(
                "name: check\n"
                "jobs:\n"
                "  macos:\n"
                "    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n"
                "    runs-on: macos-15\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(readme_sample, encoding="utf-8")
            (root / "docs/onramp/README.md").write_text(onramp_sample, encoding="utf-8")

            violations = scan_repository(root)
            self.assertEqual(violations, [])

    def test_allows_macos_ci_claim_when_workflow_runs_automatically(self) -> None:
        readme_sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`), Windows\n"
            "  (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`).\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/check.yml").write_text(
                "name: check\n"
                "jobs:\n"
                "  macos:\n"
                "    if: needs.scope.outputs.skip != 'true'\n"
                "    runs-on: macos-15\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(readme_sample, encoding="utf-8")

            violations = scan_repository(root)
            self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
