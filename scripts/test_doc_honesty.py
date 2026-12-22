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


def scan_markdown_text(rel_path: str, text: str) -> list[str]:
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

    return violations


def scan_repository(repo_root: Path) -> list[str]:
    """Scan all public markdown files under repo_root."""
    violations: list[str] = []
    for rel in iter_public_markdown_files(repo_root):
        content = (repo_root / rel).read_text(encoding="utf-8")
        violations.extend(scan_markdown_text(rel.as_posix(), content))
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


if __name__ == "__main__":
    unittest.main()
