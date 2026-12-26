#!/usr/bin/env python3
"""Proof-verify trust-anchor and diagnostic_only doc-honesty checks and tests."""

from __future__ import annotations

import re
import unittest
from collections.abc import Callable

DIAGNOSTIC_ONLY_CAMEL_RE = re.compile(r'"diagnosticOnly"')
PROOF_VERIFY_INVOCATION_RE = re.compile(
    r'(?:\$?"\$ORD"|\bord)\s+proof\s+verify\b([^\n`|;&]*)',
)
PROOF_VERIFY_TRUST_FLAG_RE = re.compile(r"(?:--trust-anchors\b|--repo\b|--help\b|-h\b)")
PROOF_VERIFY_REFUSAL_CONTEXT_RE = re.compile(
    r"(?:ERR_PCC_ACTION_SIGNATURE_INVALID|\bfails?\s+closed\b|\brefus(?:al|ed)\b|\bwithout\s+(?:--trust-anchors|trust\s+anchors)\b|doc-honesty:\s*allow-bare-proof-verify)",
    re.IGNORECASE,
)


def _checks_proof_verify_trust_anchors(rel_path: str) -> bool:
    return (
        rel_path in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/README.md")
        or rel_path.startswith(("docs/guides/", "docs/onramp/", "docs/m5/"))
    )


def _proof_verify_args_have_concrete_target(raw_args: str) -> bool:
    """Return True if the args after `ord proof verify` include a concrete bundle/path target."""
    tokens = raw_args.strip().split()
    if not tokens:
        return False
    flags_taking_value = {
        "--repo",
        "--trust-anchors",
        "--object-root",
        "--witness-trust-anchors",
        "--evaluation-time",
    }
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx].strip("[].,;:)")
        if not tok:
            idx += 1
            continue
        if tok.startswith("-"):
            flag_name = tok.split("=", 1)[0]
            if flag_name in flags_taking_value and "=" not in tok:
                idx += 2
            else:
                idx += 1
            continue
        return True
    return False


def scan_proof_verify_hygiene(
    rel_path: str,
    text: str,
    iter_logical_blocks: Callable[[str], list[list[tuple[int, str]]]],
) -> list[str]:
    """Check public markdown docs for camelCase diagnosticOnly and bare proof verify."""
    violations: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if DIAGNOSTIC_ONLY_CAMEL_RE.search(line):
            violations.append(
                f'{rel_path}:{lineno}: uses `"diagnosticOnly"` instead of `"diagnostic_only"` emitted by `ord proof show --json`'
            )

    if _checks_proof_verify_trust_anchors(rel_path):
        for block in iter_logical_blocks(text):
            joined_block = " ".join(line.strip() for _, line in block)
            if PROOF_VERIFY_REFUSAL_CONTEXT_RE.search(joined_block):
                continue
            for lineno, line in block:
                for match in PROOF_VERIFY_INVOCATION_RE.finditer(line):
                    raw_args = match.group(1)
                    if not _proof_verify_args_have_concrete_target(raw_args):
                        continue
                    if not PROOF_VERIFY_TRUST_FLAG_RE.search(raw_args):
                        violations.append(
                            f"{rel_path}:{lineno}: `ord proof verify` example omits `--trust-anchors` or `--repo` (fails closed without trust anchors)"
                        )
    return violations


class DocHonestyProofVerifyTests(unittest.TestCase):
    def test_rejects_bare_proof_verify_examples_and_camelcase_diagnostic_only(self) -> None:
        from scripts.test_doc_honesty import scan_markdown_text

        bad_readme = (
            "```console\n"
            '$ "$ORD" proof verify notes.ocp\n'
            "proof accepted\n"
            "```\n"
        )
        readme_v = scan_markdown_text("README.md", bad_readme)
        self.assertEqual(len(readme_v), 1)
        self.assertIn("README.md:2:", readme_v[0])
        self.assertIn("--trust-anchors", readme_v[0])

        bad_guide = (
            '- `--json`: emits `"diagnosticOnly":true`.\n\n'
            "```console\n"
            "ord proof verify /tmp/change.ocp --json\n"
            "```\n"
        )
        guide_v = scan_markdown_text("docs/guides/proofs-and-hosted.md", bad_guide)
        self.assertEqual(len(guide_v), 2)
        self.assertTrue(any('"diagnosticOnly"' in v for v in guide_v), guide_v)
        self.assertTrue(any("--trust-anchors" in v for v in guide_v), guide_v)

        good_guide = (
            '- `--json`: emits `"diagnostic_only":true`.\n\n'
            "Run `ord proof verify` offline.\n\n"
            "```console\n"
            "ord proof verify /tmp/change.ocp --trust-anchors .ord/signers --json\n"
            '$ "$ORD" proof verify --repo . notes.ocp\n'
            "```\n\n"
            "Omitting trust anchors fails closed with `ERR_PCC_ACTION_SIGNATURE_INVALID`:\n"
            "`ord proof verify notes.ocp --json`\n"
        )
        self.assertEqual(scan_markdown_text("docs/guides/proofs-and-hosted.md", good_guide), [])


if __name__ == "__main__":
    unittest.main()
