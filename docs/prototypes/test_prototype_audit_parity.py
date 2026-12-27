"""Synthetic parity tests for prototype command extraction and distribution honesty."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

try:
    from docs.prototypes.prototype_content_audit import (
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )
except ModuleNotFoundError:
    from prototype_content_audit import (  # type: ignore[import-not-found,no-redef]
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )


class PrototypeAuditParityTest(unittest.TestCase):
    def test_extracts_html_quick_cmd_placeholder_and_code_chip(self) -> None:
        html = (
            '<button data-quick-cmd="ord status --json">Status</button>\n'
            '<input placeholder="e.g. ord log --limit 5, ord proof verify bundle.ocp" />\n'
            '<span class="ord-pill code-chip">ord op log --limit 10</span>\n'
            '<span class="code-chip">$ ord bogus-chip-cmd --bad-flag</span>\n'
        )
        extracted = [cmd for _, cmd in extract_ord_commands_from_text(Path("sample.html"), html)]
        self.assertIn("ord status --json", extracted)
        self.assertIn("ord log --limit 5", extracted)
        self.assertIn("ord proof verify bundle.ocp", extracted)
        self.assertIn("ord op log --limit 10", extracted)
        self.assertIn("ord bogus-chip-cmd --bad-flag", extracted)

        with tempfile.TemporaryDirectory() as tmp:
            proto_dir = Path(tmp)
            (proto_dir / "sample.html").write_text(html, encoding="utf-8")
            report = audit_cli_commands(proto_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("bogus-chip-cmd" in str(err["command"]) for err in report["errors"]),
                report,
            )

    def test_extracts_js_dollar_and_prose_commands_while_excluding_english(self) -> None:
        js = (
            "const a = '$ ord status --json';\n"
            "const b = 'Run ord git sync to align refs with .git.';\n"
            "const c = 'Applied: ord git sync completed (0 errors).';\n"
            "const d = 'ord is a local-first binary for snapshots.';\n"
            "const e = 'Try ord nonexistent-subcmd --bogus for details.';\n"
            "const f = 'Hint: $ ord diff --bogus-flag';\n"
        )
        extracted = [cmd for _, cmd in extract_ord_commands_from_text(Path("sample.js"), js)]
        self.assertIn("ord status --json", extracted)
        self.assertIn("ord git sync", extracted)
        self.assertIn("ord nonexistent-subcmd --bogus", extracted)
        self.assertIn("ord diff --bogus-flag", extracted)
        self.assertFalse(any("ord is" in cmd for cmd in extracted), extracted)
        self.assertFalse(any("completed" in cmd for cmd in extracted), extracted)

        with tempfile.TemporaryDirectory() as tmp:
            proto_dir = Path(tmp)
            (proto_dir / "sample.js").write_text(js, encoding="utf-8")
            report = audit_cli_commands(proto_dir)
            self.assertFalse(report["passed"])
            err_cmds = [str(err["command"]) for err in report["errors"]]
            self.assertTrue(any("nonexistent-subcmd" in cmd for cmd in err_cmds), report)
            self.assertTrue(any("--bogus-flag" in cmd for cmd in err_cmds), report)

    def test_distribution_honesty_flags_stale_source_only_claims_when_release_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp)
            proto_dir = repo_root / "docs" / "prototypes"
            proto_dir.mkdir(parents=True)
            stale_html = (
                "<span class='ord-eyebrow'>TRY ORDINALITY · SOURCE PREVIEW</span>\n"
                "<p>Ordinality is a source-only developer preview.</p>\n"
            )
            (proto_dir / "TryIt.html").write_text(stale_html, encoding="utf-8")

            # Without release distribution files, source-only claims are allowed.
            self.assertEqual(audit_distribution_honesty(proto_dir, repo_root=repo_root), [])

            # Once release workflow & Homebrew formula template exist, stale claims must fail.
            (repo_root / ".github" / "workflows").mkdir(parents=True)
            (repo_root / ".github" / "workflows" / "release.yml").write_text("name: release\n", encoding="utf-8")
            (repo_root / "packaging" / "homebrew").mkdir(parents=True)
            (repo_root / "packaging" / "homebrew" / "ordinality.rb.tmpl").write_text("class Ordinality\n", encoding="utf-8")

            hits = audit_distribution_honesty(proto_dir, repo_root=repo_root)
            self.assertEqual(len(hits), 2, hits)
            self.assertTrue(all(h["rule"] == "stale_source_only_claim" for h in hits), hits)

            # Updating to accurate preview release copy clears all hits.
            (proto_dir / "TryIt.html").write_text(
                "<span class='ord-eyebrow'>TRY ORDINALITY · PREVIEW RELEASE</span>\n"
                "<p>Download prebuilt preview binaries or build from source.</p>\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_distribution_honesty(proto_dir, repo_root=repo_root), [])

    def test_walkthrough_chrome_compact_home_repo_and_deduplicated_onboarding_nav(self) -> None:
        prototypes_dir = Path(__file__).resolve().parent
        home_html = (prototypes_dir / "Home.html").read_text(encoding="utf-8")
        walkthrough_links = [
            line for line in home_html.splitlines()
            if '<a class="ord-walkthrough-link' in line
        ]
        self.assertEqual(len(walkthrough_links), 8)
        self.assertIn(
            'class="ord-walkthrough-repo" href="https://github.com/Ordinality-Labs/ordinality" '
            'aria-label="GitHub repository: Ordinality-Labs/ordinality">GitHub</a>',
            home_html,
        )

        for name in ("HowItWorks.html", "TryIt.html"):
            with self.subTest(page=name):
                html = (prototypes_dir / name).read_text(encoding="utf-8")
                self.assertNotIn("ord-walkthrough-nav", html)
                self.assertIn('data-prototype-disclosure="static-preview"', html)
                header_right = html.split('class="ord-header-right"', 1)[1].split("</div>", 1)[0]
                self.assertIn("https://github.com/Ordinality-Labs/ordinality", header_right)

        chrome_css = (prototypes_dir / "walkthrough-chrome.css").read_text(encoding="utf-8")
        self.assertIn(".ord-preview-banner:last-child", chrome_css)


if __name__ == "__main__":
    unittest.main()
