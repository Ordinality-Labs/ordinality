"""Archive, media, baseline, and aggregate docs-cap hygiene tests.

Split out of ``test_agent_navigation_hygiene.py`` to stay below the 1000-line
test-file size ratchet while keeping all ignore and scanner checks in one
unittest suite.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

try:
    from scripts.automation.agent_corpus_budget_support import find_duplicate_ignore_patterns
    from scripts.automation.agent_navigation_hygiene_support import (
        BINARY_MEDIA_EXTENSIONS,
        DATA_PAYLOAD_EXTENSIONS,
        HYGIENE_SCAN_DIRS,
        MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
        MAX_UNIGNORED_DOCS_BYTES,
        MAX_UNIGNORED_DOCS_DIR_BYTES,
        MAX_UNIGNORED_DOCS_TOTAL_BYTES,
        MAX_UNIGNORED_REPO_CORPUS_BYTES,
        WARN_UNIGNORED_REPO_CORPUS_RATIO,
        _glob_to_regex,
        collect_unignored_repo_files,
        find_large_unignored_data_files,
        find_large_unignored_docs,
        find_large_unignored_docs_dirs,
        format_repo_corpus_headroom_warning,
        format_repo_corpus_over_cap_error,
        is_ignored_by_patterns,
        parse_ignore_patterns,
        parse_spannercg_json_excludes,
        summarize_top_contributing_dirs,
        total_unignored_docs_bytes,
        total_unignored_repo_bytes,
    )
except ModuleNotFoundError:
    from agent_corpus_budget_support import find_duplicate_ignore_patterns
    from agent_navigation_hygiene_support import (
        BINARY_MEDIA_EXTENSIONS,
        DATA_PAYLOAD_EXTENSIONS,
        HYGIENE_SCAN_DIRS,
        MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
        MAX_UNIGNORED_DOCS_BYTES,
        MAX_UNIGNORED_DOCS_DIR_BYTES,
        MAX_UNIGNORED_DOCS_TOTAL_BYTES,
        MAX_UNIGNORED_REPO_CORPUS_BYTES,
        WARN_UNIGNORED_REPO_CORPUS_RATIO,
        _glob_to_regex,
        collect_unignored_repo_files,
        find_large_unignored_data_files,
        find_large_unignored_docs,
        find_large_unignored_docs_dirs,
        format_repo_corpus_headroom_warning,
        format_repo_corpus_over_cap_error,
        is_ignored_by_patterns,
        parse_ignore_patterns,
        parse_spannercg_json_excludes,
        summarize_top_contributing_dirs,
        total_unignored_docs_bytes,
        total_unignored_repo_bytes,
    )

ROOT = Path(__file__).resolve().parents[2]
IGNORE_PATH = ROOT / ".ignore"
SPANNERCG_IGNORE_PATH = ROOT / ".spannercgignore"
SPANNERCG_JSON_PATH = ROOT / "spannercg.json"
DOCS_DIR = ROOT / "docs"

REQUIRED_ARCHIVE_MEDIA_BASELINE_IGNORE_ENTRIES: tuple[str, ...] = (
    "scripts/*-baseline.json",
    "docs/m2/**",
    "docs/m3/**",
    "docs/m4/**",
    "docs/m5/**",
    "docs/m6/**",
    "docs/m7/**",
    "docs/m8/**",
    "docs/m9/**",
    "scripts/m7_*",
    "scripts/m8_*",
    "scripts/m8_lab/",
    "scripts/experiment-2/",
    "crates/pqvcs-server-sim/",
    "crates/pqvcs-server-sim-helper/",
    "crates/pqvcs-server-sim-test-support/",
    "crates/pqvcs-server-qualification/",
    "crates/pqvcs-bench/",
    "crates/pqvcs-e5-test-adapter/",
    "crates/pqvcs-feature-qualification-adapter/",
    "crates/pqvcs-evidence-gate-adapter/",
    "crates/pqvcs-nextest-adapter-common/",
    "crates/pqvcs-m8-production-adapter/",
    "crates/pqvcs-m8-production-service/",
    "crates/pqvcs-test-git-shim/",
    "crates/pqvcs-server-governance/",
    "crates/pqvcs-server-admission/",
    "crates/pqvcs-server-hosted-lifecycle/",
    "crates/pqvcs-server-ops-workflows/",
    "crates/pqvcs-build-firewall/",
    "crates/pqvcs-server-proofs-aux/",
    "crates/pqvcs-server-hosted-types/",
    "crates/pqvcs-server-concealment/",
    "crates/pqvcs-primitive-boundary/",
    "crates/pqvcs-sign-assets/",
    "crates/pqvcs-cli-assets/",
    "crates/pqvcs-server-ops/",
    "crates/pqvcs-server-proofs/",
    "crates/pqvcs-server-hosted/",
    "crates/*/tests/**",
    "tests/",
    "*_tests/",
    "editors/vscode/test/**",
    "crates/*-test-support/**",
    "*-test-support/",
    "**/tests.rs",
    "**/*_test*.rs",
    "**/test_*.py",
    "**/*_test.py",
    "**/*_test_support.py",
    "**/*.test.ts",
    "**/*.spec.ts",
    "site/**/*.jpg",
    "site/**/*.jpeg",
    "site/**/*.png",
    "site/**/*.gif",
    "site/**/*.webp",
    "site/**/*.ico",
    "site/**/*.pdf",
    "site/**/*.woff",
    "site/**/*.woff2",
    "site/ordinality-icon.svg",
)

ACTIVE_MILESTONE_SEARCHABLE_PATHS: tuple[str, ...] = ()

ACTIVE_PRODUCTION_SEARCHABLE_PATHS: tuple[str, ...] = (
    "crates/pqvcs-kernel/src/lib.rs",
    "crates/pqvcs-cli/src/main.rs",
    "scripts/automation/run_tests.py",
)

SITE_SEARCHABLE_SOURCE_PATHS: tuple[str, ...] = (
    "site/build.mjs",
    "site/handler.mjs",
    "site/site.js",
    "site/site.css",
    "site/home.html",
    "site/docs.html",
    "site/workflow.html",
    "site/try.html",
    "site/status.html",
    "site/layout.html",
    "site/README.md",
)


class AgentIgnoreHygieneMixin:
    """Mixin with archive, media, baseline, and aggregate docs-cap checks."""

    def _assert_no_duplicate_ignore_patterns(self, label: str, patterns: Sequence[str]) -> None:
        dups = find_duplicate_ignore_patterns(patterns)
        self.assertEqual(dups, [], f"{label} contains duplicate pattern(s):\n" + "\n".join(f"  {p}" for p in dups))

    def test_duplicate_ignore_patterns_are_rejected(self) -> None:
        self.assertEqual(find_duplicate_ignore_patterns(["Cargo.lock", "docs/m2/**"]), [])
        cases = (
            (".ignore", parse_ignore_patterns("Cargo.lock\ndocs/m2/**\nCargo.lock\n")),
            (".spannercgignore", parse_ignore_patterns("**/test_*.rs\n**/test_*.rs\n")),
            ("spannercg.json", parse_spannercg_json_excludes('{"exclude": ["docs/harness_common.py", "docs/harness_common.py"]}')),
        )
        for label, patterns in cases:
            with self.subTest(ignore_file=label), self.assertRaises(AssertionError) as ctx:
                self._assert_no_duplicate_ignore_patterns(label, patterns)
            self.assertIn(label, str(ctx.exception))
            self.assertIn(patterns[0], str(ctx.exception))

    def test_ignore_and_spannercgignore_exclude_archives_media_and_baselines(self) -> None:
        expected_ignored = (
            "docs/m2/README.md",
            "docs/m3/README.md",
            "docs/m4/approved-wire-table.md",
            "docs/m4/standalone-format/spec.md",
            "docs/m4/wire_table_data.py",
            "docs/m4/gen_wire_table.py",
            "docs/m5/README.md",
            "docs/m6/README.md",
            "docs/m7/candidate-wire-table.md",
            "docs/m8/historical/notes.md",
            "docs/m8/independent_reader.py",
            "docs/m9/evidence/report.md",
            "docs/m9/corpus_tool.py",
            "scripts/m7_qualify.py",
            "scripts/m8_check.py",
            "scripts/m8_lab/m8_lab.py",
            "scripts/experiment-2/eval.sh",
            "crates/pqvcs-server-sim/src/lib.rs",
            "crates/pqvcs-server-sim-helper/src/lib.rs",
            "crates/pqvcs-server-sim-test-support/src/lib.rs",
            "crates/pqvcs-server-qualification/src/lib.rs",
            "crates/pqvcs-bench/src/lib.rs",
            "crates/pqvcs-e5-test-adapter/src/lib.rs",
            "crates/pqvcs-feature-qualification-adapter/src/lib.rs",
            "crates/pqvcs-evidence-gate-adapter/src/lib.rs",
            "crates/pqvcs-nextest-adapter-common/src/lib.rs",
            "crates/pqvcs-m8-production-adapter/src/lib.rs",
            "crates/pqvcs-m8-production-service/src/main.rs",
            "crates/pqvcs-test-git-shim/src/main.rs",
            "crates/pqvcs-server-governance/src/lib.rs",
            "crates/pqvcs-server-admission/src/lib.rs",
            "crates/pqvcs-server-hosted-lifecycle/src/lib.rs",
            "crates/pqvcs-server-ops-workflows/src/lib.rs",
            "crates/pqvcs-build-firewall/src/lib.rs",
            "crates/pqvcs-server-proofs-aux/src/lib.rs",
            "crates/pqvcs-server-hosted-types/src/lib.rs",
            "crates/pqvcs-server-concealment/src/lib.rs",
            "crates/pqvcs-primitive-boundary/src/main.rs",
            "crates/pqvcs-sign-assets/src/main.rs",
            "crates/pqvcs-cli-assets/src/main.rs",
            "crates/pqvcs-server-ops/src/lib.rs",
            "crates/pqvcs-server-proofs/src/lib.rs",
            "crates/pqvcs-server-hosted/src/lib.rs",
            "crates/pqvcs-cli/tests/cli_core_integration.rs",
            "crates/pqvcs-cli-wc/src/wc/scan/tests/delta_only.rs",
            "crates/pqvcs-sign/src/verify/cache_tests/oidc.rs",
            "crates/pqvcs-kernel-test-support/src/lib.rs",
            "crates/pqvcs-cli/src/tests.rs",
            "crates/pqvcs-kernel/src/foo_test.rs",
            "scripts/automation/test_ci_scope.py",
            "scripts/automation/agent_ignore_hygiene_test.py",
            "scripts/automation/ci_scope_test_support.py",
            "editors/vscode/test/extension.test.ts",
            "infra/pulumi/index.spec.ts",
            "site/social.jpg",
            "site/ordinality-icon.svg",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/naming-guard-baseline.json",
            "scripts/visibility-ratchet-baseline.json",
            "scripts/wildcard-ratchet-baseline.json",
        )
        expected_searchable = (
            ACTIVE_MILESTONE_SEARCHABLE_PATHS
            + ACTIVE_PRODUCTION_SEARCHABLE_PATHS
            + SITE_SEARCHABLE_SOURCE_PATHS
        )

        for label, patterns in (
            (".ignore", parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))),
            (
                ".spannercgignore",
                parse_ignore_patterns(SPANNERCG_IGNORE_PATH.read_text(encoding="utf-8")),
            ),
            (
                "spannercg.json",
                parse_spannercg_json_excludes(SPANNERCG_JSON_PATH.read_text(encoding="utf-8")),
            ),
        ):
            for entry in REQUIRED_ARCHIVE_MEDIA_BASELINE_IGNORE_ENTRIES:
                with self.subTest(ignore_file=label, required_pattern=entry):
                    self.assertIn(
                        entry,
                        patterns,
                        f"{label} must include {entry!r}",
                    )
            for rel_path in expected_ignored:
                with self.subTest(ignore_file=label, ignored_path=rel_path):
                    self.assertTrue(
                        is_ignored_by_patterns(rel_path, patterns),
                        f"expected {rel_path!r} to be excluded by {label}",
                    )
            for rel_path in expected_searchable:
                with self.subTest(ignore_file=label, searchable_path=rel_path):
                    self.assertFalse(
                        is_ignored_by_patterns(rel_path, patterns),
                        f"expected {rel_path!r} to remain searchable/indexed by {label}",
                    )

    def test_ripgrep_root_excludes_archives_media_and_baselines_while_keeping_active_sources(
        self,
    ) -> None:
        rg_bin = shutil.which("rg")
        if rg_bin is None:
            self.skipTest("ripgrep (rg) is not installed on PATH")

        proc = subprocess.run(
            [rg_bin, "--files"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        root_files = {
            line.replace("\\", "/")
            for line in proc.stdout.splitlines()
            if line.strip()
        }

        for excluded in (
            "site/social.jpg",
            "site/ordinality-icon.svg",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/naming-guard-baseline.json",
            "scripts/visibility-ratchet-baseline.json",
            "scripts/wildcard-ratchet-baseline.json",
            "docs/m4/wire_table_data.py",
            "docs/m4/gen_wire_table.py",
            "docs/m8/independent_reader.py",
            "docs/m9/corpus_tool.py",
            "scripts/m7_qualify.py",
            "scripts/m8_check.py",
            "scripts/m8_lab/m8_lab.py",
            "scripts/experiment-2/eval.sh",
            "crates/pqvcs-server-sim/Cargo.toml",
            "crates/pqvcs-bench/Cargo.toml",
            "crates/pqvcs-kernel-test-support/Cargo.toml",
            "scripts/automation/agent_ignore_hygiene_test.py",
            "scripts/automation/test_agent_navigation_hygiene.py",
        ):
            with self.subTest(excluded=excluded):
                self.assertNotIn(excluded, root_files)

        milestone_prefixes = tuple(f"docs/m{idx}/" for idx in range(2, 10))
        unignored_milestone_files = sorted(
            path for path in root_files if path.startswith(milestone_prefixes)
        )
        self.assertEqual(
            unignored_milestone_files,
            sorted(ACTIVE_MILESTONE_SEARCHABLE_PATHS),
            "historical milestone archives and scripts under docs/m2..m9 must be excluded by default",
        )

        for searchable in ACTIVE_PRODUCTION_SEARCHABLE_PATHS + SITE_SEARCHABLE_SOURCE_PATHS:
            with self.subTest(searchable=searchable):
                self.assertIn(searchable, root_files)

    def test_total_unignored_docs_bytes_within_cap(self) -> None:
        self.assertTrue(DOCS_DIR.is_dir(), "expected docs/ directory to exist")
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        total_bytes = total_unignored_docs_bytes(ROOT, patterns)
        self.assertLessEqual(
            total_bytes,
            MAX_UNIGNORED_DOCS_TOTAL_BYTES,
            f"total unignored docs/ size ({total_bytes} bytes) exceeds "
            f"{MAX_UNIGNORED_DOCS_TOTAL_BYTES} bytes ({MAX_UNIGNORED_DOCS_TOTAL_BYTES // 1024} KiB); "
            "exclude historical archives in both .ignore and .spannercgignore",
        )

    def _assert_repo_corpus_within_cap(
        self,
        files: Sequence[tuple[str, int]],
        *,
        max_bytes: int = MAX_UNIGNORED_REPO_CORPUS_BYTES,
        warn_ratio: float = WARN_UNIGNORED_REPO_CORPUS_RATIO,
        stderr: TextIO | None = None,
        github_actions: bool | None = None,
    ) -> None:
        total_bytes = sum(size for _, size in files)
        if total_bytes > max_bytes:
            self.assertLessEqual(
                total_bytes,
                max_bytes,
                format_repo_corpus_over_cap_error(files, max_bytes=max_bytes),
            )
            return

        warning = format_repo_corpus_headroom_warning(
            files,
            max_bytes=max_bytes,
            warn_ratio=warn_ratio,
        )
        if warning is not None:
            headline, details = warning
            out = sys.stderr if stderr is None else stderr
            in_gha = (
                os.environ.get("GITHUB_ACTIONS") == "true"
                if github_actions is None
                else github_actions
            )
            prefix = "::warning::" if in_gha else "warning: "
            print(f"{prefix}{headline}\n{details}", file=out, flush=True)

    def test_total_unignored_repo_bytes_within_cap(self) -> None:
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        files = collect_unignored_repo_files(ROOT, patterns)
        self._assert_repo_corpus_within_cap(files)

    def test_repo_corpus_budget_below_warning_warning_band_and_over_cap(self) -> None:
        cap = MAX_UNIGNORED_REPO_CORPUS_BYTES
        self.assertEqual(cap, 24 * 1024 * 1024)
        self.assertEqual(WARN_UNIGNORED_REPO_CORPUS_RATIO, 0.90)

        # Below warning threshold (including exact 90% boundary): passes silently.
        warn_boundary = int(cap * WARN_UNIGNORED_REPO_CORPUS_RATIO)
        for label, size in (("well_below", cap // 2), ("at_boundary", warn_boundary)):
            with self.subTest(case=label):
                files = [("crates/pqvcs-kernel/src/lib.rs", size)]
                buf = io.StringIO()
                self._assert_repo_corpus_within_cap(
                    files,
                    stderr=buf,
                    github_actions=True,
                )
                self.assertEqual(buf.getvalue(), "")

        # Warning band (91% of cap): passes and emits GitHub Actions ::warning:: and local notice.
        warning_total = int(cap * 0.91)
        crates_part = warning_total - 200_000
        scripts_part = 150_000
        docs_part = 50_000
        warning_files = [
            ("crates/pqvcs-cli/src/main.rs", crates_part),
            ("scripts/automation/run_tests.py", scripts_part),
            ("docs/agent-context/conventions.md", docs_part),
        ]
        self.assertEqual(
            summarize_top_contributing_dirs(warning_files),
            [
                ("crates/pqvcs-cli", crates_part),
                ("scripts/automation", scripts_part),
                ("docs/agent-context", docs_part),
            ],
        )

        gha_buf = io.StringIO()
        self._assert_repo_corpus_within_cap(
            warning_files,
            stderr=gha_buf,
            github_actions=True,
        )
        gha_output = gha_buf.getvalue()
        self.assertTrue(gha_output.startswith("::warning::"), gha_output)
        self.assertIn(f"{cap - warning_total} bytes remaining", gha_output)
        self.assertIn("crates/pqvcs-cli", gha_output)
        self.assertIn("crates/pqvcs-cli/src/main.rs", gha_output)

        local_buf = io.StringIO()
        self._assert_repo_corpus_within_cap(
            warning_files,
            stderr=local_buf,
            github_actions=False,
        )
        local_output = local_buf.getvalue()
        self.assertTrue(local_output.startswith("warning: "), local_output)
        self.assertNotIn("::warning::", local_output)
        self.assertIn(f"{cap - warning_total} bytes remaining", local_output)
        self.assertIn("scripts/automation", local_output)

        # Over cap (>100% of cap): hard failure with largest-file breakdown.
        over_cap_files = [
            ("crates/pqvcs-kernel/src/lib.rs", cap),
            ("crates/pqvcs-cli/src/extra.rs", 4096),
        ]
        over_buf = io.StringIO()
        with self.assertRaises(AssertionError) as ctx:
            self._assert_repo_corpus_within_cap(
                over_cap_files,
                stderr=over_buf,
                github_actions=True,
            )
        error_text = str(ctx.exception)
        self.assertIn("Largest unignored files:", error_text)
        self.assertIn("crates/pqvcs-kernel/src/lib.rs", error_text)
        self.assertIn("crates/pqvcs-cli/src/extra.rs", error_text)
        self.assertIn("Largest unignored directories:", error_text)
        self.assertEqual(over_buf.getvalue(), "")

    def test_total_unignored_repo_bytes_catches_crates_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            prod_file = tmp_root / "crates" / "pqvcs-kernel" / "src" / "lib.rs"
            prod_file.parent.mkdir(parents=True, exist_ok=True)
            prod_file.write_bytes(b"a" * 1024)

            oversized_crate_file = tmp_root / "crates" / "pqvcs-new-harness" / "src" / "lib.rs"
            oversized_crate_file.parent.mkdir(parents=True, exist_ok=True)
            oversized_crate_file.write_bytes(b"x" * MAX_UNIGNORED_REPO_CORPUS_BYTES)

            unignored_total = total_unignored_repo_bytes(tmp_root, [])
            self.assertEqual(unignored_total, MAX_UNIGNORED_REPO_CORPUS_BYTES + 1024)
            self.assertGreater(unignored_total, MAX_UNIGNORED_REPO_CORPUS_BYTES)

            reduced_total = total_unignored_repo_bytes(
                tmp_root,
                ["crates/pqvcs-new-harness/"],
            )
            self.assertEqual(reduced_total, 1024)
            self.assertLessEqual(reduced_total, MAX_UNIGNORED_REPO_CORPUS_BYTES)

    def test_hygiene_scanner_catches_unignored_baselines_and_binary_media(self) -> None:
        self.assertIn("scripts", HYGIENE_SCAN_DIRS)
        self.assertIn("site", HYGIENE_SCAN_DIRS)
        expected_media_exts = {
            ".jpg",
            ".jpeg",
            ".png",
            ".gif",
            ".webp",
            ".ico",
            ".pdf",
            ".woff",
            ".woff2",
        }
        self.assertTrue(expected_media_exts <= BINARY_MEDIA_EXTENSIONS)
        self.assertTrue(expected_media_exts <= DATA_PAYLOAD_EXTENSIONS)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            oversized = b"x" * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1)
            flagged_rel_paths = (
                "docs/guides/manual.pdf",
                "scripts/new-ratchet-baseline.json",
                "site/banner.jpg",
                "site/diagram.png",
                "site/fonts/body.woff2",
            )
            for rel in flagged_rel_paths:
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(oversized)

            # Non-media site source under 200 KiB, small media under 16 KiB, and
            # untracked Worker build outputs under site/dist/ stay allowed.
            css_file = tmp_root / "site" / "site.css"
            css_file.write_bytes(b"a" * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 4096))
            small_img = tmp_root / "site" / "thumb.jpg"
            small_img.write_bytes(b"b" * 1024)
            built_worker = tmp_root / "site" / "dist" / "worker.mjs"
            built_worker.parent.mkdir(parents=True, exist_ok=True)
            built_worker.write_bytes(b"c" * (MAX_UNIGNORED_DOCS_BYTES + 1024))

            # Searchable package manifests (e.g. editors/vscode/package.json) use the 200 KiB
            # source cap, whereas non-manifest JSON payloads under editors/ still hit 16 KiB.
            manifest = tmp_root / "editors" / "vscode" / "package.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_bytes(b"{}" + b" " * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1024))
            editor_dump = tmp_root / "editors" / "vscode" / "schema-dump.json"
            editor_dump.write_bytes(oversized)
            huge_manifest = tmp_root / "editors" / "other" / "package.json"
            huge_manifest.parent.mkdir(parents=True, exist_ok=True)
            huge_manifest.write_bytes(b"x" * (MAX_UNIGNORED_DOCS_BYTES + 1))

            expected_offenders = sorted(
                [(rel, len(oversized)) for rel in flagged_rel_paths]
                + [
                    ("editors/vscode/schema-dump.json", len(oversized)),
                    ("editors/other/package.json", MAX_UNIGNORED_DOCS_BYTES + 1),
                ]
            )
            self.assertEqual(
                find_large_unignored_data_files(tmp_root, []),
                expected_offenders,
            )
            self.assertEqual(
                find_large_unignored_data_files(
                    tmp_root,
                    [
                        "docs/**/*.pdf",
                        "editors/other/package.json",
                        "editors/vscode/schema-dump.json",
                        "scripts/*-baseline.json",
                        "site/**/*.jpg",
                        "site/**/*.png",
                        "site/**/*.woff2",
                    ],
                ),
                [],
            )

    def test_large_unignored_docs_dirs_flags_aggregate_subtree_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            chunk_size = 150 * 1024
            self.assertLess(chunk_size, MAX_UNIGNORED_DOCS_BYTES)
            file_paths = (
                "docs/static-site/part-1.js",
                "docs/static-site/part-2.js",
                "docs/static-site/part-3.html",
                "docs/static-site/part-4.css",
                "docs/static-site/nested/part-5.js",
            )
            for rel in file_paths:
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"x" * chunk_size)

            small_doc = tmp_root / "docs" / "guides" / "intro.md"
            small_doc.parent.mkdir(parents=True, exist_ok=True)
            small_doc.write_bytes(b"a" * (10 * 1024))

            # Per-file check alone allows every file under 200 KiB.
            self.assertEqual(find_large_unignored_docs(tmp_root, []), [])

            # Directory-level aggregate cap catches the 750 KiB subtree.
            self.assertEqual(
                find_large_unignored_docs_dirs(tmp_root, []),
                [("docs/static-site", len(file_paths) * chunk_size)],
            )

            # Ignoring the subtree clears the violation.
            self.assertEqual(
                find_large_unignored_docs_dirs(tmp_root, ["docs/static-site/**"]),
                [],
            )

    def test_total_unignored_docs_bytes_catches_cross_directory_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            chunk_size = 150 * 1024
            self.assertLess(chunk_size, MAX_UNIGNORED_DOCS_BYTES)
            self.assertLess(3 * chunk_size, MAX_UNIGNORED_DOCS_DIR_BYTES)
            self.assertGreater(9 * chunk_size, MAX_UNIGNORED_DOCS_TOTAL_BYTES)

            for subdir in ("m10", "m11", "m12"):
                for idx in range(3):
                    target = tmp_root / "docs" / subdir / f"part-{idx}.md"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(b"x" * chunk_size)

            # Individual files (<200 KiB) and individual subdirs (450 KiB < 640 KiB) pass.
            self.assertEqual(find_large_unignored_docs(tmp_root, []), [])
            self.assertEqual(find_large_unignored_docs_dirs(tmp_root, []), [])

            # Aggregate docs/ cap catches the 1,350 KiB total.
            self.assertEqual(total_unignored_docs_bytes(tmp_root, []), 9 * chunk_size)
            self.assertGreater(
                total_unignored_docs_bytes(tmp_root, []),
                MAX_UNIGNORED_DOCS_TOTAL_BYTES,
            )

            # Ignoring one archive directory brings total back under the 1 MiB cap.
            reduced_total = total_unignored_docs_bytes(tmp_root, ["docs/m10/**"])
            self.assertEqual(reduced_total, 6 * chunk_size)
            self.assertLessEqual(reduced_total, MAX_UNIGNORED_DOCS_TOTAL_BYTES)

    def test_negation_parity_between_ripgrep_and_python_matcher(self) -> None:
        rg_bin = shutil.which("rg")
        if rg_bin is None:
            self.skipTest("ripgrep (rg) is not installed on PATH")

        sample_files = (
            "docs/m2/report.md",
            "docs/m4/approved-wire-table.md",
            "docs/m4/wire_table_data.py",
            "docs/m4/gen_wire_table.py",
            "docs/m8/historical/old.md",
            "docs/m8/independent_reader.py",
            "docs/m9/evidence/log.md",
            "docs/m9/corpus_tool.py",
        )
        ignore_text = "\n".join(
            (
                "docs/m2/**",
                "docs/m4/**",
                "!docs/m4/wire_table_data.py",
                "!docs/m4/gen_wire_table.py",
                "docs/m8/**",
                "!docs/m8/independent_reader.py",
                "docs/m9/**",
                "!docs/m9/corpus_tool.py",
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for rel in sample_files:
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("sample\n", encoding="utf-8")
            (tmp_root / ".ignore").write_text(ignore_text + "\n", encoding="utf-8")

            proc = subprocess.run(
                [rg_bin, "--files"],
                cwd=tmp_root,
                check=True,
                capture_output=True,
                text=True,
            )
            rg_kept = sorted(
                line.replace("\\", "/")
                for line in proc.stdout.splitlines()
                if line.strip()
            )
            patterns = parse_ignore_patterns(ignore_text)
            py_kept = sorted(
                rel for rel in sample_files if not is_ignored_by_patterns(rel, patterns)
            )
            expected_kept = sorted(
                (
                    "docs/m4/wire_table_data.py",
                    "docs/m4/gen_wire_table.py",
                    "docs/m8/independent_reader.py",
                    "docs/m9/corpus_tool.py",
                )
            )
            self.assertEqual(rg_kept, expected_kept)
            self.assertEqual(py_kept, rg_kept)

    def test_package_manifests_use_source_cap_not_data_payload_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            manifest_size = MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1024
            pkg_json = tmp_root / "editors" / "vscode" / "package.json"
            pkg_json.parent.mkdir(parents=True, exist_ok=True)
            pkg_json.write_bytes(b" " * manifest_size)

            cargo_toml = tmp_root / "sidecars" / "ord-tui" / "Cargo.toml"
            cargo_toml.parent.mkdir(parents=True, exist_ok=True)
            cargo_toml.write_bytes(b" " * manifest_size)

            # Non-manifest JSON above 16 KiB must still be flagged.
            data_json = tmp_root / "editors" / "vscode" / "generated-data.json"
            data_json.write_bytes(b"x" * manifest_size)

            self.assertEqual(
                find_large_unignored_data_files(tmp_root, []),
                [("editors/vscode/generated-data.json", manifest_size)],
            )

            # Package manifests exceeding the 200 KiB cap must still be flagged.
            oversized_manifest = MAX_UNIGNORED_DOCS_BYTES + 1
            pkg_json.write_bytes(b" " * oversized_manifest)
            self.assertEqual(
                find_large_unignored_data_files(tmp_root, []),
                [
                    ("editors/vscode/generated-data.json", manifest_size),
                    ("editors/vscode/package.json", oversized_manifest),
                ],
            )

    def test_parse_spannercg_json_excludes_rejects_malformed_configs(self) -> None:
        self.assertEqual(
            parse_spannercg_json_excludes('{"exclude": ["docs/m4/**", "!docs/m4/gen_wire_table.py"]}'),
            ["docs/m4/**", "!docs/m4/gen_wire_table.py"],
        )
        for label, raw in (
            ("invalid_json", "{not-json"),
            ("top_level_list", '["Cargo.lock"]'),
            ("missing_exclude", "{}"),
            ("empty_exclude", '{"exclude": []}'),
            ("non_string_entry", '{"exclude": ["Cargo.lock", 123]}'),
            ("blank_entry", '{"exclude": ["Cargo.lock", "   "]}'),
        ):
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    parse_spannercg_json_excludes(raw)

    def test_cached_glob_to_regex_and_pattern_matching_parity(self) -> None:
        _glob_to_regex.cache_clear()
        first = _glob_to_regex("docs/**/*.json")
        second = _glob_to_regex("docs/**/*.json")
        self.assertIs(first, second)
        cache_info = _glob_to_regex.cache_info()
        self.assertEqual(cache_info.misses, 1)
        self.assertEqual(cache_info.hits, 1)

        patterns = (
            "/docs/**/*.json",
            "!docs/m7/keep.json",
            "build/",
            "crates/*/generated/",
            "crates/*/tests/**",
            "*.lock",
            "docs/m?/note.md",
            "   ",
            "!",
        )
        cases = (
            ("docs/top.json", True),
            ("docs/m7/audit.json", True),
            ("docs\\m7\\audit.json", True),
            ("/docs/m7/audit.json", True),
            ("docs/m7/keep.json", False),
            ("docs\\m7\\keep.json", False),
            ("build/out.txt", True),
            ("nested/build/out.txt", True),
            ("build", True),
            ("crates/a/generated/file.rs", True),
            ("crates/a/b/generated/file.rs", False),
            ("crates/a/tests/unit.rs", True),
            ("crates/a/tests/nested/unit.rs", True),
            ("Cargo.lock", True),
            ("sidecars/ord-tui/Cargo.lock", True),
            ("docs/m7/note.md", True),
            ("docs/m10/note.md", False),
            ("crates/a/src/lib.rs", False),
        )
        # Evaluate twice so both cold and warm caches produce identical results.
        for _ in range(2):
            for rel_path, expected in cases:
                with self.subTest(rel_path=rel_path):
                    self.assertEqual(is_ignored_by_patterns(rel_path, patterns), expected)
