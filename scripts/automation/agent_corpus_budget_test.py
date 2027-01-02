"""Corpus budget, area sub-budget, and ignore-drift guardrail tests.

Split out of ``agent_ignore_hygiene_test.py`` to stay below the 800-line
test-file size ratchet while keeping all corpus and drift checks in
``test_agent_navigation_hygiene.py``.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO

try:
    from scripts.automation.agent_corpus_budget_support import (
        INLINE_TEST_CFG_RE,
        MAX_INLINE_RUST_TEST_BYTES,
        MAX_UNIGNORED_ACTIONS_CORPUS_BYTES,
        MAX_UNIGNORED_CRATES_CORPUS_BYTES,
        MAX_UNIGNORED_DOCS_CORPUS_BYTES,
        MAX_UNIGNORED_EDITORS_CORPUS_BYTES,
        MAX_UNIGNORED_SCRIPTS_CORPUS_BYTES,
        MAX_UNIGNORED_SIDECARS_CORPUS_BYTES,
        MAX_UNIGNORED_SITE_CORPUS_BYTES,
        UNIGNORED_AREA_CORPUS_BUDGETS,
        compile_ignore_patterns,
        find_over_cap_area_budgets,
        find_unignored_site_harnesses,
        find_unignored_test_only_support_modules,
        format_area_corpus_headroom_warnings,
        format_area_corpus_over_cap_error,
        measure_unignored_inline_rust_test_bytes,
    )
    from scripts.automation.agent_navigation_hygiene_support import (
        MAX_UNIGNORED_REPO_CORPUS_BYTES,
        WARN_UNIGNORED_REPO_CORPUS_RATIO,
        collect_unignored_repo_files,
        find_large_unignored_data_files,
        find_large_unignored_docs_dirs,
        find_unignored_lockfiles,
        format_repo_corpus_headroom_warning,
        format_repo_corpus_over_cap_error,
        is_ignored_by_patterns,
        parse_ignore_patterns,
        summarize_top_contributing_dirs,
        total_unignored_docs_bytes,
        total_unignored_repo_bytes,
    )
    from scripts.rust_lexer import find_inline_test_module_spans
except ModuleNotFoundError:
    from agent_corpus_budget_support import (
        INLINE_TEST_CFG_RE,
        MAX_INLINE_RUST_TEST_BYTES,
        MAX_UNIGNORED_ACTIONS_CORPUS_BYTES,
        MAX_UNIGNORED_CRATES_CORPUS_BYTES,
        MAX_UNIGNORED_DOCS_CORPUS_BYTES,
        MAX_UNIGNORED_EDITORS_CORPUS_BYTES,
        MAX_UNIGNORED_SCRIPTS_CORPUS_BYTES,
        MAX_UNIGNORED_SIDECARS_CORPUS_BYTES,
        MAX_UNIGNORED_SITE_CORPUS_BYTES,
        UNIGNORED_AREA_CORPUS_BUDGETS,
        compile_ignore_patterns,
        find_over_cap_area_budgets,
        find_unignored_site_harnesses,
        find_unignored_test_only_support_modules,
        format_area_corpus_headroom_warnings,
        format_area_corpus_over_cap_error,
        measure_unignored_inline_rust_test_bytes,
    )
    from agent_navigation_hygiene_support import (
        MAX_UNIGNORED_REPO_CORPUS_BYTES,
        WARN_UNIGNORED_REPO_CORPUS_RATIO,
        collect_unignored_repo_files,
        find_large_unignored_data_files,
        find_large_unignored_docs_dirs,
        find_unignored_lockfiles,
        format_repo_corpus_headroom_warning,
        format_repo_corpus_over_cap_error,
        is_ignored_by_patterns,
        parse_ignore_patterns,
        summarize_top_contributing_dirs,
        total_unignored_docs_bytes,
        total_unignored_repo_bytes,
    )
    from rust_lexer import find_inline_test_module_spans

ROOT = Path(__file__).resolve().parents[2]
IGNORE_PATH = ROOT / ".ignore"

SITE_SEARCHABLE_SOURCE_PATHS: tuple[str, ...] = (
    "site/build.mjs",
    "site/handler.mjs",
    "site/site.js",
    "site/deploy_alert_issue.py",
    "site/README.md",
)


class AgentCorpusBudgetMixin:
    """Mixin with repo/area corpus budgets and ignore-drift guardrail checks."""

    _cached_root_ignore_patterns: tuple[str, ...] | None = None
    _cached_root_unignored_files: tuple[tuple[str, int], ...] | None = None

    @classmethod
    def _root_ignore_patterns(cls) -> tuple[str, ...]:
        if cls._cached_root_ignore_patterns is None:
            cls._cached_root_ignore_patterns = tuple(
                parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
            )
        return cls._cached_root_ignore_patterns

    @classmethod
    def _root_unignored_files(cls) -> tuple[tuple[str, int], ...]:
        if cls._cached_root_unignored_files is None:
            cls._cached_root_unignored_files = tuple(
                collect_unignored_repo_files(ROOT, cls._root_ignore_patterns())
            )
        return cls._cached_root_unignored_files

    def _assert_repo_corpus_within_cap(
        self,
        files: Sequence[tuple[str, int]],
        *,
        max_bytes: int = MAX_UNIGNORED_REPO_CORPUS_BYTES,
        area_budgets: Mapping[str, int] = UNIGNORED_AREA_CORPUS_BUDGETS,
        warn_ratio: float = WARN_UNIGNORED_REPO_CORPUS_RATIO,
        stderr: TextIO | None = None,
        github_actions: bool | None = None,
    ) -> None:
        over_cap_areas = find_over_cap_area_budgets(files, area_budgets=area_budgets)
        if over_cap_areas:
            area, area_total, area_cap, area_files = over_cap_areas[0]
            self.assertLessEqual(
                area_total,
                area_cap,
                format_area_corpus_over_cap_error(area, area_files, max_bytes=area_cap),
            )
            return

        total_bytes = sum(size for _, size in files)
        if total_bytes > max_bytes:
            self.assertLessEqual(
                total_bytes,
                max_bytes,
                format_repo_corpus_over_cap_error(files, max_bytes=max_bytes),
            )
            return

        warnings = format_area_corpus_headroom_warnings(
            files,
            area_budgets=area_budgets,
            warn_ratio=warn_ratio,
        )
        aggregate_warning = format_repo_corpus_headroom_warning(
            files,
            max_bytes=max_bytes,
            warn_ratio=warn_ratio,
        )
        if aggregate_warning is not None:
            warnings.append(aggregate_warning)
        if warnings:
            out = sys.stderr if stderr is None else stderr
            in_gha = (
                os.environ.get("GITHUB_ACTIONS") == "true"
                if github_actions is None
                else github_actions
            )
            prefix = "::warning::" if in_gha else "warning: "
            for headline, details in warnings:
                print(f"{prefix}{headline}\n{details}", file=out, flush=True)

    def test_total_unignored_repo_bytes_within_cap(self) -> None:
        files = self._root_unignored_files()
        self._assert_repo_corpus_within_cap(files)

    def test_repo_corpus_budget_below_warning_warning_band_and_over_cap(self) -> None:
        cap = MAX_UNIGNORED_REPO_CORPUS_BYTES
        self.assertEqual(cap, 27 * 1024 * 1024)
        self.assertEqual(WARN_UNIGNORED_REPO_CORPUS_RATIO, 0.90)
        self.assertEqual(
            UNIGNORED_AREA_CORPUS_BUDGETS,
            {
                "crates": MAX_UNIGNORED_CRATES_CORPUS_BYTES,
                "sidecars": MAX_UNIGNORED_SIDECARS_CORPUS_BYTES,
                "scripts": MAX_UNIGNORED_SCRIPTS_CORPUS_BYTES,
                "site": MAX_UNIGNORED_SITE_CORPUS_BYTES,
                "docs": MAX_UNIGNORED_DOCS_CORPUS_BYTES,
                "editors": MAX_UNIGNORED_EDITORS_CORPUS_BYTES,
                "actions": MAX_UNIGNORED_ACTIONS_CORPUS_BYTES,
            },
        )

        # Below warning threshold (including exact 90% boundary): passes silently.
        warn_boundary = int(cap * WARN_UNIGNORED_REPO_CORPUS_RATIO)
        for label, size in (("well_below", cap // 2), ("at_boundary", warn_boundary)):
            with self.subTest(case=label):
                files = [("crates/pqvcs-kernel/src/lib.rs", size)]
                buf = io.StringIO()
                self._assert_repo_corpus_within_cap(
                    files,
                    area_budgets={},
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
            area_budgets={},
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
            area_budgets={},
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
                area_budgets={},
                stderr=over_buf,
                github_actions=True,
            )
        error_text = str(ctx.exception)
        self.assertIn("Largest unignored files:", error_text)
        self.assertIn("crates/pqvcs-kernel/src/lib.rs", error_text)
        self.assertIn("crates/pqvcs-cli/src/extra.rs", error_text)
        self.assertIn("Largest unignored directories:", error_text)
        self.assertEqual(over_buf.getvalue(), "")

        # Area sub-budgets (crates/, sidecars/, scripts/, site/, docs/, editors/, actions/): below warning, warning band, and over cap.
        for area, sample_path in (
            ("crates", "crates/pqvcs-kernel/src/sample.rs"),
            ("sidecars", "sidecars/ord-mcp/src/sample.rs"),
            ("scripts", "scripts/automation/sample.py"),
            ("site", "site/sample.mjs"),
            ("docs", "docs/guides/sample.md"),
            ("editors", "editors/vscode/src/sample.ts"),
            ("actions", "actions/export-gha-cache-env/sample.js"),
        ):
            area_cap = UNIGNORED_AREA_CORPUS_BUDGETS[area]
            with self.subTest(area=area, band="below_warning"):
                buf = io.StringIO()
                self._assert_repo_corpus_within_cap(
                    [(sample_path, int(area_cap * WARN_UNIGNORED_REPO_CORPUS_RATIO))],
                    stderr=buf,
                    github_actions=True,
                )
                self.assertEqual(buf.getvalue(), "")
            with self.subTest(area=area, band="warning"):
                buf = io.StringIO()
                self._assert_repo_corpus_within_cap(
                    [(sample_path, int(area_cap * 0.92))],
                    stderr=buf,
                    github_actions=True,
                )
                out = buf.getvalue()
                self.assertTrue(out.startswith("::warning::"), out)
                self.assertIn(f"unignored {area}/ corpus reached", out)
                self.assertIn(sample_path, out)
            with self.subTest(area=area, band="over_cap"):
                with self.assertRaises(AssertionError) as area_ctx:
                    self._assert_repo_corpus_within_cap(
                        [(sample_path, area_cap + 1)],
                        stderr=io.StringIO(),
                        github_actions=False,
                    )
                self.assertIn(f"unignored {area}/ corpus", str(area_ctx.exception))
                self.assertIn(sample_path, str(area_ctx.exception))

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

    def test_no_unignored_test_only_automation_support_modules(self) -> None:
        patterns = self._root_ignore_patterns()
        offenders = find_unignored_test_only_support_modules(
            ROOT, patterns, is_ignored_by_patterns
        )
        self.assertEqual(
            offenders,
            [],
            "found unignored test-only scripts/automation/*_support.py module(s); "
            "exclude them in .ignore, .spannercgignore, and spannercg.json:\n"
            + "\n".join(f"  {rel} (imported by {', '.join(imps)})" for rel, imps in offenders),
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            auto_dir = tmp_root / "scripts" / "automation"
            auto_dir.mkdir(parents=True)
            (auto_dir / "chain_support.py").write_text("CHAIN = 2\n", encoding="utf-8")
            (auto_dir / "prod_support.py").write_text("PROD = 3\n", encoding="utf-8")
            (auto_dir / "only_test_support.py").write_text(
                "from scripts.automation import chain_support\nVALUE = chain_support.CHAIN\n",
                encoding="utf-8",
            )
            (auto_dir / "test_demo.py").write_text(
                "from scripts.automation import only_test_support\n",
                encoding="utf-8",
            )
            (auto_dir / "prod_tool.py").write_text(
                "from scripts.automation import prod_support\n",
                encoding="utf-8",
            )
            flagged = find_unignored_test_only_support_modules(
                tmp_root, [], is_ignored_by_patterns, allowed_paths=frozenset()
            )
            self.assertEqual(
                [rel for rel, _ in flagged],
                [
                    "scripts/automation/chain_support.py",
                    "scripts/automation/only_test_support.py",
                ],
            )
            cleared = find_unignored_test_only_support_modules(
                tmp_root,
                [
                    "scripts/automation/chain_support.py",
                    "scripts/automation/only_test_support.py",
                ],
                is_ignored_by_patterns,
                allowed_paths=frozenset(),
            )
            self.assertEqual(cleared, [])

    def test_no_unignored_site_smoke_parity_or_audit_harnesses(self) -> None:
        files = self._root_unignored_files()
        searchable_set = frozenset(SITE_SEARCHABLE_SOURCE_PATHS)
        offenders = find_unignored_site_harnesses(files, searchable_source_paths=searchable_set)
        self.assertEqual(
            offenders,
            [],
            "found unignored site smoke/parity/audit harness(es); "
            "exclude them in .ignore, .spannercgignore, and spannercg.json:\n"
            + "\n".join(f"  {path}" for path in offenders),
        )
        synthetic = [
            ("site/build.mjs", 100),
            ("site/handler.mjs", 100),
            ("site/new_smoke.mjs", 100),
            ("site/checkout_parity.mjs", 100),
            ("site/a11y_audit.py", 100),
            ("scripts/automation/site_link_audit.py", 100),
        ]
        self.assertEqual(
            find_unignored_site_harnesses(synthetic, searchable_source_paths=searchable_set),
            [
                "scripts/automation/site_link_audit.py",
                "site/a11y_audit.py",
                "site/checkout_parity.mjs",
                "site/new_smoke.mjs",
            ],
        )

    def test_unignored_inline_rust_test_bytes_within_ratchet(self) -> None:
        files = self._root_unignored_files()
        total_bytes, per_file = measure_unignored_inline_rust_test_bytes(ROOT, files)
        self.assertLessEqual(
            total_bytes,
            MAX_INLINE_RUST_TEST_BYTES,
            f"inline #[cfg(test)] Rust module bytes ({total_bytes}) exceeds ratchet "
            f"({MAX_INLINE_RUST_TEST_BYTES} bytes); extract new tests to external test files.\n"
            "Largest inline test modules:\n"
            + "\n".join(f"  {path} ({size} bytes)" for path, size in per_file[:10]),
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_dir = tmp_root / "crates" / "demo" / "src"
            src_dir.mkdir(parents=True)
            inline_rs = src_dir / "lib.rs"
            inline_block = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn demo() {}\n}\n"
            inline_rs.write_text(f"pub fn prod() {{}}\n\n{inline_block}", encoding="utf-8")
            external_rs = src_dir / "ext.rs"
            external_rs.write_text(
                "#[cfg(test)]\nmod tests;\n#[cfg(not(test))]\nmod prod {}\n",
                encoding="utf-8",
            )
            measured_bytes, measured_files = measure_unignored_inline_rust_test_bytes(
                tmp_root,
                [
                    ("crates/demo/src/lib.rs", inline_rs.stat().st_size),
                    ("crates/demo/src/ext.rs", external_rs.stat().st_size),
                ],
            )
            self.assertEqual(measured_bytes, len(inline_block.encode("utf-8")))
            self.assertEqual(
                measured_files,
                [("crates/demo/src/lib.rs", len(inline_block.encode("utf-8")))],
            )

    def test_compiled_ignore_rules_indexing_and_negation_semantics(self) -> None:
        positive_patterns = (
            "docs/m7/wire-vectors/manifest.json",
            "Cargo.lock",
            "*.log",
            "tests/",
            "*_tests/",
            "docs/m2/**",
            "crates/pqvcs-server-sim/",
            "crates/*/tests/**",
            "docs/**/*.json",
            "docs/single/*",
            "docs/q?",
        )
        compiled_pos = compile_ignore_patterns(positive_patterns)
        self.assertTrue(compiled_pos.can_prune_dirs)
        self.assertIs(compiled_pos, compile_ignore_patterns(list(positive_patterns)))

        positive_cases = (
            ("docs/m7/wire-vectors/manifest.json", True),
            ("docs/m7/wire-vectors/other.json", True),
            ("docs/m7/wire-vectors/other.md", False),
            ("Cargo.lock", True),
            ("nested/Cargo.lock", True),
            ("nested/debug.log", True),
            ("tests/unit.rs", True),
            ("crates/a/tests/unit.rs", True),
            ("crates/a/tests", False),
            ("crates/a/unit_tests/case.rs", True),
            ("docs/m2/sub/file.md", True),
            ("docs/m2", True),
            ("docs/m20/file.md", False),
            ("crates/pqvcs-server-sim/src/lib.rs", True),
            ("crates/pqvcs-server-sim-extra/src/lib.rs", False),
            ("docs/single/top.md", True),
            ("docs/single/nested/deep.md", False),
            ("docs/qa", True),
            ("docs/q/child.md", False),
        )
        for rel_path, expected in positive_cases:
            with self.subTest(mode="positive", rel_path=rel_path):
                self.assertEqual(is_ignored_by_patterns(rel_path, positive_patterns), expected)

        # File-level globs must not mark directories as prunable.
        self.assertTrue(compiled_pos.is_dir_ignored("docs/m2"))
        self.assertTrue(compiled_pos.is_dir_ignored("crates/pqvcs-server-sim"))
        self.assertTrue(compiled_pos.is_dir_ignored("crates/foo/tests"))
        self.assertTrue(compiled_pos.is_dir_ignored("crates/foo/bar_tests"))
        self.assertFalse(compiled_pos.is_dir_ignored("docs/single"))
        self.assertFalse(compiled_pos.is_dir_ignored("docs/q"))
        self.assertFalse(compiled_pos.is_dir_ignored("docs"))

        negated_patterns = (
            "docs/generated/**",
            "!docs/generated/keep.json",
            "docs/generated/keep.json",
            "!docs/generated/keep.json",
            "*.lock",
            "!Cargo.lock",
        )
        compiled_neg = compile_ignore_patterns(negated_patterns)
        self.assertFalse(compiled_neg.can_prune_dirs)
        self.assertFalse(compiled_neg.is_dir_ignored("docs/generated"))

        negated_cases = (
            ("docs/generated/drop.json", True),
            ("docs/generated/keep.json", False),
            ("yarn.lock", True),
            ("Cargo.lock", False),
            ("crates/demo/Cargo.lock", False),
        )
        for rel_path, expected in negated_cases:
            with self.subTest(mode="negated", rel_path=rel_path):
                self.assertEqual(is_ignored_by_patterns(rel_path, negated_patterns), expected)

    def test_directory_walkers_disable_pruning_under_negated_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            gen_dir = tmp_root / "docs" / "generated"
            gen_dir.mkdir(parents=True)
            (gen_dir / "drop.json").write_bytes(b"x" * 2048)
            (gen_dir / "keep.json").write_bytes(b"k" * 1024)
            (gen_dir / "Cargo.lock").write_text("lock\n", encoding="utf-8")

            # Without negations, docs/generated/ is pruned completely.
            pos_patterns = ("docs/generated/",)
            self.assertEqual(
                find_large_unignored_data_files(
                    tmp_root, pos_patterns, scan_dirs=("docs",), max_bytes=512, max_data_bytes=512
                ),
                [],
            )
            self.assertEqual(find_unignored_lockfiles(tmp_root, pos_patterns), [])
            self.assertEqual(
                find_large_unignored_docs_dirs(tmp_root, pos_patterns, max_dir_bytes=512), []
            )
            self.assertEqual(total_unignored_docs_bytes(tmp_root, pos_patterns), 0)

            # With negated re-include rules, directory pruning is disabled so re-included files are seen.
            neg_patterns = (
                "docs/generated/",
                "!docs/generated/keep.json",
                "!docs/generated/Cargo.lock",
            )
            self.assertEqual(
                find_large_unignored_data_files(
                    tmp_root, neg_patterns, scan_dirs=("docs",), max_bytes=512, max_data_bytes=512
                ),
                [("docs/generated/keep.json", 1024)],
            )
            self.assertEqual(
                find_unignored_lockfiles(tmp_root, neg_patterns),
                ["docs/generated/Cargo.lock"],
            )
            self.assertEqual(
                find_large_unignored_docs_dirs(tmp_root, neg_patterns, max_dir_bytes=512),
                [("docs/generated", 1029)],
            )
            self.assertEqual(total_unignored_docs_bytes(tmp_root, neg_patterns), 1029)

    def test_inline_rust_test_prefilter_matches_unprefiltered_lexing(self) -> None:
        samples = {
            "crates/demo/src/inline_simple.rs": (
                "pub fn prod() {}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn works() {}\n"
                "}\n"
            ),
            "crates/demo/src/inline_all.rs": (
                "#[cfg(all(test, feature = \"extra\"))]\n"
                "mod extra_tests {\n"
                "    fn helper() {}\n"
                "}\n"
            ),
            "crates/demo/src/external_mod.rs": (
                "pub fn prod() {}\n\n#[cfg(test)]\nmod tests;\n"
            ),
            "crates/demo/src/non_module_cfg_test.rs": (
                "pub struct S {\n"
                "    #[cfg(test)]\n"
                "    pub debug_id: usize,\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "pub fn test_only_helper() -> usize {\n"
                "    42\n"
                "}\n"
            ),
            "crates/demo/src/no_cfg_test.rs": (
                "pub mod inner {\n    pub fn f() {}\n}\n"
            ),
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            file_entries: list[tuple[str, int]] = []
            expected_per_file: list[tuple[str, int]] = []
            expected_total = 0

            for rel_path, content in samples.items():
                full_path = tmp_root / rel_path
                full_path.parent.mkdir(parents=True, exist_ok=True)
                full_path.write_text(content, encoding="utf-8")
                file_entries.append((rel_path, full_path.stat().st_size))

                spans = find_inline_test_module_spans(content, INLINE_TEST_CFG_RE)
                lines = content.splitlines(keepends=True)
                unprefiltered_bytes = sum(
                    len(line.encode("utf-8"))
                    for start_line, end_line in spans
                    for line in lines[start_line - 1 : end_line]
                )
                if unprefiltered_bytes > 0:
                    expected_total += unprefiltered_bytes
                    expected_per_file.append((rel_path, unprefiltered_bytes))

            expected_per_file.sort(key=lambda item: (-item[1], item[0]))
            actual_total, actual_per_file = measure_unignored_inline_rust_test_bytes(
                tmp_root, file_entries
            )
            self.assertEqual(actual_total, expected_total)
            self.assertEqual(actual_per_file, expected_per_file)
