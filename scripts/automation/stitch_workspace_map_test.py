"""Offline unit tests for the stitch_snapshot workspace-map fast path."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

try:
    from scripts.automation import stitch_snapshot
except ModuleNotFoundError:
    import stitch_snapshot

ROOT = Path(__file__).resolve().parents[2]


class StitchWorkspaceMapTest(unittest.TestCase):
    def test_fast_cli_parser_supports_workspace_map(self) -> None:
        parsed = stitch_snapshot._fast_parse_args(
            ["workspace-map", "--repo-root", "/tmp/repo", "--compact"]
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.command, "workspace-map")
        self.assertEqual(parsed.repo_root, "/tmp/repo")
        self.assertTrue(parsed.compact)
        self.assertIsNone(stitch_snapshot._fast_parse_args(["workspace-map", "--help"]))

    def test_workspace_map_live_repo_parity_and_compact_cli(self) -> None:
        expected_crates = stitch_snapshot.parse_workspace_crates(ROOT)
        pretty_buf = io.StringIO()
        with redirect_stdout(pretty_buf):
            rc_pretty = stitch_snapshot.main(["workspace-map", "--repo-root", str(ROOT)])
        compact_buf = io.StringIO()
        with redirect_stdout(compact_buf):
            rc_compact = stitch_snapshot.main(
                ["workspace-map", "--repo-root", str(ROOT), "--compact"]
            )

        self.assertEqual(rc_pretty, 0)
        self.assertEqual(rc_compact, 0)
        pretty_out = pretty_buf.getvalue()
        compact_out = compact_buf.getvalue()
        self.assertEqual(len(compact_out.splitlines()), 1)
        self.assertNotIn(": ", compact_out)
        self.assertNotIn(", ", compact_out)
        self.assertLess(len(compact_out), len(pretty_out))

        payload = json.loads(pretty_out)
        self.assertEqual(payload, json.loads(compact_out))
        self.assertEqual(payload["schema"], stitch_snapshot.WORKSPACE_MAP_SCHEMA)
        self.assertEqual(payload["crateCount"], len(expected_crates))
        self.assertEqual([c["name"] for c in payload["crates"]], expected_crates)

        by_name = {c["name"]: c for c in payload["crates"]}
        self.assertEqual(by_name["pqvcs-kernel"]["path"], "crates/pqvcs-kernel")
        self.assertIn("pqvcs-path-guard", by_name["pqvcs-kernel"]["dependencies"])
        self.assertEqual(by_name["pqvcs-cli"]["path"], "crates/pqvcs-cli")
        self.assertIn("pqvcs-cli-core", by_name["pqvcs-cli"]["dependencies"])
        for entry in payload["crates"]:
            self.assertTrue(entry["path"].startswith("crates/"))
            self.assertEqual(entry["dependencies"], sorted(entry["dependencies"]))
            self.assertEqual(entry["devDependencies"], sorted(entry["devDependencies"]))
            self.assertEqual(entry["buildDependencies"], sorted(entry["buildDependencies"]))

        self.assertEqual(payload["sidecarCount"], len(payload["sidecars"]))
        self.assertEqual(payload["sidecarCount"], 4)
        self.assertEqual(
            [(s["path"], s["name"]) for s in payload["sidecars"]],
            [
                ("sidecars/license-portal", "ordinality-license-portal"),
                ("sidecars/ord-mcp", "ord-mcp"),
                ("sidecars/ord-tui", "ord-tui"),
                ("sidecars/sentry-telemetry", "ord-sentry-sidecar"),
            ],
        )
        for sidecar in payload["sidecars"]:
            self.assertTrue(sidecar["description"])

    def test_workspace_map_resolves_workspace_and_target_path_deps_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "crates" / "alpha").mkdir(parents=True)
            (repo / "crates" / "beta").mkdir(parents=True)
            (repo / "crates" / "gamma").mkdir(parents=True)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha", "crates/beta", "crates/gamma"]\n\n'
                '[workspace.dependencies]\nalpha = { path = "crates/alpha" }\n'
                'serde = "=1.0.0"\n',
                encoding="utf-8",
            )
            (repo / "crates" / "alpha" / "Cargo.toml").write_text(
                '[package]\nname = "alpha"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (repo / "crates" / "beta" / "Cargo.toml").write_text(
                '[package]\nname = "beta"\nversion = "0.1.0"\n\n'
                '[dependencies]\nalpha.workspace = true\nserde.workspace = true\n\n'
                '[dev-dependencies]\ngamma = { path = "../gamma" }\n\n'
                '[target.\'cfg(unix)\'.build-dependencies]\nalpha = { path = "../alpha" }\n',
                encoding="utf-8",
            )
            (repo / "crates" / "gamma" / "Cargo.toml").write_text(
                '[package]\nname = "gamma"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            ws_map = stitch_snapshot.build_workspace_map(repo)
            self.assertEqual(ws_map["crateCount"], 3)
            beta = {c["name"]: c for c in ws_map["crates"]}["beta"]
            self.assertEqual(beta["path"], "crates/beta")
            self.assertEqual(beta["dependencies"], ["alpha"])
            self.assertEqual(beta["devDependencies"], ["gamma"])
            self.assertEqual(beta["buildDependencies"], ["alpha"])

            # Member outside crates/ must fail closed.
            (repo / "sidecars" / "delta").mkdir(parents=True)
            (repo / "sidecars" / "delta" / "Cargo.toml").write_text(
                '[package]\nname = "delta"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha", "sidecars/delta"]\n',
                encoding="utf-8",
            )
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = stitch_snapshot.main(["workspace-map", "--repo-root", str(repo)])
            self.assertEqual(rc, 1)
            self.assertIn("outside 'crates/'", err_buf.getvalue())

            # Path dependency resolving outside crates/ must fail closed.
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha", "crates/beta"]\n',
                encoding="utf-8",
            )
            (repo / "crates" / "beta" / "Cargo.toml").write_text(
                '[package]\nname = "beta"\nversion = "0.1.0"\n\n'
                '[dependencies]\ndelta = { path = "../../sidecars/delta" }\n',
                encoding="utf-8",
            )
            err_buf2 = io.StringIO()
            with redirect_stderr(err_buf2):
                rc2 = stitch_snapshot.main(["workspace-map", "--repo-root", str(repo)])
            self.assertEqual(rc2, 1)
            self.assertIn("outside workspace 'crates/' members", err_buf2.getvalue())

    def test_workspace_map_indexes_standalone_sidecars_and_handles_empty_sidecars_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "crates" / "alpha").mkdir(parents=True)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha"]\n',
                encoding="utf-8",
            )
            (repo / "crates" / "alpha" / "Cargo.toml").write_text(
                '[package]\nname = "alpha"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            # Absent sidecars/ directory emits empty list cleanly.
            ws_no_sidecars = stitch_snapshot.build_workspace_map(repo)
            self.assertEqual(ws_no_sidecars["sidecarCount"], 0)
            self.assertEqual(ws_no_sidecars["sidecars"], [])

            # Empty sidecars/ directory emits empty list cleanly.
            (repo / "sidecars").mkdir()
            ws_empty = stitch_snapshot.build_workspace_map(repo)
            self.assertEqual(ws_empty["sidecarCount"], 0)
            self.assertEqual(ws_empty["sidecars"], [])

            # Valid standalone sidecars are sorted by path and expose name/path/description.
            (repo / "sidecars" / "zeta-tool").mkdir(parents=True)
            (repo / "sidecars" / "zeta-tool" / "Cargo.toml").write_text(
                '[package]\nname = "zeta-bin"\ndescription = "Zeta helper"\nversion = "0.1.0"\n\n'
                "[workspace]\n",
                encoding="utf-8",
            )
            (repo / "sidecars" / "alpha-ui").mkdir(parents=True)
            (repo / "sidecars" / "alpha-ui" / "Cargo.toml").write_text(
                '[package]\nname = "alpha-tui"\ndescription = "Alpha UI"\nversion = "0.1.0"\n\n'
                "[workspace]\n",
                encoding="utf-8",
            )
            ws_with_sidecars = stitch_snapshot.build_workspace_map(repo)
            self.assertEqual(ws_with_sidecars["sidecarCount"], 2)
            self.assertEqual(
                ws_with_sidecars["sidecars"],
                [
                    {
                        "name": "alpha-tui",
                        "path": "sidecars/alpha-ui",
                        "description": "Alpha UI",
                    },
                    {
                        "name": "zeta-bin",
                        "path": "sidecars/zeta-tool",
                        "description": "Zeta helper",
                    },
                ],
            )

            # Sidecar manifest missing [workspace] fails closed.
            (repo / "sidecars" / "broken").mkdir(parents=True)
            (repo / "sidecars" / "broken" / "Cargo.toml").write_text(
                '[package]\nname = "broken"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"missing \[workspace\]"):
                stitch_snapshot.build_workspace_map(repo)

    def test_context_doc_drift_checks_sidecars_section_and_empty_sidecars_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "crates" / "pqvcs-kernel").mkdir(parents=True)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crates/pqvcs-kernel"]\n',
                encoding="utf-8",
            )
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            ctx_dir = repo / "docs" / "agent-context"
            ctx_dir.mkdir(parents=True)
            (ctx_dir / "conventions.md").write_text("# Conventions\n", encoding="utf-8")
            arch_doc = ctx_dir / "architecture.md"
            arch_doc.write_text(
                "# Workspace architecture\n\n## Crates\n\n"
                "- `crates/pqvcs-kernel/` - kernel.\n\n## Entry points\n",
                encoding="utf-8",
            )

            # Empty sidecars/ directory with no ## Sidecars section passes cleanly.
            (repo / "sidecars").mkdir()
            self.assertEqual(stitch_snapshot.parse_workspace_sidecars(repo), [])
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Adding a sidecar manifest without documenting it under ## Sidecars fails drift check.
            (repo / "sidecars" / "ord-tui").mkdir(parents=True)
            (repo / "sidecars" / "ord-tui" / "Cargo.toml").write_text(
                '[package]\nname = "ord-tui"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.parse_workspace_sidecars(repo), ["ord-tui"])
            missing_errors = stitch_snapshot.check_context_doc_drift(repo)
            self.assertTrue(
                any("missing standalone sidecars" in err and "ord-tui" in err for err in missing_errors),
                missing_errors,
            )

            # Documenting the sidecar under ## Sidecars resolves drift.
            arch_doc.write_text(
                "# Workspace architecture\n\n## Crates\n\n"
                "- `crates/pqvcs-kernel/` - kernel.\n\n"
                "## Sidecars\n\n"
                "- `sidecars/ord-tui/` (`ord-tui`) - terminal UI.\n\n"
                "## Entry points\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Documenting an unknown sidecar fails drift check.
            arch_doc.write_text(
                "# Workspace architecture\n\n## Crates\n\n"
                "- `crates/pqvcs-kernel/` - kernel.\n\n"
                "## Sidecars\n\n"
                "- `sidecars/ord-tui/` (`ord-tui`) - terminal UI.\n"
                "- `sidecars/ghost/` (`ghost`) - removed.\n\n"
                "## Entry points\n",
                encoding="utf-8",
            )
            extra_errors = stitch_snapshot.check_context_doc_drift(repo)
            self.assertTrue(
                any("unknown sidecars" in err and "ghost" in err for err in extra_errors),
                extra_errors,
            )
