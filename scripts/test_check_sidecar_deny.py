#!/usr/bin/env python3
"""Unit tests for scripts/check_sidecar_deny.py and sidecar deny.toml policy parity."""

from __future__ import annotations

import contextlib
import io
import tempfile
import tomllib
import unittest
from pathlib import Path

try:
    from scripts import check_sidecar_deny as mod
except ModuleNotFoundError:
    import check_sidecar_deny as mod

ROOT = Path(__file__).resolve().parent.parent

EXPECTED_SIDECAR_LICENSE_EXCEPTIONS: dict[str, list[dict[str, object]]] = {
    "sentry-telemetry": [
        {"allow": ["CDLA-Permissive-2.0"], "crate": "webpki-roots"},
    ],
    "ord-tui": [
        {"allow": ["Zlib"], "crate": "foldhash"},
    ],
}


def _make_fake_repo(tmp: Path, *, sidecar_policies: tuple[str, ...] = ("sentry-telemetry", "ord-tui")) -> Path:
    (tmp / "deny.toml").write_text("[graph]\nall-features = true\n", encoding="utf-8")
    for name in mod.SIDECAR_NAMES:
        sidecar_dir = tmp / "sidecars" / name
        sidecar_dir.mkdir(parents=True, exist_ok=True)
        (sidecar_dir / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "0.1.0"\n\n[workspace]\n',
            encoding="utf-8",
        )
        if name in sidecar_policies:
            (sidecar_dir / "deny.toml").write_text("[graph]\nall-features = true\n", encoding="utf-8")
    return tmp


class CheckSidecarDenyUnitTests(unittest.TestCase):
    def test_normalize_sidecar_name_accepts_short_and_prefixed_names(self) -> None:
        self.assertEqual(mod.normalize_sidecar_name("sentry-telemetry"), "sentry-telemetry")
        self.assertEqual(mod.normalize_sidecar_name("sidecars/ord-tui"), "ord-tui")
        self.assertEqual(mod.normalize_sidecar_name("sidecars\\ord-mcp\\"), "ord-mcp")
        with self.assertRaises(ValueError):
            mod.normalize_sidecar_name("unknown-sidecar")

    def test_resolve_sidecar_config_prefers_sidecar_policy_else_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td), sidecar_policies=("sentry-telemetry", "ord-tui"))
            self.assertEqual(
                mod.resolve_sidecar_config(repo, "sentry-telemetry"),
                repo / "sidecars" / "sentry-telemetry" / "deny.toml",
            )
            self.assertEqual(
                mod.resolve_sidecar_config(repo, "ord-tui"),
                repo / "sidecars" / "ord-tui" / "deny.toml",
            )
            self.assertEqual(
                mod.resolve_sidecar_config(repo, "ord-mcp"),
                repo / "deny.toml",
            )

    def test_main_all_runs_all_three_sidecars_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            invoked: list[list[str]] = []

            def fake_runner(cmd: list[str]) -> int:
                invoked.append(cmd)
                return 0

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = mod.main(
                    ["--all", "--repo-root", str(repo)],
                    which_fn=lambda _: "/usr/bin/cargo-deny",
                    runner=fake_runner,
                    sleeper=lambda _: None,
                )

            self.assertEqual(rc, 0)
            self.assertEqual(len(invoked), 3)
            for cmd, name in zip(invoked, mod.SIDECAR_NAMES, strict=True):
                self.assertEqual(cmd[:3], ["cargo", "deny", "--manifest-path"])
                self.assertIn(f"sidecars/{name}/Cargo.toml", cmd[3].replace("\\", "/"))
                self.assertIn("--locked", cmd)
                self.assertIn("--all-features", cmd)
                self.assertEqual(cmd[-1], "check")

    def test_main_missing_cargo_deny_fails_with_install_instructions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = mod.main(
                    ["--sidecar", "ord-mcp", "--repo-root", str(repo)],
                    which_fn=lambda _: None,
                )
            self.assertEqual(rc, 1)
            self.assertIn("cargo install --locked cargo-deny --version 0.22.3", stderr.getvalue())

    def test_retry_logic_backs_off_and_recovers_on_third_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            attempts = {"count": 0}
            sleeps: list[float] = []

            def flaky_runner(_cmd: list[str]) -> int:
                attempts["count"] += 1
                return 0 if attempts["count"] == 3 else 4

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = mod.main(
                    ["--sidecar", "ord-mcp", "--repo-root", str(repo)],
                    which_fn=lambda _: "/usr/bin/cargo-deny",
                    runner=flaky_runner,
                    sleeper=sleeps.append,
                )

            self.assertEqual(rc, 0)
            self.assertEqual(attempts["count"], 3)
            self.assertEqual(sleeps, [5.0, 10.0])
            self.assertIn("attempt 1/3, exit 4", stderr.getvalue())
            self.assertIn("attempt 2/3, exit 4", stderr.getvalue())

    def test_retry_logic_fails_closed_after_exhausting_attempts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            sleeps: list[float] = []

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = mod.main(
                    ["--sidecar", "ord-tui", "--repo-root", str(repo)],
                    which_fn=lambda _: "/usr/bin/cargo-deny",
                    runner=lambda _cmd: 7,
                    sleeper=sleeps.append,
                )

            self.assertEqual(rc, 7)
            self.assertEqual(sleeps, [5.0, 10.0])
            self.assertIn("FAILED: sidecar cargo deny (ord-tui) exited 7", stderr.getvalue())

    def test_sidecar_deny_policies_match_root_deny_toml_parity(self) -> None:
        root_policy = tomllib.loads((ROOT / "deny.toml").read_text(encoding="utf-8"))

        # ord-mcp must use root deny.toml directly (no sidecar override file).
        self.assertFalse(
            (ROOT / "sidecars" / "ord-mcp" / "deny.toml").exists(),
            "sidecars/ord-mcp should be evaluated directly against root deny.toml",
        )

        for sidecar, expected_extra_exceptions in EXPECTED_SIDECAR_LICENSE_EXCEPTIONS.items():
            policy_path = ROOT / "sidecars" / sidecar / "deny.toml"
            self.assertTrue(policy_path.is_file(), f"missing {policy_path}")
            sidecar_policy = tomllib.loads(policy_path.read_text(encoding="utf-8"))

            with self.subTest(sidecar=sidecar):
                self.assertEqual(set(sidecar_policy.keys()), set(root_policy.keys()))
                for section in ("graph", "advisories", "bans", "sources"):
                    self.assertEqual(
                        sidecar_policy[section],
                        root_policy[section],
                        f"{policy_path} [{section}] drifted from root deny.toml",
                    )

                root_licenses = dict(root_policy["licenses"])
                sidecar_licenses = dict(sidecar_policy["licenses"])
                root_exceptions = list(root_licenses.pop("exceptions", []))
                sidecar_exceptions = list(sidecar_licenses.pop("exceptions", []))

                self.assertEqual(
                    sidecar_licenses,
                    root_licenses,
                    f"{policy_path} [licenses] (excluding exceptions) drifted from root deny.toml",
                )
                self.assertEqual(
                    sidecar_exceptions,
                    root_exceptions + expected_extra_exceptions,
                    f"{policy_path} [licenses].exceptions must match root deny.toml plus documented exception(s) only",
                )


if __name__ == "__main__":
    unittest.main()
