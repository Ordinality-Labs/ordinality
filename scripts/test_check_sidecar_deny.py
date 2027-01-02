#!/usr/bin/env python3
"""Unit tests for scripts/check_sidecar_deny.py and sidecar deny.toml policy parity."""

from __future__ import annotations

import contextlib
import io
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path
from unittest import mock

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
            invoked: dict[str, list[str]] = {}
            lock = threading.Lock()

            def fake_runner(cmd: list[str]) -> int:
                manifest = cmd[3].replace("\\", "/")
                sidecar = next(name for name in mod.SIDECAR_NAMES if f"sidecars/{name}/Cargo.toml" in manifest)
                with lock:
                    invoked[sidecar] = cmd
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
            self.assertEqual(set(invoked.keys()), set(mod.SIDECAR_NAMES))
            for name in mod.SIDECAR_NAMES:
                cmd = invoked[name]
                self.assertEqual(cmd[:3], ["cargo", "deny", "--manifest-path"])
                self.assertIn(f"sidecars/{name}/Cargo.toml", cmd[3].replace("\\", "/"))
                self.assertIn("--locked", cmd)
                self.assertIn("--all-features", cmd)
                self.assertEqual(cmd[-1], "check")
            headers = [line for line in stdout.getvalue().splitlines() if line.startswith("==> sidecar cargo deny (")]
            self.assertEqual(len(headers), len(mod.SIDECAR_NAMES))
            for header, name in zip(headers, mod.SIDECAR_NAMES, strict=True):
                self.assertIn(f"({name})", header)

    def test_main_all_runs_sidecars_in_parallel_with_deterministic_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            barrier = threading.Barrier(len(mod.SIDECAR_NAMES), timeout=5.0)
            done_events = {name: threading.Event() for name in mod.SIDECAR_NAMES}
            completion_order: list[str] = []
            lock = threading.Lock()

            def concurrent_runner(cmd: list[str]) -> int:
                manifest = cmd[3].replace("\\", "/")
                sidecar = next(name for name in mod.SIDECAR_NAMES if f"sidecars/{name}/Cargo.toml" in manifest)
                # All 3 sidecars must enter simultaneously (deadlocks/fails if serial).
                barrier.wait()
                # Force reverse completion order: ord-mcp -> ord-tui -> sentry-telemetry.
                if sidecar == "ord-tui":
                    done_events["ord-mcp"].wait(timeout=5.0)
                elif sidecar == "sentry-telemetry":
                    done_events["ord-tui"].wait(timeout=5.0)
                with lock:
                    completion_order.append(sidecar)
                done_events[sidecar].set()
                return 0

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = mod.main(
                    ["--all", "--repo-root", str(repo)],
                    which_fn=lambda _: "/usr/bin/cargo-deny",
                    runner=concurrent_runner,
                    sleeper=lambda _: None,
                )

            self.assertEqual(rc, 0)
            self.assertEqual(completion_order, list(reversed(mod.SIDECAR_NAMES)))
            headers = [line for line in stdout.getvalue().splitlines() if line.startswith("==> sidecar cargo deny (")]
            self.assertEqual(
                [line.split("(")[1].split(")")[0] for line in headers],
                list(mod.SIDECAR_NAMES),
            )

    def test_main_parallel_returns_first_nonzero_exit_code_in_target_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            ord_mcp_done = threading.Event()

            def failing_runner(cmd: list[str]) -> int:
                manifest = cmd[3].replace("\\", "/")
                sidecar = next(name for name in mod.SIDECAR_NAMES if f"sidecars/{name}/Cargo.toml" in manifest)
                if sidecar == "ord-mcp":
                    ord_mcp_done.set()
                    return 9
                if sidecar == "ord-tui":
                    ord_mcp_done.wait(timeout=5.0)
                    return 5
                return 0

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = mod.main(
                    ["--all", "--max-attempts", "1", "--repo-root", str(repo)],
                    which_fn=lambda _: "/usr/bin/cargo-deny",
                    runner=failing_runner,
                    sleeper=lambda _: None,
                )

            self.assertEqual(rc, 5)
            headers = [line for line in stdout.getvalue().splitlines() if line.startswith("==> sidecar cargo deny (")]
            self.assertEqual(
                [line.split("(")[1].split(")")[0] for line in headers],
                list(mod.SIDECAR_NAMES),
            )
            err_lines = stderr.getvalue().splitlines()
            tui_idx = next(i for i, line in enumerate(err_lines) if "(ord-tui) exited 5" in line)
            mcp_idx = next(i for i, line in enumerate(err_lines) if "(ord-mcp) exited 9" in line)
            self.assertLess(tui_idx, mcp_idx, err_lines)

    def test_main_single_sidecar_skips_thread_pool_executor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            stdout = io.StringIO()
            with (
                mock.patch.object(
                    mod.concurrent.futures,
                    "ThreadPoolExecutor",
                    side_effect=AssertionError("ThreadPoolExecutor must not be used for a single target"),
                ),
                contextlib.redirect_stdout(stdout),
            ):
                rc = mod.main(
                    ["--sidecar", "ord-mcp", "--repo-root", str(repo)],
                    which_fn=lambda _: "/usr/bin/cargo-deny",
                    runner=lambda _cmd: 0,
                    sleeper=lambda _: None,
                )
            self.assertEqual(rc, 0)
            self.assertIn("==> sidecar cargo deny (ord-mcp)", stdout.getvalue())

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
