"""Shell execution contract tests for actions/verify-proof cache key resolution."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.test_workflow_cache_keys import extract_steps
except ImportError:
    from test_workflow_cache_keys import extract_steps

ROOT = Path(__file__).resolve().parents[2]

VERIFY_PROOF_CRATES = (
    "pqvcs-cli",
    "pqvcs-cli-agent",
    "pqvcs-cli-bridge-api",
    "pqvcs-cli-core",
    "pqvcs-cli-engine",
    "pqvcs-cli-git",
    "pqvcs-cli-hosted",
    "pqvcs-cli-inspect",
    "pqvcs-cli-mutate",
    "pqvcs-cli-proof",
    "pqvcs-cli-rehearse",
    "pqvcs-cli-runtime",
    "pqvcs-cli-wc",
    "pqvcs-hosted-client",
    "pqvcs-hosted-net",
    "pqvcs-kernel",
    "pqvcs-kernel-store",
    "pqvcs-keystore",
    "pqvcs-path-guard",
    "pqvcs-platform-signers",
    "pqvcs-proof-verifier",
    "pqvcs-server-error",
    "pqvcs-wire",
    "pqvcs-wire-proofs",
)


def _action_dir(action_name: str) -> Path:
    by_name = {p.parent.name: p.parent for p in ROOT.glob("actions/*/action.yml")}
    return by_name[action_name]


class VerifyProofActionContractsTest(unittest.TestCase):
    def _assert_ord_cli_action_env_hash_and_stamp_contract(self, action_name: str, target_dir: str) -> None:
        if shutil.which("bash") is None or shutil.which("sha256sum") is None:
            self.skipTest("bash and sha256sum required")
        text = (_action_dir(action_name) / "action.yml").read_text(encoding="utf-8")
        steps = {step.name: step for step in extract_steps(text)}
        cache_keys_step = steps.get("Resolve cache keys and toolchain path")
        self.assertIsNotNone(cache_keys_step)
        assert cache_keys_step is not None and cache_keys_step.run is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo"
            action_dir = repo / "actions" / action_name
            action_dir.mkdir(parents=True)
            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            for crate in VERIFY_PROOF_CRATES:
                src = repo / "crates" / crate / "src"
                src.mkdir(parents=True)
                (repo / "crates" / crate / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\n', encoding="utf-8")
                (src / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            runner_temp = Path(tmpdir) / "runner-temp"
            runner_temp.mkdir()

            def run_resolve(extra_env: dict[str, str] | None = None) -> dict[str, str]:
                out_file = Path(tmpdir) / "github_output"
                out_file.write_text("", encoding="utf-8")
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": tmpdir,
                    "GITHUB_ACTION_PATH": str(action_dir),
                    "GITHUB_OUTPUT": str(out_file),
                    "RUNNER_TEMP": str(runner_temp),
                    "RUNNER_OS": "Linux",
                    "INPUT_BUILD_PROFILE": "release",
                }
                if extra_env:
                    env.update(extra_env)
                subprocess.run(
                    ["bash", "-c", cache_keys_step.run],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                outputs = dict(
                    line.split("=", 1)
                    for line in out_file.read_text(encoding="utf-8").splitlines()
                    if "=" in line
                )
                digest = outputs["deps-env-hash"]
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertTrue(outputs["build-stamp"].endswith(f":{digest}"))
                return outputs

            # Missing .cargo/config.toml succeeds with empty sentinel.
            without_config = run_resolve()

            # Adding .cargo/config.toml changes both deps-env-hash and build-stamp.
            (repo / ".cargo").mkdir()
            (repo / ".cargo" / "config.toml").write_text(
                '[env]\nAWS_LC_SYS_NO_JITTER_ENTROPY = "1"\n',
                encoding="utf-8",
            )
            baseline = run_resolve()
            self.assertNotEqual(baseline["deps-env-hash"], without_config["deps-env-hash"])
            self.assertNotEqual(baseline["build-stamp"], without_config["build-stamp"])
            repeat = run_resolve()
            self.assertEqual(baseline["deps-env-hash"], repeat["deps-env-hash"])
            self.assertEqual(baseline["build-stamp"], repeat["build-stamp"])

            # Seed a local ord binary and stamp for baseline, and verify local-bin-hit
            # matches baseline and invalidates when compiler env vars change.
            profile_dir = runner_temp / target_dir / "release"
            profile_dir.mkdir(parents=True)
            ord_bin = profile_dir / "ord"
            ord_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            ord_bin.chmod(ord_bin.stat().st_mode | stat.S_IXUSR)
            (profile_dir / "ord.cache-stamp").write_text(f"{baseline['build-stamp']}\n", encoding="utf-8")
            self.assertEqual(run_resolve()["local-bin-hit"], "true")

            # Mutating each tracked compiler env var changes deps-env-hash, build-stamp,
            # and invalidates local-bin-hit.
            for env_override in (
                {"RUSTFLAGS": "-C target-cpu=native"},
                {"CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native"},
                {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-C link-arg=-fuse-ld=mold"},
                {"RUSTC_WRAPPER": "sccache"},
                {"CARGO_BUILD_RUSTC_WRAPPER": "sccache"},
                {"AWS_LC_SYS_STATIC": "1"},
                {"AWS_LC_SYS_NO_JITTER_ENTROPY": "0"},
            ):
                with self.subTest(action=action_name, env_override=env_override):
                    mutated = run_resolve(env_override)
                    self.assertNotEqual(mutated["deps-env-hash"], baseline["deps-env-hash"])
                    self.assertNotEqual(mutated["build-stamp"], baseline["build-stamp"])
                    self.assertEqual(mutated["local-bin-hit"], "false")

            # Mutating Cargo.toml changes deps-env-hash, build-stamp, and invalidates local-bin-hit.
            (repo / "Cargo.toml").write_text('[workspace]\n[profile.release]\nlto = "thin"\n', encoding="utf-8")
            cargo_toml_mutated = run_resolve()
            self.assertNotEqual(cargo_toml_mutated["deps-env-hash"], baseline["deps-env-hash"])
            self.assertNotEqual(cargo_toml_mutated["build-stamp"], baseline["build-stamp"])
            self.assertEqual(cargo_toml_mutated["local-bin-hit"], "false")

    def test_verify_proof_action_deps_env_hash_and_build_stamp_react_to_compiler_env_and_cargo_config(self) -> None:
        self._assert_ord_cli_action_env_hash_and_stamp_contract("verify-proof", "ord-verify-proof-target")

    def test_verify_provenance_action_deps_env_hash_and_build_stamp_react_to_compiler_env_and_cargo_config(self) -> None:
        self._assert_ord_cli_action_env_hash_and_stamp_contract("verify-provenance", "ord-verify-provenance-target")


if __name__ == "__main__":
    unittest.main()
