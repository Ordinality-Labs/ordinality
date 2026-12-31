"""Static contract tests for actions/sign cross-platform and build-override guards."""

from __future__ import annotations

import os
import re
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


def _sign_action_dir() -> Path:
    by_name = {p.parent.name: p.parent for p in ROOT.glob("actions/*/action.yml")}
    return by_name["sign"]


class SignActionContractsTest(unittest.TestCase):
    def test_sign_action_resolves_windows_pqvcs_sign_exe_cache_path(self) -> None:
        text = (_sign_action_dir() / "action.yml").read_text(encoding="utf-8")
        steps = {step.name: step for step in extract_steps(text)}

        cache_keys_step = steps.get("Resolve cache keys (opt-in)")
        self.assertIsNotNone(cache_keys_step)
        assert cache_keys_step is not None and cache_keys_step.run is not None
        for token in (
            'bin_name="pqvcs-sign"',
            'if [[ "${RUNNER_OS:-}" == "Windows" ]]; then',
            'bin_name="pqvcs-sign.exe"',
            'bin="$target/$build_profile/$bin_name"',
            'echo "bin-name=$bin_name"',
        ):
            self.assertIn(token, cache_keys_step.run)

        expected_bin_path = (
            "${{ runner.temp }}/pqvcs-sign-target/${{ steps.cache_keys.outputs.build-profile }}/${{ steps.cache_keys.outputs.bin-name }}"
        )
        for step_name in (
            "Restore pqvcs-sign build cache (opt-in)",
            "Save pqvcs-sign build cache (opt-in)",
        ):
            step = steps.get(step_name)
            self.assertIsNotNone(step, f"missing step {step_name!r}")
            assert step is not None
            cache_path = step.with_inputs.get("path", "").strip()
            self.assertEqual(cache_path, expected_bin_path)
            self.assertNotIn("release-dist/pqvcs-sign", cache_path)
            self.assertNotIn("build-profile }}/pqvcs-sign", cache_path)
            self.assertNotIn("*", cache_path)
            self.assertNotIn("restore-keys", step.with_inputs)

        build_step = steps.get("Build pqvcs-sign (from source)")
        self.assertIsNotNone(build_step)
        assert build_step is not None and build_step.run is not None
        self.assertIn('if [[ ! -x "$bin" && -x "${bin}.exe" ]]; then', build_step.run)

    def test_sign_action_skips_fetch_prebuilt_when_build_from_source_is_true(self) -> None:
        text = (_sign_action_dir() / "action.yml").read_text(encoding="utf-8")
        prebuilt_match = re.search(
            r"(?ms)^    - name: Fetch prebuilt pqvcs-sign\n(.*?)(?=^    - name: |\Z)",
            text,
        )
        self.assertIsNotNone(prebuilt_match, "missing 'Fetch prebuilt pqvcs-sign' step")
        assert prebuilt_match is not None
        prebuilt_block = prebuilt_match.group(1)

        self.assertIn("id: prebuilt", prebuilt_block)
        self.assertRegex(
            prebuilt_block,
            r"(?m)^      if:\s+inputs\.build-from-source != 'true'\s*$",
        )
        self.assertIn(
            "env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            prebuilt_block,
        )

    def test_sign_run_sh_reexecs_bash_4_before_secret_unset_and_bash4_features(self) -> None:
        text = (_sign_action_dir() / "run.sh").read_text(encoding="utf-8")

        reexec_if = 'if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then'
        sentinel_check = 'if [ "${PQVCS_SIGN_REEXEC:-0}" != 1 ]; then'
        candidates_loop = "for _bash_candidate in /opt/homebrew/bin/bash /usr/local/bin/bash; do"
        reexec_cmd = 'exec env PQVCS_SIGN_REEXEC=1 "$_bash_candidate" "$0" "$@"'
        error_msg = "::error::actions/sign requires Bash 4.0 or newer"
        secret_unset = (
            "unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN PQVCS_OIDC_TOKEN"
        )

        for token in (
            reexec_if,
            sentinel_check,
            candidates_loop,
            reexec_cmd,
            error_msg,
            secret_unset,
        ):
            self.assertIn(token, text)

        globstar_match = re.search(r"(?m)^\s*shopt -s nullglob globstar\b", text)
        declare_match = re.search(r"(?m)^\s*declare -A\b", text)
        self.assertIsNotNone(globstar_match)
        self.assertIsNotNone(declare_match)
        assert globstar_match is not None and declare_match is not None

        # The Bash 4+ re-exec guard must execute before secret env vars are unset
        # (so the single re-exec handoff preserves INPUT_KEY / OIDC tokens) and
        # before any Bash 4+ syntax (`globstar`, `declare -A`).
        reexec_pos = text.index(reexec_if)
        reexec_cmd_pos = text.index(reexec_cmd)
        unset_pos = text.index(secret_unset)

        self.assertLess(reexec_pos, reexec_cmd_pos)
        self.assertLess(reexec_cmd_pos, unset_pos)
        self.assertLess(unset_pos, globstar_match.start())
        self.assertLess(unset_pos, declare_match.start())

        # Ensure the candidate version probe does not leak signing/OIDC secrets.
        guard_block = text[reexec_pos:unset_pos]
        self.assertIn(
            "env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u PQVCS_OIDC_TOKEN",
            guard_block,
        )

    def test_sign_action_deps_env_hash_reacts_to_compiler_env_and_missing_cargo_config(self) -> None:
        if shutil.which("bash") is None or shutil.which("sha256sum") is None:
            self.skipTest("bash and sha256sum required")
        text = (_sign_action_dir() / "action.yml").read_text(encoding="utf-8")
        steps = {step.name: step for step in extract_steps(text)}
        cache_keys_step = steps.get("Resolve cache keys (opt-in)")
        self.assertIsNotNone(cache_keys_step)
        assert cache_keys_step is not None and cache_keys_step.run is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo"
            action_dir = repo / "actions" / "sign"
            action_dir.mkdir(parents=True)
            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            for crate in ("pqvcs-kernel", "pqvcs-keystore", "pqvcs-path-guard", "pqvcs-platform-signers", "pqvcs-sign", "pqvcs-sign-cli-schema"):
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
            (repo / ".cargo" / "config.toml").write_text("[env]\nAWS_LC_SYS_NO_JITTER_ENTROPY = \"1\"\n", encoding="utf-8")
            baseline = run_resolve()
            self.assertNotEqual(baseline["deps-env-hash"], without_config["deps-env-hash"])
            self.assertNotEqual(baseline["build-stamp"], without_config["build-stamp"])
            repeat = run_resolve()
            self.assertEqual(baseline["deps-env-hash"], repeat["deps-env-hash"])
            self.assertEqual(baseline["build-stamp"], repeat["build-stamp"])

            # Seed a local pqvcs-sign binary and stamp for baseline, and verify local-bin-hit
            # matches baseline and invalidates when compiler env vars change.
            profile_dir = runner_temp / "pqvcs-sign-target" / "release"
            profile_dir.mkdir(parents=True)
            sign_bin = profile_dir / "pqvcs-sign"
            sign_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sign_bin.chmod(sign_bin.stat().st_mode | stat.S_IXUSR)
            (profile_dir / "pqvcs-sign.cache-stamp").write_text(f"{baseline['build-stamp']}\n", encoding="utf-8")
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
                with self.subTest(env_override=env_override):
                    mutated = run_resolve(env_override)
                    self.assertNotEqual(mutated["deps-env-hash"], baseline["deps-env-hash"])
                    self.assertNotEqual(mutated["build-stamp"], baseline["build-stamp"])
                    self.assertEqual(mutated["local-bin-hit"], "false")

            # Mutating Cargo.toml changes deps-env-hash, build-stamp, and invalidates local-bin-hit.
            (repo / "Cargo.toml").write_text("[workspace]\n[profile.release]\nlto = \"thin\"\n", encoding="utf-8")
            cargo_toml_mutated = run_resolve()
            self.assertNotEqual(cargo_toml_mutated["deps-env-hash"], baseline["deps-env-hash"])
            self.assertNotEqual(cargo_toml_mutated["build-stamp"], baseline["build-stamp"])
            self.assertEqual(cargo_toml_mutated["local-bin-hit"], "false")


if __name__ == "__main__":
    unittest.main()
