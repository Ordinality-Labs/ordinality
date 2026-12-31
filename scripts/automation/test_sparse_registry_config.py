import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from scripts.automation.harness_helpers import read_check_ps1_text, read_check_sh_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
EXPECTED_CONFIG = {
    "dl": "https://static.crates.io/crates",
    "api": "https://crates.io",
}


def extract_bash_function(text: str, name: str) -> str:
    pattern = re.compile(rf"^{re.escape(name)}\(\)\s*\{{.*?^\}}", re.MULTILINE | re.DOTALL)
    match = pattern.search(text)
    if not match:
        raise AssertionError(f"missing bash function {name!r} in {CHECK_SH}")
    return match.group(0)


def extract_ps_function(text: str, name: str) -> str:
    lines = text.splitlines()
    header = re.compile(rf"^(?P<indent>\s*)function\s+{re.escape(name)}\s*\{{\s*$")
    for idx, line in enumerate(lines):
        match = header.match(line)
        if not match:
            continue
        indent = match.group("indent")
        end_line = f"{indent}}}"
        body = [line]
        for candidate in lines[idx + 1 :]:
            body.append(candidate)
            if candidate == end_line:
                return "\n".join(body)
        raise AssertionError(f"unterminated PowerShell function {name!r} in {CHECK_PS1}")
    raise AssertionError(f"missing PowerShell function {name!r} in {CHECK_PS1}")


@unittest.skipUnless(shutil.which("bash"), "sparse registry bash tests need bash")
class RestoreSparseRegistryConfigBashTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.func_src = extract_bash_function(
            read_check_sh_text(CHECK_SH),
            "restore_sparse_registry_config",
        )

    def run_helper(self, env_overrides: dict[str, str | None]) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        for key, value in env_overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        script = f"set -euo pipefail\n{self.func_src}\nrestore_sparse_registry_config\n"
        return subprocess.run(
            [shutil.which("bash"), "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_restores_missing_config_and_preserves_existing_and_non_cache_dirs(self):
        cargo_home = self.tmp_root / "cargo-home"
        index_root = cargo_home / "registry" / "index"

        # Needs restoration: matching prefix + .cache directory + missing config.json.
        warm_dir = index_root / "index.crates.io-1949cf8c6b5b557f"
        (warm_dir / ".cache").mkdir(parents=True)

        # Already has config.json: must not be overwritten.
        existing_dir = index_root / "index.crates.io-existing"
        (existing_dir / ".cache").mkdir(parents=True)
        existing_content = '{"dl":"https://custom.example/crates","api":"https://custom.example"}\n'
        (existing_dir / "config.json").write_text(existing_content, encoding="utf-8")

        # Lacks .cache subdirectory: must be skipped.
        no_cache_dir = index_root / "index.crates.io-nocache"
        no_cache_dir.mkdir(parents=True)

        # Non-crates.io registry with .cache: must be skipped.
        other_dir = index_root / "other-registry-1234"
        (other_dir / ".cache").mkdir(parents=True)

        res = self.run_helper({"CARGO_HOME": cargo_home.as_posix()})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        restored_path = warm_dir / "config.json"
        self.assertTrue(restored_path.is_file())
        self.assertEqual(json.loads(restored_path.read_text(encoding="utf-8")), EXPECTED_CONFIG)

        self.assertEqual(
            (existing_dir / "config.json").read_text(encoding="utf-8"),
            existing_content,
        )
        self.assertFalse((no_cache_dir / "config.json").exists())
        self.assertFalse((other_dir / "config.json").exists())

    def test_handles_empty_index_dir_missing_index_dir_and_home_fallback(self):
        # Empty registry/index directory (unmatched glob) exits cleanly.
        empty_cargo_home = self.tmp_root / "empty-cargo"
        (empty_cargo_home / "registry" / "index").mkdir(parents=True)
        res_empty = self.run_helper({"CARGO_HOME": empty_cargo_home.as_posix()})
        self.assertEqual(res_empty.returncode, 0, res_empty.stdout + res_empty.stderr)

        # Missing registry/index directory exits cleanly.
        missing_cargo_home = self.tmp_root / "missing-cargo"
        missing_cargo_home.mkdir()
        res_missing = self.run_helper({"CARGO_HOME": missing_cargo_home.as_posix()})
        self.assertEqual(res_missing.returncode, 0, res_missing.stdout + res_missing.stderr)

        # Unset CARGO_HOME falls back to HOME/.cargo.
        fake_home = self.tmp_root / "fake-home"
        fallback_dir = fake_home / ".cargo" / "registry" / "index" / "index.crates.io-fallback"
        (fallback_dir / ".cache").mkdir(parents=True)
        res_fallback = self.run_helper({"CARGO_HOME": None, "HOME": fake_home.as_posix()})
        self.assertEqual(res_fallback.returncode, 0, res_fallback.stdout + res_fallback.stderr)
        self.assertEqual(
            json.loads((fallback_dir / "config.json").read_text(encoding="utf-8")),
            EXPECTED_CONFIG,
        )

        # Both CARGO_HOME and HOME unset exits cleanly under set -u.
        res_unset = self.run_helper({"CARGO_HOME": None, "HOME": None})
        self.assertEqual(res_unset.returncode, 0, res_unset.stdout + res_unset.stderr)


class SparseRegistryConfigParityTest(unittest.TestCase):
    def test_bash_script_invokes_helper_before_all_ci_modes_and_deduplicates_shard(self):
        sh_text = read_check_sh_text(CHECK_SH)
        helper = extract_bash_function(sh_text, "restore_sparse_registry_config")
        self.assertIn('index.crates.io-*', helper)
        self.assertIn('config.json', helper)
        self.assertIn('[[ -d "$index_dir" ]] || continue', helper)

        ci_guard = re.search(
            r'if \[\[ \( "\$ci_mode_count" -gt 0 \|\| -n "\$\{CI:-\}" \) && \( -z "\$ci_shard" \|\| -z "\$archive_file" \) \]\]; then\s+restore_sparse_registry_config\s+fi',
            sh_text,
        )
        self.assertIsNotNone(
            ci_guard,
            "check.sh must call restore_sparse_registry_config for CI modes (excluding archive-only --ci-shard runs)",
        )

        ci_build_pos = sh_text.index('if [[ -n "$ci_build" ]]; then')
        self.assertLess(
            ci_guard.end(),
            ci_build_pos,
            "check.sh must restore sparse registry config before the --ci-build branch",
        )

        # Inline restoration loop must only appear once (inside the helper).
        self.assertEqual(sh_text.count('index.crates.io-*'), 1)
        self.assertEqual(sh_text.count('static.crates.io/crates'), 1)
        # All archive shards skip offline cargo metadata when the precomputed firewall graph is supplied.
        self.assertIn(
            'printf \'\\033[36m==> shard %s/2 using precomputed firewall graph; skipping offline cargo metadata check\\033[0m\\n\' "$ci_shard"',
            sh_text,
        )
        # Offline metadata probe fallback in --ci-shard must remain intact when no precomputed graph is passed.
        self.assertIn("cargo metadata --format-version 1 --locked --all-features --offline", sh_text)

    def test_powershell_script_matches_bash_parity(self):
        ps_text = read_check_ps1_text(CHECK_PS1)
        helper = extract_ps_function(ps_text, "Restore-SparseRegistryConfig")
        self.assertIn("$env:CARGO_HOME", helper)
        self.assertIn("$env:USERPROFILE", helper)
        self.assertIn("$HOME", helper)
        self.assertIn('index.crates.io-*', helper)
        self.assertIn("config.json", helper)
        self.assertIn('Test-Path -LiteralPath $cacheDir -PathType Container', helper)
        self.assertIn('-not (Test-Path -LiteralPath $configPath -PathType Leaf)', helper)

        ci_guard = re.search(
            r'if \(\$isCiMode -or \$env:CI\) \{\s+Restore-SparseRegistryConfig\s+\}',
            ps_text,
        )
        self.assertIsNotNone(ci_guard, "check.ps1 must call Restore-SparseRegistryConfig for all CI modes")

        format_pos = ps_text.index('if (Test-StepEnabled "Format") {')
        self.assertLess(
            ci_guard.end(),
            format_pos,
            "check.ps1 must restore sparse registry config before Format runs",
        )

        # Inline restoration loop must only appear once (inside the helper).
        self.assertEqual(ps_text.count('index.crates.io-*'), 1)
        self.assertEqual(ps_text.count('static.crates.io/crates'), 1)
        # Offline metadata probe in shard branch must remain intact.
        self.assertIn("cargo metadata @cargoWrapperArgs --format-version 1 --locked --all-features --offline", ps_text)


if __name__ == "__main__":
    unittest.main()
