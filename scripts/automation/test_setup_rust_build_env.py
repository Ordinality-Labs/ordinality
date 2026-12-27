import json
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class SetupRustBuildEnvAndSourceHashTest(unittest.TestCase):
    def test_action_source_hash_crate_lists_match_cargo_metadata_workspace_deps(self) -> None:
        proc = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        metadata = json.loads(proc.stdout)
        packages = {pkg["name"]: pkg for pkg in metadata["packages"]}

        def non_optional_workspace_closure(root_pkg: str) -> set[str]:
            seen: set[str] = set()
            stack = [root_pkg]
            while stack:
                name = stack.pop()
                if name in seen:
                    continue
                seen.add(name)
                for dep in packages[name]["dependencies"]:
                    if dep["name"] not in packages:
                        continue
                    if dep.get("optional", False):
                        continue
                    if dep.get("kind") not in (None, "build"):
                        continue
                    stack.append(dep["name"])
            return {f"crates/{name}" for name in seen}

        for rel_path, root_pkg in (
            ("actions/verify-proof/action.yml", "pqvcs-cli"),
            ("actions/sign/action.yml", "pqvcs-sign"),
        ):
            with self.subTest(action=rel_path, package=root_pkg):
                text = (ROOT / rel_path).read_text(encoding="utf-8")
                match = re.search(
                    r'source_hash="\$\(\n(.*?)\n\s*\)"',
                    text,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(match, f"missing source_hash block in {rel_path}")
                assert match is not None
                listed_crates = set(re.findall(r"\bcrates/[a-z0-9_-]+\b", match.group(1)))
                expected_crates = non_optional_workspace_closure(root_pkg)
                self.assertEqual(
                    listed_crates,
                    expected_crates,
                    f"{rel_path} source_hash crate list diverged from cargo metadata closure for {root_pkg}",
                )

    def test_bencher_nightly_and_release_workflows_wire_setup_rust_build_env_and_caches(self) -> None:
        setup_action = (ROOT / "actions" / "setup-rust-build-env" / "action.yml").read_text(encoding="utf-8")
        for expected in (
            "enable-mold:",
            "enable-sccache:",
            "enable-aws-lc-prefix:",
            "uses: ./actions/setup-rust-toolchain",
            "uses: ./actions/cargo-registry-cache",
            "uses: ./actions/export-gha-cache-env",
            "scripts/sccache-probe.sh",
            "./scripts/sccache-probe.ps1",
            "scripts/aws-lc-prefix.py cache-key",
            "scripts/aws-lc-prefix.py verify",
        ):
            self.assertIn(expected, setup_action)

        bencher_text = (ROOT / ".github" / "workflows" / "bencher.yml").read_text(encoding="utf-8")
        self.assertIn("CARGO_INCREMENTAL: 0", bencher_text)
        self.assertIn("uses: ./actions/setup-rust-build-env", bencher_text)
        self.assertEqual(bencher_text.count("'actions/setup-rust-build-env/**'"), 2)

        nightly_text = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
        self.assertEqual(nightly_text.count("uses: ./actions/setup-rust-build-env"), 2)
        self.assertIn("key: rust-target-nightly-${{ runner.os }}-${{ runner.arch }}-", nightly_text)
        self.assertIn("python3 scripts/prune-target-cache.py --restore-mtimes --target target", nightly_text)
        self.assertIn("python3 scripts/prune-target-cache.py --prepare", nightly_text)
        self.assertNotIn("hashFiles('crates/**/*.rs')", nightly_text)
        self.assertIn("'crates/pqvcs-server-sim/**'", nightly_text)

        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("uses: ./actions/setup-rust-build-env", release_text)
        self.assertIn('enable-mold: "false"', release_text)

        preview_text = (ROOT / ".github" / "workflows" / "preview-release.yml").read_text(encoding="utf-8")
        self.assertEqual(preview_text.count("uses: ./actions/setup-rust-build-env"), 4)
        self.assertEqual(preview_text.count('enable-mold: "false"'), 4)

    def test_release_and_nightly_restore_shared_rust_caches_readonly(self) -> None:
        try:
            from scripts.automation.test_workflow_cache_keys import (
                CARGO_REGISTRY_CACHE_ACTION,
                extract_steps,
                strip_yaml_scalar,
            )
        except ImportError:
            from test_workflow_cache_keys import (
                CARGO_REGISTRY_CACHE_ACTION,
                extract_steps,
                strip_yaml_scalar,
            )

        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        release_steps = extract_steps(release_text)
        env_steps = [
            s
            for s in release_steps
            if s.uses_raw and strip_yaml_scalar(s.uses_raw) == "./actions/setup-rust-build-env"
        ]
        self.assertEqual(len(env_steps), 1, "release.yml must call ./actions/setup-rust-build-env once")
        self.assertEqual(env_steps[0].with_inputs.get("enable-mold"), "false")
        self.assertNotIn("save-registry", env_steps[0].with_inputs)
        self.assertNotIn("save-toolchain", env_steps[0].with_inputs)
        self.assertNotIn(f"uses: {CARGO_REGISTRY_CACHE_ACTION}", release_text)
        self.assertLess(
            release_text.index("uses: ./actions/setup-rust-build-env"),
            release_text.index("cargo build --locked --profile release-dist"),
        )

        nightly_text = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
        tier4_match = re.search(
            r"^  tier4_rust:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            nightly_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(tier4_match, "missing tier4_rust job in nightly.yml")
        assert tier4_match is not None
        tier4_body = tier4_match.group(1)
        tier4_steps = extract_steps(tier4_body)
        tier4_env_steps = [
            s
            for s in tier4_steps
            if s.uses_raw and strip_yaml_scalar(s.uses_raw) == "./actions/setup-rust-build-env"
        ]
        self.assertEqual(len(tier4_env_steps), 1, "nightly.yml tier4_rust must call ./actions/setup-rust-build-env once")
        self.assertNotIn("save-registry", tier4_env_steps[0].with_inputs)
        self.assertNotIn("save-toolchain", tier4_env_steps[0].with_inputs)
        for token in (
            "key: rust-target-nightly-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
            "if: steps.target_cache.outputs.cache-matched-key != ''",
            "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
            "if: github.ref == 'refs/heads/main' && steps.target_cache.outputs.cache-hit != 'true'",
            "run: sccache --show-stats",
        ):
            self.assertIn(token, tier4_body)
        self.assertNotIn("READ_WRITE", tier4_body)
        self.assertNotIn("taiki-e/install-action", tier4_body)


if __name__ == "__main__":
    unittest.main()
