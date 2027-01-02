"""Shared contract test helpers for source-build composite action cache keys."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHARED_CACHE_KEYS_HELPER = ROOT / "actions" / "resolve-source-build-cache-keys.sh"
HELPER_INVOCATION = '"$GITHUB_ACTION_PATH/../resolve-source-build-cache-keys.sh"'


def _extract_steps(text: str):
    try:
        from scripts.automation.test_workflow_cache_keys import extract_steps
    except ImportError:
        from test_workflow_cache_keys import extract_steps
    return extract_steps(text)

SIGN_SOURCE_BUILD_CRATES: tuple[str, ...] = (
    "pqvcs-kernel",
    "pqvcs-keystore",
    "pqvcs-path-guard",
    "pqvcs-platform-signers",
    "pqvcs-sign",
    "pqvcs-sign-cli-schema",
)

CLI_SOURCE_BUILD_CRATES: tuple[str, ...] = (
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

TRACKED_COMPILER_ENV_OVERRIDES: tuple[dict[str, str], ...] = (
    {"RUSTFLAGS": "-C target-cpu=native"},
    {"CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native"},
    {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-C link-arg=-fuse-ld=mold"},
    {"RUSTC_WRAPPER": "sccache"},
    {"CARGO_BUILD_RUSTC_WRAPPER": "sccache"},
    {"AWS_LC_SYS_STATIC": "1"},
    {"AWS_LC_SYS_NO_JITTER_ENTROPY": "0"},
)


def action_dir(action_name: str) -> Path:
    by_name = {p.parent.name: p.parent for p in ROOT.glob("actions/*/action.yml")}
    return by_name[action_name]


def assert_shared_cache_keys_helper_contract(test_case: unittest.TestCase) -> None:
    test_case.assertTrue(
        SHARED_CACHE_KEYS_HELPER.is_file(),
        "missing shared cache-key helper actions/resolve-source-build-cache-keys.sh",
    )
    mode = SHARED_CACHE_KEYS_HELPER.stat().st_mode
    test_case.assertTrue(
        bool(mode & stat.S_IXUSR),
        "actions/resolve-source-build-cache-keys.sh must be executable",
    )
    text = SHARED_CACHE_KEYS_HELPER.read_text(encoding="utf-8")
    for token in (
        "unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_TARGET_.*_RUSTFLAGS",
        "AWS_LC_SYS_",
        ".cargo/config.toml",
        "-path 'crates/*/tests'",
        "-path 'crates/*/benches'",
        "-path 'crates/*/examples'",
        "-prune -o",
        'if [[ "${RUNNER_OS:-}" == "Windows" ]]; then',
        'bin_name="${binary_name}.exe"',
        'echo "bin-name=$bin_name"',
        'echo "build-profile=$build_profile"',
        'echo "deps-env-hash=$deps_env_hash"',
        'echo "build-stamp=$build_stamp"',
        'echo "local-bin-hit=$local_bin_hit"',
        ":${deps_env_hash}",
    ):
        test_case.assertIn(token, text)


def assert_action_windows_exe_cache_path_contract(
    test_case: unittest.TestCase,
    *,
    action_name: str,
    cache_keys_step_name: str,
    restore_step_name: str,
    save_step_name: str,
    build_step_name: str,
    target_dir: str,
    binary_name: str,
    feature_tag: str | None = None,
    resolve_toolchain: bool = False,
    check_no_secrets: bool = False,
) -> None:
    assert_shared_cache_keys_helper_contract(test_case)
    text = (action_dir(action_name) / "action.yml").read_text(encoding="utf-8")
    steps = {step.name: step for step in _extract_steps(text)}

    cache_keys_step = steps.get(cache_keys_step_name)
    test_case.assertIsNotNone(cache_keys_step, f"missing step {cache_keys_step_name!r}")
    assert cache_keys_step is not None and cache_keys_step.run is not None
    expected_tokens = [
        HELPER_INVOCATION,
        f'--target-dir "$RUNNER_TEMP/{target_dir}"',
        f"--binary {binary_name}",
    ]
    if feature_tag is not None:
        expected_tokens.append(f"--feature-tag {feature_tag}")
    if resolve_toolchain:
        expected_tokens.append("--resolve-toolchain")
    if check_no_secrets:
        expected_tokens.append(
            "env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN"
        )
    for token in expected_tokens:
        test_case.assertIn(token, cache_keys_step.run)

    expected_bin_path = (
        f"${{{{ runner.temp }}}}/{target_dir}/"
        "${{ steps.cache_keys.outputs.build-profile }}/"
        "${{ steps.cache_keys.outputs.bin-name }}"
    )
    for step_name in (restore_step_name, save_step_name):
        step = steps.get(step_name)
        test_case.assertIsNotNone(step, f"missing step {step_name!r}")
        assert step is not None
        cache_path = step.with_inputs.get("path", "").strip()
        test_case.assertEqual(cache_path, expected_bin_path)
        test_case.assertNotIn(f"release-dist/{binary_name}", cache_path)
        test_case.assertNotIn(f"build-profile }}}}/{binary_name}", cache_path)
        test_case.assertNotIn("*", cache_path)
        test_case.assertNotIn("restore-keys", step.with_inputs)

    build_step = steps.get(build_step_name)
    test_case.assertIsNotNone(build_step, f"missing step {build_step_name!r}")
    assert build_step is not None and build_step.run is not None
    test_case.assertIn('if [[ ! -x "$bin" && -x "${bin}.exe" ]]; then', build_step.run)


_STUB_RUSTC_HOST = "aarch64-unknown-linux-gnu"
_FALLBACK_RUSTC_HOST = "x86_64-unknown-linux-gnu"
_SECRET_ENV_VALUES: dict[str, str] = {
    "PQVCS_SIGNING_KEY": "secret-signing-key",
    "INPUT_KEY": "secret-input-key",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret-oidc-token",
}


def _require_bash_and_sha(test_case: unittest.TestCase) -> None:
    if shutil.which("bash") is None or (
        shutil.which("sha256sum") is None and shutil.which("shasum") is None
    ):
        test_case.skipTest("bash and sha256sum/shasum required")


def _seed_rustc_stub(bin_dir: Path, *, host: str = _STUB_RUSTC_HOST) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "rustc"
    stub.write_text(f"#!/bin/sh\nprintf 'host: {host}\\n'\n", encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    return stub


def _build_path_without_rustc(bin_dir: Path) -> str:
    bin_dir.mkdir(parents=True, exist_ok=True)
    for tool in (
        "awk",
        "bash",
        "cat",
        "dirname",
        "env",
        "find",
        "grep",
        "head",
        "sed",
        "sh",
        "sha256sum",
        "shasum",
        "sort",
        "tr",
        "xargs",
    ):
        resolved = shutil.which(tool)
        if resolved is None:
            continue
        target = bin_dir / Path(resolved).name
        if not target.exists():
            try:
                target.symlink_to(resolved)
            except OSError:
                shutil.copy2(resolved, target)
    return str(bin_dir)


def _seed_temp_cache_keys_repo(repo: Path, crates: tuple[str, ...]) -> Path:
    (repo / "actions").mkdir(parents=True, exist_ok=True)
    temp_helper = repo / "actions" / "resolve-source-build-cache-keys.sh"
    shutil.copy2(SHARED_CACHE_KEYS_HELPER, temp_helper)

    (repo / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8"
    )
    (repo / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    for crate in crates:
        src = repo / "crates" / crate / "src"
        src.mkdir(parents=True, exist_ok=True)
        (repo / "crates" / crate / "Cargo.toml").write_text(
            f'[package]\nname = "{crate}"\n', encoding="utf-8"
        )
        (src / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
    return temp_helper


def _parse_and_validate_outputs(
    test_case: unittest.TestCase,
    out_file: Path,
    *,
    feature_tag: str | None = None,
    expect_toolchain_outputs: bool = False,
) -> dict[str, str]:
    outputs = dict(
        line.split("=", 1)
        for line in out_file.read_text(encoding="utf-8").splitlines()
        if "=" in line
    )
    digest = outputs["deps-env-hash"]
    test_case.assertRegex(digest, r"^[0-9a-f]{64}$")
    test_case.assertRegex(outputs["source-hash"], r"^[0-9a-f]{64}$")
    test_case.assertTrue(
        outputs["build-stamp"].endswith(f":{digest}"),
        f"build-stamp missing deps-env-hash suffix: {outputs['build-stamp']!r}",
    )
    if feature_tag is not None:
        test_case.assertIn(f":{feature_tag}:", outputs["build-stamp"])
    if expect_toolchain_outputs:
        test_case.assertIn("toolchain-dir", outputs)
        test_case.assertIn("toolchain-installed", outputs)
    return outputs


def assert_shared_cache_keys_script_execution_contract(
    test_case: unittest.TestCase,
) -> None:
    """Run the full 14-case execution matrix plus rustc-unavailable fallback directly against the shared helper."""
    _require_bash_and_sha(test_case)

    target_dir = "shared-source-build-target"
    binary_name = "pqvcs-sign"
    feature_tag = "https-transport"
    crate_args = tuple(f"crates/{crate}" for crate in SIGN_SOURCE_BUILD_CRATES)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        repo = tmp_path / "repo"
        temp_helper = _seed_temp_cache_keys_repo(repo, SIGN_SOURCE_BUILD_CRATES)

        runner_temp = tmp_path / "runner-temp"
        runner_temp.mkdir()
        stub_bin = tmp_path / "stub-bin"
        _seed_rustc_stub(stub_bin, host=_STUB_RUSTC_HOST)
        stub_path = f"{stub_bin}{os.pathsep}{os.environ.get('PATH', '')}"

        def run_resolve(
            extra_env: dict[str, str] | None = None,
            *,
            path_override: str | None = None,
        ) -> dict[str, str]:
            out_file = tmp_path / "github_output"
            out_file.write_text("", encoding="utf-8")
            env = {
                "PATH": stub_path if path_override is None else path_override,
                "HOME": tmpdir,
                "GITHUB_OUTPUT": str(out_file),
                "RUNNER_TEMP": str(runner_temp),
                "RUNNER_OS": "Linux",
                "INPUT_BUILD_PROFILE": "release",
            }
            if extra_env:
                env.update(extra_env)
            subprocess.run(
                [
                    "bash",
                    str(temp_helper),
                    "--target-dir",
                    str(runner_temp / target_dir),
                    "--binary",
                    binary_name,
                    "--feature-tag",
                    feature_tag,
                    "--resolve-toolchain",
                    "--",
                    *crate_args,
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            return _parse_and_validate_outputs(
                test_case,
                out_file,
                feature_tag=feature_tag,
                expect_toolchain_outputs=True,
            )

        # 1. Missing .cargo/config.toml succeeds with empty sentinel and parses stub rustc host.
        without_config = run_resolve()
        test_case.assertEqual(without_config["bin-name"], binary_name)
        test_case.assertEqual(without_config["build-profile"], "release")
        test_case.assertEqual(without_config["local-bin-hit"], "false")
        test_case.assertEqual(
            without_config["toolchain-dir"],
            f"{tmpdir}/.rustup/toolchains/1.100.1-{_STUB_RUSTC_HOST}",
        )
        test_case.assertEqual(without_config["toolchain-installed"], "false")

        # 2. Adding .cargo/config.toml changes both deps-env-hash and build-stamp.
        (repo / ".cargo").mkdir()
        (repo / ".cargo" / "config.toml").write_text(
            '[env]\nAWS_LC_SYS_NO_JITTER_ENTROPY = "1"\n',
            encoding="utf-8",
        )
        baseline = run_resolve()
        test_case.assertNotEqual(baseline["deps-env-hash"], without_config["deps-env-hash"])
        test_case.assertNotEqual(baseline["build-stamp"], without_config["build-stamp"])

        # 3. Repeat execution is deterministic.
        repeat = run_resolve()
        test_case.assertEqual(baseline["deps-env-hash"], repeat["deps-env-hash"])
        test_case.assertEqual(baseline["build-stamp"], repeat["build-stamp"])

        # 4. Seed a local binary, stamp, and installed toolchain; verify local-bin-hit and toolchain-installed.
        profile_dir = runner_temp / target_dir / "release"
        profile_dir.mkdir(parents=True)
        bin_path = profile_dir / binary_name
        bin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR)
        (profile_dir / f"{binary_name}.cache-stamp").write_text(
            f"{baseline['build-stamp']}\n", encoding="utf-8"
        )
        tc_bin_dir = tmp_path / ".rustup" / "toolchains" / f"1.100.1-{_STUB_RUSTC_HOST}" / "bin"
        tc_bin_dir.mkdir(parents=True)
        for tool in ("rustc", "cargo"):
            tool_path = tc_bin_dir / tool
            tool_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool_path.chmod(tool_path.stat().st_mode | stat.S_IXUSR)
        local_hit = run_resolve()
        test_case.assertEqual(local_hit["local-bin-hit"], "true")
        test_case.assertEqual(local_hit["toolchain-installed"], "true")

        # 5. Windows RUNNER_OS resolves .exe binary name.
        win_out = run_resolve({"RUNNER_OS": "Windows"})
        test_case.assertEqual(win_out["bin-name"], f"{binary_name}.exe")

        # 6. Secret env vars do not affect digests or leak into outputs.
        secret_out = run_resolve(_SECRET_ENV_VALUES)
        test_case.assertEqual(secret_out["deps-env-hash"], baseline["deps-env-hash"])
        test_case.assertEqual(secret_out["build-stamp"], baseline["build-stamp"])
        for secret_val in _SECRET_ENV_VALUES.values():
            test_case.assertNotIn(secret_val, "\n".join(secret_out.values()))

        # 7-13. Mutating each tracked compiler env var changes deps-env-hash, build-stamp,
        # and invalidates local-bin-hit.
        for env_override in TRACKED_COMPILER_ENV_OVERRIDES:
            with test_case.subTest(env_override=env_override):
                mutated = run_resolve(env_override)
                test_case.assertNotEqual(mutated["deps-env-hash"], baseline["deps-env-hash"])
                test_case.assertNotEqual(mutated["build-stamp"], baseline["build-stamp"])
                test_case.assertEqual(mutated["local-bin-hit"], "false")

        # 14. Mutating Cargo.toml changes deps-env-hash, build-stamp, and invalidates local-bin-hit.
        (repo / "Cargo.toml").write_text(
            '[workspace]\n[profile.release]\nlto = "thin"\n', encoding="utf-8"
        )
        cargo_toml_mutated = run_resolve()
        test_case.assertNotEqual(cargo_toml_mutated["deps-env-hash"], baseline["deps-env-hash"])
        test_case.assertNotEqual(cargo_toml_mutated["build-stamp"], baseline["build-stamp"])
        test_case.assertEqual(cargo_toml_mutated["local-bin-hit"], "false")

        # Fallback check: when rustc is unavailable in PATH, host falls back to x86_64-unknown-linux-gnu.
        no_rustc_path = _build_path_without_rustc(tmp_path / "no-rustc-bin")
        fallback_out = run_resolve(path_override=no_rustc_path)
        test_case.assertEqual(
            fallback_out["toolchain-dir"],
            f"{tmpdir}/.rustup/toolchains/1.100.1-{_FALLBACK_RUSTC_HOST}",
        )
        test_case.assertEqual(fallback_out["toolchain-installed"], "false")


def assert_action_cache_keys_smoke_contract(
    test_case: unittest.TestCase,
    *,
    action_name: str,
    cache_keys_step_name: str,
    crates: tuple[str, ...],
    binary_name: str,
    feature_tag: str | None = None,
    expect_toolchain_outputs: bool = False,
    check_secret_isolation: bool = False,
) -> None:
    """Run a single end-to-end smoke execution of an action's real cache_keys step script."""
    _require_bash_and_sha(test_case)

    text = (action_dir(action_name) / "action.yml").read_text(encoding="utf-8")
    steps = {step.name: step for step in _extract_steps(text)}
    cache_keys_step = steps.get(cache_keys_step_name)
    test_case.assertIsNotNone(cache_keys_step, f"missing step {cache_keys_step_name!r}")
    assert cache_keys_step is not None and cache_keys_step.run is not None

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        repo = tmp_path / "repo"
        temp_action_dir = repo / "actions" / action_name
        temp_action_dir.mkdir(parents=True)
        _seed_temp_cache_keys_repo(repo, crates)
        (repo / ".cargo").mkdir()
        (repo / ".cargo" / "config.toml").write_text(
            '[env]\nAWS_LC_SYS_NO_JITTER_ENTROPY = "1"\n',
            encoding="utf-8",
        )

        runner_temp = tmp_path / "runner-temp"
        runner_temp.mkdir()
        out_file = tmp_path / "github_output"
        out_file.write_text("", encoding="utf-8")

        path_value = os.environ.get("PATH", "")
        if expect_toolchain_outputs:
            stub_bin = tmp_path / "stub-bin"
            _seed_rustc_stub(stub_bin, host=_STUB_RUSTC_HOST)
            path_value = f"{stub_bin}{os.pathsep}{path_value}"

        env = {
            "PATH": path_value,
            "HOME": tmpdir,
            "GITHUB_ACTION_PATH": str(temp_action_dir),
            "GITHUB_OUTPUT": str(out_file),
            "RUNNER_TEMP": str(runner_temp),
            "RUNNER_OS": "Linux",
            "INPUT_BUILD_PROFILE": "release",
        }
        if check_secret_isolation:
            env.update(_SECRET_ENV_VALUES)

        subprocess.run(
            ["bash", "-c", cache_keys_step.run],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        outputs = _parse_and_validate_outputs(
            test_case,
            out_file,
            feature_tag=feature_tag,
            expect_toolchain_outputs=expect_toolchain_outputs,
        )
        test_case.assertEqual(outputs["bin-name"], binary_name)
        test_case.assertEqual(outputs["build-profile"], "release")
        test_case.assertEqual(outputs["local-bin-hit"], "false")
        if expect_toolchain_outputs:
            test_case.assertEqual(
                outputs["toolchain-dir"],
                f"{tmpdir}/.rustup/toolchains/1.100.1-{_STUB_RUSTC_HOST}",
            )
            test_case.assertEqual(outputs["toolchain-installed"], "false")
        if check_secret_isolation:
            for secret_val in _SECRET_ENV_VALUES.values():
                test_case.assertNotIn(secret_val, "\n".join(outputs.values()))


def assert_cli_action_source_hash_closure_and_pruning(
    test_case: unittest.TestCase,
    action_text: str,
    expected_dirs: set[str],
    *,
    action_label: str,
) -> None:
    """Assert a CLI source-build action passes the exact sorted crate closure and prunes test dirs."""
    helper_call_match = re.search(
        r'"\$GITHUB_ACTION_PATH/\.\./resolve-source-build-cache-keys\.sh"\s+.*?--\s+\\\n((?:\s+crates/[^\s\\]+(?:\s+\\)?\n)+)',
        action_text,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(
        helper_call_match,
        f"missing resolve-source-build-cache-keys.sh crate list in {action_label}",
    )
    assert helper_call_match is not None
    listed_dirs = [
        token.rstrip("\\")
        for token in helper_call_match.group(1).split()
        if token != "\\"
    ]
    test_case.assertEqual(
        len(listed_dirs),
        len(set(listed_dirs)),
        f"duplicate crate directories in {action_label}: {listed_dirs}",
    )
    test_case.assertEqual(
        set(listed_dirs),
        expected_dirs,
        f"{action_label} source_hash crate list drifted from pqvcs-cli non-dev closure; "
        f"missing={sorted(expected_dirs - set(listed_dirs))}, extra={sorted(set(listed_dirs) - expected_dirs)}",
    )
    test_case.assertEqual(
        listed_dirs,
        sorted(listed_dirs),
        f"crate directories in {action_label} source_hash must remain sorted alphabetically",
    )

    if shutil.which("bash") is None or (
        shutil.which("sha256sum") is None and shutil.which("shasum") is None
    ):
        return

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir) / "repo"
        (repo / "actions").mkdir(parents=True)
        temp_helper = repo / "actions" / "resolve-source-build-cache-keys.sh"
        shutil.copy2(SHARED_CACHE_KEYS_HELPER, temp_helper)
        (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8")
        (repo / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
        (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
        for crate_dir in listed_dirs:
            src_dir = repo / crate_dir / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (repo / crate_dir / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
            (src_dir / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")

        def compute_source_hash() -> str:
            out_file = Path(tmpdir) / "github_output"
            out_file.write_text("", encoding="utf-8")
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": tmpdir,
                "GITHUB_OUTPUT": str(out_file),
                "RUNNER_TEMP": tmpdir,
                "RUNNER_OS": "Linux",
                "INPUT_BUILD_PROFILE": "release",
            }
            subprocess.run(
                [
                    "bash",
                    str(temp_helper),
                    "--target-dir",
                    f"{tmpdir}/ord-target",
                    "--binary",
                    "ord",
                    "--",
                    *listed_dirs,
                ],
                cwd=repo,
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
            digest = outputs["source-hash"]
            test_case.assertRegex(digest, r"^[0-9a-f]{64}$")
            return digest

        baseline_hash = compute_source_hash()
        for pruned_subdir in ("tests", "benches", "examples"):
            pruned_file = repo / "crates/pqvcs-proof-verifier" / pruned_subdir / "sample.rs"
            pruned_file.parent.mkdir(parents=True, exist_ok=True)
            pruned_file.write_text("fn pruned() {}\n", encoding="utf-8")
        test_case.assertEqual(
            compute_source_hash(),
            baseline_hash,
            "edits under crates/pqvcs-proof-verifier/{tests,benches,examples} must remain pruned",
        )
        (repo / "crates/pqvcs-proof-verifier/src/lib.rs").write_text(
            "pub fn v() -> u32 { 2 }\n", encoding="utf-8"
        )
        test_case.assertNotEqual(
            compute_source_hash(),
            baseline_hash,
            "editing crates/pqvcs-proof-verifier/src/lib.rs must invalidate source_hash",
        )
