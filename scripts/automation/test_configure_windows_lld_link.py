import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import parse_kv
except ModuleNotFoundError:
    from harness_helpers import parse_kv

ROOT = Path(__file__).resolve().parents[2]
ACTION_FILE = ROOT / "actions" / "configure-windows-lld-link" / "action.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


class ConfigureWindowsLldLinkActionTest(unittest.TestCase):
    def test_action_contract_and_workflow_wiring(self) -> None:
        action_text = ACTION_FILE.read_text(encoding="utf-8")

        self.assertIn(
            "outputs:\n  rustflags_hash:\n",
            action_text,
            "configure-windows-lld-link must expose rustflags_hash output",
        )
        self.assertIn(
            "value: ${{ steps.configure.outputs.rustflags_hash }}",
            action_text,
        )
        self.assertIn("runs:\n  using: composite\n  steps:\n", action_text)
        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        self.assertEqual(
            len(steps) - 1,
            1,
            "expected a single pwsh step in configure-windows-lld-link",
        )
        step_body = steps[1]
        self.assertIn("id: configure", step_body)
        self.assertIn("shell: pwsh", step_body)

        # Verify discovery order: PATH lld-link.exe -> sysroot gcc-ld/lld-link.exe -> sysroot rust-lld.exe.
        path_idx = step_body.find("Get-Command lld-link.exe")
        gcc_ld_idx = step_body.find("'gcc-ld' 'lld-link.exe'")
        rust_lld_idx = step_body.find("'rust-lld.exe'")
        self.assertNotEqual(path_idx, -1)
        self.assertNotEqual(gcc_ld_idx, -1)
        self.assertNotEqual(rust_lld_idx, -1)
        self.assertLess(path_idx, gcc_ld_idx)
        self.assertLess(gcc_ld_idx, rust_lld_idx)

        # Verify env preservation, safe rustc invocation, and optional /DEBUG:NONE + /OPT:NO{REF,ICF} flags.
        self.assertIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", step_body)
        self.assertIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", step_body)
        self.assertIn("CARGO_PROFILE_DEV_DEBUG", step_body)
        self.assertIn("CARGO_PROFILE_TEST_DEBUG", step_body)
        self.assertIn("(?i)(?:^|\\s|=)/DEBUG(?::|\\s|$)", step_body)
        self.assertIn("(?i)(?:^|\\s|=)/OPT(?::|\\s|$)", step_body)
        self.assertIn("-C link-arg=/DEBUG:NONE", step_body)
        self.assertIn("-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF", step_body)
        self.assertIn("rustc --print sysroot", step_body)
        self.assertIn("PSNativeCommandUseErrorActionPreference = $false", step_body)
        self.assertIn("$global:LASTEXITCODE = 0", step_body)
        self.assertIn("GITHUB_ENV", step_body)
        self.assertIn("GITHUB_OUTPUT", step_body)
        self.assertIn("rustflags_hash=", step_body)
        self.assertIn("[System.Security.Cryptography.SHA256]::Create()", step_body)
        for mode_token in ("'default'", "'preset'", "'lld-link'", "'rust-lld'"):
            self.assertIn(mode_token, step_body)

        # Verify check.yml wires all three Windows jobs through the composite action
        # right after Restore packed Cargo registry cache and before Restore target cache.
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("rust-lld.exe", workflow_text)
        self.assertNotIn("Get-Command lld-link.exe", workflow_text)
        for job_name in (
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_pr_core_build",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
        ):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                rust_cache_idx = job_body.find("      - name: Restore packed Cargo registry cache\n")
                action_call = (
                    "      - name: Configure lld-link\n"
                    "        id: windows_linker\n"
                    "        if: needs.windows_build.result != 'success' && needs.windows_pr_core_build.result != 'success'\n"
                    "        uses: ./actions/configure-windows-lld-link\n"
                    if job_name == "windows_e5"
                    else (
                        "      - name: Configure lld-link\n"
                        "        id: windows_linker\n"
                        "        uses: ./actions/configure-windows-lld-link\n"
                    )
                )
                configure_idx = job_body.find(action_call)
                restore_cache_idx = job_body.find("      - name: Restore target cache\n")
                self.assertNotEqual(rust_cache_idx, -1)
                self.assertNotEqual(configure_idx, -1)
                self.assertNotEqual(restore_cache_idx, -1)
                self.assertLess(rust_cache_idx, configure_idx)
                self.assertLess(configure_idx, restore_cache_idx)

        sidecar_match = re.search(
            r"^  windows_sentry_sidecar:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(sidecar_match, "missing job windows_sentry_sidecar in check.yml")
        assert sidecar_match is not None
        sidecar_body = sidecar_match.group(1)
        toolchain_idx = sidecar_body.find("      - name: Setup pinned Rust toolchain\n")
        action_call = (
            "      - name: Configure lld-link\n"
            "        id: windows_linker\n"
            "        uses: ./actions/configure-windows-lld-link\n"
        )
        configure_idx = sidecar_body.find(action_call)
        validate_idx = sidecar_body.find("      - name: Validate Sentry telemetry sidecar\n")
        self.assertNotEqual(toolchain_idx, -1)
        self.assertNotEqual(configure_idx, -1)
        self.assertNotEqual(validate_idx, -1)
        self.assertLess(toolchain_idx, configure_idx)
        self.assertLess(configure_idx, validate_idx)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute configure-windows-lld-link discovery script",
    )
    def test_pwsh_discovery_order_and_env_handling(self) -> None:
        pwsh_exe = shutil.which("pwsh")
        self.assertIsNotNone(pwsh_exe, "pwsh must be available")
        assert pwsh_exe is not None

        action_text = ACTION_FILE.read_text(encoding="utf-8")
        run_match = re.search(r"      run: \|\n((?:        .*\n|\n)+)", action_text)
        self.assertIsNotNone(run_match, "could not extract pwsh run block from action.yml")
        assert run_match is not None
        script_body = "\n".join(
            line[8:] if line.startswith("        ") else line
            for line in run_match.group(1).splitlines()
        )

        def write_stub(bin_dir: Path, name: str, py_body: str) -> None:
            impl = bin_dir / f"{name}_stub.py"
            impl.write_text(py_body, encoding="utf-8")
            if os.name == "nt":
                wrapper = bin_dir / f"{name}.cmd"
                wrapper.write_text(
                    f'@echo off\r\n"{sys.executable}" "{impl}" %*\r\n',
                    encoding="utf-8",
                )
            else:
                wrapper = bin_dir / name
                wrapper.write_text(
                    f'#!/bin/sh\nexec "{sys.executable}" "{impl}" "$@"\n',
                    encoding="utf-8",
                )
                wrapper.chmod(0o755)

        def expected_hash(linker_mode: str, rustflags: str) -> str:
            normalized = " ".join(rustflags.split())
            payload = f"linker={linker_mode}\nrustflags={normalized}".encode("utf-8")
            return hashlib.sha256(payload).hexdigest()[:12]

        def run_case(
            case_root: Path,
            *,
            with_path_lld: bool = False,
            with_rustc: bool = True,
            rustc_exit: int = 0,
            with_gcc_ld: bool = False,
            with_rust_lld: bool = False,
            extra_env: dict[str, str] | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], dict[str, str], dict[str, str], Path]:
            bin_dir = case_root / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            sysroot = case_root / "sysroot"
            sysroot_bin = sysroot / "lib" / "rustlib" / "x86_64-pc-windows-msvc" / "bin"
            sysroot_bin.mkdir(parents=True, exist_ok=True)
            if with_gcc_ld:
                (sysroot_bin / "gcc-ld").mkdir(parents=True, exist_ok=True)
                (sysroot_bin / "gcc-ld" / "lld-link.exe").write_text("stub", encoding="utf-8")
            if with_rust_lld:
                (sysroot_bin / "rust-lld.exe").write_text("stub", encoding="utf-8")
            if with_path_lld:
                if os.name == "nt":
                    (bin_dir / "lld-link.exe").write_text("stub", encoding="utf-8")
                else:
                    write_stub(bin_dir, "lld-link.exe", "raise SystemExit(0)\n")
            if with_rustc:
                if rustc_exit == 0:
                    write_stub(bin_dir, "rustc", f"print({str(sysroot)!r})\n")
                else:
                    write_stub(bin_dir, "rustc", f"raise SystemExit({rustc_exit})\n")

            github_env = case_root / "github.env"
            github_env.write_text("", encoding="utf-8")
            github_output = case_root / "github.output"
            github_output.write_text("", encoding="utf-8")
            env = {
                "PATH": str(bin_dir),
                "GITHUB_ENV": str(github_env),
                "GITHUB_OUTPUT": str(github_output),
            }
            for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE"):
                if key in os.environ:
                    env[key] = os.environ[key]
            if extra_env:
                env.update(extra_env)

            script_path = case_root / "configure.ps1"
            script_path.write_text(script_body + "\n", encoding="utf-8")

            proc = subprocess.run(
                [pwsh_exe, "-NoProfile", "-File", str(script_path)],
                env=env,
                capture_output=True,
                text=True,
            )
            parsed_env = parse_kv(github_env.read_text(encoding="utf-8"))
            parsed_output = parse_kv(github_output.read_text(encoding="utf-8"))
            return proc, parsed_env, parsed_output, sysroot_bin

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)

            # 1. PATH lld-link.exe wins over sysroot candidates.
            proc, env_out, out_path_first, _ = run_case(
                tmp_root / "path_first",
                with_path_lld=True,
                with_gcc_ld=True,
                with_rust_lld=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                Path(env_out["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]).resolve(),
                (tmp_root / "path_first" / "bin" / "lld-link.exe").resolve(),
            )
            self.assertEqual(out_path_first.get("rustflags_hash"), expected_hash("lld-link", ""))

            # 2. gcc-ld/lld-link.exe wins over rust-lld.exe when PATH lacks lld-link.exe.
            proc, env_out, out_gcc_ld, sysroot_bin = run_case(
                tmp_root / "gcc_ld_wins",
                with_path_lld=False,
                with_gcc_ld=True,
                with_rust_lld=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                Path(env_out["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]).resolve(),
                (sysroot_bin / "gcc-ld" / "lld-link.exe").resolve(),
            )
            # Hash depends on normalized linker mode, not raw host executable path.
            self.assertEqual(out_gcc_ld.get("rustflags_hash"), out_path_first.get("rustflags_hash"))

            # 3. rust-lld.exe is used when gcc-ld/lld-link.exe is absent.
            proc, env_out, out_rust_lld, sysroot_bin = run_case(
                tmp_root / "rust_lld_fallback",
                with_path_lld=False,
                with_gcc_ld=False,
                with_rust_lld=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                Path(env_out["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]).resolve(),
                (sysroot_bin / "rust-lld.exe").resolve(),
            )
            self.assertEqual(out_rust_lld.get("rustflags_hash"), expected_hash("rust-lld", ""))
            self.assertNotEqual(out_rust_lld.get("rustflags_hash"), out_gcc_ld.get("rustflags_hash"))

            # 4. Missing rustc, failing rustc, and empty sysroot all succeed without setting linker.
            for name, kwargs in (
                ("missing_rustc", {"with_rustc": False}),
                ("failing_rustc", {"with_rustc": True, "rustc_exit": 1}),
                ("empty_sysroot", {"with_rustc": True}),
            ):
                with self.subTest(fallback_case=name):
                    proc, env_out, out_default, _ = run_case(tmp_root / name, **kwargs)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertNotIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", env_out)
                    self.assertEqual(out_default.get("rustflags_hash"), expected_hash("default", ""))
                    self.assertNotEqual(out_default.get("rustflags_hash"), out_gcc_ld.get("rustflags_hash"))
                    self.assertNotEqual(out_default.get("rustflags_hash"), out_rust_lld.get("rustflags_hash"))

            # 5. Pre-set linker is preserved.
            proc, env_out, out_preset, _ = run_case(
                tmp_root / "preset_linker",
                with_path_lld=True,
                with_gcc_ld=True,
                extra_env={"CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER": "custom-linker.exe"},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", env_out)
            self.assertEqual(out_preset.get("rustflags_hash"), expected_hash("preset", ""))
            self.assertNotEqual(out_preset.get("rustflags_hash"), out_gcc_ld.get("rustflags_hash"))

            # 6. CARGO_PROFILE_DEV_DEBUG=0 appends /DEBUG:NONE and /OPT:NO{REF,ICF} without clobbering pre-set flags.
            proc, env_out, out_debug_empty, _ = run_case(
                tmp_root / "debug_none_empty",
                with_gcc_ld=True,
                extra_env={"CARGO_PROFILE_DEV_DEBUG": "0"},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                env_out.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
                "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
            )
            self.assertEqual(
                out_debug_empty.get("rustflags_hash"),
                expected_hash(
                    "lld-link",
                    "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
                ),
            )
            self.assertNotEqual(out_debug_empty.get("rustflags_hash"), out_gcc_ld.get("rustflags_hash"))

            proc, env_out, out_debug_append, _ = run_case(
                tmp_root / "debug_none_append",
                with_gcc_ld=True,
                extra_env={
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C target-feature=+crt-static",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                env_out.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
                "-C target-feature=+crt-static -C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
            )
            self.assertEqual(
                out_debug_append.get("rustflags_hash"),
                expected_hash(
                    "lld-link",
                    "-C target-feature=+crt-static -C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
                ),
            )
            self.assertNotEqual(out_debug_append.get("rustflags_hash"), out_debug_empty.get("rustflags_hash"))

            proc, env_out, out_debug_preserve, _ = run_case(
                tmp_root / "debug_none_preserve_existing",
                with_gcc_ld=True,
                extra_env={
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C link-arg=/DEBUG:FULL",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", env_out)
            self.assertEqual(
                out_debug_preserve.get("rustflags_hash"),
                expected_hash("lld-link", "-C link-arg=/DEBUG:FULL"),
            )

            # Pre-set /OPT: flag is preserved without adding /OPT:NOREF or /OPT:NOICF.
            for case_name, existing_opt in (
                ("opt_preserve_upper", "-C link-arg=/OPT:REF"),
                ("opt_preserve_lower", "-C link-arg=/opt:icf"),
            ):
                with self.subTest(opt_case=case_name):
                    proc, env_out, out_opt, _ = run_case(
                        tmp_root / case_name,
                        with_gcc_ld=True,
                        extra_env={
                            "CARGO_PROFILE_DEV_DEBUG": "0",
                            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": existing_opt,
                        },
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(
                        env_out.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
                        f"{existing_opt} -C link-arg=/DEBUG:NONE",
                    )
                    self.assertEqual(
                        out_opt.get("rustflags_hash"),
                        expected_hash("lld-link", f"{existing_opt} -C link-arg=/DEBUG:NONE"),
                    )

            # 7. CARGO_PROFILE_TEST_DEBUG=0 also appends /DEBUG:NONE and /OPT:NO{REF,ICF} even when DEV_DEBUG is non-zero or unset.
            for case_name, extra in (
                ("test_debug_only", {"CARGO_PROFILE_TEST_DEBUG": "0"}),
                (
                    "test_debug_with_nonzero_dev",
                    {"CARGO_PROFILE_DEV_DEBUG": "2", "CARGO_PROFILE_TEST_DEBUG": "0"},
                ),
            ):
                with self.subTest(test_debug_case=case_name):
                    proc, env_out, out_test_debug, _ = run_case(
                        tmp_root / case_name,
                        with_gcc_ld=True,
                        extra_env=extra,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(
                        env_out.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
                        "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
                    )
                    self.assertEqual(
                        out_test_debug.get("rustflags_hash"),
                        out_debug_empty.get("rustflags_hash"),
                    )

    @unittest.skipUnless(
        shutil.which("bash") and shutil.which("sha256sum"),
        "bash and sha256sum are required to execute Linux Configure mold script",
    )
    def test_linux_configure_mold_rustflags_hash_determinism(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        linux_build_match = re.search(
            r"^  linux_build:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(linux_build_match, "missing linux_build job in check.yml")
        assert linux_build_match is not None
        mold_match = re.search(
            r"^      - name: Configure mold\n.*?^        run: \|\n((?:          [^\n]*\n|\n)+)",
            linux_build_match.group(1),
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(mold_match, "could not extract Configure mold run block")
        assert mold_match is not None
        script_body = "\n".join(
            line[10:] if line.startswith("          ") else line
            for line in mold_match.group(1).splitlines()
        )

        def expected_hash(linker_mode: str, rustflags: str) -> str:
            normalized = " ".join(rustflags.split())
            payload = f"linker={linker_mode}\nrustflags={normalized}".encode("utf-8")
            return hashlib.sha256(payload).hexdigest()[:12]

        def run_mold_case(
            case_root: Path,
            *,
            with_mold: bool,
            mold_subdir: str = "bin",
            extra_env: dict[str, str] | None = None,
        ) -> tuple[dict[str, str], dict[str, str]]:
            bin_dir = case_root / mold_subdir
            bin_dir.mkdir(parents=True, exist_ok=True)
            if with_mold:
                mold_bin = bin_dir / "mold"
                mold_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                mold_bin.chmod(0o755)
            github_env = case_root / "github.env"
            github_env.write_text("", encoding="utf-8")
            github_output = case_root / "github.output"
            github_output.write_text("", encoding="utf-8")
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "GITHUB_ENV": str(github_env),
                "GITHUB_OUTPUT": str(github_output),
            }
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", script_body],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return (
                parse_kv(github_env.read_text(encoding="utf-8")),
                parse_kv(github_output.read_text(encoding="utf-8")),
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            env_mold_a, out_mold_a = run_mold_case(tmp_root / "mold_a", with_mold=True, mold_subdir="bin_a")
            _, out_mold_b = run_mold_case(tmp_root / "mold_b", with_mold=True, mold_subdir="bin_b")
            env_default, out_default = run_mold_case(tmp_root / "default", with_mold=False)
            _, out_default_custom = run_mold_case(
                tmp_root / "default_custom",
                with_mold=False,
                extra_env={"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "  -C   opt-level=2  "},
            )

            self.assertEqual(
                env_mold_a.get("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"),
                "-C link-arg=-fuse-ld=mold",
            )
            self.assertNotIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", env_default)
            self.assertEqual(
                out_mold_a.get("rustflags_hash"),
                expected_hash("mold", "-C link-arg=-fuse-ld=mold"),
            )
            # Path-independent across different mold install locations.
            self.assertEqual(out_mold_a.get("rustflags_hash"), out_mold_b.get("rustflags_hash"))
            self.assertEqual(out_default.get("rustflags_hash"), expected_hash("default", ""))
            self.assertEqual(
                out_default_custom.get("rustflags_hash"),
                expected_hash("default", "-C opt-level=2"),
            )
            self.assertNotEqual(out_mold_a.get("rustflags_hash"), out_default.get("rustflags_hash"))
            self.assertNotEqual(out_default.get("rustflags_hash"), out_default_custom.get("rustflags_hash"))


if __name__ == "__main__":
    unittest.main()
