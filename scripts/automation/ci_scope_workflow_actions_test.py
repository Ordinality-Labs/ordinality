import itertools
import json
import re
import subprocess
import sys

from ci_scope_test_support import (
    BASH,
    CHECK_WORKFLOW,
    GRAPH_HELPER,
    ROOT,
    SCRIPT,
    expected_check_outputs,
    parse_kv,
)


class CiScopeWorkflowActionsMixin:
    def test_setup_rust_toolchain_action_unified_bash_contract(self) -> None:
        action_text = (ROOT / "actions" / "setup-rust-toolchain" / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("shell: pwsh", action_text)

        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        steps_by_name = {block.splitlines()[0].split("- name: ", 1)[1].strip(): block for block in steps[1:]}
        self.assertEqual(
            list(steps_by_name.keys()),
            [
                "Resolve pinned Rust toolchain cache path",
                "Restore pinned Rust toolchain cache",
                "Install pinned Rust toolchain",
                "Save pinned Rust toolchain cache",
            ],
        )

        resolve_step = steps_by_name["Resolve pinned Rust toolchain cache path"]
        self.assertNotIn("runner.os", resolve_step)
        for token in (
            "id: rust_toolchain", "if: runner.environment == 'github-hosted'", "shell: bash",
            "RUSTUP_HOME", "USERPROFILE", "settings.toml", "default_host_triple", "RUNNER_OS", "RUNNER_ARCH",
            "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
            "RUNNER_TEMP", "rustc -vV", "cygpath -w", "GITHUB_OUTPUT",
        ):
            self.assertIn(token, resolve_step)
        self.assertLess(resolve_step.index("default_host_triple"), resolve_step.index("x86_64-pc-windows-msvc"))
        self.assertLess(resolve_step.index("x86_64-pc-windows-msvc"), resolve_step.index("rustc -vV"))

        cache_expr = "steps.rust_toolchain.outputs.toolchain_dir"
        restore_step = steps_by_name["Restore pinned Rust toolchain cache"]
        self.assertIn(f"{cache_expr} != ''", restore_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", restore_step)
        self.assertIn("key: rust-toolchain-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}", restore_step)

        save_step = steps_by_name["Save pinned Rust toolchain cache"]
        self.assertIn(f"{cache_expr} != ''", save_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", save_step)

        install_step = steps_by_name["Install pinned Rust toolchain"]
        for forbidden in ("if:", "runner.os", "runner.environment"):
            self.assertNotIn(forbidden, install_step)
        for token in ("shell: bash", 'rustc_version="$(rustc --version 2>/dev/null)"', "else", "rustup toolchain install", "cargo --version"):
            self.assertIn(token, install_step)
        self.assertLess(install_step.index('rustc_version="$(rustc --version 2>/dev/null)"'), install_step.index("else"))
        self.assertLess(install_step.index("else"), install_step.index("rustup toolchain install"))

    def test_cargo_registry_cache_action_and_consumer_contract(self) -> None:
        self.assertTrue((ROOT / "actions" / "cargo-registry-cache" / "action.yml").is_file())
        try:
            from scripts.automation import test_workflow_cache_keys
        except ModuleNotFoundError:
            import test_workflow_cache_keys
        test_workflow_cache_keys.assert_cargo_registry_cache_contract(self)

    def test_ignore_and_spannercgignore_route_to_navigation_hygiene_without_rust(self) -> None:
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        for path in (".ignore", ".spannercgignore"):
            with self.subTest(path=path):
                for mode in ("check", "codeql"):
                    parsed = self.run_classify_stdin(
                        f"{path}\n", mode=mode, include_metadata=True
                    )
                    self.assertEqual(parsed["rust"], "false")
                    self.assertEqual(parsed["linux_rust"], "false")
                    self.assertEqual(parsed["windows_rust"], "false")
                    self.assertEqual(parsed["deps"], "false")
                    self.assertEqual(parsed["automation"], "true")
                    self.assertEqual(parsed["tier"], "automation")

                selected = run_tests.select_modules_for_paths([path])
                self.assertEqual(selected, ["test_agent_navigation_hygiene"])

                graph_proc = subprocess.run(
                    [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                    input=f"{path}\n",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(
                    parse_kv(graph_proc.stdout),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )

    def test_linux_build_live_prototype_cli_audit_uses_debug_ord(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        linux_build_body = self._extract_check_workflow_job_body(workflow_text, "linux_build")
        smoke_step = "- name: Run agent workflows doc smoke test"
        audit_step = "- name: Run live prototype CLI audit with debug ord"
        audit_cmd = "python3 docs/prototypes/prototype_audit.py --exec-ord-bin target/debug/ord"
        self.assertIn(smoke_step, linux_build_body)
        self.assertIn(audit_step, linux_build_body)
        self.assertIn(audit_cmd, linux_build_body)
        self.assertLess(linux_build_body.index(smoke_step), linux_build_body.index(audit_step))
        self.assertNotIn("cargo build --locked --release", linux_build_body)
        self.assertNotIn("target/release/ord", linux_build_body)

    def _expand_check_workflow_job_names(self, workflow_text: str) -> list[str]:
        jobs_section = workflow_text.split("\njobs:\n", 1)[1]
        full_outputs = expected_check_outputs(True, True)
        dynamic_matrix_values = {
            "linux_secondary_lanes": json.loads(full_outputs["linux_secondary_lanes"]),
            "macos_secondary_lanes": json.loads(full_outputs["linux_secondary_lanes"]),
            "windows_secondary_lanes": json.loads(full_outputs["windows_secondary_lanes"]),
        }
        expanded: list[str] = []
        for match in re.finditer(
            r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            jobs_section,
            flags=re.MULTILINE | re.DOTALL,
        ):
            job_id, body = match.group(1), match.group(2)
            if job_id == "scope":
                continue
            name_match = re.search(r"^    name:\s*(.+)$", body, flags=re.MULTILINE)
            template = name_match.group(1).strip().strip("'\"") if name_match else job_id
            matrix_match = re.search(r"^      matrix:\n((?:        .*\n)+)", body, flags=re.MULTILINE)
            if not matrix_match:
                self.assertNotIn("${{", template, f"unexpanded expression in job {job_id}: {template}")
                expanded.append(template)
                continue
            axes: list[tuple[str, list[str]]] = []
            for line in matrix_match.group(1).splitlines():
                axis_match = re.match(r"^        ([A-Za-z0-9_-]+):\s*(.+)$", line)
                if not axis_match:
                    continue
                key, raw_val = axis_match.group(1), axis_match.group(2).strip()
                scope_out_match = re.search(r"needs\.scope\.outputs\.([A-Za-z0-9_]+)", raw_val)
                if scope_out_match:
                    out_name = scope_out_match.group(1)
                    self.assertIn(out_name, dynamic_matrix_values, f"unknown dynamic matrix output {out_name}")
                    axes.append((key, [str(v) for v in dynamic_matrix_values[out_name]]))
                elif raw_val.startswith("[") and raw_val.endswith("]"):
                    axes.append((key, [str(v) for v in json.loads(raw_val)]))
                else:
                    self.fail(f"unsupported matrix definition for {job_id}.{key}: {raw_val}")
            for combo in itertools.product(*(vals for _, vals in axes)):
                job_name = template
                for (key, _), val in zip(axes, combo):
                    job_name = job_name.replace(f"${{{{ matrix.{key} }}}}", val)
                self.assertNotIn("${{", job_name, f"unexpanded expression in job {job_id}: {job_name}")
                expanded.append(job_name)
        return expanded

    def _find_unmapped_check_workflow_jobs(self, workflow_text: str) -> tuple[list[str], list[str]]:
        expanded = self._expand_check_workflow_job_names(workflow_text)
        script_text = SCRIPT.read_text(encoding="utf-8")
        fn_match = re.search(
            r"^(reset_forced_scope_flags\(\)\s*\{.*?^map_failed_job_to_flags\(\)\s*\{.*?^\})",
            script_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(fn_match, "could not extract map_failed_job_to_flags from scripts/ci-scope.sh")
        assert fn_match is not None
        probe = (
            fn_match.group(1)
            + "\nmode=check\n"
            + 'while IFS= read -r job_name; do\n'
            + '  [[ -z "$job_name" ]] && continue\n'
            + '  reset_forced_scope_flags\n'
            + '  if ! map_failed_job_to_flags "$job_name"; then printf "%s\\n" "$job_name"; fi\n'
            + "done\n"
        )
        res = subprocess.run(
            [BASH, "-euo", "pipefail", "-c", probe],
            input="\n".join(expanded) + "\n",
            capture_output=True,
            text=True,
            check=True,
        )
        unmapped = [line for line in res.stdout.splitlines() if line]
        return expanded, unmapped

    def test_check_workflow_jobs_map_in_ci_scope(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        expanded, unmapped = self._find_unmapped_check_workflow_jobs(workflow_text)
        self.assertGreaterEqual(len(expanded), 51)
        for required_job in (
            "check (macos build)",
            "check (macos clippy)",
            "check (macos shard 1)",
            "check (macos FaultInjection)",
            "check (macos NoDefaultBackend)",
            "check (macos apple silicon)",
            "check (windows NoDefaultTests)",
        ):
            self.assertIn(required_job, expanded)
        self.assertEqual(unmapped, [], f"unmapped check.yml jobs in map_failed_job_to_flags: {unmapped}")

        synthetic_workflow = (
            workflow_text
            + "\n  synthetic_unmapped:\n"
            + "    name: check (synthetic unmapped lane)\n"
            + "    runs-on: ubuntu-latest\n"
        )
        _, synthetic_unmapped = self._find_unmapped_check_workflow_jobs(synthetic_workflow)
        self.assertEqual(synthetic_unmapped, ["check (synthetic unmapped lane)"])
