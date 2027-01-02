import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import ModuleType

from scripts import ci_scope_graph as _ci_scope_graph

try:
    from scripts.automation.harness_helpers import (
        extract_indented_block as _extract_indented_block,
        strip_yaml_scalar as _strip_yaml_scalar,
    )
except ModuleNotFoundError:
    from harness_helpers import (
        extract_indented_block as _extract_indented_block,
        strip_yaml_scalar as _strip_yaml_scalar,
    )

ROOT = Path(__file__).resolve().parents[2]
REPRO_WORKFLOW = ROOT / ".github" / "workflows" / "repro.yml"
CI_SCOPE_GRAPH = ROOT / "scripts" / "ci-scope-graph.py"

REPRO_ROOTS = ("pqvcs-cli", "pqvcs-sign")
REQUIRED_EXCLUSIONS = (
    "!crates/*/tests/**",
    "!crates/*/examples/**",
    "!crates/*/benches/**",
)


def _load_ci_scope_graph() -> ModuleType:
    return _ci_scope_graph


def extract_trigger_paths(workflow_text: str) -> dict[str, list[str]]:
    """Extract `paths:` lists under `on.push` and `on.pull_request`."""
    lines = workflow_text.splitlines()
    on_block: list[str] | None = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_block = _extract_indented_block(lines, idx, 0)
            break

    if on_block is None:
        return {}

    triggers: dict[str, list[str]] = {}
    for idx, line in enumerate(on_block):
        event_match = re.match(r"^  (?P<event>[A-Za-z0-9_]+):\s*(?:#.*)?$", line)
        if not event_match:
            continue
        event = event_match.group("event")
        event_block = _extract_indented_block(on_block, idx, 2)
        for sub_idx, sub_line in enumerate(event_block):
            inline_match = re.match(r"^\s+paths:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$", sub_line)
            if inline_match:
                triggers[event] = [
                    _strip_yaml_scalar(item)
                    for item in inline_match.group("items").split(",")
                    if item.strip()
                ]
                break
            block_match = re.match(r"^(?P<indent>\s+)paths:\s*(?:#.*)?$", sub_line)
            if block_match:
                paths_block = _extract_indented_block(
                    event_block, sub_idx, len(block_match.group("indent"))
                )
                triggers[event] = [
                    _strip_yaml_scalar(item_line.strip()[2:])
                    for item_line in paths_block
                    if item_line.strip().startswith("- ")
                ]
                break

    return triggers


def compute_repro_closure_paths(
    repo_root: Path,
    roots: tuple[str, ...] = REPRO_ROOTS,
) -> tuple[frozenset[str], set[str]]:
    """Return (closure_packages, required_crate_glob_paths) excluding dev-dependencies."""
    graph_mod = _load_ci_scope_graph()
    member_dir_to_pkg, closures = graph_mod.load_workspace_closures(
        repo_root,
        roots=roots,
        include_root_dev=False,
    )
    root_pkgs, non_root_deps = closures["custom"]
    closure_pkgs = root_pkgs | non_root_deps
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    required_paths = {f"{pkg_to_member_dir[pkg]}/**" for pkg in closure_pkgs}
    return closure_pkgs, required_paths


_ROOT_REPRO_CLOSURE_CACHE: tuple[frozenset[str], set[str]] | None = None


def _get_root_repro_closure_paths() -> tuple[frozenset[str], set[str]]:
    global _ROOT_REPRO_CLOSURE_CACHE
    if _ROOT_REPRO_CLOSURE_CACHE is None:
        _ROOT_REPRO_CLOSURE_CACHE = compute_repro_closure_paths(ROOT)
    return _ROOT_REPRO_CLOSURE_CACHE


def find_missing_repro_paths(
    workflow_text: str,
    repo_root: Path,
    roots: tuple[str, ...] = REPRO_ROOTS,
    *,
    required_paths: set[str] | frozenset[str] | None = None,
) -> dict[str, list[str]]:
    """Return missing `crates/<crate>/**` entries per trigger (`push`, `pull_request`)."""
    if required_paths is None:
        _, required_paths = compute_repro_closure_paths(repo_root, roots=roots)
    trigger_paths = extract_trigger_paths(workflow_text)
    missing: dict[str, list[str]] = {}
    for event in ("push", "pull_request"):
        configured = set(trigger_paths.get(event, ()))
        absent = sorted(required_paths - configured)
        if absent:
            missing[event] = absent
    return missing


def _write_manifest(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class ReproWorkflowPathsTest(unittest.TestCase):
    def test_repro_workflow_push_and_pull_request_paths_are_identical(self) -> None:
        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        triggers = extract_trigger_paths(text)

        self.assertIn("push", triggers, ".github/workflows/repro.yml must define on.push.paths")
        self.assertIn(
            "pull_request",
            triggers,
            ".github/workflows/repro.yml must define on.pull_request.paths",
        )
        self.assertEqual(
            triggers["push"],
            triggers["pull_request"],
            "on.push.paths and on.pull_request.paths in .github/workflows/repro.yml must stay identical",
        )
        for exclusion in REQUIRED_EXCLUSIONS:
            self.assertIn(
                exclusion,
                triggers["push"],
                f"Expected exclusion {exclusion!r} in .github/workflows/repro.yml",
            )

    def test_repro_workflow_covers_non_dev_closure_of_cli_and_sign(self) -> None:
        closure_pkgs, required_paths = _get_root_repro_closure_paths()
        self.assertNotIn(
            "pqvcs-dev-feature-unify",
            closure_pkgs,
            "dev-dependencies must be excluded from the repro workflow closure",
        )
        self.assertEqual(
            closure_pkgs,
            frozenset(
                {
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
                    "pqvcs-sign",
                    "pqvcs-sign-cli-schema",
                    "pqvcs-wire",
                    "pqvcs-wire-proofs",
                }
            ),
        )

        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        missing = find_missing_repro_paths(text, ROOT, required_paths=required_paths)
        self.assertEqual(
            missing,
            {},
            ".github/workflows/repro.yml is missing required workspace crate paths "
            f"for {REPRO_ROOTS}: {missing} (required: {sorted(required_paths)})",
        )

    def test_drift_check_fails_when_any_closure_crate_is_omitted(self) -> None:
        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        _, required_paths = _get_root_repro_closure_paths()

        for crate_path in sorted(required_paths):
            with self.subTest(omitted_path=crate_path):
                mutated_lines = [
                    line for line in text.splitlines() if f"'{crate_path}'" not in line
                ]
                mutated_text = "\n".join(mutated_lines) + "\n"
                missing = find_missing_repro_paths(
                    mutated_text, ROOT, required_paths=required_paths
                )
                self.assertEqual(
                    missing,
                    {
                        "push": [crate_path],
                        "pull_request": [crate_path],
                    },
                )

    def test_closure_excludes_dev_dependencies_and_tracks_transitive_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_manifest(
                repo / "Cargo.toml",
                """[workspace]
members = [
  "crates/pqvcs-cli",
  "crates/pqvcs-sign",
  "crates/pqvcs-mid",
  "crates/pqvcs-leaf",
  "crates/pqvcs-dev-only",
  "crates/pqvcs-unrelated",
]

[workspace.dependencies]
pqvcs-dev-only = { path = "crates/pqvcs-dev-only" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-cli" / "Cargo.toml",
                """[package]
name = "pqvcs-cli"
version = "0.1.0"

[dependencies]
pqvcs-mid = { path = "../pqvcs-mid" }

[dev-dependencies]
pqvcs-dev-only.workspace = true
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-sign" / "Cargo.toml",
                """[package]
name = "pqvcs-sign"
version = "0.1.0"

[dependencies]
pqvcs-leaf = { path = "../pqvcs-leaf" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-mid" / "Cargo.toml",
                """[package]
name = "pqvcs-mid"
version = "0.1.0"

[dependencies]
pqvcs-leaf = { path = "../pqvcs-leaf" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-leaf" / "Cargo.toml",
                """[package]
name = "pqvcs-leaf"
version = "0.1.0"
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-dev-only" / "Cargo.toml",
                """[package]
name = "pqvcs-dev-only"
version = "0.1.0"
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-unrelated" / "Cargo.toml",
                """[package]
name = "pqvcs-unrelated"
version = "0.1.0"
""",
            )

            closure_pkgs, required_paths = compute_repro_closure_paths(repo)
            self.assertEqual(
                closure_pkgs,
                frozenset({"pqvcs-cli", "pqvcs-sign", "pqvcs-mid", "pqvcs-leaf"}),
            )
            self.assertEqual(
                required_paths,
                {
                    "crates/pqvcs-cli/**",
                    "crates/pqvcs-sign/**",
                    "crates/pqvcs-mid/**",
                    "crates/pqvcs-leaf/**",
                },
            )

            workflow = """name: repro
on:
  push:
    branches: [main]
    paths:
      - 'crates/pqvcs-cli/**'
      - 'crates/pqvcs-sign/**'
      - 'crates/pqvcs-mid/**'
  pull_request:
    branches: [main]
    paths:
      - 'crates/pqvcs-cli/**'
      - 'crates/pqvcs-sign/**'
      - 'crates/pqvcs-mid/**'
"""
            self.assertEqual(
                find_missing_repro_paths(workflow, repo),
                {
                    "push": ["crates/pqvcs-leaf/**"],
                    "pull_request": ["crates/pqvcs-leaf/**"],
                },
            )

    def test_run_tests_maps_repro_workflow_and_manifests_to_this_module(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        for path in (
            ".github/workflows/repro.yml",
            "Cargo.toml",
            "scripts/ci-scope-graph.py",
            "scripts/repro-record.ps1",
            "scripts/repro-record.sh",
            "crates/pqvcs-cli/Cargo.toml",
            "crates/pqvcs-sign/Cargo.toml",
        ):
            with self.subTest(path=path):
                selected = run_tests.select_modules_for_paths([path], discovered)
                self.assertIn("test_repro_paths", selected)

    def test_repro_workflow_covers_all_six_native_targets(self) -> None:
        workflow_text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        trigger_paths = extract_trigger_paths(workflow_text)
        for event in ("push", "pull_request"):
            paths = trigger_paths[event]
            self.assertIn("scripts/repro-record.ps1", paths, event)
            self.assertIn("scripts/repro-record.sh", paths, event)
        expected_targets = (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        )
        for target in expected_targets:
            self.assertIn(target, workflow_text)
        for runner in ("ubuntu-latest", "ubuntu-24.04-arm", "macos-15", "windows-latest", "windows-11-arm"):
            self.assertIn(runner, workflow_text)
        self.assertNotIn("macos-15-intel", workflow_text)
        self.assertRegex(
            workflow_text,
            r"- target:\s+x86_64-apple-darwin\n\s+os:\s+macos-15\b",
        )
        for token in (
            "name: record-${{ matrix.target }}-${{ matrix.env }}",
            "scripts/repro-record.sh",
            "scripts/repro-record.ps1",
            "-Target $env:TARGET",
            "checksums-file: repro-sha256sums-${{ matrix.target }}.txt",
            "checksums-artifact: repro-verified-checksums-${{ matrix.target }}",
            "subject-checksums: repro-sha256sums-${{ matrix.target }}.txt",
        ):
            self.assertIn(token, workflow_text)

    def test_repro_record_scripts_support_all_target_families(self) -> None:
        sh_path = ROOT / "scripts" / "repro-record.sh"
        ps1_path = ROOT / "scripts" / "repro-record.ps1"
        self.assertTrue(sh_path.is_file())
        sh_text = sh_path.read_text(encoding="utf-8")
        for token in (
            "LC_ALL=C",
            "TZ=UTC",
            "SOURCE_DATE_EPOCH",
            "--remap-path-prefix=",
            "link-arg=-Wl,--build-id=none",
            "link-arg=-Wl,-z,pack-relative-relocs",
            "link-arg=-Wl,-no_uuid",
            "ZERO_AR_DATE=1",
            'meta_key="sysroot_version"',
            'meta_key="sdk_version"',
            "zero_ar_date=1",
        ):
            self.assertIn(token, sh_text)
        ps1_text = ps1_path.read_text(encoding="utf-8")
        for token in (
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "[string]$Target = ''",
            "target=$resolvedTarget",
            "/Brepro",
        ):
            self.assertIn(token, ps1_text)


def _write_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _init_minimal_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Repro Test",
            "GIT_AUTHOR_EMAIL": "repro-test@ordinality.dev",
            "GIT_COMMITTER_NAME": "Repro Test",
            "GIT_COMMITTER_EMAIL": "repro-test@ordinality.dev",
        }
    )
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=env, check=True)
    subprocess.run(["git", "add", "Cargo.lock"], cwd=repo_dir, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, env=env, check=True)


def _parse_record(path: Path) -> dict[str, str]:
    record: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        record[key] = value
    return record


class ReproRecordScriptsRegressionTest(unittest.TestCase):
    """Regression tests for POSIX pipefail SIGPIPE and Windows ARM64 clang-cl C flags."""

    def _make_stub_toolchain(
        self,
        bin_dir: Path,
        *,
        host_triple: str = "x86_64-unknown-linux-gnu",
        cc_script: str | None = None,
        ld_script: str | None = None,
        ldd_script: str | None = None,
        xcrun_script: str | None = None,
    ) -> None:
        bin_dir.mkdir(parents=True, exist_ok=True)
        # Emit >128 KiB of trailing lines so any early-exit pipe (head -n 1 / awk exit)
        # exceeds the 64 KiB pipe buffer and deterministically triggers SIGPIPE (141).
        big_padding = 'python3 -c \'print(("x" * 80 + "\\n") * 2048, end="")\''

        _write_exec(
            bin_dir / "rustc",
            textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                if [[ "${{1:-}}" == "-vV" ]]; then
                  printf 'rustc 1.100.1 (deadbeef 2026-11-25)\\n'
                  printf 'binary: rustc\\n'
                  printf 'host: {host_triple}\\n'
                  printf 'release: 1.100.1\\n'
                  {big_padding}
                else
                  printf 'rustc 1.100.1 (deadbeef 2026-11-25)\\n'
                  printf 'host: {host_triple}\\n'
                fi
                """
            ),
        )
        _write_exec(
            bin_dir / "rustup",
            "#!/usr/bin/env bash\nexit 0\n",
        )
        _write_exec(
            bin_dir / "cargo",
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                if [[ "${1:-}" == "-V" ]]; then
                  printf 'cargo 1.100.1\\n'
                  exit 0
                fi
                target=""
                profile="release-dist"
                while [[ $# -gt 0 ]]; do
                  case "$1" in
                    --target) target="$2"; shift 2 ;;
                    --profile) profile="$2"; shift 2 ;;
                    --release) profile="release"; shift ;;
                    *) shift ;;
                  esac
                done
                if [[ -n "$target" ]]; then
                  out_dir="${CARGO_TARGET_DIR}/${target}/${profile}"
                else
                  out_dir="${CARGO_TARGET_DIR}/${profile}"
                fi
                mkdir -p "$out_dir"
                printf 'ord-stub' > "${out_dir}/ord"
                printf 'sign-stub' > "${out_dir}/pqvcs-sign"
                """
            ),
        )
        _write_exec(
            bin_dir / "cc",
            cc_script
            or textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                printf 'collect2 version 13.3.0\\n'
                printf '/usr/bin/ld -plugin /tmp/ccRANDOM.res --version\\n'
                printf 'GNU ld (GNU Binutils for Ubuntu) 2.42\\n'
                {big_padding}
                """
            ),
        )
        _write_exec(
            bin_dir / "ld",
            ld_script
            or textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                printf 'GNU ld (GNU Binutils for Ubuntu) 2.42\\n'
                {big_padding}
                """
            ),
        )
        _write_exec(
            bin_dir / "ldd",
            ldd_script
            or textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                printf 'ldd (Ubuntu GLIBC 2.39-0ubuntu8.12) 2.39\\n'
                {big_padding}
                """
            ),
        )
        if xcrun_script is not None:
            _write_exec(bin_dir / "xcrun", xcrun_script)
        _write_exec(bin_dir / "readelf", "#!/usr/bin/env bash\nprintf 'stub-readelf\\n'\n")
        _write_exec(bin_dir / "otool", "#!/usr/bin/env bash\nprintf 'stub-otool\\n'\n")
        _write_exec(bin_dir / "size", "#!/usr/bin/env bash\nprintf 'stub-size\\n'\n")

    @unittest.skipIf(os.name == "nt", "POSIX repro-record.sh regression test")
    def test_repro_record_sh_linux_probes_without_sigpipe(self) -> None:
        script = ROOT / "scripts" / "repro-record.sh"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"
            bin_dir = tmp_path / "bin"
            cargo_home = tmp_path / "cargo-home"
            cargo_home.mkdir()
            _init_minimal_git_repo(repo_dir)
            self._make_stub_toolchain(bin_dir)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["CARGO_HOME"] = str(cargo_home)

            out_record = tmp_path / "record-a.txt"
            work_dir = tmp_path / "work-a"
            proc = subprocess.run(
                [
                    "bash",
                    str(script),
                    "--env-id",
                    "a-test",
                    "--work",
                    str(work_dir),
                    "--out",
                    str(out_record),
                ],
                cwd=repo_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"repro-record.sh failed (rc={proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )
            record = _parse_record(out_record)
            self.assertEqual(record["target"], "x86_64-unknown-linux-gnu")
            self.assertEqual(record["linker_version"], "GNU ld (GNU Binutils for Ubuntu) 2.42")
            self.assertEqual(record["sysroot_version"], "ldd (Ubuntu GLIBC 2.39-0ubuntu8.12) 2.39")
            self.assertIn("--remap-path-prefix=<work>=/src", record["rustflags"])
            self.assertIn("-ffile-prefix-map=<work>=/src", record["cflags"])
            self.assertIn("-fdebug-prefix-map=<cargo-home>=/cargo", record["cflags"])
            self.assertIn("artifact.ord", record)
            self.assertIn("artifact.pqvcs-sign", record)

    @unittest.skipIf(os.name == "nt", "POSIX repro-record.sh regression test")
    def test_repro_record_sh_linux_falls_back_to_ld_when_cc_exits_nonzero(self) -> None:
        script = ROOT / "scripts" / "repro-record.sh"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"
            bin_dir = tmp_path / "bin"
            cargo_home = tmp_path / "cargo-home"
            cargo_home.mkdir()
            _init_minimal_git_repo(repo_dir)
            self._make_stub_toolchain(
                bin_dir,
                cc_script="#!/usr/bin/env bash\necho 'cc: fatal error: no input files' >&2\nexit 1\n",
            )

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["CARGO_HOME"] = str(cargo_home)

            out_record = tmp_path / "record-fallback.txt"
            proc = subprocess.run(
                [
                    "bash",
                    str(script),
                    "--env-id",
                    "b-test",
                    "--target",
                    "aarch64-unknown-linux-gnu",
                    "--work",
                    str(tmp_path / "work-b"),
                    "--out",
                    str(out_record),
                ],
                cwd=repo_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"repro-record.sh failed (rc={proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )
            record = _parse_record(out_record)
            self.assertEqual(record["target"], "aarch64-unknown-linux-gnu")
            self.assertEqual(record["linker_version"], "GNU ld (GNU Binutils for Ubuntu) 2.42")

    @unittest.skipIf(os.name == "nt", "POSIX repro-record.sh regression test")
    def test_repro_record_sh_macos_probes_ld_stderr_nonzero_without_sigpipe(self) -> None:
        script = ROOT / "scripts" / "repro-record.sh"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"
            bin_dir = tmp_path / "bin"
            cargo_home = tmp_path / "cargo-home"
            cargo_home.mkdir()
            _init_minimal_git_repo(repo_dir)
            big_padding = 'python3 -c \'import sys; sys.stderr.write(("x" * 80 + "\\n") * 2048)\''
            self._make_stub_toolchain(
                bin_dir,
                host_triple="aarch64-apple-darwin",
                ld_script=textwrap.dedent(
                    f"""\
                    #!/usr/bin/env bash
                    printf '@(#)PROGRAM:ld PROJECT:ld-1115.7.3\\n' >&2
                    {big_padding}
                    exit 1
                    """
                ),
                xcrun_script=textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    if [[ "${1:-}" == "--show-sdk-version" ]]; then
                      printf '15.2\\n'
                    elif [[ "${1:-}" == "--show-sdk-build-version" ]]; then
                      printf '24C94\\n'
                    fi
                    """
                ),
            )

            rustup_log = tmp_path / "rustup.log"
            _write_exec(
                bin_dir / "rustup",
                f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> {rustup_log!s}\nexit 0\n",
            )

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["CARGO_HOME"] = str(cargo_home)

            for target in ("aarch64-apple-darwin", "x86_64-apple-darwin"):
                with self.subTest(target=target):
                    out_record = tmp_path / f"record-{target}.txt"
                    proc = subprocess.run(
                        [
                            "bash",
                            str(script),
                            "--env-id",
                            f"mac-test-{target}",
                            "--target",
                            target,
                            "--work",
                            str(tmp_path / f"work-{target}"),
                            "--out",
                            str(out_record),
                        ],
                        cwd=repo_dir,
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"repro-record.sh failed (rc={proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}",
                    )
                    record = _parse_record(out_record)
                    self.assertEqual(record["target"], target)
                    self.assertEqual(record["linker_version"], "@(#)PROGRAM:ld PROJECT:ld-1115.7.3")
                    self.assertEqual(record["sdk_version"], "15.2 (24C94)")
                    self.assertEqual(record["zero_ar_date"], "1")
            self.assertIn("target add x86_64-apple-darwin", rustup_log.read_text(encoding="utf-8"))

    def test_repro_record_ps1_selects_clang_cl_flags_for_windows_arm64(self) -> None:
        ps1_text = (ROOT / "scripts" / "repro-record.ps1").read_text(encoding="utf-8")

        resolved_idx = ps1_text.find("$resolvedTarget = ")
        arm64_branch_idx = ps1_text.find("if ($resolvedTarget -eq 'aarch64-pc-windows-msvc')")
        self.assertGreater(resolved_idx, -1, "repro-record.ps1 must compute $resolvedTarget")
        self.assertGreater(
            arm64_branch_idx,
            resolved_idx,
            "repro-record.ps1 must resolve $resolvedTarget before selecting $cFlags",
        )

        match = re.search(
            r"if \(\$resolvedTarget -eq 'aarch64-pc-windows-msvc'\)\s*\{(?P<arm64>.*?)\}\s*else\s*\{(?P<x64>.*?)\}",
            ps1_text,
            re.DOTALL,
        )
        self.assertIsNotNone(
            match,
            "repro-record.ps1 must branch on aarch64-pc-windows-msvc vs x86_64-pc-windows-msvc for $cFlags",
        )
        assert match is not None
        arm64_code = "\n".join(
            line for line in match.group("arm64").splitlines() if not line.lstrip().startswith("#")
        )
        x64_code = "\n".join(
            line for line in match.group("x64").splitlines() if not line.lstrip().startswith("#")
        )

        self.assertNotIn("/pathmap:", arm64_code)
        self.assertNotIn("/experimental:deterministic", arm64_code)
        for flag in (
            "-ffile-prefix-map=$Work=/src",
            "-ffile-prefix-map=$cargoHome=/cargo",
            "-fdebug-prefix-map=$Work=/src",
            "-fdebug-prefix-map=$cargoHome=/cargo",
        ):
            self.assertIn(flag, arm64_code)

        for flag in (
            "/experimental:deterministic",
            "/pathmap:$Work=/src",
            "/pathmap:$cargoHome=/cargo",
        ):
            self.assertIn(flag, x64_code)

        self.assertIn(
            "$cFlagsRecord = $cFlags.Replace($Work, '<work>').Replace($cargoHome, '<cargo-home>')",
            ps1_text,
        )
        self.assertIn('"cflags=$cFlagsRecord"', ps1_text)


if __name__ == "__main__":
    unittest.main()
