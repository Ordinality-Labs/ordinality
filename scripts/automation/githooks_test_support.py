"""Shared filesystem, git, and hook-template helpers for test_githooks_*.py."""

from __future__ import annotations

import atexit
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_posix_shim import (
        NOOP_STUB_MARKER, NOOP_UNITTEST_FAIL_STUB, NOOP_UNITTEST_FAIL_STUB_MARKER, NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER, WARM_CLIENT_HELPER_NAME,
        posix_arg_log_stub, posix_exit_stub, posix_key_log_stub, posix_unittest_key_log_stub,
        python3_noop_shim_script, warm_python_client_script,
    )
    from scripts.automation.githooks_template_cache import load_shared_githooks_template_from_env
    from scripts.automation.githooks_warm_python import get_warm_python_dispatcher
    from scripts.automation.harness_helpers import (
        commit_files, fast_import_branches, fast_import_head, git, read_ref_sha, with_hook_git_env,
        write_executable as _write_executable, write_text,
    )
except ModuleNotFoundError:
    from githooks_posix_shim import (
        NOOP_STUB_MARKER, NOOP_UNITTEST_FAIL_STUB, NOOP_UNITTEST_FAIL_STUB_MARKER, NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER, WARM_CLIENT_HELPER_NAME,
        posix_arg_log_stub, posix_exit_stub, posix_key_log_stub, posix_unittest_key_log_stub,
        python3_noop_shim_script, warm_python_client_script,
    )
    from githooks_template_cache import load_shared_githooks_template_from_env
    from githooks_warm_python import get_warm_python_dispatcher
    from harness_helpers import (
        commit_files, fast_import_branches, fast_import_head, git, read_ref_sha, with_hook_git_env,
        write_executable as _write_executable, write_text,
    )

ROOT = Path(__file__).resolve().parents[2]
ZERO_OID = "0" * 40
PINNED_SHA = "a" * 40
NOREPLY_EMAIL = "12345+hook-test@users.noreply.github.com"
BAD_EMAIL = "hook-test@example.invalid"
BAD_LINUX_HOME = "/" + "home" + "/" + "jdoe/work"
LEGACY_WORD = "s" + "or"
LEGACY_DOT = "." + LEGACY_WORD
LEGACY_BRAND = "successor-" + "ordinal"
REAL_AUTOMATION_SAMPLE_TEST = (
    "import unittest\n\n\n"
    "class SampleTest(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertTrue(True)\n"
)
REAL_M8_LAB_SAMPLE_TEST = (
    "import unittest\n\n\n"
    "class SampleM8LabTest(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertEqual(1 + 1, 2)\n"
)

_TEMPLATE_CACHE: tuple[tempfile.TemporaryDirectory[str], Path, str, Path, str] | None = None
_TEMPLATE_CACHE_PID: int | None = None
_CLEANUP_REGISTERED_PID: int | None = None
_CI_SCOPE_HELPER: tuple[subprocess.Popen[bytes], str, str, int] | None = None
_CI_SCOPE_HELPER_CLEANUP_PID: int | None = None
_GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"


def cleanup_ci_scope_helper() -> None:
    global _CI_SCOPE_HELPER
    state = _CI_SCOPE_HELPER
    if state is None or state[3] != os.getpid():
        return
    _CI_SCOPE_HELPER = None
    proc = state[0]
    for stream in (proc.stdin,):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def get_ci_scope_helper() -> tuple[str, str]:
    """Return process-scoped ``(addr, token)`` for ``scripts/ci-scope-graph.py --serve-tcp``."""
    global _CI_SCOPE_HELPER, _CI_SCOPE_HELPER_CLEANUP_PID
    pid = os.getpid()
    if _CI_SCOPE_HELPER is not None and _CI_SCOPE_HELPER[3] == pid and _CI_SCOPE_HELPER[0].poll() is None:
        return _CI_SCOPE_HELPER[1], _CI_SCOPE_HELPER[2]

    token = secrets.token_hex(16)
    proc = subprocess.Popen(
        [sys.executable, str(_GRAPH_HELPER), "--serve-tcp", "127.0.0.1:0", "--auth-token", token],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
    if not ready_line.startswith("READY "):
        err_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        proc.kill()
        proc.wait()
        raise RuntimeError(f"ci-scope helper worker failed to start: {ready_line!r} {err_txt}")
    addr = ready_line.split(" ", 1)[1].strip()
    _CI_SCOPE_HELPER = (proc, addr, token, pid)
    if _CI_SCOPE_HELPER_CLEANUP_PID != pid:
        atexit.register(cleanup_ci_scope_helper)
        _CI_SCOPE_HELPER_CLEANUP_PID = pid
    return addr, token


def cleanup_template_cache() -> None:
    global _TEMPLATE_CACHE, _TEMPLATE_CACHE_PID
    cache = _TEMPLATE_CACHE
    if cache is None or _TEMPLATE_CACHE_PID != os.getpid():
        return
    _TEMPLATE_CACHE = None
    _TEMPLATE_CACHE_PID = None
    try:
        cache[0].cleanup()
    except FileNotFoundError:
        pass
    except OSError:
        shutil.rmtree(cache[0].name, ignore_errors=True)


def build_template_fixture_in_dir(
    template_root: Path, noreply_email: str, pinned_sha: str
) -> tuple[Path, str, Path, str]:
    rename_repo = template_root / "rename_repo"
    rename_repo.mkdir()
    git(rename_repo, "init")
    (rename_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    with (rename_repo / ".git" / "config").open("a", encoding="utf-8") as cfg:
        cfg.write(f"\n[user]\n\tname = Hook Test\n\temail = {noreply_email}\n[commit]\n\tgpgsign = false\n[diff]\n\trenames = true\n")
    (rename_repo / "deny.toml").write_text("[graph]\nall-features = true\n", encoding="utf-8", newline="\n")
    git(rename_repo, "add", "deny.toml")
    git(rename_repo, "commit", "-m", "initial policy")
    rename_old_sha = git(rename_repo, "rev-parse", "HEAD")
    (rename_repo / "docs").mkdir()
    git(rename_repo, "mv", "deny.toml", "docs/deny.md")

    hook_repo = template_root / "hook_repo"
    hook_repo.mkdir()
    git(hook_repo, "init")
    (hook_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    with (hook_repo / ".git" / "config").open("a", encoding="utf-8") as cfg:
        cfg.write(f"\n[user]\n\tname = Hook Test\n\temail = {noreply_email}\n[commit]\n\tgpgsign = false\n")
    copy_hook_support_into(hook_repo)
    write_text(
        hook_repo / ".github" / "workflows" / "sample.yml",
        f"name: sample\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{pinned_sha}\n",
    )
    write_executable(
        hook_repo / "scripts" / "check.sh",
        "#!/usr/bin/env bash\n"
        "if [ -n \"${GIT_DIR:-}\" ] || [ -n \"${GIT_WORK_TREE:-}\" ] || [ -n \"${GIT_INDEX_FILE:-}\" ]; then\n"
        "  printf 'git environment leaked\\n' >&2\n  exit 99\nfi\n"
        "printf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
    )
    git(hook_repo, "add", ".")
    git(hook_repo, "commit", "-m", "initial")
    hook_head_sha = git(hook_repo, "rev-parse", "HEAD")
    if os.name != "nt":
        write_python3_noop_shim(template_root / "py_shim")
    return rename_repo, rename_old_sha, hook_repo, hook_head_sha


def get_template_fixture(
    noreply_email: str,
    pinned_sha: str,
) -> tuple[tempfile.TemporaryDirectory[str], Path, str, Path, str]:
    global _TEMPLATE_CACHE, _TEMPLATE_CACHE_PID, _CLEANUP_REGISTERED_PID
    pid = os.getpid()
    if (
        _TEMPLATE_CACHE is not None
        and _TEMPLATE_CACHE_PID == pid
        and _TEMPLATE_CACHE[1].exists()
        and _TEMPLATE_CACHE[3].exists()
    ):
        return _TEMPLATE_CACHE

    template_tmp = tempfile.TemporaryDirectory()
    rename_repo, rename_old_sha, hook_repo, hook_head_sha = build_template_fixture_in_dir(
        Path(template_tmp.name), noreply_email, pinned_sha
    )
    _TEMPLATE_CACHE = (template_tmp, rename_repo, rename_old_sha, hook_repo, hook_head_sha)
    _TEMPLATE_CACHE_PID = pid
    if _CLEANUP_REGISTERED_PID != pid:
        atexit.register(cleanup_template_cache)
        _CLEANUP_REGISTERED_PID = pid
    return _TEMPLATE_CACHE


def write_executable(path: Path, content: str) -> None:
    _write_executable(path, content, win_cmd_shim=True)


def write_python3_noop_shim(shim_dir: Path) -> None:
    shim_dir.mkdir(exist_ok=True)
    warm_client = shim_dir / WARM_CLIENT_HELPER_NAME if shutil.which("bash") else None
    if warm_client is not None:
        write_executable(warm_client, warm_python_client_script())
    write_executable(shim_dir / "python3", python3_noop_shim_script(warm_client_path=warm_client))


def link_tool(found: str, target: Path) -> None:
    if target.exists():
        return
    if os.name == "nt":
        write_executable(target, f'#!/bin/sh\nexec "{shell_path(found)}" "$@"\n')
    else:
        os.symlink(found, target)


def shell_path(path: Path | str) -> str:
    return str(path).replace("\\", "/")


def copy_hook_support_into(
    repo: Path,
    *,
    real_privacy_guard: bool = False,
    real_naming_guard: bool = False,
    real_action_pins: bool = False,
    real_automation_runner: bool = False,
    real_m8_lab: bool = False,
    real_staged_rustfmt: bool = False,
    real_sidecar_deny: bool = False,
) -> None:
    for relative in (
        ".githooks/pre-commit",
        ".githooks/pre-push",
        "scripts/ci-scope.sh", "scripts/ci_scope_lock_diff.py",
        "scripts/ci_scope_workflow_diff.py", "scripts/ci_scope_workflow_subjob.py",
        "scripts/cargo-env.sh",
    ):
        source = ROOT / relative
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    if real_privacy_guard or real_naming_guard:
        guard_git_target = repo / "scripts" / "guard_git.py"
        guard_git_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "scripts" / "guard_git.py", guard_git_target)

    for relative, use_real in (
        ("scripts/privacy-guard.py", real_privacy_guard),
        ("scripts/naming-guard.py", real_naming_guard),
        ("scripts/check-action-pins.py", real_action_pins),
        ("scripts/automation/run_tests.py", real_automation_runner),
        ("scripts/staged_rustfmt.py", real_staged_rustfmt),
        ("scripts/check-sidecar-deny.py", real_sidecar_deny),
        ("scripts/check-cli-docs-coverage.py", False),
        ("scripts/check-python-imports.py", False),
        ("docs/prototypes/prototype_audit.py", False),
    ):
        target = repo / relative
        if use_real:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
            impl_name = Path(relative).stem.replace("-", "_") + ".py"
            impl_source = (ROOT / relative).with_name(impl_name)
            if impl_source != (ROOT / relative) and impl_source.is_file():
                shutil.copy2(impl_source, target.with_name(impl_name))
        else:
            write_text(target, f"{NOOP_STUB_MARKER}\n")

    if real_automation_runner:
        for name in ("path_maps.py", "run_tests_batching.py"):
            relative = Path("scripts/automation") / name
            shutil.copy2(ROOT / relative, repo / relative)

    write_text(
        repo / "scripts" / "test_doc_honesty.py",
        NOOP_UNITTEST_STUB,
    )
    write_text(
        repo / "scripts" / "automation" / "test_sample.py",
        REAL_AUTOMATION_SAMPLE_TEST if real_automation_runner else NOOP_UNITTEST_STUB,
    )

    write_text(repo / "scripts" / "m8_lab" / ".gitkeep", "")
    write_text(
        repo / "scripts" / "m8_lab" / "test_sample.py",
        REAL_M8_LAB_SAMPLE_TEST if real_m8_lab else NOOP_UNITTEST_STUB,
    )


_RUSTUP_TOOLCHAIN_CACHE: dict[tuple[str, str, str], str | None] = {}


def resolve_preinstalled_rustup_toolchain() -> str | None:
    """Return an already-installed rustup toolchain name without triggering downloads."""
    toolchain_env = os.environ.get("RUSTUP_TOOLCHAIN", "")
    if toolchain_env:
        return None
    rustup = shutil.which("rustup")
    if not rustup:
        return None
    cache_key = (os.environ.get("RUSTUP_HOME", ""), toolchain_env, rustup)
    if cache_key in _RUSTUP_TOOLCHAIN_CACHE:
        return _RUSTUP_TOOLCHAIN_CACHE[cache_key]
    proc = subprocess.run(
        [rustup, "toolchain", "list"],
        cwd=tempfile.gettempdir(),
        capture_output=True,
        text=True,
        check=False,
    )
    result: str | None = None
    if proc.returncode == 0:
        installed, default_tc = [], None
        for raw in proc.stdout.splitlines():
            line = raw.strip()
            if not line or line.startswith("no installed toolchains"):
                continue
            name = line.split()[0]
            installed.append(name)
            if "(default)" in line or ", default)" in line:
                default_tc = name
        if installed:
            result = default_tc or installed[0]
    _RUSTUP_TOOLCHAIN_CACHE[cache_key] = result
    return result


def cargo_stub_script(
    *,
    log_env: str = "HOOK_TEST_CARGO_LOG",
    check_git_env: bool = False,
    real_cargo_metadata: str | None = None,
    cached_cargo_metadata_path: Path | str | None = None,
    nextest_ok: bool = False,
) -> str:
    use_real_metadata = bool(real_cargo_metadata) and not cached_cargo_metadata_path
    lines = ["#!/usr/bin/env bash" if use_real_metadata else "#!/bin/sh"]
    if check_git_env:
        lines.extend(
            [
                'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then',
                "  printf 'git environment leaked into cargo\\n' >&2",
                "  exit 98",
                "fi",
            ]
        )
    if cached_cargo_metadata_path:
        lines.extend(
            [
                'if [ "${1:-}" = "metadata" ]; then',
                f'  cat "{shell_path(cached_cargo_metadata_path)}"',
                "  exit 0",
                "fi",
            ]
        )
    elif real_cargo_metadata:
        preinstalled_tc = resolve_preinstalled_rustup_toolchain()
        metadata_exec = (
            f'  RUSTUP_TOOLCHAIN="{preinstalled_tc}" exec "{shell_path(real_cargo_metadata)}" "$@"'
            if preinstalled_tc
            else f'  exec "{shell_path(real_cargo_metadata)}" "$@"'
        )
        lines.extend(
            [
                'if [ "${1:-}" = "metadata" ]; then',
                metadata_exec,
                "fi",
            ]
        )
    lines.extend(
        [
            f'printf \'%s\\n\' "$*" >> "${log_env}"',
            'if [ "${1:-}" = "build" ]; then',
            '  case " $* " in',
            "    *' pqvcs-build-firewall '*)",
            '      _tdir="${CARGO_TARGET_DIR:-target}/debug"',
            '      mkdir -p "$_tdir"',
            f'      printf \'#!/bin/sh\\nprintf "firewall %%s\\\\n" "$*" >> "${log_env}"\\nexit 0\\n\' > "$_tdir/pqvcs-build-firewall"',
            '      chmod 755 "$_tdir/pqvcs-build-firewall"',
            '      cp "$_tdir/pqvcs-build-firewall" "$_tdir/pqvcs-build-firewall.exe" 2>/dev/null || true',
            "      ;;",
            "  esac",
            "fi",
        ]
    )
    if nextest_ok:
        lines.extend(['if [ "${1:-}" = "nextest" ]; then', "  printf '1 passed\\n'", "fi"])
    lines.append("exit 0")
    return "\n".join(lines) + "\n"


def assert_shared_deps_metadata(test_case, log_text: str, expected_prefix: str) -> None:
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    metadata_lines = [line for line in lines if line.startswith("metadata ")]
    test_case.assertEqual(len(metadata_lines), 1, f"expected 1 cargo metadata call, got: {lines}")
    test_case.assertIn("--locked --format-version 1 --all-features", metadata_lines[0])

    fw_run_lines = [line for line in lines if "run -q --locked -p pqvcs-build-firewall" in line]
    fw_bin_lines = [line for line in lines if line.startswith("firewall ")]
    if fw_bin_lines:
        fw_build_lines = [
            line for line in lines
            if line.startswith("build ") and "pqvcs-build-firewall" in line
        ]
        test_case.assertEqual(len(fw_build_lines), 1, f"expected 1 firewall build call, got: {lines}")
        test_case.assertEqual(len(fw_bin_lines), 1, f"expected 1 direct firewall call, got: {lines}")
        fw_tokens = fw_bin_lines[0].split()
    else:
        test_case.assertEqual(len(fw_run_lines), 1, f"expected 1 firewall call, got: {lines}")
        fw_tokens = fw_run_lines[0].split()
    test_case.assertIn("--metadata-path", fw_tokens, fw_tokens)
    fw_meta = fw_tokens[fw_tokens.index("--metadata-path") + 1]

    deny_lines = [line for line in lines if line.startswith("deny ")]
    test_case.assertEqual(len(deny_lines), 1, f"expected 1 cargo deny call, got: {lines}")
    test_case.assertIn("--locked --all-features check", deny_lines[0])
    deny_tokens = deny_lines[0].split()
    test_case.assertIn("--metadata-path", deny_tokens, deny_lines[0])
    deny_meta = deny_tokens[deny_tokens.index("--metadata-path") + 1]

    test_case.assertEqual(fw_meta, deny_meta, f"firewall and deny must share metadata path: {lines}")
    test_case.assertIn(expected_prefix, Path(fw_meta).name)
    test_case.assertFalse(Path(fw_meta).exists(), f"temporary metadata file was not cleaned up: {fw_meta}")


def get_default_template_fixture():
    return get_template_fixture(NOREPLY_EMAIL, PINNED_SHA)


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook regression tests need git, sh, and bash",
)
class GitHooksTestBase(unittest.TestCase):
    _copy_hook_support_into = staticmethod(copy_hook_support_into)

    @classmethod
    def setUpClass(cls):
        shared = load_shared_githooks_template_from_env()
        (
            cls._template_tmp,
            cls._template_rename_repo,
            cls._template_rename_old_sha,
            cls._template_hook_repo,
            cls._template_hook_head_sha,
        ) = shared if shared is not None else get_default_template_fixture()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.repo = self.tmp_root / "repo"
        self.repo.mkdir()
        self.sh = shutil.which("sh")

    def init_rename_repo(self):
        shutil.copytree(self._template_rename_repo, self.repo, dirs_exist_ok=True)
        return self._template_rename_old_sha

    def copy_hook_support(
        self,
        *,
        real_privacy_guard=False,
        real_naming_guard=False,
        real_action_pins=False,
        real_automation_runner=False,
        real_m8_lab=False,
        real_staged_rustfmt=False,
        real_sidecar_deny=False,
    ):
        self._copy_hook_support_into(
            self.repo,
            real_privacy_guard=real_privacy_guard,
            real_naming_guard=real_naming_guard,
            real_action_pins=real_action_pins,
            real_automation_runner=real_automation_runner,
            real_m8_lab=real_m8_lab,
            real_staged_rustfmt=real_staged_rustfmt,
            real_sidecar_deny=real_sidecar_deny,
        )

    def make_cargo_stubs(self, include_rustfmt=True):
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        write_executable(bin_dir / "cargo", cargo_stub_script())
        write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
        if include_rustfmt:
            write_executable(
                bin_dir / "rustfmt",
                "#!/bin/sh\n"
                "if [ -n \"${HOOK_TEST_RUSTFMT_LOG:-}\" ]; then\n"
                "  printf '%s\\n' \"$*\" >> \"$HOOK_TEST_RUSTFMT_LOG\"\n"
                "fi\n"
                "if [ -n \"${HOOK_TEST_RUSTFMT_FILES_LOG:-}\" ]; then\n"
                "  while [ \"$#\" -gt 0 ]; do\n"
                "    case \"$1\" in\n"
                "      --edition|--config|--config-path)\n"
                "        shift\n"
                "        [ \"$#\" -gt 0 ] && shift\n"
                "        ;;\n"
                "      --check)\n"
                "        shift\n"
                "        ;;\n"
                "      -*)\n"
                "        shift\n"
                "        ;;\n"
                "      *)\n"
                "        cat \"$1\" >> \"$HOOK_TEST_RUSTFMT_FILES_LOG\"\n"
                "        printf '\\n---END---\\n' >> \"$HOOK_TEST_RUSTFMT_FILES_LOG\"\n"
                "        shift\n"
                "        ;;\n"
                "    esac\n"
                "  done\n"
                "fi\n"
                "exit 0\n",
            )
        return bin_dir

    def _ensure_python3_noop_shim_dir(self) -> Path | None:
        if os.name == "nt":
            return None
        template_tmp = getattr(self, "_template_tmp", None)
        if template_tmp is not None:
            cached_dir = Path(template_tmp.name) / "py_shim"
            if (cached_dir / "python3").is_file():
                return cached_dir
        shim_dir = self.tmp_root / "py_shim"
        if not (shim_dir / "python3").is_file():
            write_python3_noop_shim(shim_dir)
        return shim_dir

    def hook_env(self, bin_dir, **values):
        env = os.environ.copy()
        # The hooks treat OS=Windows_NT as a Windows host before they look at uname,
        # which would defeat the tests' stubbed uname on a Windows runner.
        env.pop("OS", None)
        uname_value = self.tmp_root / "uname_value"
        if os.name == "nt" and uname_value.exists():
            # Git sh puts /usr/bin ahead of PATH, so a stub uname is never found there;
            # an exported shell function takes priority over any executable.
            env["BASH_FUNC_uname%%"] = f'() {{ cat "{shell_path(uname_value)}"; }}'
        path_parts = [str(bin_dir)]
        shim_dir = self._ensure_python3_noop_shim_dir()
        if shim_dir is not None:
            path_parts.append(str(shim_dir))
        existing_path = env.get("PATH", "")
        if existing_path:
            path_parts.append(existing_path)
        env["PATH"] = os.pathsep.join(path_parts)
        if "CI_SCOPE_HELPER_ADDR" not in values and not env.get("CI_SCOPE_HELPER_ADDR"):
            helper_addr, helper_token = get_ci_scope_helper()
            env["CI_SCOPE_HELPER_ADDR"] = helper_addr
            env["CI_SCOPE_HELPER_TOKEN"] = helper_token
        if os.name != "nt" and "ORD_WARM_PYTHON_ADDR" not in values:
            warm_info = get_warm_python_dispatcher()
            if warm_info is not None:
                env["ORD_WARM_PYTHON_ADDR"], env["ORD_WARM_PYTHON_TOKEN"], env["ORD_WARM_PYTHON_TMPDIR"] = warm_info
        for key, value in values.items():
            env[key] = shell_path(value)
        return env

    def run_hook(self, hook, env, input_text="", *hook_args):
        return subprocess.run(
            [self.sh, hook, *hook_args],
            cwd=self.repo,
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
        )

    def assert_rename_probe(self, *args):
        renamed = git(self.repo, "diff", *args, "--name-only")
        self.assertEqual(renamed, "docs/deny.md")
        expanded = git(self.repo, "diff", *args, "--name-only", "--no-renames")
        self.assertEqual(set(expanded.splitlines()), {"deny.toml", "docs/deny.md"})

    def commit_staged_rename(self):
        old_sha = self.init_rename_repo()
        git(self.repo, "commit", "-m", "move policy into docs")
        new_sha = read_ref_sha(self.repo)
        self.copy_hook_support()
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\n"
            "if [ -n \"${GIT_DIR:-}\" ] || [ -n \"${GIT_WORK_TREE:-}\" ] || [ -n \"${GIT_INDEX_FILE:-}\" ]; then\n"
            "  printf 'git environment leaked\\n' >&2\n"
            "  exit 99\n"
            "fi\n"
            "printf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        return old_sha, new_sha

    def run_pre_push_policy_only(self, input_line):
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )
        result = self.run_hook(".githooks/pre-push", env, input_line, "origin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("skipping full check suite", result.stdout)
        self.assertFalse(check_log.exists())
        log_text = cargo_log.read_text(encoding="utf-8")
        assert_shared_deps_metadata(self, log_text, "ord-pre-push-metadata-")

    def init_hook_repo(
        self,
        cargo_env_fails=False,
        *,
        real_privacy_guard=False,
        real_naming_guard=False,
        real_action_pins=False,
        real_automation_runner=False,
        real_m8_lab=False,
        real_staged_rustfmt=False,
    ):
        shutil.copytree(self._template_hook_repo, self.repo, dirs_exist_ok=True)
        if real_privacy_guard or real_naming_guard:
            shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        for rels, use_real in (
            (("scripts/privacy-guard.py", "scripts/privacy_guard.py"), real_privacy_guard),
            (("scripts/naming-guard.py", "scripts/naming_guard.py"), real_naming_guard),
            (("scripts/check-action-pins.py", "scripts/check_action_pins.py"), real_action_pins),
            (("scripts/automation/run_tests.py", "scripts/automation/path_maps.py", "scripts/automation/run_tests_batching.py"), real_automation_runner),
            (("scripts/staged_rustfmt.py",), real_staged_rustfmt),
        ):
            for relative in rels if use_real else ():
                shutil.copy2(ROOT / relative, self.repo / relative)
        if real_automation_runner:
            write_text(
                self.repo / "scripts" / "automation" / "test_sample.py",
                REAL_AUTOMATION_SAMPLE_TEST,
            )
        if real_m8_lab:
            write_text(
                self.repo / "scripts" / "m8_lab" / "test_sample.py",
                REAL_M8_LAB_SAMPLE_TEST,
            )
        if cargo_env_fails:
            write_executable(
                self.repo / "scripts" / "cargo-env.sh",
                "#!/bin/sh\necho 'cargo-env should not be sourced' >&2\nexit 99\n",
            )
        return self._template_hook_head_sha

    def make_minimal_path_without_python3(self, include_python=False):
        bin_dir = self.tmp_root / ("minbin_py" if include_python else "minbin_nopy")
        bin_dir.mkdir(exist_ok=True)
        for tool in ("git", "bash", "sh", "tr", "cat", "uname"):
            found = shutil.which(tool)
            self.assertIsNotNone(found, f"missing required tool {tool}")
            link_tool(found, bin_dir / tool)
        if include_python:
            write_executable(
                bin_dir / "python",
                f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n',
            )
        return bin_dir

    def install_real_privacy_guard(self):
        shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        shutil.copy2(ROOT / "scripts" / "privacy-guard.py", self.repo / "scripts" / "privacy-guard.py")
        shutil.copy2(ROOT / "scripts" / "privacy_guard.py", self.repo / "scripts" / "privacy_guard.py")


STANDALONE_PACKAGE_ADD_PATHS = (
    "sidecars/sentry-telemetry",
    "infra/pulumi/package.json",
    "infra/pulumi/index.ts",
    "infra/pulumi/policy/package.json",
    "infra/pulumi/policy/index.ts",
)


def setup_standalone_packages(repo: Path, *, include_workspace: bool = False, include_check_sh: bool = False) -> None:
    files: dict[str, str | tuple[str, str] | None] = {
        "sidecars/sentry-telemetry/Cargo.toml": '[package]\nname = "ord-sentry-sidecar"\nversion = "0.1.0"\nedition = "2024"\n\n[workspace]\n',
        "sidecars/sentry-telemetry/src/main.rs": "fn main() {}\n",
    }
    for rel_dir in ("infra/pulumi", "infra/pulumi/policy"):
        files[f"{rel_dir}/package.json"] = '{\n  "name": "test-pulumi",\n  "scripts": {"build": "tsc", "typecheck": "tsc --noEmit"}\n}\n'
        files[f"{rel_dir}/index.ts"] = "export const ok = true;\n"
        write_text(repo / rel_dir / "node_modules" / ".keep", "")
    if include_workspace:
        files["Cargo.toml"] = '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n'
        files["crates/pqvcs-cli/Cargo.toml"] = '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n'
        files["crates/pqvcs-cli/src/main.rs"] = "fn main() {}\n"
    if include_check_sh:
        files["scripts/check.sh"] = (
            "100755",
            '#!/usr/bin/env bash\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\n',
        )
    fast_import_head(repo, files, "add standalone packages", sync_index=True)


def write_npm_stub(bin_dir: Path) -> None:
    write_executable(
        bin_dir / "npm",
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into npm\\n' >&2\n"
        "  exit 97\n"
        "fi\n"
        'printf \'%s|%s\\n\' "$PWD" "$*" >> "$HOOK_TEST_NPM_LOG"\n'
        'if [ -n "${HOOK_TEST_FAIL_NPM_SCRIPT:-}" ] && [ "${1:-}" = "run" ] && [ "${2:-}" = "$HOOK_TEST_FAIL_NPM_SCRIPT" ]; then\n'
        '  printf \'simulated npm failure: %s\\n\' "$2" >&2\n'
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )


def write_sidecar_cargo_stub(bin_dir: Path) -> None:
    write_executable(
        bin_dir / "cargo",
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into cargo\\n' >&2\n"
        "  exit 98\n"
        "fi\n"
        'printf \'%s\\n\' "$*" >> "$HOOK_TEST_CARGO_LOG"\n'
        'if [ -n "${HOOK_TEST_FAIL_CARGO_SUBCMD:-}" ] && [ "${1:-}" = "$HOOK_TEST_FAIL_CARGO_SUBCMD" ]; then\n'
        '  printf \'simulated cargo failure: %s\\n\' "$1" >&2\n'
        "  exit 1\n"
        "fi\n"
        'if [ "${1:-}" = "build" ]; then\n'
        '  case " $* " in\n'
        "    *' pqvcs-build-firewall '*)\n"
        '      _tdir="${CARGO_TARGET_DIR:-target}/debug"\n'
        '      mkdir -p "$_tdir"\n'
        '      printf \'#!/bin/sh\\nprintf "firewall %%s\\\\n" "$*" >> "$HOOK_TEST_CARGO_LOG"\\nexit 0\\n\' > "$_tdir/pqvcs-build-firewall"\n'
        '      chmod 755 "$_tdir/pqvcs-build-firewall"\n'
        '      cp "$_tdir/pqvcs-build-firewall" "$_tdir/pqvcs-build-firewall.exe" 2>/dev/null || true\n'
        "      ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n",
    )


def make_standalone_minimal_path(tmp_root: Path, name: str, *, include_npm: bool = False, include_cargo: bool = False) -> Path:
    bin_dir = tmp_root / name
    bin_dir.mkdir(exist_ok=True)
    for tool in ("git", "bash", "sh", "tr", "cat", "uname", "sort", "rm", "mktemp"):
        found = shutil.which(tool)
        if found:
            link_tool(found, bin_dir / tool)
    if os.name != "nt":
        write_python3_noop_shim(bin_dir)
    else:
        write_executable(bin_dir / "python3", f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n')
    if include_npm:
        write_npm_stub(bin_dir)
    if include_cargo:
        write_sidecar_cargo_stub(bin_dir)
        write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
    return bin_dir