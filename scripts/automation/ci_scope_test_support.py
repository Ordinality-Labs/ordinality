import ast
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

try:
    from scripts.automation.ci_scope_conformance_test import (
        BASE_LINUX_GATE_ENV,
        CiScopeConformanceMixin,
        assert_docs_static_workflow_contract,
        docs_static_linux_gate_cases,
    )
    from scripts.automation.ci_scope_pulumi_test import LINUX_GATE_BASE_ENV, PulumiCiScopeMixin
    from scripts.automation.ci_scope_shared_fixtures import (
        BASH,
        CHECK_WORKFLOW,
        CI_SCOPE_FIXTURES_ENV_VAR,
        GRAPH_HELPER,
        ROOT,
        SCRIPT,
        SHARED_FIXTURES_MANIFEST_FILENAME,
        SHARED_FIXTURES_MANIFEST_VERSION,
        _CLASSIFY_BATCH_CHUNK_SIZE,
        _CLASSIFY_FILTER_KEYS,
        _CLASSIFY_WORKER_FIELDS,
        _CLASSIFY_WORKER_SCRIPT,
        _SHARED_FIXTURES,
        _SharedCiScopeFixtures,
        _WORKSPACE_PR_FIXTURES,
        _load_ci_scope_graph_module,
        git,
        load_shared_ci_scope_fixtures_manifest,
        precompute_shared_ci_scope_fixtures,
    )
    from scripts.automation.ci_scope_worker_plan_test import CiScopeWorkerPlanMixin
    from scripts.automation.ci_scope_workflow_fixtures import build_check_workflow_pr_shas
    from scripts.automation.harness_helpers import (
        extract_workflow_job_body,
        parse_kv,
        write_executable,
    )
except ModuleNotFoundError:
    from ci_scope_conformance_test import (
        BASE_LINUX_GATE_ENV,
        CiScopeConformanceMixin,
        assert_docs_static_workflow_contract,
        docs_static_linux_gate_cases,
    )
    from ci_scope_pulumi_test import LINUX_GATE_BASE_ENV, PulumiCiScopeMixin
    from ci_scope_shared_fixtures import (
        BASH,
        CHECK_WORKFLOW,
        CI_SCOPE_FIXTURES_ENV_VAR,
        GRAPH_HELPER,
        ROOT,
        SCRIPT,
        SHARED_FIXTURES_MANIFEST_FILENAME,
        SHARED_FIXTURES_MANIFEST_VERSION,
        _CLASSIFY_BATCH_CHUNK_SIZE,
        _CLASSIFY_FILTER_KEYS,
        _CLASSIFY_WORKER_FIELDS,
        _CLASSIFY_WORKER_SCRIPT,
        _SHARED_FIXTURES,
        _SharedCiScopeFixtures,
        _WORKSPACE_PR_FIXTURES,
        _load_ci_scope_graph_module,
        git,
        load_shared_ci_scope_fixtures_manifest,
        precompute_shared_ci_scope_fixtures,
    )
    from ci_scope_worker_plan_test import CiScopeWorkerPlanMixin
    from ci_scope_workflow_fixtures import build_check_workflow_pr_shas
    from harness_helpers import (
        extract_workflow_job_body,
        parse_kv,
        write_executable,
    )

CODEQL_WORKFLOW = ROOT / ".github" / "workflows" / "codeql.yml"
CODEQL_CONFIG = ROOT / ".github" / "codeql" / "codeql-config.yml"
ZERO_OID = "0" * 40


def _clone_template_repo(src: Path, dest: Path) -> None:
    """Create an isolated repo clone sharing immutable `.git/objects` via alternates."""
    src_str = str(src)
    src_git = src / ".git"
    src_objects = (src_git / "objects").resolve()
    src_alt_file = src_git / "objects" / "info" / "alternates"
    alternates_lines: list[str] = [src_objects.as_posix()]
    if src_alt_file.is_file():
        for line in src_alt_file.read_text(encoding="utf-8").splitlines():
            if line and line not in alternates_lines:
                alternates_lines.append(line)
    alternates_payload = "\n".join(alternates_lines) + "\n"

    def _copy_dir(src_dir: str, dst_dir: str, *, in_git_root: bool = False) -> None:
        os.mkdir(dst_dir)
        if in_git_root:
            obj_dir = os.path.join(dst_dir, "objects")
            obj_info = os.path.join(obj_dir, "info")
            os.mkdir(obj_dir)
            os.mkdir(obj_info)
            os.mkdir(os.path.join(obj_dir, "pack"))
            with open(os.path.join(obj_info, "alternates"), "w", encoding="utf-8") as fh:
                fh.write(alternates_payload)
        with os.scandir(src_dir) as entries:
            for entry in entries:
                name = entry.name
                if in_git_root and name in ("objects", "hooks"):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    _copy_dir(
                        entry.path,
                        os.path.join(dst_dir, name),
                        in_git_root=(not in_git_root and src_dir == src_str and name == ".git"),
                    )
                elif not name.endswith(".lock"):
                    with open(entry.path, "rb") as rf, open(os.path.join(dst_dir, name), "wb") as wf:
                        wf.write(rf.read())

    _copy_dir(src_str, str(dest))


def is_repo_root_subscript(node: ast.AST) -> bool:
    if not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == 2):
        return False
    parents = node.value
    if not (isinstance(parents, ast.Attribute) and parents.attr == "parents"):
        return False
    resolve_call = parents.value
    if not (isinstance(resolve_call, ast.Call) and not resolve_call.args and isinstance(resolve_call.func, ast.Attribute) and resolve_call.func.attr == "resolve"):
        return False
    path_call = resolve_call.func.value
    if not (isinstance(path_call, ast.Call) and len(path_call.args) == 1 and isinstance(path_call.args[0], ast.Name) and path_call.args[0].id == "__file__"):
        return False
    func = path_call.func
    return (isinstance(func, ast.Name) and func.id == "Path") or (isinstance(func, ast.Attribute) and func.attr == "Path")


def _resolve_sibling_automation_module(node: ast.ImportFrom, automation_dir: Path) -> Path | None:
    if node.level == 0 and node.module and node.module.startswith("scripts.automation."):
        submod = node.module[len("scripts.automation.") :]
    elif node.level == 1 and node.module:
        submod = node.module
    else:
        return None
    if not submod or "." in submod:
        return None
    target = (automation_dir / f"{submod}.py").resolve()
    if target.parent != automation_dir or not target.is_file():
        return None
    return target


def _eval_repo_path_div(
    node: ast.AST,
    root_names: set[str],
    path_bindings: dict[str, frozenset[str]],
    loop_vars: dict[str, list[str]],
) -> list[str] | None:
    if isinstance(node, ast.Name):
        if node.id in root_names:
            return [""]
        bound = path_bindings.get(node.id)
        if bound:
            return sorted(bound)
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _eval_repo_path_div(node.left, root_names, path_bindings, loop_vars)
        if left is None:
            return None
        if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            rights = [node.right.value]
        elif isinstance(node.right, ast.Name) and node.right.id in loop_vars:
            rights = loop_vars[node.right.id]
        else:
            return None
        return [f"{prefix}/{part}" if prefix else part for prefix in left for part in rights]
    return None


def _parse_module_ast(resolved: Path, ast_cache: dict[Path, ast.Module] | None) -> ast.Module:
    if ast_cache is not None:
        cached = ast_cache.get(resolved)
        if cached is not None:
            return cached
    tree = ast.parse(resolved.read_text(encoding="utf-8"), filename=str(resolved))
    if ast_cache is not None and resolved.name.startswith("test_"):
        ast_cache[resolved] = tree
    return tree


def _extract_module_path_bindings(
    py_file: Path,
    automation_dir: Path,
    visiting: frozenset[Path],
    bindings_cache: dict[Path, dict[str, frozenset[str]]],
    ast_cache: dict[Path, ast.Module] | None = None,
) -> tuple[dict[str, frozenset[str]], bool]:
    if py_file in visiting:
        return {}, True
    cached = bindings_cache.get(py_file)
    if cached is not None:
        return cached, False
    resolved = py_file.resolve()
    if resolved in visiting:
        return {}, True
    cached = bindings_cache.get(resolved)
    if cached is not None:
        return cached, False
    if not resolved.is_file():
        return {}, False

    next_visiting = visiting | {resolved}
    tree = _parse_module_ast(resolved, ast_cache)
    root_names: set[str] = {"ROOT"}
    bindings: dict[str, frozenset[str]] = {}
    hit_cycle = False

    def scan_statements(stmts: Sequence[ast.stmt]) -> None:
        nonlocal hit_cycle
        for stmt in stmts:
            if isinstance(stmt, ast.ImportFrom):
                target = _resolve_sibling_automation_module(stmt, automation_dir)
                if target is None:
                    continue
                target_bindings, target_cycle = _extract_module_path_bindings(
                    target, automation_dir, next_visiting, bindings_cache, ast_cache
                )
                hit_cycle = hit_cycle or target_cycle
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    imported = target_bindings.get(alias.name)
                    if imported is not None:
                        local_name = alias.asname or alias.name
                        bindings[local_name] = imported
                        if "" in imported:
                            root_names.add(local_name)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                if isinstance(stmt, ast.Assign):
                    if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                        continue
                    name = stmt.targets[0].id
                    value = stmt.value
                else:
                    if not isinstance(stmt.target, ast.Name) or stmt.value is None:
                        continue
                    name = stmt.target.id
                    value = stmt.value
                if is_repo_root_subscript(value):
                    root_names.add(name)
                    bindings[name] = frozenset({""})
                elif isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
                    paths = _eval_repo_path_div(value, root_names, bindings, {})
                    if paths is not None:
                        normalized = frozenset(p.strip("/") for p in paths if p.strip("/"))
                        if normalized:
                            bindings[name] = normalized
            elif isinstance(stmt, ast.Try):
                scan_statements(stmt.body)
                for handler in stmt.handlers:
                    scan_statements(handler.body)
                scan_statements(stmt.orelse)
                scan_statements(stmt.finalbody)
            elif isinstance(stmt, ast.If):
                scan_statements(stmt.body)
                scan_statements(stmt.orelse)

    scan_statements(tree.body)
    if not hit_cycle:
        bindings_cache[resolved] = bindings
    return bindings, hit_cycle


def extract_referenced_repo_paths(
    test_file: Path,
    *,
    automation_dir: Path | None = None,
    bindings_cache: dict[Path, dict[str, frozenset[str]]] | None = None,
    resolved_automation_dir: Path | None = None,
    ast_cache: dict[Path, ast.Module] | None = None,
) -> set[str]:
    base_dir = resolved_automation_dir if resolved_automation_dir is not None else (automation_dir or test_file.parent).resolve()
    resolved_test_file = test_file.resolve()
    tree = _parse_module_ast(resolved_test_file, ast_cache)
    root_names: set[str] = {"ROOT"}
    path_bindings: dict[str, frozenset[str]] = {}
    cache = bindings_cache if bindings_cache is not None else {}
    discovered: set[str] = set()

    def visit(node: ast.AST, loop_vars: dict[str, list[str]]) -> None:
        if isinstance(node, ast.ImportFrom):
            target = _resolve_sibling_automation_module(node, base_dir)
            if target is not None:
                target_bindings, _ = _extract_module_path_bindings(
                    target, base_dir, frozenset({resolved_test_file}), cache, ast_cache
                )
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    imported = target_bindings.get(alias.name)
                    if imported is not None:
                        local_name = alias.asname or alias.name
                        path_bindings[local_name] = imported
                        if "" in imported:
                            root_names.add(local_name)
                        for rel in imported:
                            if rel:
                                discovered.add(rel)
            return

        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and is_repo_root_subscript(node.value)
        ):
            root_names.add(node.targets[0].id)
            return

        if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
            if isinstance(node.iter, (ast.Tuple, ast.List, ast.Set)) and all(
                isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                for elt in node.iter.elts
            ):
                next_vars = dict(loop_vars)
                next_vars[node.target.id] = [
                    elt.value for elt in node.iter.elts if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                ]
                for child in node.body:
                    visit(child, next_vars)
                for child in node.orelse:
                    visit(child, loop_vars)
                return

        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            paths = _eval_repo_path_div(node, root_names, path_bindings, loop_vars)
            if paths is not None:
                for rel in paths:
                    normalized = rel.strip("/")
                    if normalized:
                        discovered.add(normalized)
                return

        for child in ast.iter_child_nodes(node):
            visit(child, loop_vars)

    visit(tree, {})
    return discovered


def extract_all_referenced_repo_paths(
    automation_dir: Path | None = None,
    *,
    repo_root: Path = ROOT,
) -> dict[str, list[str]]:
    resolved_dir = (automation_dir or (repo_root / "scripts" / "automation")).resolve()
    resolved_root = repo_root.resolve()
    bindings_cache: dict[Path, dict[str, frozenset[str]]] = {}
    ast_cache: dict[Path, ast.Module] = {}
    result: dict[str, list[str]] = {}
    for test_file in sorted(resolved_dir.glob("test_*.py")):
        if not test_file.is_file():
            continue
        resolved_file = test_file.resolve()
        try:
            key = resolved_file.relative_to(resolved_root).as_posix()
        except ValueError:
            key = str(resolved_file)
        paths = extract_referenced_repo_paths(
            resolved_file,
            resolved_automation_dir=resolved_dir,
            bindings_cache=bindings_cache,
            ast_cache=ast_cache,
        )
        result[key] = sorted(paths)
    return result


def expected_check_outputs(
    rust: bool,
    actions: bool,
    *,
    linux_rust: bool | None = None,
    windows_rust: bool | None = None,
    cache_pruning: bool = False,
    sign_action: bool | None = None,
    fault: bool | None = None,
    no_default: bool | None = None,
    e5: bool | None = None,
    doctest: bool | None = None,
) -> dict[str, str]:
    linux_rust = rust if linux_rust is None else linux_rust
    windows_rust = rust if windows_rust is None else windows_rust
    sign_action = (True if rust else actions) if sign_action is None else sign_action
    if not rust:
        fault = False if fault is None else fault
        no_default = False if no_default is None else no_default
        e5 = False if e5 is None else e5
        doctest = False if doctest is None else doctest
    else:
        fault = True if fault is None else fault
        no_default = True if no_default is None else no_default
        e5 = True if e5 is None else e5
        doctest = True if doctest is None else doctest
    linux_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultBackend", no_default and linux_rust),
            ("FaultInjection", fault and linux_rust),
        )
        if enabled
    ]
    windows_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultTests", no_default and windows_rust),
            ("FaultTests", fault and windows_rust),
        )
        if enabled
    ]
    return {
        "rust": "true" if rust else "false",
        "linux_rust": "true" if linux_rust else "false",
        "windows_rust": "true" if windows_rust else "false",
        "actions": "true" if actions else "false",
        "cache_pruning": "true" if cache_pruning else "false",
        "sign_action": "true" if sign_action else "false",
        "fault": "true" if fault else "false",
        "no_default": "true" if no_default else "false",
        "e5": "true" if e5 else "false",
        "doctest": "true" if doctest else "false",
        "linux_secondary_lanes": json.dumps(linux_lanes, separators=(",", ":")),
        "windows_secondary_lanes": json.dumps(windows_lanes, separators=(",", ":")),
    }


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTestBase(unittest.TestCase):
    _ci_scope_graph: Any

    def _extract_check_workflow_job_body(self, workflow_text: str, job_name: str) -> str:
        return extract_workflow_job_body(workflow_text, job_name)

    @classmethod
    def setUpClass(cls) -> None:
        cls._ci_scope_graph = _load_ci_scope_graph_module()

    @classmethod
    def tearDownClass(cls) -> None:
        pass

    @property
    def _referenced_repo_paths_cache(self) -> dict[Path, frozenset[str]]:
        return _SHARED_FIXTURES.get_referenced_repo_paths_cache()

    @property
    def _workspace_graph(self) -> Any:
        return _SHARED_FIXTURES.get_workspace_graph()

    @property
    def _classify_worker(self) -> subprocess.Popen[bytes]:
        return _SHARED_FIXTURES.get_classify_worker()

    @property
    def _template_repo(self) -> Path:
        return _SHARED_FIXTURES.get_template_repo()[0]

    @property
    def _template_head_sha(self) -> str:
        return _SHARED_FIXTURES.get_template_repo()[1]

    @property
    def _workspace_template_repo(self) -> Path:
        return _SHARED_FIXTURES.get_workspace_template_repo()[0]

    @property
    def _workspace_base_sha(self) -> str:
        return _SHARED_FIXTURES.get_workspace_template_repo()[1]

    @property
    def _workspace_pr_shas(self) -> dict[str, str]:
        return _SHARED_FIXTURES.get_workspace_pr_shas()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def classify_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("fault", "no_default", "e5", "doctest")}

    def classify_action_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_action_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("sign_action", "verify_proof_action", "verify_provenance_action")}

    def classify_visual_tool_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_visual_tool_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin")}

    def classify_appliance_container_in_process(self, paths: list[str]) -> dict[str, str]:
        enabled = self._ci_scope_graph.classify_appliance_container_for_graph(self._workspace_graph, paths)
        return {"appliance_container": "true" if enabled else "false"}

    def evaluate_check_pr_in_process(self, rel_paths: list[str]) -> dict[str, str]:
        s = self.run_classify_stdin("\n".join(rel_paths) + "\n", mode="check", include_metadata=True)
        deps_on = s["deps"] == "true"
        gha_rust = s["rust"] == "true" or deps_on
        lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(self._workspace_graph, rel_paths) if gha_rust else {"fault": False, "no_default": False, "e5": False, "doctest": False}
        action_lanes = self._ci_scope_graph.classify_action_lanes_for_graph(self._workspace_graph, rel_paths) if gha_rust else {"sign_action": False, "verify_proof_action": False, "verify_provenance_action": False}
        return expected_check_outputs(
            gha_rust, s["actions"] == "true",
            linux_rust=True if deps_on else s["linux_rust"] == "true",
            windows_rust=True if deps_on else s["windows_rust"] == "true",
            cache_pruning=s["cache_pruning"] == "true",
            sign_action=(s["sign_action"] == "true") or action_lanes["sign_action"],
            fault=lanes["fault"], no_default=lanes["no_default"], e5=lanes["e5"], doctest=lanes["doctest"],
        )

    def extract_linux_gate_script(self, linux_body: str) -> str:
        gate_run_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_run_match, "missing Require Linux checks to pass run script")
        assert gate_run_match is not None
        return "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_run_match.group(1).splitlines()
        )

    def linux_gate_non_rust_env(self, **overrides: str) -> dict[str, str]:
        env = {
            "EVENT_NAME": "pull_request",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_ACTIONS": "false",
            "SCOPE_AUTOMATION": "false",
            "SCOPE_M8_LAB": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_VERIFY_PROOF_ACTION": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "LINUX_AUTOMATION_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_CLI_SMOKE_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
        }
        env.update(overrides)
        return env

    def linux_gate_rust_env(self, **overrides: str) -> dict[str, str]:
        env = self.linux_gate_non_rust_env(
            SCOPE_LINUX_RUST="true",
            SCOPE_FAULT="true",
            SCOPE_NO_DEFAULT="true",
            SCOPE_E5="true",
            LINUX_SECONDARY_LANES='["NoDefaultBackend","FaultInjection"]',
            LINUX_AUTOMATION_RESULT="success",
            LINUX_BUILD_RESULT="success",
            LINUX_STATIC_RESULT="success",
            LINUX_SECONDARY_RESULT="success",
            LINUX_SHARD_RESULT="success",
            LINUX_E5_RESULT="success",
            LINUX_CLI_SMOKE_RESULT="success",
        )
        env.update(overrides)
        return env

    def run_gate_script_cases(
        self, gate_script: str, cases: list[tuple[str, dict[str, str], int, str | None]],
        *, base_env: dict[str, str] | None = None, use_github_output: bool = True, subtest_key: str = "case",
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            gate_file = tp / "gate.sh"
            gate_file.write_text(gate_script + "\n", encoding="utf-8")
            driver = ["set +e"]
            for i, (_lbl, env_ov, _rc, _ver) in enumerate(cases):
                env = dict(base_env or {}, **env_ov)
                if use_github_output:
                    (tp / f"{i}.gh").write_text("", encoding="utf-8")
                    env["GITHUB_OUTPUT"] = str(tp / f"{i}.gh")
                exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
                driver.append(
                    f"( set -e; export {exports}; source {shlex.quote(str(gate_file))} ) >{shlex.quote(str(tp / f'{i}.out'))} 2>{shlex.quote(str(tp / f'{i}.err'))}\n"
                    f"printf '%s\\n' \"$?\" >{shlex.quote(str(tp / f'{i}.rc'))}"
                )
            (tp / "driver.sh").write_text("\n".join(driver) + "\n", encoding="utf-8")
            subprocess.run([BASH, str(tp / "driver.sh")], check=True, capture_output=True, text=True)
            for i, (label, _env_ov, expected_rc, expected_verify) in enumerate(cases):
                with self.subTest(**{subtest_key: label}):
                    rc = int((tp / f"{i}.rc").read_text(encoding="utf-8").strip())
                    out_s = (tp / f"{i}.out").read_text(encoding="utf-8")
                    err_s = (tp / f"{i}.err").read_text(encoding="utf-8")
                    self.assertEqual(rc, expected_rc, f"{label}: stdout={out_s!r} stderr={err_s!r}")
                    if use_github_output:
                        gh_txt = (tp / f"{i}.gh").read_text(encoding="utf-8").strip()
                        self.assertEqual(gh_txt, "" if expected_verify is None else expected_verify)

    def run_classify_stdin_batch(
        self,
        items: Sequence[str],
        mode: str | None = None,
        include_metadata: bool = False,
    ) -> list[dict[str, str]]:
        return _SHARED_FIXTURES.run_classify_stdin_batch(items, mode=mode, include_metadata=include_metadata)

    def get_tracked_non_crate_check_scopes(self) -> dict[str, dict[str, str]]:
        return _SHARED_FIXTURES.get_tracked_non_crate_check_scopes()

    def get_check_workflow_shared_repo(self) -> tuple[Path, str, dict[str, str]]:
        repo, base_sha, _ = _SHARED_FIXTURES.get_check_workflow_template_repo()
        return repo, base_sha, _SHARED_FIXTURES.get_check_workflow_pr_shas()

    def init_check_workflow_workspace_repo(self) -> tuple[Path, str, str]:
        template_repo, base_sha, workflow_text = _SHARED_FIXTURES.get_check_workflow_template_repo()
        repo = self.tmp_root / f"check_workflow_repo_{len(list(self.tmp_root.iterdir()))}"
        _clone_template_repo(template_repo, repo)
        return repo, base_sha, workflow_text

    def get_workspace_docs_template_repo(self) -> tuple[Path, str, str]:
        return _SHARED_FIXTURES.get_workspace_docs_template_repo()

    def run_classify_stdin(
        self, paths: str, mode: str | None = None, include_metadata: bool = False, *,
        use_subprocess: bool = False, cwd: Path | None = None, extra_args: Sequence[str] = (),
        env_overrides: dict[str, str] | None = None, use_persistent_helper: bool = True,
    ) -> dict[str, str]:
        if use_subprocess or extra_args:
            cmd = [BASH, SCRIPT.as_posix(), *(["--mode", mode] if mode is not None else []), "--classify-stdin", *extra_args]
            env, overrides = os.environ.copy(), (env_overrides or {})
            if "CI_SCOPE_PYTHON" not in overrides:
                env["CI_SCOPE_PYTHON"] = sys.executable
            if use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in overrides:
                env["CI_SCOPE_HELPER_ADDR"], env["CI_SCOPE_HELPER_TOKEN"] = _SHARED_FIXTURES.get_helper_worker()
            elif not use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in overrides:
                env.pop("CI_SCOPE_HELPER_ADDR", None); env.pop("CI_SCOPE_HELPER_TOKEN", None)
            env.update(overrides)
            parsed = parse_kv(subprocess.run(cmd, cwd=cwd, env=env, input=paths, capture_output=True, text=True, check=True).stdout)
            return parsed if include_metadata else {k: v for k, v in parsed.items() if k in _CLASSIFY_FILTER_KEYS}
        return self.run_classify_stdin_batch([paths], mode=mode, include_metadata=include_metadata)[0]

    def run_gha_mode(
        self, cwd: Path, env_overrides: dict[str, str], mode: str = "codeql",
        include_metadata: bool = False, *, use_persistent_helper: bool = True, extra_keys: Sequence[str] = (),
    ) -> dict[str, str]:
        output_file = self.tmp_root / f"github_output_{len(list(self.tmp_root.iterdir()))}.txt"
        output_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(output_file)
        if "CI_SCOPE_PYTHON" not in env_overrides:
            env["CI_SCOPE_PYTHON"] = sys.executable
        if use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in env_overrides:
            env["CI_SCOPE_HELPER_ADDR"], env["CI_SCOPE_HELPER_TOKEN"] = _SHARED_FIXTURES.get_helper_worker()
        elif not use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in env_overrides:
            env.pop("CI_SCOPE_HELPER_ADDR", None); env.pop("CI_SCOPE_HELPER_TOKEN", None)
        cache_env_key = self._ci_scope_graph.CI_SCOPE_GRAPH_CACHE_ENV
        if cache_env_key not in env_overrides:
            cargo_toml = cwd / "Cargo.toml"
            try:
                if cargo_toml.is_file() and cargo_toml.read_bytes() == _SHARED_FIXTURES.get_root_cargo_bytes():
                    env[cache_env_key] = str(_SHARED_FIXTURES.get_graph_cache_path())
                else:
                    env.pop(cache_env_key, None)
            except OSError:
                env.pop(cache_env_key, None)
        env.update(env_overrides)
        result = subprocess.run([BASH, SCRIPT.as_posix(), "--mode", mode], cwd=cwd, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        parsed = parse_kv(output_file.read_text(encoding="utf-8"))
        if include_metadata:
            return parsed
        allowed_keys = {
            "rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "cache_pruning",
            "sign_action", "fault", "no_default", "e5", "doctest", "linux_secondary_lanes", "windows_secondary_lanes",
            *extra_keys,
        }
        return {key: value for key, value in parsed.items() if key in allowed_keys}

    def init_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        _clone_template_repo(self._template_repo, repo)
        return repo, self._template_head_sha

    def install_gh_json_stub(self) -> tuple[Path, Path, Path]:
        bin_dir = self.tmp_root / f"gh_bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()
        config_path = bin_dir / "config.json"
        log_path = bin_dir / "calls.log"
        jq_bin = shutil.which("jq")
        if jq_bin and shutil.which("sh"):
            write_executable(
                bin_dir / "gh",
                f"""#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "api" ]; then
    exit 2
fi
endpoint="$2"
shift 2
jq_expr=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--jq" ] && [ "$#" -ge 2 ]; then
        jq_expr="$2"
        shift 2
    else
        shift
    fi
done
if [ -n "${{GH_API_LOG:-}}" ]; then
    printf '%s\\n' "$endpoint" >> "$GH_API_LOG"
fi
if [ -n "$jq_expr" ]; then
    exec "{jq_bin}" -r --arg __gh_ep "$endpoint" "((to_entries | map(select(.key as \\$__gh_k | \\$__gh_ep | startswith(\\$__gh_k))) | sort_by(.key | length) | reverse | .[0].value) // null) as \\$__gh_entry | if \\$__gh_entry == null then (\\"\\" | halt_error(1)) elif ((\\$__gh_entry.exit_code // 0) != 0) then (\\"\\" | halt_error((\\$__gh_entry.exit_code | tonumber))) else ((\\$__gh_entry.json // {{}}) | ($jq_expr)) end" "$GH_API_CONFIG"
else
    exec "{jq_bin}" -r --arg __gh_ep "$endpoint" '((to_entries | map(select(.key as $__gh_k | $__gh_ep | startswith($__gh_k))) | sort_by(.key | length) | reverse | .[0].value) // null) as $__gh_entry | if $__gh_entry == null then ("" | halt_error(1)) elif (($__gh_entry.exit_code // 0) != 0) then ("" | halt_error(($__gh_entry.exit_code | tonumber))) else ($__gh_entry.json // {{}}) end' "$GH_API_CONFIG"
fi
""",
            )
            return bin_dir, config_path, log_path

        stub_py = bin_dir / "gh_stub.py"
        stub_py.write_text(
            """import json
import os
import sys

args = sys.argv[1:]
if len(args) < 2 or args[0] != "api":
    sys.exit(2)

endpoint = args[1]
log_path = os.environ.get("GH_API_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(endpoint + "\\n")

with open(os.environ["GH_API_CONFIG"], "r", encoding="utf-8") as handle:
    config = json.load(handle)

entry = None
for key, value in sorted(config.items(), key=lambda kv: len(kv[0]), reverse=True):
    if endpoint.startswith(key):
        entry = value
        break

if entry is None:
    sys.exit(1)

exit_code = entry.get("exit_code", 0)
if exit_code != 0:
    sys.exit(exit_code)

payload = entry.get("json", {})
if "workflow_runs" in payload:
    run_id = os.environ.get("CURRENT_RUN_ID", "")
    eligible = [
        run
        for run in (payload.get("workflow_runs") or [])
        if run.get("event") != "pull_request"
        and str(run.get("id", "")) != run_id
        and run.get("head_sha")
        and run.get("conclusion") != "cancelled"
    ]
    latest = eligible[0] if eligible else {}
    green = next((r["head_sha"] for r in eligible if r.get("conclusion") == "success"), "")
    sys.stdout.write(
        f"{latest.get('id', '')}|{latest.get('conclusion') or ''}|{latest.get('head_sha') or ''}|{green}\\n"
    )
elif "jobs" in payload:
    jobs = payload.get("jobs") or []
    total_count = payload.get("total_count", len(jobs))
    sys.stdout.write(f"__META__|{len(jobs)}|{total_count}\\n")
    for job in jobs:
        if (job.get("status") or "") != "completed" or job.get("conclusion") not in ("success", "skipped", "neutral"):
            sys.stdout.write(f"{job.get('name') or ''}\\n")
elif endpoint.startswith("repos/") and "/compare/" in endpoint:
    status, files, commits = payload.get("status") or "", payload.get("files") or [], payload.get("commits") or []
    bkey = "base_commit" if os.environ.get("EVENT_NAME") == "push" else "merge_base_commit"
    btree = (((payload.get(bkey) or {}).get("commit") or {}).get("tree") or {}).get("sha") or ""
    htree = (((commits[-1] if commits else {}).get("commit") or {}).get("tree") or {}).get("sha") or ""
    sys.stdout.write(f"__META__|{status}|{len(files)}|{btree}|{htree}\\n")
    if os.environ.get("EVENT_NAME") != "push" or status == "ahead":
        sys.stdout.writelines(f"{i.get('filename') or ''}\\t{i.get('previous_filename') or ''}\\n" for i in files)
""",
            encoding="utf-8",
        )
        write_executable(
            bin_dir / "gh",
            f'#!/bin/sh\nexec "{sys.executable}" "{stub_py}" "$@"\n',
        )
        return bin_dir, config_path, log_path

    def init_workspace_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / f"workspace_repo_{len(list(self.tmp_root.iterdir()))}"
        _clone_template_repo(self._workspace_template_repo, repo)
        return repo, self._workspace_base_sha


def static_scripts_windows_gate_cases() -> tuple[tuple[str, dict[str, str], int], ...]:
    base = {
        "SCOPE_RESULT": "success", "SCOPE_SKIP": "false", "SCOPE_WINDOWS_RUST": "false",
        "SCOPE_STATIC_SCRIPTS": "true", "SCOPE_FAULT": "false", "SCOPE_NO_DEFAULT": "false",
        "SCOPE_E5": "false", "WINDOWS_SECONDARY_LANES": "[]", "WINDOWS_BUILD_RESULT": "skipped",
        "WINDOWS_SECONDARY_RESULT": "skipped", "WINDOWS_SHARD_RESULT": "skipped",
    }
    return (
        ("static_scripts_only_with_windows_static_success_passes", {**base, "WINDOWS_STATIC_RESULT": "success"}, 0),
        ("static_scripts_only_with_windows_static_skipped_passes", {**base, "WINDOWS_STATIC_RESULT": "skipped"}, 0),
        ("static_scripts_only_with_windows_static_failure_fails", {**base, "WINDOWS_STATIC_RESULT": "failure"}, 1),
    )
