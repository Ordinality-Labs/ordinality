from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
_SECRETS_CONTEXT_RE = re.compile(r"\bsecrets(?:\.[A-Za-z0-9_]+|\[)")
_SINGLE_QUOTED_GHA_STR_RE = re.compile(r"'(?:''|[^'])*'")


def check_workflow_top_level_permissions(workflow_name: str, text: str) -> list[str]:
    """Return contract violation messages if top-level permissions are missing or writable."""
    top_perm_match = re.search(
        r"^permissions:(?P<inline>[^\n]*)(?:\n(?P<block>(?:[ \t]+[^\n]*\n?|\n)*))?",
        text,
        flags=re.MULTILINE,
    )
    if top_perm_match is None:
        return [f"{workflow_name}: missing top-level permissions block"]

    violations: list[str] = []
    inline = top_perm_match.group("inline").split("#", 1)[0].strip()
    if inline == "write-all":
        violations.append(f"{workflow_name}: top-level permissions must not be write-all")
    elif re.search(r":\s*write\b", inline):
        violations.append(
            f"{workflow_name}: top-level permissions must not grant write access ({inline})"
        )

    block = top_perm_match.group("block") or ""
    for raw_line in block.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if re.search(r":\s*write\b", line):
            violations.append(
                f"{workflow_name}: top-level permissions must not grant write access ({line})"
            )

    return violations


def extract_job_permissions(workflow_text: str, job_name: str) -> set[str] | None:
    """Extract the set of permission lines declared on a job, or None if omitted."""
    job_match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if job_match is None:
        return None
    perm_match = re.search(
        r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
        job_match.group(1),
        flags=re.MULTILINE | re.DOTALL,
    )
    if perm_match is None:
        return None
    return {
        line.split("#", 1)[0].strip()
        for line in perm_match.group(1).splitlines()
        if line.split("#", 1)[0].strip()
    }


def _extract_indented_block(
    lines: list[str],
    header_index: int,
    header_indent: int,
) -> list[str]:
    block: list[str] = []
    for line in lines[header_index + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            block.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= header_indent:
            break
        block.append(line)
    return block


def _extract_yaml_scalar_value(
    lines: list[str],
    idx: int,
    key_indent: int,
    raw_val: str,
) -> tuple[str, int]:
    """Return `(scalar_text, next_index)` for an `if:` key in a YAML mapping."""
    stripped = raw_val.strip()
    if stripped and stripped[0] in ("|", ">"):
        block = _extract_indented_block(lines, idx, key_indent)
        return "\n".join(block), idx + 1 + len(block)

    # Inline scalar (possibly followed by continuation lines indented deeper than key_indent).
    parts = [raw_val.split(" #", 1)[0].strip()]
    next_idx = idx + 1
    while next_idx < len(lines):
        cont = lines[next_idx]
        cont_stripped = cont.strip()
        if not cont_stripped or cont_stripped.startswith("#"):
            next_idx += 1
            continue
        cont_indent = len(cont) - len(cont.lstrip(" "))
        if cont_indent <= key_indent:
            break
        parts.append(cont_stripped.split(" #", 1)[0].strip())
        next_idx += 1
    return " ".join(p for p in parts if p), next_idx


def _if_expr_references_secrets(expr: str) -> bool:
    """Return True if a GitHub Actions `if:` expression references the `secrets` context."""
    # Strip GHA single-quoted string literals so e.g. `== 'secrets.txt'` does not false-flag.
    # If the entire YAML scalar was double-quoted (e.g. `"${{ secrets.FOO != '' }}"`),
    # unwrapping outer quotes lets us inspect the expression inside.
    cleaned = expr.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] == '"':
        cleaned = cleaned[1:-1]
    cleaned = _SINGLE_QUOTED_GHA_STR_RE.sub("''", cleaned)
    return _SECRETS_CONTEXT_RE.search(cleaned) is not None


def check_workflow_no_secrets_in_if(workflow_name: str, text: str) -> list[str]:
    """Return violations if any job-level or step-level `if:` references `secrets.*`."""
    lines = text.splitlines()
    jobs_idx: int | None = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        return []

    violations: list[str] = []
    idx = jobs_idx + 1
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            break
        job_match = re.match(r"^  (?P<job>[A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
        if not job_match:
            idx += 1
            continue

        job_name = job_match.group("job")
        job_block = _extract_indented_block(lines, idx, 2)
        job_base_line = idx + 2  # 1-based line number of job_block[0]
        idx += 1 + len(job_block)

        j_i = 0
        while j_i < len(job_block):
            job_line = job_block[j_i]
            kv = re.match(r"^    (?P<key>[A-Za-z0-9_-]+):\s*(?P<val>.*)$", job_line)
            if not kv:
                j_i += 1
                continue
            key = kv.group("key")
            val = kv.group("val")
            if key == "if":
                expr, next_j = _extract_yaml_scalar_value(job_block, j_i, 4, val)
                if _if_expr_references_secrets(expr):
                    violations.append(
                        f"{workflow_name}:{job_base_line + j_i} (job '{job_name}'): "
                        "job `if:` must not reference the `secrets` context directly"
                    )
                j_i = next_j
            elif key == "steps":
                steps_block = _extract_indented_block(job_block, j_i, 4)
                steps_base_line = job_base_line + j_i + 1
                j_i += 1 + len(steps_block)

                item_starts: list[tuple[int, int]] = []
                step_indent: int | None = None
                for rel_i, step_line in enumerate(steps_block):
                    if not step_line.strip() or step_line.lstrip().startswith("#"):
                        continue
                    m = re.match(r"^(?P<ind> +)-\s+(?P<rest>.*)$", step_line)
                    if m:
                        ind = len(m.group("ind"))
                        if step_indent is None:
                            step_indent = ind
                        if ind == step_indent:
                            item_starts.append((rel_i, ind))

                for step_index, (start_i, item_indent) in enumerate(item_starts):
                    end_i = (
                        item_starts[step_index + 1][0]
                        if step_index + 1 < len(item_starts)
                        else len(steps_block)
                    )
                    item_lines = steps_block[start_i:end_i]
                    key_indent = item_indent + 2
                    normalized = [
                        (" " * key_indent) + item_lines[0][key_indent:],
                        *item_lines[1:],
                    ]
                    s_i = 0
                    while s_i < len(normalized):
                        step_kv = re.match(
                            rf"^{' ' * key_indent}(?P<key>[A-Za-z0-9_-]+):\s*(?P<val>.*)$",
                            normalized[s_i],
                        )
                        if not step_kv:
                            s_i += 1
                            continue
                        s_key = step_kv.group("key")
                        s_val = step_kv.group("val")
                        if s_key == "if":
                            expr, next_s = _extract_yaml_scalar_value(
                                normalized, s_i, key_indent, s_val
                            )
                            if _if_expr_references_secrets(expr):
                                violations.append(
                                    f"{workflow_name}:{steps_base_line + start_i + s_i} "
                                    f"(job '{job_name}', step[{step_index}]): "
                                    "step `if:` must not reference the `secrets` context directly"
                                )
                            s_i = next_s
                        elif s_key in ("run", "env", "with"):
                            block = _extract_indented_block(normalized, s_i, key_indent)
                            s_i += 1 + len(block)
                        else:
                            s_i += 1
            else:
                block = _extract_indented_block(job_block, j_i, 4)
                j_i += 1 + len(block)

    return violations


class WorkflowPermissionsContractTest(unittest.TestCase):
    def test_all_workflows_declare_read_only_top_level_permissions(self) -> None:
        workflow_files = sorted(
            path
            for path in WORKFLOWS_DIR.iterdir()
            if path.is_file() and path.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "expected workflow files under .github/workflows/")

        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                violations = check_workflow_top_level_permissions(workflow_path.name, text)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_codeql_workflow_permissions_are_least_privilege(self) -> None:
        codeql_text = (WORKFLOWS_DIR / "codeql.yml").read_text(encoding="utf-8")
        top_perm_match = re.search(
            r"^permissions:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
            codeql_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(top_perm_match, "missing top-level permissions in codeql.yml")
        assert top_perm_match is not None
        top_perm_lines = {
            line.strip() for line in top_perm_match.group(1).splitlines() if line.strip()
        }
        self.assertEqual(top_perm_lines, {"contents: read"})

        for job_name in ("analyze_actions", "analyze_rust"):
            with self.subTest(job=job_name):
                self.assertEqual(
                    extract_job_permissions(codeql_text, job_name),
                    {"actions: read", "contents: read", "security-events: write"},
                )

    def test_pages_workflow_deploy_job_scopes_write_permissions(self) -> None:
        pages_text = (WORKFLOWS_DIR / "pages.yml").read_text(encoding="utf-8")
        self.assertEqual(
            extract_job_permissions(pages_text, "deploy"),
            {"pages: write", "id-token: write"},
        )

    def test_contract_detects_top_level_write_permission_regressions(self) -> None:
        missing = "name: Missing\non:\n  push:\njobs: {}\n"
        self.assertTrue(check_workflow_top_level_permissions("missing.yml", missing))

        write_all = "name: WriteAll\non:\n  push:\npermissions: write-all\njobs: {}\n"
        self.assertTrue(check_workflow_top_level_permissions("write-all.yml", write_all))

        block_write = (
            "name: BlockWrite\n"
            "on:\n"
            "  push:\n"
            "permissions:\n"
            "  contents: read\n"
            "  security-events: write\n"
            "jobs: {}\n"
        )
        self.assertTrue(check_workflow_top_level_permissions("block-write.yml", block_write))

        read_only = (
            "name: ReadOnly\n"
            "on:\n"
            "  push:\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs: {}\n"
        )
        self.assertEqual(check_workflow_top_level_permissions("read-only.yml", read_only), [])

    def test_all_workflows_do_not_reference_secrets_in_if_expressions(self) -> None:
        workflow_files = sorted(
            path
            for path in WORKFLOWS_DIR.iterdir()
            if path.is_file() and path.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "expected workflow files under .github/workflows/")

        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                violations = check_workflow_no_secrets_in_if(workflow_path.name, text)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_contract_detects_secrets_in_job_and_step_if_expressions(self) -> None:
        multiline_step_if = (
            "name: Bad\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  refresh:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Mint token\n"
            "        if: >-\n"
            "          steps.refresh.outputs.drift_exceeded == 'true' &&\n"
            "          secrets.SHARD_WEIGHTS_APP_ID != '' &&\n"
            "          secrets.SHARD_WEIGHTS_APP_PRIVATE_KEY != ''\n"
            "        uses: actions/create-github-app-token@deadbeef\n"
        )
        violations = check_workflow_no_secrets_in_if("bad-multiline.yml", multiline_step_if)
        self.assertEqual(len(violations), 1)
        self.assertIn("step[0]", violations[0])

        inline_step_if = (
            "name: BadInline\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  j:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - if: ${{ secrets.TOKEN != '' }}\n"
            "        run: echo hi\n"
        )
        self.assertEqual(
            len(check_workflow_no_secrets_in_if("bad-inline.yml", inline_step_if)), 1
        )

        bracket_job_if = (
            "name: BadJob\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  j:\n"
            "    if: secrets['MY_SECRET'] != ''\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        job_violations = check_workflow_no_secrets_in_if("bad-job.yml", bracket_job_if)
        self.assertEqual(len(job_violations), 1)
        self.assertIn("job 'j'", job_violations[0])

        valid_env_gate = (
            "name: Valid\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  refresh:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Check credentials\n"
            "        id: app_credentials\n"
            "        env:\n"
            "          HAS_ID: ${{ secrets.SHARD_WEIGHTS_APP_ID != '' }}\n"
            "        run: |\n"
            "          # if: secrets.SHARD_WEIGHTS_APP_ID != ''\n"
            "          echo \"has_app_credentials=$HAS_ID\" >> \"$GITHUB_OUTPUT\"\n"
            "      - name: Mint token\n"
            "        if: steps.app_credentials.outputs.has_app_credentials == 'true'\n"
            "        uses: actions/create-github-app-token@deadbeef\n"
            "        with:\n"
            "          app-id: ${{ secrets.SHARD_WEIGHTS_APP_ID }}\n"
        )
        self.assertEqual(check_workflow_no_secrets_in_if("valid.yml", valid_env_gate), [])


if __name__ == "__main__":
    unittest.main()
