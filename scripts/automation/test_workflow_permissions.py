import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"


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


if __name__ == "__main__":
    unittest.main()
