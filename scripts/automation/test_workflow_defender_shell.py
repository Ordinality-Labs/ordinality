"""Workflow contract tests for inline Windows Defender setup steps.

Ensures every `Disable Defender real-time scanning` step (and any workflow step
invoking `Set-MpPreference`) runs under Windows PowerShell 5.1 (`shell: powershell`)
rather than PowerShell 7 (`shell: pwsh`, which pays WinPSCompatSession startup
overhead), stays at `steps[0]` before `actions/checkout`, and preserves the
`Set-MpPreference` call and `Add-MpPreference -ExclusionPath` fallback.
"""

from __future__ import annotations

import re
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"

DEFENDER_STEP_NAME = "Disable Defender real-time scanning"
DEFENDER_ACTION_USES = "./actions/disable-windows-defender"
DEFENDER_ACTION_PATH = ROOT / "actions" / "disable-windows-defender" / "action.yml"
EXPECTED_DEFENDER_JOBS: dict[str, tuple[str, ...]] = {
    "windows-checks.yml": (
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_secondary_fault_build",
        "windows_secondary_fault_shard",
        "windows_secondary_no_default_build",
        "windows_secondary_no_default_shard",
        "windows_shard",
        "windows_sentry_sidecar",
        "windows_pr_core_build",
        "windows_pr_core_shard",
        "windows_ord_tui",
        "windows_vscode_extension",
    ),
    "preview-release.yml": ("build_windows",),
    "release.yml": ("build_windows",),
    "repro.yml": ("build",),
}


@dataclass(frozen=True)
class WorkflowStep:
    job_name: str
    step_index: int
    line_no: int
    name: str | None
    shell: str | None
    run: str | None
    uses: str | None = None


@dataclass(frozen=True)
class WorkflowJob:
    job_name: str
    line_no: int
    runs_on: str | None
    steps: tuple[WorkflowStep, ...]


def _strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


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


def extract_workflow_jobs(text: str) -> list[WorkflowJob]:
    """Extract jobs (with `runs-on` and steps) from a GitHub Actions workflow YAML."""
    lines = text.splitlines()
    jobs_idx: int | None = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        return []

    jobs: list[WorkflowJob] = []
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
        job_start_line = idx + 1
        idx += 1 + len(job_block)

        runs_on: str | None = None
        steps_rel_idx: int | None = None
        for rel_i, job_line in enumerate(job_block):
            runs_on_match = re.match(r"^    runs-on:\s*(?P<val>.*)$", job_line)
            if runs_on_match:
                runs_on = _strip_yaml_scalar(runs_on_match.group("val"))
            if re.match(r"^    steps:\s*(?:#.*)?$", job_line):
                steps_rel_idx = rel_i
                break

        job_steps: list[WorkflowStep] = []
        if steps_rel_idx is not None:
            steps_block = _extract_indented_block(job_block, steps_rel_idx, 4)
            steps_base_line = job_start_line + steps_rel_idx + 1

            # Split steps_block into individual step items starting with `      - `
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
                name: str | None = None
                shell: str | None = None
                run_text: str | None = None
                uses: str | None = None

                # Normalize first line `- key: val` to `  key: val` at key_indent
                normalized = [
                    (" " * key_indent) + item_lines[0][key_indent:],
                    *item_lines[1:],
                ]
                sub_i = 0
                while sub_i < len(normalized):
                    sub_line = normalized[sub_i]
                    kv = re.match(
                        rf"^{' ' * key_indent}(?P<key>[A-Za-z0-9_-]+):\s*(?P<val>.*)$",
                        sub_line,
                    )
                    if not kv:
                        sub_i += 1
                        continue
                    key = kv.group("key")
                    val = kv.group("val")
                    if key == "name":
                        name = _strip_yaml_scalar(val)
                        sub_i += 1
                    elif key == "shell":
                        shell = _strip_yaml_scalar(val)
                        sub_i += 1
                    elif key == "uses":
                        uses = _strip_yaml_scalar(val)
                        sub_i += 1
                    elif key == "run":
                        val_stripped = val.strip()
                        if val_stripped and val_stripped[0] in ("|", ">"):
                            block = _extract_indented_block(normalized, sub_i, key_indent)
                            run_text = "\n".join(block)
                            sub_i += 1 + len(block)
                        else:
                            run_text = _strip_yaml_scalar(val)
                            sub_i += 1
                    else:
                        sub_i += 1

                job_steps.append(
                    WorkflowStep(
                        job_name=job_name,
                        step_index=step_index,
                        line_no=steps_base_line + start_i + 1,
                        name=name,
                        shell=shell,
                        run=run_text,
                        uses=uses,
                    )
                )

        jobs.append(
            WorkflowJob(
                job_name=job_name,
                line_no=job_start_line,
                runs_on=runs_on,
                steps=tuple(job_steps),
            )
        )

    return jobs


def extract_workflow_job_steps(text: str) -> list[WorkflowStep]:
    """Extract all steps per job from a GitHub Actions workflow YAML."""
    return [step for job in extract_workflow_jobs(text) for step in job.steps]


def check_defender_steps_contract(
    workflow_name: str,
    text: str,
) -> tuple[list[str], list[str]]:
    """Validate Defender steps in a workflow.

    Returns `(matched_jobs, violations)`.
    """
    matched_jobs: list[str] = []
    violations: list[str] = []

    for job in extract_workflow_jobs(text):
        for step in job.steps:
            is_named_defender = step.name == DEFENDER_STEP_NAME
            invokes_mp_pref = bool(step.run and "Set-MpPreference" in step.run)
            uses_defender_action = step.uses == DEFENDER_ACTION_USES
            if not is_named_defender and not invokes_mp_pref and not uses_defender_action:
                continue

            matched_jobs.append(step.job_name)
            loc = f"{workflow_name}:{step.line_no} (job '{step.job_name}', step[{step.step_index}])"

            if uses_defender_action:
                first_uses = job.steps[0].uses if job.steps else None
                if step.step_index != 1 or not (first_uses and first_uses.startswith("actions/checkout@")):
                    violations.append(
                        f"{loc}: composite Defender action must run at steps[1] immediately after actions/checkout"
                    )
                continue

            if step.shell != "powershell":
                violations.append(
                    f"{loc}: Defender step must specify `shell: powershell` "
                    f"(found {step.shell!r}) to avoid WinPSCompatSession overhead"
                )
            if step.step_index != 0:
                violations.append(
                    f"{loc}: Defender step must stay at steps[0] before actions/checkout"
                )
            if not step.run or "Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop" not in step.run:
                violations.append(
                    f"{loc}: Defender step must preserve `Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop`"
                )
            if not step.run or "Add-MpPreference -ExclusionPath" not in step.run:
                violations.append(
                    f"{loc}: Defender step must preserve `Add-MpPreference -ExclusionPath` fallback"
                )

    return matched_jobs, violations


def check_windows_jobs_defender_coverage(
    workflow_name: str,
    text: str,
) -> list[str]:
    """Ensure every `windows-*` job in a workflow runs the Defender disable step at `steps[0]` or `steps[1]` via composite action."""
    violations: list[str] = []
    for job in extract_workflow_jobs(text):
        if not job.runs_on or not job.runs_on.startswith("windows-"):
            continue
        inline_ok = bool(job.steps and job.steps[0].name == DEFENDER_STEP_NAME)
        composite_ok = bool(
            len(job.steps) >= 2
            and job.steps[0].uses
            and job.steps[0].uses.startswith("actions/checkout@")
            and job.steps[1].uses == DEFENDER_ACTION_USES
        )
        if not inline_ok and not composite_ok:
            first_step = job.steps[0].name if job.steps else None
            violations.append(
                f"{workflow_name}:{job.line_no} (job '{job.job_name}', runs-on '{job.runs_on}'): "
                f"Windows job must start with '{DEFENDER_STEP_NAME}' at steps[0] or "
                f"'{DEFENDER_ACTION_USES}' at steps[1] after actions/checkout (found {first_step!r})"
            )
    return violations


class WorkflowDefenderShellContractTest(unittest.TestCase):
    def test_composite_defender_action_preserves_powershell_and_fallback(self) -> None:
        text = DEFENDER_ACTION_PATH.read_text(encoding="utf-8")
        self.assertIn("shell: powershell", text)
        self.assertNotIn("shell: pwsh", text)
        self.assertIn("Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop", text)
        self.assertIn("Add-MpPreference -ExclusionPath", text)

    def test_all_workflows_use_windows_powershell_for_defender_steps(self) -> None:
        workflow_files = sorted(
            path
            for path in WORKFLOWS_DIR.iterdir()
            if path.is_file() and path.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "expected workflow files under .github/workflows/")

        found_by_workflow: dict[str, tuple[str, ...]] = {}
        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                matched_jobs, violations = check_defender_steps_contract(
                    workflow_path.name,
                    text,
                )
                self.assertEqual(violations, [], "\n".join(violations))
                if matched_jobs:
                    found_by_workflow[workflow_path.name] = tuple(matched_jobs)

        self.assertEqual(found_by_workflow, EXPECTED_DEFENDER_JOBS)

    def test_check_workflow_all_windows_jobs_disable_defender(self) -> None:
        for name in ("check.yml", "windows-checks.yml"):
            wf_path = WORKFLOWS_DIR / name
            text = wf_path.read_text(encoding="utf-8")
            violations = check_windows_jobs_defender_coverage(wf_path.name, text)
            self.assertEqual(violations, [], "\n".join(violations))

    def test_contract_rejects_pwsh_missing_shell_and_non_zero_step_index(self) -> None:
        valid_yaml = (
            "name: Test\n"
            "jobs:\n"
            "  win_ok:\n"
            "    runs-on: windows-2025\n"
            "    steps:\n"
            "      - name: Disable Defender real-time scanning\n"
            "        shell: powershell\n"
            "        run: |\n"
            "          Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop\n"
            "          Add-MpPreference -ExclusionPath $env:GITHUB_WORKSPACE -ErrorAction Stop\n"
            "      - uses: actions/checkout@deadbeef\n"
        )
        matched, violations = check_defender_steps_contract("valid.yml", valid_yaml)
        self.assertEqual(matched, ["win_ok"])
        self.assertEqual(violations, [])

        bad_pwsh_yaml = valid_yaml.replace("shell: powershell", "shell: pwsh")
        _, pwsh_violations = check_defender_steps_contract("bad_pwsh.yml", bad_pwsh_yaml)
        self.assertEqual(len(pwsh_violations), 1)
        self.assertIn("shell: powershell", pwsh_violations[0])
        self.assertIn("'pwsh'", pwsh_violations[0])

        missing_shell_yaml = valid_yaml.replace("        shell: powershell\n", "")
        _, missing_violations = check_defender_steps_contract(
            "missing_shell.yml", missing_shell_yaml
        )
        self.assertEqual(len(missing_violations), 1)
        self.assertIn("None", missing_violations[0])

        late_step_yaml = (
            "name: Test\n"
            "jobs:\n"
            "  win_late:\n"
            "    runs-on: windows-2025\n"
            "    steps:\n"
            "      - uses: actions/checkout@deadbeef\n"
            "      - name: Disable Defender real-time scanning\n"
            "        shell: powershell\n"
            "        run: |\n"
            "          Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop\n"
            "          Add-MpPreference -ExclusionPath $env:GITHUB_WORKSPACE -ErrorAction Stop\n"
        )
        _, late_violations = check_defender_steps_contract("late.yml", late_step_yaml)
        self.assertEqual(len(late_violations), 1)
        self.assertIn("steps[0]", late_violations[0])

        renamed_pwsh_yaml = (
            "name: Test\n"
            "jobs:\n"
            "  win_renamed:\n"
            "    runs-on: windows-2025\n"
            "    steps:\n"
            "      - name: Turn off AV\n"
            "        shell: pwsh\n"
            "        run: |\n"
            "          Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop\n"
            "          Add-MpPreference -ExclusionPath $env:GITHUB_WORKSPACE -ErrorAction Stop\n"
        )
        _, renamed_violations = check_defender_steps_contract(
            "renamed.yml", renamed_pwsh_yaml
        )
        self.assertEqual(len(renamed_violations), 1)
        self.assertIn("shell: powershell", renamed_violations[0])

    def test_coverage_guard_rejects_windows_job_missing_defender_step(self) -> None:
        synthetic_yaml = (
            "name: Test\n"
            "jobs:\n"
            "  linux_ok:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@deadbeef\n"
            "  win_ok:\n"
            "    runs-on: windows-latest\n"
            "    steps:\n"
            "      - name: Disable Defender real-time scanning\n"
            "        shell: powershell\n"
            "        run: |\n"
            "          Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop\n"
            "          Add-MpPreference -ExclusionPath $env:GITHUB_WORKSPACE -ErrorAction Stop\n"
            "      - uses: actions/checkout@deadbeef\n"
            "  win_missing:\n"
            "    runs-on: windows-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@deadbeef\n"
            "      - name: Build\n"
            "        shell: pwsh\n"
            "        run: cargo build\n"
        )
        violations = check_windows_jobs_defender_coverage("synthetic.yml", synthetic_yaml)
        self.assertEqual(len(violations), 1)
        self.assertIn("win_missing", violations[0])
        self.assertIn(DEFENDER_STEP_NAME, violations[0])


if __name__ == "__main__":
    unittest.main()
