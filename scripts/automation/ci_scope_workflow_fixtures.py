"""Shared read-only check.yml edit fixtures for CI scope workflow diff tests."""

from __future__ import annotations

import subprocess
from pathlib import Path


def inject_comment_in_job(
    workflow_text: str, job_id: str, comment: str = "    # diff-test"
) -> str:
    needle = f"\n  {job_id}:\n"
    if needle not in workflow_text:
        raise ValueError(f"missing job {job_id} in check.yml")
    return workflow_text.replace(needle, f"{needle}{comment}\n", 1)


def remove_site_wiring_from_check_yml(workflow_text: str) -> str:
    """Build a pre-PR-#3930 workflow by removing `site` / `linux_site` wiring."""
    lines = workflow_text.splitlines(keepends=True)
    out: list[str] = []
    skip_linux_site_job = False
    skip_need_block = 0
    skip_fail_block = 0
    for line in lines:
        if skip_need_block > 0:
            skip_need_block -= 1
            continue
        if skip_fail_block > 0:
            skip_fail_block -= 1
            continue
        if line == "  linux_site:\n":
            skip_linux_site_job = True
            continue
        if skip_linux_site_job:
            if line.startswith("  linux_appliance_container:\n"):
                skip_linux_site_job = False
            else:
                continue
        stripped = line.strip()
        if stripped == "need_linux_site=false":
            skip_need_block = 13
            continue
        if stripped == 'if [[ "$linux_site_ok" != "true" ]]; then':
            skip_fail_block = 2 if len(line) - len(line.lstrip(" ")) >= 12 else 3
            continue
        if stripped in (
            "site: ${{ steps.scope.outputs.site }}",
            "SCOPE_SITE: ${{ needs.scope.outputs.site }}",
            "LINUX_SITE_RESULT: ${{ needs.linux_site.result }}",
            'SCOPE_SITE="${SCOPE_SITE:-false}"',
            'LINUX_SITE_RESULT="${LINUX_SITE_RESULT:-skipped}"',
            'echo "linux_site result: $LINUX_SITE_RESULT"',
            '( "$LINUX_SITE_RESULT" == "skipped" || "$LINUX_SITE_RESULT" == "success" ) &&',
            '"$linux_site_ok" == "true" &&',
        ):
            continue
        if "linux_site, " in line and line.lstrip().startswith("needs:"):
            line = line.replace("linux_site, ", "", 1)
        if ", site=$SCOPE_SITE," in line:
            line = line.replace(", site=$SCOPE_SITE,", ",", 1)
        out.append(line)
    return "".join(out)


def _remove_second_sentry_sidecar_env(workflow_text: str) -> str:
    needle = "          SCOPE_SENTRY_SIDECAR: ${{ needs.scope.outputs.sentry_sidecar }}\n"
    first_idx = workflow_text.index(needle)
    second_idx = workflow_text.index(needle, first_idx + 1)
    return workflow_text[:second_idx] + workflow_text[second_idx + len(needle) :]


def build_check_workflow_pr_shas(
    wf_repo: Path, base_sha: str, workflow_text: str
) -> dict[str, str]:
    """Pre-commit read-only workflow edit branches on `wf_repo` via git fast-import."""
    pre_site_workflow = remove_site_wiring_from_check_yml(workflow_text)
    if pre_site_workflow == workflow_text:
        raise ValueError("remove_site_wiring_from_check_yml produced unchanged workflow")

    wf_path = ".github/workflows/check.yml"
    pulumi_wf = inject_comment_in_job(workflow_text, "linux_pulumi")

    # (label, parent_label_or_None, {rel_path: content})
    specs: list[tuple[str, str | None, dict[str, str]]] = [
        ("advanced_main", None, {"README.md": "main advanced\n"}),
        ("pr_pulumi", None, {wf_path: pulumi_wf}),
        ("pr_appliance", None, {wf_path: inject_comment_in_job(workflow_text, "linux_appliance_container")}),
        ("pr_win_core", None, {wf_path: inject_comment_in_job(workflow_text, "windows_pr_core_build")}),
        ("pr_linux_sec", None, {wf_path: inject_comment_in_job(workflow_text, "linux_secondary")}),
        ("pr_macos_build", None, {wf_path: inject_comment_in_job(workflow_text, "macos_build")}),
        ("pr_macos_clippy", None, {wf_path: inject_comment_in_job(workflow_text, "macos_clippy")}),
        ("pr_macos_pr_core_build", None, {wf_path: inject_comment_in_job(workflow_text, "macos_pr_core_build")}),
        ("fc_on_header", None, {wf_path: workflow_text.replace("  push:\n", "  push: # edited\n", 1)}),
        ("fc_concurrency_header", None, {wf_path: workflow_text.replace("concurrency:\n", "concurrency: # edited\n", 1)}),
        ("fc_scope_job", None, {wf_path: inject_comment_in_job(workflow_text, "scope")}),
        ("fc_scope_steps", None, {wf_path: workflow_text.replace("      - name: Draft PR fast-exit\n", "      - name: Draft PR fast-exit # edited\n", 1)}),
        ("fc_unmapped_job", None, {wf_path: workflow_text + "\n  brand_new_unmapped_job:\n    runs-on: ubuntu-latest\n"}),
        ("pr_pulumi_plus_bench", None, {wf_path: pulumi_wf, "crates/pqvcs-bench/src/lib.rs": "// bench change\n"}),
        ("pr_pulumi_plus_ci_scope", None, {wf_path: pulumi_wf, "scripts/ci-scope.sh": "#!/usr/bin/env bash\n# touched\n"}),
        ("pr_linux_automation", None, {wf_path: inject_comment_in_job(workflow_text, "linux_automation")}),
        ("base_pre_site", None, {wf_path: pre_site_workflow}),
        ("pr_add_site", "base_pre_site", {wf_path: workflow_text}),
        ("pr_scope_output", None, {wf_path: workflow_text.replace("      pulumi: ${{ steps.scope.outputs.pulumi }}\n", "", 1)}),
        ("fc_scope_permissions", None, {wf_path: workflow_text.replace("      actions: read\n", "      actions: read # edited\n", 1)}),
        ("fc_scope_skip_output", None, {wf_path: workflow_text.replace("      skip: ${{ steps.gate.outputs.skip }}\n", "      skip: ${{ steps.gate.outputs.skip }} # edited\n", 1)}),
        ("fc_scope_mismatched_key", None, {wf_path: workflow_text.replace("      pulumi: ${{ steps.scope.outputs.pulumi }}\n", "      pulumi: ${{ steps.scope.outputs.rust }}\n", 1)}),
        ("pr_win_sentry_wire", None, {wf_path: _remove_second_sentry_sidecar_env(workflow_text)}),
        ("fc_win_gate", None, {wf_path: inject_comment_in_job(workflow_text, "windows")}),
        ("fc_mac_gate", None, {wf_path: inject_comment_in_job(workflow_text, "macos")}),
        ("fc_lin_gate", None, {wf_path: inject_comment_in_job(workflow_text, "linux")}),
    ]

    marks: dict[str, int] = {}
    stream_parts: list[bytes] = []
    for idx, (label, parent_label, files) in enumerate(specs, 1):
        marks[label] = idx
        parent_ref = f":{marks[parent_label]}" if parent_label is not None else base_sha
        msg = f"edit {label}\n".encode("utf-8")
        stream_parts.append(
            f"commit refs/heads/wf-{label}\n"
            f"mark :{idx}\n"
            f"committer Scope Test <scope-test@example.invalid> {1700000000 + idx} +0000\n"
            f"data {len(msg)}\n".encode("utf-8")
        )
        stream_parts.append(msg)
        stream_parts.append(f"from {parent_ref}\n".encode("utf-8"))
        for rel_path, content in files.items():
            raw = content.encode("utf-8")
            stream_parts.append(f"M 100644 inline {rel_path}\ndata {len(raw)}\n".encode("utf-8"))
            stream_parts.append(raw)
            stream_parts.append(b"\n")
    stream_parts.append(b"done\n")

    proc = subprocess.run(
        ["git", "fast-import", "--quiet"],
        cwd=wf_repo,
        input=b"".join(stream_parts),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {proc.stderr.decode('utf-8', errors='replace')}")

    ref_proc = subprocess.run(
        ["git", "for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads/"],
        cwd=wf_repo,
        capture_output=True,
        text=True,
        check=True,
    )
    shas: dict[str, str] = {}
    for line in ref_proc.stdout.splitlines():
        ref_name, _, oid = line.partition(" ")
        if ref_name.startswith("wf-") and oid:
            shas[ref_name[3:]] = oid
    missing = [label for label, _, _ in specs if label not in shas]
    if missing:
        raise RuntimeError(f"Missing pre-committed workflow fixture branches: {missing!r}")
    return shas
