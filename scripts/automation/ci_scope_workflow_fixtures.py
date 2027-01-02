"""Pre-committed read-only `.github/workflows/check.yml` edit fixtures for CI scope tests."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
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
            # 3-line block in non-Rust branch (indent 12) or 4-line block in Rust branch (indent 10).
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


def _remove_second_occurrence(text: str, needle: str) -> str:
    first_idx = text.index(needle)
    second_idx = text.index(needle, first_idx + 1)
    return text[:second_idx] + text[second_idx + len(needle) :]


def build_check_workflow_pr_shas(
    wf_repo: Path,
    base_sha: str,
    workflow_text: str,
    git_fn: Callable[..., str],
) -> dict[str, str]:
    """Pre-commit read-only workflow edit branches on `wf_repo` via `git fast-import`."""
    wf_rel = ".github/workflows/check.yml"
    stream: list[bytes] = []
    labels: list[str] = []

    def _emit_commit(
        label: str,
        parent_ref: str,
        new_wf_text: str | None = None,
        extra_files: dict[str, str] | None = None,
        *,
        mark: str | None = None,
    ) -> None:
        labels.append(label)
        msg = f"wf-fixture {label}\n".encode("utf-8")
        stream.append(f"commit refs/heads/wf-{label}\n".encode("utf-8"))
        if mark is not None:
            stream.append(f"mark {mark}\n".encode("utf-8"))
        stream.append(b"committer Scope Test <scope-test@example.invalid> 1700000000 +0000\n")
        stream.append(f"data {len(msg)}\n".encode("utf-8"))
        stream.append(msg)
        stream.append(f"from {parent_ref}\n".encode("utf-8"))
        if new_wf_text is not None:
            wf_bytes = new_wf_text.encode("utf-8")
            stream.append(f"M 100644 inline {wf_rel}\ndata {len(wf_bytes)}\n".encode("utf-8"))
            stream.append(wf_bytes)
            stream.append(b"\n")
        for rel_path, content in (extra_files or {}).items():
            file_bytes = content.encode("utf-8")
            stream.append(f"M 100644 inline {rel_path}\ndata {len(file_bytes)}\n".encode("utf-8"))
            stream.append(file_bytes)
            stream.append(b"\n")

    _emit_commit("advanced_main", base_sha, extra_files={"README.md": "main advanced\n"})

    pulumi_text = inject_comment_in_job(workflow_text, "linux_pulumi")
    fixtures: tuple[tuple[str, str, dict[str, str] | None], ...] = (
        ("pulumi", pulumi_text, None),
        ("appliance", inject_comment_in_job(workflow_text, "linux_appliance_container"), None),
        ("win_core", inject_comment_in_job(workflow_text, "windows_pr_core_build"), None),
        ("linux_sec", inject_comment_in_job(workflow_text, "linux_secondary"), None),
        ("macos_build", inject_comment_in_job(workflow_text, "macos_build"), None),
        ("macos_clippy", inject_comment_in_job(workflow_text, "macos_clippy"), None),
        ("macos_pr_core_build", inject_comment_in_job(workflow_text, "macos_pr_core_build"), None),
        ("fc_on_header", workflow_text.replace("  push:\n", "  push: # edited\n", 1), None),
        ("fc_concurrency_header", workflow_text.replace("concurrency:\n", "concurrency: # edited\n", 1), None),
        ("fc_scope_job", inject_comment_in_job(workflow_text, "scope"), None),
        (
            "fc_scope_steps",
            workflow_text.replace("      - name: Draft PR fast-exit\n", "      - name: Draft PR fast-exit # edited\n", 1),
            None,
        ),
        (
            "fc_unmapped_job",
            workflow_text + "\n  brand_new_unmapped_job:\n    runs-on: ubuntu-latest\n",
            None,
        ),
        ("pulumi_plus_bench", pulumi_text, {"crates/pqvcs-bench/src/lib.rs": "// bench change\n"}),
        ("pulumi_plus_ci_scope", pulumi_text, {"scripts/ci-scope.sh": "#!/usr/bin/env bash\n# touched\n"}),
        ("linux_automation", inject_comment_in_job(workflow_text, "linux_automation"), None),
        ("scope_output_pulumi", workflow_text.replace("      pulumi: ${{ steps.scope.outputs.pulumi }}\n", "", 1), None),
        ("fc_scope_permissions", workflow_text.replace("      actions: read\n", "      actions: read # edited\n", 1), None),
        (
            "fc_scope_skip_output",
            workflow_text.replace(
                "      skip: ${{ steps.gate.outputs.skip }}\n",
                "      skip: ${{ steps.gate.outputs.skip }} # edited\n",
                1,
            ),
            None,
        ),
        (
            "fc_scope_mismatched_key",
            workflow_text.replace(
                "      pulumi: ${{ steps.scope.outputs.pulumi }}\n",
                "      pulumi: ${{ steps.scope.outputs.rust }}\n",
                1,
            ),
            None,
        ),
        (
            "win_sentry_wire",
            _remove_second_occurrence(
                workflow_text,
                "          SCOPE_SENTRY_SIDECAR: ${{ needs.scope.outputs.sentry_sidecar }}\n",
            ),
            None,
        ),
        ("fc_win_gate", inject_comment_in_job(workflow_text, "windows"), None),
        ("fc_mac_gate", inject_comment_in_job(workflow_text, "macos"), None),
        ("fc_lin_gate", inject_comment_in_job(workflow_text, "linux"), None),
    )
    for label, text, extra in fixtures:
        _emit_commit(label, base_sha, text, extra)

    pre_site_workflow = remove_site_wiring_from_check_yml(workflow_text)
    if pre_site_workflow == workflow_text:
        raise ValueError("remove_site_wiring_from_check_yml produced no diff")
    _emit_commit("pre_site_base", base_sha, pre_site_workflow, mark=":1")
    _emit_commit("pre_site_head", ":1", workflow_text)
    stream.append(b"done\n")

    proc = subprocess.run(
        ["git", "-c", "core.fsync=none", "-c", "pack.compression=1", "fast-import", "--quiet", "--done", "--depth=1"],
        cwd=wf_repo,
        input=b"".join(stream),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {proc.stderr.decode('utf-8', errors='replace')}")

    resolved = git_fn(wf_repo, "rev-parse", *(f"refs/heads/wf-{label}" for label in labels)).splitlines()
    return dict(zip(labels, resolved, strict=True))


def build_treeless_remote_fixture(
    remote: Path,
    base_sha: str,
    git_fn: Callable[..., str],
) -> dict[str, object]:
    """Configure a read-only treeless remote repo with PR, push, and zero-file merge branches."""
    with (remote / ".git" / "config").open("a", encoding="utf-8") as cfg:
        cfg.write(
            "\n[uploadpack]\n\tallowFilter = true\n"
            "\tallowAnySHA1InWant = true\n\tallowReachableSHA1InWant = true\n"
        )
    pr_paths = ["crates/pqvcs-bench/src/f0.rs", "crates/pqvcs-bench/src/extra.rs"]
    stream: list[bytes] = []

    def _emit(
        ref: str,
        parent: str,
        msg: str,
        files: dict[str, str | None],
        *,
        mark: str | None = None,
        merge: str | None = None,
    ) -> None:
        msg_bytes = f"{msg}\n".encode("utf-8")
        stream.append(f"commit {ref}\n".encode("utf-8"))
        if mark is not None:
            stream.append(f"mark {mark}\n".encode("utf-8"))
        stream.append(b"committer Scope Test <scope-test@example.invalid> 1700000000 +0000\n")
        stream.append(f"data {len(msg_bytes)}\n".encode("utf-8"))
        stream.append(msg_bytes)
        stream.append(f"from {parent}\n".encode("utf-8"))
        if merge is not None:
            stream.append(f"merge {merge}\n".encode("utf-8"))
        for rel_path, content in files.items():
            if content is None:
                stream.append(f"D {rel_path}\n".encode("utf-8"))
            else:
                data = content.encode("utf-8")
                stream.append(f"M 100644 inline {rel_path}\ndata {len(data)}\n".encode("utf-8"))
                stream.append(data)
                stream.append(b"\n")

    _emit("refs/heads/pr-large", base_sha, "first pr commit", {pr_paths[0]: "// bulk\n"}, mark=":1")
    _emit("refs/heads/pr-large", ":1", "second pr commit", {pr_paths[1]: "// extra\n"}, mark=":2")
    _emit("refs/heads/pr-large", ":2", "newer commit after rerun", {".github/workflows/check.yml": "name: newer\n"})
    _emit("refs/heads/push-large", base_sha, "bulk docs 1", {"docs/bulk/d0.md": "doc\n"}, mark=":3")
    _emit("refs/heads/push-large", ":3", "bulk docs 2", {"docs/bulk/d1.md": "doc\n"})
    _emit("refs/heads/noop-branch", base_sha, "add temp", {"temp.txt": "temp\n"}, mark=":4")
    _emit("refs/heads/noop-branch", ":4", "remove temp", {"temp.txt": None}, mark=":5")
    _emit("refs/heads/zero-main", base_sha, "zero-file merge", {}, merge=":5")
    stream.append(b"done\n")

    proc = subprocess.run(
        ["git", "fast-import", "--quiet", "--done"],
        cwd=remote,
        input=b"".join(stream),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {proc.stderr.decode('utf-8', errors='replace')}")

    resolved = git_fn(
        remote,
        "rev-parse",
        "refs/heads/pr-large^",
        "refs/heads/push-large",
        "refs/heads/zero-main",
        f"{base_sha}^{{tree}}",
        "refs/heads/zero-main^{tree}",
    ).splitlines()
    pr_head, push_head, zero_head, base_tree_sha, zero_tree_sha = resolved
    if base_tree_sha != zero_tree_sha:
        raise AssertionError("zero-file merge tree mismatch")
    return {
        "remote_base_sha": base_sha,
        "pr_head": pr_head,
        "pr_paths": pr_paths,
        "push_head": push_head,
        "zero_head": zero_head,
        "zero_tree_sha": base_tree_sha,
    }


WORKSPACE_PR_FIXTURES: tuple[tuple[str, dict[str, str]], ...] = (
    ("sim_tests_only", {"crates/pqvcs-server-sim/tests/pr545.rs": "// change sim_tests_only\n"}),
    ("sim_tests_plus_ci_scope_fails_closed", {"crates/pqvcs-server-sim/tests/pr545.rs": "// fc\n", "scripts/ci_scope_graph.py": "# fc\n"}),
    ("root_cargo_toml", {}),  # populated dynamically with root_cargo + "\n# touch\n"
    ("static_only", {"scripts/file-size-ratchet-baseline.json": "{}\n"}),
    ("static_plus_crate", {"scripts/file-size-ratchet-baseline.json": "{}\n", "crates/pqvcs-bench/src/lib.rs": "// bench\n"}),
    ("sidecar_cargo", {"sidecars/sentry-telemetry/Cargo.toml": '[package]\nname = "sentry-telemetry"\n'}),
    ("kernel_src", {"crates/pqvcs-kernel/src/lib.rs": "// kernel\n"}),
    ("proof_verifier_src", {"crates/pqvcs-proof-verifier/src/lib.rs": "// verifier\n"}),
    ("kernel_tests_only", {"crates/pqvcs-kernel/tests/example.rs": "// kernel test\n"}),
    ("cli_tests_only", {"crates/pqvcs-cli/tests/smoke.rs": "// cli test\n"}),
    ("bench_plus_fetch_release", {"crates/pqvcs-bench/src/lib.rs": "// bench\n", "scripts/fetch-release-binary.sh": "#!/bin/sh\n"}),
)


def build_workspace_pr_shas(
    ws_repo: Path, base_sha: str, root_cargo_bytes: bytes, git_fn: Callable[..., str]
) -> dict[str, str]:
    root_cargo = root_cargo_bytes.decode("utf-8")
    stream: list[bytes] = []
    labels: list[str] = []
    for label, files in WORKSPACE_PR_FIXTURES:
        effective_files = (
            {"Cargo.toml": root_cargo + "\n# touch\n"} if label == "root_cargo_toml" else files
        )
        labels.append(label)
        msg = f"{label}\n".encode("utf-8")
        stream.extend(
            [
                f"commit refs/heads/pr-{label}\n".encode("utf-8"),
                b"committer Scope Test <scope-test@example.invalid> 1700000000 +0000\n",
                f"data {len(msg)}\n".encode("utf-8"),
                msg,
                f"from {base_sha}\n".encode("utf-8"),
            ]
        )
        for rel_path, content in effective_files.items():
            file_bytes = content.encode("utf-8")
            stream.extend(
                [f"M 100644 inline {rel_path}\ndata {len(file_bytes)}\n".encode("utf-8"), file_bytes, b"\n"]
            )
    stream.append(b"done\n")
    proc = subprocess.run(
        ["git", "fast-import", "--quiet", "--done"],
        cwd=ws_repo,
        input=b"".join(stream),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {proc.stderr.decode('utf-8', errors='replace')}")
    resolved = git_fn(ws_repo, "rev-parse", *(f"refs/heads/pr-{label}" for label in labels)).splitlines()
    return dict(zip(labels, resolved, strict=True))
