"""Shared offline test helpers for scripts/stitch_loop_sync.py unit tests."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def _sample_spannercg() -> dict[str, object]:
    return {
        "repo": "Ordinality-Labs/ordinality",
        "project": "ordinality-spannercg",
        "instance": "spannercg-free",
        "status": "ready",
        "files": 741,
        "nodes": 39700,
        "edges": 195000,
        "references_resolved_pct": 99.2,
    }


def _init_mini_git_repo(base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    (base / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nmembers = ["crates/pqvcs-kernel"]\n',
        encoding="utf-8",
    )
    (base / "crates" / "pqvcs-kernel").mkdir(parents=True, exist_ok=True)
    (base / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (base / "spannercg.json").write_text('{"exclude": ["Cargo.lock"]}\n', encoding="utf-8")
    ctx_dir = base / "docs" / "agent-context"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    (ctx_dir / "architecture.md").write_text(
        "# Workspace architecture\n\n## Crates\n\n- `crates/pqvcs-kernel/` - kernel.\n\n## Entry points\n",
        encoding="utf-8",
    )
    (ctx_dir / "conventions.md").write_text("# Conventions\n", encoding="utf-8")

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test-bot@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test-bot@users.noreply.github.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=str(base), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "add", "."], cwd=str(base), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=str(base),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return base
