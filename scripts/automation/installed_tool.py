"""Resolve helpers from the operator's PATH, never from the working tree."""

import os
from pathlib import Path


def installed_tool(name):
    if os.name == "nt":
        name += ".cmd" if name == "codex" else ".exe"
    cwd = Path.cwd().resolve()
    root = next((p for p in (cwd, *cwd.parents) if (p / ".git").exists()
                 or (p / ".jj").exists()), cwd)
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute() or root in (directory, *directory.parents):
            continue
        candidate = directory / name
        if not candidate.is_file():
            continue
        resolved = candidate.resolve()
        if root not in resolved.parents and os.access(resolved, os.X_OK):
            # Preserve the installed name for symlinked multicall binaries.
            return str(candidate)
    raise FileNotFoundError(f"Install {name} on PATH outside the checkout")
