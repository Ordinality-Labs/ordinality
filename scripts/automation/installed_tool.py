"""Resolve helpers from the operator's PATH, never from the working tree."""

import os
from pathlib import Path


def installed_tool(name, *, suffix=".exe"):
    if os.name == "nt":
        name += suffix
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


def codex_command():
    try:
        return [installed_tool("codex")]
    except FileNotFoundError:
        if os.name != "nt":
            raise
    # Use the npm package's entry point directly, not the batch shim.
    prefix = Path(installed_tool("codex", suffix=".cmd")).parent
    script = prefix / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
    if not script.is_file() or prefix.resolve() not in script.resolve().parents:
        raise FileNotFoundError("Expected an installed Codex executable or npm package")
    return [installed_tool("node"), str(script)]
