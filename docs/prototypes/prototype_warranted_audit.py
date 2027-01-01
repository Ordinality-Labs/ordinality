"""Warranted proof verification audit helpers for Ordinality prototypes."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import re
import shlex


def collect_warranted_proof_paths(prototype_dir: Path) -> set[str]:
    """Discover warranted `.ocp` proof bundle paths declared in prototype fixture JS files."""
    warranted: set[str] = set()
    for path in sorted(prototype_dir.glob("*.js")):
        if not (path.name.startswith("fixtures-") or path.name.startswith("repo-fixtures-")):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in re.finditer(r"""filePath\s*:\s*['"]([^'"]+\.ocp)['"]""", text):
            file_path = match.group(1)
            window = text[match.start() : min(len(text), match.start() + 3000)]
            next_fp = re.search(r"""filePath\s*:\s*['"][^'"]+\.ocp['"]""", window[len(match.group(0)) :])
            if next_fp:
                window = window[: len(match.group(0)) + next_fp.start()]
            acw_match = re.search(r"""acwId\s*:\s*['"]([^'"]+)['"]""", window)
            if acw_match and acw_match.group(1) != "human-direct-sign":
                warranted.add(file_path)
                continue
            warranted_bool = re.search(r"""\bwarranted\s*:\s*(true|false)\b""", window)
            if warranted_bool and warranted_bool.group(1) == "true":
                warranted.add(file_path)
    return warranted


def audit_warranted_proof_verify_commands(
    prototype_dir: Path,
    *,
    collect_files: Callable[[Path, tuple[str, ...]], list[Path]],
    scan_extensions: tuple[str, ...],
    extract_commands: Callable[[Path, str], list[tuple[int, str]]],
) -> dict[str, object]:
    """Require --evaluation-time on interactive prototype `ord proof verify` commands targeting warranted bundles."""
    warranted_paths = collect_warranted_proof_paths(prototype_dir)
    errors: list[dict[str, object]] = []
    if not warranted_paths:
        return {"passed": True, "warranted_paths": [], "error_count": 0, "errors": errors}

    for path in collect_files(prototype_dir, scan_extensions):
        if path.suffix.lower() == ".md" or path.name in {"TryIt.html", "HowItWorks.html", "Home.html"}:
            continue
        rel = path.relative_to(prototype_dir).as_posix()
        for line_no, cmd in extract_commands(path, path.read_text(encoding="utf-8")):
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                tokens = cmd.split()
            if len(tokens) < 4 or tokens[0] != "ord" or tokens[1] != "proof" or tokens[2] != "verify":
                continue
            if "-h" in tokens or "--help" in tokens:
                continue
            targets_warranted = any(tok in warranted_paths for tok in tokens[3:])
            if not targets_warranted:
                continue
            has_eval_time = any(
                tok == "--evaluation-time" or tok.startswith("--evaluation-time=") for tok in tokens[3:]
            )
            if not has_eval_time:
                errors.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "command": cmd,
                        "error": f"warranted `ord proof verify` requires `--evaluation-time` in `{cmd}`",
                    }
                )
    return {
        "passed": len(errors) == 0,
        "warranted_paths": sorted(warranted_paths),
        "error_count": len(errors),
        "errors": errors,
    }
