"""Fast TOML-based workspace member discovery for explicit `check_fmt.py` paths."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]


def _find_workspace_root_from_toml(
    workspace_dir: Path,
) -> tuple[Path, dict[str, object]] | None:
    if tomllib is None:
        return None
    start = workspace_dir.resolve()
    for candidate in (start, *start.parents):
        manifest = candidate / "Cargo.toml"
        if not manifest.is_file():
            continue
        try:
            parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            return None
        if isinstance(parsed, dict) and isinstance(parsed.get("workspace"), dict):
            return candidate, parsed
    return None


def _expand_workspace_member_dirs(
    workspace_root: Path,
    root_toml: dict[str, object],
) -> list[Path] | None:
    ws = root_toml.get("workspace")
    if not isinstance(ws, dict):
        return None
    raw_members = ws.get("members")
    raw_exclude = ws.get("exclude", [])
    if not isinstance(raw_members, list) or not isinstance(raw_exclude, list):
        return None

    excluded_dirs: list[Path] = []
    for pat in raw_exclude:
        if not isinstance(pat, str) or not pat.strip():
            return None
        if any(ch in pat for ch in "*?["):
            excluded_dirs.extend(p.resolve() for p in workspace_root.glob(pat))
        else:
            excluded_dirs.append((workspace_root / pat).resolve())

    def is_excluded(resolved_dir: Path) -> bool:
        return any(
            resolved_dir == ex or ex in resolved_dir.parents for ex in excluded_dirs
        )

    member_dirs: dict[str, Path] = {}
    if isinstance(root_toml.get("package"), dict):
        member_dirs[workspace_root.as_posix()] = workspace_root

    for pat in raw_members:
        if not isinstance(pat, str) or not pat.strip():
            return None
        if any(ch in pat for ch in "*?["):
            for matched in workspace_root.glob(pat):
                if not matched.is_dir():
                    continue
                resolved = matched.resolve()
                if not is_excluded(resolved) and (resolved / "Cargo.toml").is_file():
                    member_dirs[resolved.as_posix()] = resolved
        else:
            resolved = (workspace_root / pat).resolve()
            if is_excluded(resolved):
                continue
            if not (resolved / "Cargo.toml").is_file():
                return None
            member_dirs[resolved.as_posix()] = resolved

    if not member_dirs:
        return None
    return sorted(
        member_dirs.values(),
        key=lambda p: (-len(p.parts), p.as_posix()),
    )


def _parse_member_edition_from_toml(
    member_dir: Path,
    workspace_edition: str | None,
) -> tuple[str, str] | None:
    if tomllib is None:
        return None
    manifest = member_dir / "Cargo.toml"
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    pkg = data.get("package")
    if not isinstance(pkg, dict):
        return None
    name = pkg.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    raw_edition = pkg.get("edition")
    if isinstance(raw_edition, str) and raw_edition.strip():
        edition = raw_edition.strip()
    elif isinstance(raw_edition, dict) and raw_edition.get("workspace") is True:
        if isinstance(workspace_edition, str) and workspace_edition.strip():
            edition = workspace_edition.strip()
        else:
            return None
    else:
        return None
    return name, edition


def try_discover_explicit_rust_files_from_toml(
    workspace_dir: Path,
    paths: list[str],
    *,
    make_member: Callable[[str, str, Path], object],
    discover_files: Callable[[Path, list[object], list[str]], dict[str, list[tuple[str, int]]]],
) -> tuple[Path, dict[str, list[tuple[str, int]]]] | None:
    """Resolve explicit `.rs`/directory paths via workspace TOML without `cargo metadata`."""
    found = _find_workspace_root_from_toml(workspace_dir)
    if found is None:
        return None
    workspace_root, root_toml = found
    candidate_dirs = _expand_workspace_member_dirs(workspace_root, root_toml)
    if candidate_dirs is None:
        return None

    ws = root_toml.get("workspace")
    ws_pkg = ws.get("package") if isinstance(ws, dict) else None
    ws_edition = ws_pkg.get("edition") if isinstance(ws_pkg, dict) else None
    if not isinstance(ws_edition, str):
        ws_edition = None

    candidate_prefixes = [
        (member_dir, f"{member_dir.as_posix().rstrip('/')}/")
        for member_dir in candidate_dirs
    ]
    needed_dirs: set[Path] = set()
    has_dir_arg = False
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = workspace_root / candidate
        if not candidate.exists():
            raise FileNotFoundError(f"path not found: {raw}")
        if candidate.is_dir():
            has_dir_arg = True
            break
        if candidate.is_file() and candidate.suffix == ".rs":
            resolved_posix = candidate.resolve().as_posix()
            for member_dir, pkg_prefix in candidate_prefixes:
                if resolved_posix.startswith(pkg_prefix):
                    rel_to_member = resolved_posix[len(pkg_prefix) :]
                    if "target" not in rel_to_member.split("/"):
                        needed_dirs.add(member_dir)
                    break

    dirs_to_parse = (
        candidate_dirs
        if has_dir_arg
        else sorted(needed_dirs, key=lambda p: (-len(p.parts), p.as_posix()))
    )
    members: list[object] = []
    for member_dir in dirs_to_parse:
        parsed = _parse_member_edition_from_toml(member_dir, ws_edition)
        if parsed is None:
            return None
        name, edition = parsed
        members.append(make_member(name, edition, member_dir))

    files_by_edition = discover_files(workspace_root, members, paths)
    return workspace_root, files_by_edition
