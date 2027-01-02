"""Shared Git subprocess and staged-index helpers for repository guard scripts."""

from __future__ import annotations

import subprocess
import tomllib
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path


def git_run(
    args: list[str],
    cwd: Path | None = None,
    check: bool = True,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        check=check,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def resolve_repo_root(cwd: Path | None = None) -> Path:
    proc = git_run(["rev-parse", "--show-toplevel"], cwd=cwd, check=False)
    if proc.returncode == 0:
        top = proc.stdout.decode("utf-8", errors="surrogateescape").strip()
        if top:
            return Path(top)
    return cwd if cwd is not None else Path.cwd()


def list_staged_files(
    repo_root: Path,
    normalize: Callable[[str], str] | None = None,
) -> list[str]:
    proc = git_run(
        ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
        cwd=repo_root,
        check=True,
    )
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    entries = [entry for entry in raw.split("\x00") if entry]
    if normalize is not None:
        return [normalize(entry) for entry in entries]
    return entries


def normalize_rel_path(rel_path: str) -> str:
    return rel_path.replace("\\", "/")


def read_staged_blob(repo_root: Path, rel_path: str) -> bytes | None:
    proc = git_run(["show", f":{rel_path}"], cwd=repo_root, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def list_commit_files(repo_root: Path, rev: str) -> list[str] | None:
    proc = git_run(
        ["ls-tree", "-r", "-z", "--name-only", rev],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [normalize_rel_path(entry) for entry in raw.split("\x00") if entry]


def list_tracked_files(repo_root: Path) -> list[str]:
    files = list_commit_files(repo_root, "HEAD")
    return files if files is not None else []


def resolve_range_tip(repo_root: Path, rev_range: str) -> str | None:
    if not rev_range or rev_range.startswith("-"):
        return None
    if "..." in rev_range:
        left, right = rev_range.split("...", 1)
    elif ".." in rev_range:
        left, right = rev_range.split("..", 1)
    else:
        return None
    if not left.strip():
        return None
    tip = right.strip() or "HEAD"
    proc = git_run(
        ["rev-parse", "--verify", "--quiet", f"{tip}^{{commit}}"],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode != 0:
        return None
    resolved = proc.stdout.decode("utf-8", errors="replace").strip()
    return resolved or None


def collect_diff_targets(
    repo_root: Path,
    rev_ranges: list[str],
) -> list[tuple[str, str]] | None:
    if not rev_ranges:
        return None
    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rev_range in rev_ranges:
        tip_sha = resolve_range_tip(repo_root, rev_range)
        if tip_sha is None:
            return None
        proc = git_run(
            ["diff", "--name-only", "-z", "--diff-filter=ACMR", rev_range, "--"],
            cwd=repo_root,
            check=False,
        )
        if proc.returncode != 0:
            return None
        raw = proc.stdout.decode("utf-8", errors="surrogateescape")
        for entry in raw.split("\x00"):
            if not entry:
                continue
            rel_path = normalize_rel_path(entry)
            key = (tip_sha, rel_path)
            if key not in seen:
                seen.add(key)
                targets.append(key)
    return targets


def collect_deleted_targets(
    repo_root: Path,
    rev_ranges: list[str],
) -> list[tuple[str, str]] | None:
    if not rev_ranges:
        return None
    deleted: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rev_range in rev_ranges:
        tip_sha = resolve_range_tip(repo_root, rev_range)
        if tip_sha is None:
            return None
        proc = git_run(
            ["diff", "--name-only", "-z", "--no-renames", "--diff-filter=D", rev_range, "--"],
            cwd=repo_root,
            check=False,
        )
        if proc.returncode != 0:
            return None
        raw = proc.stdout.decode("utf-8", errors="surrogateescape")
        for entry in raw.split("\x00"):
            if not entry:
                continue
            rel_path = normalize_rel_path(entry)
            key = (tip_sha, rel_path)
            if key not in seen:
                seen.add(key)
                deleted.append(key)
    return deleted


def read_commit_blob(repo_root: Path, rev: str, rel_path: str) -> bytes | None:
    proc = git_run(["show", f"{rev}:{rel_path}"], cwd=repo_root, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def read_commit_blobs_batch(
    repo_root: Path,
    targets: list[tuple[str, str]],
) -> dict[tuple[str, str], bytes]:
    blobs: dict[tuple[str, str], bytes] = {}
    batch_items: list[tuple[tuple[str, str], bytes]] = []
    for tip_sha, rel_path in targets:
        if "\n" in rel_path or "\r" in rel_path:
            raw = read_commit_blob(repo_root, tip_sha, rel_path)
            if raw is not None:
                blobs[(tip_sha, rel_path)] = raw
            continue
        spec_bytes = f"{tip_sha}:{rel_path}".encode("utf-8", errors="surrogateescape")
        batch_items.append(((tip_sha, rel_path), spec_bytes))

    if not batch_items:
        return blobs

    stdin_payload = b"".join(spec + b"\n" for _, spec in batch_items)
    proc = git_run(
        ["cat-file", "--batch"],
        cwd=repo_root,
        check=False,
        input_bytes=stdin_payload,
    )
    if proc.returncode != 0:
        for key, _ in batch_items:
            raw = read_commit_blob(repo_root, key[0], key[1])
            if raw is not None:
                blobs[key] = raw
        return blobs

    stdout = proc.stdout
    pos = 0
    total_len = len(stdout)
    for key, spec_bytes in batch_items:
        if pos >= total_len:
            break
        nl_idx = stdout.find(b"\n", pos)
        if nl_idx == -1:
            break
        header = stdout[pos:nl_idx]
        pos = nl_idx + 1
        if (
            header == spec_bytes + b" missing"
            or header == spec_bytes + b" ambiguous"
            or header.endswith(b" missing")
        ):
            continue
        parts = header.decode("utf-8", errors="replace").split()
        if len(parts) != 3:
            break
        _, obj_type, size_str = parts
        try:
            size = int(size_str)
        except ValueError:
            break
        if pos + size > total_len:
            break
        raw = stdout[pos : pos + size]
        pos += size
        if pos < total_len and stdout[pos : pos + 1] == b"\n":
            pos += 1
        if obj_type == "blob":
            blobs[key] = raw

    return blobs


def resolve_comparison_ref(
    root: Path,
    requested: str | None,
    *,
    label: str = "ratchet",
) -> tuple[str | None, bool]:
    """Return a Git comparison commit and whether a shallow checkout lacks one."""
    if requested is not None:
        args = ["rev-parse", "--verify", "--end-of-options", f"{requested}^{{commit}}"]
        result = git_run(args, cwd=root, check=False)
        if result.returncode:
            raise ValueError(f"Cannot resolve {label} base ref {requested!r} in {root}")
        return result.stdout.decode().strip(), False
    if not (root / ".git").exists():
        return None, False
    for args in (
        ["merge-base", "HEAD", "refs/remotes/origin/main"],
        ["rev-parse", "--verify", "HEAD^1"],
    ):
        result = git_run(args, cwd=root, check=False)
        if not result.returncode:
            return result.stdout.decode().strip(), False
    shallow = git_run(["rev-parse", "--is-shallow-repository"], cwd=root, check=False)
    return None, shallow.stdout.strip() == b"true"


def list_changed_files_against_ref(root: Path, base_ref: str) -> set[str] | None:
    """Return normalized relative paths differing between `base_ref` and the working tree."""
    diff_proc = git_run(["diff", "--name-only", "-z", base_ref, "--"], cwd=root, check=False)
    if diff_proc.returncode != 0:
        return None
    changed = {
        normalize_rel_path(entry)
        for entry in diff_proc.stdout.decode("utf-8", errors="surrogateescape").split("\x00")
        if entry
    }
    untracked_proc = git_run(
        ["ls-files", "--others", "--exclude-standard", "-z"],
        cwd=root,
        check=False,
    )
    if untracked_proc.returncode == 0:
        changed.update(
            normalize_rel_path(entry)
            for entry in untracked_proc.stdout.decode("utf-8", errors="surrogateescape").split("\x00")
            if entry
        )
    return changed


def materialize_commit_tree(
    root: Path,
    base_ref: str,
    rel_paths: Sequence[str],
    dest: Path,
) -> None:
    """Write selected file blobs from `base_ref` into `dest` using a single batch read."""
    targets = [(base_ref, rel) for rel in sorted(set(rel_paths))]
    blobs = read_commit_blobs_batch(root, targets)
    for (_, rel), raw in blobs.items():
        out_path = dest / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw)


def check_section_cap_increases(
    section_name: str,
    current: Mapping[str, int],
    prior: Mapping[str, int],
    base_ref: str,
    *,
    unit: str = "",
    allowed_new_caps: Mapping[str, int] | None = None,
) -> list[str]:
    """Return violations for entries added or raised relative to `prior` at `base_ref`."""
    suffix = f" {unit}" if unit else ""
    violations: list[str] = []
    for key, cap in sorted(current.items()):
        if key not in prior:
            if allowed_new_caps is not None and key in allowed_new_caps and cap <= allowed_new_caps[key]:
                continue
            violations.append(
                f"{key}: new {section_name} entry (cap {cap}{suffix}) cannot be added relative to {base_ref}"
            )
        elif cap > prior[key]:
            violations.append(
                f"{key}: {section_name} cap increased from {prior[key]} to {cap}{suffix} relative to {base_ref}"
            )
    return violations


def prepare_base_ref_workspace(
    root: Path,
    base_ref: str,
    candidate_crates: set[str],
    dest: Path,
    extract_deps: Callable[[dict, dict[str, str]], set[str]],
) -> tuple[set[str], list[str] | None]:
    """Materialize the minimal `base_ref` Cargo workspace needed to audit `candidate_crates`.

    Returns `(checked_crates, target_paths)` where `target_paths` is `None` for a full
    workspace scan of `dest` or a list of scoped `Cargo.toml` paths for `audit_workspace`.
    """
    commit_files = list_commit_files(root, base_ref)
    if not commit_files:
        return set(), []
    toml_paths = [p for p in commit_files if p == "Cargo.toml" or p.endswith("/Cargo.toml")]
    toml_blobs = read_commit_blobs_batch(root, [(base_ref, p) for p in toml_paths])
    root_raw = toml_blobs.get((base_ref, "Cargo.toml"))
    if root_raw is None:
        return set(), []
    ws = tomllib.loads(root_raw.decode("utf-8")).get("workspace", {})
    ws_deps = ws.get("dependencies", {})
    ws_dep_map = {
        k: v["package"]
        for k, v in (ws_deps.items() if isinstance(ws_deps, dict) else ())
        if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("package"), str)
    }
    member_dirs: dict[str, str] = {}
    crate_deps: dict[str, set[str]] = {}
    for member in ws.get("members", []):
        m_raw = toml_blobs.get((base_ref, f"{member}/Cargo.toml"))
        if m_raw is None:
            continue
        manifest = tomllib.loads(m_raw.decode("utf-8"))
        name = manifest.get("package", {}).get("name")
        if isinstance(name, str):
            member_dirs[name] = member.rstrip("/")
            crate_deps[name] = extract_deps(manifest, ws_dep_map)
    changed = list_changed_files_against_ref(root, base_ref)
    full_diff = (
        changed is None
        or "Cargo.toml" in changed
        or any(p.startswith("examples/") for p in changed)
    )
    needed = set(candidate_crates)
    if not full_diff and changed is not None:
        affected: set[str] = set()
        for rel in changed:
            if not (rel.endswith(".rs") or rel.endswith("Cargo.toml")):
                continue
            for name, mdir in member_dirs.items():
                if rel == f"{mdir}/Cargo.toml" or rel.startswith(f"{mdir}/"):
                    affected.add(name)
                    affected.update(crate_deps.get(name, ()))
        needed &= affected
    if not needed:
        return set(), []
    full_scan = len(member_dirs) <= 8
    scan_crates = set(member_dirs) if full_scan else set(needed)
    if not full_scan:
        for name, deps in crate_deps.items():
            if deps & needed:
                scan_crates.add(name)
    scan_prefixes = tuple(f"{member_dirs[n]}/" for n in scan_crates if n in member_dirs)
    rel_paths = list(toml_paths)
    for p in commit_files:
        if p.endswith(".rs") and (p.startswith("examples/") or p.startswith(scan_prefixes)):
            rel_paths.append(p)
    materialize_commit_tree(root, base_ref, rel_paths, dest)
    target_paths = (
        None
        if full_scan
        else [f"{member_dirs[n]}/Cargo.toml" for n in needed if n in member_dirs]
    )
    return needed, target_paths


def ratchet_visibility_caps(
    root: Path,
    baseline_path: Path,
    base_ref: str,
    baseline: Mapping[str, Mapping[str, int]],
    audits: Mapping[str, object],
    *,
    parse_baseline: Callable[[bytes, Path], dict[str, dict[str, int]]],
    extract_deps: Callable[[dict, dict[str, str]], set[str]],
    audit_fn: Callable[..., dict[str, object]],
    jobs: int | None = None,
    explicit_base_ref: bool = True,
) -> tuple[dict[str, dict[str, int]], list[str]]:
    """Compute effective visibility caps against `base_ref` and reject cap increases."""
    import tempfile

    baseline_rel = baseline_path.relative_to(root).as_posix()
    prior_data = read_commit_blob(root, base_ref, baseline_rel)
    if prior_data is None:
        if explicit_base_ref:
            raise ValueError(f"Baseline {baseline_rel} not found at {base_ref}")
        return {k: dict(v) for k, v in baseline.items()}, []
    prior = parse_baseline(prior_data, baseline_path)
    cap_violations: list[str] = []
    for name, entry in sorted(baseline.items()):
        prior_cap = prior.get(name, {}).get("unreferenced_pub", 0)
        if entry["unreferenced_pub"] > prior_cap:
            cap_violations.append(
                f"{name}: visibility baseline cap increased from {prior_cap} to "
                f"{entry['unreferenced_pub']} relative to {base_ref}"
            )
    effective = {k: dict(v) for k, v in baseline.items()}
    candidates = {
        name
        for name, audit in audits.items()
        if name in effective
        and 0 < getattr(audit, "unreferenced_pub") <= effective[name]["unreferenced_pub"]
    }
    if candidates:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            checked, target_paths = prepare_base_ref_workspace(
                root, base_ref, candidates, tmp_root, extract_deps
            )
            base_audits = (
                {}
                if target_paths == []
                else audit_fn(tmp_root, jobs=jobs, paths=target_paths)
            )
            for name in checked:
                base_unref = (
                    getattr(base_audits[name], "unreferenced_pub")
                    if name in base_audits
                    else 0
                )
                effective[name]["unreferenced_pub"] = min(
                    effective[name]["unreferenced_pub"], base_unref
                )
    return effective, cap_violations
