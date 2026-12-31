#!/usr/bin/env python3
"""Staged Rust file rustfmt --check runner invoked by .githooks/pre-commit.

Exit codes:
  0: All staged .rs files are formatted (or no staged .rs files exist).
  1: One or more staged .rs files failed rustfmt --check.
  2: Fast-path preconditions were not met; caller should fall back to full
     cargo fmt --check.
"""

from __future__ import annotations

import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import tomllib
except ImportError:
    tomllib = None

RUSTFMT_CONFIGS = {"rustfmt.toml", ".rustfmt.toml"}
SUPPORTED_EDITIONS = {"2015", "2018", "2021", "2024"}
TARGET_TABLES = ("lib", "bin", "example", "test", "bench")
RISKY_RUSTFMT_KEYS = {
    "ignore",
    "skip_children",
    "disable_all_formatting",
    "unstable_features",
    "edition",
}
DEFAULT_MAX_CMD_CHARS = 24_000


def balance_buckets(files_with_sizes, bucket_count):
    if not files_with_sizes:
        return []
    num_buckets = max(1, min(bucket_count, len(files_with_sizes)))
    ordered = sorted(files_with_sizes, key=lambda item: (-item[1], item[0]))
    buckets = [[] for _ in range(num_buckets)]
    loads = [0] * num_buckets
    for rel_path, size_bytes in ordered:
        lightest_idx = min(range(num_buckets), key=lambda idx: (loads[idx], idx))
        buckets[lightest_idx].append(rel_path)
        loads[lightest_idx] += size_bytes
    return [bucket for bucket in buckets if bucket]


def arg_cmd_len(arg):
    # Account for separating space and potential quoting on Windows.
    return len(arg) + 3


def chunk_bucket(base_cmd, files, max_cmd_chars=DEFAULT_MAX_CMD_CHARS):
    if not files:
        return []
    base_len = sum(arg_cmd_len(arg) for arg in base_cmd)
    chunks = []
    current_chunk = []
    current_len = base_len
    for rel_path in files:
        al = arg_cmd_len(rel_path)
        if current_chunk and current_len + al > max_cmd_chars:
            chunks.append(current_chunk)
            current_chunk = [rel_path]
            current_len = base_len + al
        else:
            current_chunk.append(rel_path)
            current_len += al
    if current_chunk:
        chunks.append(current_chunk)
    return chunks


def build_tmp_prefixes(tmp_dir):
    candidates = set()
    for root in (tmp_dir, os.path.realpath(tmp_dir)):
        raw = root.rstrip("/\\")
        if not raw:
            continue
        posix = raw.replace("\\", "/")
        for base in (raw, posix):
            candidates.add(base + os.sep)
            candidates.add(base + "/")
            if os.name == "nt":
                candidates.add("\\\\?\\" + base + "\\")
                candidates.add("//?/" + base + "/")
    return sorted(candidates, key=len, reverse=True)


def remap_tmp_paths(text, prefixes):
    for prefix in prefixes:
        text = text.replace(prefix, "")
    return text


def resolve_rustfmt_binary(env=None):
    search_path = env.get("PATH") if env is not None else None
    rustfmt_in_path = shutil.which("rustfmt", path=search_path)
    rustup_in_path = shutil.which("rustup", path=search_path)
    if rustfmt_in_path and rustup_in_path:
        try:
            if os.path.dirname(os.path.realpath(rustfmt_in_path)) == os.path.dirname(
                os.path.realpath(rustup_in_path)
            ):
                proc = subprocess.run(
                    [rustup_in_path, "which", "rustfmt"],
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                if proc.returncode == 0:
                    candidate = proc.stdout.strip()
                    if candidate and os.path.isfile(candidate):
                        return candidate
        except OSError:
            pass
    return rustfmt_in_path


def resolve_worker_count(env=None):
    source = os.environ if env is None else env
    override = source.get("ORD_PRE_COMMIT_RUSTFMT_WORKERS", "").strip()
    if override:
        try:
            parsed = int(override)
            if parsed >= 1:
                return parsed
        except ValueError:
            pass
    return os.cpu_count() or 1


def validate_rustfmt_config_bytes(raw):
    if tomllib is None:
        return False
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    for key, value in data.items():
        if key in RISKY_RUSTFMT_KEYS:
            return False
        if not isinstance(value, (str, int, float, bool)):
            return False
    return True


def check_manifest_bytes(raw, is_root):
    if tomllib is not None:
        try:
            data = tomllib.loads(raw.decode("utf-8"))
        except Exception:
            return False, set(), False, None
        lib = data.get("lib")
        if isinstance(lib, dict) and "edition" in lib:
            return False, set(), False, None
        for target_key in ("bin", "example", "test", "bench"):
            targets = data.get(target_key)
            if isinstance(targets, list):
                for target in targets:
                    if isinstance(target, dict) and "edition" in target:
                        return False, set(), False, None
            elif isinstance(targets, dict) and "edition" in targets:
                return False, set(), False, None

        editions = set()
        ws_edition = None
        ws = data.get("workspace")
        ws_pkg = ws.get("package") if isinstance(ws, dict) else None
        if isinstance(ws_pkg, dict) and "edition" in ws_pkg:
            ed = ws_pkg["edition"]
            if not isinstance(ed, str) or ed not in SUPPORTED_EDITIONS:
                return False, set(), False, None
            editions.add(ed)
            if is_root:
                ws_edition = ed

        inherits_ws = False
        pkg = data.get("package")
        if isinstance(pkg, dict):
            if "edition" not in pkg:
                return False, set(), False, None
            ed = pkg["edition"]
            if isinstance(ed, str):
                if ed not in SUPPORTED_EDITIONS:
                    return False, set(), False, None
                editions.add(ed)
            elif isinstance(ed, dict) and ed == {"workspace": True}:
                inherits_ws = True
            else:
                return False, set(), False, None
        return True, editions, inherits_ws, ws_edition

    try:
        text = raw.decode("utf-8")
    except Exception:
        return False, set(), False, None
    section = ""
    has_package = False
    pkg_edition_seen = False
    inherits_ws = False
    editions = set()
    ws_edition = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip()
            if section == "package":
                has_package = True
            continue
        if section in TARGET_TABLES and re.match(r"^edition(\.workspace)?\s*=", line):
            return False, set(), False, None
        if section == "workspace.package" and re.match(r"^edition\s*=", line):
            match = re.match(r'^edition\s*=\s*["\'](\d{4})["\']$', line)
            if not match or match.group(1) not in SUPPORTED_EDITIONS:
                return False, set(), False, None
            editions.add(match.group(1))
            if is_root:
                ws_edition = match.group(1)
        elif section == "package" and re.match(r"^edition(\.workspace)?\s*=", line):
            pkg_edition_seen = True
            match = re.match(r'^edition\s*=\s*["\'](\d{4})["\']$', line)
            if match and match.group(1) in SUPPORTED_EDITIONS:
                editions.add(match.group(1))
            elif re.match(r"^edition\.workspace\s*=\s*true$", line) or re.match(
                r"^edition\s*=\s*\{\s*workspace\s*=\s*true\s*\}$", line
            ):
                inherits_ws = True
            else:
                return False, set(), False, None
    if has_package and not pkg_edition_seen:
        return False, set(), False, None
    return True, editions, inherits_ws, ws_edition


def main(cwd=None, env=None, stdout=None, stderr=None):
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    base_dir = "." if cwd is None else os.fspath(cwd)

    diff_res = subprocess.run(
        [
            "git",
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-renames",
            "--diff-filter=ACMRD",
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
    )
    if diff_res.returncode != 0:
        return 2

    parts = diff_res.stdout.split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    if len(parts) % 2 != 0:
        return 2

    staged_rs = []
    staged_manifests = set()
    for idx in range(0, len(parts), 2):
        meta = parts[idx].decode("utf-8", errors="replace")
        try:
            rel_path = parts[idx + 1].decode("utf-8")
        except UnicodeDecodeError:
            return 2
        fields = meta.lstrip(":").split()
        if len(fields) < 5:
            return 2
        status = fields[4][:1]
        base = os.path.basename(rel_path)
        if base in RUSTFMT_CONFIGS:
            return 2
        if status == "D":
            continue
        if base == "Cargo.toml":
            staged_manifests.add(rel_path)
        if rel_path.endswith(".rs"):
            if fields[1] not in ("100644", "100755"):
                return 2
            staged_rs.append(rel_path)

    if not staged_rs:
        print("==> [pre-commit] no staged .rs files; skipping rustfmt", file=out_stream, flush=True)
        return 0

    ls_res = subprocess.run(
        [
            "git",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "Cargo.toml",
            "*/Cargo.toml",
            "rustfmt.toml",
            "*/rustfmt.toml",
            ".rustfmt.toml",
            "*/.rustfmt.toml",
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
    )
    if ls_res.returncode != 0:
        return 2

    ls_parts = ls_res.stdout.split(b"\0")
    if ls_parts and ls_parts[-1] == b"":
        ls_parts.pop()

    worktree_manifests = set()
    root_rustfmt_configs = set()
    for raw_path in ls_parts:
        try:
            rel = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            return 2
        rel = rel.replace("\\", "/")
        if rel.startswith("./"):
            rel = rel[2:]
        base = os.path.basename(rel)
        if base in RUSTFMT_CONFIGS:
            if rel != base:
                return 2
            root_rustfmt_configs.add(rel)
        elif base == "Cargo.toml":
            worktree_manifests.add(rel)

    if len(root_rustfmt_configs) > 1:
        return 2

    root_rustfmt_cfg = None
    root_rustfmt_blob = None
    if len(root_rustfmt_configs) == 1:
        root_rustfmt_cfg = next(iter(root_rustfmt_configs))
        stage_res = subprocess.run(
            ["git", "ls-files", "--stage", "-z", "--", root_rustfmt_cfg],
            cwd=cwd,
            env=env,
            capture_output=True,
        )
        if stage_res.returncode != 0:
            return 2
        stage_entries = [entry for entry in stage_res.stdout.split(b"\0") if entry]
        if len(stage_entries) != 1:
            return 2
        stage_meta = stage_entries[0].split(b"\t", 1)[0].split()
        if (
            len(stage_meta) != 3
            or stage_meta[0] not in (b"100644", b"100755")
            or stage_meta[2] != b"0"
        ):
            return 2
        show_cfg = subprocess.run(
            ["git", "show", f":{root_rustfmt_cfg}"],
            cwd=cwd,
            env=env,
            capture_output=True,
        )
        if show_cfg.returncode != 0 or not validate_rustfmt_config_bytes(show_cfg.stdout):
            return 2
        root_rustfmt_blob = show_cfg.stdout

    observed_editions = set()
    any_inherits_ws = False
    root_checked = 0
    root_ws_editions_present = 0

    def inspect_manifest(rel_path, raw):
        nonlocal any_inherits_ws, root_checked, root_ws_editions_present
        is_root = rel_path == "Cargo.toml"
        ok, editions, inherits_ws, ws_edition = check_manifest_bytes(raw, is_root)
        if not ok:
            return False
        observed_editions.update(editions)
        if inherits_ws:
            any_inherits_ws = True
        if is_root:
            root_checked += 1
            if ws_edition is not None:
                root_ws_editions_present += 1
        return True

    # Check root Cargo.toml first (worktree and staged) so workspace edition is known.
    if "Cargo.toml" in worktree_manifests:
        try:
            with open(os.path.join(base_dir, "Cargo.toml"), "rb") as handle:
                if not inspect_manifest("Cargo.toml", handle.read()):
                    return 2
        except OSError:
            return 2
    if "Cargo.toml" in staged_manifests:
        show_res = subprocess.run(
            ["git", "show", ":Cargo.toml"],
            cwd=cwd,
            env=env,
            capture_output=True,
        )
        if show_res.returncode != 0 or not inspect_manifest("Cargo.toml", show_res.stdout):
            return 2

    for rel_path in sorted(worktree_manifests):
        if rel_path == "Cargo.toml":
            continue
        try:
            with open(os.path.join(base_dir, rel_path), "rb") as handle:
                if not inspect_manifest(rel_path, handle.read()):
                    return 2
        except OSError:
            return 2

    for rel_path in sorted(staged_manifests):
        if rel_path == "Cargo.toml":
            continue
        show_res = subprocess.run(
            ["git", "show", f":{rel_path}"],
            cwd=cwd,
            env=env,
            capture_output=True,
        )
        if show_res.returncode != 0 or not inspect_manifest(rel_path, show_res.stdout):
            return 2

    if any_inherits_ws and (root_checked == 0 or root_ws_editions_present != root_checked):
        return 2

    if not worktree_manifests and not staged_manifests:
        resolved_edition = "2021"
    elif len(observed_editions) == 1:
        resolved_edition = next(iter(observed_editions))
    else:
        return 2

    for rel_path in staged_rs:
        if "\n" in rel_path or "\r" in rel_path:
            return 2
        if os.path.isabs(rel_path) or ".." in rel_path.split("/"):
            return 2

    batch_input = "".join(f":{rel_path}\n" for rel_path in staged_rs).encode("utf-8")
    cat_res = subprocess.run(
        ["git", "cat-file", "--batch"],
        input=batch_input,
        cwd=cwd,
        env=env,
        capture_output=True,
    )
    if cat_res.returncode != 0:
        return 2

    cat_stdout = cat_res.stdout
    pos = 0
    extracted = []
    for rel_path in staged_rs:
        nl = cat_stdout.find(b"\n", pos)
        if nl == -1:
            return 2
        header = cat_stdout[pos:nl].decode("utf-8", errors="replace").split()
        pos = nl + 1
        if len(header) != 3 or header[1] != "blob":
            return 2
        try:
            size = int(header[2])
        except ValueError:
            return 2
        if size < 0 or pos + size > len(cat_stdout):
            return 2
        blob = cat_stdout[pos : pos + size]
        pos += size
        if pos >= len(cat_stdout) or cat_stdout[pos : pos + 1] != b"\n":
            return 2
        pos += 1
        extracted.append((rel_path, blob))
    if pos != len(cat_stdout):
        return 2

    rustfmt_bin = resolve_rustfmt_binary(env=env)
    if not rustfmt_bin:
        return 2
    base_cmd = [
        rustfmt_bin,
        "--edition",
        resolved_edition,
        "--check",
        "--config",
        "skip_children=true",
    ]
    if root_rustfmt_cfg is not None:
        base_cmd.extend(["--config-path", root_rustfmt_cfg])
    workers = resolve_worker_count(env=env)

    print("==> [pre-commit] rustfmt --check (staged .rs)", file=out_stream, flush=True)
    with tempfile.TemporaryDirectory(prefix="ord-pre-commit-fmt-") as tmp_dir:
        if root_rustfmt_cfg is not None and root_rustfmt_blob is not None:
            try:
                with open(os.path.join(tmp_dir, root_rustfmt_cfg), "wb") as handle:
                    handle.write(root_rustfmt_blob)
            except OSError:
                return 2
        files_with_sizes = []
        for rel_path, blob in extracted:
            dest = os.path.join(tmp_dir, *rel_path.split("/"))
            parent = os.path.dirname(dest)
            try:
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(dest, "wb") as handle:
                    handle.write(blob)
            except OSError:
                return 2
            files_with_sizes.append((rel_path, len(blob)))

        commands = []
        for bucket in balance_buckets(files_with_sizes, workers):
            for chunk in chunk_bucket(base_cmd, bucket, DEFAULT_MAX_CMD_CHARS):
                commands.append(base_cmd + chunk)

        max_workers = max(1, min(workers, len(commands)))
        results = [None] * len(commands)

        def run_one(index, command):
            proc = subprocess.run(
                command,
                cwd=tmp_dir,
                env=env,
                capture_output=True,
            )
            return index, proc.returncode, proc.stdout, proc.stderr

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [
                executor.submit(run_one, idx, cmd)
                for idx, cmd in enumerate(commands)
            ]
            for future in concurrent.futures.as_completed(futures):
                idx, rc, out, err = future.result()
                results[idx] = (rc, out, err)

        prefixes = build_tmp_prefixes(tmp_dir)
        failed = False
        for rc, out, err in results:
            if rc != 0 or out:
                failed = True
                if out:
                    out_stream.write(
                        remap_tmp_paths(out.decode("utf-8", errors="replace"), prefixes)
                    )
                if err:
                    err_stream.write(
                        remap_tmp_paths(err.decode("utf-8", errors="replace"), prefixes)
                    )

    if failed:
        print("FAILED [pre-commit]: rustfmt --check (staged .rs)", file=err_stream)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
