#!/usr/bin/env python3
"""Build, extract, and verify a prebuilt static AWS-LC install prefix for aws-lc-sys.

Supports three subcommands:
  - cache-key: compute a version- and compiler-pinned cache key for CI.
  - extract:   assemble a verified static prefix (include/, lib/,
               share/rust/aws_lc_bindings.rs, aws-lc-prefix.json) from a
               Cargo target build of aws-lc-sys (optionally building it first).
  - verify:    validate an existing prefix against Cargo.lock and optionally
               export AWS_LC_SYS_SYSTEM_DIR and AWS_LC_SYS_STATIC=1 to
               GITHUB_ENV.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

PREFIX_SCHEMA_VERSION = "v1"
MANIFEST_FILENAME = "aws-lc-prefix.json"
MIN_AWS_LC_VERSION = (4, 2, 0)
_XCODE_SELECT_LINK = Path("/var/db/xcode_select_link")
_DEFAULT_XCODE_DEVELOPER_DIR = Path("/Applications/Xcode.app/Contents/Developer")


def normalize_os(raw_os: str | None = None) -> str:
    value = (raw_os or platform.system()).strip().lower()
    if value.startswith("linux"):
        return "linux"
    if value.startswith(("win", "mingw", "msys", "cygwin")):
        return "windows"
    if value.startswith(("darwin", "mac")):
        return "macos"
    return value or "unknown"


def normalize_arch(raw_arch: str | None = None) -> str:
    value = (raw_arch or platform.machine()).strip().lower()
    if value in ("x86_64", "amd64", "x64"):
        return "x64"
    if value in ("aarch64", "arm64"):
        return "arm64"
    return value or "unknown"


def symbol_prefix_for_version(version: str) -> str:
    return f"aws_lc_{version.replace('.', '_')}"


def read_aws_lc_sys_version(cargo_lock: Path) -> str:
    text = cargo_lock.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        versions = sorted(
            {
                pkg["version"]
                for pkg in data.get("package", [])
                if pkg.get("name") == "aws-lc-sys" and isinstance(pkg.get("version"), str)
            }
        )
    else:
        versions = sorted(
            set(
                re.findall(
                    r'(?ms)^\[\[package\]\]\s*\nname\s*=\s*"aws-lc-sys"\s*\nversion\s*=\s*"([^"]+)"',
                    text,
                )
            )
        )
    if not versions:
        raise RuntimeError(f"aws-lc-sys package entry not found in {cargo_lock}")
    if len(versions) > 1:
        raise RuntimeError(
            f"multiple aws-lc-sys versions found in {cargo_lock}: {', '.join(versions)}"
        )
    return versions[0]


def read_aws_lc_sys_dev_opt_level(cargo_toml: Path) -> str:
    if not cargo_toml.is_file():
        return "default"
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        opt = (
            data.get("profile", {})
            .get("dev", {})
            .get("package", {})
            .get("aws-lc-sys", {})
            .get("opt-level")
        )
        if opt is not None:
            return str(opt)
        return "default"
    match = re.search(
        r"(?ms)^\[profile\.dev\.package\.aws-lc-sys\]\s*\n(?:[^\[]*\n)*?opt-level\s*=\s*([^\s#]+)",
        text,
    )
    return match.group(1).strip('"\'') if match else "default"


def _read_cargo_env_flag(cargo_config: Path, name: str, default: str = "0") -> str:
    env_override = os.environ.get(name)
    if env_override is not None and env_override.strip() != "":
        return env_override.strip()
    if not cargo_config.is_file():
        return default
    text = cargo_config.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        val = data.get("env", {}).get(name)
        if isinstance(val, dict):
            val = val.get("value")
        if val is not None and str(val).strip() != "":
            return str(val).strip()
        return default
    match = re.search(
        rf'(?ms)^\[env\]\s*\n(?:[^\[]*\n)*?{re.escape(name)}\s*=\s*"([^"]+)"',
        text,
    )
    return match.group(1).strip() if match else default


def read_aws_lc_sys_no_jitter_entropy(cargo_config: Path) -> str:
    return _read_cargo_env_flag(cargo_config, "AWS_LC_SYS_NO_JITTER_ENTROPY", "0")


def read_aws_lc_sys_small(cargo_config: Path) -> str:
    return _read_cargo_env_flag(cargo_config, "AWS_LC_SYS_SMALL", "0")


def _run_version_cmd(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except OSError:
        return None
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    for line in output.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


def _version_sort_key(version: str) -> tuple[tuple[int, int, str], ...]:
    key: list[tuple[int, int, str]] = []
    for part in version.split("."):
        if part.isdigit():
            key.append((1, int(part), ""))
        else:
            key.append((0, 0, part))
    return tuple(key)


def _latest_msvc_toolset(vs_path: Path) -> str | None:
    msvc_dir = vs_path / "VC" / "Tools" / "MSVC"
    if not msvc_dir.is_dir():
        return None
    try:
        toolsets = sorted(
            (p.name for p in msvc_dir.iterdir() if p.is_dir()),
            key=_version_sort_key,
        )
    except OSError:
        return None
    return toolsets[-1] if toolsets else None


def _detect_vs_from_instances() -> list[str]:
    program_data = (os.environ.get("ProgramData") or r"C:\ProgramData").strip() or r"C:\ProgramData"
    instances_dir = (
        Path(program_data) / "Microsoft" / "VisualStudio" / "Packages" / "_Instances"
    )
    if not instances_dir.is_dir():
        return []
    try:
        entries = list(instances_dir.iterdir())
    except OSError:
        return []

    candidates: list[tuple[tuple[tuple[int, int, str], ...], str, Path]] = []
    for entry in entries:
        if not entry.is_dir():
            continue
        state_path = entry / "state.json"
        if not state_path.is_file():
            continue
        try:
            data = json.loads(state_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        raw_ver = data.get("installationVersion")
        raw_path = data.get("installationPath")
        if not isinstance(raw_ver, str) or not isinstance(raw_path, str):
            continue
        vs_ver = raw_ver.strip()
        vs_path_str = raw_path.strip()
        if not vs_ver or not vs_path_str:
            continue
        vs_path = Path(vs_path_str)
        if not vs_path.is_dir():
            continue
        candidates.append((_version_sort_key(vs_ver), vs_ver, vs_path))

    if not candidates:
        return []
    _, best_ver, best_path = max(candidates, key=lambda item: item[0])
    msvc_toolset = _latest_msvc_toolset(best_path)
    if not msvc_toolset:
        return []
    return [f"vs={best_ver}", f"msvc={msvc_toolset}"]


def _detect_vs_from_vswhere() -> list[str]:
    parts: list[str] = []
    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    vswhere = Path(program_files_x86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.is_file():
        return parts
    try:
        proc = subprocess.run(
            [str(vswhere), "-latest", "-products", "*", "-format", "json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except OSError:
        proc = None
    if proc is not None and proc.returncode == 0 and proc.stdout.strip():
        try:
            installs = json.loads(proc.stdout)
        except (ValueError, TypeError):
            installs = []
        if isinstance(installs, list) and installs and isinstance(installs[0], dict):
            entry = installs[0]
            vs_ver = str(entry.get("installationVersion") or "").strip()
            if vs_ver:
                parts.append(f"vs={vs_ver}")
            vs_path = str(entry.get("installationPath") or "").strip()
            if vs_path:
                msvc_toolset = _latest_msvc_toolset(Path(vs_path))
                if msvc_toolset:
                    parts.append(f"msvc={msvc_toolset}")
    return parts


def _resolve_xcode_developer_dir() -> Path | None:
    dev_dir_env = os.environ.get("DEVELOPER_DIR", "").strip()
    if dev_dir_env:
        candidate = Path(dev_dir_env)
        try:
            return candidate.resolve() if candidate.is_dir() else None
        except OSError:
            return None

    if _XCODE_SELECT_LINK.is_symlink() or _XCODE_SELECT_LINK.exists():
        try:
            resolved = _XCODE_SELECT_LINK.resolve()
        except OSError:
            return None
        return resolved if resolved.is_dir() else None

    if _DEFAULT_XCODE_DEVELOPER_DIR.is_dir():
        try:
            return _DEFAULT_XCODE_DEVELOPER_DIR.resolve()
        except OSError:
            return None

    return None


def _read_plist_dict(path: Path) -> dict[str, object] | None:
    if not path.is_file():
        return None
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
    except (OSError, plistlib.InvalidFileException, ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _detect_macos_xcode_version() -> str | None:
    dev_dir = _resolve_xcode_developer_dir()
    if dev_dir is None:
        return None

    toolchain_plist = _read_plist_dict(
        dev_dir / "Toolchains" / "XcodeDefault.xctoolchain" / "ToolchainInfo.plist"
    )
    version_plist = _read_plist_dict(dev_dir.parent / "version.plist")
    if toolchain_plist is None or version_plist is None:
        return None

    raw_xcode_ver = version_plist.get("CFBundleShortVersionString")
    xcode_ver = raw_xcode_ver.strip() if isinstance(raw_xcode_ver, str) else ""
    raw_xcode_build = version_plist.get("ProductBuildVersion") or version_plist.get("CFBundleVersion")
    xcode_build = raw_xcode_build.strip() if isinstance(raw_xcode_build, str) else ""
    raw_toolchain_ver = toolchain_plist.get("Version") or toolchain_plist.get("CFBundleVersion")
    toolchain_ver = raw_toolchain_ver.strip() if isinstance(raw_toolchain_ver, str) else ""

    if not xcode_ver or not toolchain_ver:
        return None

    xcode_label = f"{xcode_ver} ({xcode_build})" if xcode_build else xcode_ver
    return f"xcode={xcode_label}; toolchain={toolchain_ver}"


def detect_compiler_version(target_os: str) -> str:
    if target_os == "windows":
        parts = _detect_vs_from_instances()
        if not parts:
            parts = _detect_vs_from_vswhere()
        if parts:
            return "; ".join(parts)
        cl_exe = shutil.which("cl.exe") or shutil.which("cl")
        if cl_exe:
            cl_ver = _run_version_cmd([cl_exe])
            if cl_ver:
                return f"cl={cl_ver}"

    cc_env = os.environ.get("CC", "").strip()
    if target_os == "macos" and not cc_env:
        xcode_ver = _detect_macos_xcode_version()
        if xcode_ver:
            return xcode_ver

    candidates: list[str] = []
    if cc_env:
        tokens = cc_env.split()
        if tokens:
            first = Path(tokens[0]).stem.lower()
            if first in ("sccache", "ccache", "distcc") and len(tokens) > 1:
                candidates.append(tokens[1])
            else:
                candidates.append(tokens[0])
    candidates.extend(["cc", "gcc", "clang"])
    for cand in candidates:
        resolved = shutil.which(cand)
        if not resolved:
            continue
        ver = _run_version_cmd([resolved, "--version"])
        if ver:
            return ver
    return f"unknown-{target_os}"


def compute_cache_key(
    *,
    cargo_lock: Path,
    cargo_toml: Path,
    runner_os: str,
    runner_arch: str,
    compiler_version: str | None = None,
    cargo_config: Path | None = None,
) -> dict[str, str]:
    version = read_aws_lc_sys_version(cargo_lock)
    opt_level = read_aws_lc_sys_dev_opt_level(cargo_toml)
    resolved_cargo_config = (
        cargo_config if cargo_config is not None else cargo_toml.parent / ".cargo" / "config.toml"
    )
    no_jitter = read_aws_lc_sys_no_jitter_entropy(resolved_cargo_config)
    small = read_aws_lc_sys_small(resolved_cargo_config)
    norm_os = normalize_os(runner_os)
    norm_arch = normalize_arch(runner_arch)
    cc_ver = compiler_version if compiler_version is not None else detect_compiler_version(norm_os)
    digest_input = (
        f"{PREFIX_SCHEMA_VERSION}|{norm_os}|{norm_arch}|{version}"
        f"|opt={opt_level}|no_jitter={no_jitter}|small={small}|{cc_ver}"
    )
    cc_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]
    key = f"aws-lc-prefix-{PREFIX_SCHEMA_VERSION}-{runner_os}-{runner_arch}-{version}-{cc_hash}"
    return {
        "key": key,
        "version": version,
        "opt_level": opt_level,
        "no_jitter_entropy": no_jitter,
        "small": small,
        "compiler_version": cc_ver,
        "compiler_hash": cc_hash,
    }


def _find_define(content: str, macro: str) -> str | None:
    for line in content.splitlines():
        tokens = line.split()
        if len(tokens) >= 2 and tokens[0] == "#define" and tokens[1] == macro:
            return tokens[2] if len(tokens) >= 3 else ""
    return None


def _parse_version_tuple(raw: str) -> tuple[int, int, int] | None:
    parts = raw.strip('"').split(".")
    if len(parts) != 3:
        return None
    try:
        return (int(parts[0]), int(parts[1]), int(parts[2]))
    except ValueError:
        return None


def strip_inner_allow_prelude(bindings_text: str) -> str:
    """Remove the crate/module-level `#![allow(...)]` block so `include!()` compiles."""
    return re.sub(r"(?ms)^#!\[allow\([^\]]*\)\]\s*\n", "", bindings_text, count=1)


def _archive_filenames(version: str, target_os: str) -> tuple[str, str]:
    """Return (source_archive_name, install_archive_name)."""
    prefix = symbol_prefix_for_version(version)
    if target_os == "windows":
        return (f"{prefix}_crypto.lib", "crypto.lib")
    return (f"lib{prefix}_crypto.a", "libcrypto.a")


def find_built_out_dir(target_dir: Path, profile: str, version: str, target_os: str) -> Path | None:
    build_root = target_dir / profile / "build"
    if not build_root.is_dir():
        return None
    src_archive, _ = _archive_filenames(version, target_os)
    candidates: list[Path] = []
    # Cargo 1.100+ layout: target/<profile>/build/aws-lc-sys/<hash>/out
    nested_root = build_root / "aws-lc-sys"
    if nested_root.is_dir():
        for entry in nested_root.iterdir():
            out_dir = entry / "out"
            if (out_dir / src_archive).is_file() and (out_dir / "include" / "openssl" / "base.h").is_file():
                candidates.append(out_dir)
    # Legacy Cargo layout: target/<profile>/build/aws-lc-sys-<hash>/out
    for entry in build_root.iterdir():
        if entry.is_dir() and entry.name.startswith("aws-lc-sys-"):
            out_dir = entry / "out"
            if (out_dir / src_archive).is_file() and (out_dir / "include" / "openssl" / "base.h").is_file():
                candidates.append(out_dir)
    if not candidates:
        return None
    candidates.sort(key=lambda p: (p / src_archive).stat().st_mtime, reverse=True)
    return candidates[0]


def find_universal_bindings(version: str, cargo_home: Path | None, repo_root: Path) -> Path:
    search_homes: list[Path] = []
    if cargo_home is not None:
        search_homes.append(cargo_home)
    env_cargo_home = os.environ.get("CARGO_HOME")
    if env_cargo_home:
        search_homes.append(Path(env_cargo_home))
    search_homes.append(Path.home() / ".cargo")

    crate_dir_name = f"aws-lc-sys-{version}"
    for home in search_homes:
        registry_src = home / "registry" / "src"
        if not registry_src.is_dir():
            continue
        for index_dir in sorted(registry_src.iterdir()):
            candidate = index_dir / crate_dir_name / "src" / "universal_crypto.rs"
            if candidate.is_file():
                return candidate

    # Fallback: ask `cargo metadata` for the exact manifest path.
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        metadata = json.loads(proc.stdout)
        for pkg in metadata.get("packages", []):
            if pkg.get("name") == "aws-lc-sys" and pkg.get("version") == version:
                manifest_path = Path(pkg["manifest_path"])
                candidate = manifest_path.parent / "src" / "universal_crypto.rs"
                if candidate.is_file():
                    return candidate

    raise RuntimeError(
        f"unable to locate src/universal_crypto.rs for aws-lc-sys {version}"
    )


def verify_prefix(
    *, prefix: Path, cargo_lock: Path, target_os: str, target_arch: str,
    fast: bool = False, version: str | None = None,
) -> tuple[bool, str]:
    version = (version or "").strip() or read_aws_lc_sys_version(cargo_lock)
    expected_symbol_prefix = symbol_prefix_for_version(version)
    _, install_archive = _archive_filenames(version, target_os)

    if not prefix.is_dir():
        return (False, f"prefix directory does not exist: {prefix}")

    base_h = prefix / "include" / "openssl" / "base.h"
    if not base_h.is_file():
        return (False, f"missing header: {base_h}")
    base_h_text = base_h.read_text(encoding="utf-8", errors="replace")
    if _find_define(base_h_text, "OPENSSL_IS_AWSLC") is None:
        return (False, f"missing OPENSSL_IS_AWSLC marker in {base_h}")
    awslc_ver_raw = _find_define(base_h_text, "AWSLC_VERSION_NUMBER_STRING")
    awslc_ver = _parse_version_tuple(awslc_ver_raw) if awslc_ver_raw else None
    if awslc_ver is None or awslc_ver < MIN_AWS_LC_VERSION:
        return (
            False,
            f"invalid or too-old AWSLC_VERSION_NUMBER_STRING ({awslc_ver_raw!r}) in {base_h}",
        )

    archive_path = prefix / "lib" / install_archive
    if not archive_path.is_file() or archive_path.stat().st_size == 0:
        return (False, f"missing or empty static archive: {archive_path}")
    if target_os == "windows":
        sibling_dll = prefix / "bin" / "crypto.dll"
        if sibling_dll.exists():
            return (False, f"unexpected sibling DLL {sibling_dll} alongside static archive")

    bindings_path = prefix / "share" / "rust" / "aws_lc_bindings.rs"
    if not bindings_path.is_file() or bindings_path.stat().st_size == 0:
        return (False, f"missing or empty bindings file: {bindings_path}")
    bindings_text = bindings_path.read_text(encoding="utf-8", errors="replace")
    if "#![allow(" in bindings_text:
        return (
            False,
            f"bindings file {bindings_path} contains crate-level #![allow(...)] incompatible with include!()",
        )
    expected_link_marker = f'#[link_name = "{expected_symbol_prefix}_'
    if expected_link_marker not in bindings_text:
        return (
            False,
            f"bindings file {bindings_path} does not match expected symbol prefix {expected_symbol_prefix}",
        )

    manifest_path = prefix / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return (False, f"missing prefix manifest: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return (False, f"invalid JSON in {manifest_path}: {exc}")

    if manifest.get("schema") != PREFIX_SCHEMA_VERSION:
        return (
            False,
            f"manifest schema mismatch: expected {PREFIX_SCHEMA_VERSION!r}, got {manifest.get('schema')!r}",
        )
    if manifest.get("aws_lc_sys_version") != version:
        return (
            False,
            f"manifest aws_lc_sys_version mismatch: expected {version!r}, got {manifest.get('aws_lc_sys_version')!r}",
        )
    if manifest.get("symbol_prefix") != expected_symbol_prefix:
        return (
            False,
            f"manifest symbol_prefix mismatch: expected {expected_symbol_prefix!r}, got {manifest.get('symbol_prefix')!r}",
        )
    if manifest.get("target_os") != target_os or manifest.get("target_arch") != target_arch:
        return (
            False,
            f"manifest platform mismatch: expected {target_os}/{target_arch}, "
            f"got {manifest.get('target_os')}/{manifest.get('target_arch')}",
        )

    expected_size = manifest.get("archive_size")
    if fast and type(expected_size) is int and expected_size > 0:
        actual_size = archive_path.stat().st_size
        if actual_size != expected_size:
            return (
                False,
                f"archive size mismatch for {archive_path}: "
                f"expected {expected_size}, got {actual_size}",
            )
    else:
        actual_sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        if manifest.get("archive_sha256") != actual_sha256:
            return (
                False,
                f"archive SHA-256 mismatch for {archive_path}: "
                f"expected {manifest.get('archive_sha256')}, got {actual_sha256}",
            )

    return (
        True,
        f"verified AWS-LC static prefix at {prefix} (aws-lc-sys={version}, archive={install_archive})",
    )


def extract_prefix(
    *,
    prefix: Path,
    target_dir: Path,
    profile: str,
    cargo_lock: Path,
    cargo_home: Path | None,
    repo_root: Path,
    target_os: str,
    target_arch: str,
    build_if_missing: bool,
) -> Path:
    version = read_aws_lc_sys_version(cargo_lock)
    out_dir = find_built_out_dir(target_dir, profile, version, target_os)
    if out_dir is None and build_if_missing:
        env = os.environ.copy()
        env.pop("AWS_LC_SYS_SYSTEM_DIR", None)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        cmd = ["cargo", "build", "--locked", "-p", "aws-lc-sys"]
        if profile == "release":
            cmd.append("--release")
        elif profile != "debug":
            cmd.extend(["--profile", profile])
        proc = subprocess.run(cmd, cwd=repo_root, env=env, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed with exit code {proc.returncode}")
        out_dir = find_built_out_dir(target_dir, profile, version, target_os)

    if out_dir is None:
        raise RuntimeError(
            f"could not find compiled aws-lc-sys {version} artifacts under {target_dir / profile / 'build'}"
        )

    src_archive, install_archive = _archive_filenames(version, target_os)
    archive_src = out_dir / src_archive
    include_src = out_dir / "include"
    bindings_src = find_universal_bindings(version, cargo_home, repo_root)

    prefix.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".aws-lc-prefix-stage-", dir=str(prefix.parent)))
    try:
        shutil.copytree(include_src, staging / "include")
        lib_dir = staging / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        archive_dst = lib_dir / install_archive
        shutil.copy2(archive_src, archive_dst)

        rust_share = staging / "share" / "rust"
        rust_share.mkdir(parents=True, exist_ok=True)
        raw_bindings = bindings_src.read_text(encoding="utf-8")
        cleaned_bindings = strip_inner_allow_prelude(raw_bindings)
        (rust_share / "aws_lc_bindings.rs").write_text(
            cleaned_bindings, encoding="utf-8", newline="\n"
        )

        archive_bytes = archive_dst.read_bytes()
        manifest = {
            "schema": PREFIX_SCHEMA_VERSION,
            "aws_lc_sys_version": version,
            "symbol_prefix": symbol_prefix_for_version(version),
            "target_os": target_os,
            "target_arch": target_arch,
            "profile": profile,
            "archive_filename": install_archive,
            "archive_size": len(archive_bytes),
            "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
        }
        (staging / MANIFEST_FILENAME).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        ok, msg = verify_prefix(
            prefix=staging,
            cargo_lock=cargo_lock,
            target_os=target_os,
            target_arch=target_arch,
        )
        if not ok:
            raise RuntimeError(f"staged prefix failed verification: {msg}")

        if prefix.exists():
            shutil.rmtree(prefix)
        staging.rename(prefix)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    return prefix


def _append_kv(path: Path, pairs: list[tuple[str, str]]) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for key, value in pairs:
            handle.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build, extract, and verify a prebuilt AWS-LC static install prefix."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_key = sub.add_parser("cache-key", help="Compute version- and compiler-pinned cache key.")
    p_key.add_argument("--cargo-lock", default="Cargo.lock")
    p_key.add_argument("--cargo-toml", default="Cargo.toml")
    p_key.add_argument("--cargo-config", default=None)
    p_key.add_argument("--os", dest="runner_os", default=platform.system())
    p_key.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_key.add_argument("--compiler-version", default=None)
    p_key.add_argument("--github-output", default=None)

    p_verify = sub.add_parser("verify", help="Verify an existing AWS-LC static prefix.")
    p_verify.add_argument("--prefix", required=True)
    p_verify.add_argument("--cargo-lock", default="Cargo.lock")
    p_verify.add_argument("--version", default=None, help="Pre-resolved aws-lc-sys version (skips Cargo.lock parsing).")
    p_verify.add_argument("--os", dest="runner_os", default=platform.system())
    p_verify.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_verify.add_argument("--github-env", default=None)
    p_verify.add_argument("--github-output", default=None)
    p_verify.add_argument(
        "--allow-missing",
        action="store_true",
        help="Exit 0 with valid=false when the prefix is missing or invalid (clean source fallback).",
    )
    p_verify.add_argument(
        "--fast",
        action="store_true",
        help="Verify archive_size instead of SHA-256 on exact cache hits (falls back to SHA-256 if archive_size is absent).",
    )

    p_extract = sub.add_parser(
        "extract", help="Extract a verified AWS-LC static prefix from Cargo build output."
    )
    p_extract.add_argument("--prefix", required=True)
    p_extract.add_argument("--target-dir", default="target")
    p_extract.add_argument("--profile", default="debug")
    p_extract.add_argument("--cargo-lock", default="Cargo.lock")
    p_extract.add_argument("--cargo-home", default=None)
    p_extract.add_argument("--repo-root", default=".")
    p_extract.add_argument("--os", dest="runner_os", default=platform.system())
    p_extract.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_extract.add_argument(
        "--build",
        action="store_true",
        help="Run `cargo build --locked -p aws-lc-sys` if no built archive is found.",
    )

    args = parser.parse_args(argv)

    if args.command == "cache-key":
        info = compute_cache_key(
            cargo_lock=Path(args.cargo_lock),
            cargo_toml=Path(args.cargo_toml),
            runner_os=args.runner_os,
            runner_arch=args.runner_arch,
            compiler_version=args.compiler_version,
            cargo_config=Path(args.cargo_config) if args.cargo_config else None,
        )
        print(f"key={info['key']}")
        print(f"version={info['version']}")
        print(f"compiler_hash={info['compiler_hash']}")
        if args.github_output:
            _append_kv(
                Path(args.github_output),
                [
                    ("key", info["key"]),
                    ("version", info["version"]),
                    ("compiler_hash", info["compiler_hash"]),
                ],
            )
        return 0

    if args.command == "verify":
        prefix = Path(os.path.expanduser(args.prefix)).resolve()
        ok, msg = verify_prefix(
            prefix=prefix, cargo_lock=Path(args.cargo_lock),
            target_os=normalize_os(args.runner_os), target_arch=normalize_arch(args.runner_arch),
            fast=args.fast, version=args.version,
        )
        print(msg)
        if args.github_output:
            _append_kv(Path(args.github_output), [("valid", "true" if ok else "false")])
        if ok:
            if args.github_env:
                _append_kv(
                    Path(args.github_env),
                    [
                        ("AWS_LC_SYS_SYSTEM_DIR", str(prefix)),
                        ("AWS_LC_SYS_STATIC", "1"),
                    ],
                )
            return 0
        return 0 if args.allow_missing else 1

    if args.command == "extract":
        prefix = Path(os.path.expanduser(args.prefix)).resolve()
        extract_prefix(
            prefix=prefix,
            target_dir=Path(args.target_dir).resolve(),
            profile=args.profile,
            cargo_lock=Path(args.cargo_lock),
            cargo_home=Path(os.path.expanduser(args.cargo_home)) if args.cargo_home else None,
            repo_root=Path(args.repo_root).resolve(),
            target_os=normalize_os(args.runner_os),
            target_arch=normalize_arch(args.runner_arch),
            build_if_missing=args.build,
        )
        print(f"extracted verified AWS-LC static prefix to {prefix}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
