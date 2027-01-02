#!/usr/bin/env python3
"""Build, extract, and verify a prebuilt static libzstd install prefix for zstd-sys.

Supports three subcommands:
  - cache-key: compute a version-, target-, and compiler-pinned cache key for CI.
  - extract:   assemble a verified static prefix (include/, lib/,
               lib/pkgconfig/libzstd.pc, zstd-prefix.json) from a Cargo target
               build of zstd-sys (optionally building it first).
  - verify:    validate an existing prefix against Cargo.lock and optionally
               export ZSTD_SYS_USE_PKG_CONFIG=1 and PKG_CONFIG_PATH to
               GITHUB_ENV.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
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

try:
    from scripts.aws_lc_prefix import (
        detect_compiler_version,
        normalize_arch,
        normalize_os,
    )
except ModuleNotFoundError:
    from aws_lc_prefix import (
        detect_compiler_version,
        normalize_arch,
        normalize_os,
    )

PREFIX_SCHEMA_VERSION = "v1"
MANIFEST_FILENAME = "zstd-prefix.json"
PKGCONFIG_FILENAME = "libzstd.pc"
ZSTD_HEADERS = ("zstd.h", "zdict.h", "zstd_errors.h")
WINDOWS_SHIM_FILENAME = "pkg-config.exe"
WINDOWS_SHIM_SCHEMA = "win-pkgconfig-shim-v1"

PKG_CONFIG_SHIM_RS = r"""use std::{collections::HashMap, env, fs, process};

fn norm_slashes(raw: &str) -> String {
    let s = raw.replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in s.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if seg == ".." && !stack.is_empty() && !(stack.len() == 1 && stack[0].ends_with(':')) {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    if s.starts_with('/') { format!("/{}", stack.join("/")) }
    else if stack.is_empty() { ".".into() }
    else { stack.join("/") }
}

fn expand(val: &str, vars: &HashMap<String, String>) -> String {
    let mut out = val.to_string();
    for _ in 0..8 {
        let prev = out.clone();
        for (k, v) in vars { out = out.replace(&format!("${{{k}}}"), v); }
        if out == prev { break; }
    }
    out
}

fn main() {
    let (mut libs, mut cflags, mut statik, mut modver, mut skip_ver) = (false, false, false, false, false);
    let (mut var_q, mut pkgs): (Option<String>, Vec<String>) = (None, Vec::new());
    for arg in env::args().skip(1) {
        if skip_ver { skip_ver = false; continue; }
        match arg.as_str() {
            "--static" => statik = true,
            "--libs" => libs = true,
            "--cflags" => cflags = true,
            "--modversion" => modver = true,
            ">=" | "<=" | "=" | ">" | "<" => skip_ver = true,
            a if a.starts_with("--variable=") => var_q = Some(a[11..].into()),
            a if a.starts_with('-') => {}
            a => if let Some(tok) = a.split_whitespace().next() { pkgs.push(tok.into()); },
        }
    }
    if pkgs.len() != 1 || pkgs[0] != "libzstd" { process::exit(1); }
    let pc_paths = env::var_os("PKG_CONFIG_PATH").unwrap_or_default();
    let Some(dir) = env::split_paths(&pc_paths).find(|d| d.join("libzstd.pc").is_file()) else { process::exit(1); };
    let abs_dir = if dir.is_absolute() { dir } else { env::current_dir().map(|c| c.join(&dir)).unwrap_or(dir) };
    let Ok(text) = fs::read_to_string(abs_dir.join("libzstd.pc")) else { process::exit(1); };
    let mut vars = HashMap::from([("pcfiledir".into(), norm_slashes(&abs_dir.to_string_lossy()))]);
    let (mut ver, mut f_libs, mut f_priv, mut f_cflags) = (String::new(), String::new(), String::new(), String::new());
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (eq, col) = (line.find('='), line.find(':'));
        if let Some(i) = eq.filter(|&i| col.map_or(true, |c| i < c)) {
            vars.insert(line[..i].trim().into(), norm_slashes(&expand(line[i + 1..].trim(), &vars)));
        } else if let Some(i) = col {
            let v = expand(line[i + 1..].trim(), &vars);
            match line[..i].trim() {
                "Version" => ver = v, "Libs" => f_libs = v, "Libs.private" => f_priv = v, "Cflags" => f_cflags = v, _ => {}
            }
        }
    }
    if let Some(k) = var_q {
        match vars.get(&k) { Some(v) => println!("{v}"), None => process::exit(1) }
        return;
    }
    if modver { if ver.is_empty() { process::exit(1); } println!("{ver}"); return; }
    let mut out = Vec::new();
    if cflags && !f_cflags.is_empty() { out.push(f_cflags.as_str()); }
    if libs && !f_libs.is_empty() {
        out.push(f_libs.as_str());
        if statik && !f_priv.is_empty() { out.push(f_priv.as_str()); }
    }
    if !out.is_empty() { println!("{}", out.join(" ")); }
}
"""


def compile_pkg_config_shim(out_path: Path, repo_root: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rustc = shutil.which("rustc")
    if not rustc:
        raise RuntimeError("rustc not found in PATH; cannot compile Windows pkg-config shim")
    src_path = out_path.parent / "_pkg_config_shim.rs"
    src_path.write_text(PKG_CONFIG_SHIM_RS, encoding="utf-8", newline="\n")
    try:
        cmd = [rustc, "-O", "-C", "debuginfo=0", "-C", "strip=symbols", "-o", str(out_path), str(src_path)]
        proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"failed to compile Windows pkg-config shim (rc={proc.returncode}): {detail}")
    finally:
        src_path.unlink(missing_ok=True)
        out_path.with_suffix(".pdb").unlink(missing_ok=True)
    return out_path


def default_target_triple(target_os: str, target_arch: str) -> str:
    table = {
        ("linux", "x64"): "x86_64-unknown-linux-gnu",
        ("linux", "arm64"): "aarch64-unknown-linux-gnu",
        ("windows", "x64"): "x86_64-pc-windows-msvc",
        ("windows", "arm64"): "aarch64-pc-windows-msvc",
        ("macos", "x64"): "x86_64-apple-darwin",
        ("macos", "arm64"): "aarch64-apple-darwin",
    }
    return table.get((target_os, target_arch), f"{target_arch}-unknown-{target_os}")


def zstd_lib_version(crate_version: str) -> str:
    marker = "+zstd."
    if marker in crate_version:
        suffix = crate_version.split(marker, 1)[1].strip()
        if suffix:
            return suffix
    return crate_version.strip()


def read_zstd_sys_version(cargo_lock: Path) -> str:
    text = cargo_lock.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        versions = sorted(
            {
                pkg["version"]
                for pkg in data.get("package", [])
                if pkg.get("name") == "zstd-sys" and isinstance(pkg.get("version"), str)
            }
        )
    else:
        versions = sorted(
            set(
                re.findall(
                    r'(?ms)^\[\[package\]\]\s*\nname\s*=\s*"zstd-sys"\s*\nversion\s*=\s*"([^"]+)"',
                    text,
                )
            )
        )
    if not versions:
        raise RuntimeError(f"zstd-sys package entry not found in {cargo_lock}")
    if len(versions) > 1:
        raise RuntimeError(
            f"multiple zstd-sys versions found in {cargo_lock}: {', '.join(versions)}"
        )
    return versions[0]


def read_zstd_sys_dev_opt_level(cargo_toml: Path) -> str:
    if not cargo_toml.is_file():
        return "default"
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        opt = (
            data.get("profile", {})
            .get("dev", {})
            .get("package", {})
            .get("zstd-sys", {})
            .get("opt-level")
        )
        if opt is not None:
            return str(opt)
        return "default"
    match = re.search(
        r"(?ms)^\[profile\.dev\.package\.zstd-sys\]\s*\n(?:[^\[]*\n)*?opt-level\s*=\s*([^\s#]+)",
        text,
    )
    return match.group(1).strip('"\'') if match else "default"


def archive_filename(target_os: str, target_triple: str = "") -> str:
    if target_os == "windows" and "gnu" not in target_triple.lower():
        return "zstd.lib"
    return "libzstd.a"


def render_pkgconfig(crate_version: str) -> str:
    lib_ver = zstd_lib_version(crate_version)
    return (
        "prefix=${pcfiledir}/../..\n"
        "exec_prefix=${prefix}\n"
        "libdir=${prefix}/lib\n"
        "includedir=${prefix}/include\n"
        "\n"
        "Name: libzstd\n"
        "Description: Prebuilt static Zstandard library prefix for zstd-sys\n"
        f"Version: {lib_ver}\n"
        "Libs: -L${libdir} -lzstd\n"
        "Cflags: -I${includedir}\n"
    )


def compute_cache_key(
    *,
    cargo_lock: Path,
    cargo_toml: Path,
    runner_os: str,
    runner_arch: str,
    target_triple: str | None = None,
    compiler_version: str | None = None,
) -> dict[str, str]:
    version = read_zstd_sys_version(cargo_lock)
    opt_level = read_zstd_sys_dev_opt_level(cargo_toml)
    norm_os = normalize_os(runner_os)
    norm_arch = normalize_arch(runner_arch)
    resolved_target = (target_triple or "").strip() or default_target_triple(norm_os, norm_arch)
    cc_ver = compiler_version if compiler_version is not None else detect_compiler_version(norm_os)
    digest_input = (
        f"{PREFIX_SCHEMA_VERSION}|{norm_os}|{norm_arch}|{resolved_target}"
        f"|{version}|opt={opt_level}|{cc_ver}"
    )
    if norm_os == "windows":
        digest_input = f"{digest_input}|{WINDOWS_SHIM_SCHEMA}"
    cc_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]
    key = f"zstd-prefix-{PREFIX_SCHEMA_VERSION}-{runner_os}-{runner_arch}-{version}-{cc_hash}"
    return {
        "key": key,
        "version": version,
        "opt_level": opt_level,
        "target": resolved_target,
        "compiler_version": cc_ver,
        "compiler_hash": cc_hash,
    }


def find_built_out_dir(
    target_dir: Path,
    profile: str,
    target_os: str,
    target_triple: str = "",
) -> Path | None:
    src_archive = archive_filename(target_os, target_triple)
    build_roots = [target_dir / profile / "build"]
    if target_triple:
        build_roots.insert(0, target_dir / target_triple / profile / "build")

    candidates: list[Path] = []
    for build_root in build_roots:
        if not build_root.is_dir():
            continue
        # Cargo 1.100+ layout: target/<profile>/build/zstd-sys/<hash>/out
        nested_root = build_root / "zstd-sys"
        if nested_root.is_dir():
            for entry in nested_root.iterdir():
                out_dir = entry / "out"
                if (out_dir / src_archive).is_file():
                    candidates.append(out_dir)
        # Legacy Cargo layout: target/<profile>/build/zstd-sys-<hash>/out
        for entry in build_root.iterdir():
            if entry.is_dir() and entry.name.startswith("zstd-sys-"):
                out_dir = entry / "out"
                if (out_dir / src_archive).is_file():
                    candidates.append(out_dir)
    if not candidates:
        return None
    candidates.sort(key=lambda p: (p / src_archive).stat().st_mtime, reverse=True)
    return candidates[0]


def find_zstd_headers_dir(
    version: str, cargo_home: Path | None, repo_root: Path
) -> Path | None:
    search_homes: list[Path] = []
    if cargo_home is not None:
        search_homes.append(cargo_home)
    env_cargo_home = os.environ.get("CARGO_HOME")
    if env_cargo_home:
        search_homes.append(Path(env_cargo_home))
    search_homes.append(Path.home() / ".cargo")

    crate_dir_name = f"zstd-sys-{version}"
    for home in search_homes:
        registry_src = home / "registry" / "src"
        if not registry_src.is_dir():
            continue
        for index_dir in sorted(registry_src.iterdir()):
            candidate = index_dir / crate_dir_name / "zstd" / "lib"
            if (candidate / "zstd.h").is_file():
                return candidate

    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        try:
            metadata = json.loads(proc.stdout)
        except ValueError:
            return None
        for pkg in metadata.get("packages", []):
            if pkg.get("name") == "zstd-sys" and pkg.get("version") == version:
                candidate = Path(pkg["manifest_path"]).parent / "zstd" / "lib"
                if (candidate / "zstd.h").is_file():
                    return candidate
    return None


def resolve_pkg_config_bin(*, prefix: Path | None = None, target_os: str = "") -> tuple[str | None, str]:
    if target_os == "windows" and prefix is not None:
        bundled = prefix / "bin" / WINDOWS_SHIM_FILENAME
        if bundled.is_file():
            return (str(bundled), "")
    pkg_config_bin = os.environ.get("PKG_CONFIG", "").strip() or shutil.which("pkg-config")
    if not pkg_config_bin:
        return (None, "pkg-config binary not found in PATH")
    if pkg_config_bin.lower().endswith((".bat", ".cmd")):
        # Python's shutil.which finds Windows batch wrappers that Cargo's
        # pkg-config crate cannot invoke by the bare name "pkg-config".
        native = None
        if not os.environ.get("PKG_CONFIG", "").strip():
            for directory in os.environ.get("PATH", "").split(os.pathsep):
                candidate = Path(directory) / WINDOWS_SHIM_FILENAME if directory else None
                if candidate and candidate.is_file():
                    native = str(candidate)
                    break
        if native is None:
            return (None, f"pkg-config batch wrapper cannot be used by Cargo ({pkg_config_bin})")
        pkg_config_bin = native
    return (pkg_config_bin, "")


def probe_pkg_config(
    pkgconfig_dir: Path, *, prefix: Path | None = None, target_os: str = ""
) -> tuple[bool, str]:
    pkg_config_bin, err = resolve_pkg_config_bin(prefix=prefix, target_os=target_os)
    if not pkg_config_bin:
        return (False, err)
    env = os.environ.copy()
    env["PKG_CONFIG_PATH"] = str(pkgconfig_dir)
    try:
        proc = subprocess.run(
            [pkg_config_bin, "--libs", "--static", "libzstd"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (False, f"failed to invoke pkg-config ({pkg_config_bin}): {exc}")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return (False, f"pkg-config probe for libzstd failed (rc={proc.returncode}): {detail}")
    if "-lzstd" not in (proc.stdout or ""):
        return (False, f"pkg-config output missing -lzstd: {proc.stdout.strip()!r}")
    return (True, proc.stdout.strip())


def verify_prefix(
    *,
    prefix: Path,
    cargo_lock: Path,
    target_os: str,
    target_arch: str,
    target_triple: str | None = None,
    fast: bool = False,
    version: str | None = None,
    require_pkg_config: bool = False,
) -> tuple[bool, str]:
    version = (version or "").strip() or read_zstd_sys_version(cargo_lock)
    resolved_target = (target_triple or "").strip() or default_target_triple(target_os, target_arch)
    expected_archive = archive_filename(target_os, resolved_target)
    expected_lib_ver = zstd_lib_version(version)

    if not prefix.is_dir():
        return (False, f"prefix directory does not exist: {prefix}")

    archive_path = prefix / "lib" / expected_archive
    if not archive_path.is_file() or archive_path.stat().st_size == 0:
        return (False, f"missing or empty static archive: {archive_path}")
    if target_os == "windows":
        for dll_candidate in (prefix / "bin" / "zstd.dll", prefix / "lib" / "zstd.dll"):
            if dll_candidate.exists():
                return (False, f"unexpected sibling DLL {dll_candidate} alongside static archive")

    pkgconfig_dir = prefix / "lib" / "pkgconfig"
    pc_path = pkgconfig_dir / PKGCONFIG_FILENAME
    if not pc_path.is_file() or pc_path.stat().st_size == 0:
        return (False, f"missing or empty pkg-config file: {pc_path}")
    pc_text = pc_path.read_text(encoding="utf-8", errors="replace")
    if "Name: libzstd" not in pc_text or "-lzstd" not in pc_text:
        return (False, f"pkg-config file {pc_path} missing Name: libzstd or -lzstd")
    if f"Version: {expected_lib_ver}" not in pc_text:
        return (
            False,
            f"pkg-config file {pc_path} does not match expected libzstd version {expected_lib_ver}",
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
    if manifest.get("zstd_sys_version") != version:
        return (
            False,
            f"manifest zstd_sys_version mismatch: expected {version!r}, got {manifest.get('zstd_sys_version')!r}",
        )
    if manifest.get("target_os") != target_os or manifest.get("target_arch") != target_arch:
        return (
            False,
            f"manifest platform mismatch: expected {target_os}/{target_arch}, "
            f"got {manifest.get('target_os')}/{manifest.get('target_arch')}",
        )
    if manifest.get("target_triple") != resolved_target:
        return (
            False,
            f"manifest target_triple mismatch: expected {resolved_target!r}, "
            f"got {manifest.get('target_triple')!r}",
        )
    if manifest.get("archive_filename") != expected_archive:
        return (
            False,
            f"manifest archive_filename mismatch: expected {expected_archive!r}, "
            f"got {manifest.get('archive_filename')!r}",
        )

    expected_pc_sha = manifest.get("pkgconfig_sha256")
    if isinstance(expected_pc_sha, str) and expected_pc_sha:
        actual_pc_sha = hashlib.sha256(pc_path.read_bytes()).hexdigest()
        if actual_pc_sha != expected_pc_sha:
            return (
                False,
                f"pkg-config SHA-256 mismatch for {pc_path}: "
                f"expected {expected_pc_sha}, got {actual_pc_sha}",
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

    if target_os == "windows":
        shim_rel = manifest.get("pkg_config_shim_filename")
        expected_shim_sha = manifest.get("pkg_config_shim_sha256")
        if not isinstance(shim_rel, str) or not shim_rel or not isinstance(expected_shim_sha, str) or not expected_shim_sha:
            return (False, f"manifest missing Windows pkg-config shim metadata: {manifest_path}")
        shim_path = prefix / shim_rel
        if not shim_path.is_file() or shim_path.stat().st_size == 0:
            return (False, f"missing or empty Windows pkg-config shim: {shim_path}")
        actual_shim_sha = hashlib.sha256(shim_path.read_bytes()).hexdigest()
        if actual_shim_sha != expected_shim_sha:
            return (
                False,
                f"pkg-config shim SHA-256 mismatch for {shim_path}: "
                f"expected {expected_shim_sha}, got {actual_shim_sha}",
            )

    if require_pkg_config:
        pc_ok, pc_msg = probe_pkg_config(pkgconfig_dir, prefix=prefix, target_os=target_os)
        if not pc_ok:
            return (False, pc_msg)

    return (
        True,
        f"verified Zstd static prefix at {prefix} (zstd-sys={version}, archive={expected_archive})",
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
    target_triple: str | None = None,
    build_if_missing: bool = False,
) -> Path:
    version = read_zstd_sys_version(cargo_lock)
    resolved_target = (target_triple or "").strip() or default_target_triple(target_os, target_arch)
    out_dir = find_built_out_dir(target_dir, profile, target_os, resolved_target)
    if out_dir is None and build_if_missing:
        env = os.environ.copy()
        env.pop("ZSTD_SYS_USE_PKG_CONFIG", None)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        cmd = ["cargo", "build", "--locked", "-p", "zstd-sys"]
        if profile == "release":
            cmd.append("--release")
        elif profile != "debug":
            cmd.extend(["--profile", profile])
        proc = subprocess.run(cmd, cwd=repo_root, env=env, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed with exit code {proc.returncode}")
        out_dir = find_built_out_dir(target_dir, profile, target_os, resolved_target)

    if out_dir is None:
        raise RuntimeError(
            f"could not find compiled zstd-sys {version} artifacts under {target_dir / profile / 'build'}"
        )

    expected_archive = archive_filename(target_os, resolved_target)
    archive_src = out_dir / expected_archive
    headers_dir = find_zstd_headers_dir(version, cargo_home, repo_root)

    prefix.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".zstd-prefix-stage-", dir=str(prefix.parent)))
    try:
        include_dir = staging / "include"
        include_dir.mkdir(parents=True, exist_ok=True)
        if headers_dir is not None:
            for header_name in ZSTD_HEADERS:
                src_header = headers_dir / header_name
                if src_header.is_file():
                    shutil.copy2(src_header, include_dir / header_name)

        lib_dir = staging / "lib"
        pkgconfig_dir = lib_dir / "pkgconfig"
        pkgconfig_dir.mkdir(parents=True, exist_ok=True)

        archive_dst = lib_dir / expected_archive
        shutil.copy2(archive_src, archive_dst)

        pc_text = render_pkgconfig(version)
        pc_dst = pkgconfig_dir / PKGCONFIG_FILENAME
        pc_dst.write_text(pc_text, encoding="utf-8", newline="\n")

        archive_bytes = archive_dst.read_bytes()
        pc_bytes = pc_dst.read_bytes()
        manifest = {
            "schema": PREFIX_SCHEMA_VERSION,
            "zstd_sys_version": version,
            "libzstd_version": zstd_lib_version(version),
            "target_os": target_os,
            "target_arch": target_arch,
            "target_triple": resolved_target,
            "profile": profile,
            "archive_filename": expected_archive,
            "archive_size": len(archive_bytes),
            "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
            "pkgconfig_filename": f"lib/pkgconfig/{PKGCONFIG_FILENAME}",
            "pkgconfig_sha256": hashlib.sha256(pc_bytes).hexdigest(),
        }
        if target_os == "windows":
            shim_dst = compile_pkg_config_shim(staging / "bin" / WINDOWS_SHIM_FILENAME, repo_root)
            manifest["pkg_config_shim_filename"] = f"bin/{WINDOWS_SHIM_FILENAME}"
            manifest["pkg_config_shim_sha256"] = hashlib.sha256(shim_dst.read_bytes()).hexdigest()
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
            target_triple=resolved_target,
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


def _merged_pkg_config_path(pkgconfig_dir: Path, existing: str | None = None) -> str:
    current = existing if existing is not None else os.environ.get("PKG_CONFIG_PATH", "")
    new_entry = str(pkgconfig_dir)
    if not current.strip():
        return new_entry
    parts = [p for p in current.split(os.pathsep) if p and p != new_entry]
    return os.pathsep.join([new_entry, *parts])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build, extract, and verify a prebuilt libzstd static install prefix."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_key = sub.add_parser("cache-key", help="Compute version- and compiler-pinned cache key.")
    p_key.add_argument("--cargo-lock", default="Cargo.lock")
    p_key.add_argument("--cargo-toml", default="Cargo.toml")
    p_key.add_argument("--os", dest="runner_os", default=platform.system())
    p_key.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_key.add_argument("--target", dest="target_triple", default=None)
    p_key.add_argument("--compiler-version", default=None)
    p_key.add_argument("--github-output", default=None)

    p_verify = sub.add_parser("verify", help="Verify an existing libzstd static prefix.")
    p_verify.add_argument("--prefix", required=True)
    p_verify.add_argument("--cargo-lock", default="Cargo.lock")
    p_verify.add_argument(
        "--version",
        default=None,
        help="Pre-resolved zstd-sys version (skips Cargo.lock parsing).",
    )
    p_verify.add_argument("--os", dest="runner_os", default=platform.system())
    p_verify.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_verify.add_argument("--target", dest="target_triple", default=None)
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
    p_verify.add_argument(
        "--require-pkg-config",
        action="store_true",
        help="Verify pkg-config is available and probes libzstd in the prefix before activating.",
    )

    p_extract = sub.add_parser(
        "extract", help="Extract a verified libzstd static prefix from Cargo build output."
    )
    p_extract.add_argument("--prefix", required=True)
    p_extract.add_argument("--target-dir", default="target")
    p_extract.add_argument("--profile", default="debug")
    p_extract.add_argument("--cargo-lock", default="Cargo.lock")
    p_extract.add_argument("--cargo-home", default=None)
    p_extract.add_argument("--repo-root", default=".")
    p_extract.add_argument("--os", dest="runner_os", default=platform.system())
    p_extract.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_extract.add_argument("--target", dest="target_triple", default=None)
    p_extract.add_argument(
        "--build",
        action="store_true",
        help="Run `cargo build --locked -p zstd-sys` if no built archive is found.",
    )

    args = parser.parse_args(argv)

    if args.command == "cache-key":
        info = compute_cache_key(
            cargo_lock=Path(args.cargo_lock),
            cargo_toml=Path(args.cargo_toml),
            runner_os=args.runner_os,
            runner_arch=args.runner_arch,
            target_triple=args.target_triple,
            compiler_version=args.compiler_version,
        )
        print(f"key={info['key']}")
        print(f"version={info['version']}")
        print(f"target={info['target']}")
        print(f"compiler_hash={info['compiler_hash']}")
        if args.github_output:
            _append_kv(
                Path(args.github_output),
                [
                    ("key", info["key"]),
                    ("version", info["version"]),
                    ("target", info["target"]),
                    ("compiler_hash", info["compiler_hash"]),
                ],
            )
        return 0

    if args.command == "verify":
        prefix = Path(os.path.expanduser(args.prefix)).resolve()
        target_os = normalize_os(args.runner_os)
        ok, msg = verify_prefix(
            prefix=prefix,
            cargo_lock=Path(args.cargo_lock),
            target_os=target_os,
            target_arch=normalize_arch(args.runner_arch),
            target_triple=args.target_triple,
            fast=args.fast,
            version=args.version,
            require_pkg_config=args.require_pkg_config,
        )
        print(msg)
        if args.github_output:
            _append_kv(Path(args.github_output), [("valid", "true" if ok else "false")])
        if ok:
            if args.github_env:
                pkgconfig_dir = prefix / "lib" / "pkgconfig"
                env_pairs = [
                    ("ZSTD_SYS_USE_PKG_CONFIG", "1"),
                    ("PKG_CONFIG_PATH", _merged_pkg_config_path(pkgconfig_dir)),
                ]
                resolved_pc, _ = resolve_pkg_config_bin(prefix=prefix, target_os=target_os)
                if resolved_pc:
                    env_pairs.append(("PKG_CONFIG", resolved_pc))
                _append_kv(Path(args.github_env), env_pairs)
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
            target_triple=args.target_triple,
            build_if_missing=args.build,
        )
        print(f"extracted verified Zstd static prefix to {prefix}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
