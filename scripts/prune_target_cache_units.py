"""Cargo build-unit discovery, active-unit parsing, and retention helpers."""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

HEX_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
CLASSIC_HASH_SUFFIX_RE = re.compile(r"-([0-9a-f]{16})(?:\.[^./\\]+)*$")


@dataclass(frozen=True)
class ActiveCargoUnits:
    hashes: set[str] = field(default_factory=set)
    unhashed_targets: set[tuple[str, str]] = field(default_factory=set)

    def __bool__(self) -> bool:
        return bool(self.hashes or self.unhashed_targets)


def unit_timestamps(unit_dir: Path) -> tuple[float, float]:
    """Return (max_mtime, max_atime_or_mtime) across all files in `unit_dir`."""
    max_mtime = 0.0
    max_touch = 0.0
    for root, _dirs, files in os.walk(unit_dir):
        for name in files:
            fpath = Path(root) / name
            try:
                if fpath.is_symlink():
                    continue
                st = fpath.stat()
                if st.st_mtime > max_mtime:
                    max_mtime = st.st_mtime
                touch = max(st.st_atime, st.st_mtime)
                if touch > max_touch:
                    max_touch = touch
            except OSError:
                continue
    return max_mtime, max_touch


def extract_unit_hashes_from_path(raw_path: str) -> set[str]:
    """Extract 16-hex Cargo unit hash(es) from a POSIX or Windows artifact path.

    Supports both modern Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/...` paths
    and classic `<profile>/.fingerprint/<pkg>-<16hex>/...`, `build/<pkg>-<16hex>/...`,
    and `deps/<name>-<16hex>.*` paths.
    """
    hashes: set[str] = set()
    parts = [part for part in re.split(r"[/\\]", raw_path.strip()) if part]
    for idx, part in enumerate(parts):
        if part == "build":
            if idx + 2 < len(parts):
                candidate = parts[idx + 2].lower()
                if HEX_HASH_RE.match(candidate):
                    hashes.add(candidate)
            if idx + 1 < len(parts):
                match = CLASSIC_HASH_SUFFIX_RE.search(parts[idx + 1].lower())
                if match:
                    hashes.add(match.group(1))
        elif part in (".fingerprint", "deps"):
            if idx + 1 < len(parts):
                match = CLASSIC_HASH_SUFFIX_RE.search(parts[idx + 1].lower())
                if match:
                    hashes.add(match.group(1))
    return hashes


def parse_package_name_from_id(package_id: str) -> str | None:
    """Parse the Cargo package name from a PkgIdSpec URI or legacy package_id string.

    Supports:
    - Modern PkgIdSpec URIs (Cargo 1.77+):
      - `path+file:///path/to/dir#pkg-name@0.1.0` -> `pkg-name`
      - `path+file:///path/to/pkg-name#0.1.0` -> `pkg-name`
      - `registry+https://github.com/rust-lang/crates.io-index#serde@1.0.215` -> `serde`
      - `git+https://github.com/org/my-pkg.git?rev=abc#0.1.0` -> `my-pkg`
    - Legacy space-delimited IDs (Cargo < 1.77):
      - `pkg-name 0.1.0 (path+file:///path/to/pkg-name)` -> `pkg-name`
    """
    raw = package_id.strip()
    if not raw:
        return None

    # Legacy space-delimited format: "<name> <version> (<source>)"
    if " " in raw:
        name = raw.split(" ", 1)[0].strip()
        return name or None

    parsed = urlsplit(raw)
    fragment = parsed.fragment.strip()
    if fragment:
        if "@" in fragment:
            name = unquote(fragment.split("@", 1)[0].strip())
            return name or None
        if not fragment[0].isdigit():
            name = unquote(fragment)
            return name or None

    url_path = unquote(parsed.path).rstrip("/\\")
    if not url_path:
        return None
    segment = re.split(r"[/\\]", url_path)[-1].strip()
    if segment.endswith(".git"):
        segment = segment[:-4]
    return segment or None


def load_active_units(paths: list[Path]) -> ActiveCargoUnits:
    """Load active Cargo unit hashes and unhashed bin/example targets.

    Accepts:
    - Cargo JSON message streams (`--message-format=json` / `json-render-diagnostics`),
      extracting hashes from `compiler-artifact` (`filenames`, `executable`) and
      `build-script-executed` (`out_dir`) messages, plus `(pkg_name, fingerprint_name)`
      targets for unhashed non-test `bin` (`bin-<name>`) and `example`
      (`example-<name>`) artifacts.
    - Newline-delimited files containing bare 16-hex unit hashes or Cargo artifact paths.
    """
    active_hashes: set[str] = set()
    unhashed_targets: set[tuple[str, str]] = set()
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(
                f"prune-target-cache: warning: could not read active-units file {path} ({exc}).",
                file=sys.stderr,
            )
            continue

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                reason = record.get("reason")
                if reason == "compiler-artifact":
                    record_hashes: set[str] = set()
                    filenames = record.get("filenames")
                    if isinstance(filenames, list):
                        for item in filenames:
                            if isinstance(item, str):
                                record_hashes.update(extract_unit_hashes_from_path(item))
                    executable = record.get("executable")
                    if isinstance(executable, str):
                        record_hashes.update(extract_unit_hashes_from_path(executable))
                    if record_hashes:
                        active_hashes.update(record_hashes)
                    else:
                        package_id = record.get("package_id")
                        target = record.get("target")
                        profile = record.get("profile")
                        if isinstance(package_id, str) and isinstance(target, dict):
                            pkg_name = parse_package_name_from_id(package_id)
                            target_name = target.get("name")
                            kinds = target.get("kind")
                            is_test = (
                                bool(profile.get("test", False))
                                if isinstance(profile, dict)
                                else False
                            )
                            if (
                                pkg_name
                                and isinstance(target_name, str)
                                and target_name
                                and isinstance(kinds, list)
                            ):
                                if not is_test and "bin" in kinds:
                                    unhashed_targets.add((pkg_name, f"bin-{target_name}"))
                                if not is_test and "example" in kinds:
                                    unhashed_targets.add((pkg_name, f"example-{target_name}"))
                elif reason == "build-script-executed":
                    out_dir = record.get("out_dir")
                    if isinstance(out_dir, str):
                        active_hashes.update(extract_unit_hashes_from_path(out_dir))
                continue

            lowered = line.lower()
            if HEX_HASH_RE.match(lowered):
                active_hashes.add(lowered)
            else:
                active_hashes.update(extract_unit_hashes_from_path(line))

    return ActiveCargoUnits(hashes=active_hashes, unhashed_targets=unhashed_targets)


def load_active_unit_hashes(paths: list[Path]) -> set[str]:
    """Load active 16-hex Cargo unit hashes from Cargo JSON streams or unit manifests."""
    return load_active_units(paths).hashes


def select_retained_unhashed_units(
    matches_by_target: dict[tuple[str, str], list[tuple[Path, float]]],
    *,
    mtime_cutoff: float,
) -> set[Path]:
    """Select unit directories to retain for active unhashed `(pkg_name, fp_name)` targets.

    Always retains the newest unit directory for each active target, plus any
    additional matching unit directories whose `max_mtime >= mtime_cutoff` so
    multi-feature builds within the same job do not evict each other.
    """
    retained: set[Path] = set()
    for candidates in matches_by_target.values():
        if not candidates:
            continue
        newest_dir, _ = max(candidates, key=lambda item: (item[1], item[0].name))
        retained.add(newest_dir)
        for unit_dir, max_mtime in candidates:
            if max_mtime >= mtime_cutoff:
                retained.add(unit_dir)
    return retained


def is_dir_unit_retained(
    unit_dir: Path,
    unit_hash: str,
    *,
    active_unit_hashes: set[str] | None,
    use_cargo_units: bool | None = None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
) -> bool:
    cargo_units_mode = bool(active_unit_hashes) if use_cargo_units is None else use_cargo_units
    if cargo_units_mode:
        if active_unit_hashes and unit_hash in active_unit_hashes:
            return True
        return build_start is not None and unit_timestamps(unit_dir)[0] >= build_start
    max_mtime, max_touch = unit_timestamps(unit_dir)
    if use_atime and build_start is not None:
        return max_touch >= build_start
    return max_mtime >= mtime_cutoff
