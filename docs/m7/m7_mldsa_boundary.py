#!/usr/bin/env python3
"""Persistent native aws_lc_primitive_boundary client for M7 ML-DSA-87 signing.

Resolves a prebuilt ``aws_lc_primitive_boundary`` binary without invoking
``cargo run``.  When no prebuilt binary is available, or if the subprocess
cannot start or exits unexpectedly, callers receive ``None`` and fall back
automatically to the pure-Python FIPS 204 ML-DSA-87 signer.
"""

from __future__ import annotations

import atexit
import os
import shlex
import subprocess
import threading
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MLDSA87_ALG = b"ML-DSA-87"
_MLDSA87_PUBLIC_KEY_LEN = 2592
_MLDSA87_SIGNATURE_LEN = 4627
_READY_BANNER = b"ready aws-lc-primitive-boundary-v1"


def _parse_kv_tokens(tokens: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            out[key] = value
    return out


def _decode_strict_typed_key(typed_key: bytes) -> bytes | None:
    if len(typed_key) < 8:
        return None
    alg_len = int.from_bytes(typed_key[:4], "big")
    alg_end = 4 + alg_len
    if alg_end + 4 > len(typed_key):
        return None
    alg = typed_key[4:alg_end]
    if alg != _MLDSA87_ALG:
        return None
    pk_len = int.from_bytes(typed_key[alg_end : alg_end + 4], "big")
    pk_start = alg_end + 4
    pk_end = pk_start + pk_len
    if pk_end != len(typed_key) or pk_len != _MLDSA87_PUBLIC_KEY_LEN:
        return None
    return typed_key[pk_start:pk_end]


def _resolve_prebuilt_boundary(cwd: Path | None = None) -> list[str] | None:
    if os.environ.get("PQVCS_M7_PURE_PYTHON_MLDSA") == "1":
        return None
    override = os.environ.get("PQVCS_PRIMITIVE_BOUNDARY")
    if override is not None:
        tokens = shlex.split(override)
        return tokens if tokens else None
    root = cwd or _REPO_ROOT
    target_dir_env = os.environ.get("CARGO_TARGET_DIR")
    if target_dir_env:
        target_dir = Path(target_dir_env)
        if not target_dir.is_absolute():
            target_dir = root / target_dir
    else:
        target_dir = root / "target"
    binary_name = "aws_lc_primitive_boundary.exe" if os.name == "nt" else "aws_lc_primitive_boundary"
    candidate = target_dir / "debug" / "examples" / binary_name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return [str(candidate)]
    return None


class _PersistentBoundaryClient:
    """Process-wide persistent stdio client for ``aws_lc_primitive_boundary``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._enabled = True
        self._unavailable = False

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = enabled
            if not enabled:
                self._close_locked()
            else:
                self._unavailable = False

    def reset(self) -> None:
        with self._lock:
            self._close_locked()
            self._unavailable = False

    def close(self) -> None:
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None and proc.stdin is not None:
                proc.stdin.write(b"quit\n")
                proc.stdin.flush()
        except OSError:
            pass
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except OSError:
                pass
        except OSError:
            pass

    def _ensure_started_locked(self) -> subprocess.Popen[bytes] | None:
        if not self._enabled or self._unavailable:
            return None
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        self._close_locked()
        command = _resolve_prebuilt_boundary(_REPO_ROOT)
        if not command:
            self._unavailable = True
            return None
        try:
            proc = subprocess.Popen(
                command,
                cwd=str(_REPO_ROOT),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            self._unavailable = True
            return None
        if proc.stdin is None or proc.stdout is None:
            self._proc = proc
            self._close_locked()
            self._unavailable = True
            return None
        try:
            ready = proc.stdout.readline()
        except OSError:
            self._proc = proc
            self._close_locked()
            self._unavailable = True
            return None
        if ready.rstrip(b"\r\n") != _READY_BANNER:
            self._proc = proc
            self._close_locked()
            self._unavailable = True
            return None
        self._proc = proc
        return proc

    def _request_locked(self, line: bytes) -> str | None:
        proc = self._ensure_started_locked()
        if proc is None or proc.stdin is None or proc.stdout is None:
            return None
        try:
            proc.stdin.write(line + b"\n")
            proc.stdin.flush()
            raw = proc.stdout.readline()
        except OSError:
            self._close_locked()
            return None
        if not raw:
            self._close_locked()
            return None
        try:
            return raw.decode("ascii").rstrip("\r\n")
        except UnicodeDecodeError:
            self._close_locked()
            self._unavailable = True
            return None

    def generate_seed_key(self, seed: bytes) -> tuple[str, bytes] | None:
        if len(seed) != 32:
            return None
        with self._lock:
            response = self._request_locked(f"generate-seed strict {seed.hex()}".encode("ascii"))
            if response is None:
                return None
            parts = response.split()
            if len(parts) < 3 or parts[:2] != ["ok", "generate-seed"]:
                # Older boundary binaries or unsupported commands disable native path.
                if parts[:2] == ["err", "input"]:
                    self._unavailable = True
                return None
            kv = _parse_kv_tokens(parts[2:])
            key_id = kv.get("keyid")
            alg_hex = kv.get("alg")
            typed_hex = kv.get("typedkey")
            if not key_id or not alg_hex or not typed_hex:
                return None
            try:
                alg = bytes.fromhex(alg_hex)
                typed_key = bytes.fromhex(typed_hex)
            except ValueError:
                return None
            if alg != _MLDSA87_ALG:
                return None
            raw_pk = _decode_strict_typed_key(typed_key)
            if raw_pk is None:
                return None
            return key_id, raw_pk

    def sign_with_key(self, key_id: str, message: bytes) -> bytes | None:
        with self._lock:
            if not self._enabled or self._proc is None or self._proc.poll() is not None:
                self._close_locked()
                return None
            response = self._request_locked(f"sign {key_id} {message.hex()}".encode("ascii"))
            if response is None:
                return None
            parts = response.split()
            if len(parts) < 3 or parts[:2] != ["ok", "sign"]:
                return None
            kv = _parse_kv_tokens(parts[2:])
            alg_hex = kv.get("alg")
            sig_hex = kv.get("signature")
            if not alg_hex or not sig_hex:
                return None
            try:
                alg = bytes.fromhex(alg_hex)
                signature = bytes.fromhex(sig_hex)
            except ValueError:
                return None
            if alg != _MLDSA87_ALG or len(signature) != _MLDSA87_SIGNATURE_LEN:
                return None
            return signature


_CLIENT = _PersistentBoundaryClient()
atexit.register(_CLIENT.close)


def generate_seed_key(seed: bytes) -> tuple[str, bytes] | None:
    return _CLIENT.generate_seed_key(seed)


def sign_with_key(key_id: str, message: bytes) -> bytes | None:
    return _CLIENT.sign_with_key(key_id, message)


def set_native_enabled(enabled: bool) -> None:
    _CLIENT.set_enabled(enabled)


def reset_boundary() -> None:
    _CLIENT.reset()


def is_prebuilt_available() -> bool:
    return _resolve_prebuilt_boundary(_REPO_ROOT) is not None
