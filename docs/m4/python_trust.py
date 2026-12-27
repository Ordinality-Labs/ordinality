#!/usr/bin/env python3
"""Independent Python trust and report layer for the approved M4 wire format.

This module deliberately separates three operations:

* the standalone byte reader from task 6.4 decodes and re-encodes records;
* structural comparisons bind keys, certificates and signed headers together;
* every signature or trust-relevant digest is evaluated by the approved AWS-LC
  primitive boundary, reached through the small Rust line-protocol helper.

Byte equality is never a signature verdict.  In particular, matching a Key_ID
or certificate ID only selects the key that must be used; the report becomes
``verified`` only after the boundary accepts the exact signature bytes.  If the
boundary cannot prove that it is the pinned AWS-LC agreement, or does not
support a required primitive, the report is ``unverified`` rather than a silent
pass or a structural substitute.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

try:
    from . import python_reader
except ImportError:  # direct unittest discovery/script use
    import python_reader  # type: ignore[no-redef]

STATUS_VERIFIED = "verified"
STATUS_INVALID = "invalid"
STATUS_UNVERIFIED = "unverified"

ALG_STRICT = python_reader.ALG_STRICT
ALG_COMPOSITE_RFC = python_reader.ALG_COMPOSITE_RFC
ALG_COMPOSITE_INTERIM = python_reader.ALG_COMPOSITE_INTERIM
ALG_HSS = b"HSS-L1-LMS-SHA256-M32-H15-W8"
PROFILE_DEFAULT = python_reader.PROFILE_DEFAULT_ID
PROFILE_STRICT = python_reader.PROFILE_STRICT_ID

APPROVED_PROVIDER = "aws-lc-rs"
APPROVED_PROVIDER_VERSION = "1.19.0"
APPROVED_SYS_VERSION = "0.47.0"
REQUIRED_DIGESTS = frozenset(("sha256", "sha384", "sha512"))
STANDARD_ALGORITHMS = frozenset((ALG_STRICT, ALG_COMPOSITE_RFC, ALG_COMPOSITE_INTERIM))
MLDSA87_PUBLIC_KEY_LEN = 2592
ECDSA_P384_PUBLIC_KEY_LEN = 97
COMPOSITE_PUBLIC_KEY_LEN = MLDSA87_PUBLIC_KEY_LEN + ECDSA_P384_PUBLIC_KEY_LEN
HSS_PUBLIC_KEY_LEN = 60
HSS_SIGNATURE_LEN = 1616


def enc_bytes(data: bytes) -> bytes:
    """Canonical B(item) encoding used for signature preimages and key IDs."""
    if len(data) > 0xFFFFFFFF:
        raise ValueError("byte string too large")
    return len(data).to_bytes(4, "big") + data


def enc_u64(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("u64 out of range")
    return value.to_bytes(8, "big")


def typed_public_key(algorithm: bytes, public_key: bytes) -> bytes:
    return enc_bytes(algorithm) + enc_bytes(public_key)


def rootdigest_v2(purpose: int, payload: bytes) -> bytes:
    return b"pqvcs/rootdigest/v2\0" + enc_u64(purpose) + enc_bytes(payload)


class BoundaryError(RuntimeError):
    """Transport or protocol failure at the primitive boundary."""


@dataclass(frozen=True)
class PrimitiveAgreement:
    provider: str
    provider_version: str
    sys_version: str
    backend: str
    algorithms: frozenset[bytes]
    digests: frozenset[str]
    hss: bytes | None

    def missing_reasons(self) -> list[str]:
        reasons: list[str] = []
        if self.provider != APPROVED_PROVIDER:
            reasons.append(f"provider {self.provider!r} is not {APPROVED_PROVIDER!r}")
        if self.provider_version != APPROVED_PROVIDER_VERSION:
            reasons.append(
                f"aws-lc-rs version {self.provider_version!r} is not pinned {APPROVED_PROVIDER_VERSION!r}"
            )
        if self.sys_version != APPROVED_SYS_VERSION:
            reasons.append(
                f"aws-lc-sys version {self.sys_version!r} is not pinned {APPROVED_SYS_VERSION!r}"
            )
        missing_digests = REQUIRED_DIGESTS - self.digests
        if missing_digests:
            reasons.append("missing digests " + ",".join(sorted(missing_digests)))
        return reasons

    def supports_signature(self, algorithm: bytes) -> bool:
        if algorithm == ALG_HSS:
            return self.hss == ALG_HSS
        return algorithm in self.algorithms


@dataclass(frozen=True)
class PrimitiveVerifyResult:
    outcome: str  # true, false, unavailable
    detail: str = ""


class PrimitiveBoundary:
    """Synchronous primitive interface. Implementations must not parse PQVCS records."""

    def agreement(self) -> PrimitiveAgreement:
        raise NotImplementedError

    def digest(self, algorithm: str, data: bytes) -> bytes:
        raise NotImplementedError

    def verify(
        self, algorithm: bytes, typed_key: bytes, payload: bytes, signature: bytes
    ) -> PrimitiveVerifyResult:
        raise NotImplementedError

    def close(self) -> None:
        pass


def _parse_kv_tokens(tokens: Iterable[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            out[key] = value
    return out


def _resolve_prebuilt_boundary(cwd: Path) -> Path | None:
    target_dir_env = os.environ.get("CARGO_TARGET_DIR")
    if target_dir_env:
        target_dir = Path(target_dir_env)
        if not target_dir.is_absolute():
            target_dir = cwd / target_dir
    else:
        target_dir = cwd / "target"
    binary_name = "aws_lc_primitive_boundary.exe" if os.name == "nt" else "aws_lc_primitive_boundary"
    candidate = target_dir / "debug" / "examples" / binary_name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return candidate
    return None


class SubprocessPrimitiveBoundary(PrimitiveBoundary):
    """Approved AWS-LC primitive boundary over the pinned Rust helper.

    The helper is intentionally small and primitive-only.  Python sends raw
    payload/signature/key bytes as hex and interprets only ``true``, ``false``
    or ``unavailable``; it never inspects Rust parser behavior or treats a
    matching byte string as a signature verification.
    """

    def __init__(self, command: Sequence[str] | str | None = None, cwd: Path | None = None):
        self._cwd = cwd or Path(__file__).resolve().parents[2]
        if command is None:
            override = os.environ.get("PQVCS_PRIMITIVE_BOUNDARY")
            if override:
                command = shlex.split(override)
            else:
                prebuilt = _resolve_prebuilt_boundary(self._cwd)
                if prebuilt is not None:
                    command = [str(prebuilt)]
                else:
                    command = [
                        "cargo",
                        "run",
                        "-q",
                        "--locked",
                        "-p",
                        "pqvcs-server-sim",
                        "--features",
                        "primitive-boundary",
                        "--example",
                        "aws_lc_primitive_boundary",
                    ]
        if isinstance(command, str):
            command = shlex.split(command)
        self._command = list(command)
        self._proc: subprocess.Popen[bytes] | None = None
        self._agreement: PrimitiveAgreement | None = None

    def _start(self) -> subprocess.Popen[bytes]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        try:
            proc = subprocess.Popen(
                self._command,
                cwd=str(self._cwd),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise BoundaryError(f"cannot start primitive boundary: {exc}") from exc
        assert proc.stdin is not None and proc.stdout is not None
        ready = proc.stdout.readline()
        if ready != b"ready aws-lc-primitive-boundary-v1\n":
            try:
                proc.kill()
            except OSError:
                pass
            raise BoundaryError("primitive boundary did not present the approved protocol")
        self._proc = proc
        return proc

    def _request(self, line: bytes) -> str:
        proc = self._start()
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write(line + b"\n")
            proc.stdin.flush()
            raw = proc.stdout.readline()
        except (BrokenPipeError, OSError) as exc:
            self.close()
            raise BoundaryError(f"primitive boundary transport failed: {exc}") from exc
        if not raw:
            self.close()
            raise BoundaryError("primitive boundary closed without a response")
        try:
            return raw.decode("ascii").rstrip("\n")
        except UnicodeDecodeError as exc:
            raise BoundaryError("primitive boundary returned non-ASCII protocol bytes") from exc

    def agreement(self) -> PrimitiveAgreement:
        if self._agreement is not None:
            return self._agreement
        response = self._request(b"agreement")
        parts = response.split()
        if len(parts) < 2 or parts[:2] != ["ok", "agreement"]:
            raise BoundaryError(f"bad agreement response: {response!r}")
        kv = _parse_kv_tokens(parts[2:])
        try:
            agreement = PrimitiveAgreement(
                provider=kv["provider"],
                provider_version=kv["provider_version"],
                sys_version=kv["sys_version"],
                backend=kv["backend"],
                algorithms=frozenset(x.encode("utf-8") for x in kv["algorithms"].split(",") if x),
                digests=frozenset(x for x in kv["digests"].split(",") if x),
                hss=kv.get("hss", "").encode("utf-8") or None,
            )
        except KeyError as exc:
            raise BoundaryError(f"agreement response missing {exc}") from exc
        self._agreement = agreement
        return agreement

    def digest(self, algorithm: str, data: bytes) -> bytes:
        response = self._request(b"digest " + algorithm.encode("ascii") + b" " + data.hex().encode("ascii"))
        parts = response.split()
        if len(parts) == 3 and parts[:2] == ["ok", "digest"]:
            try:
                return bytes.fromhex(parts[2])
            except ValueError as exc:
                raise BoundaryError("boundary returned malformed digest hex") from exc
        raise BoundaryError(f"boundary digest failure: {response}")

    def verify(
        self, algorithm: bytes, typed_key: bytes, payload: bytes, signature: bytes
    ) -> PrimitiveVerifyResult:
        command = b" ".join(
            (
                b"verify",
                algorithm.hex().encode("ascii"),
                typed_key.hex().encode("ascii"),
                payload.hex().encode("ascii"),
                signature.hex().encode("ascii"),
            )
        )
        response = self._request(command)
        parts = response.split()
        if len(parts) >= 3 and parts[:2] == ["ok", "verify"]:
            return PrimitiveVerifyResult(parts[2], parts[3] if len(parts) > 3 else "")
        raise BoundaryError(f"boundary verify failure: {response}")

    def generate_ephemeral_key(self, kind: str) -> Mapping[str, bytes]:
        """Generate a process-local test key at the boundary; no private bytes leave it."""
        response = self._request(b"generate " + kind.encode("ascii"))
        parts = response.split()
        if len(parts) >= 2 and parts[:2] == ["ok", "generate"]:
            kv = _parse_kv_tokens(parts[2:])
            try:
                return {key: bytes.fromhex(value) for key, value in kv.items()}
            except ValueError as exc:
                raise BoundaryError("boundary key generation returned malformed hex") from exc
        raise BoundaryError(f"boundary key generation failure: {response}")

    def sign_ephemeral(self, key_id: bytes, payload: bytes) -> Mapping[str, bytes]:
        """Sign with a process-local ephemeral test key, for fixture construction only."""
        response = self._request(b"sign " + key_id.hex().encode("ascii") + b" " + payload.hex().encode("ascii"))
        parts = response.split()
        if len(parts) >= 2 and parts[:2] == ["ok", "sign"]:
            kv = _parse_kv_tokens(parts[2:])
            try:
                return {key: bytes.fromhex(value) for key, value in kv.items()}
            except ValueError as exc:
                raise BoundaryError("boundary signing returned malformed hex") from exc
        raise BoundaryError(f"boundary signing failure: {response}")

    def selftest(self, kind: str, payload: bytes) -> Mapping[str, bytes]:
        response = self._request(b"selftest " + kind.encode("ascii") + b" " + payload.hex().encode("ascii"))
        parts = response.split()
        if len(parts) >= 2 and parts[:2] == ["ok", "selftest"]:
            kv = _parse_kv_tokens(parts[2:])
            try:
                return {key: bytes.fromhex(value) for key, value in kv.items()}
            except ValueError as exc:
                raise BoundaryError("boundary selftest returned malformed hex") from exc
        raise BoundaryError(f"boundary selftest failure: {response}")

    def hss_fixture(self) -> Mapping[str, bytes]:
        response = self._request(b"hssfixture")
        parts = response.split()
        if len(parts) >= 2 and parts[:2] == ["ok", "hssfixture"]:
            kv = _parse_kv_tokens(parts[2:])
            try:
                return {key: bytes.fromhex(value) for key, value in kv.items()}
            except ValueError as exc:
                raise BoundaryError("boundary HSS fixture returned malformed hex") from exc
        raise BoundaryError(f"boundary HSS fixture failure: {response}")

    def close(self) -> None:
        proc, self._proc = self._proc, None
        self._agreement = None
        if proc is None:
            return
        try:
            if proc.poll() is None and proc.stdin is not None:
                proc.stdin.write(b"quit\n")
                proc.stdin.flush()
                proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
            except OSError:
                pass
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    def __enter__(self) -> "SubprocessPrimitiveBoundary":
        self._start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@dataclass(frozen=True)
class CheckResult:
    name: str
    outcome: str
    detail: str = ""
    offset: int | None = None

    def plain(self) -> Mapping[str, object]:
        out: dict[str, object] = {"name": self.name, "outcome": self.outcome, "detail": self.detail}
        if self.offset is not None:
            out["offset"] = self.offset
        return out


@dataclass(frozen=True)
class TrustReport:
    object_type: str
    status: str
    checks: tuple[CheckResult, ...] = field(default_factory=tuple)
    payload_id: bytes = b""
    signer_key_ids: tuple[bytes, ...] = ()
    detail: str = ""

    def plain(self) -> Mapping[str, object]:
        return {
            "objectType": self.object_type,
            "status": self.status,
            "detail": self.detail,
            "payloadID": self.payload_id.hex(),
            "signerKeyIDs": [x.hex() for x in self.signer_key_ids],
            "checks": [x.plain() for x in self.checks],
        }

    def check(self, name: str) -> CheckResult | None:
        for item in self.checks:
            if item.name == name:
                return item
        return None


@dataclass(frozen=True)
class ParsedTypedKey:
    algorithm: bytes
    public_key: bytes
    encoded: bytes


def _invalid_report(object_type: str, check: str, detail: str, offset: int | None = None) -> TrustReport:
    return TrustReport(
        object_type=object_type,
        status=STATUS_INVALID,
        checks=(CheckResult(check, "fail", detail, offset),),
        detail=detail,
    )


def _combine_status(results: Iterable[TrustReport]) -> str:
    statuses = [r.status for r in results]
    if STATUS_INVALID in statuses:
        return STATUS_INVALID
    if STATUS_UNVERIFIED in statuses:
        return STATUS_UNVERIFIED
    return STATUS_VERIFIED


def _decode_len_prefixed(data: bytes, offset: int = 0) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError(f"truncated length at byte {offset}")
    size = int.from_bytes(data[offset : offset + 4], "big")
    start = offset + 4
    end = start + size
    if end > len(data):
        raise ValueError(f"truncated byte string at byte {offset}")
    return data[start:end], end


def parse_typed_public_key(encoded: bytes) -> ParsedTypedKey:
    algorithm, at = _decode_len_prefixed(encoded, 0)
    public, end = _decode_len_prefixed(encoded, at)
    if end != len(encoded):
        raise ValueError(f"typed key trailing bytes at byte {end}")
    expected = {
        ALG_STRICT: MLDSA87_PUBLIC_KEY_LEN,
        ALG_COMPOSITE_RFC: COMPOSITE_PUBLIC_KEY_LEN,
        ALG_COMPOSITE_INTERIM: COMPOSITE_PUBLIC_KEY_LEN,
        ALG_HSS: HSS_PUBLIC_KEY_LEN,
    }.get(algorithm)
    if expected is None:
        raise ValueError("unknown typed key algorithm")
    if len(public) != expected:
        raise ValueError(f"public key length {len(public)} is not {expected}")
    if algorithm in (ALG_COMPOSITE_RFC, ALG_COMPOSITE_INTERIM):
        point = public[MLDSA87_PUBLIC_KEY_LEN:]
        if len(point) != ECDSA_P384_PUBLIC_KEY_LEN or point[:1] != b"\x04":
            raise ValueError("ECDSA P-384 point is not uncompressed")
        if not p384_point_on_curve(point):
            raise ValueError("ECDSA P-384 point is not on the curve")
    return ParsedTypedKey(algorithm, public, encoded)


def p384_point_on_curve(point: bytes) -> bool:
    if len(point) != ECDSA_P384_PUBLIC_KEY_LEN or point[:1] != b"\x04":
        return False
    x = int.from_bytes(point[1:49], "big")
    y = int.from_bytes(point[49:97], "big")
    p = int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16)
    a = p - 3
    b = int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)
    if x >= p or y >= p:
        return False
    return (y * y - (x * x * x + a * x + b)) % p == 0


def key_id_for_typed_key(boundary: PrimitiveBoundary, typed_key: bytes) -> bytes:
    parsed = parse_typed_public_key(typed_key)
    if parsed.algorithm == ALG_HSS:
        return boundary.digest("sha384", enc_bytes(parsed.algorithm) + enc_bytes(parsed.public_key))
    if parsed.algorithm == ALG_STRICT:
        return boundary.digest("sha384", enc_bytes(b"ML-DSA-87") + enc_bytes(parsed.public_key))
    mldsa = parsed.public_key[:MLDSA87_PUBLIC_KEY_LEN]
    ecdsa = parsed.public_key[MLDSA87_PUBLIC_KEY_LEN:]
    preimage = enc_bytes(parsed.algorithm) + enc_bytes(mldsa) + enc_bytes(ecdsa)
    return boundary.digest("sha384", preimage)


def component_key_ids(boundary: PrimitiveBoundary, parsed: ParsedTypedKey) -> tuple[bytes, ...]:
    if parsed.algorithm in (ALG_COMPOSITE_RFC, ALG_COMPOSITE_INTERIM):
        mldsa = parsed.public_key[:MLDSA87_PUBLIC_KEY_LEN]
        ecdsa = parsed.public_key[MLDSA87_PUBLIC_KEY_LEN:]
        return (
            boundary.digest("sha384", enc_bytes(b"ML-DSA-87") + enc_bytes(mldsa)),
            boundary.digest("sha384", enc_bytes(b"ECDSA-P384") + enc_bytes(ecdsa)),
        )
    if parsed.algorithm == ALG_STRICT:
        return (boundary.digest("sha384", enc_bytes(b"ML-DSA-87") + enc_bytes(parsed.public_key)),)
    return (key_id_for_typed_key(boundary, parsed.encoded),)


def signed_header_parts(record: python_reader.DecodedRecord) -> tuple[bytes, bytes, tuple[bytes, ...]]:
    value = record.fields.get("SH")
    if not isinstance(value, python_reader.SequenceValue) or len(value.items) != 3:
        raise ValueError("record does not carry a signed header")
    profile, algorithm, key_list = value.items
    if not isinstance(profile, python_reader.BytesValue) or not isinstance(algorithm, python_reader.BytesValue):
        raise ValueError("signed header profile/algorithm is malformed")
    if not isinstance(key_list, python_reader.ListValue):
        raise ValueError("signed header key list is malformed")
    keys: list[bytes] = []
    for item in key_list.items:
        if not isinstance(item, python_reader.BytesValue):
            raise ValueError("signed header key ID is malformed")
        keys.append(item.data)
    return profile.data, algorithm.data, tuple(keys)


class TrustVerifier:
    """Cryptographic trust checker. It owns no replay state and writes nothing."""

    def __init__(self, boundary: PrimitiveBoundary):
        self.boundary = boundary

    def _agreement_report(self, object_type: str, algorithm: bytes) -> TrustReport | None:
        try:
            agreement = self.boundary.agreement()
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"primitive agreement unavailable: {exc}")
        reasons = agreement.missing_reasons()
        if reasons:
            return TrustReport(
                object_type,
                STATUS_UNVERIFIED,
                checks=(CheckResult("primitive-agreement", "unavailable", "; ".join(reasons)),),
                detail="missing cryptographic agreement",
            )
        if not agreement.supports_signature(algorithm):
            return TrustReport(
                object_type,
                STATUS_UNVERIFIED,
                checks=(CheckResult("primitive-agreement", "unavailable", f"algorithm {algorithm!r} not supported")),
                detail="missing cryptographic agreement for signature algorithm",
            )
        return None

    def verify_signed_payload(
        self,
        payload: bytes,
        signature_algorithm: bytes,
        signature: bytes,
        typed_key: bytes,
        expected_type: str | None = None,
    ) -> TrustReport:
        """Verify one signed M4 payload without inferring truth from bytes alone.

        ``signature_algorithm`` is the algorithm named by the detached carrier.
        It must equal the signed-header algorithm. The header Key_ID comparison
        only selects/binds the key; it is reported as ``key-binding`` and can
        never substitute for the separate boundary ``signature`` check.
        """
        object_type = expected_type or "signed-object"
        early = self._agreement_report(object_type, signature_algorithm)
        if early is not None:
            return early
        try:
            record = python_reader.decode_any(payload)
            if expected_type is not None and record.record_type != expected_type:
                return _invalid_report(object_type, "record-type", f"decoded {record.record_type}, expected {expected_type}", 0)
            object_type = record.record_type
            encoded = python_reader.encode_record(record)
            if encoded != payload:
                return _invalid_report(object_type, "roundtrip", "accepted bytes do not re-encode exactly", 0)
            profile, header_alg, header_key_ids = signed_header_parts(record)
        except python_reader.DecodeError as exc:
            return _invalid_report(object_type, "decode", f"{exc.code}: {exc}", exc.offset)
        except (ValueError, python_reader.SpecError) as exc:
            return _invalid_report(object_type, "decode", str(exc), 0)

        checks: list[CheckResult] = []
        if header_alg != signature_algorithm:
            return _invalid_report(object_type, "algorithm-binding", "carrier algorithm differs from signed-header algorithm", 0)
        expected_profile = PROFILE_STRICT if signature_algorithm == ALG_STRICT else PROFILE_DEFAULT
        if profile != expected_profile:
            return _invalid_report(object_type, "profile-binding", "signature algorithm does not belong to signed-header profile", 0)

        try:
            parsed_key = parse_typed_public_key(typed_key)
        except ValueError as exc:
            return _invalid_report(object_type, "typed-key", str(exc), 0)
        if parsed_key.algorithm != signature_algorithm:
            return _invalid_report(object_type, "algorithm-binding", "typed key algorithm differs from signature algorithm", 0)

        try:
            actual_components = component_key_ids(self.boundary, parsed_key)
        except (BoundaryError, ValueError) as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for key digest: {exc}")
        if actual_components != header_key_ids:
            return _invalid_report(object_type, "key-binding", "signed-header component Key_IDs do not match typed key", 0)
        checks.append(CheckResult("key-binding", "pass", "component Key_IDs select the typed key; not a signature verdict"))

        try:
            payload_id = self.boundary.digest("sha384", payload)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for payload digest: {exc}")
        try:
            verdict = self.boundary.verify(signature_algorithm, typed_key, payload, signature)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for signature: {exc}")
        if verdict.outcome == "unavailable":
            return TrustReport(
                object_type,
                STATUS_UNVERIFIED,
                checks=tuple(checks) + (CheckResult("signature", "unavailable", verdict.detail),),
                payload_id=payload_id,
                signer_key_ids=header_key_ids,
                detail="primitive boundary cannot verify this algorithm",
            )
        if verdict.outcome != "true":
            checks.append(CheckResult("signature", "fail", verdict.detail or "signature verification failed"))
            return TrustReport(
                object_type,
                STATUS_INVALID,
                checks=tuple(checks),
                payload_id=payload_id,
                signer_key_ids=header_key_ids,
                detail="signature verification failed",
            )
        checks.append(CheckResult("signature", "pass", "AWS-LC primitive boundary verified exact signature bytes"))
        return TrustReport(
            object_type,
            STATUS_VERIFIED,
            checks=tuple(checks),
            payload_id=payload_id,
            signer_key_ids=header_key_ids,
            detail="signature verified",
        )

    def parse_certificate_package(self, package: bytes) -> tuple[bytes, python_reader.DecodedRecord, bytes, bytes, bytes]:
        """Decode B(C)||B(rootAlgorithm)||B(index)||B(rootSignature)."""
        cert_payload, at = _decode_len_prefixed(package, 0)
        root_alg, at = _decode_len_prefixed(package, at)
        index, at = _decode_len_prefixed(package, at)
        signature, at = _decode_len_prefixed(package, at)
        if at != len(package):
            raise ValueError(f"certificate package trailing bytes at byte {at}")
        record = python_reader.decode_record_value("logkeycert/v2", cert_payload)
        return cert_payload, record, root_alg, index, signature

    def verify_certificate_package(
        self,
        package: bytes,
        root_keys: Mapping[bytes, bytes],
    ) -> TrustReport:
        """Verify a logkeycert/v2 detached root package.

        ``root_keys`` is external trust input: root Key_ID -> typed public key.
        A missing key never becomes a pass; the result is unverified.
        """
        object_type = "logkeycert/v2-package"
        try:
            cert_payload, cert, root_alg, index, signature = self.parse_certificate_package(package)
        except python_reader.DecodeError as exc:
            return _invalid_report(object_type, "certificate-decode", f"{exc.code}: {exc}", exc.offset)
        except (ValueError, python_reader.SpecError) as exc:
            text = str(exc)
            offset = 0
            if " at byte " in text:
                try:
                    offset = int(text.rsplit(" at byte ", 1)[1])
                except ValueError:
                    offset = 0
            return _invalid_report(object_type, "certificate-package", text, offset)

        early = self._agreement_report(object_type, root_alg)
        if early is not None:
            return early
        root_field = cert.fields.get("root")
        if not isinstance(root_field, python_reader.BytesValue):
            return _invalid_report(object_type, "certificate-decode", "missing root Key_ID", 0)
        root_typed = root_keys.get(root_field.data)
        if root_typed is None:
            return TrustReport(
                object_type,
                STATUS_UNVERIFIED,
                checks=(CheckResult("root-trust-input", "unavailable", "root Key_ID is not externally pinned"),),
                detail="missing trusted root key",
            )
        try:
            parsed_root = parse_typed_public_key(root_typed)
        except ValueError as exc:
            return _invalid_report(object_type, "root-key", str(exc), 0)
        if parsed_root.algorithm != root_alg:
            return _invalid_report(object_type, "root-algorithm", "root package algorithm differs from pinned key", 0)
        try:
            actual_root_id = key_id_for_typed_key(self.boundary, root_typed)
        except (BoundaryError, ValueError) as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for root key digest: {exc}")
        if actual_root_id != root_field.data:
            return _invalid_report(object_type, "root-key-binding", "pinned root key does not match certificate root Key_ID", 0)

        checks = [CheckResult("root-key-binding", "pass", "external root key matches certificate root Key_ID; not a signature verdict")]
        if root_alg == ALG_HSS:
            if len(index) != 4 or len(signature) != HSS_SIGNATURE_LEN:
                return _invalid_report(object_type, "hss-framing", "strict HSS index or signature length is wrong", 0)
            q = int.from_bytes(signature[4:8], "big")
            if index != signature[4:8] or q >= 32768:
                return _invalid_report(object_type, "hss-framing", "package index does not equal in-range HSS q", 0)
        elif index:
            return _invalid_report(object_type, "root-index", "composite root package index must be empty", 0)
        checks.append(CheckResult("root-index", "pass", "root package framing matches its algorithm"))

        digest_record = rootdigest_v2(1, cert_payload)
        try:
            root_message = self.boundary.digest("sha384", digest_record)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for rootdigest digest: {exc}")
        try:
            verdict = self.boundary.verify(root_alg, root_typed, root_message, signature)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for root signature: {exc}")
        if verdict.outcome == "unavailable":
            return TrustReport(
                object_type,
                STATUS_UNVERIFIED,
                checks=tuple(checks) + (CheckResult("root-signature", "unavailable", verdict.detail),),
                detail="primitive boundary cannot verify root signature",
            )
        if verdict.outcome != "true":
            checks.append(CheckResult("root-signature", "fail", verdict.detail or "root signature verification failed"))
            return TrustReport(object_type, STATUS_INVALID, checks=tuple(checks), detail="root signature verification failed")
        checks.append(CheckResult("root-signature", "pass", "AWS-LC primitive boundary verified root signature"))

        log_key_value = cert.fields.get("logKey")
        log_key_id_value = cert.fields.get("logKeyID")
        if not isinstance(log_key_value, python_reader.SequenceValue) and not isinstance(log_key_value, python_reader.BytesValue):
            return _invalid_report(object_type, "certificate-decode", "missing typed log key", 0)
        # The wire-table B(alg)||B(key) concatenation is represented as a sequence.
        if isinstance(log_key_value, python_reader.SequenceValue):
            log_key_typed = log_key_value.encode()
        else:
            log_key_typed = log_key_value.data
        try:
            parsed_log_key = parse_typed_public_key(log_key_typed)
        except ValueError as exc:
            return _invalid_report(object_type, "log-key", str(exc), 0)
        try:
            actual_log_key_id = key_id_for_typed_key(self.boundary, log_key_typed)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for log key digest: {exc}")
        if not isinstance(log_key_id_value, python_reader.BytesValue) or actual_log_key_id != log_key_id_value.data:
            return _invalid_report(object_type, "log-key-binding", "certificate logKeyID does not match typed log key", 0)
        log_profile_value = cert.fields.get("logProfile")
        root_profile_value = cert.fields.get("rootProfile")
        if not isinstance(log_profile_value, python_reader.BytesValue) or not isinstance(root_profile_value, python_reader.BytesValue):
            return _invalid_report(object_type, "certificate-decode", "certificate profile fields are malformed", 0)
        expected_log_profile = PROFILE_STRICT if parsed_log_key.algorithm == ALG_STRICT else PROFILE_DEFAULT
        if log_profile_value.data != expected_log_profile:
            return _invalid_report(object_type, "log-key-profile", "typed log key algorithm does not match certificate log profile", 0)
        expected_root_profile = PROFILE_STRICT if parsed_root.algorithm == ALG_HSS else PROFILE_DEFAULT
        if root_profile_value.data != expected_root_profile:
            return _invalid_report(object_type, "root-profile", "root key algorithm does not match certificate root profile", 0)
        checks.append(CheckResult("log-key-binding", "pass", "certificate log Key_ID recomputed through boundary"))
        checks.append(CheckResult("profile-binding", "pass", "log and root key algorithms match their certificate profiles"))
        try:
            payload_id = self.boundary.digest("sha384", cert_payload)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for certificate digest: {exc}")
        return TrustReport(
            object_type,
            STATUS_VERIFIED,
            checks=tuple(checks),
            payload_id=payload_id,
            signer_key_ids=(root_field.data,),
            detail="certificate package verified",
        )

    def verify_checkpoint(
        self,
        checkpoint_payload: bytes,
        signature_algorithm: bytes,
        signature: bytes,
        certificate_package: bytes,
        root_keys: Mapping[bytes, bytes],
    ) -> TrustReport:
        """Verify checkpoint/v2 through its exact scoped certificate chain."""
        object_type = "checkpoint/v2"
        cert_report = self.verify_certificate_package(certificate_package, root_keys)
        if cert_report.status != STATUS_VERIFIED:
            return TrustReport(
                object_type,
                cert_report.status,
                checks=tuple(CheckResult("certificate." + c.name, c.outcome, c.detail, c.offset) for c in cert_report.checks),
                detail="certificate chain did not verify: " + cert_report.detail,
            )
        try:
            cert_payload, cert, _root_alg, _index, _root_sig = self.parse_certificate_package(certificate_package)
            checkpoint = python_reader.decode_record_value(object_type, checkpoint_payload)
        except python_reader.DecodeError as exc:
            return _invalid_report(object_type, "decode", f"{exc.code}: {exc}", exc.offset)
        except (ValueError, python_reader.SpecError) as exc:
            return _invalid_report(object_type, "decode", str(exc), 0)

        checks: list[CheckResult] = [CheckResult("certificate", "pass", "scoped certificate chain verified")]
        try:
            cert_id = self.boundary.digest("sha384", cert_payload)
        except BoundaryError as exc:
            return TrustReport(object_type, STATUS_UNVERIFIED, detail=f"missing cryptographic agreement for certificate digest: {exc}")
        cert_ref = checkpoint.fields.get("cert")
        if not isinstance(cert_ref, python_reader.BytesValue) or cert_ref.data != cert_id:
            return _invalid_report(object_type, "certificate-binding", "checkpoint cert field is not the supplied certificate payload ID", 0)
        checks.append(CheckResult("certificate-binding", "pass", "checkpoint names exact certificate payload ID; not a signature verdict"))

        def uint_field(name: str) -> int:
            value = checkpoint.fields.get(name)
            if not isinstance(value, python_reader.UIntValue):
                raise ValueError(f"missing integer field {name}")
            return value.value

        def bytes_field(record: python_reader.DecodedRecord, name: str) -> bytes:
            value = record.fields.get(name)
            if not isinstance(value, python_reader.BytesValue):
                raise ValueError(f"missing byte field {name}")
            return value.data

        # Usage lives on the certificate, not the checkpoint.
        cert_usage_value = cert.fields.get("usage")
        cert_kind_mask = cert.fields.get("kindMask")
        cert_epoch = cert.fields.get("epoch")
        cert_nb = cert.fields.get("notBeforeMs")
        cert_na = cert.fields.get("notAfterMs")
        if not all(
            isinstance(x, python_reader.UIntValue)
            for x in (cert_usage_value, cert_kind_mask, cert_epoch, cert_nb, cert_na)
        ):
            return _invalid_report(object_type, "certificate-decode", "certificate scalar fields are malformed", 0)
        assert isinstance(cert_usage_value, python_reader.UIntValue)
        assert isinstance(cert_kind_mask, python_reader.UIntValue)
        assert isinstance(cert_epoch, python_reader.UIntValue)
        assert isinstance(cert_nb, python_reader.UIntValue)
        assert isinstance(cert_na, python_reader.UIntValue)
        kind = uint_field("kind")
        epoch = uint_field("epoch")
        checkpoint_ms = uint_field("checkpointMs")
        cert_domain = cert.fields.get("domain")
        cert_scope = cert.fields.get("scope")
        cert_log = cert.fields.get("log")
        cert_log_profile = cert.fields.get("logProfile")
        cert_hash_alg = cert.fields.get("hashAlg")
        checkpoint_domain = checkpoint.fields.get("domain")
        checkpoint_log = checkpoint.fields.get("log")
        checkpoint_profile = checkpoint.fields.get("profile")
        checkpoint_hash = checkpoint.fields.get("nativeHash")
        byte_fields = (
            cert_domain,
            cert_log,
            cert_log_profile,
            cert_hash_alg,
            checkpoint_domain,
            checkpoint_log,
            checkpoint_profile,
            checkpoint_hash,
        )
        if not all(isinstance(x, python_reader.BytesValue) for x in byte_fields) or not isinstance(cert_scope, python_reader.UIntValue):
            return _invalid_report(object_type, "certificate-decode", "certificate or checkpoint binding fields are malformed", 0)
        assert isinstance(cert_domain, python_reader.BytesValue)
        assert isinstance(cert_log, python_reader.BytesValue)
        assert isinstance(cert_log_profile, python_reader.BytesValue)
        assert isinstance(cert_hash_alg, python_reader.BytesValue)
        assert isinstance(checkpoint_domain, python_reader.BytesValue)
        assert isinstance(checkpoint_log, python_reader.BytesValue)
        assert isinstance(checkpoint_profile, python_reader.BytesValue)
        assert isinstance(checkpoint_hash, python_reader.BytesValue)
        if cert_domain.data != checkpoint_domain.data:
            return _invalid_report(object_type, "certificate-domain", "checkpoint domain is outside certificate domain", 0)
        if cert_scope.value == 1 and cert_log.data != checkpoint_log.data:
            return _invalid_report(object_type, "certificate-log", "checkpoint log is outside exact certificate scope", 0)
        if cert_log_profile.data != checkpoint_profile.data:
            return _invalid_report(object_type, "certificate-profile", "checkpoint profile differs from certificate log profile", 0)
        if cert_hash_alg.data != checkpoint_hash.data:
            return _invalid_report(object_type, "certificate-hash", "checkpoint native hash differs from certificate hash algorithm", 0)
        if cert_usage_value.value & 1 == 0:
            return _invalid_report(object_type, "certificate-usage", "certificate lacks checkpoint usage bit 0", 0)
        if cert_kind_mask.value & (1 << (kind - 1)) == 0:
            return _invalid_report(object_type, "certificate-scope", "checkpoint kind is outside certificate kind mask", 0)
        if epoch != cert_epoch.value:
            return _invalid_report(object_type, "certificate-epoch", "checkpoint epoch differs from certificate epoch", 0)
        if not cert_nb.value <= checkpoint_ms < cert_na.value:
            return _invalid_report(object_type, "certificate-time", "checkpoint time is outside certificate validity", 0)
        checks.append(CheckResult("certificate-scope", "pass", "domain, log, profile, hash, usage, kind, epoch and validity interval match"))

        log_key_value = cert.fields.get("logKey")
        if not isinstance(log_key_value, python_reader.SequenceValue):
            return _invalid_report(object_type, "certificate-decode", "certificate typed log key is malformed", 0)
        log_key_typed = log_key_value.encode()
        sig_report = self.verify_signed_payload(
            checkpoint_payload,
            signature_algorithm,
            signature,
            log_key_typed,
            expected_type=object_type,
        )
        checks.extend(sig_report.checks)
        if sig_report.status != STATUS_VERIFIED:
            return TrustReport(
                object_type,
                sig_report.status,
                checks=tuple(checks),
                payload_id=sig_report.payload_id,
                signer_key_ids=sig_report.signer_key_ids,
                detail=sig_report.detail,
            )
        return TrustReport(
            object_type,
            STATUS_VERIFIED,
            checks=tuple(checks),
            payload_id=sig_report.payload_id,
            signer_key_ids=sig_report.signer_key_ids,
            detail="checkpoint and certificate chain verified",
        )
