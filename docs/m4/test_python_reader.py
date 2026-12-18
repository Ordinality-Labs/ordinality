#!/usr/bin/env python3
"""Positive and exact-negative tests for the independent Python wire reader."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import python_reader as pr  # noqa: E402


def u(value: int) -> bytes:
    return value.to_bytes(8, "big")


def n(value: int) -> bytes:
    return value.to_bytes(4, "big")


def b(data: bytes) -> bytes:
    return n(len(data)) + data


def d(fill: int) -> bytes:
    return b(bytes([fill & 0xFF]) * 16)


def k(fill: int) -> bytes:
    return b(bytes([fill & 0xFF]) * 48)


def oid(fill: int, alg: bytes = b"sha384") -> bytes:
    width = 48 if alg == b"sha384" else 64
    return b(alg) + b(bytes([fill & 0xFF]) * width)


def sh_composite(fill: int = 7) -> bytes:
    return (
        b(pr.PROFILE_DEFAULT_ID)
        + b(pr.ALG_COMPOSITE_RFC)
        + n(2)
        + k(fill)
        + k(fill + 1)
    )


def sh_strict(fill: int = 9) -> bytes:
    return b(pr.PROFILE_STRICT_ID) + b(pr.ALG_STRICT) + n(1) + k(fill)


def ctx_bytes(first: int = 0x40) -> bytes:
    return d(first) + d(first + 1) + d(first + 2) + d(first + 3) + u(0)


def split_parts(expr: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    i = 0
    while i < len(expr):
        if expr[i] == "(":
            depth += 1
        elif expr[i] == ")":
            depth -= 1
        elif depth == 0 and expr.startswith("||", i):
            parts.append(expr[start:i].strip())
            i += 2
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return [part for part in parts if part]


def uint_choice(record_type: str, field: str, encoding: str) -> int:
    overrides = {
        ("rootdigest/v2", "purpose"): 3,
        ("capsule/v1", "kind"): 2,
        ("agentrun/v1", "kind"): 3,
        ("agentrun/v1", "terminalType"): 7,
        ("land-receipt/v1", "tier"): 1,
        ("land-receipt/v1", "state"): 1,
        ("evidencemanifest/v1", "requiredCount"): 0,
        ("policy/v1", "e5Human"): 1,
        ("policy/v1", "e5Agent"): 2,
        ("policy/v1", "waitEnabled"): 1,
        ("policy/v1", "maxRequests"): 1,
        ("delegation/v2", "notBeforeMs"): 1,
        ("delegation/v2", "expiryMs"): 1000,
        ("logkeycert/v2", "notBeforeMs"): 1,
        ("logkeycert/v2", "notAfterMs"): 1000,
        ("logkeycert/v2", "scope"): 1,
        ("logkeycert/v2", "kindMask"): 1,
        ("logkeycert/v2", "usage"): 1,
        ("logkeycert/v2", "rotationMode"): 1,
        ("checkpoint/v2", "kind"): 1,
        ("identity/v2", "kind"): 1,
        ("identity/v2", "phase"): 1,
        ("identity/v2", "principalKind"): 1,
        ("identity/v2", "purposes"): 1,
        ("approval/v2", "role"): 1,
        ("approval/v2", "decision"): 1,
        ("delegation-revocation/v1", "reason"): 1,
        ("http-request/v1", "method"): 1,
        ("merge-resolution/v1", "mode"): 1,
        ("fork-evidence/v1", "kind"): 1,
        ("holdapproval/v1", "vote"): 1,
        ("review-verdict/v1", "verdict"): 1,
        ("review-verdict/v1", "carry"): 1,
        ("review-verdict/v1", "involvement"): 0,
        ("checkstmt/v1", "outcome"): 1,
        ("checkstmt/v1", "startedMs"): 1,
        ("checkstmt/v1", "endedMs"): 1,
        ("rulemanifest/v1", "overlapBytes"): 1,
        ("scanevidence/v1", "verdict"): 2,
        ("redaction/v1", "phase"): 1,
        ("redaction/v1", "reason"): 0,
        ("redacted/v1", "status"): 1,
        ("legalhold/v1", "op"): 1,
    }
    if (record_type, field) in overrides:
        return overrides[(record_type, field)]
    if encoding.startswith("U(") and encoding.endswith(")"):
        text = encoding[2:-1]
        if text.isdigit():
            return int(text)
        if ".." in text:
            return int(text.split("..", 1)[0].rsplit(" ", 1)[-1])
        import re

        nums = re.findall(r"(?<!\d)(\d+)(?=\s*(?:\||[A-Za-z]|$))", text)
        if nums:
            return int(nums[0])
    return 1


def byte_choice(record_type: str, field: str, encoding: str) -> bytes:
    if encoding == "B(48)" or field in {"targetKeyID", "delegator"}:
        return bytes([0x51]) * 48
    if encoding == "B(16)" or field == "repoID":
        return bytes([0x40]) * 16
    if encoding == "B(ASCII)":
        if field in {"nativeHash", "hashAlg"}:
            return b"sha384"
        if field in {"logProfile", "rootProfile", "profile"}:
            return b"pqvcs-profile-default-v1"
        return b"ascii"
    empty_fields = {
        ("envelope/v2", "m1Reserved"),
        ("envelope/v2", "mergeRecord"),
        ("release-manifest/v1", "previousManifest"),
        ("release-manifest/v1", "tagEntry"),
        ("redaction/v1", "prevStatusDigest"),
        ("redaction/v1", "authDigestRef"),
        ("legalhold/v1", "acquireDigest"),
    }
    if (record_type, field) in empty_fields:
        return b""
    if record_type == "logkeycert/v2" and field == "hashAlg":
        return b"sha384"
    if record_type == "logkeycert/v2" and field == "log":
        return bytes([0x43]) * 16
    if record_type == "logkeycert/v2" and field == "previousCertificateID":
        return bytes([0x44]) * 48
    if record_type == "envelope/v2" and field in {
        "prevEntryHash",
        "entryID",
        "signatureHash",
        "evidenceRef",
        "policyRef",
        "timeRef",
        "identityRoot",
    }:
        return bytes([0x42]) * 48
    if field == "channel":
        return b"stable"
    if field == "region" or field == "regionTag":
        return b"test-region"
    if field == "route":
        return b"/v1/test"
    if field == "path":
        return b"src/main.rs"
    if field == "left":
        return b"left"
    if field == "right":
        return b"right"
    return b"x"


def encode_scope() -> bytes:
    return b(bytes([0x40]) * 16) + n(1) + b(b"**") + n(1) + u(1)


def encode_voter() -> bytes:
    return d(0x60) + b(b"typed-key") + u(1)


def encode_rule() -> bytes:
    return u(2) + b(b"**") + u(1)


def encode_term() -> bytes:
    return u(2) + u(0) + u(1) + b(b"digest")


def encode_cursor() -> bytes:
    return d(0x70) + u(1) + oid(0x71)


def encode_cut() -> bytes:
    return u(1) + d(0x72) + u(1) + oid(0x73) + k(0x74) + k(0x75) + k(0x76)


def encode_row() -> bytes:
    return d(0x77) + k(0x78) + u(1) + u(1)


def encode_clear() -> bytes:
    return d(0x79) + d(0x7A) + u(1)


def encode_legal_target() -> bytes:
    return oid(0x7B) + u(1)


def expr_inner(expr: str, name: str) -> str | None:
    if expr.startswith(name + "(") and expr.endswith(")"):
        return expr[len(name) + 1 : -1].strip()
    return None


def structured_inner(inner: str) -> bool:
    if inner in {"replacement", "rule", "scope", "term", "row", "clear", "cut", "cursor"}:
        return True
    if inner in pr.FORMATS:
        return True
    return len(split_parts(inner)) > 1 or inner.startswith("L(")


def encode_expr(expr: str, record_type: str, field: str, strict: bool = False) -> bytes:
    expr = " ".join(expr.strip().split())
    parts = split_parts(expr)
    if len(parts) > 1:
        return b"".join(encode_expr(part, record_type, field, strict) for part in parts)
    if expr == "U" or expr.startswith("U("):
        return u(uint_choice(record_type, field, expr))
    if expr == "N" or expr.startswith("N("):
        return n(1)
    if expr == "D" or expr.startswith("D("):
        return d(0x30)
    if expr == "K" or expr.startswith("K("):
        return k(0x31)
    if expr == "ID" or expr.startswith("ID("):
        return oid(0x32)
    if expr == "SH":
        return sh_strict() if strict or record_type == "strict-witness/v1" else sh_composite()
    if expr == "CTX":
        return ctx_bytes()
    if expr == "B" or expr.startswith("B("):
        inner = expr_inner(expr, "B") or ""
        if inner and structured_inner(inner):
            if inner in pr.FORMATS:
                return b(build_record(inner, strict=strict))
            return b(encode_expr(inner, record_type, field, strict))
        return b(byte_choice(record_type, field, expr))
    if expr.startswith("L(") and expr.endswith(")"):
        inner = expr[2:-1].strip()
        one_item = {
            ("delegation/v2", "scopes"),
            ("policy/v1", "voters"),
            ("policy/v1", "rules"),
            ("legalhold/v1", "targets"),
        }
        if (record_type, field) in one_item:
            return n(1) + encode_expr(inner, record_type, field, strict)
        return n(0)
    if expr == "scope":
        return encode_scope()
    if expr == "voter":
        return encode_voter()
    if expr == "rule":
        return encode_rule()
    if expr == "term":
        return encode_term()
    if expr == "cursor":
        return encode_cursor()
    if expr == "cut":
        return encode_cut()
    if expr == "row":
        return encode_row()
    if expr == "clear":
        return encode_clear()
    if expr == "16 raw bytes":
        return bytes([0x33]) * 16
    if len(expr) == 2 and all(ch in "0123456789abcdefABCDEF" for ch in expr):
        return bytes([int(expr, 16)])
    raise AssertionError(f"test encoder does not understand {expr!r}")


def authority_sublayout(name_part: str) -> list[Mapping[str, Any]]:
    spec = pr.spec_for("authority-event/v1")
    for sub in spec.get("sublayouts", []):
        if name_part in str(sub.get("name", "")):
            return list(sub.get("fields", []))
    raise AssertionError(f"missing authority sublayout {name_part}")


def encode_recovery_policy() -> bytes:
    return u(1) + u(0) + u(0) + n(0) + b(b"") + b(b"notice")


def encode_roster() -> bytes:
    return d(0x85) + b(b"origin") + u(0) + u(0) + u(0) + n(0)


def encode_root_activation() -> bytes:
    return (
        d(0x30)
        + k(0x60)
        + b(b"newalg")
        + b(b"newkey")
        + k(0x61)
        + u(1)
        + oid(0x62)
        + b(b"test-region")
    )


def encode_root_package() -> bytes:
    return b(b"alg") + b(b"") + b(b"sig")


def encode_authority_row(event_type: int, row: Mapping[str, Any], strict: bool) -> bytes:
    field = str(row["field"])
    encoding = str(row["encoding"])
    if event_type == 0:
        if field == "journalLog":
            return d(0x30)
        if field == "identityLog":
            return d(0x31)
        if field == "recoveryPolicy":
            return b(encode_recovery_policy())
        if field == "roster":
            return b(encode_roster())
        if field == "minAuthWriteVersion":
            return u(2)
        if field == "rosterEpoch":
            return u(0)
    projection_digests = {
        "candidate",
        "expectedHead",
        "newHead",
        "envelopeDigest",
        "identityRoot",
        "policy",
        "decision",
        "evidenceSet",
        "objectClosure",
    }
    if event_type in (1, 2, 3, 4, 5, 6) and field in projection_digests:
        fill = 0x20 if event_type == 2 else 0
        return b(bytes([fill]) * 48)
    if event_type == 7 and field == "prevCert":
        return b(bytes([0x24]) * 48)
    if event_type == 10 and field == "landSeq":
        return u(0)
    if event_type == 11:
        if field == "R":
            return b(encode_root_activation())
        if field in {"oldRootPackage", "newRootPackage"}:
            return b(encode_root_package())
    return encode_expr(encoding, "authority-event/v1", field, strict)


def encode_authority_body(event_type: int, strict: bool = False) -> bytes:
    if event_type in (1, 2, 3, 5, 6):
        rows = authority_sublayout("projection body PB")
    elif event_type == 0:
        rows = authority_sublayout("type 0 ")
    elif event_type == 4:
        rows = authority_sublayout("projection body PB")
        return u(1) + b"".join(
            encode_authority_row(event_type, row, strict)
            for row in rows
            if row["field"] != "scope"
        )
    elif event_type == 7:
        rows = authority_sublayout("type 7")
    elif event_type == 8:
        rows = authority_sublayout("type 8")
    elif event_type == 10:
        rows = authority_sublayout("type 10")
    elif event_type == 11:
        rows = authority_sublayout("type 11")
    elif event_type == 12:
        rows = authority_sublayout("type 12")
    else:
        raise AssertionError(f"unsupported test authority type {event_type}")
    return b"".join(encode_authority_row(event_type, row, strict) for row in rows)


def encode_action_body() -> bytes:
    return (
        u(1)
        + b(bytes([0x52]) * 48)
        + b(b"device")
        + b(b"")
        + b(b"")
        + b(bytes([0x40]) * 16)
        + n(1)
        + b(b"src/main.rs")
        + u(0)
        + b(b"")
        + n(0)
        + n(0)
        + b(b"")
        + u(1)
    )


def encode_capsule_sections() -> bytes:
    out = n(12)
    for section_type in range(1, 13):
        out += u(section_type) + b(n(0))
    return out


def build_record(record_type: str, strict: bool = False, authority_type: int = 1) -> bytes:
    if record_type == "capsule/v1":
        manifest = (
            u(1)
            + d(0x80)
            + d(0x81)
            + oid(0x82)
            + oid(0x83)
            + u(1)
            + u(1)
            + n(0)
            + n(0)
        )
        return (
            pr.tag_bytes(pr.spec_for(record_type))
            + u(2)
            + b(manifest)
            + b(hashlib.sha384(manifest).digest())
            + encode_capsule_sections()
        )
    spec = pr.spec_for(record_type)
    out = pr.tag_bytes(spec)
    for row in list(spec.get("layout", []))[1:]:
        field = str(row.get("field", ""))
        encoding = str(row.get("encoding", ""))
        if encoding in {"typed per `type`", "v1 action fields 1..11 in order", "rules"}:
            continue
        if record_type == "logkeycert/v2" and field == "logKey":
            out += b(pr.ALG_COMPOSITE_RFC) + b(b"log-key")
            continue
        if record_type == "authority-event/v1":
            if field == "type":
                out += u(authority_type)
                continue
            if field == "seq":
                out += u(0 if authority_type == 0 else 1)
                continue
            if field == "prevHeaderHash":
                out += b(b"" if authority_type == 0 else bytes([0x50]) * 48)
                continue
        if record_type == "identity/v2" and field == "suffix":
            out += n(0)
            continue
        if record_type == "identity/v2" and field == "owningOrgID":
            out += b"\x00"
            continue
        out += encode_expr(encoding, record_type, field, strict)
    if record_type == "authority-event/v1":
        out += encode_authority_body(authority_type, strict)
    elif record_type == "action/v2":
        out += encode_action_body()
    return out


def positive_vectors(strict: bool = False) -> dict[str, bytes]:
    return {
        record_type: build_record(record_type, strict=strict)
        for record_type in pr.known_record_types()
    }


class PositiveRoundTripTests(unittest.TestCase):
    def test_every_registered_type_decodes_and_reencodes_byte_exactly(self) -> None:
        vectors = positive_vectors()
        self.assertEqual(set(vectors), set(pr.known_record_types()))
        self.assertEqual(len(vectors), 35)
        for record_type, data in sorted(vectors.items()):
            with self.subTest(record_type=record_type):
                decoded = pr.decode_any(data)
                self.assertEqual(decoded.record_type, record_type)
                self.assertEqual(pr.encode_record(decoded), data)

    def test_authority_event_body_variants_roundtrip(self) -> None:
        for event_type in (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12):
            with self.subTest(event_type=event_type):
                data = build_record("authority-event/v1", authority_type=event_type)
                decoded = pr.decode_any(data)
                self.assertEqual(pr.encode_record(decoded), data)

    def test_strict_signed_header_roundtrip(self) -> None:
        data = build_record("checkpoint/v2", strict=True)
        decoded = pr.decode_any(data, profile="strict")
        self.assertEqual(pr.encode_record(decoded), data)

    def test_cli_reports_byte_exact_roundtrip(self) -> None:
        data = build_record("rootdigest/v2")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "record.bin"
            path.write_bytes(data)
            result = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("python_reader.py")), str(path)],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("rootdigest/v2", result.stdout)
        self.assertIn("roundtrip=byte-exact", result.stdout)


def vector_cases(path: Path) -> list[dict[str, str]]:
    cases: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key == "tcId":
            if current:
                cases.append(current)
            current = {}
        if key not in current:
            current[key] = value
    if current:
        cases.append(current)
    return cases


VECTOR_FILES = (
    ("records/action.txt", "action/v1"),
    ("records/delegation.txt", "delegation/v1"),
    ("records/identity.txt", "identity/v1"),
    ("records/approval.txt", "approval/v1"),
    ("records/localop.txt", "localop/v1"),
    ("log/envelope.txt", "envelope/v1"),
    ("log/stored-entry.txt", "storedentry/v1"),
    ("log/checkpoint.txt", "checkpoint/v1"),
    ("root/log-key-cert.txt", "logkeycert/v1"),
    ("objects/blob.txt", "blob/v1"),
    ("objects/chunk.txt", "chunk/v1"),
    ("objects/manifest.txt", "manifest/v1"),
    ("history/tree.txt", "tree/v1"),
    ("history/change.txt", "change/v1"),
    ("history/view.txt", "view/v1"),
    ("history/conflict.txt", "conflict/v1"),
    ("history/stored-record.txt", "storedrecord/v1"),
    ("history/public-key.txt", "publickey/v1"),
    ("git/commit-records.txt", "gitcommit/v1"),
    ("git/sync-records.txt", "gitsync/v1"),
    ("git/links.txt", "gitlink/v1"),
    ("onramp/secret-key-strict.txt", "secretkey/v1"),
    ("onramp/secret-key-rfc-composite.txt", "secretkey/v1"),
    ("onramp/secret-key-interim-composite.txt", "secretkey/v1"),
    ("onramp/statement-strict-no-claims.txt", "artifactsig/v1"),
    ("onramp/statement-default-all-claims.txt", "artifactsig/v1"),
    ("onramp/statement-sha512.txt", "artifactsig/v1"),
    ("onramp/signature-file-strict.txt", "artifactsigfile/v1"),
    ("onramp/signature-file-rfc-composite.txt", "artifactsigfile/v1"),
    ("onramp/signature-file-interim-composite.txt", "artifactsigfile/v1"),
)


class LegacyGoldenVectorTests(unittest.TestCase):
    def test_every_legacy_golden_vector_reencodes_byte_exactly(self) -> None:
        root = Path(__file__).resolve().parents[2] / "crates" / "pqvcs-kernel" / "vectors"
        count = 0
        for relative, record_type in VECTOR_FILES:
            for case in vector_cases(root / relative):
                encoding = case.get("encoding", "")
                if not encoding:
                    continue
                count += 1
                data = bytes.fromhex(encoding)
                with self.subTest(vector=relative, case=case.get("tcId", "?")):
                    decoded = pr.decode_any(data)
                    self.assertEqual(decoded.record_type, record_type)
                    self.assertEqual(pr.encode_record(decoded), data)
        self.assertEqual(count, 68)

    def test_rootdigest_v1_roundtrip(self) -> None:
        root = Path(__file__).resolve().parents[2] / "crates" / "pqvcs-kernel" / "vectors"
        cert = bytes.fromhex(vector_cases(root / "root" / "log-key-cert.txt")[0]["encoding"])
        data = b"pqvcs/rootdigest/v1\0" + b(cert)
        decoded = pr.decode_any(data)
        self.assertEqual(decoded.record_type, "rootdigest/v1")
        self.assertEqual(pr.encode_record(decoded), data)

    def test_wcstate_v1_roundtrip(self) -> None:
        row = (
            b(b"a.txt")
            + u(1)
            + u(1)
            + oid(0x21)
            + b(b"")
            + u(5)
            + u(7)
            + b(b"")
        )
        data = b"pqvcs/wcstate/v1\0" + u(11) + n(1) + row
        decoded = pr.decode_any(data)
        self.assertEqual(decoded.record_type, "wcstate/v1")
        self.assertEqual(pr.encode_record(decoded), data)

    def test_tree_reserved_repository_name_is_refused(self) -> None:
        entry = b(b".git") + u(1) + oid(0x22)
        data = b"pqvcs/tree/v1\0" + n(1) + entry
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(data)
        self.assertEqual((caught.exception.kind, caught.exception.field), ("InvalidValue", "entry.name"))


class ExactNegativeTests(unittest.TestCase):
    def assert_refusal(self, data: bytes, kind: str, field: str, offset: int) -> None:
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(data)
        err = caught.exception
        self.assertEqual((err.kind, err.field, err.offset), (kind, field, offset))

    def test_unknown_record_at_offset_zero(self) -> None:
        self.assert_refusal(b"not-a-record", "UnknownRecord", "tag", 0)

    def test_truncated_tag_reports_input_length(self) -> None:
        self.assert_refusal(b"pqvcs/rootdig", "Truncated", "tag", 13)

    def test_truncated_u_reports_input_length(self) -> None:
        data = pr.tag_bytes(pr.spec_for("rootdigest/v2")) + b"\0" * 5
        self.assert_refusal(data, "Truncated", "purpose", len(data))

    def test_overlong_b_is_malformed_at_length_prefix(self) -> None:
        data = pr.tag_bytes(pr.spec_for("rootdigest/v2")) + u(1) + n(10) + b"x"
        self.assert_refusal(data, "Malformed", "payload", 28)

    def test_trailing_byte_reports_first_unconsumed_byte(self) -> None:
        data = build_record("rootdigest/v2")
        self.assert_refusal(data + b"\0", "TrailingBytes", "trailing", len(data))

    def test_wrong_fixed_width_d_is_malformed_at_length_prefix(self) -> None:
        data = bytearray(build_record("checkpoint/v2"))
        domain_prefix = len(pr.tag_bytes(pr.spec_for("checkpoint/v2"))) + len(sh_composite())
        data[domain_prefix : domain_prefix + 4] = n(15)
        self.assert_refusal(bytes(data), "Malformed", "domain", domain_prefix)

    def test_wrong_sh_key_count_is_invalid_at_count_prefix(self) -> None:
        data = bytearray(build_record("checkpoint/v2"))
        count_offset = len(pr.tag_bytes(pr.spec_for("checkpoint/v2"))) + len(b(pr.PROFILE_DEFAULT_ID)) + len(
            b(pr.ALG_COMPOSITE_RFC)
        )
        data[count_offset : count_offset + 4] = n(1)
        self.assert_refusal(bytes(data), "InvalidValue", "sh.keyIds", count_offset)

    def test_strict_header_rejected_for_default_only_profile(self) -> None:
        data = build_record("checkpoint/v2", strict=True)
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(data, profile="default")
        self.assertEqual(caught.exception.kind, "NotEnabled")
        self.assertEqual(caught.exception.field, "sh.profile")

    def test_bad_list_count_is_malformed_before_allocation(self) -> None:
        data = bytearray(build_record("merge-record/v1"))
        needle = b(b"engine") if b(b"engine") in data else None
        # The first bases count follows actualHead and source in the fixed positive vector.
        # Find it structurally by decoding the independent encoder layout.
        prefix = (
            len(pr.tag_bytes(pr.spec_for("merge-record/v1")))
            + len(b(b"x"))
            + 4
            + 16
            + len(b(b"x"))
            + len(b(b"x"))
        )
        data[prefix : prefix + 4] = n(65_537)
        self.assert_refusal(bytes(data), "Malformed", "bases", prefix)

    def test_unsorted_list_is_invalid_value(self) -> None:
        bases = n(2) + b(b"z") + b(b"a")
        data = (
            pr.tag_bytes(pr.spec_for("merge-record/v1"))
            + b(b"x")
            + n(1)
            + bytes([0x33]) * 16
            + b(b"x")
            + b(b"x")
            + bases
            + b(b"x")
            + n(0)
            + oid(1)
        )
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(data)
        self.assertEqual((caught.exception.kind, caught.exception.field), ("InvalidValue", "bases"))

    def test_invalid_closed_uint_uses_decisive_byte(self) -> None:
        data = bytearray(build_record("land-receipt/v1"))
        tier_offset = len(data) - 16
        data[tier_offset : tier_offset + 8] = u(2)
        self.assert_refusal(bytes(data), "InvalidValue", "tier", tier_offset + 7)

    def test_capsule_kind_other_than_two_is_not_enabled(self) -> None:
        data = bytearray(build_record("capsule/v1"))
        kind_offset = len(pr.tag_bytes(pr.spec_for("capsule/v1")))
        data[kind_offset : kind_offset + 8] = u(1)
        self.assert_refusal(bytes(data), "NotEnabled", "kind", kind_offset + 7)

    def test_identity_owning_org_marker_is_closed(self) -> None:
        data = bytearray(build_record("identity/v2"))
        self.assertTrue(data.endswith(b"\x00"))
        data[-1] = 2
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(bytes(data))
        self.assertEqual((caught.exception.kind, caught.exception.field), ("InvalidValue", "owningOrgID"))

    def test_action_delegation_and_run_presence_must_match(self) -> None:
        data = build_record("action/v2")
        marker = b(b"device") + b(b"") + b(b"")
        at = data.index(marker) + len(b(b"device"))
        mutated = data[:at] + b(b"delegation") + data[at + len(b(b"")) :]
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(mutated)
        self.assertEqual((caught.exception.kind, caught.exception.field), ("InvalidValue", "runID"))

    def test_authority_type_nine_is_invalid_at_decisive_byte(self) -> None:
        data = bytearray(build_record("authority-event/v1", authority_type=1))
        data[25:33] = u(9)
        # Keep the complete valid common prefix and remove only the body.
        prefix = bytes(data[:73])
        self.assert_refusal(prefix, "InvalidValue", "type", 32)

    def test_oversized_single_record_is_refused_before_decode(self) -> None:
        data = build_record("intent/v1")
        padded = data[:-1] + bytes(pr.MAX_SINGLE_RECORD + 1 - len(data)) + data[-1:]
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_record_value("intent/v1", padded)
        self.assertEqual((caught.exception.kind, caught.exception.field), ("Malformed", "input"))

    def test_rootdigest_payload_cap_uses_length_prefix(self) -> None:
        payload = b"x" * (pr.MAX_AUTHORITY_EVENT + 1)
        data = pr.tag_bytes(pr.spec_for("rootdigest/v2")) + u(3) + n(len(payload)) + payload
        self.assert_refusal(data, "Malformed", "payload", 28)

    def test_capsule_manifest_hash_is_recomputed(self) -> None:
        data = bytearray(build_record("capsule/v1"))
        manifest = (
            u(1)
            + d(0x80)
            + d(0x81)
            + oid(0x82)
            + oid(0x83)
            + u(1)
            + u(1)
            + n(0)
            + n(0)
        )
        digest_at = bytes(data).index(hashlib.sha384(manifest).digest())
        data[digest_at] ^= 1
        with self.assertRaises(pr.DecodeError) as caught:
            pr.decode_any(bytes(data))
        self.assertEqual((caught.exception.kind, caught.exception.field), ("InvalidValue", "manifestHash"))

    def test_issuance_seal_must_be_adjacent(self) -> None:
        data = bytearray(build_record("authority-event/v1", authority_type=10))
        data[113:121] = u(2)
        self.assert_refusal(bytes(data), "NonAdjacentSeal", "landSeq", 120)


if __name__ == "__main__":
    unittest.main()
