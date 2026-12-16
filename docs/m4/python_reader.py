#!/usr/bin/env python3
"""Independent stdlib-only reader for the approved Ordinality wire format.

The format input is only ``approved-wire-table.json`` beside this file.  This
module neither imports nor invokes the production Rust parser.  It decodes a
complete tagged record into a re-encodable model; ``encode_record`` must return
exactly the accepted input bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

MAX_LIST_ITEMS = 65_536
MAX_SINGLE_RECORD = 262_144
MAX_AUTHORITY_EVENT = 1_048_568
MAX_CAPSULE = 256 * 1024 * 1024

PROFILE_DEFAULT_ID = b"pqvcs-profile-default-v1"
PROFILE_STRICT_ID = b"pqvcs-profile-strict-v1"
ALG_STRICT = b"ML-DSA-87"
ALG_COMPOSITE_RFC = b"id-MLDSA87-ECDSA-P384-SHA512"
ALG_COMPOSITE_INTERIM = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"

KIND_CODES = {
    "UnknownRecord": "ERR_WIRE_UNKNOWN_RECORD",
    "NotEnabled": "ERR_WIRE_NOT_ENABLED",
    "Truncated": "ERR_WIRE_TRUNCATED",
    "TrailingBytes": "ERR_WIRE_TRAILING_BYTES",
    "Malformed": "ERR_WIRE_MALFORMED",
    "InvalidValue": "ERR_WIRE_INVALID_VALUE",
    "ScopeMismatch": "ERR_WIRE_SCOPE_MISMATCH",
    "MonotonicityViolation": "ERR_WIRE_MONOTONICITY_VIOLATION",
    "NonAdjacentSeal": "ERR_WIRE_NON_ADJACENT_SEAL",
}


@dataclass(frozen=True)
class DecodeError(Exception):
    kind: str
    field: str
    offset: int

    @property
    def code(self) -> str:
        return KIND_CODES.get(self.kind, "ERR_WIRE_INVALID_VALUE")

    def __str__(self) -> str:
        return f"{self.kind} in {self.field} at byte {self.offset}"


class SpecError(ValueError):
    pass


class Value:
    def encode(self) -> bytes:
        raise NotImplementedError

    def plain(self) -> Any:
        raise NotImplementedError


@dataclass(frozen=True)
class UIntValue(Value):
    value: int
    width: int
    offset: int = 0

    def encode(self) -> bytes:
        return self.value.to_bytes(self.width, "big")

    def plain(self) -> int:
        return self.value


@dataclass(frozen=True)
class BytesValue(Value):
    data: bytes
    prefixed: bool = True

    def encode(self) -> bytes:
        if not self.prefixed:
            return self.data
        return len(self.data).to_bytes(4, "big") + self.data

    def plain(self) -> str:
        return self.data.hex()


@dataclass(frozen=True)
class SequenceValue(Value):
    items: Tuple[Value, ...]

    def encode(self) -> bytes:
        return b"".join(item.encode() for item in self.items)

    def plain(self) -> List[Any]:
        return [item.plain() for item in self.items]


@dataclass(frozen=True)
class ListValue(Value):
    items: Tuple[Value, ...]

    def encode(self) -> bytes:
        return len(self.items).to_bytes(4, "big") + b"".join(
            item.encode() for item in self.items
        )

    def plain(self) -> List[Any]:
        return [item.plain() for item in self.items]


@dataclass(frozen=True)
class NestedBytesValue(Value):
    inner: Value

    def encode(self) -> bytes:
        payload = self.inner.encode()
        return len(payload).to_bytes(4, "big") + payload

    def plain(self) -> Any:
        return self.inner.plain()


@dataclass(frozen=True)
class NestedRecordBytesValue(Value):
    record: "DecodedRecord"

    def encode(self) -> bytes:
        payload = encode_record(self.record)
        return len(payload).to_bytes(4, "big") + payload

    def plain(self) -> Any:
        return self.record.plain()


@dataclass
class DecodedRecord:
    record_type: str
    fields: Dict[str, Value]
    length: int

    def plain(self) -> Dict[str, Any]:
        return {
            "type": self.record_type,
            "length": self.length,
            "fields": {name: value.plain() for name, value in self.fields.items()},
        }


class Reader:
    """Forward-only bounded byte reader with absolute error offsets."""

    def __init__(self, data: bytes | memoryview, base: int = 0):
        self.data = memoryview(data)
        self.pos = 0
        self.base = base
        self.prefix = base
        self.content = base

    @classmethod
    def nested(cls, data: bytes | memoryview, base: int) -> "Reader":
        return cls(data, base)

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def error(self, kind: str, field: str, offset: int) -> DecodeError:
        return DecodeError(kind, field, offset)

    def bad(self, kind: str, field: str) -> DecodeError:
        return self.error(kind, field, self.content)

    def bad_start(self, kind: str, field: str) -> DecodeError:
        return self.error(kind, field, self.prefix)

    def take(self, count: int, field: str) -> memoryview:
        end = self.pos + count
        if count < 0 or end > len(self.data):
            raise self.error("Truncated", field, self.base + len(self.data))
        start = self.pos
        self.prefix = self.base + start
        self.pos = end
        return self.data[start:end]

    def fixed_raw(self, count: int, field: str) -> bytes:
        out = bytes(self.take(count, field))
        self.content = self.prefix
        return out

    def tag(self, expected: bytes) -> bytes:
        found = bytes(self.data[: len(expected)])
        if found == expected:
            self.pos = len(expected)
            self.prefix = self.base
            self.content = self.base
            return found
        if self.data and len(self.data) < len(expected) and expected.startswith(found):
            raise self.error("Truncated", "tag", self.base + len(self.data))
        raise self.error("UnknownRecord", "tag", self.base)

    def n(self, field: str) -> int:
        raw = self.take(4, field)
        self.content = self.prefix
        return int.from_bytes(raw, "big")

    def u(self, field: str) -> int:
        raw = self.take(8, field)
        self.content = self.base + self.pos - 1
        return int.from_bytes(raw, "big")

    def b(self, field: str) -> bytes:
        length = self.n(field)
        start = self.prefix
        if length > self.remaining():
            raise self.error("Malformed", field, start)
        content = self.base + self.pos
        out = bytes(self.take(length, field))
        self.prefix = start
        self.content = content
        return out

    def fixed(self, width: int, field: str) -> bytes:
        out = self.b(field)
        if len(out) != width:
            raise self.bad_start("Malformed", field)
        return out

    def d(self, field: str) -> bytes:
        return self.fixed(16, field)

    def k(self, field: str) -> bytes:
        return self.fixed(48, field)

    def object_id(self, field: str) -> SequenceValue:
        alg = self.b(field)
        width = {b"sha384": 48, b"sha512": 64}.get(alg)
        if width is None:
            raise self.bad("InvalidValue", field)
        digest = self.fixed(width, field)
        return SequenceValue((BytesValue(alg), BytesValue(digest)))

    def count(self, minimum_item: int, field: str) -> int:
        count = self.n(field)
        start = self.prefix
        need = count * max(1, minimum_item)
        if count > MAX_LIST_ITEMS or need > self.remaining():
            raise self.error("Malformed", field, start)
        return count

    def signed_header(self, enabled: str) -> SequenceValue:
        profile = self.b("sh.profile")
        profile_offset = self.content
        if profile == PROFILE_DEFAULT_ID:
            profile_name = "default"
            algorithms = (ALG_COMPOSITE_RFC, ALG_COMPOSITE_INTERIM)
            key_count = 2
        elif profile == PROFILE_STRICT_ID:
            profile_name = "strict"
            algorithms = (ALG_STRICT,)
            key_count = 1
        else:
            raise DecodeError("InvalidValue", "sh.profile", profile_offset)
        if enabled != "either" and profile_name != enabled:
            raise DecodeError("NotEnabled", "sh.profile", profile_offset)
        algorithm = self.b("sh.algorithm")
        if algorithm not in algorithms:
            raise self.bad("InvalidValue", "sh.algorithm")
        count_prefix = self.base + self.pos
        count = self.count(52, "sh.keyIds")
        if count != key_count:
            raise DecodeError("InvalidValue", "sh.keyIds", count_prefix)
        keys = tuple(BytesValue(self.k("sh.keyId")) for _ in range(count))
        return SequenceValue((BytesValue(profile), BytesValue(algorithm), ListValue(keys)))

    def finish(self) -> None:
        if self.pos != len(self.data):
            raise self.error("TrailingBytes", "trailing", self.base + self.pos)


def _load_spec() -> Dict[str, Any]:
    path = Path(__file__).with_name("approved-wire-table.json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SpecError(f"cannot load standalone wire table {path}: {exc}") from exc


_SPEC = _load_spec()
FORMATS: Dict[str, Dict[str, Any]] = {}
for fmt in list(_SPEC.get("formats", [])) + list(_SPEC.get("supporting", [])):
    ident = str(fmt.get("id", "")).split(" (", 1)[0]
    if ident:
        FORMATS[ident] = fmt


def spec_for(record_type: str) -> Mapping[str, Any]:
    try:
        return FORMATS[record_type]
    except KeyError as exc:
        raise SpecError(f"unsupported standalone-spec record type {record_type!r}") from exc


def known_record_types() -> Tuple[str, ...]:
    return tuple(sorted(FORMATS))


def tag_bytes(spec: Mapping[str, Any]) -> bytes:
    tag = str(spec.get("tag", ""))
    if not tag.endswith("\\0"):
        raise SpecError(f"spec tag is not NUL-terminated: {tag!r}")
    return tag[:-2].encode("ascii") + b"\0"


def split_concat(expr: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    start = 0
    i = 0
    while i < len(expr):
        if expr[i] == "(":
            depth += 1
        elif expr[i] == ")":
            depth -= 1
            if depth < 0:
                raise SpecError(f"unbalanced expression {expr!r}")
        elif depth == 0 and expr.startswith("||", i):
            parts.append(expr[start:i].strip())
            i += 2
            start = i
            continue
        i += 1
    if depth != 0:
        raise SpecError(f"unbalanced expression {expr!r}")
    parts.append(expr[start:].strip())
    return [part for part in parts if part]


def _arg(expr: str, name: str) -> Optional[str]:
    if expr.startswith(name + "(") and expr.endswith(")"):
        return expr[len(name) + 1 : -1].strip()
    return None


def _structured_inner(inner: str) -> bool:
    if inner in {"replacement", "rule", "scope", "term", "row", "clear", "cut", "cursor"}:
        return True
    if inner in FORMATS:
        return True
    return len(split_concat(inner)) > 1 or inner.startswith("L(")


def _minimum_item_size(expr: str) -> int:
    parts = split_concat(expr)
    if len(parts) > 1:
        return sum(_minimum_item_size(part) for part in parts)
    if expr.startswith("U"):
        return 8
    if expr.startswith("N"):
        return 4
    if expr.startswith("D"):
        return 20
    if expr.startswith("K"):
        return 52
    if expr.startswith("ID"):
        return 62
    if expr.startswith("SH"):
        return 100
    if expr.startswith("CTX"):
        return 88
    if expr.startswith("L("):
        return 4
    if expr.startswith("B"):
        return 4
    if expr == "16 raw bytes":
        return 16
    return {
        "cut": 254,
        "scope": 28,
        "voter": 32,
        "term": 28,
        "cursor": 90,
        "row": 88,
        "clear": 48,
        "rule": 8,
    }.get(expr, 1)


def _numeric_constraint(text: str) -> Optional[Tuple[Any, ...]]:
    if re.fullmatch(r"\d+", text):
        return ("exact", int(text))
    match = re.search(r"(?:^|\s)(\d+)\.\.(\d+)(?:\s|$)", text)
    if match:
        return ("range", int(match.group(1)), int(match.group(2)))
    if "|" in text:
        nums = [int(n) for n in re.findall(r"(?<!\d)(\d+)(?=\s*(?:\||[A-Za-z]|$))", text)]
        if len(nums) >= 2:
            return ("set", tuple(nums))
    return None


def _validate_u(reader: Reader, value: int, encoding: str, field: str) -> None:
    inner = _arg(encoding, "U")
    if inner is None:
        return
    constraint = _numeric_constraint(inner)
    if constraint is None:
        return
    if constraint[0] == "exact":
        ok = value == constraint[1]
    elif constraint[0] == "range":
        ok = constraint[1] <= value <= constraint[2]
    else:
        ok = value in constraint[1]
    if not ok:
        raise reader.bad("InvalidValue", field)


def _validate_b(reader: Reader, data: bytes, encoding: str, field: str) -> None:
    inner = _arg(encoding, "B")
    if inner is None:
        return
    if re.fullmatch(r"\d+", inner) and len(data) != int(inner):
        raise reader.bad_start("Malformed", field)
    if inner in {"ASCII", "ASCII hex"}:
        try:
            data.decode("ascii")
        except UnicodeDecodeError:
            raise reader.bad("InvalidValue", field) from None
    if inner == "ASCII hex" and (len(data) % 2 or not re.fullmatch(rb"[0-9a-fA-F]*", data)):
        raise reader.bad("InvalidValue", field)


def decode_expr(
    expr: str,
    reader: Reader,
    field: str,
    profile: str,
    rule: str = "",
    ctx: Optional[Dict[str, Any]] = None,
) -> Value:
    expr = " ".join(expr.strip().split())
    parts = split_concat(expr)
    if len(parts) > 1:
        return SequenceValue(tuple(decode_expr(part, reader, field, profile, rule, ctx) for part in parts))
    if expr == "U" or expr.startswith("U("):
        value = reader.u(field)
        _validate_u(reader, value, expr, field)
        return UIntValue(value, 8, reader.content)
    if expr == "N" or expr.startswith("N("):
        value = reader.n(field)
        return UIntValue(value, 4, reader.content)
    if expr == "D" or expr.startswith("D("):
        return BytesValue(reader.d(field))
    if expr == "K" or expr.startswith("K("):
        return BytesValue(reader.k(field))
    if expr == "ID" or expr.startswith("ID("):
        return reader.object_id(field)
    if expr == "SH":
        return reader.signed_header(profile)
    if expr == "CTX":
        domain = BytesValue(reader.d(field))
        journal = BytesValue(reader.d(field))
        repo = reader.b(field)
        if len(repo) not in (0, 16):
            raise reader.bad_start("Malformed", field)
        target_log = BytesValue(reader.d(field))
        epoch = UIntValue(reader.u(field), 8, reader.content)
        return SequenceValue((domain, journal, BytesValue(repo), target_log, epoch))
    if expr == "B" or expr.startswith("B("):
        inner = _arg(expr, "B") or ""
        if inner and _structured_inner(inner):
            prefix = reader.base + reader.pos
            payload = reader.b(field)
            if inner in FORMATS:
                nested_record = decode_record_value(inner, payload, profile, prefix + 4)
                return NestedRecordBytesValue(nested_record)
            nested = Reader.nested(payload, prefix + 4)
            inner_value = decode_expr(inner, nested, field, profile, rule, ctx)
            nested.finish()
            return NestedBytesValue(inner_value)
        data = reader.b(field)
        _validate_b(reader, data, expr, field)
        return BytesValue(data)
    if expr.startswith("L(") and expr.endswith(")"):
        inner = expr[2:-1].strip()
        if not inner:
            count = reader.n(field)
            if count != 0:
                raise reader.bad_start("InvalidValue", field)
            return ListValue(())
        count = reader.count(_minimum_item_size(inner), field)
        items = tuple(decode_expr(inner, reader, field, profile, rule, ctx) for _ in range(count))
        _validate_list_order(items, field, rule, reader)
        return ListValue(items)
    if expr in {"cut", "scope", "voter", "term", "cursor", "row", "clear", "replacement", "rule"}:
        return decode_symbol(expr, reader, field, profile, ctx or {})
    if expr == "16 raw bytes":
        return BytesValue(reader.fixed_raw(16, field), prefixed=False)
    if re.fullmatch(r"[0-9a-fA-F]{2}", expr):
        expected = bytes([int(expr, 16)])
        got = reader.fixed_raw(1, field)
        if got != expected:
            raise reader.bad("InvalidValue", field)
        return BytesValue(got, prefixed=False)
    raise SpecError(f"unsupported standalone-spec expression {expr!r} in {field}")


def _order_key(item: Value, field: str, rule: str) -> Any:
    lowered = rule.lower()
    if isinstance(item, SequenceValue) and item.items:
        first = item.items[0]
        if "sorted by name" in lowered and isinstance(first, BytesValue):
            return first.data
        if "sorted by ruleid" in lowered and isinstance(first, BytesValue):
            return first.data
        if "sorted by account" in lowered and field == "voters" and len(item.items) >= 2:
            parts: List[bytes] = []
            for part in item.items[:2]:
                parts.append(part.data if isinstance(part, BytesValue) else part.encode())
            return tuple(parts)
    return item.encode()


def _validate_list_order(items: Sequence[Value], field: str, rule: str, reader: Reader) -> None:
    lowered = rule.lower()
    if len(items) < 2 or "execution order" in lowered or "actual order" in lowered:
        return
    keys = [_order_key(item, field, rule) for item in items]
    if any(keys[index] >= keys[index + 1] for index in range(len(keys) - 1)):
        raise DecodeError("InvalidValue", field, reader.base + reader.pos)


def decode_symbol(name: str, reader: Reader, field: str, profile: str, ctx: Dict[str, Any]) -> Value:
    if name == "cut":
        return decode_expr("U || D || U || ID || K || K || K", reader, field, profile, ctx=ctx)
    if name == "scope":
        value = decode_expr("B(16) || L(B) || L(U)", reader, field, profile, ctx=ctx)
        repo = value.items[0].data  # type: ignore[union-attr]
        expected = ctx.get("repo_id")
        if expected is not None and repo != expected:
            raise DecodeError("ScopeMismatch", field, reader.base + reader.pos)
        for action in value.items[2].items:  # type: ignore[union-attr]
            if not 1 <= action.value <= 10:  # type: ignore[union-attr]
                raise reader.bad("InvalidValue", field)
        return value
    if name == "voter":
        value = decode_expr("D || B || U", reader, field, profile, ctx=ctx)
        if value.items[2].value not in (1, 2):  # type: ignore[union-attr]
            raise reader.bad("InvalidValue", field)
        return value
    if name == "term":
        value = decode_expr("U || U || U || B", reader, field, profile, ctx=ctx)
        side = value.items[0].value  # type: ignore[union-attr]
        mode = value.items[2].value  # type: ignore[union-attr]
        digest = value.items[3].data  # type: ignore[union-attr]
        if side not in (1, 2, 3) or mode > 5 or (mode != 0 and not digest):
            raise reader.bad("InvalidValue", field)
        return value
    if name == "cursor":
        return decode_expr("D || U || ID", reader, field, profile, ctx=ctx)
    if name == "row":
        value = decode_expr("D || K || U || U", reader, field, profile, ctx=ctx)
        if value.items[3].value not in (1, 2):  # type: ignore[union-attr]
            raise reader.bad("InvalidValue", field)
        return value
    if name == "clear":
        return decode_expr("D || D || U", reader, field, profile, ctx=ctx)
    if name == "replacement":
        value = decode_expr("D || B || U || U || U || U", reader, field, profile, ctx=ctx)
        if value.items[4].value > value.items[5].value:  # type: ignore[union-attr]
            raise DecodeError("InvalidValue", field, reader.base + reader.pos)
        return value
    if name == "rule":
        kind = reader.u(field)
        kind_offset = reader.content
        if kind == 1:
            rest = decode_expr("U || D || B || U", reader, field, profile, ctx=ctx)
            if rest.items[0].value not in (1, 2, 4, 8, 16, 32) or rest.items[3].value not in (1, 2):  # type: ignore[union-attr]
                raise reader.bad("InvalidValue", field)
        elif kind == 2:
            rest = decode_expr("B || U", reader, field, profile, ctx=ctx)
            if rest.items[1].value not in (1, 2, 3):  # type: ignore[union-attr]
                raise reader.bad("InvalidValue", field)
        elif kind == 3:
            rest = decode_expr("U || B || U || U || L(D) || U || U", reader, field, profile, ctx=ctx)
            if (
                not 1 <= rest.items[0].value <= 6  # type: ignore[union-attr]
                or rest.items[2].value == 0  # type: ignore[union-attr]
                or rest.items[3].value == 0  # type: ignore[union-attr]
                or rest.items[5].value not in (1, 2, 3)  # type: ignore[union-attr]
                or rest.items[6].value not in (0, 1)  # type: ignore[union-attr]
            ):
                raise reader.bad("InvalidValue", field)
        elif kind == 4:
            rest = decode_expr("U || D || K || B || D", reader, field, profile, ctx=ctx)
            if rest.items[0].value not in (1, 2, 3):  # type: ignore[union-attr]
                raise reader.bad("InvalidValue", field)
        elif kind == 5:
            rest = decode_expr("K || K || U(1)", reader, field, profile, ctx=ctx)
        elif kind == 6:
            rest = decode_expr("D || B", reader, field, profile, ctx=ctx)
        else:
            raise reader.bad("InvalidValue", field)
        return SequenceValue((UIntValue(kind, 8, kind_offset), rest))
    raise SpecError(f"unknown symbolic wire item {name!r}")


def _decode_owning_org(reader: Reader, fields: Dict[str, Value]) -> None:
    marker = reader.fixed_raw(1, "owningOrgID")
    if marker == b"\x00":
        fields["owningOrgID"] = BytesValue(marker, prefixed=False)
    elif marker == b"\x01":
        org = reader.fixed_raw(16, "owningOrgID")
        fields["owningOrgID"] = SequenceValue(
            (BytesValue(marker, prefixed=False), BytesValue(org, prefixed=False))
        )
    else:
        raise reader.bad("InvalidValue", "owningOrgID")


def _decode_identity_suffix(reader: Reader, profile: str, kind: int, fields: Dict[str, Value]) -> None:
    if kind != 8:
        count = reader.n("suffix")
        if count != 0:
            raise reader.bad_start("InvalidValue", "suffix")
        fields["suffix"] = ListValue(())
        return
    fields["suffix.counter"] = decode_expr("U", reader, "suffix", profile)
    fields["suffix.currentRecoveryPolicy"] = decode_expr("K", reader, "suffix", profile)
    fields["suffix.credentialOwner"] = decode_expr("D", reader, "suffix", profile)
    fields["suffix.rows"] = decode_expr("L(row)", reader, "suffix", profile)
    prefix = reader.base + reader.pos
    replacement = reader.b("suffix")
    if replacement:
        nested = Reader.nested(replacement, prefix + 4)
        value = decode_symbol("replacement", nested, "suffix", profile, {})
        nested.finish()
        fields["suffix.replacement"] = NestedBytesValue(value)
    else:
        fields["suffix.replacement"] = BytesValue(b"")
    fields["suffix.clear"] = decode_expr("L(clear)", reader, "suffix", profile)
    fields["suffix.nextNoticePK"] = decode_expr("B", reader, "suffix", profile)


def _decode_action_v1_body(reader: Reader, fields: Dict[str, Value]) -> None:
    action_type = reader.u("actionType")
    if not 1 <= action_type <= 10:
        raise reader.bad("InvalidValue", "actionType")
    fields["actionType"] = UIntValue(action_type, 8, reader.content)
    fields["actorKeyID"] = BytesValue(reader.fixed(48, "actorKeyID"))
    fields["deviceOrWorkloadID"] = BytesValue(reader.b("deviceOrWorkloadID"))
    delegation = reader.b("delegationID")
    run = reader.b("runID")
    if bool(delegation) != bool(run):
        raise DecodeError("InvalidValue", "runID", reader.content)
    fields["delegationID"] = BytesValue(delegation)
    fields["runID"] = BytesValue(run)
    fields["repoID"] = BytesValue(reader.fixed(16, "repoID"))
    count = reader.count(4, "paths")
    fields["paths"] = ListValue(tuple(BytesValue(reader.b("path")) for _ in range(count)))
    base_index = reader.u("baseIndex")
    base_entry = reader.b("baseEntryID")
    if not base_entry and base_index != 0:
        raise DecodeError("InvalidValue", "baseEntryID", reader.content)
    fields["baseIndex"] = UIntValue(base_index, 8, reader.content)
    fields["baseEntryID"] = BytesValue(base_entry)
    count = reader.count(62, "inputs")
    fields["inputs"] = ListValue(tuple(reader.object_id("input") for _ in range(count)))
    count = reader.count(62, "outputs")
    fields["outputs"] = ListValue(tuple(reader.object_id("output") for _ in range(count)))
    alg = reader.b("intent")
    if not alg:
        fields["intent"] = BytesValue(b"")
    else:
        width = {b"sha384": 48, b"sha512": 64}.get(alg)
        if width is None:
            raise reader.bad("InvalidValue", "intent")
        fields["intent"] = SequenceValue((BytesValue(alg), BytesValue(reader.fixed(width, "intent"))))
    fields["clientTime"] = UIntValue(reader.u("clientTime"), 8, reader.content)


def _authority_body_rows(event_type: int) -> Tuple[List[Mapping[str, Any]], bool]:
    spec = spec_for("authority-event/v1")
    sublayouts: Dict[str, Mapping[str, Any]] = {}
    for sub in spec.get("sublayouts", []):
        name = str(sub.get("name", ""))
        if "projection body PB" in name:
            sublayouts["PB"] = sub
        else:
            match = re.search(r"type ([0-9]+)", name)
            if match:
                sublayouts[match.group(1)] = sub
    if event_type in (1, 2, 3, 5, 6):
        return list(sublayouts["PB"]["fields"]), True
    if event_type == 4:
        return list(sublayouts["PB"]["fields"]), True
    if str(event_type) not in sublayouts or event_type == 9 or event_type > 12:
        raise DecodeError("NotEnabled", "type", 25)
    return list(sublayouts[str(event_type)]["fields"]), False


def _authority_named_rows(name_part: str) -> List[Mapping[str, Any]]:
    spec = spec_for("authority-event/v1")
    for sub in spec.get("sublayouts", []):
        if name_part in str(sub.get("name", "")):
            return list(sub.get("fields", []))
    raise SpecError(f"missing authority-event sublayout {name_part!r}")


def _decode_nested_rows(
    reader: Reader,
    field: str,
    rows: Sequence[Mapping[str, Any]],
    profile: str,
) -> NestedBytesValue:
    prefix = reader.base + reader.pos
    payload = reader.b(field)
    nested = Reader.nested(payload, prefix + 4)
    values = tuple(
        decode_expr(str(row["encoding"]), nested, str(row["field"]), profile, str(row.get("rule", "")), {})
        for row in rows
    )
    nested.finish()
    return NestedBytesValue(SequenceValue(values))


def _decode_nested_expression(reader: Reader, field: str, expression: str, profile: str) -> NestedBytesValue:
    prefix = reader.base + reader.pos
    payload = reader.b(field)
    nested = Reader.nested(payload, prefix + 4)
    value = decode_expr(expression, nested, field, profile, "", {})
    nested.finish()
    return NestedBytesValue(value)


def _decode_authority_body(reader: Reader, event_type: int, profile: str, fields: Dict[str, Value]) -> None:
    if event_type == 4:
        scope = reader.u("scope")
        if scope not in (0, 1):
            raise reader.bad("InvalidValue", "scope")
        fields["scope"] = UIntValue(scope, 8, reader.content)
        if scope == 0:
            rows = [
                {"field": "J", "encoding": "D", "rule": ""},
                {"field": "policyPayload", "encoding": "B", "rule": ""},
                {"field": "authDigest", "encoding": "K", "rule": ""},
            ]
        else:
            rows, _ = _authority_body_rows(event_type)
    else:
        rows, _ = _authority_body_rows(event_type)
    for row in rows:
        field = str(row["field"])
        if event_type == 4 and field == "scope":
            continue
        if event_type == 0 and field == "recoveryPolicy":
            fields[field] = _decode_nested_rows(reader, field, _authority_named_rows("recovery bytes"), profile)
            continue
        if event_type == 0 and field == "roster":
            fields[field] = _decode_nested_rows(reader, field, _authority_named_rows("roster"), profile)
            continue
        if event_type == 11 and field == "R":
            fields[field] = _decode_nested_expression(
                reader,
                field,
                "D || K || B || B || K || U || ID || B",
                profile,
            )
            continue
        if event_type == 11 and field in {"oldRootPackage", "newRootPackage"}:
            fields[field] = _decode_nested_expression(reader, field, "B || B || B", profile)
            continue
        fields[field] = decode_expr(str(row["encoding"]), reader, field, profile, str(row.get("rule", "")), {})



def _uint(fields: Mapping[str, Value], name: str) -> UIntValue:
    value = fields.get(name)
    if not isinstance(value, UIntValue):
        raise SpecError(f"missing integer field {name!r}")
    return value


def _bytes(fields: Mapping[str, Value], name: str) -> bytes:
    value = fields.get(name)
    if not isinstance(value, BytesValue):
        raise SpecError(f"missing byte field {name!r}")
    return value.data


def _require_uint(fields: Mapping[str, Value], name: str, allowed: Tuple[int, ...]) -> None:
    value = _uint(fields, name)
    if value.value not in allowed:
        raise DecodeError("InvalidValue", name, value.offset)


def _sequence_items(value: Value) -> Tuple[Value, ...]:
    if isinstance(value, NestedBytesValue) and isinstance(value.inner, SequenceValue):
        return value.inner.items
    if isinstance(value, SequenceValue):
        return value.items
    raise SpecError("malformed nested authority value")


def _bytes_item(items: Sequence[Value], index: int) -> bytes:
    value = items[index]
    if not isinstance(value, BytesValue):
        raise SpecError("malformed authority byte field")
    return value.data


def _uint_item(items: Sequence[Value], index: int) -> UIntValue:
    value = items[index]
    if not isinstance(value, UIntValue):
        raise SpecError("malformed authority integer field")
    return value


def _valid_region(data: bytes) -> bool:
    return 2 <= len(data) <= 32 and all(
        97 <= byte <= 122 or 48 <= byte <= 57 or byte == 45 for byte in data
    )


def _validate_profile_choice(data: bytes, enabled: str, field: str) -> None:
    if data == PROFILE_DEFAULT_ID:
        name = "default"
    elif data == PROFILE_STRICT_ID:
        name = "strict"
    else:
        raise DecodeError("InvalidValue", field, 0)
    if enabled != "either" and name != enabled:
        raise DecodeError("NotEnabled", field, 0)


def _validate_recovery(value: Value) -> None:
    items = _sequence_items(value)
    if len(items) != 6:
        raise SpecError("malformed recovery policy")
    mode = _uint_item(items, 0).value
    threshold = _uint_item(items, 1)
    required = _uint_item(items, 2).value
    admins = items[3]
    personal = _bytes_item(items, 4)
    if mode not in (1, 2):
        raise DecodeError("InvalidValue", "recovery.mode", _uint_item(items, 0).offset)
    if required != (1 if mode == 2 else required) or required not in (0, 1):
        raise DecodeError("InvalidValue", "recovery.adminRequiredAtEnroll", _uint_item(items, 2).offset)
    if not isinstance(admins, ListValue):
        raise SpecError("malformed recovery admins")
    accounts: List[bytes] = []
    keys: List[bytes] = []
    for row in admins.items:
        parts = _sequence_items(row)
        if len(parts) != 2:
            raise SpecError("malformed recovery admin")
        account = _bytes_item(parts, 0)
        key = _bytes_item(parts, 1)
        if not key or key in keys:
            raise DecodeError("InvalidValue", "recovery.admin.typedPK", 0)
        accounts.append(account)
        keys.append(key)
    if any(accounts[index] >= accounts[index + 1] for index in range(len(accounts) - 1)):
        raise DecodeError("InvalidValue", "recovery.admin.account", 0)
    count = len(accounts)
    if mode == 2:
        threshold_ok = 2 <= threshold.value <= count
    elif count == 0:
        threshold_ok = threshold.value == 0
    else:
        threshold_ok = 1 <= threshold.value <= count
    if not threshold_ok:
        raise DecodeError("InvalidValue", "recovery.threshold", threshold.offset)
    if mode == 2 and personal:
        raise DecodeError("InvalidValue", "recovery.personalRecoveryTypedPK", 0)


def _validate_roster(value: Value) -> None:
    items = _sequence_items(value)
    if len(items) != 6 or not isinstance(items[5], ListValue):
        raise SpecError("malformed roster")
    operators = items[5]
    ids: List[bytes] = []
    for operator in operators.items:
        parts = _sequence_items(operator)
        if len(parts) != 4 or not isinstance(parts[1], ListValue):
            raise SpecError("malformed roster operator")
        ids.append(_bytes_item(parts, 0))
        keys: List[bytes] = []
        for key_value in parts[1].items:
            if not isinstance(key_value, BytesValue) or not key_value.data:
                raise DecodeError("InvalidValue", "roster.operator.noteVerifierKey", 0)
            keys.append(key_value.data)
        if any(keys[index] >= keys[index + 1] for index in range(len(keys) - 1)):
            raise DecodeError("InvalidValue", "roster.operator.noteVerifierKey", 0)
    if any(ids[index] >= ids[index + 1] for index in range(len(ids) - 1)):
        raise DecodeError("InvalidValue", "roster.operator.id", 0)


def _validate_digest_length(value: Value, field: str) -> None:
    if not isinstance(value, BytesValue) or len(value.data) not in (48, 64):
        raise DecodeError("InvalidValue", field, 0)


def _validate_authority_body(fields: Mapping[str, Value], event_type: int, seq: int, profile: str) -> None:
    if event_type == 0:
        journal = _bytes(fields, "journalLog")
        identity = _bytes(fields, "identityLog")
        if identity == journal:
            raise DecodeError("InvalidValue", "identityLog", 0)
        _validate_profile_choice(_bytes(fields, "logProfile"), profile, "logProfile")
        _validate_profile_choice(_bytes(fields, "rootProfile"), profile, "rootProfile")
        if _bytes(fields, "nativeHash") not in (b"sha384", b"sha512"):
            raise DecodeError("InvalidValue", "nativeHash", 0)
        if not _bytes(fields, "rootAlgorithm"):
            raise DecodeError("InvalidValue", "rootAlgorithm", 0)
        if not _bytes(fields, "rootKeyBytes"):
            raise DecodeError("InvalidValue", "rootKeyBytes", 0)
        if not _valid_region(_bytes(fields, "regionTag")):
            raise DecodeError("InvalidValue", "regionTag", 0)
        _validate_recovery(fields["recoveryPolicy"])
        certs = fields.get("bootstrapCerts")
        if isinstance(certs, ListValue):
            cert_bytes = [item.data for item in certs.items if isinstance(item, BytesValue)]
            if len(cert_bytes) != len(certs.items) or any(
                cert_bytes[index] >= cert_bytes[index + 1] for index in range(len(cert_bytes) - 1)
            ):
                raise DecodeError("InvalidValue", "bootstrapCert", 0)
        if _uint(fields, "minAuthWriteVersion").value != 2:
            raise DecodeError("InvalidValue", "minAuthWriteVersion", _uint(fields, "minAuthWriteVersion").offset)
        cuts = fields.get("legacyCuts")
        if isinstance(cuts, ListValue):
            ordering: List[Tuple[int, bytes]] = []
            for cut in cuts.items:
                parts = _sequence_items(cut)
                kind = _uint_item(parts, 0)
                if kind.value not in (1, 2, 3, 4):
                    raise DecodeError("InvalidValue", "cut.kind", kind.offset)
                ordering.append((kind.value, _bytes_item(parts, 1)))
            if any(ordering[index] >= ordering[index + 1] for index in range(len(ordering) - 1)):
                raise DecodeError("InvalidValue", "cut.kind", 0)
        proposer = _sequence_items(fields["proposerTypedPK"])
        if len(proposer) != 2 or not _bytes_item(proposer, 0) or not _bytes_item(proposer, 1):
            raise DecodeError("InvalidValue", "proposerTypedPK", 0)
        if _uint(fields, "rosterEpoch").value != 0:
            raise DecodeError("InvalidValue", "rosterEpoch", _uint(fields, "rosterEpoch").offset)
        _validate_roster(fields["roster"])
        if _uint(fields, "storageRole").value not in (1, 2):
            raise DecodeError("InvalidValue", "storageRole", _uint(fields, "storageRole").offset)
    if event_type in (1, 2, 3, 5, 6) or (event_type == 4 and _uint(fields, "scope").value == 1):
        for name in ("candidate", "expectedHead", "newHead", "envelopeDigest", "identityRoot", "policy", "decision", "evidenceSet", "objectClosure"):
            _validate_digest_length(fields[name], name)
        expected = _bytes(fields, "expectedHead")
        new_head = _bytes(fields, "newHead")
        if event_type != 2 and any(expected):
            raise DecodeError("InvalidValue", "expectedHead", 0)
        if event_type != 2 and new_head != expected:
            raise DecodeError("InvalidValue", "newHead", 0)
    if event_type == 7:
        op = _uint(fields, "op")
        if op.value not in (1, 2, 3, 4):
            raise DecodeError("InvalidValue", "op", op.offset)
        log = _bytes(fields, "log")
        if (op.value >= 3) != (log == bytes(16)):
            raise DecodeError("InvalidValue", "log", 0)
        kind = _uint(fields, "kind")
        if kind.value not in (1, 2, 3, 4):
            raise DecodeError("InvalidValue", "kind", kind.offset)
        epoch = _uint(fields, "epoch").value
        previous = _bytes(fields, "prevCert")
        if (epoch == 0 and previous) or (epoch != 0 and len(previous) != 48):
            raise DecodeError("InvalidValue", "prevCert", 0)
    if event_type == 10:
        land_seq = _uint(fields, "landSeq")
        if seq - 1 != land_seq.value:
            raise DecodeError("NonAdjacentSeal", "landSeq", land_seq.offset)
        envelope = fields.get("receiptEnvelope")
        if isinstance(envelope, NestedRecordBytesValue) and not encode_record(envelope.record):
            raise DecodeError("InvalidValue", "receiptEnvelope", 0)
    if event_type == 11:
        activation = _sequence_items(fields["R"])
        if len(activation) != 8:
            raise SpecError("malformed root activation")
        if _bytes_item(activation, 0) != _bytes(fields, "domain"):
            raise DecodeError("ScopeMismatch", "R.domain", 0)
        if _bytes_item(activation, 1) == _bytes_item(activation, 4):
            raise DecodeError("InvalidValue", "R.newRoot", 0)
        if not _valid_region(_bytes_item(activation, 7)):
            raise DecodeError("InvalidValue", "R.region", 0)
        for name in ("oldRootPackage", "newRootPackage"):
            package = _sequence_items(fields[name])
            if len(package) != 3 or not _bytes_item(package, 0) or not _bytes_item(package, 2):
                raise DecodeError("InvalidValue", name, 0)
    if event_type == 12:
        outcome = _uint(fields, "outcome")
        if outcome.value not in (1, 2, 3):
            raise DecodeError("InvalidValue", "outcome", outcome.offset)


def _validate_record(record_type: str, fields: Mapping[str, Value], profile: str = "either") -> None:
    """Closed-set and cross-field checks explicit in the standalone table."""
    if record_type == "authority-event/v1":
        event_type = _uint(fields, "type").value
        seq = _uint(fields, "seq").value
        _validate_authority_body(fields, event_type, seq, profile)
    elif record_type == "rootdigest/v2":
        purpose = _uint(fields, "purpose")
        if purpose.value not in (1, 2, 3, 4):
            raise DecodeError("InvalidValue", "purpose", purpose.offset)
        payload = _bytes(fields, "payload")
        if len(payload) > MAX_AUTHORITY_EVENT:
            raise DecodeError("Malformed", "payload", 28)
        matches = {
            1: payload.startswith(b"pqvcs/logkeycert/v2\0"),
            2: payload.startswith(b"pqvcs/authority-event/v1\0") and payload[25:33] == b"\0" * 8,
            3: bool(payload) and not payload.startswith(b"pqvcs/"),
            4: payload.startswith(b"pqvcs/release-manifest/v1\0"),
        }[purpose.value]
        if not matches:
            raise DecodeError("ScopeMismatch", "payload", 32)
    elif record_type == "capsule/v1":
        kind = _uint(fields, "kind")
        if kind.value != 2:
            raise DecodeError("NotEnabled", "kind", kind.offset)
        manifest = fields.get("manifest")
        if not isinstance(manifest, NestedBytesValue) or not isinstance(manifest.inner, SequenceValue):
            raise SpecError("malformed decoded capsule manifest")
        subject_kind = manifest.inner.items[0] if manifest.inner.items else None
        if not isinstance(subject_kind, UIntValue) or subject_kind.value not in (1, 2):
            raise DecodeError("InvalidValue", "manifest", subject_kind.offset if isinstance(subject_kind, UIntValue) else 0)
        manifest_hash = _bytes(fields, "manifestHash")
        if hashlib.sha384(manifest.inner.encode()).digest() != manifest_hash:
            raise DecodeError("InvalidValue", "manifestHash", 0)
        sections = fields.get("sections")
        if not isinstance(sections, ListValue) or len(sections.items) != 12:
            raise DecodeError("InvalidValue", "sections", 0)
        for index, item in enumerate(sections.items, 1):
            if not isinstance(item, SequenceValue) or not isinstance(item.items[0], UIntValue):
                raise SpecError("malformed decoded capsule section")
            if item.items[0].value != index:
                raise DecodeError("InvalidValue", "sections", item.items[0].offset)
    elif record_type == "envelope/v2":
        hash_fields = ("prevEntryHash", "entryID", "evidenceRef", "policyRef", "timeRef", "identityRoot")
        widths = []
        for name in hash_fields:
            data = _bytes(fields, name)
            if len(data) not in (48, 64):
                raise DecodeError("InvalidValue", name, 0)
            widths.append(len(data))
        if len(set(widths)) != 1:
            raise DecodeError("InvalidValue", "identityRoot", 0)
        width = widths[0]
        if _uint(fields, "index").value == 0 and any(_bytes(fields, "prevEntryHash")):
            raise DecodeError("InvalidValue", "prevEntryHash", 0)
        signature = _bytes(fields, "signatureHash")
        if signature and len(signature) != width:
            raise DecodeError("InvalidValue", "signatureHash", 0)
        if _bytes(fields, "m1Reserved"):
            raise DecodeError("InvalidValue", "m1Reserved", 0)
        merge = _bytes(fields, "mergeRecord")
        merge_tag = b"pqvcs/merge-record/v1\0"
        if merge and (not merge.startswith(merge_tag) or len(merge) == len(merge_tag)):
            raise DecodeError("InvalidValue", "mergeRecord", 0)
    elif record_type == "logkeycert/v2":
        scope = _uint(fields, "scope")
        if scope.value not in (1, 2):
            raise DecodeError("InvalidValue", "scope", scope.offset)
        log = _bytes(fields, "log")
        if (scope.value == 1 and len(log) != 16) or (scope.value == 2 and log):
            raise DecodeError("InvalidValue", "log", 0)
        kind_mask = _uint(fields, "kindMask")
        if kind_mask.value == 0 or kind_mask.value > 15:
            raise DecodeError("InvalidValue", "kindMask", kind_mask.offset)
        if scope.value == 1 and kind_mask.value not in (1, 2, 4, 8):
            raise DecodeError("InvalidValue", "kindMask", kind_mask.offset)
        _validate_profile_choice(_bytes(fields, "logProfile"), profile, "logProfile")
        _validate_profile_choice(_bytes(fields, "rootProfile"), profile, "rootProfile")
        usage = _uint(fields, "usage")
        if usage.value == 0 or usage.value > 7 or (usage.value & 6 and kind_mask.value != 1):
            raise DecodeError("InvalidValue", "usage", usage.offset)
        if _bytes(fields, "hashAlg") not in (b"sha384", b"sha512"):
            raise DecodeError("InvalidValue", "hashAlg", 0)
        key_parts = fields.get("logKey")
        if not isinstance(key_parts, SequenceValue) or len(key_parts.items) != 2:
            raise SpecError("malformed typed log key")
        algorithm = key_parts.items[0].data if isinstance(key_parts.items[0], BytesValue) else b""
        key = key_parts.items[1].data if isinstance(key_parts.items[1], BytesValue) else b""
        log_profile = _bytes(fields, "logProfile")
        algorithm_ok = (
            algorithm == ALG_STRICT
            if log_profile == PROFILE_STRICT_ID
            else algorithm in (ALG_COMPOSITE_RFC, ALG_COMPOSITE_INTERIM)
        )
        if not algorithm_ok:
            raise DecodeError("InvalidValue", "logKey.alg", 0)
        if not key:
            raise DecodeError("InvalidValue", "logKey.key", 0)
        if _uint(fields, "notBeforeMs").value >= _uint(fields, "notAfterMs").value:
            raise DecodeError("InvalidValue", "notAfterMs", _uint(fields, "notAfterMs").offset)
        epoch = _uint(fields, "epoch").value
        previous = _bytes(fields, "previousCertificateID")
        if (epoch == 0 and previous) or (epoch != 0 and len(previous) != 48):
            raise DecodeError("InvalidValue", "previousCertificateID", 0)
        rotation = _uint(fields, "rotationMode")
        rotation_ok = (epoch == 0 and rotation.value == 0) or (epoch != 0 and rotation.value in (1, 2))
        if not rotation_ok:
            raise DecodeError("InvalidValue", "rotationMode", rotation.offset)
    elif record_type == "checkpoint/v2":
        _require_uint(fields, "kind", (1, 2, 3, 4))
    elif record_type == "identity/v2":
        _require_uint(fields, "kind", (1, 2, 3, 4, 5, 6, 7, 8))
        _require_uint(fields, "phase", (1, 2, 3))
        _require_uint(fields, "principalKind", (0, 1, 2, 3))
        purposes = _uint(fields, "purposes")
        if purposes.value > 127:
            raise DecodeError("InvalidValue", "purposes", purposes.offset)
    elif record_type == "approval/v2":
        _require_uint(fields, "role", (1, 2, 3, 4))
        _require_uint(fields, "decision", (1, 2, 3, 4))
    elif record_type == "delegation/v2":
        scopes = fields.get("scopes")
        if not isinstance(scopes, ListValue) or len(scopes.items) != 1:
            raise DecodeError("InvalidValue", "scopes", 0)
        before = _uint(fields, "notBeforeMs").value
        expiry = _uint(fields, "expiryMs")
        if not 0 < expiry.value - before <= 604_800_000:
            raise DecodeError("InvalidValue", "expiryMs", expiry.offset)
    elif record_type == "delegation-revocation/v1":
        _require_uint(fields, "reason", (1, 2))
    elif record_type == "http-request/v1":
        _require_uint(fields, "method", (1, 2, 3))
    elif record_type == "merge-resolution/v1":
        mode = _uint(fields, "mode")
        if mode.value > 5:
            raise DecodeError("InvalidValue", "mode", mode.offset)
    elif record_type == "fork-evidence/v1":
        _require_uint(fields, "kind", (1, 2))
        if _bytes(fields, "left") >= _bytes(fields, "right"):
            raise DecodeError("InvalidValue", "right", 0)
    elif record_type == "policy/v1":
        _require_uint(fields, "e5Human", (1, 4))
        _require_uint(fields, "e5Agent", (2, 3, 4))
        _require_uint(fields, "waitEnabled", (0, 1))
        maximum = _uint(fields, "maxRequests")
        if not 1 <= maximum.value <= 64:
            raise DecodeError("InvalidValue", "maxRequests", maximum.offset)
        lifetime = _uint(fields, "requestLifetimeMs")
        if not 1 <= lifetime.value <= 604_800_000:
            raise DecodeError("InvalidValue", "requestLifetimeMs", lifetime.offset)
    elif record_type == "holdapproval/v1":
        _require_uint(fields, "vote", (1, 2, 3))
    elif record_type == "review-verdict/v1":
        _require_uint(fields, "verdict", (1, 2, 3))
        _require_uint(fields, "carry", (1, 2, 3))
        _require_uint(fields, "involvement", (0, 1, 2))
    elif record_type == "checkstmt/v1":
        _require_uint(fields, "outcome", (1, 2, 3, 4))
        started = _uint(fields, "startedMs").value
        ended = _uint(fields, "endedMs")
        if ended.value < started:
            raise DecodeError("InvalidValue", "endedMs", ended.offset)
    elif record_type == "evidencemanifest/v1":
        required = _uint(fields, "requiredCount")
        statements = fields.get("statements")
        if not isinstance(statements, ListValue) or required.value != len(statements.items):
            raise DecodeError("InvalidValue", "requiredCount", required.offset)
    elif record_type == "rulemanifest/v1":
        overlap = _uint(fields, "overlapBytes")
        if overlap.value > 4096:
            raise DecodeError("InvalidValue", "overlapBytes", overlap.offset)
    elif record_type == "scanevidence/v1":
        _require_uint(fields, "verdict", (1, 2, 3, 4))
    elif record_type == "redaction/v1":
        _require_uint(fields, "phase", (1, 2, 3, 4, 5, 6, 7))
        reason = _uint(fields, "reason")
        if reason.value > 5:
            raise DecodeError("InvalidValue", "reason", reason.offset)
    elif record_type == "redacted/v1":
        _require_uint(fields, "status", (1, 2, 3, 4, 5))
    elif record_type == "legalhold/v1":
        _require_uint(fields, "op", (1, 2))
        targets = fields.get("targets")
        if not isinstance(targets, ListValue) or not targets.items:
            raise DecodeError("InvalidValue", "targets", 0)
    elif record_type == "agentrun/v1":
        _require_uint(fields, "kind", (3,))
        _require_uint(fields, "terminalType", (7, 10))
    elif record_type == "land-receipt/v1":
        _require_uint(fields, "tier", (1,))
        _require_uint(fields, "state", (1,))
    elif record_type == "strict-witness/v1":
        header = fields.get("SH")
        if (
            not isinstance(header, SequenceValue)
            or not header.items
            or not isinstance(header.items[0], BytesValue)
            or header.items[0].data != PROFILE_STRICT_ID
        ):
            raise DecodeError("InvalidValue", "sh.profile", 0)


def _max_input(record_type: str) -> Optional[int]:
    if record_type == "rootdigest/v2":
        return None
    if record_type == "authority-event/v1":
        return MAX_AUTHORITY_EVENT
    if record_type == "capsule/v1":
        return MAX_CAPSULE
    return MAX_SINGLE_RECORD


def decode_record_value(
    record_type: str,
    data: bytes | memoryview,
    profile: str = "either",
    base: int = 0,
) -> DecodedRecord:
    if profile not in {"default", "strict", "either"}:
        raise ValueError("profile must be 'default', 'strict', or 'either'")
    limit = _max_input(record_type)
    if limit is not None and len(data) > limit:
        raise DecodeError("Malformed", "input", base)
    spec = spec_for(record_type)
    reader = Reader(data, base)
    reader.tag(tag_bytes(spec))
    fields: Dict[str, Value] = {}
    for row in list(spec.get("layout", []))[1:]:
        field = str(row.get("field", "field"))
        encoding = str(row.get("encoding", ""))
        rule = str(row.get("rule", ""))
        if encoding in {"typed per `type`", "v1 action fields 1..11 in order", "rules"}:
            continue
        if record_type == "identity/v2" and field == "suffix":
            kind_value = fields.get("kind")
            kind = kind_value.value if isinstance(kind_value, UIntValue) else -1
            _decode_identity_suffix(reader, profile, kind, fields)
            continue
        if record_type == "identity/v2" and field == "owningOrgID":
            _decode_owning_org(reader, fields)
            continue
        if record_type == "authority-event/v1" and field == "body":
            continue
        if record_type == "rootdigest/v2" and field == "payload":
            length = reader.n(field)
            start = reader.prefix
            if length > MAX_AUTHORITY_EVENT or length > reader.remaining():
                raise reader.error("Malformed", field, start)
            content = reader.base + reader.pos
            payload = bytes(reader.take(length, field))
            reader.prefix = start
            reader.content = content
            fields[field] = BytesValue(payload)
            continue
        fields[field] = decode_expr(encoding, reader, field, profile, rule, {})
        if record_type == "authority-event/v1" and field == "type":
            type_value = fields[field]
            if isinstance(type_value, UIntValue) and type_value.value not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12):
                raise DecodeError("InvalidValue", "type", type_value.offset)
    if record_type == "authority-event/v1":
        event_type_value = fields.get("type")
        seq_value = fields.get("seq")
        event_type = event_type_value.value if isinstance(event_type_value, UIntValue) else -1
        seq = seq_value.value if isinstance(seq_value, UIntValue) else -1
        if (seq == 0) != (event_type == 0):
            raise DecodeError("InvalidValue", "seq", seq_value.offset if isinstance(seq_value, UIntValue) else base + 60)
        previous = fields.get("prevHeaderHash")
        if isinstance(previous, BytesValue) and (len(previous.data) == 0) != (seq == 0):
            raise DecodeError("InvalidValue", "prevHeaderHash", base + 65)
        if isinstance(previous, BytesValue) and previous.data and len(previous.data) not in (48, 64):
            raise DecodeError("InvalidValue", "prevHeaderHash", base + 65)
        _decode_authority_body(reader, event_type, profile, fields)
    elif record_type == "action/v2":
        _decode_action_v1_body(reader, fields)
    _validate_record(record_type, fields, profile)
    reader.finish()
    return DecodedRecord(record_type=record_type, fields=fields, length=len(data))


def encode_record(record: DecodedRecord) -> bytes:
    legacy = _legacy_module()
    tag = legacy.LEGACY_TAGS.get(record.record_type) or tag_bytes(spec_for(record.record_type))
    return tag + b"".join(value.encode() for value in record.fields.values())


def _legacy_module():
    try:
        from . import python_legacy_v1
    except ImportError:
        import python_legacy_v1  # type: ignore[no-redef]
    return python_legacy_v1

def detect_record_type(data: bytes | memoryview) -> str:
    matches: List[Tuple[str, bytes]] = []
    prefix_len = 0
    for name, tag in _legacy_module().LEGACY_TAGS.items():
        if bytes(data[: len(tag)]) == tag:
            matches.append((name, tag))
        elif data and len(data) < len(tag) and tag.startswith(bytes(data)):
            prefix_len = max(prefix_len, len(tag))
    for name, spec in FORMATS.items():
        tag = tag_bytes(spec)
        if bytes(data[: len(tag)]) == tag:
            matches.append((name, tag))
        elif data and len(data) < len(tag) and tag.startswith(bytes(data)):
            prefix_len = max(prefix_len, len(tag))
    if matches:
        matches.sort(key=lambda item: len(item[1]), reverse=True)
        return matches[0][0]
    if prefix_len:
        raise DecodeError("Truncated", "tag", len(data))
    raise DecodeError("UnknownRecord", "tag", 0)


def decode_any(data: bytes | memoryview, profile: str = "either") -> DecodedRecord:
    record_type = detect_record_type(data)
    legacy = _legacy_module()
    if record_type in legacy.LEGACY_TAGS:
        return legacy.decode_legacy_v1(record_type, data, profile)
    return decode_record_value(record_type, data, profile)


def describe(data: bytes | memoryview, profile: str = "either") -> Mapping[str, Any]:
    record = decode_any(data, profile)
    return {
        "type": record.record_type,
        "length": len(data),
        "roundtrip": encode_record(record) == bytes(data),
        "fields": record.plain()["fields"],
    }


def _cli(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="complete tagged record bytes")
    parser.add_argument("--profile", choices=("default", "strict", "either"), default="either")
    parser.add_argument("--json", action="store_true", help="print a JSON field summary")
    args = parser.parse_args(argv)
    data = args.input.read_bytes()
    try:
        record = decode_any(data, args.profile)
        encoded = encode_record(record)
    except DecodeError as exc:
        print(f"{exc.code}: {exc}", file=sys.stderr)
        return 2
    except SpecError as exc:
        print(f"spec error: {exc}", file=sys.stderr)
        return 3
    if encoded != data:
        print("internal error: decoded model did not re-encode byte-for-byte", file=sys.stderr)
        return 4
    if args.json:
        print(json.dumps(describe(data, args.profile), sort_keys=True, separators=(",", ":")))
    else:
        print(f"{record.record_type} {len(data)} bytes roundtrip=byte-exact")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
