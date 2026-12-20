#!/usr/bin/env python3
"""Independent stdlib-only reader for M7 roster-transition vectors.

The reader deliberately shares no code with the Rust implementation. It decodes
the candidate ``rostertransition/v1`` bytes and replays the same refusal rules
against typed evidence facts supplied by a vector manifest. Evidence facts are
inputs to the vector contract: in production they are produced only after the
injected evidence verifier accepts the exact canonical evidence.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

TAG = b"pqvcs/rostertransition/v1\0"
MAX_RECORD_BYTES = 262_144
MAX_PACKAGE_BYTES = 1_048_576
MAX_TARGET_BYTES = 4_096
MAX_ORIGIN_BYTES = 1_024
MAX_NOTE_KEY_BYTES = 512
MAX_OPERATORS = 64
MAX_SIG_ALG_BYTES = 64
MAX_SIGNATURE_BYTES = 16_384
MAX_TRANSITIONS_PER_PATH = 64
PROFILE_DEFAULT = b"pqvcs-profile-default-v1"
PROFILE_STRICT = b"pqvcs-profile-strict-v1"
ALG_STRICT = b"ML-DSA-87"
ALG_COMPOSITES = {
    b"id-MLDSA87-ECDSA-P384-SHA512",
    b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
}


class VectorError(Exception):
    """A refusal with the same kind, field and decisive offset as Rust."""

    def __init__(self, kind: str, field: str, offset: int):
        super().__init__(f"{kind} at {field} byte {offset}")
        self.kind = kind
        self.field = field
        self.offset = offset


def err(kind: str, field: str, offset: int) -> VectorError:
    return VectorError(kind, field, offset)


def malformed(field: str, offset: int) -> VectorError:
    return err("Malformed", field, offset)


def invalid(field: str, offset: int) -> VectorError:
    return err("InvalidValue", field, offset)


def scope_err(field: str, offset: int) -> VectorError:
    return err("ScopeMismatch", field, offset)


def monotone(field: str, offset: int) -> VectorError:
    return err("MonotonicityViolation", field, offset)


def not_enabled(field: str, offset: int) -> VectorError:
    return err("NotEnabled", field, offset)


@dataclass
class Span:
    data: bytes
    start: int

    @property
    def prefix(self) -> int:
        return max(0, self.start - 4)


class Reader:
    def __init__(self, data: bytes, base: int = 0):
        self.data = data
        self.pos = 0
        self.base = base

    def at(self) -> int:
        return self.base + self.pos

    def take(self, count: int, field: str) -> bytes:
        end = self.pos + count
        if end > len(self.data):
            raise err("Truncated", field, self.base + len(self.data))
        out = self.data[self.pos:end]
        self.pos = end
        return out

    def tag(self, want: bytes, field: str) -> None:
        start = self.at()
        if self.take(len(want), field) != want:
            raise err("UnknownRecord", field, start)

    def n(self, field: str) -> int:
        return int.from_bytes(self.take(4, field), "big")

    def u64(self, field: str) -> int:
        return int.from_bytes(self.take(8, field), "big")

    def b(self, field: str, maximum: Optional[int] = None) -> Span:
        prefix = self.at()
        size = self.n(field)
        end = self.pos + size
        if end > len(self.data) or (maximum is not None and size > maximum):
            raise malformed(field, prefix)
        start = self.at()
        self.pos = end
        return Span(self.data[start - self.base:end], start)

    def d(self, field: str) -> bytes:
        span = self.b(field)
        if len(span.data) != 16:
            raise malformed(field, span.prefix)
        return span.data

    def k(self, field: str) -> bytes:
        span = self.b(field)
        if len(span.data) != 48:
            raise malformed(field, span.prefix)
        return span.data

    def count(self, field: str, min_item: int) -> int:
        prefix = self.at()
        count = self.n(field)
        if count > 65_536 or count * min_item > len(self.data) - self.pos:
            raise malformed(field, prefix)
        return count

    def finish(self, field: str) -> None:
        if self.pos != len(self.data):
            raise err("TrailingBytes", field, self.at())


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def enc_b(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def enc_u(value: int) -> bytes:
    return value.to_bytes(8, "big")


def read_typed_id(reader: Reader, field: str) -> dict[str, Any]:
    start = reader.at()
    alg = reader.b(field + ".alg").data
    width = 48 if alg == b"sha384" else 64 if alg == b"sha512" else 0
    if width == 0:
        raise invalid(field, start)
    digest = reader.b(field + ".digest")
    if len(digest.data) != width:
        raise malformed(field, digest.prefix)
    return {"alg": alg.decode("ascii"), "digest": digest.data, "offset": start}


def read_header(reader: Reader) -> dict[str, Any]:
    profile_span = reader.b("SH.profile")
    if profile_span.data == PROFILE_STRICT:
        profile = "strict"
    elif profile_span.data == PROFILE_DEFAULT:
        profile = "default"
    else:
        raise invalid("SH.profile", profile_span.start)
    algorithm = reader.b("SH.algorithm", MAX_SIG_ALG_BYTES)
    count = reader.count("SH.keyIds", 52)
    key_ids = []
    for _ in range(count):
        key_ids.append(reader.k("SH.keyId"))
    if profile == "strict":
        if count != 1 or algorithm.data != ALG_STRICT:
            raise invalid("SH.profile", profile_span.start)
    elif count != 2 or algorithm.data not in ALG_COMPOSITES:
        raise invalid("SH.profile", profile_span.start)
    return {
        "profile": profile,
        "algorithm": algorithm.data,
        "keyIds": key_ids,
        "profileOffset": profile_span.start,
    }


def encode_header(header: dict[str, Any]) -> bytes:
    name = PROFILE_STRICT if header["profile"] == "strict" else PROFILE_DEFAULT
    out = enc_b(name) + enc_b(header["algorithm"])
    out += len(header["keyIds"]).to_bytes(4, "big")
    for key in header["keyIds"]:
        out += enc_b(key)
    return out


def read_ctx(reader: Reader) -> dict[str, Any]:
    domain = reader.d("CTX.domain")
    journal = reader.d("CTX.journal")
    repo = reader.b("CTX.repo").data
    if len(repo) not in (0, 16):
        raise malformed("CTX.repo", 0)
    target_log = reader.d("CTX.targetLog")
    policy_epoch = reader.u64("CTX.policyEpoch")
    return {
        "domain": domain,
        "journal": journal,
        "repo": repo or None,
        "targetLog": target_log,
        "policyEpoch": policy_epoch,
    }


def encode_ctx(ctx: dict[str, Any]) -> bytes:
    return (
        enc_b(ctx["domain"])
        + enc_b(ctx["journal"])
        + enc_b(ctx["repo"] or b"")
        + enc_b(ctx["targetLog"])
        + enc_u(ctx["policyEpoch"])
    )


def typed_pk_parts(data: bytes, at: int) -> tuple[str, list[bytes]]:
    reader = Reader(data, at)
    try:
        alg = reader.b("typedPK.alg").data
        public = reader.b("typedPK.public").data
        reader.finish("typedPK")
    except VectorError:
        raise invalid("typedPK", at) from None
    if alg == ALG_STRICT:
        if len(public) != 2592:
            raise invalid("typedPK", at)
        return "strict", [public]
    if alg in ALG_COMPOSITES:
        if len(public) != 2592 + 97:
            raise invalid("typedPK", at)
        return "default", [public[:2592], public[2592:]]
    raise invalid("typedPK", at)


def scan_roster(data: bytes) -> dict[str, Any]:
    reader = Reader(data)
    log = reader.d("roster.publicationLog")
    origin_span = reader.b("roster.origin", MAX_ORIGIN_BYTES)
    if not origin_span.data:
        raise invalid("roster.origin", origin_span.start)
    epoch_start = reader.at()
    epoch = reader.u64("roster.epoch")
    f_start = reader.at()
    f = reader.u64("roster.f")
    q_start = reader.at()
    q = reader.u64("roster.q")
    count_prefix = reader.at()
    count = reader.count("roster.operators", 32)
    if count == 0:
        raise invalid("roster.operators", count_prefix)
    operators = []
    key_uses: dict[bytes, tuple[bytes, str, int]] = {}
    parts: set[bytes] = set()
    previous_id = None
    for _ in range(count):
        id_prefix = reader.at()
        operator_id = reader.d("roster.operator.id")
        id_at = id_prefix + 4
        if previous_id is not None and previous_id >= operator_id:
            raise invalid("roster.operator.id", id_at)
        previous_id = operator_id
        note_count = reader.count("roster.operator.noteKeys", 5)
        if note_count == 0:
            raise invalid("roster.operator.noteKeys", id_prefix + 20)
        notes = []
        for _ in range(note_count):
            span = reader.b("roster.operator.noteKey", MAX_NOTE_KEY_BYTES)
            if not span.data or (notes and notes[-1] >= span.data) or span.data in key_uses:
                raise invalid("roster.operator.noteKey", span.start)
            key_uses[span.data] = (operator_id, "note", span.start)
            notes.append(span.data)
        strict_span = reader.b("roster.operator.strictKey")
        strict = strict_span.data or None
        if strict is not None:
            profile, strict_parts = typed_pk_parts(strict, strict_span.start)
            if profile != "strict":
                raise invalid("roster.operator.strictKey", strict_span.start)
            if strict in key_uses:
                raise invalid("roster.operator.strictKey", strict_span.start)
            key_uses[strict] = (operator_id, "strict", strict_span.start)
        else:
            strict_parts = []
        monitor_span = reader.b("roster.operator.monitorKey")
        if not monitor_span.data:
            raise invalid("roster.operator.monitorKey", monitor_span.start)
        monitor_profile, monitor_parts = typed_pk_parts(monitor_span.data, monitor_span.start)
        if monitor_span.data in key_uses:
            raise invalid("roster.operator.monitorKey", monitor_span.start)
        key_uses[monitor_span.data] = (operator_id, "monitor", monitor_span.start)
        for part in strict_parts + monitor_parts:
            if part in parts:
                where = strict_span.start if part in strict_parts else monitor_span.start
                raise invalid("roster.operator.keyComponent", where)
            parts.add(part)
        operators.append(
            {
                "id": operator_id,
                "idAt": id_at,
                "noteKeys": notes,
                "strict": strict,
                "strictAt": strict_span.start,
                "monitor": monitor_span.data,
                "monitorAt": monitor_span.start,
                "monitorProfile": monitor_profile,
            }
        )
    reader.finish("roster")
    n = len(operators)
    if not (1 <= q <= n and f < q and 2 * q > n + f):
        raise invalid("roster.q", q_start + 7)
    return {
        "log": log,
        "origin": origin_span.data,
        "epoch": epoch,
        "f": f,
        "q": q,
        "operators": operators,
        "keys": key_uses,
        "epochAt": epoch_start + 7,
        "fAt": f_start + 7,
        "qAt": q_start + 7,
        "operatorCountPrefix": count_prefix,
    }


def encode_roster(roster: dict[str, Any]) -> bytes:
    out = enc_b(roster["log"]) + enc_b(roster["origin"])
    out += enc_u(roster["epoch"]) + enc_u(roster["f"]) + enc_u(roster["q"])
    out += len(roster["operators"]).to_bytes(4, "big")
    for operator in roster["operators"]:
        out += enc_b(operator["id"])
        out += len(operator["noteKeys"]).to_bytes(4, "big")
        for note in operator["noteKeys"]:
            out += enc_b(note)
        out += enc_b(operator["strict"] or b"") + enc_b(operator["monitor"])
    return out


def decode_roster(data: bytes, base: int) -> dict[str, Any]:
    if len(data) > MAX_RECORD_BYTES:
        raise malformed("nextRosterBytes.roster", base)
    try:
        roster = scan_roster(data)
    except VectorError as exc:
        raise VectorError(exc.kind, "nextRosterBytes.roster", base + exc.offset) from None
    if encode_roster(roster) != data:
        raise malformed("nextRosterBytes.roster", base)
    return roster


def decode_transition(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_RECORD_BYTES:
        raise malformed("transition", 0)
    reader = Reader(data)
    reader.tag(TAG, "tag")
    header = read_header(reader)
    ctx = read_ctx(reader)
    team = reader.d("team")
    target = reader.b("target", MAX_TARGET_BYTES)
    if not target.data:
        raise invalid("target", target.start)
    publication_log = reader.d("publicationLog")
    origin = reader.b("origin", MAX_ORIGIN_BYTES)
    if not origin.data:
        raise invalid("origin", origin.start)
    transition = {
        "header": header,
        "ctx": ctx,
        "team": team,
        "target": target.data,
        "publicationLog": publication_log,
        "origin": origin.data,
        "priorPolicyDigest": reader.k("priorPolicyDigest"),
        "fromEpoch": reader.u64("fromEpoch"),
        "fromRoster": reader.k("fromRoster"),
        "previousTransition": reader.k("previousTransition"),
        "toEpoch": reader.u64("toEpoch"),
        "toRoster": reader.k("toRoster"),
    }
    roster_span = reader.b("nextRosterBytes", MAX_RECORD_BYTES)
    if not roster_span.data:
        raise invalid("nextRosterBytes", roster_span.start)
    transition["nextRosterBytes"] = roster_span.data
    transition["lastOldSize"] = reader.u64("lastOldSize")
    transition["lastOldRoot"] = read_typed_id(reader, "lastOldRoot")
    transition["lastOldReceipt"] = reader.k("lastOldReceipt")
    reader.finish("transition")
    return transition


def encode_transition(tr: dict[str, Any]) -> bytes:
    out = TAG + encode_header(tr["header"]) + encode_ctx(tr["ctx"])
    out += enc_b(tr["team"]) + enc_b(tr["target"]) + enc_b(tr["publicationLog"])
    out += enc_b(tr["origin"]) + enc_b(tr["priorPolicyDigest"])
    out += enc_u(tr["fromEpoch"]) + enc_b(tr["fromRoster"])
    out += enc_b(tr["previousTransition"]) + enc_u(tr["toEpoch"])
    out += enc_b(tr["toRoster"]) + enc_b(tr["nextRosterBytes"])
    out += enc_u(tr["lastOldSize"])
    out += enc_b(tr["lastOldRoot"]["alg"].encode("ascii")) + enc_b(tr["lastOldRoot"]["digest"])
    out += enc_b(tr["lastOldReceipt"])
    return out


def transition_positions(tr: dict[str, Any]) -> dict[str, int]:
    out = TAG + encode_header(tr["header"])
    ctx_start = len(out)
    out += encode_ctx(tr["ctx"])
    repo_len = 16 if tr["ctx"]["repo"] is not None else 0
    profile_len = len(PROFILE_STRICT if tr["header"]["profile"] == "strict" else PROFILE_DEFAULT)
    positions = {
        "headerProfile": tr["header"]["profileOffset"],
        "headerKeyIds": len(TAG) + 4 + profile_len + 4 + len(tr["header"]["algorithm"]) + 4 + 4,
        "ctxDomain": ctx_start + 4,
        "ctxJournal": ctx_start + 24,
        "ctxRepo": ctx_start + 44,
        "ctxTargetLog": ctx_start + 44 + repo_len + 4,
        "ctxPolicyEpoch": ctx_start + 20 + 20 + 4 + repo_len + 20 + 7,
    }
    order = [
        ("team", tr["team"], "D"),
        ("target", tr["target"], "B"),
        ("publicationLog", tr["publicationLog"], "D"),
        ("origin", tr["origin"], "B"),
        ("priorPolicyDigest", tr["priorPolicyDigest"], "K"),
    ]
    for name, value, _kind in order:
        positions[name] = len(out) + 4
        out += enc_b(value)
    positions["fromEpoch"] = len(out) + 7
    out += enc_u(tr["fromEpoch"])
    positions["fromRoster"] = len(out) + 4
    out += enc_b(tr["fromRoster"])
    positions["previousTransition"] = len(out) + 4
    out += enc_b(tr["previousTransition"])
    positions["toEpoch"] = len(out) + 7
    out += enc_u(tr["toEpoch"])
    positions["toRoster"] = len(out) + 4
    out += enc_b(tr["toRoster"])
    positions["nextRosterBytes"] = len(out) + 4
    out += enc_b(tr["nextRosterBytes"])
    positions["lastOldSize"] = len(out) + 7
    out += enc_u(tr["lastOldSize"])
    positions["lastOldRoot"] = len(out) + 4 + len(tr["lastOldRoot"]["alg"]) + 4
    out += enc_b(tr["lastOldRoot"]["alg"].encode("ascii")) + enc_b(tr["lastOldRoot"]["digest"])
    positions["lastOldReceipt"] = len(out) + 4
    return positions


def decode_package(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_PACKAGE_BYTES:
        raise malformed("transitionPackage", 0)
    reader = Reader(data)
    payload = reader.b("S.payload", MAX_RECORD_BYTES)
    try:
        transition = decode_transition(payload.data)
    except VectorError as exc:
        raise VectorError(exc.kind, exc.field, payload.start + exc.offset) from None
    sig_alg = reader.b("S.signatureAlgorithm", MAX_SIG_ALG_BYTES)
    if not sig_alg.data:
        raise invalid("S.signatureAlgorithm", sig_alg.start)
    signature = reader.b("S.signature", MAX_SIGNATURE_BYTES)
    if not signature.data:
        raise invalid("S.signature", signature.start)
    authority = reader.b("authorityEvidence", MAX_RECORD_BYTES)
    if not authority.data:
        raise invalid("authorityEvidence", authority.start)
    commit = reader.b("policyCommitEvidence", MAX_RECORD_BYTES)
    if not commit.data:
        raise invalid("policyCommitEvidence", commit.start)
    reader.finish("transitionPackage")
    return {
        "payload": payload.data,
        "transition": transition,
        "signatureAlgorithm": sig_alg.data,
        "signature": signature.data,
        "authorityEvidence": authority.data,
        "policyCommitEvidence": commit.data,
        "positions": {
            "payload": payload.start,
            "signatureAlgorithm": sig_alg.start,
            "signature": signature.start,
            "authorityEvidence": authority.start,
            "policyCommitEvidence": commit.start,
        },
    }


def h(value: Any) -> bytes:
    return bytes.fromhex(value) if isinstance(value, str) else value


def scope_from_pins(pins: dict[str, Any]) -> dict[str, bytes]:
    return {
        "authorityDomain": h(pins["authorityDomain"]),
        "journal": h(pins["journal"]),
        "repository": h(pins["repository"]),
        "team": h(pins["team"]),
        "target": h(pins["target"]),
        "publicationLog": h(pins["publicationLog"]),
        "origin": h(pins["origin"]),
    }


def same_scope(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return all(h(a[key]) == h(b[key]) for key in (
        "authorityDomain", "journal", "repository", "team", "target", "publicationLog", "origin"
    ))


def same_policy(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return (
        h(a["policyId"]) == h(b["policyId"])
        and h(a["digest"]) == h(b["digest"])
        and int(a["epoch"]) == int(b["epoch"])
    )


def same_cut(a: dict[str, Any], tr: dict[str, Any]) -> bool:
    return (
        int(a["lastOldSize"]) == tr["lastOldSize"]
        and a["lastOldRoot"]["alg"] == tr["lastOldRoot"]["alg"]
        and h(a["lastOldRoot"]["digest"]) == tr["lastOldRoot"]["digest"]
        and h(a["lastOldReceipt"]) == tr["lastOldReceipt"]
    )


def validate_roster_scope(roster: dict[str, Any], base: int, pins: dict[str, Any]) -> None:
    if roster["log"] != h(pins["publicationLog"]):
        raise scope_err("nextRosterBytes.roster.publicationLog", base + 4)
    if roster["origin"] != h(pins["origin"]):
        raise scope_err("nextRosterBytes.roster.origin", base + 24)
    if len(roster["operators"]) > MAX_OPERATORS:
        raise malformed("nextRosterBytes.roster.operators", base + roster["operatorCountPrefix"])


def validate_roster_keys(roster: dict[str, Any], pins: dict[str, Any], base: int) -> None:
    publisher = h(pins["witnessPublisherNoteKey"])
    profiles = set(pins.get("profiles", ["default", "strict"]))
    for operator in roster["operators"]:
        if "strict" in profiles and operator["strict"] is None:
            raise invalid("nextRosterBytes.roster.admission", base + operator["strictAt"])
        if operator["monitorProfile"] not in profiles:
            raise not_enabled("nextRosterBytes.roster.admission", base + operator["monitorAt"])
        for note in operator["noteKeys"]:
            if note == publisher:
                _operator, _kind, offset = roster["keys"][note]
                raise scope_err("nextRosterBytes.roster.publisher", base + offset)


def validate_key_rotation(prior: dict[str, Any], new: dict[str, Any], retired: set[bytes], base: int) -> None:
    old_ops = [op["id"] for op in prior["operators"]]
    new_ops = [op["id"] for op in new["operators"]]
    if len(old_ops) != len(new_ops):
        raise scope_err("nextRosterBytes.roster.operators", base + new["operatorCountPrefix"])
    for old, operator in zip(old_ops, new["operators"]):
        if old != operator["id"]:
            raise scope_err("nextRosterBytes.roster.operator.id", base + operator["idAt"])
    for key in sorted(new["keys"]):
        operator_id, kind, offset = new["keys"][key]
        if key in retired:
            raise invalid("nextRosterBytes.roster.retiredKey", base + offset)
        old_use = prior["keys"].get(key)
        if old_use is not None and old_use[:2] != (operator_id, kind):
            raise scope_err("nextRosterBytes.roster.keyBinding", base + offset)


def verify_transition(
    package_bytes: bytes,
    state: dict[str, Any],
    pins: dict[str, Any],
    facts: dict[str, Any],
) -> dict[str, Any]:
    """Validate one package against a pinned verified state.

    ``state`` contains ``epoch``, ``rosterBytes``, ``rosterDigest``,
    ``transitionId``, ``policy``, ``retiredKeys`` and ``transitionsSinceAnchor``.
    The returned value is the same plain representation for the successor.
    """
    if int(state["transitionsSinceAnchor"]) >= MAX_TRANSITIONS_PER_PATH:
        raise malformed("chain", 0)
    package = decode_package(package_bytes)
    tr = package["transition"]
    positions = transition_positions(tr)
    base = package["positions"]["payload"]
    state_policy = state["policy"]
    case_policy = pins["policy"]
    if h(case_policy["policyId"]) != h(state_policy["policyId"]):
        raise scope_err("priorPolicyDigest", base + positions["priorPolicyDigest"])
    if int(case_policy["epoch"]) < int(state_policy["epoch"]):
        raise monotone("priorPolicyDigest", base + positions["priorPolicyDigest"])
    if int(case_policy["epoch"]) == int(state_policy["epoch"]) and h(case_policy["digest"]) != h(state_policy["digest"]):
        raise scope_err("priorPolicyDigest", base + positions["priorPolicyDigest"])
    if set(pins.get("profiles", ["default", "strict"])) != set(state.get("profiles", pins.get("profiles", ["default", "strict"]))):
        raise scope_err("profile", base + positions["headerProfile"])
    if tr["header"]["profile"] not in pins.get("profiles", ["default", "strict"]):
        raise not_enabled("SH.profile", base + positions["headerProfile"])
    if tr["header"]["keyIds"] != [h(x) for x in pins["policySignerKeyIds"]]:
        raise scope_err("SH.keyIds", base + positions["headerKeyIds"])
    if tr["header"]["algorithm"] != package["signatureAlgorithm"]:
        raise scope_err("S.signatureAlgorithm", package["positions"]["signatureAlgorithm"])
    if not facts.get("signatureValid", False):
        raise not_enabled("S.signature", package["positions"]["signature"])

    from_epoch = tr["fromEpoch"]
    if from_epoch >= 2**64 - 1:
        raise monotone("toEpoch", base + positions["toEpoch"])
    if tr["toEpoch"] != from_epoch + 1:
        raise monotone("toEpoch", base + positions["toEpoch"])
    if from_epoch != int(state["epoch"]):
        raise monotone("fromEpoch", base + positions["fromEpoch"])
    if tr["fromRoster"] != h(state["rosterDigest"]):
        raise scope_err("fromRoster", base + positions["fromRoster"])
    if tr["previousTransition"] != h(state["transitionId"]):
        raise scope_err("previousTransition", base + positions["previousTransition"])
    if tr["lastOldSize"] == 0:
        raise invalid("lastOldSize", base + positions["lastOldSize"])
    if tr["lastOldSize"] < int(state.get("continuityFloor", 0)):
        raise monotone("lastOldSize", base + positions["lastOldSize"])

    if tr["ctx"]["domain"] != h(pins["authorityDomain"]):
        raise scope_err("CTX.domain", base + positions["ctxDomain"])
    if tr["ctx"]["journal"] != h(pins["journal"]):
        raise scope_err("CTX.journal", base + positions["ctxJournal"])
    if tr["ctx"]["repo"] != h(pins["repository"]):
        raise scope_err("CTX.repo", base + positions["ctxRepo"])
    if tr["ctx"]["targetLog"] != h(pins["publicationLog"]) or tr["ctx"]["targetLog"] != tr["publicationLog"]:
        raise scope_err("CTX.targetLog", base + positions["ctxTargetLog"])
    if tr["team"] != h(pins["team"]):
        raise scope_err("team", base + positions["team"])
    if tr["target"] != h(pins["target"]):
        raise scope_err("target", base + positions["target"])
    if tr["publicationLog"] != h(pins["publicationLog"]):
        raise scope_err("publicationLog", base + positions["publicationLog"])
    if tr["origin"] != h(pins["origin"]):
        raise scope_err("origin", base + positions["origin"])
    if tr["priorPolicyDigest"] != h(pins["policy"]["digest"]):
        raise scope_err("priorPolicyDigest", base + positions["priorPolicyDigest"])

    if sha384(tr["nextRosterBytes"]) != tr["toRoster"]:
        raise scope_err("toRoster", base + positions["toRoster"])
    roster_base = base + positions["nextRosterBytes"]
    roster = decode_roster(tr["nextRosterBytes"], roster_base)
    validate_roster_scope(roster, roster_base, pins)
    validate_roster_keys(roster, pins, roster_base)
    if roster["epoch"] != tr["toEpoch"]:
        raise monotone("nextRosterBytes.roster.epoch", roster_base + roster["epochAt"])
    prior_roster = scan_roster(h(state["rosterBytes"]))
    if roster["f"] != prior_roster["f"]:
        raise scope_err("nextRosterBytes.roster.f", roster_base + roster["fAt"])
    if roster["q"] != prior_roster["q"]:
        raise scope_err("nextRosterBytes.roster.q", roster_base + roster["qAt"])
    retired = {h(x) for x in state.get("retiredKeys", [])}
    validate_key_rotation(prior_roster, roster, retired, roster_base)

    transition_id = sha384(package["payload"])
    authority = facts.get("authority")
    if authority is None:
        raise not_enabled("authorityEvidence", package["positions"]["authorityEvidence"])
    if (
        not same_scope(authority["scope"], pins)
        or not same_policy(authority["policy"], pins["policy"])
        or [h(x) for x in authority["signerKeyIds"]] != [h(x) for x in pins["policySignerKeyIds"]]
    ):
        raise scope_err("authorityEvidence.scope", package["positions"]["authorityEvidence"])
    if int(authority["fromEpoch"]) != tr["fromEpoch"]:
        raise scope_err("fromEpoch", base + positions["fromEpoch"])
    if h(authority["fromRoster"]) != tr["fromRoster"]:
        raise scope_err("fromRoster", base + positions["fromRoster"])
    if h(authority["previousTransition"]) != tr["previousTransition"]:
        raise scope_err("previousTransition", base + positions["previousTransition"])
    if int(authority["cut"]["lastOldSize"]) != tr["lastOldSize"]:
        raise scope_err("lastOldSize", base + positions["lastOldSize"])
    if h(authority["cut"]["lastOldRoot"]["digest"]) != tr["lastOldRoot"]["digest"]:
        raise scope_err("lastOldRoot", base + positions["lastOldRoot"])
    if h(authority["cut"]["lastOldReceipt"]) != tr["lastOldReceipt"]:
        raise scope_err("lastOldReceipt", base + positions["lastOldReceipt"])

    commit = facts.get("policyCommit")
    if commit is None:
        raise not_enabled("policyCommitEvidence", package["positions"]["policyCommitEvidence"])
    if not same_scope(commit["scope"], pins) or not same_policy(commit["priorPolicy"], pins["policy"]):
        raise scope_err("policyCommitEvidence.scope", package["positions"]["policyCommitEvidence"])
    successor = commit["successorPolicy"]
    if h(successor["policyId"]) != h(pins["policy"]["policyId"]):
        raise scope_err("policyCommitEvidence.policyId", package["positions"]["policyCommitEvidence"])
    expected_policy_epoch = int(pins["policy"]["epoch"]) + 1
    if int(successor["epoch"]) != expected_policy_epoch or tr["ctx"]["policyEpoch"] != expected_policy_epoch:
        raise monotone("CTX.policyEpoch", base + positions["ctxPolicyEpoch"])
    if h(commit["transitionId"]) != transition_id:
        raise scope_err("policyCommitEvidence.transitionId", package["positions"]["policyCommitEvidence"])
    if h(commit["toRoster"]) != tr["toRoster"]:
        raise scope_err("toRoster", base + positions["toRoster"])
    if not same_cut(commit["cut"], tr):
        if int(commit["cut"]["lastOldSize"]) != tr["lastOldSize"]:
            raise scope_err("lastOldSize", base + positions["lastOldSize"])
        if h(commit["cut"]["lastOldRoot"]["digest"]) != tr["lastOldRoot"]["digest"]:
            raise scope_err("lastOldRoot", base + positions["lastOldRoot"])
        raise scope_err("lastOldReceipt", base + positions["lastOldReceipt"])

    new_retired = set(retired)
    for key in prior_roster["keys"]:
        if key not in roster["keys"]:
            new_retired.add(key)
    return {
        "epoch": roster["epoch"],
        "rosterBytes": tr["nextRosterBytes"],
        "rosterDigest": tr["toRoster"],
        "transitionId": transition_id,
        "policy": successor,
        "retiredKeys": sorted(new_retired),
        "transitionsSinceAnchor": int(state["transitionsSinceAnchor"]) + 1,
        "continuityFloor": tr["lastOldSize"],
        "profiles": list(pins.get("profiles", ["default", "strict"])),
    }


def genesis_state(roster_bytes: bytes, pins: dict[str, Any]) -> dict[str, Any]:
    roster = decode_roster(roster_bytes, 0)
    validate_roster_scope(roster, 0, pins)
    validate_roster_keys(roster, pins, 0)
    if roster["epoch"] != 0:
        raise invalid("roster.epoch", roster["epochAt"])
    return {
        "epoch": 0,
        "rosterBytes": roster_bytes,
        "rosterDigest": sha384(roster_bytes),
        "transitionId": b"\0" * 48,
        "policy": pins["policy"],
        "retiredKeys": [],
        "transitionsSinceAnchor": 0,
        "continuityFloor": 0,
        "profiles": list(pins.get("profiles", ["default", "strict"])),
    }
