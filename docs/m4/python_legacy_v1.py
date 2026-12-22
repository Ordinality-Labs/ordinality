#!/usr/bin/env python3
"""Historical v1 byte readers used by the independent M4 Python reader.

The grammars here come from ``docs/format-spec`` and ``docs/onramp/format.md``.
They are implemented in Python directly and do not use the production kernel.
"""

from __future__ import annotations

import hashlib

try:
    from . import python_reader as pr
except ImportError:  # direct unittest discovery from docs/m4
    import python_reader as pr  # type: ignore[no-redef]

LEGACY_TAGS: dict[str, bytes] = {
    "action/v1": b"pqvcs/action/v1\0",
    "delegation/v1": b"pqvcs/delegation/v1\0",
    "identity/v1": b"pqvcs/identity/v1\0",
    "approval/v1": b"pqvcs/approval/v1\0",
    "localop/v1": b"pqvcs/localop/v1\0",
    "envelope/v1": b"pqvcs/envelope/v1\0",
    "storedentry/v1": b"pqvcs/storedentry/v1\0",
    "checkpoint/v1": b"pqvcs/checkpoint/v1\0",
    "logkeycert/v1": b"pqvcs/logkeycert/v1\0",
    "rootdigest/v1": b"pqvcs/rootdigest/v1\0",
    "artifactsig/v1": b"pqvcs/artifactsig/v1\0",
    "artifactsigfile/v1": b"pqvcs/artifactsigfile/v1\0",
    "blob/v1": b"pqvcs/blob/v1\0",
    "chunk/v1": b"pqvcs/chunk/v1\0",
    "manifest/v1": b"pqvcs/manifest/v1\0",
    "secretkey/v1": b"pqvcs/secretkey/v1\0",
    "tree/v1": b"pqvcs/tree/v1\0",
    "change/v1": b"pqvcs/change/v1\0",
    "view/v1": b"pqvcs/view/v1\0",
    "conflict/v1": b"pqvcs/conflict/v1\0",
    "storedrecord/v1": b"pqvcs/storedrecord/v1\0",
    "publickey/v1": b"pqvcs/publickey/v1\0",
    "wcstate/v1": b"pqvcs/wcstate/v1\0",
    "gitcommit/v1": b"pqvcs/gitcommit/v1\0",
    "gitsync/v1": b"pqvcs/gitsync/v1\0",
    "gitlink/v1": b"pqvcs/gitlink/v1\0",
}

LEGACY_MAX_SINGLE_RECORD = 1024 * 1024

P384_P = (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1
P384_B = int(
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    16,
)


def enc_len(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def profile_of_algorithm(algorithm: bytes) -> str | None:
    if algorithm == pr.ALG_STRICT:
        return "strict"
    if algorithm in (pr.ALG_COMPOSITE_RFC, pr.ALG_COMPOSITE_INTERIM):
        return "default"
    return None


def validate_key(reader: pr.Reader, algorithm: bytes, key: bytes, field: str) -> None:
    if algorithm == pr.ALG_STRICT:
        if len(key) != 2592:
            raise reader.bad("InvalidValue", field)
        return
    if algorithm not in (pr.ALG_COMPOSITE_RFC, pr.ALG_COMPOSITE_INTERIM):
        raise reader.bad("InvalidValue", field)
    if len(key) != 2689 or key[2592] != 4:
        raise reader.bad("InvalidValue", field)
    point = key[2592:]
    x = int.from_bytes(point[1:49], "big")
    y = int.from_bytes(point[49:97], "big")
    if x >= P384_P or y >= P384_P:
        raise reader.bad("InvalidValue", field)
    if (y * y - (x * x * x - 3 * x + P384_B)) % P384_P != 0:
        raise reader.bad("InvalidValue", field)


def key_id_and_components(algorithm: bytes, key: bytes) -> tuple[bytes, tuple[bytes, ...]]:
    if algorithm == pr.ALG_STRICT:
        key_id = hashlib.sha384(enc_len(b"ML-DSA-87") + enc_len(key)).digest()
        return key_id, (key_id,)
    mldsa = key[:2592]
    point = key[2592:]
    first = hashlib.sha384(enc_len(b"ML-DSA-87") + enc_len(mldsa)).digest()
    second = hashlib.sha384(enc_len(b"ECDSA-P384") + enc_len(point)).digest()
    key_id = hashlib.sha384(enc_len(algorithm) + enc_len(mldsa) + enc_len(point)).digest()
    return key_id, (first, second)


def typed_key(
    reader: pr.Reader,
    field: str,
    optional: bool = False,
) -> tuple[pr.SequenceValue, tuple[bytes, bytes, tuple[bytes, ...], str] | None]:
    algorithm = reader.b(field)
    key = reader.b(field)
    if optional and not algorithm and not key:
        return pr.SequenceValue((pr.BytesValue(algorithm), pr.BytesValue(key))), None
    profile = profile_of_algorithm(algorithm)
    if not algorithm or not key or profile is None:
        raise reader.bad("InvalidValue", field)
    validate_key(reader, algorithm, key, field)
    key_id, components = key_id_and_components(algorithm, key)
    return pr.SequenceValue((pr.BytesValue(algorithm), pr.BytesValue(key))), (
        algorithm,
        key_id,
        components,
        profile,
    )


def header_parts(header: pr.Value) -> tuple[bytes, bytes, tuple[bytes, ...]]:
    if not isinstance(header, pr.SequenceValue) or len(header.items) != 3:
        raise pr.SpecError("decoded signed header is malformed")
    profile, algorithm, keys = header.items
    if not isinstance(profile, pr.BytesValue) or not isinstance(algorithm, pr.BytesValue) or not isinstance(keys, pr.ListValue):
        raise pr.SpecError("decoded signed header is malformed")
    key_bytes = tuple(item.data for item in keys.items if isinstance(item, pr.BytesValue))
    return profile.data, algorithm.data, key_bytes


def read_sh(reader: pr.Reader, profile: str, fields: dict[str, pr.Value]) -> tuple[bytes, bytes, tuple[bytes, ...]]:
    header = reader.signed_header(profile)
    fields["SH"] = header
    return header_parts(header)


def object_list(reader: pr.Reader, field: str) -> pr.ListValue:
    count = reader.count(8, field)
    return pr.ListValue(tuple(reader.object_id(field) for _ in range(count)))


def legacy_scope(reader: pr.Reader) -> pr.SequenceValue:
    repo = pr.BytesValue(reader.b("scope.repository"))
    count = reader.count(4, "scope.paths")
    paths = pr.ListValue(tuple(pr.BytesValue(reader.b("scope.path")) for _ in range(count)))
    count = reader.count(8, "scope.actionTypes")
    actions: list[pr.UIntValue] = []
    for _ in range(count):
        value = reader.u("scope.actionType")
        if not 1 <= value <= 10:
            raise reader.bad("InvalidValue", "scope.actionType")
        actions.append(pr.UIntValue(value, 8, reader.content))
    return pr.SequenceValue((repo, paths, pr.ListValue(tuple(actions))))


def action_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    action_type = reader.u("actionType")
    if not 1 <= action_type <= 10:
        raise reader.bad("InvalidValue", "actionType")
    fields["actionType"] = pr.UIntValue(action_type, 8, reader.content)
    fields["actorKeyID"] = pr.BytesValue(reader.fixed(48, "actorKeyID"))
    fields["deviceOrWorkloadID"] = pr.BytesValue(reader.b("deviceOrWorkloadID"))
    delegation = reader.b("delegationID")
    run = reader.b("runID")
    if bool(delegation) != bool(run):
        raise pr.DecodeError("InvalidValue", "runID", reader.content)
    fields["delegationID"] = pr.BytesValue(delegation)
    fields["runID"] = pr.BytesValue(run)
    fields["repositoryID"] = pr.BytesValue(reader.b("repositoryID"))
    count = reader.count(4, "paths")
    fields["paths"] = pr.ListValue(tuple(pr.BytesValue(reader.b("path")) for _ in range(count)))
    base_index = reader.u("baseIndex")
    base_entry = reader.b("baseEntryID")
    if not base_entry and base_index != 0:
        raise pr.DecodeError("InvalidValue", "baseEntryID", reader.content)
    fields["baseIndex"] = pr.UIntValue(base_index, 8, reader.content)
    fields["baseEntryID"] = pr.BytesValue(base_entry)
    fields["inputs"] = object_list(reader, "inputs")
    fields["outputs"] = object_list(reader, "outputs")
    algorithm = reader.b("intent")
    if not algorithm:
        fields["intent"] = pr.BytesValue(b"")
    else:
        width = {b"sha384": 48, b"sha512": 64}.get(algorithm)
        if width is None:
            raise reader.bad("InvalidValue", "intent")
        fields["intent"] = pr.SequenceValue((pr.BytesValue(algorithm), pr.BytesValue(reader.fixed(width, "intent"))))
    fields["clientTime"] = pr.UIntValue(reader.u("clientTime"), 8, reader.content)


def uint(reader: pr.Reader, field: str) -> pr.UIntValue:
    value = reader.u(field)
    return pr.UIntValue(value, 8, reader.content)


def strictlyAscending(reader: pr.Reader, values: list[bytes], field: str) -> None:
    if any(values[index] >= values[index + 1] for index in range(len(values) - 1)):
        raise pr.DecodeError("InvalidValue", field, reader.content)


def decode_manifest_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    chunker = reader.b("chunkerID")
    try:
        chunker.decode("utf-8")
    except UnicodeDecodeError:
        raise reader.bad("InvalidValue", "chunkerID") from None
    fields["chunkerID"] = pr.BytesValue(chunker)
    for field, maximum in (("min", 0xFFFFFFFF), ("avg", 0xFFFFFFFF), ("max", 0xFFFFFFFF), ("normalization", 0xFF)):
        value = reader.u(field)
        if value > maximum:
            raise reader.bad("InvalidValue", field)
        fields[field] = pr.UIntValue(value, 8, reader.content)
    fields["totalLength"] = uint(reader, "totalLength")
    count = reader.count(8, "chunks")
    chunks: list[pr.SequenceValue] = []
    for _ in range(count):
        oid = reader.object_id("chunk.id")
        length = reader.u("chunk.length")
        chunks.append(pr.SequenceValue((*oid.items, pr.UIntValue(length, 8, reader.content))))
    fields["chunks"] = pr.ListValue(tuple(chunks))


def decode_secret_key_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    algorithm = reader.b("algorithmID")
    if algorithm not in (pr.ALG_STRICT, pr.ALG_COMPOSITE_RFC, pr.ALG_COMPOSITE_INTERIM):
        raise reader.bad("InvalidValue", "algorithmID")
    fields["algorithmID"] = pr.BytesValue(algorithm)
    key = reader.b("privateKey")
    strict = algorithm == pr.ALG_STRICT
    if len(key) != (32 if strict else 96):
        raise reader.bad("InvalidValue", "privateKey")
    if not strict:
        prefix = bytes.fromhex("303e0201010430")
        suffix = bytes.fromhex("a00706052b81040022")
        if not key.startswith(prefix, 32) or not key.endswith(suffix):
            raise reader.bad("InvalidValue", "privateKey")
        scalar = int.from_bytes(key[40:88], "big")
        order = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
        if scalar == 0 or scalar >= order:
            raise reader.bad("InvalidValue", "privateKey")
    fields["privateKey"] = pr.BytesValue(key)
    key_id = reader.b("keyID")
    if len(key_id) != 48:
        raise reader.bad("InvalidValue", "keyID")
    fields["keyID"] = pr.BytesValue(key_id)


def folded_tree_name(name: bytes) -> str:
    trimmed = name.rstrip(b" .")
    try:
        text = trimmed.decode("utf-8")
        return "".join(ch.upper() if len(ch.upper()) == 1 else ch for ch in text)
    except UnicodeDecodeError:
        return bytes(
            byte - 32 if 97 <= byte <= 122 else byte for byte in trimmed
        ).decode("latin-1")


def reserved_tree_name(name: bytes) -> bool:
    folded = folded_tree_name(name)
    if folded in (".SOR", ".GIT"):
        return True
    return (
        len(folded) > 4
        and folded[:4] in ("SOR~", "GIT~")
        and folded[4:].isdigit()
        and folded[4:].isascii()
    )


def decode_tree_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    count = reader.count(5, "entries")
    rows: list[pr.SequenceValue] = []
    names: list[bytes] = []
    for _ in range(count):
        name = reader.b("entry.name")
        if (
            not name
            or len(name) > 255
            or name in (b".", b"..")
            or b"/" in name
            or b"\x00" in name
            or reserved_tree_name(name)
        ):
            raise reader.bad("InvalidValue", "entry.name")
        kind = reader.u("entry.kind")
        if not 1 <= kind <= 6:
            raise reader.bad("InvalidValue", "entry.kind")
        target = reader.object_id("entry.target")
        names.append(name)
        rows.append(pr.SequenceValue((pr.BytesValue(name), pr.UIntValue(kind, 8, reader.content), *target.items)))
    strictlyAscending(reader, names, "entry.name")
    fields["entries"] = pr.ListValue(tuple(rows))


def decode_change_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    change_id = reader.b("changeID")
    if len(change_id) != 16:
        raise reader.bad("InvalidValue", "changeID")
    fields["changeID"] = pr.BytesValue(change_id)
    for field in ("parents", "predecessors"):
        count = reader.count(8, field)
        fields[field] = pr.ListValue(tuple(reader.object_id(field) for _ in range(count)))
    fields["tree"] = reader.object_id("tree")
    fields["description"] = pr.BytesValue(reader.b("description"))
    fields["time"] = uint(reader, "time")


def decode_view_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    fields["workingCopy"] = reader.object_id("workingCopy")
    count = reader.count(5, "branches")
    rows: list[pr.SequenceValue] = []
    names: list[bytes] = []
    for _ in range(count):
        name = reader.b("branch.name")
        revision = reader.object_id("branch.revision")
        names.append(name)
        rows.append(pr.SequenceValue((pr.BytesValue(name), *revision.items)))
    strictlyAscending(reader, names, "branch.name")
    fields["branches"] = pr.ListValue(tuple(rows))


def conflict_side(reader: pr.Reader, field: str) -> pr.SequenceValue:
    kind = reader.u(field)
    if kind == 5 or kind > 6:
        raise reader.bad("InvalidValue", field)
    if kind == 0:
        marker = reader.b(field)
        if marker:
            raise reader.bad("InvalidValue", field)
        return pr.SequenceValue((pr.UIntValue(kind, 8, reader.content), pr.BytesValue(marker)))
    first = reader.b(field)
    width = {b"sha384": 48, b"sha512": 64}.get(first)
    if width is None:
        raise reader.bad("InvalidValue", field)
    digest = reader.fixed(width, field)
    return pr.SequenceValue((pr.UIntValue(kind, 8, reader.content), pr.BytesValue(first), pr.BytesValue(digest)))


def decode_conflict_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    origin = reader.u("origin")
    if origin != 1:
        raise reader.bad("InvalidValue", "origin")
    fields["origin"] = pr.UIntValue(origin, 8, reader.content)
    for name in ("base", "current", "other"):
        fields[name] = conflict_side(reader, name)


def decode_stored_record_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    payload = reader.b("payload")
    if not payload.startswith(LEGACY_TAGS["localop/v1"]) and not payload.startswith(LEGACY_TAGS["delegation/v1"]):
        raise reader.bad("InvalidValue", "payload")
    fields["payload"] = pr.BytesValue(payload)
    algorithm = reader.b("signatureAlgorithm")
    if algorithm not in (pr.ALG_STRICT, pr.ALG_COMPOSITE_RFC, pr.ALG_COMPOSITE_INTERIM):
        raise reader.bad("InvalidValue", "signatureAlgorithm")
    fields["signatureAlgorithm"] = pr.BytesValue(algorithm)
    fields["signature"] = pr.BytesValue(reader.b("signature"))


def decode_public_key_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    typed, meta = typed_key(reader, "publicKey")
    if meta is None:
        raise reader.bad("InvalidValue", "publicKey")
    fields["publicKey"] = typed


def optional_object_id(reader: pr.Reader, field: str) -> pr.Value:
    algorithm = reader.b(field)
    if not algorithm:
        return pr.BytesValue(b"")
    width = {b"sha384": 48, b"sha512": 64}.get(algorithm)
    if width is None:
        raise reader.bad("InvalidValue", field)
    digest = reader.fixed(width, field)
    return pr.SequenceValue((pr.BytesValue(algorithm), pr.BytesValue(digest)))


def decode_wcstate_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    fields["writtenTime"] = uint(reader, "writtenTime")
    count = reader.count(17, "paths")
    rows: list[pr.SequenceValue] = []
    paths: list[bytes] = []
    for _ in range(count):
        path = reader.b("path")
        state = reader.u("state")
        if not 1 <= state <= 5:
            raise reader.bad("InvalidValue", "state")
        kind = reader.u("kind")
        if not 1 <= kind <= 6:
            raise reader.bad("InvalidValue", "kind")
        target = reader.object_id("target")
        disk = optional_object_id(reader, "diskContent")
        size = reader.u("size")
        modification = reader.u("modificationTime")
        reason = reader.b("reason")
        paths.append(path)
        rows.append(pr.SequenceValue((
            pr.BytesValue(path),
            pr.UIntValue(state, 8, reader.content),
            pr.UIntValue(kind, 8, reader.content),
            *target.items,
            disk,
            pr.UIntValue(size, 8, reader.content),
            pr.UIntValue(modification, 8, reader.content),
            pr.BytesValue(reason),
        )))
    strictlyAscending(reader, paths, "path")
    fields["paths"] = pr.ListValue(tuple(rows))


def git_id_length(reader: pr.Reader, object_format: int) -> int:
    if object_format == 1:
        return 20
    if object_format == 2:
        return 32
    raise reader.bad("InvalidValue", "objectFormat")


def decode_git_object_format(reader: pr.Reader, fields: dict[str, pr.Value]) -> int:
    object_format = reader.u("objectFormat")
    git_id_length(reader, object_format)
    fields["objectFormat"] = pr.UIntValue(object_format, 8, reader.content)
    return object_format


def decode_gitcommit_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    object_format = decode_git_object_format(reader, fields)
    width = git_id_length(reader, object_format)
    git_id = reader.b("gitID")
    if len(git_id) != width:
        raise reader.bad("InvalidValue", "gitID")
    fields["gitID"] = pr.BytesValue(git_id)
    fields["body"] = pr.BytesValue(reader.b("body"))
    fields["revision"] = reader.object_id("revision")
    origin = reader.u("origin")
    if origin not in (1, 2):
        raise reader.bad("InvalidValue", "origin")
    fields["origin"] = pr.UIntValue(origin, 8, reader.content)
    count = reader.count(6, "foreignEntries")
    rows: list[pr.SequenceValue] = []
    paths: list[bytes] = []
    for _ in range(count):
        path = reader.b("foreign.path")
        mode = reader.u("foreign.mode")
        if mode > 0xFFFFFFFF:
            raise reader.bad("InvalidValue", "foreign.mode")
        entry_id = reader.b("foreign.gitID")
        if len(entry_id) != width:
            raise reader.bad("InvalidValue", "foreign.gitID")
        paths.append(path)
        rows.append(pr.SequenceValue((pr.BytesValue(path), pr.UIntValue(mode, 8, reader.content), pr.BytesValue(entry_id))))
    fields["foreignEntries"] = pr.ListValue(tuple(rows))
    boundary_count = reader.count(4, "boundaryParents")
    boundary_parents: list[pr.BytesValue] = []
    for _ in range(boundary_count):
        parent_id = reader.b("boundaryParent.gitID")
        if len(parent_id) != width:
            raise reader.bad("InvalidValue", "boundaryParent.gitID")
        boundary_parents.append(pr.BytesValue(parent_id))
    fields["boundaryParents"] = pr.ListValue(tuple(boundary_parents))


def valid_sync_ref(name: bytes) -> bool:
    prefix = b"refs/heads/"
    if name.startswith(prefix) and len(name) > len(prefix):
        return True
    prefix = b"refs/sor/parked/"
    if not name.startswith(prefix):
        return False
    rest = name[len(prefix):]
    branch, slash, digits = rest.rpartition(b"/")
    return bool(branch) and bool(slash) and bool(digits) and all(48 <= byte <= 57 for byte in digits)


def decode_gitsync_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    object_format = decode_git_object_format(reader, fields)
    width = git_id_length(reader, object_format)
    head_kind = reader.u("headKind")
    if head_kind not in (1, 2, 3):
        raise reader.bad("InvalidValue", "headKind")
    fields["headKind"] = pr.UIntValue(head_kind, 8, reader.content)
    head = reader.b("headValue")
    if head_kind == 2 and len(head) != width:
        raise reader.bad("InvalidValue", "headValue")
    fields["headValue"] = pr.BytesValue(head)
    count = reader.count(5, "refs")
    refs: list[pr.SequenceValue] = []
    names: list[bytes] = []
    for _ in range(count):
        name = reader.b("ref.name")
        git_id = reader.b("ref.gitID")
        if len(git_id) != width:
            raise reader.bad("InvalidValue", "ref.gitID")
        names.append(name)
        refs.append(pr.SequenceValue((pr.BytesValue(name), pr.BytesValue(git_id))))
    fields["refs"] = pr.ListValue(tuple(refs))
    for field in ("commits", "revisions"):
        count = reader.count(8, field)
        fields[field] = pr.ListValue(tuple(reader.object_id(field) for _ in range(count)))


def decode_gitlink_body(reader: pr.Reader, fields: dict[str, pr.Value]) -> None:
    object_format = decode_git_object_format(reader, fields)
    git_id = reader.b("gitID")
    if len(git_id) != git_id_length(reader, object_format):
        raise reader.bad("InvalidValue", "gitID")
    fields["gitID"] = pr.BytesValue(git_id)


def decode_legacy_v1(record_type: str, data: bytes | memoryview, profile: str = "either") -> pr.DecodedRecord:
    ceiling = 65_536 if record_type == "artifactsigfile/v1" else LEGACY_MAX_SINGLE_RECORD
    if len(data) > ceiling:
        raise pr.DecodeError("Malformed", "input", 0)
    reader = pr.Reader(data)
    reader.tag(LEGACY_TAGS[record_type])
    fields: dict[str, pr.Value] = {}
    signed_types = {
        "action/v1",
        "delegation/v1",
        "identity/v1",
        "approval/v1",
        "localop/v1",
        "checkpoint/v1",
        "artifactsig/v1",
    }
    header = (b"", b"", ())
    if record_type in signed_types:
        header = read_sh(reader, profile, fields)

    if record_type == "action/v1":
        action_body(reader, fields)
    elif record_type == "delegation/v1":
        fields["delegator"] = pr.BytesValue(reader.fixed(48, "delegator"))
        typed, meta = typed_key(reader, "agentKey")
        fields["agentKey"] = typed
        header_profile = "strict" if header[0] == pr.PROFILE_STRICT_ID else "default"
        if meta is None or meta[3] != header_profile:
            raise pr.DecodeError("InvalidValue", "agentKey", reader.content)
        fields["workloadID"] = pr.BytesValue(reader.b("workloadID"))
        fields["runID"] = pr.BytesValue(reader.b("runID"))
        count = reader.count(12, "scopes")
        fields["scopes"] = pr.ListValue(tuple(legacy_scope(reader) for _ in range(count)))
        fields["notBeforeMs"] = uint(reader, "notBeforeMs")
        fields["expiryMs"] = uint(reader, "expiryMs")
    elif record_type == "identity/v1":
        kind = reader.u("kind")
        if not 1 <= kind <= 5:
            raise reader.bad("InvalidValue", "kind")
        kind_offset = reader.content
        fields["kind"] = pr.UIntValue(kind, 8, kind_offset)
        fields["account"] = pr.BytesValue(reader.b("account"))
        fields["subjectKeyID"] = pr.BytesValue(reader.fixed(48, "subjectKeyID"))
        typed, meta = typed_key(reader, "subjectPublicKey", optional=True)
        fields["subjectPublicKey"] = typed
        retired = reader.b("retiredKeyID")
        if retired and len(retired) != 48:
            raise reader.bad_start("Malformed", "retiredKeyID")
        fields["retiredKeyID"] = pr.BytesValue(retired)
        flag = reader.u("compromiseFlag")
        if flag not in (0, 1):
            raise reader.bad("InvalidValue", "compromiseFlag")
        fields["compromiseFlag"] = pr.UIntValue(flag, 8, reader.content)
        compromise_time = reader.u("compromiseTime")
        if flag == 0 and compromise_time != 0:
            raise reader.bad("InvalidValue", "compromiseTime")
        fields["compromiseTime"] = pr.UIntValue(compromise_time, 8, reader.content)
        fields["clientTime"] = uint(reader, "clientTime")
        valid_shape = (
            (kind in (1, 2) and meta is not None and not retired and flag == 0 and compromise_time == 0)
            or (kind == 3 and meta is not None and bool(retired) and flag == 0 and compromise_time == 0)
            or (kind == 4 and meta is None and not retired and flag == 0 and compromise_time == 0)
            or (kind == 5 and meta is None and not retired)
        )
        if not valid_shape:
            raise pr.DecodeError("InvalidValue", "kind", kind_offset)
        if meta is not None and meta[1] != fields["subjectKeyID"].data:  # type: ignore[union-attr]
            raise pr.DecodeError("InvalidValue", "subjectPublicKey", reader.content)
    elif record_type == "approval/v1":
        fields["approvedEntryID"] = pr.BytesValue(reader.b("approvedEntryID"))
        role = reader.u("role")
        if role not in (1, 2):
            raise reader.bad("InvalidValue", "role")
        fields["role"] = pr.UIntValue(role, 8, reader.content)
        fields["clientTime"] = uint(reader, "clientTime")
    elif record_type == "localop/v1":
        fields["operationType"] = uint(reader, "operationType")
        fields["repositoryID"] = pr.BytesValue(reader.b("repositoryID"))
        fields["signerKeyID"] = pr.BytesValue(reader.fixed(48, "signerKeyID"))
        delegation = reader.b("delegationID")
        run = reader.b("runID")
        if bool(delegation) != bool(run):
            raise pr.DecodeError("InvalidValue", "runID", reader.content)
        fields["delegationID"] = pr.BytesValue(delegation)
        fields["runID"] = pr.BytesValue(run)
        fields["previousOperationHash"] = pr.BytesValue(reader.b("previousOperationHash"))
        fields["inputs"] = object_list(reader, "inputs")
        fields["outputs"] = object_list(reader, "outputs")
        fields["clientTime"] = uint(reader, "clientTime")
    elif record_type == "envelope/v1":
        fields["index"] = uint(reader, "index")
        fields["prevEntryHash"] = pr.BytesValue(reader.b("prevEntryHash"))
        fields["entryID"] = pr.BytesValue(reader.b("entryID"))
        fields["signatureHash"] = pr.BytesValue(reader.b("signatureHash"))
        fields["serverTime"] = uint(reader, "serverTime")
        fields["identityPosition"] = uint(reader, "identityPosition")
        merge = reader.b("mergeRecord")
        if merge:
            raise reader.bad("InvalidValue", "mergeRecord")
        fields["mergeRecord"] = pr.BytesValue(merge)
    elif record_type == "storedentry/v1":
        fields["envelope"] = pr.BytesValue(reader.b("envelope"))
        fields["payload"] = pr.BytesValue(reader.b("payload"))
        algorithm = reader.b("signatureAlgorithm")
        if algorithm not in (pr.ALG_STRICT, pr.ALG_COMPOSITE_RFC, pr.ALG_COMPOSITE_INTERIM):
            raise reader.bad("InvalidValue", "signatureAlgorithm")
        fields["signatureAlgorithm"] = pr.BytesValue(algorithm)
        fields["signature"] = pr.BytesValue(reader.b("signature"))
    elif record_type == "checkpoint/v1":
        fields["logID"] = pr.BytesValue(reader.b("logID"))
        fields["treeSize"] = uint(reader, "treeSize")
        fields["rootHash"] = pr.BytesValue(reader.b("rootHash"))
        fields["time"] = uint(reader, "time")
        fields["logKeyID"] = pr.BytesValue(reader.fixed(48, "logKeyID"))
    elif record_type == "logkeycert/v1":
        fields["logKeyID"] = pr.BytesValue(reader.fixed(48, "logKeyID"))
        typed, meta = typed_key(reader, "logPublicKey")
        fields["logPublicKey"] = typed
        cert_profile = reader.b("profileID")
        if cert_profile not in (pr.PROFILE_DEFAULT_ID, pr.PROFILE_STRICT_ID):
            raise reader.bad("InvalidValue", "profileID")
        fields["profileID"] = pr.BytesValue(cert_profile)
        fields["notBeforeMs"] = uint(reader, "notBeforeMs")
        fields["notAfterMs"] = uint(reader, "notAfterMs")
        fields["rootKeyID"] = pr.BytesValue(reader.fixed(48, "rootKeyID"))
        expected = "strict" if cert_profile == pr.PROFILE_STRICT_ID else "default"
        if meta is None or meta[3] != expected or meta[1] != fields["logKeyID"].data:  # type: ignore[union-attr]
            raise pr.DecodeError("InvalidValue", "logPublicKey", reader.content)
    elif record_type == "rootdigest/v1":
        payload = reader.b("payload")
        if not payload.startswith(LEGACY_TAGS["logkeycert/v1"]):
            raise pr.DecodeError("ScopeMismatch", "payload", reader.content)
        fields["payload"] = pr.BytesValue(payload)
    elif record_type == "artifactsig/v1":
        typed, meta = typed_key(reader, "signerPublicKey")
        fields["signerPublicKey"] = typed
        fields["artifactDigest"] = reader.object_id("artifactDigest")
        fields["artifactLength"] = uint(reader, "artifactLength")
        for name in ("artifactName", "sourceRepository", "sourceRevision", "releaseTag", "ciRun"):
            claim = reader.b(name)
            if len(claim) > 4096:
                raise reader.bad_start("Malformed", name)
            fields[name] = pr.BytesValue(claim)
        fields["signingTime"] = uint(reader, "signingTime")
        if meta is None or meta[0] != header[1] or meta[2] != header[2]:
            raise pr.DecodeError("InvalidValue", "signerPublicKey", reader.content)
    elif record_type == "artifactsigfile/v1":
        statement_bytes = reader.b("statement")
        statement = decode_legacy_v1("artifactsig/v1", statement_bytes, profile)
        fields["statement"] = pr.NestedRecordBytesValue(statement)
        algorithm = reader.b("signatureAlgorithm")
        _, statement_algorithm, _ = header_parts(statement.fields["SH"])
        if algorithm != statement_algorithm:
            raise pr.DecodeError("InvalidValue", "signatureAlgorithm", reader.content)
        fields["signatureAlgorithm"] = pr.BytesValue(algorithm)
        fields["signature"] = pr.BytesValue(reader.b("signature"))
    elif record_type in ("blob/v1", "chunk/v1"):
        fields["content"] = pr.BytesValue(reader.b("content"))
    elif record_type == "manifest/v1":
        decode_manifest_body(reader, fields)
    elif record_type == "secretkey/v1":
        decode_secret_key_body(reader, fields)
    elif record_type == "tree/v1":
        decode_tree_body(reader, fields)
    elif record_type == "change/v1":
        decode_change_body(reader, fields)
    elif record_type == "view/v1":
        decode_view_body(reader, fields)
    elif record_type == "conflict/v1":
        decode_conflict_body(reader, fields)
    elif record_type == "storedrecord/v1":
        decode_stored_record_body(reader, fields)
    elif record_type == "publickey/v1":
        decode_public_key_body(reader, fields)
    elif record_type == "wcstate/v1":
        decode_wcstate_body(reader, fields)
    elif record_type == "gitcommit/v1":
        decode_gitcommit_body(reader, fields)
    elif record_type == "gitsync/v1":
        decode_gitsync_body(reader, fields)
    elif record_type == "gitlink/v1":
        decode_gitlink_body(reader, fields)
    reader.finish()
    if record_type == "gitcommit/v1":
        entries = fields["foreignEntries"]
        if isinstance(entries, pr.ListValue):
            paths = [
                row.items[0].data
                for row in entries.items
                if isinstance(row, pr.SequenceValue) and row.items and isinstance(row.items[0], pr.BytesValue)
            ]
            if len(paths) == len(entries.items) and any(
                paths[index] >= paths[index + 1] for index in range(len(paths) - 1)
            ):
                raise pr.DecodeError("InvalidValue", "foreign.path", reader.content)
        boundary = fields["boundaryParents"]
        if isinstance(boundary, pr.ListValue):
            parent_ids = [
                item.data
                for item in boundary.items
                if isinstance(item, pr.BytesValue)
            ]
            if len(parent_ids) == len(boundary.items) and any(
                parent_ids[index] >= parent_ids[index + 1] for index in range(len(parent_ids) - 1)
            ):
                raise pr.DecodeError("InvalidValue", "boundaryParent.gitID", reader.content)
    elif record_type == "gitsync/v1":
        refs = fields["refs"]
        if isinstance(refs, pr.ListValue):
            names = [
                row.items[0].data
                for row in refs.items
                if isinstance(row, pr.SequenceValue) and row.items and isinstance(row.items[0], pr.BytesValue)
            ]
            if len(names) == len(refs.items):
                if any(names[index] >= names[index + 1] for index in range(len(names) - 1)):
                    raise pr.DecodeError("InvalidValue", "ref.name", reader.content)
                if any(not valid_sync_ref(name) for name in names):
                    raise pr.DecodeError("InvalidValue", "ref.name", reader.content)
    return pr.DecodedRecord(record_type=record_type, fields=fields, length=len(data))
