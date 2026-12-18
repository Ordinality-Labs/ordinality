#!/usr/bin/env python3
"""Second small reader used only to cross-check corpus offsets and digests.

It intentionally does not import ``m7_wire``; duplication is the point.  This
is not production code, but it gives the Wave-0 corpus an independent byte
oracle for the highest-risk transition and descriptor offsets.
"""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

MANIFEST = Path(__file__).resolve().parent / "wire-vectors" / "manifest.json"


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


class R:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> tuple[bytes, int]:
        at = self.pos
        self.pos += n
        return self.data[at:self.pos], at

    def u32(self) -> tuple[int, int]:
        raw, at = self.take(4)
        return int.from_bytes(raw, "big"), at

    def u64(self) -> tuple[int, int]:
        raw, at = self.take(8)
        return int.from_bytes(raw, "big"), at

    def b(self) -> tuple[bytes, int]:
        n, _ = self.u32()
        at = self.pos
        return self.take(n)[0], at


def parse_transition(data: bytes):
    r = R(data)
    tag = b"pqvcs/rostertransition/v1\x00"
    assert r.take(len(tag))[0] == tag
    # SH
    r.b(); r.b()
    count, _ = r.u32()
    for _ in range(count):
        r.b()
    # CTX: D,D,B,D,U
    r.b(); r.b(); r.b(); r.b(); r.u64()
    r.b()  # team D
    r.b()  # target B
    r.b()  # publicationLog D
    r.b()  # origin B
    prior, prior_at = r.b()
    from_epoch, from_at = r.u64()
    from_roster, from_roster_at = r.b()
    previous, previous_at = r.b()
    to_epoch, to_at = r.u64()
    to_roster, to_roster_at = r.b()
    r.b()  # next roster bytes
    last_size, last_size_at = r.u64()
    alg, alg_at = r.b()
    root, root_at = r.b()
    receipt, receipt_at = r.b()
    return {
        "end": r.pos,
        "priorPolicyDigest": (prior, prior_at),
        "fromEpoch": (from_epoch, from_at),
        "fromRosterDigest": (from_roster, from_roster_at),
        "previousTransition": (previous, previous_at),
        "toEpoch": (to_epoch, to_at),
        "toRosterDigest": (to_roster, to_roster_at),
        "lastOldSize": (last_size, last_size_at),
        "lastOldRoot": (root, root_at, alg, alg_at),
        "lastOldReceipt": (receipt, receipt_at),
    }


def parse_descriptor(data: bytes):
    r = R(data)
    tag = b"pqvcs/witnessevidence/v1\x00"
    assert r.take(len(tag))[0] == tag
    epoch, epoch_at = r.u64()
    named = []
    for _ in range(5):
        named.append(r.b())
    count, count_at = r.u32()
    entries = []
    for _ in range(count):
        kind, kind_at = r.u64()
        index, index_at = r.u64()
        content, content_at = r.b()
        inline, inline_at = r.b()
        entries.append({"kind": kind, "index": index, "content": content, "inline": inline, "offset": kind_at, "inlineOffset": inline_at})
    return {"epoch": epoch, "count": count, "entries": entries, "end": r.pos, "countOffset": count_at}


class IndependentReaderCrosscheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text())
        cls.objects = cls.manifest["objects"]

    def data(self, object_id: str) -> bytes:
        return bytes.fromhex(self.objects[object_id]["bytesHex"])

    def test_transition_offsets_and_digest_crosscheck(self):
        data = self.data("strict/transition-payload/epoch1")
        parsed = parse_transition(data)
        self.assertEqual(len(data), parsed["end"])
        self.assertEqual((0, 1), (parsed["fromEpoch"][0], parsed["toEpoch"][0]))
        self.assertEqual(48, len(parsed["fromRosterDigest"][0]))
        self.assertEqual(48, len(parsed["toRosterDigest"][0]))
        self.assertEqual(bytes(48), parsed["previousTransition"][0])
        self.assertEqual(b"sha384", parsed["lastOldRoot"][2])
        self.assertEqual(48, len(parsed["lastOldRoot"][0]))
        self.assertEqual(sha384(data).hex(), self.objects["strict/transition-payload/epoch1"]["transitionID"])
        # The negative epoch-gap vector flips the final byte of toEpoch at
        # exactly this independently parsed offset.
        negative = self.data("negative-object/transition/epoch-gap")
        at = parsed["toEpoch"][1] + 7
        self.assertNotEqual(data[at], negative[at])
        self.assertEqual(data[:at], negative[:at])

    def test_descriptor_offsets_contiguity_and_content_crosscheck(self):
        data = self.data("strict/witness-evidence/epoch2")
        parsed = parse_descriptor(data)
        self.assertEqual(len(data), parsed["end"])
        self.assertEqual(2, parsed["epoch"])
        by_kind = {}
        for entry in parsed["entries"]:
            by_kind.setdefault(entry["kind"], []).append(entry)
            if entry["inline"]:
                self.assertEqual(sha384(entry["inline"]), entry["content"])
        for entries in by_kind.values():
            self.assertEqual(list(range(len(entries))), [x["index"] for x in entries])
        self.assertEqual(3, len(by_kind[2]))  # all policy releases 0, 1 and 2
        self.assertEqual(2, len(by_kind[3]))  # transitions 0->1 and 1->2
        self.assertEqual(2, len(by_kind[9]))  # exact receipt chain links
        unknown = self.data("negative-object/descriptor/unknown-kind")
        first_offset = parsed["entries"][0]["offset"] + 7
        self.assertNotEqual(data[first_offset], unknown[first_offset])


if __name__ == "__main__":
    unittest.main()
