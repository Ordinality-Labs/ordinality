#!/usr/bin/env python3
"""Generate docs/m4/approved-wire-table.md and .json from wire_table_data.py.

Usage: python docs/m4/gen_wire_table.py [--check]
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
try:
    from docs.m4 import wire_table_data as d
except ModuleNotFoundError:
    import wire_table_data as d

TAG_RE = re.compile(r"tag `(pqvcs/[^`]+?)\\0` \((\d+) bytes\)")


def esc(s):
    return str(s).replace("|", "\\|")


def all_formats():
    return d.FORMATS + d.SUPPORT


def check_tags():
    for f in all_formats():
        m = TAG_RE.search(f["domsep"])
        if not m:
            raise SystemExit(f"{f['id']}: domsep has no `tag ... (N bytes)`")
        real = len(m.group(1)) + 1
        if real != int(m.group(2)):
            raise SystemExit(f"{f['id']}: stated tag length {m.group(2)} != {real}")
        if f["layout"][0][1] != m.group(1) + "\\0":
            raise SystemExit(f"{f['id']}: first layout row is not the tag")


def table(rows, head):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    for r in rows:
        out.append("| " + " | ".join(esc(c) for c in r) + " |")
    return "\n".join(out)


def md():
    o = []
    w = o.append
    w("# M4 approved wire table (EXT-APPROVED-WIRE-TABLE)\n")
    w("**Status:** approved by delegation for M4 core codec work. Dan Whitaker gave blanket authority on 2026-12-14 to decide anything needed to move M4; choices are in section 6 and logged as D-13. This file is generated: edit `docs/m4/wire_table_data.py`, run `python docs/m4/gen_wire_table.py`, and CI-check with `--check`. The machine-readable twin is `docs/m4/approved-wire-table.json`.\n")
    w(f"**Source spec:** `.kiro/specs/m4-server-core/` at labs/master `{d.SPEC_REV}`. Citations: `D:` design.md heading, `R:` requirement number, `FD15:` file in `docs/research/pre-m4/fd15-vectors/`.\n")
    w("**Closing evidence for the gate:** the SHA-256 of this file as merged, recorded in `docs/decisions-log.md`. Any later edit invalidates it (R: 17.3). This table selects bytes only. It is not signed-vector evidence, not DF-10 closure, and not an implementation authorization.\n")
    w("## 1. Scope\n")
    w("Every format named by tasks 1.10-1.41 has one row in section 4, in task order. Section 5 adds the three supporting records those rows embed. Tasks 1.42-1.47 (reserved names) are listed in section 5 as refused. Format status is `core` (enabled in M4), `companion-gated` (codec encodes and decodes; admission refuses until the signed capability manifest enables it) or reserved.\n")
    w("## 2. Primitives\n")
    w(table(d.PRIMITIVES, ["Name", "Definition", "Source"]) + "\n")
    w("## 3. Rules every format inherits\n")
    w(table(d.GLOBAL_RULES, ["Rule", "Statement", "Source"]) + "\n")
    w("### 3.1 Refusal errors and positions\n")
    w("Position is a zero-based byte offset from the start of the record being decoded.\n")
    w(table(d.ERRORS, ["Error label", "When", "Position", "DomainError (design.md Public contract)"]) + "\n")
    w(d.POSITION_RULE + "\n")
    w("### 3.2 Bounds the spec leaves open\n")
    w(table(d.BOUNDS, ["Id", "Applies to", "Bound", "Source"]) + "\n")
    w("## 4. Formats (tasks 1.10-1.41)\n")
    for f in d.FORMATS:
        w(format_section(f, f"{f['task']} `{f['id']}`"))
    w("## 5. Supporting and reserved formats\n")
    for f in d.SUPPORT:
        w(format_section(f, f"`{f['id']}`"))
    w("### Reserved, refused, never executable (tasks 1.42-1.47)\n")
    w(table(d.RESERVED, ["Task", "Names"]) + "\n")
    w("Each reserved name is refused with `UnknownRecord` at offset 0 (G6). Also refused: three unallocated names (`review-comments`, `artifact-provenance-ref`, `namespace-event`), a locator resolver in M4 (D-02), and `capsule/v1` kinds other than 2.\n")
    w(d.OPERATIONAL_CONTEXTS + "\n")
    w("## 6. Decisions\n")
    w("Each choice the spec left open, chosen by Dan's tie-breakers (free first; most convenient for users; commercial success; most compliance; least legal risk).\n")
    w(table(d.DECISIONS, ["Id", "Question", "Choice", "Why", "How to reverse"]) + "\n")
    w("## 7. Not settled here\n")
    w("- Signed positive vectors and independent hashes for every row remain DF-10/EV-FD15-CORPUS work. This table only fixes the grammar they test.\n")
    w("- `fd15_complete.py` envelope_v2() must be regenerated to the DW-05 layout before it is used as a golden for task 1.11.\n")
    w("- The three FD-15 ambiguities 4-7 and 11 (concrete key bytes, roots and proof nodes) need fixture inputs, not grammar; they stay with the vector task (1.49, 1.100).\n")
    for x in d.SECTION7_EXTRA:
        w("- " + x + "\n")
    return "\n".join(o)


def format_section(f, title):
    o = [f"### {title}\n"]
    o.append(f"- **Status:** {f['activation']}")
    if "carrier" in f:
        o.append(f"- **Carrier:** {f['carrier']}")
    if "signer" in f:
        o.append(f"- **Signed by:** {f['signer']}")
    o.append(f"- **Domain separation:** {f['domsep']}")
    o.append("")
    o.append(table(f["layout"], ["Field", "Encoding", "Rule"]))
    o.append("")
    for name, rows in f.get("sublayouts", []):
        o.append(f"**{name}**\n")
        o.append(table(rows, ["Field", "Encoding", "Rule"]))
        o.append("")
    for key, label in (("package", "Package"), ("term", "Term"), ("rules", "Rule bodies"), ("outer", "Capsule item"), ("e5", "E5 summary blobs")):
        if key in f:
            o.append(f"- **{label}:** {f[key]}")
    if "discr" in f:
        o.append(f"- **Discriminants:** {f['discr']}")
    if "canon" in f:
        o.append(f"- **Canonical rules:** {f['canon']}")
    o.append(f"- **Refusals:** {f['refusals']}")
    o.append(f"- **Source:** {f['src']}")
    o.append("")
    return "\n".join(o)


def js():
    def lay(rows):
        return [{"field": a, "encoding": b, "rule": c} for a, b, c in rows]

    def one(f):
        r = {k: v for k, v in f.items() if k not in ("layout", "sublayouts")}
        r["layout"] = lay(f["layout"])
        if "sublayouts" in f:
            r["sublayouts"] = [{"name": n, "fields": lay(rows)} for n, rows in f["sublayouts"]]
        m = TAG_RE.search(f["domsep"])
        r["tag"] = m.group(1) + "\\0"
        r["tag_bytes"] = len(m.group(1)) + 1
        return r

    return json.dumps({
        "schema": "m4-approved-wire-table/v1",
        "gate": "EXT-APPROVED-WIRE-TABLE",
        "spec_revision": d.SPEC_REV,
        "primitives": [{"name": a, "definition": b, "source": c} for a, b, c in d.PRIMITIVES],
        "global_rules": [{"id": a, "rule": b, "source": c} for a, b, c in d.GLOBAL_RULES],
        "errors": [{"name": a, "when": b, "position": c, "domain_error": e} for a, b, c, e in d.ERRORS], "position_rule": d.POSITION_RULE,
        "bounds": [{"id": a, "applies_to": b, "bound": c, "source": s} for a, b, c, s in d.BOUNDS],
        "formats": [one(f) for f in d.FORMATS],
        "supporting": [one(f) for f in d.SUPPORT],
        "reserved_refused": [{"task": a, "names": b} for a, b in d.RESERVED],
        "decisions": [{"id": a, "question": b, "choice": c, "why": e, "reverse": g} for a, b, c, e, g in d.DECISIONS],
    }, indent=2, ensure_ascii=True) + "\n"


def main():
    check_tags()
    outs = {"approved-wire-table.md": md().rstrip() + "\n", "approved-wire-table.json": js()}
    bad = False
    for name, text in outs.items():
        path = os.path.join(HERE, name)
        if "--check" in sys.argv:
            cur = open(path, encoding="utf-8", newline="").read() if os.path.exists(path) else ""
            if cur != text:
                print(f"STALE: {name}")
                bad = True
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
