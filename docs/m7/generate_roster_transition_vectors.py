#!/usr/bin/env python3
"""Generate the frozen M7 roster-transition vector corpus.

The generator is deterministic stdlib-only Python. It writes one binary package
per case plus a JSON manifest carrying the independent typed evidence facts and
expected accept/refusal oracle. It never reads or modifies the approved M4
vector corpus.
"""

from __future__ import annotations

import argparse
import copy
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from docs.m7 import roster_transition_reader as r

OUT = Path(__file__).with_name("roster-transition-vectors")

DOMAIN = bytes([1]) * 16
JOURNAL = bytes([2]) * 16
REPO = bytes([3]) * 16
TEAM = bytes([9]) * 16
LOG = bytes([7]) * 16
TARGET = b"target-alpha"
ORIGIN = b"log.example/roster"
PUBLISHER = b"pub+zzzz"
SIGNER_STRICT = bytes([77]) * 48
SIGNER_DEFAULT_PQ = bytes([78]) * 48
SIGNER_DEFAULT_TRAD = bytes([79]) * 48
POLICY_ID = bytes([31]) * 48
STRICT_ALG = b"ML-DSA-87"
DEFAULT_ALG = b"id-MLDSA87-ECDSA-P384-SHA512"


def strict_pk(fill: int) -> bytes:
    return r.enc_b(STRICT_ALG) + r.enc_b(bytes([fill]) * 2592)


def composite_pk(pq: int, trad: int) -> bytes:
    return r.enc_b(DEFAULT_ALG) + r.enc_b(bytes([pq]) * 2592 + bytes([trad]) * 97)


def operator(op_id: int, notes: list[bytes], strict_fill: int, monitor: bytes) -> dict[str, Any]:
    return {
        "id": bytes([op_id]) * 16,
        "noteKeys": notes,
        "strict": strict_pk(strict_fill),
        "monitor": monitor,
    }


def roster(epoch: int, op4_strict_fill: int, *, strict_monitors: bool = True) -> dict[str, Any]:
    monitor1 = strict_pk(11) if strict_monitors else composite_pk(11, 11)
    monitor2 = strict_pk(12) if strict_monitors else composite_pk(12, 12)
    monitor4 = strict_pk(14) if strict_monitors else composite_pk(14, 14)
    return {
        "log": LOG,
        "origin": ORIGIN,
        "epoch": epoch,
        "f": 1,
        "q": 3,
        "operators": [
            operator(1, [b"n1+aaaa"], 1, monitor1),
            operator(2, [b"n2+bbbb"], 2, monitor2),
            operator(3, [b"n3+cccc", b"n3+dddd"], 3, strict_pk(13)),
            operator(4, [b"n4+eeee"], op4_strict_fill, monitor4),
        ],
    }


def roster_bytes(epoch: int, op4_strict_fill: int) -> bytes:
    return r.encode_roster(roster(epoch, op4_strict_fill))


def policy(fill: int, epoch: int) -> dict[str, Any]:
    return {"policyId": POLICY_ID, "digest": bytes([fill]) * 48, "epoch": epoch}


def scope() -> dict[str, Any]:
    return {
        "authorityDomain": DOMAIN,
        "journal": JOURNAL,
        "repository": REPO,
        "team": TEAM,
        "target": TARGET,
        "publicationLog": LOG,
        "origin": ORIGIN,
    }


def base_pins() -> dict[str, Any]:
    return {
        "profiles": ["strict", "default"],
        **scope(),
        "policy": policy(40, 7),
        "policySignerKeyIds": [SIGNER_STRICT],
        "witnessPublisherNoteKey": PUBLISHER,
    }


def header(profile: str) -> dict[str, Any]:
    if profile == "strict":
        return {"profile": "strict", "algorithm": STRICT_ALG, "keyIds": [SIGNER_STRICT], "profileOffset": 0}
    return {
        "profile": "default",
        "algorithm": DEFAULT_ALG,
        "keyIds": [SIGNER_DEFAULT_PQ, SIGNER_DEFAULT_TRAD],
        "profileOffset": 0,
    }


def root(fill: int) -> dict[str, Any]:
    return {"alg": "sha384", "digest": bytes([fill]) * 48}


def transition_for(
    state: dict[str, Any],
    next_roster: bytes,
    successor_policy_epoch: int,
    profile: str = "strict",
) -> dict[str, Any]:
    epoch = int(state["epoch"])
    return {
        "header": header(profile),
        "ctx": {
            "domain": DOMAIN,
            "journal": JOURNAL,
            "repo": REPO,
            "targetLog": LOG,
            "policyEpoch": successor_policy_epoch,
        },
        "team": TEAM,
        "target": TARGET,
        "publicationLog": LOG,
        "origin": ORIGIN,
        "priorPolicyDigest": state["policy"]["digest"],
        "fromEpoch": epoch,
        "fromRoster": state["rosterDigest"],
        "previousTransition": state["transitionId"],
        "toEpoch": epoch + 1,
        "toRoster": r.sha384(next_roster),
        "nextRosterBytes": next_roster,
        "lastOldSize": epoch + 11,
        "lastOldRoot": root(90 + epoch),
        "lastOldReceipt": bytes([80 + epoch]) * 48,
    }


def package_for(tr: dict[str, Any]) -> bytes:
    payload = r.encode_transition(tr)
    return (
        r.enc_b(payload)
        + r.enc_b(tr["header"]["algorithm"])
        + r.enc_b(b"valid signature")
        + r.enc_b(b"authority")
        + r.enc_b(b"policy")
    )


def fact_set(
    tr: dict[str, Any],
    prior_policy: dict[str, Any],
    successor_policy: dict[str, Any],
) -> dict[str, Any]:
    payload = r.encode_transition(tr)
    transition_id = r.sha384(payload)
    cut = {
        "lastOldSize": tr["lastOldSize"],
        "lastOldRoot": tr["lastOldRoot"],
        "lastOldReceipt": tr["lastOldReceipt"],
    }
    return {
        "signatureValid": True,
        "authority": {
            "scope": scope(),
            "policy": prior_policy,
            "fromEpoch": tr["fromEpoch"],
            "fromRoster": tr["fromRoster"],
            "previousTransition": tr["previousTransition"],
            "cut": copy.deepcopy(cut),
            "signerKeyIds": tr["header"]["keyIds"],
        },
        "policyCommit": {
            "scope": scope(),
            "priorPolicy": prior_policy,
            "successorPolicy": successor_policy,
            "transitionId": transition_id,
            "toRoster": tr["toRoster"],
            "cut": copy.deepcopy(cut),
        },
    }


def hexify(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): hexify(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [hexify(item) for item in value]
    if isinstance(value, set):
        return sorted(item.hex() if isinstance(item, bytes) else item for item in value)
    return value


def unhex_policy(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "policyId": r.h(value["policyId"]),
        "digest": r.h(value["digest"]),
        "epoch": int(value["epoch"]),
    }


def validate_with_facts(package: bytes, state: dict[str, Any], pins: dict[str, Any], facts: dict[str, Any]):
    return r.verify_transition(package, state, pins, facts)


def make_case(
    case_id: str,
    base: str,
    package: bytes,
    state: dict[str, Any],
    case_pins: dict[str, Any],
    facts: dict[str, Any],
    state_override: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes, dict[str, Any] | None]:
    validation_state = copy.deepcopy(state)
    if state_override:
        validation_state.update(copy.deepcopy(state_override))
    try:
        new_state = validate_with_facts(package, validation_state, case_pins, copy.deepcopy(facts))
    except r.VectorError as exc:
        expect = {"status": "reject", "kind": exc.kind, "field": exc.field, "offset": exc.offset}
        new_state = None
    else:
        expect = {
            "status": "accept",
            "transitionId": new_state["transitionId"],
            "toRoster": new_state["rosterDigest"],
            "rosterSha384": r.sha384(new_state["rosterBytes"]),
        }
    case = {
        "id": case_id,
        "base": base,
        "file": f"{case_id}.bin",
        "policy": case_pins["policy"],
        "policySignerKeyIds": case_pins["policySignerKeyIds"],
        "profiles": case_pins["profiles"],
        "facts": facts,
        "stateOverride": state_override or {},
        "expect": expect,
    }
    return case, package, new_state


def build_document() -> tuple[dict[str, Any], dict[str, bytes]]:
    pins = base_pins()
    initial = policy(40, 7)
    genesis_roster = roster_bytes(0, 4)
    state0 = r.genesis_state(genesis_roster, pins)

    cases: list[dict[str, Any]] = []
    files: dict[str, bytes] = {}
    states: dict[str, dict[str, Any]] = {"genesis": state0}

    def add(case_id: str, base: str, tr: dict[str, Any], prior_policy: dict[str, Any], successor_policy: dict[str, Any], case_pins: dict[str, Any], facts: dict[str, Any] | None = None, package: bytes | None = None, state_override: dict[str, Any] | None = None):
        fact_data = facts if facts is not None else fact_set(tr, prior_policy, successor_policy)
        package_data = package if package is not None else package_for(tr)
        case, package_data, new_state = make_case(case_id, base, package_data, states[base], case_pins, fact_data, state_override)
        cases.append(case)
        files[case["file"]] = package_data
        if case["expect"]["status"] == "accept":
            states[case_id] = new_state
        return case

    # Positive strict-profile chain 0 -> 1 -> 2.
    pins0 = copy.deepcopy(pins)
    next1 = roster_bytes(1, 104)
    tr1 = transition_for(state0, next1, 8)
    add("accept-epoch-1", "genesis", tr1, initial, policy(41, 8), pins0)

    pins1 = copy.deepcopy(pins)
    pins1["policy"] = policy(41, 8)
    next2 = roster_bytes(2, 104)
    tr2 = transition_for(states["accept-epoch-1"], next2, 9)
    add("accept-epoch-2", "accept-epoch-1", tr2, policy(41, 8), policy(42, 9), pins1)

    # The same epoch-1 transition shape is also valid under the composite default profile.
    default_pins = copy.deepcopy(pins)
    default_pins["policySignerKeyIds"] = [SIGNER_DEFAULT_PQ, SIGNER_DEFAULT_TRAD]
    tr_default = transition_for(state0, next1, 8, "default")
    add("accept-epoch-1-default-profile", "genesis", tr_default, initial, policy(41, 8), default_pins)

    # Epoch-chain negatives against the strict epoch-1 vector.
    mutated = copy.deepcopy(tr1)
    mutated["fromEpoch"] = 4
    mutated["toEpoch"] = 5
    add("reject-gap", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    mutated = copy.deepcopy(tr1)
    mutated["fromEpoch"] = 2**64 - 1
    mutated["toEpoch"] = 0
    add("reject-overflow", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    mutated = copy.deepcopy(tr1)
    mutated["previousTransition"] = bytes([9]) * 48
    add("reject-fork", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    mutated = copy.deepcopy(tr1)
    mutated["toRoster"] = bytes([6]) * 48
    add("reject-digest", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    mutated = copy.deepcopy(tr1)
    mutated["origin"] = b"other-origin"
    add("reject-origin-scope", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    mutated = copy.deepcopy(tr1)
    mutated["lastOldSize"] = 0
    add("reject-zero-cut", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    # Roster-shape negatives in the successor to epoch 2.
    changed_ops = roster(2, 104)
    changed_ops["operators"][3]["id"] = bytes([5]) * 16
    changed_bytes = r.encode_roster(changed_ops)
    mutated = transition_for(states["accept-epoch-1"], changed_bytes, 9)
    add("reject-operator-id", "accept-epoch-1", mutated, policy(41, 8), policy(42, 9), pins1, fact_set(tr2, policy(41, 8), policy(42, 9)))

    weakened = roster(2, 104)
    weakened["f"] = 0
    weakened_bytes = r.encode_roster(weakened)
    mutated = transition_for(states["accept-epoch-1"], weakened_bytes, 9)
    add("reject-quorum-weakening", "accept-epoch-1", mutated, policy(41, 8), policy(42, 9), pins1, fact_set(tr2, policy(41, 8), policy(42, 9)))

    reintroduced = roster_bytes(2, 4)
    mutated = transition_for(states["accept-epoch-1"], reintroduced, 9)
    add("reject-retired-key", "accept-epoch-1", mutated, policy(41, 8), policy(42, 9), pins1, fact_set(tr2, policy(41, 8), policy(42, 9)))

    duplicate = bytearray(next1)
    old = strict_pk(104)
    at = bytes(duplicate).find(old)
    if at < 0:
        raise RuntimeError("strict key preimage not found")
    duplicate[at:at + len(old)] = strict_pk(3)
    mutated = transition_for(state0, bytes(duplicate), 8)
    add("reject-duplicate-key", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    # Publication cuts form one append-only floor across rotations.
    mutated = copy.deepcopy(tr2)
    mutated["lastOldSize"] = 1
    add("reject-cut-regression", "accept-epoch-1", mutated, policy(41, 8), policy(42, 9), pins1, fact_set(tr2, policy(41, 8), policy(42, 9)))

    # Additional precise scope, signer, publisher and key-binding refusals.
    mutated = copy.deepcopy(tr1)
    mutated["ctx"]["targetLog"] = bytes([8]) * 16
    add("reject-target-log-scope", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    mutated = copy.deepcopy(tr1)
    mutated["header"]["keyIds"] = [bytes([88]) * 48]
    add("reject-signer-key", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    publisher_roster = roster(1, 104)
    publisher_roster["operators"][0]["noteKeys"] = [PUBLISHER]
    publisher_bytes = r.encode_roster(publisher_roster)
    mutated = transition_for(state0, publisher_bytes, 8)
    add("reject-publisher-as-operator", "genesis", mutated, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)))

    reassigned = roster(2, 104)
    reassigned["operators"][2]["strict"] = strict_pk(104)
    reassigned["operators"][3]["strict"] = strict_pk(105)
    reassigned_bytes = r.encode_roster(reassigned)
    mutated = transition_for(states["accept-epoch-1"], reassigned_bytes, 9)
    add("reject-key-reassignment", "accept-epoch-1", mutated, policy(41, 8), policy(42, 9), pins1, fact_set(tr2, policy(41, 8), policy(42, 9)))

    facts_bad_root = fact_set(tr1, initial, policy(41, 8))
    facts_bad_root["authority"]["cut"]["lastOldRoot"]["digest"] = bytes([7]) * 48
    add("reject-cut-root-mismatch", "genesis", tr1, initial, policy(41, 8), pins0, facts_bad_root)

    # Cryptographic/evidence adapter failures remain fail-closed.
    facts_bad_sig = fact_set(tr1, initial, policy(41, 8))
    facts_bad_sig["signatureValid"] = False
    add("reject-signature", "genesis", tr1, initial, policy(41, 8), pins0, facts_bad_sig)

    facts_missing = fact_set(tr1, initial, policy(41, 8))
    facts_missing["authority"] = None
    add("reject-missing-authority", "genesis", tr1, initial, policy(41, 8), pins0, facts_missing)

    facts_bad_commit = fact_set(tr1, initial, policy(41, 8))
    facts_bad_commit["policyCommit"]["toRoster"] = bytes([8]) * 48
    add("reject-policy-roster-mismatch", "genesis", tr1, initial, policy(41, 8), pins0, facts_bad_commit)

    # A rolled-back predecessor policy is not a valid authorization lineage.
    rollback_pins = copy.deepcopy(pins1)
    rollback_pins["policy"] = initial
    add("reject-policy-rollback", "accept-epoch-1", tr2, initial, policy(41, 8), rollback_pins, fact_set(tr2, policy(41, 8), policy(42, 9)))

    # The active signature profile set is stable across a roster lineage.
    profile_pins = copy.deepcopy(pins1)
    profile_pins["profiles"] = ["strict"]
    add("reject-profile-change", "accept-epoch-1", tr2, policy(41, 8), policy(42, 9), profile_pins, fact_set(tr2, policy(41, 8), policy(42, 9)))

    # A trusted anchor sixty-four transitions back cannot advance further without
    # a separately authenticated checkpoint.
    add(
        "reject-chain-bound",
        "accept-epoch-1",
        tr2,
        policy(41, 8),
        policy(42, 9),
        pins1,
        fact_set(tr2, policy(41, 8), policy(42, 9)),
        state_override={"transitionsSinceAnchor": 64},
    )

    # Unknown or downgraded transition versions fail before any semantic use.
    unknown_tag_package = bytearray(package_for(tr1))
    unknown_tag_package[4] = ord("x")
    add("reject-unknown-transition-tag", "genesis", tr1, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)), bytes(unknown_tag_package))

    # Outer package canonicality.
    good_package = package_for(tr1)
    add("reject-truncated-package", "genesis", tr1, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)), good_package[:-1])
    add("reject-trailing-package", "genesis", tr1, initial, policy(41, 8), pins0, fact_set(tr1, initial, policy(41, 8)), good_package + b"\0")

    manifest = {
        "schema": "pqvcs-m7-roster-transition-vectors/v1",
        "format": {
            "transitionTag": r.TAG.decode("ascii").rstrip("\0"),
            "package": "S(T) || B(authorityEvidence) || B(policyCommitEvidence)",
            "digest": "SHA-384",
            "maximumTransitionsPerPath": r.MAX_TRANSITIONS_PER_PATH,
        },
        "pins": pins,
        "genesis": {
            "rosterFile": "genesis-roster.bin",
            "rosterSha384": r.sha384(genesis_roster),
            "transitionId": bytes(48),
        },
        "cases": cases,
    }
    files["genesis-roster.bin"] = genesis_roster
    return hexify(manifest), files


def write_corpus(check: bool) -> int:
    manifest, files = build_document()
    rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if check:
        ok = OUT.is_dir() and (OUT / "manifest.json").read_text() == rendered
        for name, data in files.items():
            path = OUT / name
            ok = ok and path.is_file() and path.read_bytes() == data
        expected_names = set(files) | {"manifest.json"}
        actual_names = {path.name for path in OUT.iterdir()} if OUT.is_dir() else set()
        ok = ok and actual_names == expected_names
        print("roster transition vectors: frozen" if ok else "roster transition vectors: stale")
        return 0 if ok else 1
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    (OUT / "manifest.json").write_text(rendered)
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    print(f"wrote {len(files)} binary artifacts and {len(manifest['cases'])} cases to {OUT}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="verify that the frozen corpus is current")
    args = parser.parse_args()
    return write_corpus(args.check)


if __name__ == "__main__":
    sys.exit(main())
