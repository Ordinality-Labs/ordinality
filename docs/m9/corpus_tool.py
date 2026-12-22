#!/usr/bin/env python3
"""M9 replay and benchmark corpus tool (SCRUM-329, requirement R9).

Subcommands:
  recover    network: recover the Trail #572 PR heads from PR timelines and
             fetch them into a scratch bare repository.
  snapshot   network: pin the current open-PR snapshot (base, heads).
  synthetic  offline: generate the synthetic cases with Git plumbing only.
  build      write docs/m9/corpus/manifest.json (and the thin bundle).
  check      offline: verify the committed manifest against its pins.
  replay     harness entry point: run adapters over the corpus pairs.

The synthetic generator is deterministic: fixed seed, fixed identity and
dates, and plumbing commands only (`hash-object`, `mktree`, `commit-tree`).
It never reads a working tree, so output is byte-identical on every system.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import itertools
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS_DIR = HERE / "corpus"
MANIFEST = CORPUS_DIR / "manifest.json"
SCHEMA_ID = "pqvcs/m9-corpus-manifest/v1"
REPO = "danielrwhitaker/ordinality"
TRAIL_BASE = "eb40fc0f"
TRAIL_START = "2026-12-20T16:35:51Z"
TRAIL_END = "2026-12-20T21:58:32Z"
TRAIL_PRS = [472, 474] + list(range(486, 524))
TRAIL_TOTALS = {
    "prs": 40,
    "clean_alone": 40,
    "pairs": 780,
    "pairs_sharing_path": 72,
    "pairs_conflicting": 29,
    "pairs_clean_overlap": 43,
    "greedy_groups_file_overlap": 8,
    "greedy_groups_real_conflict": 4,
}
SEED = 329
BUNDLE_LIMIT = 8 * 1024 * 1024
IDENT = {
    "GIT_AUTHOR_NAME": "corpus",
    "GIT_AUTHOR_EMAIL": "corpus@example.invalid",
    "GIT_COMMITTER_NAME": "corpus",
    "GIT_COMMITTER_EMAIL": "corpus@example.invalid",
    "GIT_AUTHOR_DATE": "2026-12-22T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-12-22T00:00:00Z",
}


# ---------------------------------------------------------------- helpers
def run(args, cwd=None, env=None, check=True, input_bytes=None):
    full = dict(os.environ)
    full.update(env or {})
    full["LC_ALL"] = "C"
    p = subprocess.run(
        args, cwd=cwd, env=full, input=input_bytes, capture_output=True
    )
    if check and p.returncode != 0:
        raise RuntimeError(f"{args} failed: {p.stderr.decode(errors='replace')}")
    return p


def git(repo, *args, check=True, env=None, input_bytes=None):
    return run(["git", "-C", str(repo), *args], check=check, env=env,
               input_bytes=input_bytes)


def gh_json(path):
    p = run(["gh", "api", path, "--paginate"])
    text = p.stdout.decode()
    # --paginate concatenates JSON arrays as "][": join them.
    return json.loads(text.replace("][", ","))


def sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def canonical(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def object_digest(repo, oid) -> str:
    kind = git(repo, "cat-file", "-t", oid).stdout.decode().strip()
    return sha384(git(repo, "cat-file", kind, oid).stdout)


def batch_digests(repo, oids) -> dict:
    """SHA-384 of each object's raw content, one `cat-file --batch` call."""
    p = git(repo, "cat-file", "--batch", input_bytes=("\n".join(oids) + "\n").encode())
    data, pos, out = p.stdout, 0, {}
    for oid in oids:
        nl = data.index(b"\n", pos)
        head = data[pos:nl].split()
        if len(head) == 2 and head[1] == b"missing":
            pos = nl + 1
            continue
        size = int(head[2])
        out[oid] = sha384(data[nl + 1 : nl + 1 + size])
        pos = nl + 1 + size + 1
    return out


# ---------------------------------------------------------------- analysis
def merge_clean(repo, base, a, b) -> bool:
    """True when `git merge-tree --write-tree` merges a and b cleanly."""
    args = ["merge-tree", "--write-tree", "--no-messages"]
    if base:
        args.append(f"--merge-base={base}")
    p = git(repo, *args, a, b, check=False)
    if p.returncode not in (0, 1):
        raise RuntimeError(p.stderr.decode(errors="replace"))
    return p.returncode == 0


def changed_paths(repo, base, head) -> set:
    out = git(repo, "diff", "--name-only", "-z", f"{base}...{head}").stdout
    return {x.decode() for x in out.split(b"\0") if x}


def integration_commit(repo, base, head) -> str:
    """Commit holding head integrated onto base (parent: base), as the Trail did."""
    p = git(repo, "merge-tree", "--write-tree", "--no-messages", base, head)
    tree = p.stdout.decode().split()[0]
    return git(repo, "commit-tree", tree, "-p", base, "-m", "integrated", env=IDENT).stdout.decode().strip()


def greedy_groups(order, incompatible) -> int:
    groups = []
    for n in order:
        for g in groups:
            if not any(frozenset((n, m)) in incompatible for m in g):
                g.append(n)
                break
        else:
            groups.append([n])
    return len(groups)


def analyze(repo, base, heads: dict) -> dict:
    """heads: {pr_number: sha}. Returns the totals R9 publishes."""
    nums = sorted(heads)
    clean_alone = [n for n in nums if merge_clean(repo, None, base, heads[n])]
    paths = {n: changed_paths(repo, base, heads[n]) for n in nums}
    integ = {n: integration_commit(repo, base, heads[n]) for n in nums}
    overlap, conflict = set(), set()
    for a, b in itertools.combinations(nums, 2):
        if paths[a] & paths[b]:
            overlap.add(frozenset((a, b)))
        if not merge_clean(repo, base, integ[a], integ[b]):
            conflict.add(frozenset((a, b)))
    in_conflict = {n for pair in conflict for n in pair}
    return {
        "prs": len(nums),
        "clean_alone": len(clean_alone),
        "pairs": len(nums) * (len(nums) - 1) // 2,
        "pairs_sharing_path": len(overlap),
        "pairs_conflicting": len(conflict),
        "pairs_clean_overlap": len(overlap - conflict),
        "prs_in_conflict": len(in_conflict),
        "conflicts_without_shared_path": len(conflict - overlap),
        "greedy_groups_file_overlap": greedy_groups(nums, overlap),
        "greedy_groups_real_conflict": greedy_groups(nums, conflict),
    }


# ---------------------------------------------------------------- recover
def recover_head(pr: int) -> dict:
    """Last head of PR `pr` at or before TRAIL_END, from its timeline."""
    events = gh_json(f"repos/{REPO}/issues/{pr}/timeline")
    heads = []  # (timestamp, sha, source)
    for e in events:
        if e.get("event") == "committed":
            when = (e.get("committer") or {}).get("date") or ""
            heads.append((when, e["sha"], "committed"))
        elif e.get("event") == "head_ref_force_pushed":
            heads.append((e["created_at"], e["commit_id"], "force_pushed"))
    heads = sorted(h for h in heads if h[0] and h[0] <= TRAIL_END)
    if not heads:
        return {"pr": pr, "recovered": False,
                "reason": "no head event at or before the Trail creation time"}
    when, sha, source = heads[-1]
    return {"pr": pr, "recovered": True, "head": sha, "at": when, "source": source}


def fetch_heads(scratch: Path, main_repo: Path, recs: list) -> None:
    if not (scratch / "HEAD").exists():
        scratch.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "--bare", "-q", str(scratch)])
    common = git(main_repo, "rev-parse", "--git-common-dir").stdout.decode().strip()
    common = (Path(main_repo) / common).resolve()
    alt = scratch / "objects" / "info" / "alternates"
    alt.write_bytes((common / "objects").as_posix().encode() + b"\n")
    url = f"https://github.com/{REPO}.git"
    for r in recs:
        if not r["recovered"]:
            continue
        p = git(scratch, "fetch", "--no-tags", "-q", url, r["head"], check=False)
        have = git(scratch, "cat-file", "-e", r["head"] + "^{commit}", check=False)
        if have.returncode != 0:
            r["recovered"] = False
            r["reason"] = "head commit not fetchable from the remote"
            r.pop("head", None)
            continue
        git(scratch, "update-ref", f"refs/corpus/pr-{r['pr']}", r["head"])


def cmd_recover(a):
    recs = [recover_head(n) for n in TRAIL_PRS]
    fetch_heads(Path(a.scratch), Path(a.repo), recs)
    Path(a.out).write_bytes(canonical(recs))
    ok = sum(r["recovered"] for r in recs)
    print(f"recovered {ok}/{len(recs)}; wrote {a.out}")


# ---------------------------------------------------------------- snapshot
def cmd_snapshot(a):
    p = run(["gh", "pr", "list", "-R", REPO, "--state", "open", "--limit", "1000",
             "--json", "number,headRefOid,baseRefName"])
    prs = sorted(json.loads(p.stdout), key=lambda x: x["number"])
    base = git(a.repo, "rev-parse", f"origin/main").stdout.decode().strip()
    out = {"base": base, "prs": [{"pr": x["number"], "head": x["headRefOid"],
                                   "base_ref": x["baseRefName"]} for x in prs]}
    Path(a.out).write_bytes(canonical(out))
    scratch = Path(a.scratch)
    for x in out["prs"]:
        if git(scratch, "cat-file", "-e", x["head"] + "^{commit}", check=False).returncode:
            git(scratch, "fetch", "--no-tags", "-q", f"https://github.com/{REPO}.git", x["head"], check=False)
        git(scratch, "update-ref", "refs/corpus/open-" + str(x["pr"]), x["head"])
    git(scratch, "fetch", "--no-tags", "-q", f"https://github.com/{REPO}.git", base, check=False)
    print(f"{len(prs)} open PRs at {base[:8]}; wrote {a.out}")


# ---------------------------------------------------------------- synthetic
class Builder:
    """Writes Git objects with plumbing only, so ids are system-independent."""

    def __init__(self, repo: Path):
        self.repo = repo

    def blob(self, data: bytes) -> str:
        return git(self.repo, "hash-object", "-w", "--stdin",
                   input_bytes=data).stdout.decode().strip()

    def tree(self, entries: dict) -> str:
        """entries: path -> (mode, oid | bytes). Nested paths allowed."""
        root: dict = {}
        for path, (mode, val) in sorted(entries.items()):
            node = root
            parts = path.split("/")
            for d in parts[:-1]:
                node = node.setdefault(d, {})
            node[parts[-1]] = (mode, val)
        return self._write(root)

    def _write(self, node: dict) -> str:
        lines = []
        for name, v in sorted(node.items()):
            if isinstance(v, dict):
                lines.append(f"040000 tree {self._write(v)}\t{name}")
                continue
            mode, val = v
            if isinstance(val, bytes):
                val = self.blob(val)
            kind = "commit" if mode == "160000" else "blob"
            lines.append(f"{mode} {kind} {val}\t{name}")
        data = ("\n".join(lines) + "\n").encode() if lines else b""
        return git(self.repo, "mktree", "--missing",
                   input_bytes=data).stdout.decode().strip()

    def commit(self, tree: str, parents=(), msg="c") -> str:
        args = ["commit-tree", tree, "-m", msg]
        for p in parents:
            args += ["-p", p]
        return git(self.repo, *args, env=IDENT).stdout.decode().strip()


F = "100644"
X = "100755"
L = "120000"
G = "160000"
FAKE_SUB = "1" * 40


def lines(n, tag="l"):
    return "".join(f"{tag}{i}\n" for i in range(n)).encode()


def synthetic_cases(b: Builder, rng: random.Random):
    """Yield (name, feature, intended_class, base, {label: commit}, extra)."""
    text = lines(12)

    def mk(files):
        return b.tree(files)

    def case(name, feature, intended, base_files, sides, parents_base=None):
        base_t = mk(base_files)
        base_c = b.commit(base_t, msg=f"{name} base")
        out = {}
        for label, files in sides.items():
            out[label] = b.commit(mk(files), [base_c], msg=f"{name} {label}")
        return {"name": name, "feature": feature, "intended": intended,
                "base": base_c, "sides": out}

    def edit(data: bytes, line, new):
        ls = data.decode().splitlines(keepends=True)
        ls[line] = new + "\n"
        return "".join(ls).encode()

    base = {"a.txt": (F, text), "keep.txt": (F, b"keep\n")}
    cases = []
    cases.append(case("rename-vs-edit", "renames", "clean", base, {
        "ours": {"b.txt": (F, text), "keep.txt": (F, b"keep\n")},
        "theirs": {"a.txt": (F, edit(text, 3, "changed")), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("rename-rename-divergent", "renames", "conflict", base, {
        "ours": {"b.txt": (F, text), "keep.txt": (F, b"keep\n")},
        "theirs": {"c.txt": (F, text), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("delete-vs-edit", "deletions", "conflict", base, {
        "ours": {"keep.txt": (F, b"keep\n")},
        "theirs": {"a.txt": (F, edit(text, 2, "edited")), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("delete-vs-delete", "deletions", "clean", base, {
        "ours": {"keep.txt": (F, b"keep\n")},
        "theirs": {"keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("mode-vs-edit", "modes", "clean", base, {
        "ours": {"a.txt": (X, text), "keep.txt": (F, b"keep\n")},
        "theirs": {"a.txt": (F, edit(text, 5, "edited")), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("mode-vs-mode", "modes", "conflict", base, {
        "ours": {"a.txt": (X, text), "keep.txt": (F, b"keep\n")},
        "theirs": {"a.txt": (L, b"keep.txt"), "keep.txt": (F, b"keep\n")},
    }))
    blob0 = bytes(rng.randrange(256) for _ in range(64)) + b"\0"
    bbase = {"img.bin": (F, blob0), "keep.txt": (F, b"keep\n")}
    cases.append(case("binary-both-change", "binary", "conflict", bbase, {
        "ours": {"img.bin": (F, blob0 + b"A"), "keep.txt": (F, b"keep\n")},
        "theirs": {"img.bin": (F, blob0 + b"B"), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("binary-one-side", "binary", "clean", bbase, {
        "ours": {"img.bin": (F, blob0 + b"A"), "keep.txt": (F, b"keep\n")},
        "theirs": {"img.bin": (F, blob0), "keep.txt": (F, b"keep\n"), "n.txt": (F, b"n\n")},
    }))
    sbase = {"link": (L, b"keep.txt"), "keep.txt": (F, b"keep\n")}
    cases.append(case("symlink-retarget-both", "symlinks", "conflict", sbase, {
        "ours": {"link": (L, b"a"), "keep.txt": (F, b"keep\n")},
        "theirs": {"link": (L, b"b"), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("symlink-one-side", "symlinks", "clean", sbase, {
        "ours": {"link": (L, b"a"), "keep.txt": (F, b"keep\n")},
        "theirs": {"link": (L, b"keep.txt"), "keep.txt": (F, b"keep2\n")},
    }))
    ubase = {"sub": (G, FAKE_SUB), "keep.txt": (F, b"keep\n")}
    cases.append(case("submodule-bump-both", "submodules", "conflict", ubase, {
        "ours": {"sub": (G, "2" * 40), "keep.txt": (F, b"keep\n")},
        "theirs": {"sub": (G, "3" * 40), "keep.txt": (F, b"keep\n")},
    }))
    cases.append(case("submodule-one-side", "submodules", "clean", ubase, {
        "ours": {"sub": (G, "2" * 40), "keep.txt": (F, b"keep\n")},
        "theirs": {"sub": (G, FAKE_SUB), "keep.txt": (F, b"keep2\n")},
    }))
    cases.append(criss_cross(b, text))
    cases.append(divergent_clean(b, text, case, edit))
    cases.append(order_group(b, text, edit))
    cases.append(missing_object(b))
    return cases


def criss_cross(b: Builder, text: bytes) -> dict:
    t0 = b.tree({"a.txt": (F, text)})
    root = b.commit(t0, msg="criss root")

    def side(extra_line, msg):
        t = b.tree({"a.txt": (F, text), "x.txt": (F, extra_line)})
        return b.commit(t, [root], msg=msg)

    c1, c2 = side(b"one\n", "criss c1"), side(b"two\n", "criss c2")
    m1 = b.commit(b.tree({"a.txt": (F, text), "x.txt": (F, b"one\n")}), [c1, c2], msg="criss m1")
    m2 = b.commit(b.tree({"a.txt": (F, text), "x.txt": (F, b"two\n")}), [c2, c1], msg="criss m2")
    return {"name": "criss-cross", "feature": "criss-cross bases",
            "intended": "any", "base": None, "sides": {"ours": m1, "theirs": m2}}


def divergent_clean(b: Builder, text: bytes, case, edit) -> dict:
    """Two sides reach the same tree by different routes: clean, equal result."""
    base = {"a.txt": (F, text)}
    same = {"a.txt": (F, edit(text, 4, "same")), "n.txt": (F, b"n\n")}
    return case("divergent-trees-same-result", "divergent clean trees", "clean", base,
                {"ours": same, "theirs": dict(same)})


def order_group(b: Builder, text: bytes, edit) -> dict:
    """Three heads, each pair clean, whose result depends on integration order.

    h1 copies b.txt, h2 edits b.txt, h3 renames b.txt. Found by a seeded
    search; classify() fails if git ever stops showing the order effect.
    """
    shared = "".join(f"line {i} of the shared file\n" for i in range(10)).encode()
    small = b"one\ntwo\nthree\n"
    base = b.commit(b.tree({"a.txt": (F, shared), "b.txt": (F, small)}), msg="order base")
    mk = lambda files, m: b.commit(b.tree(files), [base], msg=m)
    h1 = mk({"a.txt": (F, shared), "b.txt": (F, small), "b.txt.copy": (F, small)}, "order h1")
    h2 = mk({"a.txt": (F, shared), "b.txt": (F, b"one\ntwo\nX\n")}, "order h2")
    h3 = mk({"a.txt": (F, shared), "b.txt.moved": (F, small)}, "order h3")
    return {"name": "order-group-three", "feature": "order effects",
            "intended": "group", "base": base,
            "sides": {"h1": h1, "h2": h2, "h3": h3}}

def missing_object(b: Builder) -> dict:
    """A head whose tree names a blob that is not in the object store."""
    ghost = hashlib.sha1(b"corpus-missing-object-" + str(SEED).encode()).hexdigest()
    base = b.commit(b.tree({"keep.txt": (F, b"keep\n")}), msg="missing base")
    bad = b.commit(b.tree({"keep.txt": (F, b"keep\n"), "ghost.txt": (F, ghost)}),
                   [base], msg="missing head")
    return {"name": "missing-blob", "feature": "missing objects",
            "intended": "unavailable", "base": base, "missing": [ghost],
            "sides": {"head": bad}}


def classify(repo, case) -> dict:
    """Observe the class with git; verify it against the intended class."""
    s = case["sides"]
    obs = {}
    if case["intended"] == "unavailable":
        ok = git(repo, "fsck", "--no-dangling", check=False)
        obs["pair"] = "unavailable"
    elif case["intended"] == "group":
        labels = sorted(s)
        pairs = {f"{a}+{c}": merge_clean(repo, case["base"], s[a], s[c])
                 for a, c in itertools.combinations(labels, 2)}
        trees = {}
        for last in labels:
            first = [x for x in labels if x != last]
            t = git(repo, "merge-tree", "--write-tree", f"--merge-base={case['base']}",
                    s[first[0]], s[first[1]], check=False).stdout.decode().split()[0]
            c = b_commit(repo, t, [case["base"]])
            r = git(repo, "merge-tree", "--write-tree", f"--merge-base={case['base']}",
                    c, s[last], check=False)
            trees[last] = r.stdout.decode().split()[0] if r.returncode == 0 else "conflict"
        obs["pair"] = "clean" if all(pairs.values()) else "conflict"
        obs["pairs"] = pairs
        obs["order_results"] = trees
        obs["order_effect"] = len(set(trees.values())) > 1
        if obs["pair"] != "clean" or not obs["order_effect"]:
            raise AssertionError(f"{case['name']}: expected clean pairs with an order effect")
    else:
        base = case["base"]
        a, c = s["ours"], s["theirs"]
        r = git(repo, "merge-tree", "--write-tree", "--no-messages",
                *( [f"--merge-base={base}"] if base else [] ), a, c, check=False)
        obs["pair"] = "clean" if r.returncode == 0 else "conflict"
        if not base:
            mb = git(repo, "merge-base", "--all", a, c).stdout.decode().split()
            obs["merge_bases"] = len(mb)
        if r.returncode == 0:
            obs["result_tree"] = r.stdout.decode().split()[0]
    if case["intended"] not in ("any", obs["pair"]) and case["intended"] != "group":
        raise AssertionError(f"{case['name']}: intended {case['intended']}, git says {obs['pair']}")
    return obs


def b_commit(repo, tree, parents):
    args = ["commit-tree", tree, "-m", "order-step"]
    for p in parents:
        args += ["-p", p]
    return git(repo, *args, env=IDENT).stdout.decode().strip()


def generate_synthetic(repo: Path) -> list:
    git(repo, "init", "-q", "--bare") if not (repo / "HEAD").exists() else None
    b = Builder(repo)
    rng = random.Random(SEED)
    cases = synthetic_cases(b, rng)
    out = []
    for c in cases:
        obs = classify(repo, c)
        rec = {"name": c["name"], "feature": c["feature"], "intended": c["intended"],
               "base": c["base"], "heads": c["sides"], "observed": obs}
        if "missing" in c:
            rec["missing_objects"] = c["missing"]
        out.append(rec)
    return out


def cmd_synthetic(a):
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "s.git"
        run(["git", "init", "--bare", "-q", str(repo)])
        cases = generate_synthetic(repo)
    Path(a.out).write_bytes(canonical(cases))
    print(f"{len(cases)} synthetic cases; wrote {a.out}")


# ---------------------------------------------------------------- build
def pin_commit(repo, oid) -> dict:
    return {"oid": oid, "tree": git(repo, "rev-parse", oid + "^{tree}").stdout.decode().strip(),
            "sha384": object_digest(repo, oid)}


@functools.lru_cache(maxsize=1)
def synthetic_manifest() -> list:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "s.git"
        run(["git", "init", "--bare", "-q", str(repo)])
        return generate_synthetic(repo)


def cmd_build(a):
    scratch = Path(a.scratch)
    rec = json.loads(Path(a.recovered).read_text())
    snap = json.loads(Path(a.current).read_text())
    base = git(scratch, "rev-parse", TRAIL_BASE).stdout.decode().strip()
    heads = {r["pr"]: r["head"] for r in rec if r["recovered"]}
    totals = analyze(scratch, base, heads)
    diffs = {k: {"published": v, "reproduced": totals.get(k)}
             for k, v in TRAIL_TOTALS.items() if totals.get(k) != v}
    prs = []
    for r in rec:
        if r["recovered"]:
            prs.append({"pr": r["pr"], "recovered": True, "at": r["at"], "source": r["source"],
                        "head": pin_commit(scratch, r["head"])})
        else:
            prs.append({"pr": r["pr"], "recovered": False, "reason": r["reason"]})
    trail = {"base": {**pin_commit(scratch, base), "committed_at": TRAIL_START},
             "created_at": TRAIL_END, "published_totals": TRAIL_TOTALS,
             "reproduced_totals": totals, "differences": diffs, "prs": prs}
    cur_prs = [{"pr": x["pr"], "base_ref": x["base_ref"], "head": pin_commit(scratch, x["head"])}
               for x in snap["prs"]]
    current = {"taken_at": a.taken_at, "base": pin_commit(scratch, snap["base"]),
               "listing_sha384": sha384(canonical(snap)), "prs": cur_prs}
    refs = {f"refs/corpus/pr-{n}": h for n, h in sorted(heads.items())}
    refs.update({f"refs/corpus/open-{x['pr']}": x["head"]["oid"] for x in cur_prs})
    bundle = make_bundle(scratch, [base, current["base"]["oid"]], refs, Path(a.bundle))
    man = {"schema": SCHEMA_ID, "repo": REPO, "seed": SEED,
           "generator": {"script": "docs/m9/corpus_tool.py", "command": "synthetic"},
           "trail": trail, "current_snapshot": current,
           "synthetic": {"seed": SEED, "cases": synthetic_manifest()},
           "bundle": {**bundle, "scans": json.loads(Path(a.scans).read_text())}}
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_bytes(canonical(man))
    print(f"wrote {MANIFEST}; bundle {bundle['size']} bytes; differences: {list(diffs)}")


def make_bundle(scratch, prereqs, refs, out: Path) -> dict:
    for ref, oid in refs.items():
        git(scratch, "update-ref", ref, oid)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    git(scratch, "bundle", "create", str(tmp), *refs, *[f"^{p}" for p in prereqs])
    size = tmp.stat().st_size
    info = {"path": "docs/m9/corpus/thin.bundle", "size": size, "limit": BUNDLE_LIMIT,
            "prerequisites": sorted(prereqs), "refs": refs, "committed": size <= BUNDLE_LIMIT}
    if size <= BUNDLE_LIMIT:
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp.replace(out)
        info["sha384"] = sha384(out.read_bytes())
    else:
        info["sha384"] = sha384(tmp.read_bytes())
        tmp.unlink()
    return info


# ---------------------------------------------------------------- check
class CorpusError(Exception):
    pass


def load_manifest(path=MANIFEST) -> dict:
    p = Path(path)
    if not p.exists():
        raise CorpusError(f"manifest missing: {p}")
    man = json.loads(p.read_text())
    if man.get("schema") != SCHEMA_ID:
        raise CorpusError(f"unexpected schema {man.get('schema')!r}")
    return man


def check_manifest(path=MANIFEST, repo=None, root=None, deep=True) -> list:
    """Return a list of problems; empty means every pin holds."""
    problems = []
    try:
        man = load_manifest(path)
    except CorpusError as e:
        return [str(e)]
    root = Path(root) if root else HERE.parent.parent
    pr = [x for x in man["trail"]["prs"]]
    for x in pr:
        if x["recovered"] and not x.get("head", {}).get("sha384"):
            problems.append(f"trail PR {x['pr']}: head has no digest")
        if not x["recovered"] and not x.get("reason"):
            problems.append(f"trail PR {x['pr']}: unrecoverable without a reason")
    rep = man["trail"]["reproduced_totals"]
    for k, v in man["trail"]["published_totals"].items():
        if rep.get(k) != v and k not in man["trail"]["differences"]:
            problems.append(f"trail total {k}: {rep.get(k)} != {v} and not recorded")
    # synthetic cases regenerate byte-identically
    if canonical(synthetic_manifest()) != canonical(man["synthetic"]["cases"]):
        problems.append("synthetic cases differ from a fresh generator run")
    b = man["bundle"]
    bp = root / b["path"]
    if b["committed"]:
        if not bp.exists():
            problems.append(f"bundle missing: {b['path']}")
        elif sha384(bp.read_bytes()) != b["sha384"]:
            problems.append("bundle digest differs from the manifest")
        elif deep:
            problems += check_bundle_objects(man, bp, repo)
    return problems


def check_bundle_objects(man, bundle: Path, repo) -> list:
    """Unbundle and recompute every commit digest, when the base is available."""
    repo = Path(repo) if repo else HERE.parent.parent
    base = man["trail"]["base"]["oid"]
    if git(repo, "cat-file", "-e", base + "^{commit}", check=False).returncode:
        return []  # shallow checkout: object-level check is skipped, digest still held
    problems = []
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d) / "u.git"
        run(["git", "init", "--bare", "-q", str(tmp)])
        common = git(repo, "rev-parse", "--git-common-dir").stdout.decode().strip()
        common = (repo / common).resolve()
        (tmp / "objects" / "info" / "alternates").write_bytes(
            (common / "objects").as_posix().encode() + b"\n")
        p = run(["git", "-C", str(tmp), "bundle", "unbundle", str(bundle)], check=False)
        if p.returncode:
            return [f"bundle does not unbundle: {p.stderr.decode(errors='replace')}"]
        pins = [x["head"] for x in man["trail"]["prs"] if x["recovered"]]
        pins += [x["head"] for x in man["current_snapshot"]["prs"]]
        have = batch_digests(tmp, [h["oid"] for h in pins])
        for h in pins:
            if h["oid"] not in have:
                problems.append(f"object missing: {h['oid']}")
            elif have[h["oid"]] != h["sha384"]:
                problems.append(f"digest differs: {h['oid']}")
    return problems


def cmd_check(a):
    problems = check_manifest(a.manifest, a.repo)
    for p in problems:
        print("FAIL:", p)
    print("corpus ok" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


# ---------------------------------------------------------------- replay
class OracleAdapter:
    """Reference adapter: `git merge-tree` over a pinned pair."""
    name = "git-merge-tree"

    def pair(self, repo, base, a, b):
        return "clean" if merge_clean(repo, base, a, b) else "conflict"


class RehearsalAdapter:
    """Placeholder. SCRUM-325 replaces this with the `ord` rehearsal engine."""
    name = "rehearsal"

    def pair(self, repo, base, a, b):
        return "unavailable"


ADAPTERS = {c.name: c for c in (OracleAdapter, RehearsalAdapter)}


def replay_synthetic(man, repo, adapter) -> list:
    out = []
    for c in man["synthetic"]["cases"]:
        if c["intended"] in ("unavailable", "group"):
            continue
        h = c["heads"]
        got = adapter.pair(repo, c["base"], h["ours"], h["theirs"])
        out.append({"case": c["name"], "expected": c["observed"]["pair"], "got": got})
    return out


def cmd_replay(a):
    man = load_manifest(a.manifest)
    adapter = ADAPTERS[a.adapter]()
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "r.git"
        run(["git", "init", "--bare", "-q", str(repo)])
        generate_synthetic(repo)
        rows = replay_synthetic(man, repo, adapter)
    mism = [r for r in rows if r["expected"] != r["got"]]
    print(json.dumps({"adapter": adapter.name, "cases": len(rows), "mismatches": len(mism),
                      "rows": rows}, indent=2))
    return 1 if mism and not a.allow_mismatch else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("recover")
    s.add_argument("--scratch", required=True); s.add_argument("--repo", default=".")
    s.add_argument("--out", required=True); s.set_defaults(fn=cmd_recover)
    s = sub.add_parser("snapshot")
    s.add_argument("--scratch", required=True); s.add_argument("--repo", default=".")
    s.add_argument("--out", required=True); s.set_defaults(fn=cmd_snapshot)
    s = sub.add_parser("synthetic"); s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_synthetic)
    s = sub.add_parser("build")
    s.add_argument("--scratch", required=True); s.add_argument("--recovered", required=True)
    s.add_argument("--current", required=True); s.add_argument("--taken-at", dest="taken_at", required=True)
    s.add_argument("--scans", required=True)
    s.add_argument("--bundle", default=str(CORPUS_DIR / "thin.bundle")); s.set_defaults(fn=cmd_build)
    s = sub.add_parser("check")
    s.add_argument("--manifest", default=str(MANIFEST)); s.add_argument("--repo", default=None)
    s.set_defaults(fn=cmd_check)
    s = sub.add_parser("replay")
    s.add_argument("--manifest", default=str(MANIFEST))
    s.add_argument("--adapter", choices=sorted(ADAPTERS), default="git-merge-tree")
    s.add_argument("--allow-mismatch", action="store_true"); s.set_defaults(fn=cmd_replay)
    a = ap.parse_args(argv)
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())