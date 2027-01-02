#!/usr/bin/env python3
"""Surface recurring M4 risks from a PR diff. Names are hints, not proof."""

import argparse
import re
import subprocess
from pathlib import Path

try:
    from scripts.automation.installed_tool import installed_tool
except ModuleNotFoundError:
    from installed_tool import installed_tool


CORE = "crates/pqvcs-server-proofs/src/"
ERROR = "crates/pqvcs-server-error/src/"
QUALIFICATION = "crates/pqvcs-server-qualification/src/"
CORE_PATHS = (
    "crates/pqvcs-server-admission/src/",
    "crates/pqvcs-server-concealment/src/",
    ERROR,
    "crates/pqvcs-server-foundation/src/",
    "crates/pqvcs-server-governance/src/",
    "crates/pqvcs-server-hosted/src/",
    "crates/pqvcs-server-hosted-lifecycle/src/",
    "crates/pqvcs-server-hosted-ops/src/",
    "crates/pqvcs-server-hosted-runtime/src/",
    "crates/pqvcs-server-identity/src/",
    "crates/pqvcs-server-ops/src/",
    "crates/pqvcs-server-ops-core/src/",
    "crates/pqvcs-server-ops-workflows/src/",
    CORE,
    "crates/pqvcs-server-proofs-aux/src/",
    "crates/pqvcs-server-proofs-change/src/",
    "crates/pqvcs-server-proofs-core/src/",
    "crates/pqvcs-server-proofs-custody/src/",
    "crates/pqvcs-server-proofs-witness/src/",
    QUALIFICATION,
)
SIM = "crates/pqvcs-server-sim/"
RULES = [
    (r"pin|subject|binding|evidence|signature|checkpoint",
     r"mutant|wrong|mismatch|substitut|reject|refus|invalid",
     "Binding: substitute a valid object from another subject or domain; reject before writing."),
    (r"publish|persist|sync_dir|write_state|create_exclusive|unlink|replay",
     r"crash|retry|replay|restart|reopen|recover|sync_fail|unsynced",
     "Recovery: fail directory sync after a visible write, reopen, then retry the same operation."),
    (r"fence|generation|compare_exchange|concurrent",
     r"stale|concurrent|recreat|replacement|race",
     "Concurrency: advance or recreate state between validation and publication; reject stale writers."),
    (r"capacity|limit|outstanding|retention|exhaust",
     r"full|capacity|limit|exhaust|reserve|overflow|bound",
     "Capacity: exercise the last available slot and the next request, including pending work."),
]


def git(*args):
    return subprocess.check_output([installed_tool("git"), *args], timeout=20).decode(errors="replace")


def additions(base, head):
    start = git("merge-base", base, head or "HEAD").strip()
    paths = [*CORE_PATHS, SIM]
    diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-color", "--unified=0",
               "--src-prefix=a/", "--dst-prefix=b/", start,
               *([head] if head else []), "--", *paths)
    path = ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+") and path.endswith(".rs"):
            yield path, line[1:]
    if not head:
        for name in git("ls-files", "--others", "--exclude-standard", "-z", "--", *paths).split("\0"):
            file = Path(name)
            if name.endswith(".rs") and not file.is_symlink() and file.is_file():
                for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
                    yield name, line


def review(lines):
    production, tests = [], []
    marked = False
    previous = None
    for path, line in lines:
        text = line.strip()
        if not text or text.startswith("//"):
            continue
        if path != previous:
            marked = False
            previous = path
        if text == "#[test]":
            marked = True
            continue
        if marked and text.startswith("fn "):
            tests.append(text[3:].split("(")[0])
        if not text.startswith("#["):
            marked = False
        if path.startswith(CORE_PATHS) and "/tests/" not in path and not path.endswith("/tests.rs"):
            production.append(text)
    code = "\n".join(production).lower()
    names = "\n".join(tests).lower()
    return [(hint, bool(re.search(test, names))) for trigger, test, hint in RULES
            if re.search(trigger, code)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--head")
    args = parser.parse_args()
    try:
        findings = review(additions(args.base, args.head))
    except (OSError, subprocess.SubprocessError):
        if args.head:
            raise
        print("Review diff unavailable; running M4 regression checks.")
        return
    if not findings:
        return
    print("### M4 review prompts (advisory)")
    for hint, candidate in findings:
        label = "verify coverage" if candidate else "no matching new test name seen"
        print(f"- {hint} ({label})")


if __name__ == "__main__":
    main()
