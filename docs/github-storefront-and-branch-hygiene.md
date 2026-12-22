# GitHub Storefront Settings and Remote Branch Hygiene Runbook

This runbook documents maintainer-only GitHub repository administration tasks
for `danielrwhitaker/ordinality`:

1. Applying curated GitHub discovery topics and enabling GitHub Discussions.
2. Auditing and pruning stale remote branches after an explicit dry-run review.

> **Permission boundary and safety guardrail:** Updating repository topics,
> enabling Discussions, and deleting remote branches require repository admin
> permissions outside a standard pull request. **Never** run remote branch
> deletion automatically in CI. Always complete a dry-run inventory and obtain
> explicit maintainer sign-off before deleting any remote ref.

> **Preview honesty:** Ordinality is a local-first early developer preview with
> no server, daemon, or multi-user landing service. Do not add topics or
> descriptions that claim FIPS validation, CNSA 2.0 compliance, hardware-backed
> keys, cryptographic certification, or frozen file formats.

## Prerequisites

- GitHub CLI (`gh`) authenticated as a repository administrator with `repo`
  scope (`gh auth status`).
- Git 2.34+ and Python 3 in a local clone of `danielrwhitaker/ordinality`.

---

## 1. GitHub repository topics and Discussions

### Curated discovery topics

Use only accurate, preview-honest topics:

- `rust`
- `version-control`
- `post-quantum`
- `ml-dsa`
- `git-bridge`
- `cryptography`
- `local-first`

### Apply settings

```bash
# Replace repository topics with the curated list above.
gh api --method PUT repos/danielrwhitaker/ordinality/topics \
  -H "Accept: application/vnd.github+json" \
  --input - <<'EOF'
{
  "names": [
    "rust",
    "version-control",
    "post-quantum",
    "ml-dsa",
    "git-bridge",
    "cryptography",
    "local-first"
  ]
}
EOF

# Enable GitHub Discussions (referenced by .github/ISSUE_TEMPLATE/config.yml).
gh api --method PATCH repos/danielrwhitaker/ordinality \
  -H "Accept: application/vnd.github+json" \
  -F has_discussions=true

# Optional: automatically delete head branches after pull requests merge to
# prevent future branch accumulation.
gh api --method PATCH repos/danielrwhitaker/ordinality \
  -H "Accept: application/vnd.github+json" \
  -F delete_branch_on_merge=true
```

### Verify settings

```bash
gh api repos/danielrwhitaker/ordinality \
  --jq '{default_branch, has_discussions, delete_branch_on_merge, topics}'
```

Expected output confirms `"default_branch": "main"`, `"has_discussions": true`,
and the seven curated topics above.

---

## 2. Remote branch hygiene runbook

### Background inventory

At the storefront audit snapshot, `origin` accumulated 343+ remote branches,
primarily historical task and automation refs (`stitch/*`, `m4-task-*`, `m8/*`,
`SCRUM-*`, `m4/*`, `devin/*`, `cursor/*`, `dependabot/*`). Because many pull
requests were squash-merged into `main`, `git branch -r --merged origin/main`
alone does not identify every merged branch; this runbook cross-checks live
GitHub pull request state before classifying candidates.

### Mandatory exclusions (never delete)

The dry-run audit must unconditionally exclude:

1. `main` (the default branch).
2. Any branch marked `protected: true` by GitHub branch protection or targeted
   by active repository rulesets.
3. Every `headRefName` and `baseRefName` of an **open** pull request.
4. Infrastructure or asset branches actively used by tooling (for example,
   `stitch/pr-assets`, `gh-pages`, or active `entire/*` metadata branches).
5. Any unmerged branch with recent commits that has not been explicitly
   approved by a maintainer.

### Step 1: Read-only dry-run audit

Run the following read-only audit into a temporary directory. It modifies no
remote refs and produces `excluded.txt`, `candidates.txt`, and `review.tsv` for
maintainer inspection.

```bash
AUDIT_DIR="$(mktemp -d)"
echo "Writing branch audit to $AUDIT_DIR"

git fetch --prune origin

# 1. All remote branches with protection flag.
gh api --paginate repos/danielrwhitaker/ordinality/branches \
  --jq '.[] | "\(.name)\t\(.protected)"' > "$AUDIT_DIR/branches.tsv"

# 2. All open PR head and base branches (must be excluded).
gh pr list --repo danielrwhitaker/ordinality --state open --limit 500 \
  --json headRefName,baseRefName \
  --jq '.[] | .headRefName, .baseRefName' | sort -u > "$AUDIT_DIR/open-pr-refs.txt"

# 3. Branches associated with merged or closed PRs (captures squash-merged refs).
gh pr list --repo danielrwhitaker/ordinality --state merged --limit 1000 \
  --json headRefName --jq '.[].headRefName' | sort -u > "$AUDIT_DIR/merged-pr-refs.txt"

gh pr list --repo danielrwhitaker/ordinality --state closed --limit 1000 \
  --json headRefName --jq '.[].headRefName' | sort -u > "$AUDIT_DIR/closed-pr-refs.txt"

# 4. Branches reachable as git ancestors of origin/main.
git branch -r --merged origin/main --format='%(refname:short)' \
  | sed 's|^origin/||' | grep -v '^HEAD$' | sort -u > "$AUDIT_DIR/git-merged.txt"

# 5. Classify into excluded vs. candidate lists (read-only).
python3 - "$AUDIT_DIR" <<'PY'
import pathlib, sys

audit = pathlib.Path(sys.argv[1])
def read_set(name):
    p = audit / name
    return {l.strip() for l in p.read_text().splitlines() if l.strip()} if p.exists() else set()

open_refs = read_set("open-pr-refs.txt")
merged_prs = read_set("merged-pr-refs.txt")
closed_prs = read_set("closed-pr-refs.txt")
git_merged = read_set("git-merged.txt")

STATIC_EXCLUDES = {"main", "stitch/pr-assets", "gh-pages"}
STALE_PREFIXES = ("SCRUM-", "m4-task-", "m4/", "m5-task-", "m8/", "stitch/", "devin/", "cursor/", "dependabot/")

excluded = []
candidates = []
manual_review = []

for line in (audit / "branches.tsv").read_text().splitlines():
    if not line.strip():
        continue
    name, protected = line.split("\t", 1)
    if name in STATIC_EXCLUDES or protected == "true" or name in open_refs or name.startswith("entire/"):
        excluded.append(name)
        continue
    in_merged = name in git_merged or name in merged_prs
    in_closed = name in closed_prs
    if in_merged or (in_closed and name.startswith(STALE_PREFIXES)):
        reason = "merged" if in_merged else "closed-pr-stale-prefix"
        candidates.append((name, reason))
    elif name.startswith(STALE_PREFIXES):
        manual_review.append((name, "unmerged-stale-prefix-needs-review"))
    else:
        manual_review.append((name, "unmerged-other-needs-review"))

(audit / "excluded.txt").write_text("\n".join(sorted(excluded)) + "\n")
(audit / "candidates.txt").write_text("\n".join(f"{n}\t{r}" for n, r in sorted(candidates)) + "\n")
(audit / "manual-review.txt").write_text("\n".join(f"{n}\t{r}" for n, r in sorted(manual_review)) + "\n")

print(f"Excluded (protected/main/open-PR/infra): {len(excluded)}")
print(f"Prune candidates (merged or closed-PR stale prefix): {len(candidates)}")
print(f"Manual review required (unmerged): {len(manual_review)}")
PY
```

### Step 2: Maintainer review and approval

1. Inspect `$AUDIT_DIR/excluded.txt` and confirm `main` and every open PR head
   appear in it.
2. Inspect `$AUDIT_DIR/candidates.txt` and `$AUDIT_DIR/manual-review.txt`.
3. Create `$AUDIT_DIR/approved-delete.txt` containing **only** the branch names
   (one per line, no tabs) that the maintainer explicitly approves for deletion:

```bash
# Example: start from merged/closed-PR candidates and edit before approving.
cut -f1 "$AUDIT_DIR/candidates.txt" > "$AUDIT_DIR/approved-delete.txt"
${EDITOR:-vi} "$AUDIT_DIR/approved-delete.txt"

# Safety assertion: ensure zero overlap between approved deletions and exclusions.
comm -12 <(sort "$AUDIT_DIR/approved-delete.txt") <(sort "$AUDIT_DIR/excluded.txt")
# The command above MUST print nothing before proceeding.
```

### Step 3: Controlled deletion and post-prune verification

Only after the overlap check prints zero lines and the maintainer approves
`$AUDIT_DIR/approved-delete.txt`:

```bash
while IFS= read -r branch; do
  [ -z "$branch" ] && continue
  encoded="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$branch")"
  echo "Deleting origin/$branch"
  gh api --method DELETE "repos/danielrwhitaker/ordinality/git/refs/heads/$encoded"
done < "$AUDIT_DIR/approved-delete.txt"

# Sync local tracking refs and confirm remaining branch count.
git fetch --prune origin
git branch -r | grep -v 'origin/HEAD' | wc -l

# Clean up temporary audit files.
rm -rf "$AUDIT_DIR"
```
