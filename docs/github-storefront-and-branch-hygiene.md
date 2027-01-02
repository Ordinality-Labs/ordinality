# GitHub Storefront Settings and Remote Branch Hygiene Runbook

This runbook documents maintainer-only GitHub repository administration tasks
for `Ordinality-Labs/ordinality`:

1. Enabling GitHub Pages (GitHub Actions build source) and deploying the hosted
   walkthrough via `.github/workflows/pages.yml`.
2. Applying the agent-first repository description, curated GitHub discovery
   topics, homepage cleanup, GitHub Discussions, and `delete_branch_on_merge`.
3. Auditing and pruning stale remote branches after an explicit dry-run review.
4. Verifying `repro.yml` badge health on `main` and running the read-only
   storefront drift audit.
5. Synchronizing live GitHub ruleset `29454572` on `main` via the
   maintainer-gated remediation workflow or local CLI runbook.

> **Permission boundary and safety guardrail:** Updating repository metadata,
> enabling Discussions, and deleting remote branches require repository admin
> permissions outside a standard pull request. **Never** run remote branch
> deletion or repository-setting mutations automatically in CI. Always complete
> a dry-run inventory and obtain explicit maintainer sign-off before deleting
> any remote ref.

> **Preview honesty:** Ordinality is a local-first early developer preview with
> no server, daemon, or multi-user landing service. Do not add topics or
> descriptions that claim FIPS validation, CNSA 2.0 compliance, hardware-backed
> keys, cryptographic certification, or frozen file formats.

## Quick start: declarative sync CLI and maintainer-gated workflow

Instead of running ad-hoc `gh api` shell commands manually, maintainers can
preview and apply storefront settings, safe remote branch pruning, and stale
or superseded `google-labs-stitch[bot]` pull request cleanup with one
declarative, idempotent tool:

```bash
# 0. Read-only storefront drift audit (zero mutations).
python3 scripts/automation/storefront_audit.py

# 1. Read-only dry-run preview (default mode; performs zero mutations).
python3 scripts/automation/storefront_sync.py --dry-run

# 2. Targeted homepage-only update (verifies https://ordinality.dev/ returns
#    HTTP 2xx and sends only PATCH /repos/{repo} without touching Pages, PRs,
#    or branches; clears a broken 404 homepage to "" if the target is down).
python3 scripts/automation/storefront_sync.py --apply --homepage-only

# 3. Apply full repository settings (GitHub Pages build_type=workflow, pages.yml
#    dispatch, HTTP 200 walkthrough verification, agent-first description,
#    curated preview-honest topics, homepage update only after HTTP 200,
#    Discussions, and delete_branch_on_merge).
python3 scripts/automation/storefront_sync.py --apply

# 4. Optional: also close stale/superseded bot PRs and prune approved safe
#    merged/closed-PR stale-prefix branches (never touches main, protected
#    branches, open PR refs, stitch/pr-assets, gh-pages, or entire/*).
python3 scripts/automation/storefront_sync.py --apply \
  --close-stale-bot-prs --stale-days 7 \
  --prune-branches --approve-candidates
```

**Recommended default (strictly read-only CI):** Run `storefront_sync.py --dry-run`
and `storefront_sync.py --apply` locally using short-lived maintainer `gh` admin
authentication so **zero write-scoped repository administration tokens** are
stored in GitHub Actions secrets or environments.

**Manual CI dry-run planning (`.github/workflows/storefront-sync.yml`):**
`.github/workflows/storefront-sync.yml` is strictly `workflow_dispatch`-only
(no `schedule` trigger) so scheduled CI never fails on an intentionally unset
`STOREFRONT_SYNC_TOKEN`:

1. By default (`apply: false`), the workflow runs only the read-only `plan` job
   (`--dry-run`) using `STOREFRONT_AUDIT_TOKEN` / `GITHUB_TOKEN` and writes the
   preview to the job summary and `storefront-sync-dry-run-plan` artifact.
2. Only if a maintainer explicitly chooses to run mutations from GitHub Actions
   later: provision the `storefront-remediation` GitHub Environment
   (**Settings -> Environments -> New environment -> `storefront-remediation`**)
   with required maintainer reviewers and an environment-scoped
   `STOREFRONT_SYNC_TOKEN` secret (admin/repository-settings + Pages +
   Discussions + branch deletion scope), then manually trigger **Actions ->
   Storefront Sync & Hygiene Remediation** with `apply: true`. After approval,
   the `apply` job validates `STOREFRONT_SYNC_TOKEN` before any mutation and
   runs `scripts/automation/storefront_audit.py` to verify zero remaining drift.
3. For a targeted homepage-only fix on `workflow_dispatch`, select
   `apply: true` and `homepage_only: true` (leaving `prune_branches` and
   `close_stale_bot_prs` set to `false`). Both `plan` and `apply` pass
   `--homepage-only`, skip Pages/branch/PR calls, and verify that `homepage`
   matches `https://ordinality.dev/` with HTTP 2xx instead of failing on
   unrelated storefront drift.

---

## Prerequisites

- GitHub CLI (`gh`) authenticated as a repository administrator with `repo`
  scope (`gh auth status`).
- Git 2.34+ and Python 3 in a local clone of `Ordinality-Labs/ordinality`.

---

## 1. GitHub Pages, About metadata, topics, homepage, and Discussions

### GitHub Pages (hosted walkthrough)

Once enabled, `https://ordinality-labs.github.io/ordinality/` serves the mdBook
documentation site and `https://ordinality-labs.github.io/ordinality/prototypes/`
serves the zero-install browser walkthrough deployed from `docs/prototypes/` by
`.github/workflows/pages.yml`. Enable GitHub Pages in repository settings with
**GitHub Actions** as the build source (`build_type: "workflow"`), then dispatch
`.github/workflows/pages.yml` on `main`.

> **Temporary in-repo link fallback (restore after admin remediation):** While
> GitHub Pages (`has_pages: false`) and GitHub Discussions
> (`has_discussions: false`) remain disabled, `README.md` and `docs/README.md`
> point visitors to
> in-repo documentation (`docs/SUMMARY.md`) and the offline prototype
> (`docs/prototypes/README.md` and `docs/prototypes/index.html` via
> `python3 -m http.server 8765 --directory docs/prototypes`), and
> `CONTRIBUTING.md`, `SUPPORT.md`, `.github/ISSUE_TEMPLATE.md`,
> `.github/ISSUE_TEMPLATE/config.yml`, `.github/ISSUE_TEMPLATE/documentation.md`,
> and `.github/ISSUE_TEMPLATE/feature_request.yml` route usage questions and
> preview feedback to `SUPPORT.md` and GitHub Issues instead of returning HTTP
> 404. `scripts/automation/storefront_audit.py` continues to probe
> `https://ordinality-labs.github.io/ordinality/` and check `has_pages` and
> `has_discussions` so the storefront drift issue stays open until remediation
> completes. After running `storefront_sync.py --apply` locally (or optional
> `storefront-sync.yml` with `apply: true`) and confirming HTTP 200 on both
> endpoints, restore the hosted Pages links in `README.md` and `docs/README.md`
> and the GitHub Discussions links in those six files.

> **Workflow least-privilege guardrail:** Once GitHub Pages is enabled with
> GitHub Actions as the build source in repository settings, do **not** add
> `pages: write` to the `build` job in `.github/workflows/pages.yml`; keep
> `pages: write` scoped strictly to the `deploy` job. The read-only `build` job
> always runs prototype audits, the mdBook build, and local link checks first,
> then runs `scripts/automation/check_pages_enabled.py`
> (`GET /repos/{owner}/{repo}`) before `actions/configure-pages`. When GitHub
> Pages is disabled (`has_pages: false`), `check_pages_enabled.py` writes
> `pages_enabled=false`, appends remediation instructions to the step summary,
> and fails closed (exits non-zero) on both `push` and `workflow_dispatch` runs
> (as well as on GitHub API errors) by default so a disabled Pages site never
> reports green. You can also set the repository Actions variable
> `REQUIRE_PAGES_ON_PUSH=true` (**Settings -> Secrets and variables -> Actions
> -> Variables**) to make the fail-closed `push` expectation explicit (or
> `REQUIRE_PAGES_ON_PUSH=false` only if temporarily opting out on `push` before
> initial remediation).

```bash
# Enable GitHub Pages with GitHub Actions as the build source.
# (If a legacy branch-based Pages site already exists, switch to --method PUT.)
gh api --method POST repos/Ordinality-Labs/ordinality/pages \
  -H "Accept: application/vnd.github+json" \
  -f build_type=workflow

# Dispatch the Pages workflow on main to publish docs/prototypes/ and verify completion.
gh workflow run pages.yml --repo Ordinality-Labs/ordinality --ref main
gh run list --repo Ordinality-Labs/ordinality --workflow pages.yml --branch main --limit 3
```

### Agent-first repository description

Keep the GitHub About description aligned with `README.md` (parallel coding
agents, colocated Git control, offline proof receipts, and one-command
rollback) while staying preview-honest:

```text
Local-first version control beside Git for parallel coding agents with signed operation history, offline proof receipts, and one-command rollback (early preview).
```

### Curated discovery topics

Use only accurate, preview-honest topics:

- `rust`
- `version-control`
- `coding-agents`
- `ai-agents`
- `post-quantum`
- `ml-dsa`
- `git-bridge`
- `cryptography`
- `local-first`

### Homepage URL

Replace any dead or 404 homepage URL (such as the deprecated
`https://ordinality-projectview.vercel.app` link) with the verified HTTP 200
project website `https://ordinality.dev/` (keeping GitHub Pages at
`https://ordinality-labs.github.io/ordinality/` for hosted documentation and
the `/prototypes/` walkthrough; if the target homepage is unreachable, set
`homepage` to `""`).

To update only the repository homepage without triggering GitHub Pages,
branch pruning, or PR triage, run `python3 scripts/automation/storefront_sync.py --apply --homepage-only`
locally, dispatch `.github/workflows/storefront-sync.yml` with `apply: true`
and `homepage_only: true`, or apply the direct `gh api` fallback with
maintainer `administration: write` credentials:

```bash
# Preferred declarative CLI (probes HTTP 2xx before patching):
python3 scripts/automation/storefront_sync.py --apply --homepage-only

# Direct gh api fallback (after confirming HTTP 200 on https://ordinality.dev/):
gh api --method PATCH repos/Ordinality-Labs/ordinality \
  -H "Accept: application/vnd.github+json" \
  -f homepage="https://ordinality.dev/"
```

### Apply settings

```bash
# Replace repository topics with the curated preview-honest list above.
gh api --method PUT repos/Ordinality-Labs/ordinality/topics \
  -H "Accept: application/vnd.github+json" \
  --input - <<'EOF'
{
  "names": [
    "rust",
    "version-control",
    "coding-agents",
    "ai-agents",
    "post-quantum",
    "ml-dsa",
    "git-bridge",
    "cryptography",
    "local-first"
  ]
}
EOF

# Update the agent-first description, replace the broken 404 homepage URL with
# https://ordinality.dev/ (or "" if unreachable), enable
# GitHub Discussions (referenced by .github/ISSUE_TEMPLATE/config.yml and
# CONTRIBUTING.md), and enable automatic head branch deletion on merge.
gh api --method PATCH repos/Ordinality-Labs/ordinality \
  -H "Accept: application/vnd.github+json" \
  -f description="Local-first version control beside Git for parallel coding agents with signed operation history, offline proof receipts, and one-command rollback (early preview)." \
  -f homepage="https://ordinality.dev/" \
  -F has_discussions=true \
  -F delete_branch_on_merge=true
```

### Verify settings, live URLs, and community health

```bash
gh api repos/Ordinality-Labs/ordinality \
  --jq '{default_branch, description, homepage, has_pages, has_discussions, delete_branch_on_merge, topics}'

gh api repos/Ordinality-Labs/ordinality/community/profile \
  --jq '{health_percentage, code_of_conduct: .files.code_of_conduct.name, issue_template: .files.issue_template.html_url}'

# Confirm live HTTP 200 responses for the hosted walkthrough and Discussions.
curl -fsSI https://ordinality-labs.github.io/ordinality/ | head -n 1
curl -fsSI https://github.com/Ordinality-Labs/ordinality/discussions | head -n 1
```

Expected output confirms:

- `"default_branch": "main"`
- agent-first preview-honest `"description"`
- `"homepage": "https://ordinality.dev/"` (verified HTTP 200)
- `"has_pages": true` with `https://ordinality-labs.github.io/ordinality/` returning HTTP 200
- `"has_discussions": true` with `/discussions` returning HTTP 200
- `"delete_branch_on_merge": true`
- all curated preview-honest topics above
- `"health_percentage": 100` with `CODE_OF_CONDUCT.md`, `.github/ISSUE_TEMPLATE.md` (for GitHub `/community/profile` parity), the structured YAML/Markdown templates under `.github/ISSUE_TEMPLATE/` detected on `main`, and reported-content moderation enabled (`content_reports_enabled: true` under **Settings -> Moderation -> Reported content** if GitHub reports `87` with all community files present)

---

## 2. Remote branch hygiene runbook

### Background inventory

At the latest storefront audit snapshot, `origin` accumulated 1,313 remote
branches (growing from 670 and 343+ in earlier snapshots), primarily historical
task and automation refs (`1,057` `stitch/*`, `103` `m4-task-*`, `47` `m8/*`,
`16` `SCRUM-*`, `10` `m4/*`, `6` `dependabot/*`, `4` `devin/*`, `4` `m5-task-*`,
`2` `cursor/*`, and `64` other refs). Because many pull requests were
squash-merged into `main`, `git branch -r --merged origin/main` alone does not
identify every merged branch; this runbook cross-checks live GitHub pull request
state before classifying candidates.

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
remote refs and produces `excluded.txt`, `candidates.txt`, and
`manual-review.txt` for maintainer inspection.

```bash
AUDIT_DIR="$(mktemp -d)"
echo "Writing branch audit to $AUDIT_DIR"

git fetch --prune origin

# 1. All remote branches with protection flag.
gh api --paginate repos/Ordinality-Labs/ordinality/branches \
  --jq '.[] | "\(.name)\t\(.protected)"' > "$AUDIT_DIR/branches.tsv"

# 2. All open PR head and base branches (must be excluded).
gh pr list --repo Ordinality-Labs/ordinality --state open --limit 500 \
  --json headRefName,baseRefName \
  --jq '.[] | .headRefName, .baseRefName' | sort -u > "$AUDIT_DIR/open-pr-refs.txt"

# 3. Branches associated with merged or closed PRs (captures squash-merged refs).
gh pr list --repo Ordinality-Labs/ordinality --state merged --limit 1000 \
  --json headRefName --jq '.[].headRefName' | sort -u > "$AUDIT_DIR/merged-pr-refs.txt"

gh pr list --repo Ordinality-Labs/ordinality --state closed --limit 1000 \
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
  gh api --method DELETE "repos/Ordinality-Labs/ordinality/git/refs/heads/$encoded"
done < "$AUDIT_DIR/approved-delete.txt"

# Sync local tracking refs and confirm remaining branch count.
git fetch --prune origin
git branch -r | grep -v 'origin/HEAD' | wc -l

# Clean up temporary audit files.
rm -rf "$AUDIT_DIR"
```

---

## 3. Verifying `repro.yml` badge health on `main`

`README.md` embeds the `repro.yml` badge for `branch=main`. If the latest
completed `repro.yml` run on `main` concluded as `cancelled` (for example,
historical run `51397033708`) or `failure`, the landing-page badge degrades.

`.github/workflows/repro.yml` keeps `cancel-in-progress` disabled for `push`
and `workflow_dispatch` events on `main` (and scopes non-PR concurrency groups
by `github.run_id`) so main-branch runs are never superseded by newer pushes.

### Check latest completed `main` run

```bash
gh api "repos/Ordinality-Labs/ordinality/actions/workflows/repro.yml/runs?branch=main&status=completed&per_page=1" \
  --jq '.workflow_runs[0] | {id, status, conclusion, head_sha, html_url}'
```

### Trigger a fresh `repro.yml` run on `main`

If the latest completed run is `cancelled` or stale, dispatch a fresh run on
`main` and confirm it concludes as `success`:

```bash
gh workflow run repro.yml --repo Ordinality-Labs/ordinality --ref main
gh run list --repo Ordinality-Labs/ordinality --workflow repro.yml --branch main --limit 3
```

---

## 4. Automated storefront drift audit and deduplicated issue alerts

To prevent future storefront regressions without running automatic repository
mutations from scheduled CI, `scripts/automation/storefront_audit.py` runs as a
strictly read-only daily check (`contents: read`, `GET`/`HEAD` requests only) in
`.github/workflows/storefront-drift.yml`, followed by a least-privilege
`drift-alert` job (`issues: write` only) running
`scripts/automation/storefront_drift_issue.py` that creates or updates one
deduplicated tracking issue when live findings are detected and automatically
closes it when drift returns to zero. The audit covers:

- Curated preview-honest topics and agent-first repository description
- Homepage URL reachability (empty or HTTP 2xx; flags 404/broken links)
- `has_pages: true` and HTTP 200 reachability of the hosted walkthrough URL in `README.md`
- `has_discussions: true` and `delete_branch_on_merge: true`
- Community profile health (`health_percentage: 100` with `CODE_OF_CONDUCT.md`)
- Latest deciding `main` workflow conclusions for `check.yml`, `codeql.yml`,
  and `repro.yml`: a `cancelled` run that a newer run on `main` superseded (the
  `check.yml` concurrency group cancels the older run on a newer push) is
  skipped in favour of the most recent run that actually decided, while
  `failure`, `timed_out`, and a `cancelled` run with nothing newer still
  flag drift
- Remote branch count against the configurable threshold (default `50`),
  uploading a read-only dry-run branch candidate summary artifact when the
  threshold is exceeded
- Open `google-labs-stitch[bot]` pull request backlog count against the
  configurable threshold (default `25`)

Provision a read-only `STOREFRONT_AUDIT_TOKEN` repository secret
(**Settings -> Secrets and variables -> Actions -> Secrets**) with read-only
repository administration scope so `.github/workflows/storefront-drift.yml` can
read `delete_branch_on_merge`. If `STOREFRONT_AUDIT_TOKEN` is unset or lacks
scope, `storefront_audit.py` records the active `token_source` and reports
`token_scope_errors` separately from configuration `drift` in
`audit-result.json` and `GITHUB_STEP_SUMMARY`.

Run the audit and dry-run sync locally (read-only):

```bash
python3 scripts/automation/storefront_audit.py
python3 scripts/automation/storefront_sync.py --dry-run

# Or with explicit thresholds and dry-run branch report output:
python3 scripts/automation/storefront_audit.py \
  --max-branches 50 \
  --max-open-bot-prs 25 \
  --branch-report-dir /tmp/storefront-branch-report
```

---

## 5. Ruleset `29454572` required-check sync and remediation

GitHub repository ruleset `29454572` on `main` enforces the six unconditional
GitHub Actions required status checks defined in
`scripts/automation/ruleset_sync.py` (`EXPECTED_REQUIRED_CHECKS`), all bound to
GitHub Actions (`integration_id: 15368`) with
`strict_required_status_checks_policy: false` while preserving `deletion`,
`non_fast_forward`, `enforcement: active`, `~DEFAULT_BRANCH` targeting, and
`bypass_actors`:

- `check (linux)`
- `check (windows)`
- `check (macos apple silicon)`
- `Gitleaks secret scan`
- `Privacy & hygiene guard`
- `Trunk integrity guard`

The `ruleset-drift` verification job in `.github/workflows/ruleset-drift.yml`
remains strictly read-only (`contents: read`, `RULESET_AUDIT_TOKEN`,
`--verify --json-report` only) and never mutates live GitHub settings. It
uploads the structured JSON report artifact (`ruleset-drift-audit-result`) for
a downstream least-privilege `drift-alert` job (`contents: read`,
`issues: write`) running `scripts/automation/ruleset_drift_issue.py`, which
creates or updates one deduplicated tracking issue with the live findings and
remediation steps when drift is detected and automatically closes it once
`--verify` reports zero findings.

### Maintainer-gated remediation workflow (`.github/workflows/ruleset-sync.yml`)

To preview and apply ruleset `29454572` updates through an approved, auditable
GitHub Actions run, trigger **Actions -> Ruleset Sync Remediation**
(`.github/workflows/ruleset-sync.yml`, `workflow_dispatch`-only):

1. The read-only `plan` job always runs first with `RULESET_AUDIT_TOKEN`,
   executes `python3 scripts/automation/ruleset_sync.py --apply --dry-run`, and
   writes the planned `PUT` payload to the job summary and the
   `ruleset-sync-dry-run-plan` artifact.
2. When `apply: true` is selected, the `apply` job pauses at the protected
   `ruleset-remediation` GitHub Environment gate until a maintainer approves
   execution.
3. After approval, the `apply` job uses the environment-scoped
   `RULESET_SYNC_TOKEN` secret to run
   `python3 scripts/automation/ruleset_sync.py --apply` and immediately runs
   `python3 scripts/automation/ruleset_sync.py --verify` so the workflow fails
   if any drift remains.

#### One-time `ruleset-remediation` environment setup

1. In GitHub **Settings -> Environments**, create the `ruleset-remediation`
   environment and require maintainer approval (**Required reviewers**).
2. Add an environment-scoped secret named `RULESET_SYNC_TOKEN` containing a
   fine-grained token scoped to `Ordinality-Labs/ordinality` with
   **Administration: Read and write** (`administration: write`).
3. Keep the repository-level `RULESET_AUDIT_TOKEN` secret scoped to read-only
   **Administration: Read-only** (`administration: read`) for
   `.github/workflows/ruleset-drift.yml` and the `plan` job of
   `.github/workflows/ruleset-sync.yml`.

### Local CLI runbook

Maintainers with a local admin token (`gh auth login` or `GH_TOKEN` with
`administration: write`) can preview, apply, and verify ruleset `29454572`
locally:

```bash
# 0. Offline unit tests for required checks, JSON drift report, and issue alert logic.
python3 -m unittest scripts/automation/test_required_checks.py

# 1. Read-only drift check (exits non-zero if live ruleset differs from contract).
python3 scripts/automation/ruleset_sync.py --verify

# 2. Dry-run preview of the exact PUT payload (performs zero mutations).
python3 scripts/automation/ruleset_sync.py --apply --dry-run

# 3. Apply the canonical six-check contract to ruleset 29454572.
python3 scripts/automation/ruleset_sync.py --apply

# 4. Confirm zero remaining drift.
python3 scripts/automation/ruleset_sync.py --verify
```