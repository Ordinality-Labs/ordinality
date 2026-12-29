//! Built-in `ord help git-migration` topic text.

pub(super) const GIT_MIGRATION_HELP: &str = "\
Ordinality Git Migration Guide

MENTAL-MODEL SHIFTS
  1. No staging area (git add): your working copy is always a change (@).
     Every writing command snapshots edits automatically. Run `ord save -m \"msg\"`
     to describe the current change and start a fresh empty one, or pass paths
     (`ord save -m \"msg\" <path>...`) to save a subset of files.
  2. Colocated .git + .ord: `ord init` and `ord clone` colocate with `.git` by
     default so existing remotes, IDEs, hooks, PRs, and CI keep working with no
     background daemon.
  3. Append-only signed operation log: every action is signed in `.ord/oplog`
     and reversible with `ord undo`, `ord undo --run <prefix>`, or
     `ord op restore <op-id>`.

REPOSITORY SETUP & REMOTES
  git init                      ord init (pass --no-git for standalone)
  git clone <url>               ord clone <url> (also `ord git clone`)
  git fetch                     ord fetch (also `ord git fetch`)
  git pull                      ord pull (--ff-only default; --rebase, --merge, --stack)
  git push                      ord push (also `ord git push`; supports --stack, -u, -f)
  git remote ...                ord git remote <list|add|remove|rename|set-url|show>
  git worktree add <dir>        ord workspace add <dir>
  git sparse-checkout ...       ord git sparse <init|set|add|list|disable>

EVERYDAY EDITING & INSPECTION
  git status                    ord status (pass --no-snapshot for read-only)
  git diff                      ord diff
  git add && git commit -m      ord save -m \"msg\" (pass <path>... for partial save)
  git commit --amend            ord save --amend
  git commit --amend --only -m  ord describe -m \"msg\"
  git restore <file>            ord restore <file>
  git rm / git mv               delete or move files normally (or `ord file untrack`)
  git log                       ord log (or `ord op log` for signed operations)
  git show <rev>                ord show <rev>
  git range-diff                ord range-diff
  git blame <file>              ord blame <file> (alias for `ord file annotate`)
  git grep <pattern>            ord file search <pattern>
  git bisect ...                ord bisect <start|good|bad|skip|run|status|reset>

BRANCHES, TAGS & STASHES
  git branch                    ord branch list (alias `ord bookmark`)
  git branch <name>             ord branch create <name>
  git switch / git checkout     ord switch <branch> (alias `ord checkout`)
  git tag <name>                ord tag set <name>
  git stash push / pop          ord stash push / ord stash pop (see also `ord shelve`)

HISTORY REWRITING & RECOVERY
  git rebase <dest>             ord rebase -d <dest> (preserves conflicts)
  git merge <rev>               ord merge <rev>
  git cherry-pick <rev>         ord cherry-pick <rev> (alias `ord pick`)
  git revert <rev>              ord revert <rev> (alias `ord backout`)
  git rebase -i (squash/fixup)  ord squash / ord absorb
  git reset -p / split commit   ord split
  Drop commit in rebase -i      ord abandon <rev>
  git reset / recover mistake   ord undo / ord restore <file> / ord op restore <op-id>
  git reflog                    ord op log (or `ord evolog` for change evolution)
  Resolve conflict markers      ord resolve

EXAMPLES
  ord clone https://github.com/org/repo.git
  ord fetch --prune
  ord pull --rebase
  ord push -u origin main
  ord git remote add upstream https://github.com/upstream/repo.git
  ord save -m \"feat: add feature\"
  ord undo
";
