# Five-minute onboarding tutorial

> **Early developer preview.** Ordinality is a local-first early developer
> preview with no server, no background daemon, and no multi-user landing
> service. File formats are drafts and not frozen, no FIPS-validated build is
> shipped and no CNSA 2.0 compliance claim is offered, no hardware-backed keys
> are provided, and Git author and committer identities remain unverified claims.

This hands-on tutorial walks through the core Ordinality workflow in a
disposable directory in about five minutes:

1. Initialize a Git-colocated repository with `ord init`.
2. Edit files, inspect changes, and save without a staging step (`ord save`).
3. Roll back and replay operations with `ord undo` and `ord redo`.
4. Run a path-scoped coding agent with `ord agent` and roll back its run with
   `ord undo --run`.
5. Create and offline-verify a portable `.ocp` proof bundle with
   `ord proof create` and `ord proof verify`.

---

## Prerequisites

- An installed `ord` (or `ordinality`) binary—see the
  [repository overview](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md#install-prebuilt-binaries) for prebuilt
  archives, Homebrew (numbered stable releases only), installer scripts, or the GHCR evaluation container.
- Git 2.34 or newer on `PATH` for Git colocation (optional—pass `--no-git` to
  `ord init` to run standalone).

---

## Step 1: Initialize a colocated repository (`ord init`)

Create a disposable key directory outside the repository, then create a
temporary repository directory and initialize Ordinality:

```console
$ export ORD_KEY_DIR=/tmp/ord-tutorial-keys
$ mkdir -p "$ORD_KEY_DIR" && chmod 700 "$ORD_KEY_DIR"
$ mkdir -p /tmp/ord-tutorial && cd /tmp/ord-tutorial
$ ord init
initialized ord repository at /tmp/ord-tutorial
  git colocation: active
  signing profile: default
  device key: 7f05f2e8812c
  tracked files: 0
```

`ord init` creates `.ord/` alongside `.git/`, generates a disposable local
software device signing key in `$ORD_KEY_DIR` (leaving your real device key
store untouched), and adds `/.ord/` to `.git/info/exclude` so Git ignores
internal Ordinality metadata.

---

## Step 2: Edit files and save without staging (`ord save`)

Write a file and inspect your working copy—no `git add` required:

```console
$ mkdir -p src
$ printf 'fn greet() -> &str { "hello" }\n' > src/lib.rs
$ ord status
$ ord diff
```

`ord status` automatically snapshots your working copy before printing status.
When the change is ready to name, run `ord save`:

```console
$ ord save -m "add greet helper"
saved xqxyoqxz (1 added, 0 modified, 0 deleted): add greet helper
```

`ord save` records a signed change with a stable 32-letter `k`–`z` Change ID,
advances your active branch, syncs the commit into colocated `.git`, and opens
a fresh empty working-copy change (`@`).

Inspect the history:

```console
$ ord log
```

---

## Step 3: Undo and redo operations (`ord undo`)

Because every state change is recorded as an append-only signed operation in
`.ord/oplog`, you can safely reverse mistakes—files included:

```console
$ printf 'temporary scratch\n' > scratch.txt
$ ord save -m "accidental scratch file"
```

When files changed before `ord save`, Ordinality records two operations: the
automatic working-copy snapshot and the save itself.

```console
$ ord undo
```

The first `ord undo` reverts the save (message and branch move) while keeping
`scratch.txt` on disk so you can edit or re-save it. Run `ord undo` a second
time to also revert the snapshot and remove `scratch.txt`:

```console
$ ord undo
```

Check `ord op log` to see that both the original operations and the undo
operations remain in the signed operation log—nothing is silently erased. To
replay the undone snapshot and then clean up `scratch.txt` again, run `ord redo`
followed by `ord undo`:

```console
$ ord redo
$ ord undo
```

The final `ord undo` removes `scratch.txt` again so your working copy stays
clean for Step 4's `src/**` scope.

---

## Step 4: Run a scoped coding agent (`ord agent`)

Wrap any coding-agent command in `ord agent` with explicit `--scope` (allowed
globs) and `--deny-path` (denied globs that override `--scope`):

```console
$ ord agent --name coder --scope "src/**" --deny-path "src/secrets/**" -m "add math helper" -- \
    sh -c 'printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" >> src/lib.rs && ord save -m "add math helper"'
saved ... (0 added, 1 modified, 0 deleted): add math helper
```

Now test what happens if the agent tries to touch a denied path:

```console
$ ord agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- \
    sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && ord save -m "leak secret"'; echo "exit=$?"
ord: path(s) out of delegation scope: src/secrets/key.txt (allowed: src/**; denied: src/secrets/**)
exit=1
```

Ordinality refuses the out-of-scope write before authoritative history or `.git`
moves, and reverts the rejected file on disk when the run closes.

Inspect recorded runs and roll back the accepted agent run in one command:

```console
$ ord agent list
$ ord undo --run <run-prefix> --dry-run
$ ord undo --run <run-prefix> --yes
```

---

## Step 5: Create and verify a portable proof bundle (`ord proof verify`)

Create a change and emit a canonical `.ocp` proof bundle:

```console
$ printf 'release notes\n' > NOTES.md
$ ord proof create -m "add release notes" --output notes.ocp
proof /tmp/ord-tutorial/notes.ocp
```

Inspect the bundle summary and verify it completely offline (without taking a
repository write lock or making any network calls):

```console
$ ord proof show notes.ocp
$ ord proof verify --repo . notes.ocp
proof accepted
```

You can also verify the entire local repository history and Git bridge mappings
offline at any time:

```console
$ ord verify
```

---

## Cleanup

Remove the temporary tutorial repository and disposable key directory, and clear
`ORD_KEY_DIR`:

```console
$ cd /
$ rm -rf /tmp/ord-tutorial "$ORD_KEY_DIR"
$ unset ORD_KEY_DIR
```

---

## Where to go next

- Coming from Git? Read the [Git migration guide](git-migration.md).
- Coming from Jujutsu? Read the [Jujutsu (`jj`) migration guide](jj-migration.md).
- Want an automated end-to-end proof demo with network-isolated verification?
  Follow the [Five-minute proof demo guide](five-minute-demo.md).
- Running parallel agents in separate working copies? See the
  [Agent workflows and parallel workspaces guide](agent-workflows.md).
- Need every command and flag? Browse the
  [CLI command reference](../reference/cli-commands.md) and
  [Local CLI user guide](../m2/README.md).
