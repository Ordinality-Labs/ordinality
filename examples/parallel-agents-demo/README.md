# Parallel agents sandbox demo

> **Early developer preview.** Ordinality is local-first preview software under
> active development with no server, no background daemon, and no multi-user
> landing service. File formats are drafts and not frozen, no FIPS-validated build
> is shipped and no CNSA 2.0 compliance claim is offered, no hardware-backed keys
> are provided, and Git author/committer identities remain unverified claims.

> **Native OS sandboxing by default.** `ord agent` enforces native OS sandboxing
> on Linux (Landlock, namespaces, or `bwrap`) and macOS (Seatbelt); Windows
> AppContainer containment remains in preview, and passing `--sandbox off` opts
> out to cooperative-only attribution and path scoping (not OS-level
> sandboxing).

This self-contained sample runs entirely inside a disposable temporary
directory with a temporary `ORD_KEY_DIR`. It never modifies your repository
checkout or your normal Ordinality key store.

## What it demonstrates

1. **Git-colocated setup:** copies `starter/` into a temporary directory,
   initializes Git on `main`, and runs `ord init`.
2. **Reusable guardrail profiles:** configures repository-local
   `agent.profile.backend.*` (`src/**`, denying `src/secrets/**`) and
   `agent.profile.docs.*` (`docs/**`) profiles and prints effective policies
   with `ord agent policy`.
3. **Parallel linked workspaces:** creates a linked `docs` workspace with
   `ord workspace add` and runs two scoped coding agents concurrently across
   the primary (`default`) and linked (`docs`) workspaces.
4. **Out-of-scope refusal with zero Git mutations:** attempts an edit to
   `src/secrets/token.txt` under the `backend` profile, verifies exit code `1`,
   confirms Git `HEAD` and `ord log` did not move, and confirms `ord agent`
   automatically reverted the rejected file on disk.
5. **Offline `.ocp` proof verification:** creates a portable proof bundle with
   `ord proof create` and verifies it offline in a separate verifier-only
   directory containing only the copied `.ocp` bundle and public trust anchors
   (`.ord/signers`).
6. **One-command rollback:** rolls back the accepted backend agent run with
   `ord undo --run <prefix> --yes`, confirming the generated file is removed,
   and cleans up the linked workspace with `ord workspace forget`.

## Run the demo

Using a prebuilt `ord` or `ordinality` binary on `PATH`:

```console
bash examples/parallel-agents-demo/run.sh
```

Or pass an explicit binary path (for example after building locally with
`cargo build --locked -p pqvcs-cli`):

```console
bash examples/parallel-agents-demo/run.sh --ord target/debug/ord
```

## Layout

- `run.sh` — executable end-to-end sandbox runner.
- `starter/src/lib.rs` — starter source file edited by the `backend` agent.
- `starter/docs/guide.md` — starter documentation file edited by the `docs` agent.

## Next steps

- [Agent workflows and parallel workspaces guide](../../docs/guides/agent-workflows.md)
- [CLI command reference](../../docs/reference/cli-commands.md)
- [Five-minute proof demo guide](../../docs/guides/five-minute-demo.md)
