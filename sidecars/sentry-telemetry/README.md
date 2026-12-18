# Sentry telemetry sidecar

`ord-sentry-sidecar` is an isolated outer-process wrapper for `ord` (or another
CLI). It captures command traces, exit/error reports, bounded structured output
logs, and release metadata, then forwards them to Sentry. The wrapper is a
standalone Cargo workspace under `sidecars/sentry-telemetry`; it is deliberately
**not** a member of the firewall-protected Rust workspace rooted at the repository
`Cargo.toml`.

This separation keeps `pqvcs-build-firewall`, `ord`/`pqvcs-cli`, the kernel,
key store, signing crates, and the sans-I/O server core free of Sentry, TLS,
HTTP, randomness, and telemetry dependency edges. The sidecar owns those edges
in its own lockfile.

## Build

From the repository root:

```console
cargo build --manifest-path sidecars/sentry-telemetry/Cargo.toml --release
```

The binary is:

```text
sidecars/sentry-telemetry/target/release/ord-sentry-sidecar        # Linux
sidecars\sentry-telemetry\target\release\ord-sentry-sidecar.exe   # Windows
```

## Setup

Telemetry is disabled unless `SENTRY_DSN` is present in the environment. The
DSN must use HTTPS. Do not commit the DSN or put it in shell history, command
arguments, files, CI logs, or pull requests. Configure it as a local user
environment variable or a CI secret.

Linux/macOS-style shell example with a placeholder value:

```bash
export SENTRY_DSN='https://<public-key>@<organization>.ingest.sentry.io/<project-id>'
export SENTRY_ENVIRONMENT='development'
export SENTRY_RELEASE='ordinality@<version-or-commit>'
```

PowerShell example with a placeholder value:

```powershell
$env:SENTRY_DSN = 'https://<public-key>@<organization>.ingest.sentry.io/<project-id>'
$env:SENTRY_ENVIRONMENT = 'development'
$env:SENTRY_RELEASE = 'ordinality@<version-or-commit>'
```

Release precedence is `--release`, then `SENTRY_RELEASE`, then `ORD_RELEASE`.
Environment precedence is `--environment`, then `SENTRY_ENVIRONMENT`, then
`development` for debug builds or `production` for release builds. Trace
sampling precedence is `--traces-sample-rate`, then
`SENTRY_TRACES_SAMPLE_RATE`, then `1.0`. Use a lower rate for high-volume use.

## Use

Put the sidecar before the command and use `--` before commands that have their
own flags:

```console
ord-sentry-sidecar -- target/release/ord status
ord-sentry-sidecar --release "ordinality@$(git rev-parse --short HEAD)" -- target/release/ord verify --json
```

The child process keeps normal stdin, stdout, stderr, and exit behavior. Its
exit status is preserved where the platform can represent it in a process exit
code. A command that cannot be started exits the sidecar with status 127.

For each invocation the sidecar emits:

- a Sentry transaction named after the executable, such as `ord` (override
  with `--command-name`);
- start and finish structured logs with duration, exit status, output counts,
  and process metadata;
- bounded stdout/stderr lines as structured logs. Newline-delimited JSON records
  use their `level`, `severity`, `message`, `msg`, or `body` fields when present;
  other JSON fields become attributes. Plain lines are forwarded as plain log
  bodies;
- a Sentry error event when the child cannot start, exits nonzero, or terminates
  abnormally, including a bounded redacted output tail;
- SDK release and environment metadata when configured.

At most 100 lines per stream and 2,048 bytes per line are forwarded by default;
each stream tail attached to an error is at most 4,096 bytes. Tune these with
`--max-output-log-lines` and `--output-tail-bytes`. Disable output content with
`--no-output-capture`; traces and exit/error metadata are still emitted. Full
argv is not sent by default. `--capture-args` opts in after conservative
redaction of secret-looking flags and values.

## Privacy and security behavior

- `send_default_pii` is disabled.
- Only HTTPS DSNs are accepted.
- Secret-shaped assignments, bearer/basic authorization tokens, URL userinfo,
  object fields named like tokens, passwords, keys, credentials, or DSNs, and
  values passed to secret-looking command-line flags are redacted before
  forwarding. JSON output is parsed before redaction so sensitive fields are
  removed even when they do not look like plain-text assignments. CamelCase
  spellings are recognized. Redaction is defense in depth, not a substitute for
  keeping secrets out of CLI output.
- Command arguments are excluded unless `--capture-args` is explicitly used.
- Output forwarding is bounded and can be disabled.
- Network access happens only in this isolated sidecar process, never in `ord`
  or the firewall-protected crates.

## Validation

The sidecar is intentionally outside the root workspace, so plain root Cargo
workspace commands do not build it. `scripts/check.sh`, `scripts/check.ps1`
(including Linux and Windows CI), and `.githooks/pre-commit` run the sidecar
format and Clippy checks automatically, and `scripts/check.sh` and
`scripts/check.ps1` also run the sidecar test suite. You can also validate the
sidecar directly:

```console
cargo fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check
cargo check --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml
cargo clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings
cargo nextest run --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml
```

Validate both the protected workspace and the sidecar together with
`scripts/check.sh` (or `pwsh scripts/check.ps1` on Windows), and verify the
build firewall boundary directly with
`cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .`.

## Limitations

- The sidecar observes the child from outside. It does not receive Rust panic
  stack frames or internal in-process spans from `ord`; crash/error reporting is
  based on process termination, bounded output, and exit metadata.
- A grandchild that inherits stdout/stderr can keep those pipes open after the
  direct child exits, as with ordinary shell pipelines.
- On Unix, SIGINT/SIGQUIT/SIGTERM delivered to the sidecar are forwarded to the
  direct child. Windows console control events are not forwarded.
- JSON timestamps in child log records are not re-emitted as Sentry timestamps;
  Sentry receives the sidecar capture time.
- Verification against a live Sentry project requires a real DSN and network
  access and is intentionally not part of unit tests.
