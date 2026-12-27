# Support

> **Early developer preview:** Ordinality is offline-first by default (zero
> network access for local CLI usage when unenrolled), with an optional
> customer-operated [self-hosted single-tenant appliance](deploy/appliance/README.md).
> File formats are drafts and are not frozen. Do not rely on preview builds for
> production compliance or cryptographic certification claims.

## Where to get help

Choose the right channel based on what you need:

| Need | Channel |
| --- | --- |
| Usage questions, workflow advice, evaluation feedback | [GitHub Discussions](https://github.com/Ordinality-Labs/ordinality/discussions) |
| Reproducible CLI, Git colocation, or verification bugs | [GitHub Issues (Bug report)](https://github.com/Ordinality-Labs/ordinality/issues/new?template=bug_report.yml) |
| Feature proposals and design feedback | [GitHub Issues](https://github.com/Ordinality-Labs/ordinality/issues/new/choose) |
| Security vulnerabilities | [GitHub Security Advisories](https://github.com/Ordinality-Labs/ordinality/security/advisories/new) (see [SECURITY.md](SECURITY.md)) |

**Security vulnerabilities:** Never open a public issue or discussion for a
security bug. Always report vulnerabilities privately through GitHub Security
Advisories as described in [SECURITY.md](SECURITY.md).

## Filing a safe bug report

Before opening a bug report, run `ord bugreport` inside the affected checkout
(or anywhere on the affected machine):

```console
ord bugreport
```

You can also write the sanitized bundle to a file or emit machine-readable JSON:

```console
ord bugreport --output bugreport.md
ord bugreport --json
```

`ord bugreport` runs strictly read-only, never reads private key files or
working-copy file contents, and automatically redacts user home directories,
repository absolute paths, environment tokens, and key material. Always review
the generated output once before posting to make sure no project-specific
sensitive text remains.

## Local recovery quick reference

Ordinality records every repository state change in `.ord/oplog` and keeps
prior states locally:

- **Restore a past operation's output state** without erasing history:
  ```console
  ord op log
  ord op restore <op-prefix> --dry-run
  ord op restore <op-prefix>
  ```
- **Revert a single earlier operation** while keeping newer saves (using 3-way
  merge and first-class conflict recording):
  ```console
  ord undo --op <op-prefix> --selective --dry-run
  ord undo --op <op-prefix> --selective --yes
  ```
- **Inspect or salvage a damaged operation log** when `ord verify` reports
  mid-file frame corruption (keep `.ord` intact first):
  ```console
  ord verify --repair --dry-run
  ord verify --repair --yes
  ```
  `ord verify --repair --yes` copies `.ord` to a timestamped sibling backup
  before truncating `.ord/oplog` to the verified prefix, re-syncing the working
  copy, and re-running `ord verify`. If a reachable object is missing or
  corrupt, `--repair` refuses destructive changes and explains which object is
  damaged.
