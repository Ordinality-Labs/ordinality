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
| Enterprise pilot, offline appliance licenses, and contractual SLA inquiries | Private enterprise contact: `enterprise@ordinality.dev` (see [Enterprise pilot and commercial licensing](#enterprise-pilot-and-commercial-licensing)) |

**Security vulnerabilities:** Never open a public issue or discussion for a
security bug. Always report vulnerabilities privately through GitHub Security
Advisories as described in [SECURITY.md](SECURITY.md).

## Enterprise pilot and commercial licensing

Community support for `ord`, `pqvcs-sign`, and offline `.ocp` proof verification
remains free on the public GitHub channels above.

### Commercial Tiers and Limits

All tiers run **100% offline** with zero outbound phone-home telemetry.
Read-only audit inspection, `pqvcs-appliance export`, and offline
`ord proof verify` remain permanently unlocked across every tier—including
after commercial license expiration.

| Tier | Licensing / List Price | Seat Limit (`max_seats`) | Repository Limit (`max_repos`) | Included Entitlements & Support |
| --- | --- | --- | --- | --- |
| **Community** (`community`) | Free (`Apache-2.0`) | Unlimited local users | Unlimited local repositories | Local `ord` CLI, `pqvcs-sign`, `pqvcs-kernel`, offline `.ocp` proof verification (`ord proof verify`), public GitHub Discussions & Issues |
| **Pilot** (`enterprise-pilot`) | 30-day offline evaluation ($0) | Up to 25 active OIDC seats | Up to 25 repositories | Self-hosted single-tenant appliance evaluation with all enterprise entitlements (`multi-witness-orchestration`, `backup-custody-daemons`, `compliance-audit-bundles`, `policy-publishing`, `enterprise-sla-support` preview) |
| **Team** (`team`) | $49 / seat / month (billed annually, `LICENSE-COMMERCIAL`) | Up to 50 active OIDC seats | Up to 50 repositories | `multi-witness-orchestration`, `backup-custody-daemons`, `compliance-audit-bundles`, `policy-publishing` (excludes `enterprise-sla-support`); business-hours email support |
| **Enterprise** (`enterprise`) | $99 / seat / month or custom volume (billed annually, `LICENSE-COMMERCIAL`) | 50+ / custom seats | Custom / unlimited repositories | All Team entitlements plus `enterprise-sla-support` (contractual SLA, air-gapped key ceremonies, custom retention & onboarding assistance) |

### Self-Serve Offline Issuance, Local Evaluation, and Enterprise Requests

1. **Self-serve 30-day Pilot trial, Team purchase, or seat-expansion renewal:**
   Use the external self-serve licensing portal (`sidecars/license-portal/`) to
   mint a vendor-signed offline ML-DSA-87 `license.txt` bound to your
   appliance's 32-character lowercase hex `tenant_id` (`team_id_hex` from
   `iam-state.json` or your planned `--team-id`):
   - **Pilot (`enterprise-pilot`):** Instant rate-limited 30-day evaluation
     license (up to 25 seats / 25 repos).
   - **Team (`team`):** Self-serve checkout at $49/seat/month (billed annually,
     up to 50 seats / 50 repos) and instant seat-expansion renewals.
   - The self-hosted appliance remains **100% offline** with zero outbound
     network calls or phone-home telemetry to the billing portal.
2. **Try locally without contacting sales (non-production only):**
   Run `pqvcs-appliance bootstrap --local-evaluation-pilot` (or set
   `APPLIANCE_LOCAL_EVALUATION_PILOT=true` with Docker Compose /
   `--set license.localEvaluationPilot=true` with Helm) to self-mint a local
   30-day evaluation license in explicit `self-hosted-local-evaluation` mode
   with enterprise writes unlocked and non-production banners in startup logs,
   `license-status`, and SIEM audit metadata. Production
   `self-hosted-single-tenant` mode across `pqvcs-m8-production-service`,
   enterprise daemons, IAM, and `license-status` verifies licenses strictly
   against the compiled-in Ordinality Labs ML-DSA-87 vendor root key set and
   rejects self-signed local keys with `ERR_LICENSE_ISSUER_MISMATCH`.
3. **Request a custom Enterprise (`enterprise`) license, contractual SLA, or a
   Pilot/Team license by purchase order:**
   Email **`enterprise@ordinality.dev`** with the following checklist:
   - [ ] **Organization name** and primary technical contact
   - [ ] **Deployment environment:** Single-tenant datacenter / Kubernetes / air-gapped requirements (multi-tenant hosted SaaS remains out of scope while M8 external rollout gates remain closed)
   - [ ] **Target tenant ID (32-char lowercase hex):** From `iam-state.json` (`team_id_hex`) or your planned `--team-id`
   - [ ] **Estimated active OIDC seats (`max_seats`) and repositories (`max_repos`)**
   - [ ] **Contractual SLA / procurement requirements**
4. **Activate, hot-reload with zero downtime, and inspect offline:**
   Mount the signed `license.txt` into your appliance, bootstrap with
   `pqvcs-appliance bootstrap --license-file /path/to/license.txt`, and verify
   active seat/repository usage, expiry, and entitlements offline via
   `pqvcs-appliance license-status --appliance-dir /var/lib/ordinality` or
   remotely via the authenticated `GET /v1/admin/license-status` HTTPS endpoint.
   To renew or expand quotas on a running appliance, replace
   `/var/lib/ordinality/license.txt` on disk (or send `SIGHUP`)—`pqvcs-m8-production-service`
   and all three enterprise daemons (`witness-operator`, `backup-custody`, and
   `telemetry`) validate the ML-DSA-87 signature and atomically swap the active
   license with zero service restarts (see [deploy/appliance/README.md](deploy/appliance/README.md)).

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
