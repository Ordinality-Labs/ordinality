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
| Usage questions, workflow advice, evaluation feedback | [GitHub Issues](https://github.com/Ordinality-Labs/ordinality/issues/new/choose) |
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
| **Community** (`community`) | Free (`Apache-2.0`) | Unlimited local users | Unlimited local repositories | Local `ord` CLI, `pqvcs-sign`, `pqvcs-kernel`, offline `.ocp` proof verification (`ord proof verify`), public GitHub Issues |
| **Pilot** (`enterprise-pilot`) | 30-day offline evaluation ($0) | Up to 25 active OIDC seats | Up to 25 repositories | Self-hosted single-tenant appliance evaluation with all enterprise entitlements (`multi-witness-orchestration`, `backup-custody-daemons`, `compliance-audit-bundles`, `policy-publishing`, `enterprise-sla-support` preview) |
| **Team** (`team`) | $49 / seat / month (billed annually, `LICENSE-COMMERCIAL`) | Up to 50 active OIDC seats | Up to 50 repositories | `multi-witness-orchestration`, `backup-custody-daemons`, `compliance-audit-bundles`, `policy-publishing` (excludes `enterprise-sla-support`); business-hours email support |
| **Enterprise** (`enterprise`) | $99 / seat / month or custom volume (billed annually, `LICENSE-COMMERCIAL`) | 50+ / custom seats | Custom / unlimited repositories | All Team entitlements plus `enterprise-sla-support` (contractual SLA, air-gapped key ceremonies, custom retention & onboarding assistance) |

### Local Evaluation vs. Offline Trial Request Checklist

1. **Try locally without contacting sales (non-production only):**
   Run `pqvcs-appliance bootstrap --local-evaluation-pilot` (or set
   `APPLIANCE_LOCAL_EVALUATION_PILOT=true` with Docker Compose /
   `--set license.localEvaluationPilot=true` with Helm) to self-mint a local
   30-day evaluation license in explicit `self-hosted-local-evaluation` mode
   with enterprise writes unlocked and non-production banners in startup logs,
   `license-status`, and SIEM audit metadata. Production
   `self-hosted-single-tenant` mode across the appliance's hosted service,
   enterprise daemons, IAM, and `license-status` verifies licenses strictly
   against the compiled-in Ordinality Labs ML-DSA-87 vendor root key set and
   rejects self-signed local keys with `ERR_LICENSE_ISSUER_MISMATCH`.
2. **Signed 30-day Pilot trial and Team licensing (gated during early developer preview):**
   - **Current preview workflow:** While Ordinality is in early developer preview,
     online self-serve checkout and License Portal sign-in on
     `https://ordinality.dev/pricing/` and `https://ordinality.dev/portal/` are
     gated in preview contact mode. For immediate local evaluation (non-production
     only), use `pqvcs-appliance bootstrap --local-evaluation-pilot` from step 1.
   - **Signed 30-day Pilot or Team `license.txt` ($49/seat/month billed annually, up to 50 seats & 50 repos):**
     Email **`enterprise@ordinality.dev`** with your work email, organization,
     target tier (`Pilot` or `Team`), 32-char lowercase hex tenant ID (from
     `iam-state.json` or `pqvcs-appliance license-status --json`), and desired
     seat/repository limits to request a vendor-signed ML-DSA-87 `license.txt`,
     renewal, or seat expansion.
   - **When live self-serve billing is enabled:** `/pricing/` and `/portal/`
     expose automated 30-day Pilot issuance, Stripe Checkout for Team plans, and
     billing-owner portal downloads for signed `license.txt` artifacts.
3. **Custom Enterprise contracts (50+ seats, air-gapped procurement, or SLAs):**
   Email **`enterprise@ordinality.dev`** with the following checklist:
   - [ ] **Organization name** and primary technical contact
   - [ ] **Target tier:** `Enterprise` (or custom Pilot/Team invoicing)
   - [ ] **Deployment environment:** Single-tenant datacenter / Kubernetes / air-gapped requirements (multi-tenant hosted SaaS remains out of scope for the early developer preview)
   - [ ] **Target tenant ID (32-char lowercase hex):** From `iam-state.json` (`team_id_hex`) or your planned `--team-id`
   - [ ] **Estimated active OIDC seats (`max_seats`) and repositories (`max_repos`)**
   - [ ] **Contractual SLA / procurement requirements**
4. **Activate, promote, hot-reload with zero downtime, and inspect offline:**
   Install or renew a downloaded `license.txt` with zero downtime using either:
   - **Local CLI (with optional `--promote-production` from `--local-evaluation-pilot`):**
     `pqvcs-appliance license-install --license-file /path/to/license.txt --appliance-dir /var/lib/ordinality [--promote-production]`
   - **Remote HTTPS hot reload (`PUT /v1/admin/license`):**
     `pqvcs-appliance license-install --license-file /path/to/license.txt --admin-endpoint https://127.0.0.1:8448 --server-name appliance.ordinality.local --credentials ./operator-credentials.conf --ca-cert /var/lib/ordinality/tls/ca.der`
   - **Atomic file swap / `SIGHUP`:** Replace `/var/lib/ordinality/license.txt`
     atomically on disk (or send `SIGHUP`)—the appliance's hosted service and all
     three enterprise daemons (`witness-operator`, `backup-custody`, and
     `telemetry`) validate the ML-DSA-87 signature and atomically swap the active
     license with zero service restarts. Inspect status anytime via
     `pqvcs-appliance license-status --appliance-dir /var/lib/ordinality` or
     `GET /v1/admin/license-status` (see [deploy/appliance/README.md](deploy/appliance/README.md)).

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
