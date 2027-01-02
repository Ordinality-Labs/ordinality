# Self-Hosted Single-Tenant Ordinality Governance Appliance

> **Early developer preview.** This self-hosted governance appliance is early
> developer preview software under active development—not a production release,
> a production-readiness claim, or a compatibility promise. File formats are
> drafts and not frozen, neither the default composite profile nor the strict
> ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated build
> or cryptographic certification is offered. Default Cargo builds of `ord`
> (`cargo build --release -p pqvcs-cli`) keep `hosted-client` off by default so
> standalone builds remain strictly zero-network; published CI release binaries
> opt into `--features pqvcs-cli/hosted-client` while preserving zero-network
> offline defaults when unenrolled or when `ord hosted disable-sync` is active.

This directory packages the self-hosted single-tenant Ordinality governance
appliance with PostgreSQL 16, mutual-TLS 1.3 transport, witness operators,
backup custody, redacted telemetry, and the `pqvcs-appliance` bootstrap and
operations CLI.

## Security Guarantees

- **Zero-network offline `ord` by default**: Standalone Cargo builds of `ord`
  (`cargo build --release -p pqvcs-cli`) keep `hosted-client` off by default
  (`crates/pqvcs-cli/Cargo.toml`), producing an offline-only binary with zero
  hosted networking crates linked. Published CI release workflows explicitly opt
  into `--features pqvcs-cli/hosted-client` so prebuilt `ord` binaries support
  `ord hosted` online sync out of the box while preserving strict zero-network
  behavior for all local commands when unenrolled or when
  `ord hosted disable-sync` is active.
- **Production service & daemon subcommands**: The container image builds
  `pqvcs-m8-production-service`, `pqvcs-hosted-service` (invoked solely via
  `daemon witness-operator`, `daemon backup-custody`, and
  `daemon telemetry-server` subcommands), and `pqvcs-appliance` with
  `--features postgres`. The `hosted-service` entrypoint runs
  `pqvcs-m8-production-service`, never `--echo` mode.
- **Mutual TLS 1.3 + Pinned Digests**: Every service-to-service and
  client-to-service connection enforces TLS 1.3 mutual authentication,
  certificate leaf SHA-384 pinning, and scoped peer credentials.
- **Local Sync Gate**: Running `ord hosted disable-sync` blocks every online
  command locally with `SyncDisabled` before any socket is opened.
- **Portable Offline Exit**: All `.ocp` proofs remain independently verifiable
  offline via `ord proof verify`, even after the appliance is stopped or
  decommissioned.
- **Offline ML-DSA-87 Commercial Licensing**: Enterprise appliance daemons
  (`witness-operator`, `backup-custody`, `telemetry-server`) and enterprise
  write admission verify canonical ML-DSA-87 signed license files locally using
  `pqvcs-kernel` and `aws-lc-rs` with zero outbound network traffic and zero
  phone-home telemetry.

## Community vs. Enterprise Licensing & Commercial Tiers

| Tier | Licensing / List Price | Seat Limit (`max_seats`) | Repository Limit (`max_repos`) | Included Entitlements |
| --- | --- | --- | --- | --- |
| **Community** (`community`) | Free (`Apache-2.0`) | Unlimited local users | Unlimited local repositories | `ord`, `pqvcs-sign`, `pqvcs-kernel`, offline `ord proof verify` (zero-network) |
| **Pilot** (`enterprise-pilot`) | 30-day offline evaluation ($0) | Up to 25 active OIDC seats | Up to 25 repositories | All 5 enterprise entitlements (`multi-witness-orchestration`, `backup-custody-daemons`, `compliance-audit-bundles`, `policy-publishing`, `enterprise-sla-support` preview) |
| **Team** (`team`) | $49 / seat / month (billed annually, `LICENSE-COMMERCIAL`) | Up to 50 active OIDC seats | Up to 50 repositories | `multi-witness-orchestration`, `backup-custody-daemons`, `compliance-audit-bundles`, `policy-publishing` (excludes `enterprise-sla-support`) |
| **Enterprise** (`enterprise`) | $99 / seat / month or custom volume (billed annually, `LICENSE-COMMERCIAL`) | 50+ / custom seats | Custom / unlimited repositories | All Team entitlements + `enterprise-sla-support` (contractual SLA & air-gapped onboarding) |

| Component | Tier | Behavior Without Active License or When Quota Reached |
| --- | --- | --- |
| `ord`, `pqvcs-sign`, `pqvcs-kernel`, `ord proof verify` | Community (`Apache-2.0`) | Always free and zero-network |
| Read-only audit inspection, `pqvcs-appliance export`, `pqvcs-appliance doctor`, & `pqvcs-appliance bugreport` | Permanently unlocked | Always unlocked, including after license expiration or quota exhaustion |
| `witness-operator`, `backup-custody`, `telemetry-server` daemons | Enterprise (`LICENSE-COMMERCIAL`) | Fail closed on startup if license is missing, tampered, or expired past grace; hot-reload renewed `license.txt` automatically without daemon restart |
| Enterprise governance writes (`policy-publish`, `witness-submit`, `archive`, retention mutations) | Enterprise (`LICENSE-COMMERCIAL`) | Fail closed at `ScopedServiceAdmission` against compiled-in Ordinality Labs ML-DSA-87 vendor root keys (`ERR_LICENSE_*`) |
| `pqvcs-appliance repo-add` & OIDC seat issuance (`exchange_oidc_token`) | Enterprise (`LICENSE-COMMERCIAL`) | Fail closed with `ERR_LICENSE_QUOTA_EXCEEDED` once active repositories reach `max_repos` or active non-revoked OIDC subjects reach `max_seats`; existing active seats may still refresh short-lived certs and `user-revoke` frees seats immediately |

### Activating, Inspecting, and Hot-Reloading an Offline License

Production `self-hosted-single-tenant` deployments verify `license.txt` against
the compiled-in Ordinality Labs ML-DSA-87 issuer root key set with zero network
calls across `pqvcs-m8-production-service`, enterprise daemons, IAM, and
`pqvcs-appliance license-status`. `pqvcs-appliance bootstrap` requires
`--license-file` by default; for non-production local evaluation only, pass
`--local-evaluation-pilot` to self-mint a 30-day local evaluation license and
write `deploymentMode: self-hosted-local-evaluation` (clearly flagged in startup
logs, `license-status`, and SIEM audit metadata):

```sh
# Production bootstrap with a vendor-signed offline ML-DSA-87 license
# (writes deploymentMode: self-hosted-single-tenant):
pqvcs-appliance bootstrap \
  --output-dir /var/lib/ordinality \
  --license-file /path/to/license.txt \
  --postgres-url "$PQVCS_POSTGRES_URL"

# Non-production local evaluation only
# (self-mints a 30-day local pilot license and writes deploymentMode: self-hosted-local-evaluation):
pqvcs-appliance bootstrap \
  --output-dir /var/lib/ordinality \
  --local-evaluation-pilot \
  --postgres-url "$PQVCS_POSTGRES_URL"
```

Inspect license status, deployment mode, active seat and repository usage (`activeSeats` /
`maxSeats`, `activeRepos` / `maxRepos`), expiry date, grace window, active
entitlements, and renewal instructions completely offline at any time via the
CLI or the authenticated read-only HTTPS endpoint (`GET /v1/admin/license-status`):

```sh
# Local CLI inspection (add --json for machine-readable output):
docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
  pqvcs-appliance license-status \
    --appliance-dir /var/lib/ordinality

# Remote operator HTTPS inspection (Bearer token = hex of secrets/operator.secret;
# curl requires PEM CA input and a hostname matching the service TLS SAN):
OPERATOR_TOKEN="$(xxd -p -c 256 /var/lib/ordinality/secrets/operator.secret)"
CA_PEM="$(mktemp)"
openssl x509 -inform DER -in /var/lib/ordinality/tls/ca.der -out "${CA_PEM}"
curl -sS --cacert "${CA_PEM}" \
  --resolve appliance.ordinality.local:8448:127.0.0.1 \
  -H "Authorization: Bearer ${OPERATOR_TOKEN}" \
  https://appliance.ordinality.local:8448/v1/admin/license-status
rm -f "${CA_PEM}"
```

Add `--json` for machine-readable CLI output. While Ordinality is in early
developer preview, online self-serve checkout and License Portal sign-in on
**`https://ordinality.dev/pricing/`** and **`https://ordinality.dev/portal/`**
are gated in preview contact mode:

- **Local non-production evaluation:** Run
  `pqvcs-appliance bootstrap --local-evaluation-pilot` to self-mint a local
  30-day evaluation license without contacting sales.
- **Signed Pilot trials, Team licenses ($49/seat/month billed annually, up to
  50 seats and 50 repos), renewals, and seat expansions:** Email
  `enterprise@ordinality.dev` with your work email, organization, target tier,
  32-char lowercase hex tenant ID, and desired seat/repository limits (see the
  checklist in [SUPPORT.md](../../SUPPORT.md)).
- **Custom Enterprise contracts (50+ seats, air-gapped procurement, or SLAs):**
  Email `enterprise@ordinality.dev` with the structured checklist in
  [SUPPORT.md](../../SUPPORT.md).
- **When live self-serve billing is enabled:** `/pricing/` and `/portal/`
  expose automated 30-day Pilot issuance, Stripe Checkout for Team plans,
  Stripe Customer Portal renewals and seat expansions, and signed `license.txt`
  downloads.

To install a newly downloaded license—or promote a `--local-evaluation-pilot`
appliance to production `self-hosted-single-tenant` mode without rebuilding
images—use `pqvcs-appliance license-install` locally or remotely via
`PUT /v1/admin/license`:

```sh
# Local installation (and optional promotion from local evaluation to production):
pqvcs-appliance license-install \
  --license-file /path/to/license.txt \
  --appliance-dir /var/lib/ordinality \
  --promote-production

# Remote zero-downtime hot reload via authenticated HTTPS PUT /v1/admin/license:
pqvcs-appliance license-install \
  --license-file /path/to/license.txt \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert /var/lib/ordinality/tls/ca.der
```

You can also renew or expand quotas with **zero downtime** by replacing
`/var/lib/ordinality/license.txt` atomically on disk (or sending `SIGHUP` to
`pqvcs-m8-production-service`). `PUT /v1/admin/license`, `pqvcs-appliance license-install`,
`pqvcs-m8-production-service`, and all three enterprise daemons
(`witness-operator`, `backup-custody`, `telemetry`) validate the candidate
ML-DSA-87 signature and tenant binding via `SharedLicenseGate` before swapping
the active license atomically. If a candidate file is corrupted, tampered, or
bound to the wrong tenant, `PUT /v1/admin/license` returns HTTP 400 with the
exact `ERR_LICENSE_*` diagnostic and leaves the previously active license
completely untouched.

### Expiration and Portable Evidence Retention

- **Grace period**: After `expires_at_ms`, the appliance continues operating
  through `grace_window_ms` while `pqvcs-appliance license-status` reports
  `grace-period` with renewal instructions.
- **Post-grace fail-closed writes**: Once the grace period ends, enterprise
  write operations and enterprise daemons fail closed with `ERR_LICENSE_EXPIRED`.
- **Permanent offline exit & diagnostics**: Even after license expiration or
  appliance shutdown, `pqvcs-appliance export`, `pqvcs-appliance doctor`,
  `pqvcs-appliance bugreport`, and read-only audit inspection remain
  permanently unlocked, and developers can verify exported `.ocp` proofs
  offline forever with `ord proof verify`.

## Quick Start

1. Copy `.env.example` to `.env`, set a strong `POSTGRES_PASSWORD`, and
   configure an explicit license mode:

   ```sh
   cp deploy/appliance/.env.example deploy/appliance/.env
   ```

   - **Production (vendor-signed offline license):** set
     `APPLIANCE_LICENSE_FILE=/path/to/license.txt` (mounted read-only into
     `appliance-bootstrap` for `--license-file`, writing
     `deploymentMode: self-hosted-single-tenant`).
   - **Non-production local evaluation only:** set
     `APPLIANCE_LOCAL_EVALUATION_PILOT=true` (passes
     `--local-evaluation-pilot` to self-mint a 30-day pilot license and write
     `deploymentMode: self-hosted-local-evaluation`).
   - Leaving both unset fails closed with `ERR_LICENSE_MISSING`; setting both
     at the same time is rejected.

2. Build and start the appliance stack with an explicit license mode:

   ```sh
   # Local non-production evaluation (self-mints a 30-day pilot license in
   # self-hosted-local-evaluation mode):
   APPLIANCE_LOCAL_EVALUATION_PILOT=true \
     docker compose -f deploy/appliance/docker-compose.yml up -d --build

   # Production deployment with a vendor-signed offline license.txt
   # (verifies against compiled-in vendor roots in self-hosted-single-tenant mode):
   APPLIANCE_LICENSE_FILE=/path/to/license.txt \
     docker compose -f deploy/appliance/docker-compose.yml up -d --build
   ```

   On first boot, `appliance-bootstrap` initializes PostgreSQL, mints the
   appliance CA and mTLS certificates, generates post-quantum ML-DSA-87 keys
   for policy publishing and witnesses, signs admission inputs, and writes:
   - `/var/lib/ordinality/enrollment-bundle.txt` (signed enrollment bundle)
   - `/var/lib/ordinality/keys/publisher.pub` (trusted publisher public key)
   - `/var/lib/ordinality/client-credentials.conf` (mTLS client credentials)

3. Extract the signed enrollment bundle and client credentials for developers:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml cp \
     hosted-service:/var/lib/ordinality/enrollment-bundle.txt ./enrollment-bundle.txt
   docker compose -f deploy/appliance/docker-compose.yml cp \
     hosted-service:/var/lib/ordinality/client-credentials.conf ./client-credentials.conf
   ```

4. Enroll a repository using `ord` (published CI release binaries opt into
   `--features pqvcs-cli/hosted-client`; if building from source, pass
   `cargo build --release -p pqvcs-cli --features hosted-client`):

   ```sh
   # Inspect the signed bundle locally (no network I/O for local files):
   ord hosted preview --from-bundle ./enrollment-bundle.txt

   # Enroll with explicit approval of the preview digest:
   ord hosted enroll \
     --from-bundle ./enrollment-bundle.txt \
     --client-credentials ./client-credentials.conf \
     --approve-digest <48-BYTE-PREVIEW-DIGEST-HEX>
   ```

   For per-user authentication, configure OIDC IAM (below) and have each
   developer run `ord hosted login` instead of sharing `client-credentials.conf`.

5. Publish a policy release from the appliance and pull it from a developer repo:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
     pqvcs-appliance policy-publish \
       --bundle /var/lib/ordinality/enrollment-bundle.txt \
       --credentials /var/lib/ordinality/operator-credentials.conf \
       --publisher-key /var/lib/ordinality/keys/publisher.key \
       --policy-file /path/to/policy.json \
       --endpoint 127.0.0.1:8443

   ord hosted policy-pull
   ord hosted sync-status
   ord hosted proof-push ./change.ocp
   ```

6. Export all archived `.ocp` proofs and audit manifests before decommissioning:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
     pqvcs-appliance export \
       --bundle /var/lib/ordinality/enrollment-bundle.txt \
       --credentials /var/lib/ordinality/operator-credentials.conf \
       --proof-id <48-BYTE-PROOF-ID-HEX> \
       --out-dir /var/lib/ordinality/export \
       --endpoint 127.0.0.1:8443
   ```

   After stopping the appliance (`docker compose down`), every exported `.ocp`
   proof continues to verify offline using `ord proof verify`.

## Multi-Repository Registration, OIDC & SAML 2.0 IAM, SCIM 2.0 Directory, Hot Reload & SIEM Export

A single-tenant appliance can host multiple repositories with per-user
short-lived mTLS certificates minted from corporate OIDC tokens or native
SAML 2.0 assertions (Okta, Microsoft Entra ID, Auth0, Keycloak), full RFC
7643/7644 SCIM 2.0 user/group directory sync, and tamper-evident SIEM JSONL
audit logs.

`pqvcs-m8-production-service` automatically hot-reloads `tls.peers`,
`tls.revokedLeafDigestsHex`, and `scopes` whenever `service-config.json` changes
on disk (or on `SIGHUP`), validating every candidate config completely before
swapping in-memory state and enforcing revocations on active keep-alive mTLS
sessions without dropping listeners or requiring a restart. The Docker Compose
stack runs `oidc-serve` alongside `hosted-service` on port `8448`
(`${APPLIANCE_OIDC_PORT:-8448}:8448`), serving `/v1/oidc/exchange`,
`/v1/saml/{metadata,login,acs}`, `/v1/admin/*`, and `/scim/v2/*`
(`ServiceProviderConfig`, `ResourceTypes`, `Schemas`, `Users`, and `Groups`).

```sh
# 1. Register an additional repository remotely over TLS 1.3 HTTPS
#    (hot-reloaded by hosted-service without restart or container shell access)
pqvcs-appliance repo-add \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --target refs/heads/main

# 2a. Configure OIDC JWT verification remotely with cached TLS 1.3 JWKS discovery
#     (automatically refreshes on key rotation with a 30s kid-miss cooldown):
pqvcs-appliance oidc-configure \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --issuer https://idp.example.com \
  --audience ordinality-appliance \
  --jwks-uri https://idp.example.com/.well-known/jwks.json \
  --jwks-refresh-secs 300 \
  --cert-ttl-secs 3600 \
  --group-binding "engineering=enrolled-reader,evidence-writer" \
  --group-binding "security-admins=enrolled-reader,policy-publisher,audit-reader"

# 2b. Or for air-gapped deployments (zero outbound network calls), pin a static JWKS file:
pqvcs-appliance oidc-configure \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --issuer https://idp.example.com \
  --audience ordinality-appliance \
  --jwks-file /etc/ordinality/jwks.json \
  --cert-ttl-secs 3600 \
  --group-binding "engineering=enrolled-reader,evidence-writer"

# 2c. Configure native SAML 2.0 Service Provider (Okta, Entra ID, Keycloak):
pqvcs-appliance saml-configure \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --sp-entity-id https://appliance.ordinality.local/v1/saml/metadata \
  --acs-url https://appliance.ordinality.local:8448/v1/saml/acs \
  --idp-entity-id https://idp.example.com/saml/metadata \
  --idp-sso-url https://idp.example.com/saml/sso \
  --idp-cert-file /etc/ordinality/idp-signing.pem \
  --cert-ttl-secs 3600 \
  --group-binding "engineering=enrolled-reader,evidence-writer"
# Then fetch SP metadata from GET https://127.0.0.1:8448/v1/saml/metadata
# and initiate SSO via GET https://127.0.0.1:8448/v1/saml/login.

# 3. Serve the TLS 1.3 OIDC, SAML 2.0, Admin API, SCIM 2.0, and SIEM push forwarder endpoint
#    (started automatically by docker compose on port 8448; set PQVCS_ADMIN_TOKEN,
#    PQVCS_SCIM_TOKEN, PQVCS_SIEM_WEBHOOK_URL, and PQVCS_SIEM_AUTH_HEADER in env)
pqvcs-appliance oidc-serve \
  --appliance-dir /var/lib/ordinality \
  --bind 0.0.0.0:8448 \
  --siem-webhook-url https://siem.example.com/services/collector/event \
  --siem-auth-header-env PQVCS_SIEM_AUTH_HEADER

# 4. Developer obtains short-lived per-user mTLS credentials via OIDC
#    (admitted immediately via hot reload without restarting hosted-service)
ord hosted login --id-token-env ORD_OIDC_ID_TOKEN
# or interactive RFC 8628 device-code flow:
ord hosted login \
  --device-authorization-endpoint https://idp.example.com/oauth/device/code \
  --token-endpoint https://idp.example.com/oauth/token \
  --client-id ordinality-cli

# 5. Revoke an individual user's mTLS credentials remotely (or manage full user/group
#    lifecycle via SCIM 2.0 /scim/v2/Users and /scim/v2/Groups; PATCH active=false or
#    DELETE immediately revokes active mTLS credentials and blocks fresh logins)
pqvcs-appliance user-revoke \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --subject alice@example.com

# 6. Export structured, tamper-evident SIEM JSONL audit logs remotely
#    (in addition to real-time push via PQVCS_SIEM_WEBHOOK_URL)
pqvcs-appliance audit-export \
  --admin-endpoint https://127.0.0.1:8448 \
  --server-name appliance.ordinality.local \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --output /var/log/ordinality/siem-events.jsonl
```

For local offline recovery when the HTTPS endpoint is unreachable, all five
management subcommands (`repo-add`, `oidc-configure`, `saml-configure`,
`user-revoke`, and `audit-export`) continue to accept
`--appliance-dir /var/lib/ordinality`.

## Read-Only Diagnostics and Support Bundles

`pqvcs-appliance doctor` and `pqvcs-appliance bugreport` are permanently
unlocked read-only diagnostic commands—they run locally against
`--appliance-dir` even without an active license or when quotas are exhausted:

```sh
# Inspect appliance config, IAM, license, TLS, and readiness health
# (add --json for machine-readable output or --strict to fail on warnings/errors):
docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
  pqvcs-appliance doctor \
    --appliance-dir /var/lib/ordinality

# Generate a redacted Markdown (or --json) support bundle for troubleshooting:
docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
  pqvcs-appliance bugreport \
    --appliance-dir /var/lib/ordinality \
    --output /tmp/appliance-bugreport.md
```

## Published Container Image & Kubernetes Helm Chart

- **GHCR image:** `ghcr.io/ordinality-labs/ordinality-appliance:<tag>` (built
  from `deploy/appliance/Dockerfile` with build provenance attestation).
- **Kubernetes Helm chart:** See [`deploy/helm/ordinality-appliance/README.md`](../helm/ordinality-appliance/README.md)
  to deploy `hosted-service`, `postgres`, `witness-operator`, `backup-custody`,
  `telemetry-server`, and the OIDC exchange endpoint with Kubernetes secrets,
  TLS, OIDC values, and readiness probes.
