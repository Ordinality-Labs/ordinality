# Self-Hosted Single-Tenant Ordinality Governance Appliance

> **Early developer preview.** This self-hosted governance appliance is early
> developer preview software under active development—not a production release,
> a production-readiness claim, or a compatibility promise. File formats are
> drafts and not frozen, neither the default composite profile nor the strict
> ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated build
> or cryptographic certification is offered. Default release builds of `ord`
> enable `hosted-client` while preserving zero-network offline defaults when
> unenrolled or when `ord hosted disable-sync` is active; air-gapped builds can
> omit networking crates with `--no-default-features --features mldsa-context`.

This directory packages the self-hosted single-tenant Ordinality governance
appliance with PostgreSQL 16, mutual-TLS 1.3 transport, witness operators,
backup custody, redacted telemetry, and the `pqvcs-appliance` bootstrap and
operations CLI.

## Security Guarantees

- **Zero-network offline `ord` by default**: Default release builds of `ord`
  enable `hosted-client` so `ord hosted` commands work out of the box, while
  preserving strict zero-network behavior for all local commands when unenrolled
  or when `ord hosted disable-sync` is active. Air-gapped environments can build
  an offline-only binary with zero networking crates linked via
  `cargo build --release -p pqvcs-cli --no-default-features --features mldsa-context`.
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
| Read-only audit inspection & `pqvcs-appliance export` | Permanently unlocked | Always unlocked, including after license expiration or quota exhaustion |
| `witness-operator`, `backup-custody`, `telemetry-server` daemons | Enterprise (`LICENSE-COMMERCIAL`) | Fail closed on startup if license is missing, tampered, or expired past grace; hot-reload renewed `license.txt` automatically without daemon restart |
| Enterprise governance writes (`policy-publish`, `witness-submit`, `archive`, retention mutations) | Enterprise (`LICENSE-COMMERCIAL`) | Fail closed at `ScopedServiceAdmission` against compiled-in Ordinality Labs ML-DSA-87 vendor root keys (`ERR_LICENSE_*`) |
| `pqvcs-appliance repo-add` & OIDC seat issuance (`exchange_oidc_token`) | Enterprise (`LICENSE-COMMERCIAL`) | Fail closed with `ERR_LICENSE_QUOTA_EXCEEDED` once active repositories reach `max_repos` or active non-revoked OIDC subjects reach `max_seats`; existing active seats may still refresh short-lived certs and `user-revoke` frees seats immediately |

### Activating, Inspecting, and Hot-Reloading an Offline License

Production `self-hosted-single-tenant` deployments verify `license.txt` against
the compiled-in Ordinality Labs ML-DSA-87 issuer root key set with zero network
calls. `pqvcs-appliance bootstrap` requires `--license-file` by default; for
non-production local evaluation only, pass `--local-evaluation-pilot` to
self-mint a 30-day local evaluation license:

```sh
# Production bootstrap with a vendor-signed offline ML-DSA-87 license:
pqvcs-appliance bootstrap \
  --output-dir /var/lib/ordinality \
  --license-file /path/to/license.txt \
  --postgres-url "$PQVCS_POSTGRES_URL"

# Non-production local evaluation only (self-mints a 30-day local pilot license):
pqvcs-appliance bootstrap \
  --output-dir /var/lib/ordinality \
  --local-evaluation-pilot \
  --postgres-url "$PQVCS_POSTGRES_URL"
```

Inspect license status, active seat and repository usage (`activeSeats` /
`maxSeats`, `activeRepos` / `maxRepos`), expiry date, grace window, active
entitlements, and renewal instructions completely offline at any time via the
CLI or the authenticated read-only HTTPS endpoint (`GET /v1/admin/license-status`):

```sh
# Local CLI inspection (add --json for machine-readable output):
docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
  pqvcs-appliance license-status \
    --appliance-dir /var/lib/ordinality

# Remote operator HTTPS inspection (Bearer token = hex of secrets/operator.secret):
OPERATOR_TOKEN="$(xxd -p -c 256 /var/lib/ordinality/secrets/operator.secret)"
curl -sS --cacert /var/lib/ordinality/tls/ca.pem \
  -H "Authorization: Bearer ${OPERATOR_TOKEN}" \
  https://127.0.0.1:8448/v1/admin/license-status
```

Obtain instant 30-day Pilot trials (`enterprise-pilot`), paid Team licenses
(`team`), or seat-expansion renewals via the external self-serve portal
(`sidecars/license-portal/`), or email `enterprise@ordinality-labs.org` for
custom Enterprise (`enterprise`) licenses (see [SUPPORT.md](../../SUPPORT.md)).
To renew or expand quotas with **zero downtime**, replace
`/var/lib/ordinality/license.txt` atomically on disk (or send `SIGHUP` to
`pqvcs-m8-production-service`). `pqvcs-m8-production-service` and all three
enterprise daemons (`witness-operator`, `backup-custody`, `telemetry`) validate
the candidate ML-DSA-87 signature and tenant binding and atomically swap the
active license in memory without restarting any process. If a candidate file is
corrupted, tampered, or bound to the wrong tenant, the reloader logs the exact
`ERR_LICENSE_*` diagnostic and preserves the last valid license in memory.

### Expiration and Portable Evidence Retention

- **Grace period**: After `expires_at_ms`, the appliance continues operating
  through `grace_window_ms` while `pqvcs-appliance license-status` reports
  `grace-period` with renewal instructions.
- **Post-grace fail-closed writes**: Once the grace period ends, enterprise
  write operations and enterprise daemons fail closed with `ERR_LICENSE_EXPIRED`.
- **Permanent offline exit**: Even after license expiration or appliance
  shutdown, `pqvcs-appliance export` and read-only audit inspection remain
  permanently unlocked, and developers can verify exported `.ocp` proofs
  offline forever with `ord proof verify`.

## Quick Start

1. Copy `.env.example` to `.env` and set a strong `POSTGRES_PASSWORD`:

   ```sh
   cp deploy/appliance/.env.example deploy/appliance/.env
   ```

2. Build and start the appliance stack:

   ```sh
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

4. Enroll a repository using `ord` (release builds include `hosted-client` by default):

   ```sh
   # Inspect the signed bundle locally (no network I/O for local files):
   ord hosted preview --from-bundle ./enrollment-bundle.txt

   # Enroll with explicit approval of the preview digest:
   ord hosted enroll \
     --from-bundle ./enrollment-bundle.txt \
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

## Multi-Repository Registration, OIDC IAM, Hot Reload & SIEM Export

A single-tenant appliance can host multiple repositories with per-user
short-lived mTLS certificates minted from corporate OIDC tokens (Okta, Microsoft
Entra ID, Auth0, Keycloak) and tamper-evident SIEM JSONL audit logs.

`pqvcs-m8-production-service` automatically hot-reloads `tls.peers`,
`tls.revokedLeafDigestsHex`, and `scopes` whenever `service-config.json` changes
on disk (or on `SIGHUP`), validating every candidate config completely before
swapping in-memory state and enforcing revocations on active keep-alive mTLS
sessions without dropping listeners or requiring a restart. The Docker Compose
stack runs `oidc-serve` alongside `hosted-service` on port `8448`
(`${APPLIANCE_OIDC_PORT:-8448}:8448`).

```sh
# 1. Register an additional repository under the same single-tenant appliance
#    (hot-reloaded by hosted-service without restart)
pqvcs-appliance repo-add \
  --appliance-dir /var/lib/ordinality \
  --target refs/heads/main

# 2a. Configure OIDC JWT verification with cached TLS 1.3 JWKS discovery
#     (automatically refreshes on key rotation with a 30s kid-miss cooldown):
pqvcs-appliance oidc-configure \
  --appliance-dir /var/lib/ordinality \
  --issuer https://idp.example.com \
  --audience ordinality-appliance \
  --jwks-uri https://idp.example.com/.well-known/jwks.json \
  --jwks-refresh-secs 300 \
  --cert-ttl-secs 3600 \
  --group-binding "engineering=enrolled-reader,evidence-writer" \
  --group-binding "security-admins=enrolled-reader,policy-publisher,audit-reader"

# 2b. Or for air-gapped deployments (zero outbound network calls), pin a static JWKS file:
pqvcs-appliance oidc-configure \
  --appliance-dir /var/lib/ordinality \
  --issuer https://idp.example.com \
  --audience ordinality-appliance \
  --jwks-file /etc/ordinality/jwks.json \
  --cert-ttl-secs 3600 \
  --group-binding "engineering=enrolled-reader,evidence-writer"

# 3. Serve the TLS 1.3 OIDC token-exchange endpoint (started automatically by docker compose on port 8448)
pqvcs-appliance oidc-serve \
  --appliance-dir /var/lib/ordinality \
  --bind 0.0.0.0:8448

# 4. Developer obtains short-lived per-user mTLS credentials via OIDC
#    (admitted immediately via hot reload without restarting hosted-service)
ord hosted login --id-token-env ORD_OIDC_ID_TOKEN
# or interactive RFC 8628 device-code flow:
ord hosted login \
  --device-authorization-endpoint https://idp.example.com/oauth/device/code \
  --token-endpoint https://idp.example.com/oauth/token \
  --client-id ordinality-cli

# 5. Revoke an individual user's mTLS credentials immediately
#    (terminates active keep-alive sessions and rejects new handshakes without restart)
pqvcs-appliance user-revoke \
  --appliance-dir /var/lib/ordinality \
  --subject alice@example.com

# 6. Export structured, tamper-evident SIEM JSONL audit logs
pqvcs-appliance audit-export \
  --appliance-dir /var/lib/ordinality \
  --output /var/log/ordinality/siem-events.jsonl
```

## Published Container Image & Kubernetes Helm Chart

- **GHCR image:** `ghcr.io/ordinality-labs/ordinality-appliance:<tag>` (built
  from `deploy/appliance/Dockerfile` with build provenance attestation).
- **Kubernetes Helm chart:** See [`deploy/helm/ordinality-appliance/README.md`](../helm/ordinality-appliance/README.md)
  to deploy `hosted-service`, `postgres`, `witness-operator`, `backup-custody`,
  `telemetry-server`, and the OIDC exchange endpoint with Kubernetes secrets,
  TLS, OIDC values, and readiness probes.
