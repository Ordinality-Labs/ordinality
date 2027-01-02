# Ordinality Self-Hosted Appliance Helm Chart

> **Early developer preview.** This self-hosted governance appliance Helm chart
> is early developer preview software under active development—not a production
> release, a production-readiness claim, or a compatibility promise. File formats
> are drafts and not frozen, neither the default composite profile nor the strict
> ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated build
> or cryptographic certification is offered.

This Helm chart deploys the single-tenant self-hosted Ordinality governance
appliance on Kubernetes:

- **`hosted-service`**: `pqvcs-m8-production-service` (mTLS 1.3 on port `8443`)
  paired with the `oidc-exchange` TLS 1.3 sidecar (`pqvcs-appliance oidc-serve`
  on port `8448`) for per-user `ord hosted login`.
- **`postgres`**: PostgreSQL 16 StatefulSet with `pg_isready` readiness and
  liveness probes.
- **`witness-operator`**: Two independent `pqvcs-hosted-service daemon witness-operator`
  deployments (`witness-operator-1` on `8444`, `witness-operator-2` on `8445`).
- **`backup-custody`**: `pqvcs-hosted-service daemon backup-custody` on `8446`.
- **`telemetry-server`**: `pqvcs-hosted-service daemon telemetry-server` on `8447`.
- **`bootstrap`**: Idempotent Kubernetes Job running `pqvcs-appliance bootstrap`
  and `pqvcs-appliance oidc-configure`.

## Install

Unconfigured installs fail fast at render time (and fail closed during bootstrap
with `ERR_LICENSE_MISSING`). Choose one of the following license modes (setting
`license.localEvaluationPilot=true` together with `license.existingSecret` or
`license.inlineText` is rejected at render time):

### Production (vendor-signed offline license in a Kubernetes Secret)

Create a Kubernetes Secret containing your vendor-signed `license.txt` (or pass
`--set-file license.inlineText=./license.txt`) and install the chart in
`self-hosted-single-tenant` mode:

```sh
kubectl create namespace ordinality-system --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ordinality-system create secret generic ordinality-license \
  --from-file=license.txt=./license.txt

helm upgrade --install ordinality deploy/helm/ordinality-appliance \
  --namespace ordinality-system \
  --set postgres.password="$(openssl rand -hex 24)" \
  --set license.existingSecret="ordinality-license" \
  --set service.endpoint="appliance.internal.example.com:8443" \
  --set service.identity="appliance.internal.example.com" \
  --set oidc.issuer="https://idp.example.com" \
  --set oidc.audience="ordinality-appliance" \
  --set-file oidc.jwksJson=./jwks.json
```

### Non-production local evaluation pilot

For local evaluation clusters without a vendor-signed license, opt in explicitly
with `--set license.localEvaluationPilot=true` (defaults to `false` so
production installs never enable unpinned `self-hosted-local-evaluation` mode
by accident):

```sh
helm upgrade --install ordinality deploy/helm/ordinality-appliance \
  --namespace ordinality-system --create-namespace \
  --set postgres.password="$(openssl rand -hex 24)" \
  --set license.localEvaluationPilot=true \
  --set service.endpoint="appliance.internal.example.com:8443" \
  --set service.identity="appliance.internal.example.com" \
  --set oidc.issuer="https://idp.example.com" \
  --set oidc.audience="ordinality-appliance" \
  --set-file oidc.jwksJson=./jwks.json
```

## Remote Admin API, SCIM 2.0 Directory, SAML 2.0 SP & SIEM Push

The `oidc-exchange` TLS 1.3 HTTPS sidecar (port `8448`) exposes authenticated
remote management, directory provisioning, and SSO routes alongside
`/v1/oidc/exchange`:

- **Admin API (`/v1/admin/*`)**: Requires an operator mTLS client certificate
  (`operator-credentials.conf`) or a scoped admin bearer token
  (`PQVCS_ADMIN_TOKEN`). Supports repository registration, OIDC configuration
  (`PUT /v1/admin/oidc`), SAML 2.0 SP configuration (`PUT /v1/admin/saml`),
  user revocation, and SIEM audit export.
- **SCIM 2.0 Directory (`/scim/v2/*`)**: Accepts a scoped SCIM bearer token
  (`PQVCS_SCIM_TOKEN`) or operator mTLS certificate for full RFC 7643/7644
  IdP directory synchronization:
  - Discovery: `GET /scim/v2/ServiceProviderConfig`, `/scim/v2/ResourceTypes`,
    `/scim/v2/Schemas`
  - Users CRUD: `GET`/`POST /scim/v2/Users` and
    `GET`/`PUT`/`PATCH`/`DELETE /scim/v2/Users/{id}` with pre-provisioning
    before first login, seat-quota enforcement, profile updates, immediate
    offboarding (`active: false` or `DELETE` revokes active mTLS leaf digests
    and blocks fresh logins), and reactivation (`active: true` restores login
    eligibility).
  - Groups CRUD: `GET`/`POST /scim/v2/Groups` and
    `GET`/`PUT`/`PATCH`/`DELETE /scim/v2/Groups/{id}`; synced SCIM group
    memberships are automatically merged into `HostedGrant` RBAC resolution
    for both OIDC and SAML logins.
- **Native SAML 2.0 Service Provider (`/v1/saml/*`)**:
  - `GET /v1/saml/metadata`: Serves signed-in-config SAML 2.0 SP XML metadata
    (`application/samlmetadata+xml`).
  - `GET /v1/saml/login`: Initiates SP-initiated HTTP-Redirect `AuthnRequest`
    SSO against the configured corporate IdP (Okta, Microsoft Entra ID,
    Keycloak, etc.).
  - `POST /v1/saml/acs`: Verifies XML-DSig signatures (RSA-SHA256/384/512,
    ECDSA-P256/P384) with XXE, XSW, and assertion-ID replay protection, checks
    SCIM user active status and license seat quotas, resolves OIDC/SAML + SCIM
    group RBAC grants, and mints short-lived per-user mTLS credentials.
- **SIEM Push Forwarder**: Configure `audit.siemPush.webhookUrl`, optional
  `audit.siemPush.format` (`raw`, `splunk_hec`, or `datadog`; auto-selects
  `splunk_hec` when the webhook path ends with `/services/collector/event`), and
  optional `audit.siemPush.existingAuthSecret` so newly appended SHA-384 chained
  audit records (including all SCIM mutations and SAML logins/config updates)
  are pushed automatically over persistent TLS 1.3 keep-alive connections with
  durable offset tracking, exponential backoff retry, and local dead-letter
  isolation for non-retryable 4xx rejections.
- **Metrics & Deep Readiness (`/metrics`, `/readyz`, `/healthz`)**: Exposes
  Prometheus text metrics (`text/plain; version=0.0.4`) on `GET /metrics`
  (annotated for scraping via `metrics.prometheusScrape`), fast liveness on
  `GET /healthz`, and cached dependency readiness checks (offline license,
  PostgreSQL reachability, and SIEM forwarder health/lag) on `GET /readyz`.

```sh
# 1. Register an additional repository remotely (no kubectl exec required)
pqvcs-appliance repo-add \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --target refs/heads/main

# 2. Update OIDC configuration remotely
pqvcs-appliance oidc-configure \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --issuer https://idp.example.com \
  --audience ordinality-appliance \
  --jwks-uri https://idp.example.com/.well-known/jwks.json \
  --group-binding "engineering=enrolled-reader,evidence-writer"

# 2b. Or configure native SAML 2.0 Service Provider remotely
pqvcs-appliance saml-configure \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --sp-entity-id https://appliance.internal.example.com/v1/saml/metadata \
  --acs-url https://appliance.internal.example.com:8448/v1/saml/acs \
  --idp-entity-id https://idp.example.com/saml/metadata \
  --idp-sso-url https://idp.example.com/saml/sso \
  --idp-cert-file ./idp-signing.pem \
  --group-binding "engineering=enrolled-reader,evidence-writer"

# 3. Revoke an individual developer's mTLS credentials remotely
pqvcs-appliance user-revoke \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --subject alice@example.com

# 4. Query/export structured SIEM JSONL audit logs remotely
pqvcs-appliance audit-export \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --output ./siem-events.jsonl

# 5. Enable real-time SIEM webhook push and SCIM 2.0 offboarding on an existing release
helm upgrade ordinality deploy/helm/ordinality-appliance \
  --namespace ordinality-system \
  --reuse-values \
  --set admin.existingTokenSecret="ordinality-admin-tokens" \
  --set audit.siemPush.webhookUrl="https://siem.example.com/services/collector/event" \
  --set audit.siemPush.format="splunk_hec" \
  --set audit.siemPush.existingAuthSecret="ordinality-siem-auth"
```

> **Declarative or first-time installs:** Instead of `--reuse-values`, pass
> `-f values.yaml` (or explicit `postgres.password` / `postgres.existingSecret`
> and `license.existingSecret` / `license.inlineText` /
> `license.localEvaluationPilot=true` flags) with `helm upgrade --install`.

> **Local recovery:** `--appliance-dir /var/lib/ordinality` remains supported
> for emergency offline recovery when the HTTPS endpoint is unavailable.

## Read-Only Diagnostics & Support Bundles

`pqvcs-appliance doctor` and `pqvcs-appliance bugreport` are permanently
unlocked read-only diagnostic commands—they inspect appliance config, IAM,
license state, TLS certificates, and readiness without requiring an active
license:

```sh
# Run read-only diagnostics against the mounted appliance directory
# (add --json for machine-readable output or --strict to fail on warnings/errors):
kubectl -n ordinality-system exec deploy/ordinality-hosted-service -- \
  pqvcs-appliance doctor \
    --appliance-dir /var/lib/ordinality

# Generate a redacted Markdown (or --json) support bundle for incident triage:
kubectl -n ordinality-system exec deploy/ordinality-hosted-service -- \
  pqvcs-appliance bugreport \
    --appliance-dir /var/lib/ordinality \
    --output /tmp/appliance-bugreport.md
```

## Security Posture

- Production installs run in single-tenant self-hosted mode
  (`deploymentMode = self-hosted-single-tenant`); opt-in non-production
  `license.localEvaluationPilot=true` installs use
  `deploymentMode = self-hosted-local-evaluation`.
- Runs as non-root UID/GID `1001` with `allowPrivilegeEscalation: false` and all
  Linux capabilities dropped.
- All `.ocp` change proofs remain independently verifiable offline with
  `ord proof verify` even if the cluster is offline or decommissioned.
