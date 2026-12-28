# Ordinality Self-Serve Offline Licensing Portal

External self-serve licensing web portal, payment processor integration, and
isolated ML-DSA-87 signing service for self-hosted Ordinality appliances.

> **Offline appliance boundary:** This service runs strictly externally.
> Self-hosted Ordinality appliances remain **100% offline** with zero outbound
> network calls or phone-home telemetry to this portal.

## Capabilities

- **Instant 30-day Pilot trials (`POST /api/v1/pilot/issue`):** Mints
  vendor-signed ML-DSA-87 `enterprise-pilot` `license.txt` files bound to the
  customer's 32-character hex `tenant_id` (`team_id_hex`), with sliding-window
  per-tenant and per-client rate limiting (`429 Too Many Requests` /
  `ERR_PORTAL_RATE_LIMITED`).
- **Paid Team licenses & seat-expansion renewals (`POST /api/v1/checkout/team`,
  `POST /api/v1/webhooks/payment`, `POST /api/v1/licenses/issue`):** Calculates
  $49/seat/month annual Team pricing, verifies Stripe-compatible HMAC-SHA256
  payment webhook signatures (`Stripe-Signature`) in constant time, and mints
  ML-DSA-87 `team` `license.txt` files with the four Team entitlements
  (`multi-witness-orchestration`, `backup-custody-daemons`,
  `compliance-audit-bundles`, `policy-publishing`, excluding
  `enterprise-sla-support`).
- **Isolated signing boundary (`SigningEnclave`):** Separates the web/payment
  layer from the ML-DSA-87 vendor signing key via the `SigningEnclave` trait so
  deployments can run the signer behind a dedicated out-of-process signing
  boundary without exposing raw key material to the web tier (this sidecar
  ships a software `LocalKeyEnclave` implementation and does not include native
  hardware key-store drivers).

## Local Development

```sh
cargo run --manifest-path sidecars/license-portal/Cargo.toml -- \
  --bind 127.0.0.1:8090 \
  --ephemeral-dev-key
```

Then open `http://127.0.0.1:8090/` in a browser.
