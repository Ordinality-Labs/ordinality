//! Self-serve licensing web portal UI served at `GET /`.

/// Returns the self-contained HTML/CSS/JS self-serve licensing portal page.
pub const PORTAL_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Ordinality Self-Serve Offline Licensing Portal</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-alt: #19233d;
    --border: #263459;
    --text: #e6ecf8;
    --muted: #98a6c4;
    --accent: #4f8cff;
    --accent-hover: #3b78eb;
    --ok: #22c55e;
    --warn: #f59e0b;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: linear-gradient(180deg, #0b1020 0%, #0f172a 100%);
    color: var(--text);
    line-height: 1.5;
  }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 36px 24px 56px; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 28px;
  }
  .badge {
    display: inline-block;
    font-size: 12px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    background: rgba(34, 197, 94, 0.14);
    color: #86efac;
    border: 1px solid rgba(34, 197, 94, 0.35);
    white-space: nowrap;
  }
  h1 { margin: 0 0 6px; font-size: 26px; letter-spacing: -0.02em; }
  .subtitle { margin: 0; color: var(--muted); font-size: 14px; max-width: 680px; }
  .tiers {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 16px;
    margin-bottom: 28px;
  }
  .tier-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px;
  }
  .tier-card.featured {
    border-color: var(--accent);
    background: linear-gradient(180deg, rgba(79,140,255,0.12), var(--panel));
  }
  .tier-name { font-weight: 700; font-size: 16px; margin: 0 0 4px; }
  .tier-price { font-size: 22px; font-weight: 700; margin: 4px 0 8px; }
  .tier-price span { font-size: 13px; color: var(--muted); font-weight: 400; }
  .tier-list { margin: 0; padding-left: 18px; color: var(--muted); font-size: 13px; }
  .grid { display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 20px; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 22px;
  }
  h2 { margin: 0 0 14px; font-size: 17px; }
  label { display: block; font-size: 13px; color: var(--muted); margin: 12px 0 5px; }
  input, select {
    width: 100%;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--panel-alt);
    color: var(--text);
    font-size: 14px;
  }
  input.mono { font-family: var(--mono); }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .price-bar {
    margin-top: 16px;
    padding: 12px 14px;
    border-radius: 8px;
    background: rgba(79, 140, 255, 0.1);
    border: 1px solid rgba(79, 140, 255, 0.3);
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 14px;
  }
  button {
    margin-top: 16px;
    width: 100%;
    padding: 12px 16px;
    border: 0;
    border-radius: 8px;
    background: var(--accent);
    color: #fff;
    font-weight: 600;
    font-size: 14px;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  pre {
    background: #090d1a;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    overflow-x: auto;
    font-family: var(--mono);
    font-size: 12px;
    color: #cbd5e1;
  }
  .note { font-size: 12px; color: var(--muted); margin-top: 10px; }
  @media (max-width: 820px) {
    .tiers, .grid, .row { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Ordinality Self-Serve Offline Licensing</h1>
      <p class="subtitle">
        Mint vendor-signed ML-DSA-87 <code>license.txt</code> files bound to your appliance
        <code>team_id_hex</code> in under 5 minutes. Self-hosted appliances stay 100% offline with
        zero outbound network calls or phone-home telemetry.
      </p>
    </div>
    <span class="badge">100% Offline ML-DSA-87</span>
  </header>

  <section class="tiers">
    <div class="tier-card">
      <div class="tier-name">Pilot Trial (<code>enterprise-pilot</code>)</div>
      <div class="tier-price">$0 <span>/ 30 days</span></div>
      <ul class="tier-list">
        <li>Up to 25 active OIDC seats &amp; 25 repos</li>
        <li>Instant ML-DSA-87 signed <code>license.txt</code></li>
        <li>Rate-limited per tenant &amp; requester</li>
      </ul>
    </div>
    <div class="tier-card featured">
      <div class="tier-name">Team (<code>team</code>)</div>
      <div class="tier-price">$49 <span>/ seat / month (billed annually)</span></div>
      <ul class="tier-list">
        <li>Up to 50 active OIDC seats &amp; 50 repos</li>
        <li>Witness, Backup Custody, Audit, Policy</li>
        <li>Self-serve seat-expansion renewals</li>
      </ul>
    </div>
    <div class="tier-card">
      <div class="tier-name">Enterprise (<code>enterprise</code>)</div>
      <div class="tier-price">$99 <span>/ seat / month or custom</span></div>
      <ul class="tier-list">
        <li>50+ seats &amp; custom repository limits</li>
        <li>Includes <code>enterprise-sla-support</code></li>
        <li>Contact <code>enterprise@ordinality-labs.org</code></li>
      </ul>
    </div>
  </section>

  <section class="grid">
    <div class="card">
      <h2>Issue or Upgrade Offline License</h2>
      <label for="mode">Order Type</label>
      <select id="mode" onchange="updatePrice()">
        <option value="team">Team License ($49/seat/month, annual)</option>
        <option value="renewal">Team Seat-Expansion Renewal ($49/seat/month)</option>
        <option value="pilot">30-Day Pilot Trial ($0, instant)</option>
      </select>

      <label for="tenant">Appliance Tenant ID (<code>team_id_hex</code>, 32 lowercase hex chars)</label>
      <input id="tenant" class="mono" placeholder="0123456789abcdef0123456789abcdef" maxlength="32" />

      <label for="email">Technical / Billing Email</label>
      <input id="email" type="email" placeholder="platform@example.com" />

      <div class="row">
        <div>
          <label for="seats">Active OIDC Seats (<code>max_seats</code>)</label>
          <input id="seats" type="number" min="1" max="50" value="20" oninput="updatePrice()" />
        </div>
        <div>
          <label for="repos">Repositories (<code>max_repos</code>)</label>
          <input id="repos" type="number" min="1" max="50" value="25" />
        </div>
      </div>

      <div class="price-bar">
        <span>Estimated Total</span>
        <strong id="total">$11,760 / year (20 seats)</strong>
      </div>

      <button type="button" onclick="submitOrder()">Generate Signed license.txt</button>
      <p class="note" id="status">
        Signing key is isolated in the Ordinality ML-DSA-87 signing enclave. Read-only audit
        inspection, <code>pqvcs-appliance export</code>, and offline <code>ord proof verify</code>
        remain permanently unlocked across all tiers.
      </p>
    </div>

    <div class="card">
      <h2>Zero-Downtime Appliance Activation</h2>
      <p class="note" style="margin-top:0">
        Replace <code>/var/lib/ordinality/license.txt</code> on your running appliance. The
        production service and enterprise daemons validate the ML-DSA-87 signature and hot-reload
        automatically (or on <code>SIGHUP</code>) with zero restarts:
      </p>
      <pre>cp license.txt /var/lib/ordinality/license.txt
# Optional immediate reload signal:
kill -HUP $(pidof pqvcs-m8-production-service)

# Verify active seats, repos, and expiry remotely:
curl -sS -H "Authorization: Bearer $OPERATOR_TOKEN" \
  https://appliance.internal:8448/v1/admin/license-status</pre>
      <h2 style="margin-top:18px">Issued License Output</h2>
      <pre id="output"># Your signed pqvcs/appliance-license/v1 license.txt will appear here.</pre>
    </div>
  </section>
</div>
<script>
function updatePrice() {
  const mode = document.getElementById('mode').value;
  const seats = Math.max(1, parseInt(document.getElementById('seats').value || '1', 10));
  const totalEl = document.getElementById('total');
  if (mode === 'pilot') {
    totalEl.textContent = '$0 / 30-day evaluation';
  } else {
    const annual = seats * 49 * 12;
    totalEl.textContent = '$' + annual.toLocaleString() + ' / year (' + seats + ' seats)';
  }
}
async function submitOrder() {
  const mode = document.getElementById('mode').value;
  const tenant = document.getElementById('tenant').value.trim();
  const email = document.getElementById('email').value.trim();
  const seats = parseInt(document.getElementById('seats').value || '1', 10);
  const repos = parseInt(document.getElementById('repos').value || '1', 10);
  const statusEl = document.getElementById('status');
  const outEl = document.getElementById('output');
  try {
    if (mode === 'pilot') {
      const res = await fetch('/api/v1/pilot/issue', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({tenant_id_hex: tenant, client_key: email || 'web-ui', max_seats: seats, max_repos: repos})
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Pilot issuance failed');
      outEl.textContent = data.license_text;
      statusEl.textContent = 'Issued 30-day Pilot license (ML-DSA-87 verified).';
    } else {
      const res = await fetch('/api/v1/checkout/team', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({tenant_id_hex: tenant, customer_email: email, max_seats: seats, max_repos: repos, is_renewal: mode === 'renewal'})
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Checkout creation failed');
      outEl.textContent = JSON.stringify(data, null, 2);
      statusEl.textContent = 'Checkout session created (' + data.session_id + '). Complete payment to unlock license download.';
    }
  } catch (err) {
    statusEl.textContent = 'Error: ' + err.message;
  }
}
</script>
</body>
</html>
"##;
