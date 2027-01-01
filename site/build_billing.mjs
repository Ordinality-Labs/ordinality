import { normalizeBillingOrigin } from './handler.mjs';

const DEFAULT_BILLING_ORIGIN = 'https://billing.ordinality.dev';

export function resolveBillingConfig(env = process.env) {
  const rawBillingOrigin = env.ORD_BILLING_ORIGIN;
  const billingOrigin = normalizeBillingOrigin(
    rawBillingOrigin?.trim()
      ? rawBillingOrigin
      : (env.ORD_BILLING_ENABLED === '1' ? DEFAULT_BILLING_ORIGIN : '')
  );
  const billingMode = billingOrigin ? 'live' : 'preview';
  return { billingOrigin, billingMode };
}

export function applyBillingPlaceholders(html, { billingMode, billingOrigin, escapeHtmlAttr }) {
  const isLiveBilling = billingMode === 'live';
  return html
    .replaceAll('{{billing_mode}}', billingMode)
    .replaceAll('{{billing_api}}', escapeHtmlAttr(billingOrigin))
    .replaceAll('{{preview_gate_hidden}}', isLiveBilling ? ' hidden' : '')
    .replaceAll('{{live_forms_hidden}}', isLiveBilling ? '' : ' hidden')
    .replaceAll(
      '{{pilot_trial_feature}}',
      isLiveBilling
        ? 'Automated 30-day ML-DSA-87 signed trial license'
        : 'Local evaluation bootstrap or email-requested ML-DSA-87 signed Pilot license'
    )
    .replaceAll('{{team_card_eyebrow}}', isLiveBilling ? 'Self-serve annual' : 'Preview contact &middot; annual')
    .replaceAll(
      '{{team_checkout_feature}}',
      isLiveBilling
        ? 'Instant Stripe Checkout &amp; self-serve seat expansion'
        : 'Interactive seat estimator &amp; email-assisted signed <code>license.txt</code> requests'
    )
    .replaceAll('{{team_card_cta}}', isLiveBilling ? 'Configure Team plan' : 'Estimate Team seats');
}
