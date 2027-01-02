import assert from 'node:assert/strict';

const REQUIRED_CLI_PLACEHOLDERS = [
  '`ord proof verify <proof.ocp> --trust-anchors <dir>`',
  '`ord agent --scope <glob> -- <cmd>`',
  '`ord undo --run <run-id> --dry-run`'
];

const REQUIRED_RESOLVED_ANCHOR_PATHS = [
  '/try/#build',
  '/pricing/#pilot-trial',
  '/pricing/#pricing-configurator',
  '/docs/#workbench-views'
];

const PREVIEW_ONLY_ANCHOR_PATHS = [
  '/portal/#offline-license-install'
];

const ALWAYS_HIDDEN_STRINGS = [
  'Signed Pilot license ready',
  'Reset filter',
  'Email verification code',
  'Resend code',
  'Try probe',
  'JavaScript is disabled',
  'Run fixture'
];

const PREVIEW_HIDDEN_BILLING_STRINGS = [
  'Continue to Stripe Checkout',
  'Send verification code',
  'Open Stripe Customer Portal'
];

const LIVE_HIDDEN_PREVIEW_STRINGS = [
  'Self-serve checkout is currently in preview contact mode',
  'Automated online Pilot issuance is disabled during preview mode',
  'Online License Portal sign-in is disabled during preview mode'
];

export function collectLlmsDiscoveryErrors(path, text, { origin = 'https://ordinality.dev', billingMode = 'preview' } = {}) {
  const errors = [];
  const label = `GET ${path}`;
  if (!/^# Ordinality\b/.test(text)) {
    errors.push(`${label}: missing # Ordinality heading`);
  }
  if (text.includes('/404.html')) {
    errors.push(`${label}: must not include /404.html`);
  }
  if (/\{\{\w+\}\}/.test(text)) {
    errors.push(`${label}: unresolved template placeholder found`);
  }
  if (!text.includes(`${origin}/try/`)) {
    errors.push(`${label}: missing /try/ link`);
  }
  if (/@@(?:CODEBLOCK|INLINECODE)_\d+@@/.test(text)) {
    errors.push(`${label}: leaked internal code placeholder token`);
  }

  const outsideFencedCode = text.replace(/```[\s\S]*?```/g, '');
  const undecodedEntity = outsideFencedCode.match(/&[a-zA-Z]+;/);
  if (undecodedEntity) {
    errors.push(`${label}: undecoded HTML entity ${undecodedEntity[0]}`);
  }
  const relativeAnchor = outsideFencedCode.match(/\]\(#[^)]*\)/);
  if (relativeAnchor) {
    errors.push(`${label}: unresolved fragment-only Markdown link ${relativeAnchor[0]}`);
  }

  if (/\/blob\/[^/\s)]+\/docs\//.test(text)) {
    if (!/\/blob\/[^/\s)]+\/docs\/README\.md/.test(text)) {
      errors.push(`${label}: missing resolved docs/README.md URL in repo-blob mode`);
    }
    if (/\/blob\/[^/\s)]+\/docs\/index\.md/.test(text)) {
      errors.push(`${label}: raw docs/index.md URL found in repo-blob mode`);
    }
  }

  if (path === '/llms.txt') {
    for (const needle of [
      'sidecars/ord-tui/README.md',
      'sidecars/ord-mcp/README.md',
      'editors/vscode/README.md',
      'editors/neovim/README.md',
      'actions/sign/README.md',
      'actions/verify-proof/README.md',
      'actions/verify-provenance/README.md',
      'examples/parallel-agents-demo/README.md',
      'examples/ci',
      'deploy/appliance/README.md',
      'deploy/helm/ordinality-appliance/README.md',
      'LICENSE-COMMERCIAL',
      'SUPPORT.md'
    ]) {
      if (!text.includes(needle)) {
        errors.push(`${label}: missing repository surface reference ${needle}`);
      }
    }
  } else if (path === '/llms-full.txt') {
    if (!text.includes('## Ordinality Workbench')) {
      errors.push(`${label}: missing ## Ordinality Workbench section`);
    }
    if (!text.includes(`URL: ${origin}/workbench/`)) {
      errors.push(`${label}: missing URL: ${origin}/workbench/ in workbench section`);
    }
    for (const cli of REQUIRED_CLI_PLACEHOLDERS) {
      if (!text.includes(cli)) {
        errors.push(`${label}: missing intact CLI placeholder command ${cli}`);
      }
    }
    for (const anchorPath of REQUIRED_RESOLVED_ANCHOR_PATHS) {
      const fullUrl = `${origin}${anchorPath}`;
      if (!text.includes(fullUrl)) {
        errors.push(`${label}: missing resolved canonical anchor ${fullUrl}`);
      }
    }
    for (const hiddenText of ALWAYS_HIDDEN_STRINGS) {
      if (text.includes(hiddenText)) {
        errors.push(`${label}: leaked hidden UI text ${JSON.stringify(hiddenText)}`);
      }
    }
    if (/Try probe[^\n|]*Text JSON/.test(text)) {
      errors.push(`${label}: leaked hidden .probe-readout Text JSON suffix`);
    }
    if (billingMode === 'preview') {
      for (const anchorPath of PREVIEW_ONLY_ANCHOR_PATHS) {
        const fullUrl = `${origin}${anchorPath}`;
        if (!text.includes(fullUrl)) {
          errors.push(`${label}: missing resolved canonical anchor ${fullUrl}`);
        }
      }
      for (const hiddenBilling of PREVIEW_HIDDEN_BILLING_STRINGS) {
        if (text.includes(hiddenBilling)) {
          errors.push(`${label}: leaked preview-hidden billing text ${JSON.stringify(hiddenBilling)}`);
        }
      }
      if (!text.includes('pqvcs-appliance bootstrap --local-evaluation-pilot')) {
        errors.push(`${label}: missing preview-mode local evaluation pilot bootstrap command`);
      }
    } else {
      for (const liveBilling of PREVIEW_HIDDEN_BILLING_STRINGS) {
        if (!text.includes(liveBilling)) {
          errors.push(`${label}: missing live billing text ${JSON.stringify(liveBilling)}`);
        }
      }
      for (const previewNotice of LIVE_HIDDEN_PREVIEW_STRINGS) {
        if (text.includes(previewNotice)) {
          errors.push(`${label}: leaked live-hidden preview notice ${JSON.stringify(previewNotice)}`);
        }
      }
    }
  }

  return errors;
}

export function assertLlmsDiscovery(path, text, options = {}) {
  const errors = collectLlmsDiscoveryErrors(path, text, options);
  assert.deepEqual(errors, [], errors.join('\n'));
}
