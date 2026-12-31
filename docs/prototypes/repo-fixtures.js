/* Repository-scoped local JSON fixture sets for the 10-view Ordinality desktop workbench.
 * Covers `my-team/app-repo@main`, `my-team/app-repo@feat/auth-v2`, and `my-team/core-sdk@main`
 * across all 9 views managed by `app.js`.
 * Strictly uses post-migration `ord` / `.ord` / `refs/ord/` / `ord-change` naming,
 * shipped ML-DSA-87 + ECDSA P-384 + SHA-384 primitives, and local-first preview honesty.
 */
(function (global) {
  'use strict';

  var base = global.ORD_FIXTURES;
  if (!base) return;

  function makeProofBundle(cfg) {
    return {
      bundleId: cfg.bundleId,
      filePath: '.ord/proofs/' + cfg.bundleId + '.ocp',
      changeId: cfg.changeId,
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: cfg.warrantScope,
      warrantScopePaths: [cfg.warrantScope],
      touchedPaths: cfg.touchedPaths,
      defaultOutOfScopePath: cfg.outOfScopePath,
      signer: cfg.signer,
      parent: cfg.parent,
      parentObjectId: cfg.parentObjectId,
      mode: 'airgapped / offline',
      treeDigest: cfg.treeDigest,
      corruptedDigest: cfg.corruptedDigest,
      envelopeBytes: cfg.envelopeBytes || 2420,
      recordedAt: cfg.recordedAt || '2026-12-23T15:52:10Z',
      acwId: cfg.acwId,
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (global.OrdCliBuilders ? global.OrdCliBuilders.formatEnvelopeBoundsDetail(cfg.envelopeBytes || 2420) : (cfg.envelopeBytes || 2420) + ' bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key ' + cfg.signer },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches working-copy snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within ' + cfg.warrantScope },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent ' + cfg.parent.split('..')[0] + ' present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: {
          bundle_id: cfg.bundleId,
          proof_digest: cfg.treeDigest,
          repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d',
          change_id: cfg.changeId,
          proposal_digest: cfg.treeDigest,
          warrant_id: cfg.acwId || null
        },
        evidence_statuses: {
          repository: 'present_unverified',
          proposal: 'present_unverified',
          policy: 'present_unverified',
          warrant: 'present_unverified',
          authorization: 'present_unverified',
          integration: 'present_unverified',
          durability: 'present_unverified',
          publication: 'present_unverified'
        },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: [cfg.warrantScope] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: cfg.treeDigest, ordinal_head: cfg.parentObjectId, reread: true, producer_status: 'published' },
        first_refusal: null
      }
    };
  }

  /* ── 1. my-team/app-repo@main Action Log metadata (attaches to base) ── */
  base.defaultRevId = '4091';
  base.changeToActionId = {
    'ord-change-4b20': '4092',
    'ord-change-1b04': '4092',
    'ord-change-4092': '4092',
    'ord-change-3e90': '4091',
    'ord-change-4091': '4091',
    'ord-change-7c1b': '4090',
    'ord-change-4090': '4090'
  };
  global.ORD_FIXTURES_HELPERS = { makeProofBundle: makeProofBundle };
  global.ORD_FIXTURES_BY_REPO = {
    'my-team/app-repo@main': base
  };
})(window);
