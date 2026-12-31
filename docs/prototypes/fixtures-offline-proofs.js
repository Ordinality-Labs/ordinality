/* Offline Proofs local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
  proofBundles: [
    {
      bundleId: 'pcc_8f2a9c41',
      filePath: '.ord/proofs/pcc_8f2a9c41.ocp',
      changeId: 'ord-change-3e90',
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: 'src/auth/*',
      warrantScopePaths: ['src/auth/*'],
      touchedPaths: ['src/auth/token.rs', 'src/auth/clock.rs'],
      defaultOutOfScopePath: 'src/billing/charge.rs',
      signer: 'agent-runner-04',
      parent: '4a91e0c..8f2a',
      parentObjectId: 'obj_parent_4a91e0c',
      mode: 'airgapped / offline',
      treeDigest: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
      corruptedDigest: 'sha384:deadbeef991077d4910e22b38c1a5f90',
      envelopeBytes: 2840,
      recordedAt: '2026-12-21T15:52:10Z',
      acwId: 'acw_4092_8f2a',
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (window.OrdCliBuilders ? window.OrdCliBuilders.formatEnvelopeBoundsDetail(2840) : '2,840 bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key agent-runner-04' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches working-copy snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within src/auth/*' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 4a91e0c present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: { bundle_id: 'pcc_8f2a9c41', proof_digest: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: 'ord-change-3e90', proposal_digest: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', warrant_id: 'acw_4092_8f2a' },
        evidence_statuses: { repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified', warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified', durability: 'present_unverified', publication: 'present_unverified' },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: ['src/auth/*'] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', ordinal_head: 'obj_parent_4a91e0c', reread: true, producer_status: 'published' },
        first_refusal: null
      }
    },
    {
      bundleId: 'pcc_7c1b02e8',
      filePath: '.ord/proofs/pcc_7c1b02e8.ocp',
      changeId: 'ord-change-7c1b',
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: 'src/session/*',
      warrantScopePaths: ['src/session/*'],
      touchedPaths: ['src/session/store.rs'],
      defaultOutOfScopePath: 'src/billing/charge.rs',
      signer: 'agent-runner-04',
      parent: '4a91e0c..8f2a',
      parentObjectId: 'obj_parent_4a91e0c',
      mode: 'airgapped / offline',
      treeDigest: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04',
      corruptedDigest: 'sha384:bad0c0de881133e2801f55a91d2c7e04',
      envelopeBytes: 2412,
      recordedAt: '2026-12-21T15:48:03Z',
      acwId: 'acw_4092_7c1b',
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (window.OrdCliBuilders ? window.OrdCliBuilders.formatEnvelopeBoundsDetail(2412) : '2,412 bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key agent-runner-04' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches session snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within src/session/*' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 4a91e0c present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: { bundle_id: 'pcc_7c1b02e8', proof_digest: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04', repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: 'ord-change-7c1b', proposal_digest: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04', warrant_id: 'acw_4092_7c1b' },
        evidence_statuses: { repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified', warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified', durability: 'present_unverified', publication: 'present_unverified' },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: ['src/session/*'] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04', ordinal_head: 'obj_parent_4a91e0c', reread: true, producer_status: 'published' },
        first_refusal: null
      }
    },
    {
      bundleId: 'pcc_1b049a12',
      filePath: '.ord/proofs/pcc_1b049a12.ocp',
      changeId: 'ord-change-1b04',
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: 'README.md',
      warrantScopePaths: ['README.md'],
      touchedPaths: ['README.md'],
      defaultOutOfScopePath: 'src/billing/charge.rs',
      signer: 'human-local-4092',
      parent: '72b09f3..1b04',
      parentObjectId: 'obj_parent_72b09f3',
      mode: 'airgapped / offline',
      treeDigest: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88',
      corruptedDigest: 'sha384:00ff11ee55c08a19b2d04e67c1f33a88',
      envelopeBytes: 1980,
      recordedAt: '2026-12-21T15:20:41Z',
      acwId: 'human-direct-sign',
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (window.OrdCliBuilders ? window.OrdCliBuilders.formatEnvelopeBoundsDetail(1980) : '1,980 bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'local device key human-local-4092' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches synced tree 72b09f3e55c0' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'human direct operation within README.md' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 72b09f3 present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: { bundle_id: 'pcc_1b049a12', proof_digest: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88', repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: 'ord-change-1b04', proposal_digest: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88', warrant_id: null },
        evidence_statuses: { repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified', warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified', durability: 'present_unverified', publication: 'present_unverified' },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: ['README.md'] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88', ordinal_head: 'obj_parent_72b09f3', reread: true, producer_status: 'published' },
        first_refusal: null
      }
    }
  ]
  };
  if (typeof global.ORD_REGISTER_BASE_FIXTURE === 'function') {
    global.ORD_REGISTER_BASE_FIXTURE(patch);
  } else if (global.ORD_FIXTURES) {
    Object.assign(global.ORD_FIXTURES, patch);
  }
})(window);
