/* Rehearsal Matrix local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
  rehearsal: {
    base: 'main',
    bases: {
      main: {
        head: 'sha384:4a91e0c8f2a1d3b0917e44c2',
        tree: 'sha384:9f2e10a4c8b133e2801f55a9'
      },
      'release/1.4': {
        head: 'sha384:72b09f3e55c08a19b2d04e67',
        tree: 'sha384:72b09f3e55c08a19b2d04e67'
      }
    },
    overlayCapMib: 64,
    candidates: [
      {
        id: '#4091',
        name: 'auth-leeway',
        source: 'local',
        head: 'sha384:4091a8c2f3e190b7d411c20e',
        base: 'main',
        state: 'ready',
        availability: 'available',
        overlayMib: 4,
        selected: true,
        reason: null,
        next_step: null
      },
      {
        id: '#4093',
        name: 'pr-118-oauth',
        source: 'local',
        head: 'sha384:4093b1d7a9c281e5f022d31f',
        base: 'main',
        state: 'ready',
        availability: 'available',
        overlayMib: 5,
        selected: true,
        reason: null,
        next_step: null
      },
      {
        id: '#4094',
        name: 'pr-121-audit',
        source: 'local',
        head: 'sha384:4094c4e8b2d392f6a133e420',
        base: 'main',
        state: 'ready',
        availability: 'available',
        overlayMib: 3,
        selected: true,
        reason: null,
        next_step: null
      },
      {
        id: '#4095',
        name: 'pr-124-sync',
        source: 'github',
        head: null,
        base: 'main',
        state: 'missing head',
        availability: 'unavailable',
        overlayMib: 0,
        selected: false,
        reason: 'head commit is not present in local .git or .ord object store',
        next_step: 'git fetch origin pull/124/head'
      }
    ],
    pairMatrix: {
      '#4091|#4093': {
        a: '#4091',
        b: '#4093',
        class: 'conflict',
        shared_paths: ['src/auth/token.rs'],
        conflicts: [
          {
            path: 'src/auth/token.rs',
            kind: 'content',
            line: 15,
            leftLabel: '#4091 (auth-leeway)',
            leftCode: 'let leeway = Duration::seconds(15);',
            rightLabel: '#4093 (pr-118-oauth)',
            rightCode: 'let leeway = Duration::seconds(30);'
          }
        ],
        error: null
      },
      '#4091|#4094': {
        a: '#4091',
        b: '#4094',
        class: 'clean_disjoint',
        shared_paths: [],
        conflicts: [],
        error: null
      },
      '#4093|#4094': {
        a: '#4093',
        b: '#4094',
        class: 'clean_overlap',
        shared_paths: ['src/audit/events.rs'],
        conflicts: [],
        error: null
      }
    }
  }
  };
  if (typeof global.ORD_REGISTER_BASE_FIXTURE === 'function') {
    global.ORD_REGISTER_BASE_FIXTURE(patch);
  } else if (global.ORD_FIXTURES) {
    Object.assign(global.ORD_FIXTURES, patch);
  }
})(window);
