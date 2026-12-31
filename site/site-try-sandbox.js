function createTrySandboxEvaluator() {
  function createInitialSandboxState() {
    return {
      colocatedGit: true,
      nextRevNum: 4093,
      nextRunSeq: 1,
      head: 'rev_4092',
      branch: 'main',
      signer: 'device-key-01',
      signatureProfile: 'composite-mldsa87-p384',
      revisions: [
        { id: 'rev_4092', actor: 'Agent [8f2a]', signer: 'agent-runner-04', runId: '8f2a', message: 'Try line chart', paths: ['charts/Sales.tsx'], verified: true },
        { id: 'rev_4091', actor: 'You', signer: 'device-key-01', runId: null, message: 'Save dashboard', paths: ['charts/Sales.tsx'], verified: true }
      ],
      workingCopy: {
        modified: [],
        added: [{ path: 'toolbar/Export.tsx', added: 24, deleted: 0, author: 'human', diff: '+ A toolbar/Export.tsx (+24 -0)' }],
        conflicted: [{ path: 'src/auth/token.rs', hunks: 2, ours: '#4092', theirs: 'run 8f2a' }]
      },
      agentRuns: [
        { id: '8f2a', status: 'ended', actor: 'agent-runner-04', scope: ['charts/**'], paths: ['charts/Sales.tsx'], reverted: false }
      ],
      warrants: [
        { file: 'allowed.acw', runId: '8f2a', scope: ['charts/**'] }
      ],
      proofBundles: [
        { id: 'pcc_8f2a9c41', file: 'change.ocp', runId: '8f2a', warrant: 'allowed.acw', signer: 'agent-runner-04', allowed: ['charts/**'], changed: ['charts/Sales.tsx'], verified: true, protected: false }
      ],
      gitSyncedHead: 'rev_4092',
      gitDrift: 0,
      runCounter: 0
    };
  }

  let state = createInitialSandboxState();
  const agentRunIds = ['9b3c', 'a4d1', 'c7e2', 'd8f5', 'e1a9'];
  const agentEdits = [
    { path: 'charts/Sales.tsx', added: 3, deleted: 1, before: 'return <BarChart data={monthlySales} />;', after: 'return <LineChart data={monthlySales} showTrend />;' },
    { path: 'charts/Revenue.tsx', added: 8, deleted: 2, before: 'export const windowDays = 30;', after: 'export const windowDays = 90;' },
    { path: 'charts/Filters.tsx', added: 5, deleted: 1, before: 'return range.slice(0, 6);', after: 'return range.slice(0, 12);' }
  ];

  function latestActiveRun() {
    return state.agentRuns.find(r => !r.reverted) || state.agentRuns[0];
  }

  function workingCopySummary() {
    const m = state.workingCopy.modified.length;
    const a = state.workingCopy.added.length;
    const c = state.workingCopy.conflicted.length;
    if (m === 0 && a === 0 && c === 0) return 'Working copy: clean (0 modified, 0 conflicted)';
    return `Working copy: ${m} modified, ${a} added, ${c} conflicted`;
  }

  function evaluateCommand(cmd, execute) {
    if (execute) state.runCounter += 1;
    const run = latestActiveRun();
    const latestProof = state.proofBundles[0];

    switch (cmd) {
      case 'init': {
        if (execute) {
          state.colocatedGit = true;
          state.gitSyncedHead = state.head;
          state.gitDrift = 0;
        }
        return {
          status: execute ? 'clean · Git-colocated' : `preview · ${state.colocatedGit ? 'Git-colocated' : 'standalone'}`,
          diff: execute
            ? `Initialized Git-colocated repository in .ord/ beside .git/\n${workingCopySummary()}\nHEAD: ${state.head} (${state.signatureProfile})`
            : `Current repository mode: ${state.colocatedGit ? 'Git-colocated (.ord/ + .git/)' : 'standalone (.ord/)'}\nRun command to ensure Git colocation alongside .git/\nHEAD: ${state.head}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'init',
            ok: true,
            data: { repo_root: '.ord', colocated_git: state.colocatedGit, head: state.head, signature_profile: state.signatureProfile }
          }
        };
      }
      case 'init-no-git': {
        if (execute) {
          state.colocatedGit = false;
          state.gitDrift = 0;
          state.workingCopy.modified = [];
          state.workingCopy.added = [];
          state.workingCopy.conflicted = [];
        }
        return {
          status: execute ? `standalone · no .git (${state.head})` : `preview · ${state.colocatedGit ? 'Git-colocated' : 'standalone'}`,
          diff: execute
            ? `Initialized standalone repository in .ord/ (Git colocation disabled)\n${workingCopySummary()}\nHEAD: ${state.head} (${state.signatureProfile})`
            : `Current repository mode: ${state.colocatedGit ? 'Git-colocated' : 'standalone'}\nRun command to initialize standalone .ord/ without .git/ colocation.\nHEAD: ${state.head}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'init',
            ok: true,
            data: { repo_root: '.ord', colocated_git: state.colocatedGit, mode: state.colocatedGit ? 'colocated' : 'standalone', head: state.head, signature_profile: state.signatureProfile }
          }
        };
      }
      case 'status': {
        const modLines = state.workingCopy.modified.map(f => ` M ${f.path} (+${f.added} -${f.deleted}, ${f.author})`);
        const addLines = state.workingCopy.added.map(f => ` A ${f.path} (+${f.added} -${f.deleted}, ${f.author})`);
        const totalDirty = modLines.length + addLines.length;
        const diffLines = [...modLines, ...addLines];
        const firstMod = state.workingCopy.modified[0];
        const hunk = firstMod
          ? `\n\n@@ -14,2 +14,2 @@ ${firstMod.path}\n-  ${firstMod.before}\n+  ${firstMod.after}`
          : '';
        return {
          status: totalDirty > 0 ? `${totalDirty} pending · ${state.head}` : `clean · ${state.head}`,
          diff: `On branch ${state.branch} (HEAD ${state.head}, ${state.colocatedGit ? 'Git-colocated' : 'standalone'})\n` +
            (diffLines.length ? diffLines.join('\n') : 'Working copy: clean (0 modified, 0 added)') + hunk,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'status',
            ok: true,
            data: {
              head: state.head,
              colocated_git: state.colocatedGit,
              modified: state.workingCopy.modified.map(f => f.path),
              added: state.workingCopy.added.map(f => f.path),
              conflicted: state.workingCopy.conflicted.map(f => f.path)
            }
          }
        };
      }
      case 'save': {
        const pendingFiles = [
          ...state.workingCopy.added.map(f => ({ kind: 'A', path: f.path, added: f.added, deleted: f.deleted })),
          ...state.workingCopy.modified.map(f => ({ kind: 'M', path: f.path, added: f.added, deleted: f.deleted }))
        ];
        if (execute) {
          const newRev = `rev_${state.nextRevNum++}`;
          const savedPaths = pendingFiles.length ? pendingFiles.map(f => f.path) : ['toolbar/Export.tsx'];
          const savedSummary = pendingFiles.length
            ? pendingFiles.map(f => `+ ${f.kind} ${f.path} (+${f.added} -${f.deleted})`).join('\n')
            : '+ A toolbar/Export.tsx (+24 -0)';
          state.head = newRev;
          state.revisions.unshift({
            id: newRev,
            actor: 'You',
            signer: state.signer,
            runId: null,
            message: 'Add CSV export',
            paths: savedPaths,
            verified: true
          });
          state.workingCopy.modified = [];
          state.workingCopy.added = [];
          if (state.colocatedGit) state.gitDrift += 1;
          return {
            status: `saved · ${newRev}`,
            diff: `Recorded signed revision ${newRev} ("Add CSV export")\n${savedSummary}\n${workingCopySummary()}\nSigner: ${state.signer} (ML-DSA-87 + ECDSA P-384)`,
            json: {
              schema: 'ordinality.cli.v1',
              command: 'save',
              ok: true,
              data: {
                revision: newRev,
                head: state.head,
                message: 'Add CSV export',
                paths: savedPaths,
                working_copy_clean: state.workingCopy.modified.length === 0 && state.workingCopy.added.length === 0,
                signed: true
              }
            }
          };
        }
        const previewLines = pendingFiles.length
          ? pendingFiles.map(f => `  ${f.kind} ${f.path} (+${f.added} -${f.deleted})`).join('\n')
          : '  (working copy clean — click Run command to record a signed checkpoint)';
        return {
          status: `ready · ${pendingFiles.length} pending (HEAD ${state.head})`,
          diff: `Ready to record signed revision rev_${state.nextRevNum} ("Add CSV export")\n${previewLines}\n${workingCopySummary()}\nSigner: ${state.signer} (ML-DSA-87 + ECDSA P-384)`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'save',
            ok: true,
            data: {
              head: state.head,
              next_revision: `rev_${state.nextRevNum}`,
              pending_paths: pendingFiles.map(f => f.path),
              signed: true
            }
          }
        };
      }
      case 'restore': {
        const cleared = state.workingCopy.modified.length + state.workingCopy.added.length;
        if (execute) {
          state.workingCopy.modified = [];
          state.workingCopy.added = [];
        }
        return {
          status: execute ? `restored · ${state.head}` : `read-only · ${cleared} pending`,
          diff: execute
            ? `Restored working copy to ${state.head} (cleared ${cleared} uncommitted file(s))\n${workingCopySummary()}`
            : `Usage: ord restore [--from <REV>] [--force] [--dry-run] [--patch] [<PATH>...]\nRun command to restore ${cleared} pending working-copy file(s) back to ${state.head} (default --from @-).`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'restore',
            ok: true,
            data: { head: state.head, restored_count: execute ? cleared : 0, dry_run_supported: true, default_source: '@-' }
          }
        };
      }
      case 'log': {
        const rows = state.revisions.slice(0, 5).map(r =>
          `${r.id}  ${r.actor.padEnd(12)} ${r.message.padEnd(20)} (${r.paths.join(', ')})`
        );
        return {
          status: `${state.revisions.length} revisions · HEAD ${state.head}`,
          diff: rows.join('\n'),
          json: {
            schema: 'ordinality.cli.v1',
            command: 'log',
            ok: true,
            data: { head: state.head, revisions: state.revisions.map(r => r.id), total: state.revisions.length }
          }
        };
      }
      case 'who': {
        const matching = state.revisions.filter(r => r.paths.includes('charts/Sales.tsx'));
        const rows = matching.map(r =>
          `  ${r.id}  ${r.signer.padEnd(15)} ${(r.runId ? `run ${r.runId}` : 'human').padEnd(9)} ✓ composite sig`
        );
        return {
          status: `${matching.length} signers · Sales.tsx`,
          diff: `charts/Sales.tsx\n${rows.join('\n')}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'who',
            ok: true,
            data: {
              path: 'charts/Sales.tsx',
              signers: matching.map(r => ({ rev: r.id, signer: r.signer, run: r.runId, verified: r.verified }))
            }
          }
        };
      }
      case 'verify': {
        const total = state.revisions.length;
        return {
          status: `${total}/${total} intact · offline`,
          diff: `Checked ${total} signed revisions and ${total} SHA-384 tree digests offline (HEAD ${state.head}).\nAll signatures valid under local trust store.`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'verify',
            ok: true,
            data: { head: state.head, checked_revisions: total, invalid: 0, mode: 'offline' }
          }
        };
      }
      case 'agent': {
        if (execute) {
          const edit = agentEdits[(state.nextRunSeq - 1) % agentEdits.length];
          const newRunId = agentRunIds[(state.nextRunSeq - 1) % agentRunIds.length] || `r${state.nextRunSeq}f2`;
          state.nextRunSeq += 1;
          state.agentRuns.unshift({
            id: newRunId,
            status: 'ended',
            actor: 'agent-runner-04',
            scope: ['charts/**'],
            paths: [edit.path],
            reverted: false
          });
          const existing = state.workingCopy.modified.find(f => f.path === edit.path);
          if (existing) {
            existing.added += edit.added;
            existing.deleted += edit.deleted;
            existing.author = `run ${newRunId}`;
          } else {
            state.workingCopy.modified.push({
              path: edit.path,
              added: edit.added,
              deleted: edit.deleted,
              author: `run ${newRunId}`,
              before: edit.before,
              after: edit.after
            });
          }
          return {
            status: `run ${newRunId} · ${state.workingCopy.modified.length} modified`,
            diff: `Started delegated run ${newRunId} (agent-runner-04, scope: charts/**)\nCaptured working-copy edit:\n  M ${edit.path} (+${edit.added} -${edit.deleted})\n- ${edit.before}\n+ ${edit.after}`,
            json: null,
            jsonNotice: cliFixtures.agent.jsonNotice
          };
        }
        return {
          status: `ready · ${state.agentRuns.length} recorded run(s)`,
          diff: `Ready to launch delegated agent run under scope "charts/**"\nCurrent recorded runs: ${state.agentRuns.map(r => r.id).join(', ')}\n${workingCopySummary()}`,
          json: null,
          jsonNotice: cliFixtures.agent.jsonNotice
        };
      }
      case 'agent-list': {
        const rows = state.agentRuns.map(r =>
          `${r.id.padEnd(7)} ${(r.reverted ? 'undone' : r.status).padEnd(7)} ${r.actor.padEnd(16)} ${r.paths.join(', ')}`
        );
        return {
          status: `${state.agentRuns.length} recorded run(s)`,
          diff: `RUN ID  STATUS  ACTOR            PATHS\n${rows.join('\n')}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'agent list',
            ok: true,
            data: { runs: state.agentRuns.map(r => ({ id: r.id, status: r.reverted ? 'undone' : r.status, paths: r.paths })) }
          }
        };
      }
      case 'agent-show': {
        return {
          status: `run ${run.id} · ${run.paths.length} file(s)`,
          diff: `Run ${run.id} (${run.actor}, ${run.reverted ? 'undone' : run.status})\n  M ${run.paths.join(', ')}\nScope: ${run.scope.join(', ')}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'agent show',
            ok: true,
            data: { run_id: run.id, status: run.reverted ? 'undone' : run.status, scope: run.scope, files_changed: run.paths.length }
          }
        };
      }
      case 'undo': {
        const preservedPaths = state.workingCopy.added.map(f => f.path);
        const preservedLabel = preservedPaths.length ? preservedPaths.join(', ') : 'toolbar/Export.tsx (human save)';
        if (execute) {
          const targetRun = latestActiveRun();
          targetRun.reverted = true;
          state.workingCopy.modified = state.workingCopy.modified.filter(f => !targetRun.paths.includes(f.path));
          const undoRev = `rev_${state.nextRevNum++}`;
          state.head = undoRev;
          state.revisions.unshift({
            id: undoRev,
            actor: 'You',
            signer: state.signer,
            runId: null,
            message: `Selective undo run ${targetRun.id}`,
            paths: targetRun.paths,
            verified: true
          });
          if (state.colocatedGit) state.gitDrift += 1;
          return {
            status: 'dry-run · 1 revert',
            diff: `Selective undo plan for run ${targetRun.id} (dry-run -> applied ${undoRev}):\n  Reverts:   ${targetRun.paths.join(', ')}\n  Preserves: ${preservedLabel}\n${workingCopySummary()}`,
            json: {
              schema: 'ordinality.cli.v1',
              command: 'undo',
              ok: true,
              data: { dry_run: false, applied: true, head: state.head, run_id: targetRun.id, reverts: targetRun.paths, preserves: preservedPaths.length ? preservedPaths : ['toolbar/Export.tsx'] }
            }
          };
        }
        return {
          status: `dry-run · run ${run.id}`,
          diff: `Selective undo plan for run ${run.id} (dry-run):\n  Reverts:   ${run.paths.join(', ')}\n  Preserves: ${preservedLabel}\nClick Run command to apply selective undo.`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'undo',
            ok: true,
            data: { dry_run: true, applied: false, head: state.head, run_id: run.id, reverts: run.paths, preserves: preservedPaths.length ? preservedPaths : ['toolbar/Export.tsx'] }
          }
        };
      }
      case 'resolve': {
        const countBefore = state.workingCopy.conflicted.length;
        if (execute) {
          state.workingCopy.conflicted = [];
        }
        const remaining = state.workingCopy.conflicted;
        return {
          status: remaining.length ? `${remaining.length} conflict · ${remaining[0].path}` : '0 conflicts · resolved',
          diff: remaining.length
            ? `Conflicted paths:\n  ${remaining[0].path} (${remaining[0].hunks} hunks: Ours ${remaining[0].ours} vs Theirs ${remaining[0].theirs})\nClick Run command to mark resolved in sandbox.`
            : `Resolved ${countBefore} conflicted path(s).\n${workingCopySummary()}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'resolve',
            ok: true,
            data: { conflicted_paths: remaining.map(c => ({ path: c.path, hunks: c.hunks })), remaining: remaining.length }
          }
        };
      }
      case 'proof-verify': {
        return {
          status: `accepted · OK (${latestProof.file})`,
          diff: `Offline verification of ${latestProof.file} (${latestProof.id}):\n  Allowed: ${latestProof.allowed.join(', ')}\n  Changed: ${latestProof.changed.join(', ')}\n  Result:  ✓ Verified (ML-DSA-87 + ECDSA P-384, SHA-384 PASS)`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof verify',
            ok: true,
            data: { accepted: true, code: 'OK', bundle: latestProof.file, bundle_id: latestProof.id, scope_match: true }
          }
        };
      }
      case 'proof-warrant': {
        if (execute) {
          const warrantFile = `allowed-${state.warrants.length + 1}.acw`;
          state.warrants.unshift({ file: warrantFile, runId: run.id, scope: run.paths });
        }
        const activeWarrant = state.warrants[0];
        return {
          status: `warrant · ${activeWarrant.file}`,
          diff: execute
            ? `ord proof warrant --run ${activeWarrant.runId} --output ${activeWarrant.file}\nIssued device-signed warrant ${activeWarrant.file} for run ${activeWarrant.runId}\n  Allowed scope: ${activeWarrant.scope.join(', ')}\n  Total warrants: ${state.warrants.length}`
            : `Usage: ord proof warrant (--run <RUN_ID> | --latest) --output <PATH>\nActive warrant: ${activeWarrant.file} (run ${activeWarrant.runId})`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof warrant',
            ok: true,
            data: { output: activeWarrant.file, run_id: activeWarrant.runId, scope_globs: activeWarrant.scope, total_warrants: state.warrants.length }
          }
        };
      }
      case 'proof-create': {
        if (execute) {
          const num = state.proofBundles.length + 1;
          const file = `change-${num}.ocp`;
          const id = `pcc_${run.id}0${num}e4`;
          const warrant = state.warrants[0];
          const bundle = {
            id,
            file,
            runId: run.id,
            warrant: warrant.file,
            signer: run.actor,
            allowed: run.paths,
            changed: run.paths,
            verified: true,
            protected: false
          };
          state.proofBundles.unshift(bundle);
          return {
            status: `created · ${file}`,
            diff: `Composed portable proof bundle ${file} (${id}) from run ${run.id} + ${warrant.file}\n  SHA-384 tree digest attached · offline-verifiable\n  Total proof bundles: ${state.proofBundles.length}`,
            json: {
              schema: 'ordinality.cli.v1',
              command: 'proof create',
              ok: true,
              data: { bundle: file, bundle_id: id, run_id: run.id, warrant: warrant.file, total_bundles: state.proofBundles.length, head: state.head }
            }
          };
        }
        return {
          status: `ready · ${state.proofBundles.length} bundle(s)`,
          diff: `Ready to compose portable proof bundle from run ${run.id} + ${state.warrants[0].file}\nLatest bundle: ${latestProof.file} (${latestProof.id})\nClick Run command to generate a new .ocp bundle.`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof create',
            ok: true,
            data: { latest_bundle: latestProof.file, run_id: run.id, warrant: state.warrants[0].file, total_bundles: state.proofBundles.length }
          }
        };
      }
      case 'proof-show': {
        return {
          status: `bundle · ${latestProof.id}`,
          diff: `Bundle: ${latestProof.id} (${latestProof.file})\n  Signer:    ${latestProof.signer}\n  Scope:     ${latestProof.allowed.join(', ')}\n  Protected: ${latestProof.protected ? 'yes' : 'no'}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof show',
            ok: true,
            data: { bundle_id: latestProof.id, file: latestProof.file, signer: latestProof.signer, allowed: latestProof.allowed, protected: latestProof.protected }
          }
        };
      }
      case 'proof-protect': {
        if (execute) latestProof.protected = true;
        const outputPath = execute ? `${latestProof.file}.protected` : cliFixtures['proof-protect'].json.data.output_path;
        return {
          status: latestProof.protected ? `protected · ${latestProof.file}` : 'read-only · help',
          diff: execute
            ? `ord proof protect ${latestProof.file} --descriptor policy.json --reconciliation witness.json --evaluation-time 1735689600000 --trust-anchors signers --output ${outputPath}\nWrapped ${latestProof.file} (${latestProof.id}) as policy-checked protected v2 proof.\nLocal-only composition complete (0 network calls).`
            : cliFixtures['proof-protect'].diff,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof protect',
            ok: true,
            data: {
              output_path: outputPath,
              bytes_written: 4096,
              evaluation_time: 1735689600000,
              strict_witness: true
            }
          }
        };
      }
      case 'config': {
        return cliFixtures.config;
      }
      case 'version': {
        return cliFixtures.version;
      }
      case 'git-colocate': {
        if (execute) {
          state.colocatedGit = true;
        }
        return {
          status: state.colocatedGit ? '.ord <-> .git linked' : 'standalone · unlinked',
          diff: state.colocatedGit
            ? `Colocated .ord/ with existing .git/ repository.\nTracked refs/heads/${state.branch} (divergent imports park under refs/ord/parked/<branch>/<n>)`
            : 'Repository is currently standalone (.ord/ only).\nClick Run command to colocate with .git/.',
          json: {
            schema: 'ordinality.cli.v1',
            command: 'git colocate',
            ok: true,
            data: { colocated: state.colocatedGit, tracked_refs: state.colocatedGit ? [`refs/heads/${state.branch}`] : [] }
          }
        };
      }
      case 'git-sync': {
        if (execute && state.colocatedGit) {
          state.gitSyncedHead = state.head;
          state.gitDrift = 0;
        }
        return {
          status: state.colocatedGit ? `synced · ${state.gitDrift} drift` : 'standalone · git disabled',
          diff: state.colocatedGit
            ? `Synced .ord/ <-> .git/ on local machine.\n  refs/heads/${state.branch} (${state.gitSyncedHead})\n  Parked refs: 0 · Uncommitted drift: ${state.gitDrift} revision(s)`
            : 'Git colocation is disabled (standalone mode). Run `ord git colocate` first.',
          json: {
            schema: 'ordinality.cli.v1',
            command: 'git sync',
            ok: true,
            data: { colocated_git: state.colocatedGit, synced_refs: state.colocatedGit ? 1 : 0, parked_refs: [], synced_head: state.gitSyncedHead, uncommitted_drift: state.gitDrift }
          }
        };
      }
      case 'git-mapping': {
        const syncState = !state.colocatedGit ? 'standalone' : (state.gitDrift === 0 ? 'synced' : `${state.gitDrift} ahead`);
        return {
          status: `2 mapped refs · ${syncState}`,
          diff: `GIT REF                 ORD REVISION  STATE\nrefs/heads/${state.branch.padEnd(11)} ${state.head.padEnd(13)} ${syncState}\nrefs/ord/parked/${state.branch}/1  rev_4092      parked`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'git mapping',
            ok: true,
            data: {
              colocated_git: state.colocatedGit,
              mappings: [
                { git_ref: `refs/heads/${state.branch}`, revision: state.head, state: syncState },
                { git_ref: `refs/ord/parked/${state.branch}/1`, revision: 'rev_4092', state: 'parked' }
              ]
            }
          }
        };
      }
      default:
        return evaluateCommand('status', execute);
    }
  }

  return {
    evaluateCommand,
    reset() {
      state = createInitialSandboxState();
    }
  };
}
