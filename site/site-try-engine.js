function createTrySimulatorEngine(cliFixtures) {
  const DEVICE_KEY_ID = 'a1b2c3d40003000000000000000000000000000000000000000000000000000000000000000000000000000000000003';
  const AGENT_KEY_ID = 'a1b2c3d40010000000000000000000000000000000000000000000000000000000000000000000000000000000000010';

  function makeHash(prefix, seq) {
    const hex = seq.toString(16).padStart(4, '0');
    return `${prefix}:${'a1b2c3d4'}${hex}${'0'.repeat(84)}`;
  }

  function makeGitOid(seq) {
    return `f1e2d3c4${seq.toString(16).padStart(4, '0')}${'0'.repeat(28)}`;
  }

  function cloneJson(value) {
    return value == null ? value : JSON.parse(JSON.stringify(value));
  }

  function errorResult(cmd, err, status, diff = `error: ${err.message}`) {
    return {
      status, statusOk: false, diff,
      json: { schema: 'ordinality.cli.v1', command: cmd, ok: false, error: { kind: err.kind, message: err.message } },
      json_pill: 'ok: false'
    };
  }

  function okResult(status, statusOk, diff, json) {
    return { status, statusOk, diff, json, json_pill: 'ok: true' };
  }

  function createInitialRepoState() {
    return {
      branch: 'main',
      colocated: true,
      signingProfile: 'default',
      nextRevNum: 4093,
      nextSeq: 16,
      operations: 13,
      objects: 34,
      runCount: 0,
      trackedFiles: new Map([
        ['charts/Sales.tsx', { content: 'export const SalesChart = () => <LineChart data={monthlySales} />;', lines: 18 }]
      ]),
      workingCopyChanges: [{
        path: 'toolbar/Export.tsx', kind: 'added', added: 24, removed: 0,
        diff: '+ export function ExportCsvButton() { return <button>Export CSV</button>; }'
      }],
      revisions: [
        {
          rev: 'rev_4092', changeId: 'kxyzkkkn', revision: makeHash('sha384', 15), gitOid: makeGitOid(2),
          timestamp: '2026-01-15T12:00:00Z', signer: 'agent 8f2a0000 local:agent', signerKeyId: AGENT_KEY_ID,
          agentRun: '8f2a0000000000000000000000000001', description: 'Try line chart', files: ['charts/Sales.tsx']
        },
        {
          rev: 'rev_4091', changeId: 'kxyzkkko', revision: makeHash('sha384', 5), gitOid: makeGitOid(1),
          timestamp: '2026-01-15T12:00:00Z', signer: 'you a1b2c3d40003', signerKeyId: DEVICE_KEY_ID,
          agentRun: null, description: 'Save dashboard', files: ['charts/Sales.tsx']
        }
      ],
      agentRuns: [{
        runId: '8f2a0000000000000000000000000001', shortId: '8f2a', workload: 'local:agent', status: 'ended',
        scope: ['charts/**'], changedPaths: ['charts/Sales.tsx'], operations: 5, undone: false, description: 'Try line chart'
      }],
      proofs: new Map([['change.ocp', {
        path: 'change.ocp', message: 'Try line chart', revision: makeHash('sha384', 15),
        digest: makeHash('sha384', 30), capsule: makeHash('sha384', 32), verified: false
      }]]),
      guidedDone: new Set(['init']),
      stepDone: new Set()
    };
  }

  let repo = createInitialRepoState();

  function tokenize(raw) {
    const tokens = [];
    let current = '';
    let quote = null;
    for (let i = 0; i < raw.length; i += 1) {
      const ch = raw[i];
      if (quote) {
        if (ch === quote) {
          quote = null;
        } else if (ch === '\\' && quote === '"' && i + 1 < raw.length) {
          i += 1;
          current += raw[i];
        } else {
          current += ch;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (/\s/.test(ch)) {
        if (current) {
          tokens.push(current);
          current = '';
        }
      } else {
        current += ch;
      }
    }
    if (current) tokens.push(current);
    return tokens;
  }

  function parseCommand(rawInput) {
    const cleaned = String(rawInput || '').trim().replace(/^\$\s*/, '');
    const tokens = tokenize(cleaned);
    if (!tokens.length) return { error: 'Enter an ord command to simulate (for example: ord status).' };
    if (tokens[0] !== 'ord' && tokens[0] !== 'ordinality') {
      return {
        error: `Unsupported command "${tokens[0]}". Try an ord command such as ord status, ord save -m "Add billing export", or ord log.`
      };
    }
    const rest = tokens.slice(1);
    const sub = rest[0] || '';
    const sub2 = rest[1] && !rest[1].startsWith('-') ? rest[1] : '';
    const flags = {};
    const positionals = [];
    let afterDoubleDash = false;
    const startIdx = (sub === 'proof' || sub === 'git' || sub === 'agent' || sub === 'config') && sub2 ? 2 : 1;
    const takesValue = new Set(['message', 'from', 'run', 'output', 'warrant', 'trust-anchors', 'evaluation-time', 'name', 'scope']);
    for (let i = startIdx; i < rest.length; i += 1) {
      const tok = rest[i];
      if (afterDoubleDash) {
        positionals.push(tok);
        continue;
      }
      if (tok === '--') {
        afterDoubleDash = true;
        continue;
      }
      if (tok.startsWith('--')) {
        const eq = tok.indexOf('=');
        if (eq !== -1) {
          flags[tok.slice(2, eq)] = tok.slice(eq + 1);
        } else {
          const name = tok.slice(2);
          if (takesValue.has(name) && i + 1 < rest.length && !rest[i + 1].startsWith('-')) {
            flags[name] = rest[i + 1];
            i += 1;
          } else {
            flags[name] = true;
          }
        }
      } else if (tok.startsWith('-') && tok.length === 2) {
        const short = tok[1];
        if ((short === 'm' || short === 'o') && i + 1 < rest.length) {
          flags[short === 'm' ? 'message' : 'output'] = rest[i + 1];
          i += 1;
        } else if (short === 'n') {
          if (sub === 'log') {
            if (i + 1 < rest.length && !rest[i + 1].startsWith('-')) {
              flags.count = rest[i + 1];
              i += 1;
            } else {
              flags.count = true;
            }
          } else if (sub === 'undo' || sub === 'restore') {
            flags['dry-run'] = true;
          } else {
            flags.n = true;
          }
        } else if (short === 'y') {
          flags.yes = true;
        } else if (short === 'h') {
          flags.help = true;
        } else {
          flags[short] = true;
        }
      } else {
        positionals.push(tok);
      }
    }
    return { raw: cleaned, sub, sub2, flags, positionals };
  }

  function buildStatusResult() {
    const head = repo.revisions[0];
    const changes = repo.workingCopyChanges;
    const lines = [
      `working copy: kxyzkkkl (${head.rev})`,
      `parent: ${head.revision.slice(0, 19)}`
    ];
    if (repo.colocated) {
      lines.push('git:', `  branch: ${repo.branch}`, `  HEAD: ${head.gitOid.slice(0, 12)}`);
    } else {
      lines.push('git: off (standalone repository)');
    }
    if (changes.length === 0) {
      lines.push('changes: (working copy clean)');
    } else {
      lines.push('changes:');
      for (const ch of changes) lines.push(`  ${ch.kind} ${ch.path}`);
    }
    const base = cloneJson(cliFixtures.status?.json) || { schema: 'ordinality.cli.v1', command: 'status', ok: true, data: {} };
    base.data.parent = head.revision;
    base.data.parent_prefix = head.revision.slice(0, 19);
    base.data.changes = changes.map(ch => (
      ch.kind === 'modified'
        ? { path: ch.path, kind: ch.kind, line_endings: ch.line_endings || 'none' }
        : { path: ch.path, kind: ch.kind }
    ));
    if (!repo.colocated) {
      base.data.git = null;
    } else if (base.data.git) {
      base.data.git.status = 'active';
      if (base.data.git.head) {
        base.data.git.head.branch = repo.branch;
        base.data.git.head.oid = head.gitOid;
        base.data.git.head.oid_prefix = head.gitOid.slice(0, 12);
      }
    }
    return okResult(
      changes.length === 0 ? `clean · ${repo.branch}` : `${changes.length} ${changes[0].kind} · ${repo.branch}`,
      changes.length === 0,
      lines.join('\n'),
      base
    );
  }

  function buildDiffResult(parsed) {
    const flags = parsed?.flags || {};
    const includePatch = !(flags.stat || flags['name-only'] || flags['name-status']);
    const changes = repo.workingCopyChanges;
    const fromRev = repo.revisions[0].revision;
    const toRev = changes.length === 0 ? fromRev : makeHash('sha384', repo.nextSeq);
    const toTree = makeHash('sha384', repo.nextSeq + 1);
    const files = changes.map(ch => {
      const entry = {
        path: ch.path,
        change: ch.kind,
        before_kind: ch.kind === 'added' ? null : 'file',
        after_kind: ch.kind === 'deleted' ? null : 'file',
        binary: false,
        insertions: ch.added || 0,
        deletions: ch.removed || 0
      };
      if (includePatch) entry.patch = ch.diff || `+ (${ch.kind} ${ch.path})`;
      return entry;
    });
    const summary = {
      files: files.length,
      insertions: files.reduce((sum, f) => sum + f.insertions, 0),
      deletions: files.reduce((sum, f) => sum + f.deletions, 0)
    };
    const diffJson = {
      schema: 'ordinality.cli.v1', command: 'diff', ok: true,
      data: { from: fromRev, to: toRev, to_tree: toTree, files, summary }
    };
    if (changes.length === 0) {
      return okResult('clean · 0 changes', true, 'No working-copy modifications against HEAD.', diffJson);
    }
    const lines = changes.flatMap(ch => [`diff --ord a/${ch.path} b/${ch.path}`, ch.diff || `+ (${ch.kind} ${ch.path})`]);
    return okResult(`${changes.length} file · diff`, false, lines.join('\n'), diffJson);
  }

  function runSave(parsed) {
    const message = typeof parsed.flags.message === 'string' && parsed.flags.message.trim()
      ? parsed.flags.message.trim()
      : 'Add CSV export';
    const dryRun = Boolean(parsed.flags['dry-run']);
    const allowEmpty = Boolean(parsed.flags['allow-empty']);
    const pending = repo.workingCopyChanges;
    if (pending.length === 0 && !allowEmpty) {
      return errorResult(
        'save',
        { kind: 'nothing_to_save', message: 'nothing to save (use --allow-empty to record an empty revision)' },
        'nothing to save'
      );
    }
    const added = pending.filter(c => c.kind === 'added').map(c => c.path);
    const modified = pending.filter(c => c.kind === 'modified').map(c => c.path);
    const deleted = pending.filter(c => c.kind === 'deleted').map(c => c.path);
    const revNum = repo.nextRevNum;
    const revLabel = `rev_${revNum}`;
    const seq = repo.nextSeq;
    const revisionHash = makeHash('sha384', seq);
    const gitOid = makeGitOid(seq);
    const changeId = `kxyz${revNum}`;

    if (!dryRun) {
      for (const ch of pending) {
        if (ch.kind === 'deleted') repo.trackedFiles.delete(ch.path);
        else repo.trackedFiles.set(ch.path, { content: ch.diff || '', lines: ch.added || 1 });
      }
      repo.workingCopyChanges = [];
      repo.revisions.unshift({
        rev: revLabel,
        changeId,
        revision: revisionHash,
        gitOid,
        timestamp: '2026-01-15T12:05:00Z',
        signer: 'you a1b2c3d40003',
        signerKeyId: DEVICE_KEY_ID,
        agentRun: null,
        description: message,
        files: [...added, ...modified, ...deleted]
      });
      repo.nextRevNum += 1;
      repo.nextSeq += 2;
      repo.operations += 1;
      repo.objects += 3;
      repo.guidedDone.add('save');
    }

    const summaryLines = [
      dryRun
        ? `dry-run save ${revLabel} ("${message}")`
        : `Recorded signed revision ${revLabel} ("${message}")`
    ];
    for (const ch of pending) {
      const code = ch.kind === 'added' ? 'A' : ch.kind === 'deleted' ? 'D' : 'M';
      summaryLines.push(`  ${code} ${ch.path} (+${ch.added || 0} -${ch.removed || 0})`);
    }
    if (pending.length === 0) {
      summaryLines.push('  (0 added, 0 modified, 0 deleted — metadata revision recorded)');
    }
    summaryLines.push('Signer: device-key-01 (ML-DSA-87 + ECDSA P-384)');

    const movedBranches = repo.colocated ? [repo.branch] : [];
    if (dryRun) {
      return okResult(`dry-run · ${revLabel}`, false, summaryLines.join('\n'), {
        schema: 'ordinality.cli.v1',
        command: 'save',
        ok: true,
        data: {
          schema: 'pqvcs/save/v1',
          dry_run: true,
          op_id: null,
          action: 'save',
          change_id: `${changeId}kkkkkkkkkkkkkkkkkkkkkkkk`,
          description: message,
          target_branch: repo.colocated ? repo.branch : null,
          summary: { added: added.length, modified: modified.length, deleted: deleted.length },
          added, modified, deleted,
          warnings: [],
          replayed_descendants: 0,
          moved_branches: movedBranches,
          conflicts: []
        }
      });
    }

    const base = cloneJson(cliFixtures.save?.json) || { schema: 'ordinality.cli.v1', command: 'save', ok: true, data: {} };
    Object.assign(base.data, {
      dry_run: false,
      change_id: `${changeId}kkkkkkkkkkkkkkkkkkkkkkkk`,
      revision: revisionHash,
      description: message,
      summary: { added: added.length, modified: modified.length, deleted: deleted.length },
      added, modified, deleted,
      moved_branches: movedBranches
    });
    return okResult(`saved · ${revLabel}`, true, summaryLines.join('\n'), base);
  }

  function runLog(parsed) {
    let limit = repo.revisions.length;
    if (Object.hasOwn(parsed.flags, 'count')) {
      const raw = parsed.flags.count;
      const rawStr = typeof raw === 'string' ? raw.trim() : '';
      if (!/^[1-9]\d*$/.test(rawStr)) {
        return errorResult(
          'log',
          { kind: 'invalid_usage', message: 'Option "-n" requires a positive integer count.' },
          'invalid count'
        );
      }
      limit = Number(rawStr);
    }
    const slice = repo.revisions.slice(0, limit);
    if (parsed.flags.ops) {
      const operations = slice.map((entry, idx) => {
        const position = Math.max(1, repo.operations - idx);
        return {
          op_id: makeHash('sha384', 100 + position),
          position,
          time: Date.parse(entry.timestamp) || 1768478400000,
          timestamp: entry.timestamp,
          op_type: entry.description.startsWith('Undo agent run ') ? 'undo run' : (entry.description.startsWith('Undo ') ? 'undo' : 'save'),
          signer: entry.signer,
          signer_key_id: entry.signerKeyId,
          agent_run: entry.agentRun,
          workload: entry.agentRun ? 'local:agent' : null,
          input_view: position > 1 ? makeHash('sha384', 200 + position - 1) : null,
          output_view: makeHash('sha384', 200 + position),
          second_input: null,
          created: [entry.revision],
          undone: false,
          git_sync: null
        };
      });
      const opLines = operations.map(op =>
        `#${op.position} ${op.op_id.slice(7, 19)} ${op.timestamp} ${op.op_type} ${op.signer}`
      );
      return okResult(
        `${operations.length} ${operations.length === 1 ? 'operation' : 'operations'} · signed`,
        true,
        opLines.join('\n'),
        {
          schema: 'ordinality.cli.v1', command: 'log', ok: true,
          data: {
            schema: 'pqvcs/log/v1',
            mode: 'operations',
            operations
          }
        }
      );
    }
    const lines = slice.map((entry, idx) => {
      const glyph = idx === 0 ? '@' : entry.agentRun ? 'a' : 'o';
      const branchTag = idx === 0 && repo.colocated ? ` [${repo.branch}]` : '';
      const gitRef = repo.colocated ? ` git:${entry.gitOid.slice(0, 12)}` : '';
      return `${glyph} ${entry.rev} ${entry.changeId} ${entry.revision.slice(7, 19)}${gitRef} ${entry.timestamp} ${entry.signer}${branchTag}  ${entry.description}`;
    });
    return {
      status: `${slice.length} ${slice.length === 1 ? 'revision' : 'revisions'} · signed`,
      statusOk: true,
      diff: lines.join('\n'),
      json: {
        schema: 'ordinality.cli.v1',
        command: 'log',
        ok: true,
        data: {
          schema: 'pqvcs/log/v1',
          mode: 'revisions',
          revisions: slice.map((entry, idx) => {
            const parentRev = repo.revisions[idx + 1]?.revision || null;
            const effParentRev = slice[idx + 1]?.revision || null;
            return {
              change_id: `${entry.changeId}kkkkkkkkkkkkkkkkkkkkkkkk`,
              revision: entry.revision,
              parents: parentRev ? [parentRev] : [],
              effective_parents: effParentRev ? [effParentRev] : [],
              time: Date.parse(entry.timestamp) || 1768478400000,
              timestamp: entry.timestamp,
              signer: entry.signer,
              signer_key_id: entry.signerKeyId,
              agent_run: entry.agentRun,
              trust: { status: 'untrusted', revocation_reason: null },
              tag: null,
              description: entry.description,
              working_copy: idx === 0,
              has_conflict: false,
              branches: idx === 0 && repo.colocated ? [repo.branch] : [],
              remotes: [],
              tags: [],
              files: null,
              stat: null
            };
          })
        }
      },
      json_pill: 'ok: true'
    };
  }

  function runRestore(parsed) {
    if (parsed.flags.help) return { ...cliFixtures.restore, statusOk: false };
    const fromRev = typeof parsed.flags.from === 'string' ? parsed.flags.from : '@-';
    const dryRun = Boolean(parsed.flags['dry-run']);
    const targets = parsed.positionals.length ? parsed.positionals : repo.workingCopyChanges.map(c => c.path);
    const matched = repo.workingCopyChanges.filter(c => targets.includes(c.path));
    const paths = matched.map(c => c.path);
    const opSeq = repo.nextSeq;
    if (!dryRun && matched.length > 0) {
      repo.workingCopyChanges = repo.workingCopyChanges.filter(c => !targets.includes(c.path));
      repo.operations += 1;
      repo.nextSeq += 2;
    }
    const diff = matched.length === 0
      ? `Working copy already matches ${fromRev} (nothing to restore).`
      : `${dryRun ? 'dry-run restore' : 'restored'} ${matched.length} ${matched.length === 1 ? 'path' : 'paths'} from ${fromRev}:\n${matched.map(c => `  reverted ${c.path}`).join('\n')}`;
    let restoreData;
    if (dryRun) {
      const wcChanges = matched.map(c => ({
        action: c.kind === 'added' ? 'remove' : (c.kind === 'deleted' ? 'restore' : 'revert'),
        path: c.path
      }));
      restoreData = {
        schema: 'pqvcs/restore/v1',
        dry_run: true,
        from: fromRev,
        paths,
        working_copy_changes: wcChanges,
        working_copy_summary: {
          total: wcChanges.length,
          revert: wcChanges.filter(c => c.action === 'revert').length,
          remove: wcChanges.filter(c => c.action === 'remove').length,
          restore: wcChanges.filter(c => c.action === 'restore').length
        }
      };
    } else {
      const removedCount = matched.filter(c => c.kind === 'added').length;
      restoreData = {
        schema: 'pqvcs/restore/v1',
        dry_run: false,
        op_id: makeHash('sha384', opSeq),
        from: fromRev,
        working_copy: makeHash('sha384', opSeq + 1),
        paths,
        checkout: {
          written: matched.length - removedCount,
          removed: removedCount,
          rescued: 0,
          unmaterialized: 0,
          pending: 0
        }
      };
    }
    return {
      status: dryRun ? `dry-run · ${matched.length} restore` : `restored · ${matched.length} ${matched.length === 1 ? 'path' : 'paths'}`,
      statusOk: !dryRun,
      diff,
      json: {
        schema: 'ordinality.cli.v1',
        command: 'restore',
        ok: true,
        data: restoreData
      },
      json_pill: 'ok: true'
    };
  }

  function runVerify() {
    repo.guidedDone.add('verify');
    const base = cloneJson(cliFixtures.verify?.json) || { schema: 'ordinality.cli.v1', command: 'verify', ok: true, data: {} };
    base.data.operations = repo.operations;
    base.data.objects = repo.objects;
    return {
      status: `${repo.operations} ops · offline`,
      statusOk: true,
      diff: `verified ${repo.operations} operations by 2 signers; ${repo.objects} objects\n  HEAD: ${repo.revisions[0].rev} (${repo.revisions.length} signed revisions)\n  ${DEVICE_KEY_ID} device\n    ${AGENT_KEY_ID} agent run 8f2a0000000000000000000000000001`,
      json: base,
      json_pill: 'ok: true'
    };
  }

  function runUndo(parsed) {
    const runPrefix = typeof parsed.flags.run === 'string' ? parsed.flags.run.trim() : '';
    if (!runPrefix) {
      return errorResult(
        'undo',
        {
          kind: 'unsupported_in_sandbox',
          message: 'Bare "ord undo" is not simulated in this browser sandbox; pass --run <prefix> (for example: ord undo --run 8f2a --yes).'
        },
        'unsupported · undo'
      );
    }
    const hasDryRun = Boolean(parsed.flags['dry-run']);
    const hasYes = Boolean(parsed.flags.yes);
    const isJson = Boolean(parsed.flags.json);
    const targetRun = repo.agentRuns.find(r => r.runId.startsWith(runPrefix) || r.shortId === runPrefix);
    if (!targetRun) {
      return errorResult(
        'undo',
        { kind: 'unknown_run', message: `No agent run matches prefix ${runPrefix}.` },
        'not found · run',
        `error: no recorded agent run matches prefix "${runPrefix}"`
      );
    }
    if (!hasDryRun && isJson && !hasYes) {
      return errorResult(
        'undo',
        { kind: 'confirmation_required', message: 'refusing to apply without confirmation: pass --yes' },
        'confirmation required'
      );
    }
    const dryRun = hasDryRun || !hasYes;
    const alreadyUndone = targetRun.undone;
    let appliedOpId = null;
    let appliedWc = null;
    if (!dryRun && !alreadyUndone) {
      const opSeq = repo.nextSeq;
      appliedOpId = makeHash('sha384', opSeq);
      appliedWc = makeHash('sha384', opSeq + 1);
      targetRun.undone = true;
      repo.operations += 1;
      repo.objects += 2;
      const revLabel = `rev_${repo.nextRevNum}`;
      repo.nextRevNum += 1;
      repo.revisions.unshift({
        rev: revLabel,
        changeId: `kxyz${repo.nextRevNum}`,
        revision: appliedWc,
        gitOid: makeGitOid(opSeq),
        timestamp: '2026-01-15T12:08:00Z',
        signer: 'you a1b2c3d40003',
        signerKeyId: DEVICE_KEY_ID,
        agentRun: null,
        description: `Undo agent run ${targetRun.shortId}`,
        files: targetRun.changedPaths
      });
      repo.nextSeq += 2;
    }
    const base = cloneJson(cliFixtures.undo?.json) || { schema: 'ordinality.cli.v1', command: 'undo', ok: true, data: {} };
    base.data.dry_run = dryRun;
    base.data.noop = alreadyUndone;
    base.data.op_id = null;
    delete base.data.working_copy;
    delete base.data.checkout;
    if (alreadyUndone) {
      base.data.plans = [];
    } else if (!dryRun) {
      base.data.op_id = appliedOpId;
      base.data.working_copy = appliedWc;
      base.data.checkout = { written: targetRun.changedPaths.length, removed: 0, rescued: 0, unmaterialized: 0, pending: 0 };
    }
    return {
      status: alreadyUndone ? 'noop · already undone' : (dryRun ? 'dry-run · 1 revert' : `undone · run ${targetRun.shortId}`),
      statusOk: !dryRun,
      diff: alreadyUndone
        ? `Agent run ${targetRun.shortId} is already undone (0 paths to change).`
        : `${dryRun ? 'revert' : 'reverted'} charts/Sales.tsx\n1 path ${dryRun ? 'to undo' : 'undone'}: 1 revert, 0 remove, 0 restore, 0 conflict`,
      json: base,
      json_pill: 'ok: true'
    };
  }

  function runProof(parsed) {
    if (parsed.sub2 === 'create') {
      const outPath = typeof parsed.flags.output === 'string' ? parsed.flags.output : 'change.ocp';
      const msg = typeof parsed.flags.message === 'string' ? parsed.flags.message : repo.revisions[0].description;
      const digest = makeHash('sha384', repo.nextSeq);
      const capsule = makeHash('sha384', repo.nextSeq + 1);
      repo.nextSeq += 2;
      repo.operations += 1;
      repo.objects += 2;
      repo.proofs.set(outPath, {
        path: outPath,
        message: msg,
        revision: repo.revisions[0].revision,
        digest,
        capsule,
        verified: false
      });
      const base = cloneJson(cliFixtures['proof-create']?.json) || { schema: 'ordinality.cli.v1', command: 'proof create', ok: true, data: {} };
      base.data.proof_path = outPath;
      base.data.proof_digest = digest;
      base.data.capsule_digest = capsule;
      if (base.data.durable_receipt) base.data.durable_receipt.position = repo.operations;
      const hasWarrant = typeof parsed.flags.warrant === 'string' && parsed.flags.warrant.trim().length > 0;
      if (!hasWarrant) {
        base.data.warrant_id = null;
        base.data.warrant_path = null;
        if (!base.data.evidence || typeof base.data.evidence !== 'object') base.data.evidence = {};
        base.data.evidence.warrant = { status: 'verified', present: false, absence: 'explicit_human_device' };
      }
      return {
        status: `created · ${outPath}`,
        statusOk: true,
        diff: `proof /workspace/repo/${outPath}\n  revision: ${repo.revisions[0].rev} ("${msg}")\n  digest: ${digest.slice(0, 24)}`,
        json: base,
        json_pill: 'ok: true'
      };
    }
    if (parsed.sub2 === 'verify') {
      const target = parsed.positionals[0] || 'change.ocp';
      const bundle = repo.proofs.get(target);
      if (!bundle) {
        return errorResult(
          'proof verify',
          { kind: 'path_not_found', message: `Proof bundle ${target} not found.` },
          `missing · ${target}`,
          `proof rejected: ${target} not found in simulated workspace.\nCreate it first with: ord proof create --output ${target}`
        );
      }
      bundle.verified = true;
      const base = cloneJson(cliFixtures['proof-verify']?.json) || { schema: 'ordinality.cli.v1', command: 'proof verify', ok: true, data: {} };
      base.data.proof_digest = bundle.digest;
      base.data.capsule_digest = bundle.capsule;
      return okResult(
        'accepted · OK', true,
        `proof accepted (${target})\n  code: OK\n  digest: ${bundle.digest.slice(0, 24)}\n  trust anchors: ${parsed.flags['trust-anchors'] || 'signers'}`,
        base
      );
    }
    if (parsed.sub2 === 'show') {
      const target = parsed.positionals[0] || 'change.ocp';
      const bundle = repo.proofs.get(target);
      if (!bundle) {
        return errorResult(
          'proof show',
          { kind: 'io', message: `Proof bundle ${target} not found.` },
          `missing · ${target}`,
          `error: ${target} not found in simulated workspace.`
        );
      }
      const fx = cloneJson(cliFixtures['proof-show']);
      if (fx?.json?.data?.ids) {
        fx.json.data.ids.proof_digest = bundle.digest.replace(/^sha384:/, '');
      }
      return { ...fx, status: `bundle · ${target}`, statusOk: true };
    }
    if (parsed.sub2 === 'warrant') return { ...cliFixtures['proof-warrant'], statusOk: false };
    if (parsed.sub2 === 'protect') return { ...cliFixtures['proof-protect'], statusOk: false };
    return errorResult(
      'proof',
      { kind: 'invalid_usage', message: 'Specify a proof subcommand (create, show, verify, warrant, protect).' },
      'unknown · proof',
      'Supported proof subcommands: create, show, verify, warrant, protect.'
    );
  }

  function executeCommand(rawInput) {
    const parsed = parseCommand(rawInput);
    if (parsed.error) {
      return errorResult('cli', { kind: 'invalid_usage', message: parsed.error }, 'invalid command', parsed.error);
    }
    repo.runCount += 1;
    const { sub, sub2, flags } = parsed;
    if (sub === 'init') {
      repo.colocated = !flags['no-git'];
      repo.guidedDone.add('init');
      const fx = repo.colocated ? cliFixtures.init : cliFixtures['init-no-git'];
      return { ...fx, statusOk: true };
    }
    if (sub === 'status') {
      repo.guidedDone.add('status');
      return buildStatusResult();
    }
    if (sub === 'diff') return buildDiffResult(parsed);
    if (sub === 'save') return runSave(parsed);
    if (sub === 'log') return runLog(parsed);
    if (sub === 'restore') return runRestore(parsed);
    if (sub === 'verify') return runVerify();
    if (sub === 'undo') return runUndo(parsed);
    if (sub === 'proof') return runProof(parsed);
    if (sub === 'who') return { ...cliFixtures.who, statusOk: true };
    if (sub === 'resolve') return { ...cliFixtures.resolve, statusOk: true };
    if (sub === 'config') return { ...cliFixtures.config, statusOk: true };
    if (sub === 'version') return { ...cliFixtures.version, statusOk: true };
    if (sub === 'agent') {
      if (sub2 === 'list') {
        const base = cloneJson(cliFixtures['agent-list']);
        if (base?.json?.data?.runs?.[0]) base.json.data.runs[0].undone = repo.agentRuns[0].undone;
        return { ...base, statusOk: true };
      }
      if (sub2 === 'show') {
        const base = cloneJson(cliFixtures['agent-show']);
        if (base?.json?.data) base.json.data.undone = repo.agentRuns[0].undone;
        return { ...base, statusOk: true };
      }
      repo.operations += 2;
      return { ...cliFixtures.agent, statusOk: false };
    }
    if (sub === 'git') {
      if (sub2 === 'colocate') {
        const already = repo.colocated;
        repo.colocated = true;
        const base = cloneJson(cliFixtures['git-colocate']?.json);
        if (base?.data) base.data.already_colocated = already;
        return okResult(
          '.ord <-> .git linked', true,
          already ? 'Already colocated with Git; use Git normally or run ord git sync.' : cliFixtures['git-colocate'].diff,
          base
        );
      }
      if (sub2 === 'sync') return { ...cliFixtures['git-sync'], statusOk: true };
      if (sub2 === 'mapping') {
        const entries = [...repo.revisions].reverse().map(r => ({ git: r.gitOid, revision: r.revision }));
        return okResult(
          `${entries.length} mapped commits`, true,
          entries.map(e => `${e.git} ${e.revision}`).join('\n'),
          { schema: 'ordinality.cli.v1', command: 'git mapping', ok: true, data: { entries } }
        );
      }
    }
    return errorResult(
      sub || 'ord',
      { kind: 'unsupported_in_sandbox', message: `Command "ord ${sub}" is not simulated in this browser sandbox.` },
      `unknown · ${sub || 'ord'}`,
      `Simulated browser sandbox does not implement "ord ${sub}". Try init, status, diff, save, restore, log, who, verify, agent, undo, resolve, proof, config, version, or git.`
    );
  }

  return {
    getState: () => repo,
    reset: () => {
      repo = createInitialRepoState();
      return repo;
    },
    parseCommand,
    executeCommand
  };
}
