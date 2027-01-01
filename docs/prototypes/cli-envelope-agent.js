/* Agent and Op `ordinality.cli.v1` typed payload builders for Ordinality prototypes.
 * Companion to `docs/prototypes/cli-envelope.js`; attaches onto `OrdCliEnvelope`.
 * Mirrors:
 *   - `crates/pqvcs-cli-agent/src/commands/agent/{summary,metadata,diff,policy,close}.rs`
 *   - `crates/pqvcs-cli-engine/src/commands/diff_core/render.rs`
 *   - `crates/pqvcs-cli-inspect/src/commands/op.rs`
 */
(function (root) {
  'use strict';

  function shortPrefix(value, len) {
    if (value === null || value === undefined) return null;
    var s = String(value);
    return s.length <= len ? s : s.slice(0, len);
  }
  function arrVal(v) { return Array.isArray(v) ? v : []; }
  function strArr(v) { return Array.isArray(v) ? v.map(String) : []; }
  function optVal(v) { return v !== undefined ? v : null; }

  function computeDurationSecs(startedAt, endedAt) {
    if (!startedAt || !endedAt) return null;
    var s = Date.parse(startedAt), e = Date.parse(endedAt);
    if (isNaN(s) || isNaN(e) || e < s) return null;
    return Math.round((e - s) / 1000);
  }

  function joinDiffLines(diff) {
    if (typeof diff === 'string') return diff;
    if (!Array.isArray(diff) || diff.length === 0) return null;
    return diff.map(function (d) { return typeof d === 'string' ? d : String((d && d.text) || ''); }).join('\n');
  }

  function buildRunSummaryFields(input) {
    var item = input || {}, runId = String(item.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
    var status = String(item.status || 'ended');
    var startedAt = String(item.started_at || '2026-12-23T14:00:00Z');
    var endedAt = optVal(item.ended_at);
    var defaultEndOp = (status === 'active' || status === 'dead') ? null : ('op_' + pfx + '_end');
    var dur = typeof item.duration_secs === 'number' ? item.duration_secs : (item.duration_secs === null ? null : computeDurationSecs(startedAt, endedAt));
    return {
      run_id: runId,
      workload: optVal(item.workload),
      status: status,
      started_at: startedAt,
      ended_at: endedAt,
      start_op: String(item.start_op || ('op_' + pfx + '_start')),
      end_op: item.end_op !== undefined ? item.end_op : defaultEndOp,
      operations: typeof item.operations === 'number' ? item.operations : (Number(item.ops) || 0),
      undone: Boolean(item.undone),
      duration_secs: dur,
      description: item.description !== undefined ? item.description : optVal(item.message),
      command: Array.isArray(item.command) ? item.command.map(String) : null,
      exit_code: typeof item.exit_code === 'number' ? item.exit_code : null,
      sandbox: item.sandbox !== undefined ? item.sandbox : optVal(item.sandbox_mode),
      sandbox_backend: optVal(item.sandbox_backend),
      network: item.network !== undefined ? item.network : optVal(item.network_policy)
    };
  }

  function buildDiffFiles(files, includePatch, defaultPatch) {
    return arrVal(files).map(function (f) {
      var it = f || {}, change = String(it.change || it.kind || 'modified'), binary = Boolean(it.binary);
      var entry = {
        path: String(it.path || ''),
        change: change,
        before_kind: it.before_kind !== undefined ? it.before_kind : (change === 'added' ? null : 'file'),
        after_kind: it.after_kind !== undefined ? it.after_kind : (change === 'deleted' ? null : 'file'),
        binary: binary,
        insertions: binary ? null : (typeof it.insertions === 'number' ? it.insertions : (typeof it.added === 'number' ? it.added : 0)),
        deletions: binary ? null : (typeof it.deletions === 'number' ? it.deletions : (typeof it.removed === 'number' ? it.removed : 0))
      };
      if (it.old_path != null) entry.old_path = String(it.old_path);
      if (typeof it.similarity === 'number') entry.similarity = it.similarity;
      if (includePatch) entry.patch = it.patch !== undefined ? optVal(it.patch) : optVal(defaultPatch);
      return entry;
    });
  }

  function buildDiffSummary(files, summaryOverride) {
    var sum = summaryOverride && typeof summaryOverride === 'object' ? summaryOverride : {};
    var list = arrVal(files);
    return {
      files: typeof sum.files === 'number' ? sum.files : list.length,
      insertions: typeof sum.insertions === 'number' ? sum.insertions : list.reduce(function (a, f) { return a + (Number(f && f.insertions) || 0); }, 0),
      deletions: typeof sum.deletions === 'number' ? sum.deletions : list.reduce(function (a, f) { return a + (Number(f && f.deletions) || 0); }, 0)
    };
  }

  function buildOpMetadataFields(input, idx) {
    var it = input || {}, pos = typeof idx === 'number' ? idx : 0;
    var opId = String(it.op_id || ('op_' + (pos + 1)));
    var timestamp = String(it.timestamp || '2026-12-23T15:52:10Z');
    var parsedTime = Date.parse(timestamp);
    var gitSync = it.git_sync && typeof it.git_sync === 'object'
      ? { commits: Number(it.git_sync.commits) || 0, refs_since_previous_sync: strArr(it.git_sync.refs_since_previous_sync) }
      : null;
    return {
      op_id: opId,
      position: typeof it.position === 'number' ? it.position : pos,
      time: typeof it.time === 'number' ? it.time : (isNaN(parsedTime) ? 0 : parsedTime),
      timestamp: timestamp,
      op_type: String(it.op_type || 'save'),
      signer: String(it.signer || 'human-local-4092'),
      signer_key_id: String(it.signer_key_id || '7f05f2e8812c4a91d0e8f3b2'),
      agent_run: optVal(it.agent_run),
      workload: optVal(it.workload),
      input_view: optVal(it.input_view),
      output_view: String(it.output_view || ('view_' + opId)),
      second_input: optVal(it.second_input),
      created: strArr(it.created),
      undone: Boolean(it.undone),
      git_sync: gitSync
    };
  }

  function buildAgentData(input) {
    var src = input || {}, summary = buildRunSummaryFields(src);
    var runPrefix = String(src.run_prefix || src.prefix || shortPrefix(summary.run_id, 8) || 'run');
    var isolated = Boolean(src.isolated || src.workspace);
    var workspace = isolated ? String(src.workspace || ('agent-' + runPrefix)) : null;
    var workspacePath = isolated ? String(src.workspace_path || ('.ord/workspaces/' + workspace)) : null;
    var next = src.next_commands && typeof src.next_commands === 'object' ? src.next_commands : {};
    return Object.assign(summary, {
      run_prefix: runPrefix,
      isolated: isolated,
      workspace: workspace,
      workspace_path: workspacePath,
      next_commands: {
        show: String(next.show || ('ord agent show ' + runPrefix)),
        diff: String(next.diff || ('ord agent diff ' + runPrefix)),
        undo: String(next.undo || ('ord undo --run ' + runPrefix)),
        promote: next.promote !== undefined ? next.promote : (isolated ? ('ord agent promote ' + runPrefix) : null)
      }
    });
  }

  function buildAgentListData(input) {
    var rawRuns = Array.isArray(input) ? input : (input && Array.isArray(input.runs) ? input.runs : []);
    return { runs: rawRuns.map(buildRunSummaryFields) };
  }

  function buildAgentShowData(input) {
    var src = input || {}, summary = buildRunSummaryFields(src);
    var pfx = shortPrefix(summary.run_id, 8) || 'run';
    var rawFiles = arrVal(src.files);
    var changedPaths = Array.isArray(src.changed_paths)
      ? src.changed_paths.map(String)
      : rawFiles.map(function (f) { return String((f && f.path) || ''); });
    var changes = Array.isArray(src.changes)
      ? src.changes.map(function (c) {
          var it = c || {}, bin = Boolean(it.binary);
          return {
            path: String(it.path || ''),
            action: String(it.action || it.kind || it.change || 'modified'),
            added_lines: bin ? null : (typeof it.added_lines === 'number' ? it.added_lines : (typeof it.added === 'number' ? it.added : null)),
            removed_lines: bin ? null : (typeof it.removed_lines === 'number' ? it.removed_lines : (typeof it.removed === 'number' ? it.removed : null)),
            binary: bin
          };
        })
      : rawFiles.map(function (f) {
          var it = f || {}, bin = Boolean(it.binary);
          return {
            path: String(it.path || ''),
            action: String(it.action || it.kind || it.change || 'modified'),
            added_lines: bin ? null : (typeof it.added_lines === 'number' ? it.added_lines : (typeof it.added === 'number' ? it.added : (typeof it.insertions === 'number' ? it.insertions : 0))),
            removed_lines: bin ? null : (typeof it.removed_lines === 'number' ? it.removed_lines : (typeof it.removed === 'number' ? it.removed : (typeof it.deletions === 'number' ? it.deletions : 0))),
            binary: bin
          };
        });
    var checkpoints = arrVal(src.checkpoints).map(function (cp, i) {
      var c = cp || {};
      return {
        name: String(c.name || c.id || ('cp_' + (i + 1))),
        message: c.message !== undefined ? c.message : optVal(c.label),
        created_at: String(c.created_at || summary.started_at),
        op_id: String(c.op_id || ('op_' + pfx + '_cp_' + (i + 1))),
        view_id: String(c.view_id || ('view_' + pfx + '_cp_' + (i + 1)))
      };
    });
    var timeline = arrVal(src.timeline).map(function (t, i) {
      var it = t || {};
      return {
        op_id: String(it.op_id || ('op_' + pfx + '_' + (i + 1))),
        op_type: String(it.op_type || 'save'),
        time: String(it.time || it.timestamp || summary.started_at),
        revision: optVal(it.revision),
        description: optVal(it.description)
      };
    });
    var out = Object.assign(summary, {
      scope: strArr(src.scope),
      deny_paths: strArr(src.deny_paths),
      changed_paths: changedPaths,
      changes: changes,
      checkpoints: checkpoints,
      timeline: timeline
    });
    var includePatch = Boolean(src.include_patch || src.patch);
    var includeStat = Boolean(src.include_stat || src.stat || includePatch);
    if (includeStat) {
      var mappedFiles = buildDiffFiles(rawFiles, includePatch, joinDiffLines(src.diff));
      out.files = mappedFiles;
      out.summary = buildDiffSummary(mappedFiles, src.summary);
    }
    return out;
  }

  function buildAgentDiffData(input) {
    var src = input || {};
    var includePatch = src.include_patch !== undefined ? Boolean(src.include_patch) : !Boolean(src.stat);
    var files = buildDiffFiles(src.files, includePatch, joinDiffLines(src.diff));
    return {
      run_id: String(src.run_id || ''),
      files: files,
      summary: buildDiffSummary(files, src.summary)
    };
  }

  function buildAgentPolicyData(input) {
    var src = input || {};
    var hours = typeof src.hours === 'number' ? src.hours : 8;
    var hoursSource = String(src.hours_source || 'default');
    var rawDenySources = Array.isArray(src.deny_path_sources)
      ? src.deny_path_sources
      : arrVal(src.deny_rules).filter(function (r) { return r && r.enabled !== false; });
    var denyPathSources = rawDenySources.map(function (r) {
      var it = typeof r === 'string' ? { pattern: r } : (r || {});
      return { pattern: String(it.pattern || ''), source: String(it.source || 'default') };
    });
    var denyPaths = Array.isArray(src.deny_paths)
      ? src.deny_paths.map(String)
      : denyPathSources.map(function (r) { return r.pattern; });
    var out = {
      profile: optVal(src.profile),
      name: String(src.name || 'coder'),
      name_source: String(src.name_source || 'default'),
      hours: hours,
      hours_source: hoursSource,
      ttl: String(src.ttl || (hours + 'h')),
      ttl_ms: typeof src.ttl_ms === 'number' ? src.ttl_ms : hours * 3600000,
      ttl_source: String(src.ttl_source || hoursSource),
      timeout: optVal(src.timeout),
      timeout_ms: typeof src.timeout_ms === 'number' ? src.timeout_ms : null,
      timeout_source: String(src.timeout_source || 'default'),
      on_scope_violation: String(src.on_scope_violation || 'abort'),
      on_scope_violation_source: String(src.on_scope_violation_source || 'default'),
      remote_actions: String(src.remote_actions || 'deny'),
      remote_actions_source: String(src.remote_actions_source || 'default'),
      max_files: typeof src.max_files === 'number' ? src.max_files : null,
      max_files_source: String(src.max_files_source || 'default'),
      max_lines: typeof src.max_lines === 'number' ? src.max_lines : null,
      max_lines_source: String(src.max_lines_source || 'default'),
      max_bytes: typeof src.max_bytes === 'number' ? src.max_bytes : null,
      max_bytes_source: String(src.max_bytes_source || 'default'),
      scope: strArr(src.scope),
      scope_source: String(src.scope_source || 'default'),
      deny_paths: denyPaths,
      deny_path_sources: denyPathSources,
      profiles: strArr(src.profiles),
      sandbox: String(src.sandbox || 'auto'),
      sandbox_source: String(src.sandbox_source || 'default'),
      sandbox_backend: String(src.sandbox_backend || 'none'),
      network: String(src.network || 'none'),
      network_source: String(src.network_source || 'default'),
      network_allowlist: strArr(src.network_allowlist),
      network_allowlist_source: String(src.network_allowlist_source || 'default'),
      allow_read: strArr(src.allow_read),
      allow_read_source: String(src.allow_read_source || 'default'),
      allow_write: strArr(src.allow_write),
      allow_write_source: String(src.allow_write_source || 'default'),
      allow_env: strArr(src.allow_env),
      allow_env_source: String(src.allow_env_source || 'default')
    };
    if (Array.isArray(src.path_checks) && src.path_checks.length > 0) {
      out.path_checks = src.path_checks.map(function (c) {
        var it = c || {};
        return { path: String(it.path || ''), allowed: Boolean(it.allowed), reason: String(it.reason || '') };
      });
    }
    return out;
  }

  function buildAgentCloseData(input) {
    var src = input || {};
    var raw = Array.isArray(input) ? input : (Array.isArray(src.closed) ? src.closed : (src.run_id ? [src] : []));
    return {
      closed: raw.map(function (entry) {
        var it = typeof entry === 'string' ? { run_id: entry } : (entry || {});
        var runId = String(it.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
        var rev = optVal(it.revision);
        return {
          run_id: runId,
          op_id: String(it.op_id || ('op_close_' + pfx)),
          snapshot: it.snapshot !== undefined ? Boolean(it.snapshot) : (rev !== null),
          revision: rev
        };
      })
    };
  }

  function buildOpLogData(input) {
    var rawOps = Array.isArray(input) ? input : (input && Array.isArray(input.operations) ? input.operations : []);
    return { operations: rawOps.map(buildOpMetadataFields) };
  }

  function buildOpShowData(input) {
    var src = input || {}, meta = buildOpMetadataFields(src, typeof src.position === 'number' ? src.position : 0);
    var wcObj;
    if (src.working_copy && typeof src.working_copy === 'object') {
      wcObj = {
        before: optVal(src.working_copy.before),
        after: String(src.working_copy.after || ''),
        changed: Boolean(src.working_copy.changed)
      };
    } else {
      var afterWc = String(src.working_copy || 'ord-change-4091');
      var beforeWc = optVal(src.before_wc);
      wcObj = {
        before: beforeWc,
        after: afterWc,
        changed: src.working_copy_changed !== undefined ? Boolean(src.working_copy_changed) : (beforeWc !== afterWc)
      };
    }
    var createdRevisions = arrVal(src.created_revisions).map(function (r) {
      var it = r || {};
      return {
        change_id: String(it.change_id || ''),
        revision: String(it.revision || ''),
        description: String(it.description || '')
      };
    });
    var branches = arrVal(src.branches).map(function (b) {
      var it = b || {};
      return {
        name: String(it.name || ''),
        status: String(it.status || it.kind || 'moved'),
        before: optVal(it.before),
        after: optVal(it.after)
      };
    });
    var out = Object.assign(meta, {
      created_revisions: createdRevisions,
      working_copy: wcObj,
      branches: branches
    });
    var includePatch = Boolean(src.include_patch || src.patch);
    var includeStat = Boolean(src.include_stat || includePatch || (Array.isArray(src.stat) && src.include_stat !== false));
    if (includeStat) {
      out.stat = arrVal(src.stat).map(function (d) {
        var it = d || {}, bin = Boolean(it.binary);
        var entry = {
          status: String(it.status || it.change || it.kind || 'modified'),
          path: String(it.path || ''),
          insertions: bin ? null : (typeof it.insertions === 'number' ? it.insertions : (typeof it.added === 'number' ? it.added : 0)),
          deletions: bin ? null : (typeof it.deletions === 'number' ? it.deletions : (typeof it.removed === 'number' ? it.removed : 0)),
          binary: bin
        };
        if (includePatch) entry.patch = optVal(it.patch);
        return entry;
      });
    }
    return out;
  }

  function attach(api) {
    if (!api || typeof api.cliEnvelope !== 'function') return api;
    var cliEnvelope = api.cliEnvelope;
    Object.assign(api, {
      buildAgentData: buildAgentData,
      buildAgent: function (input, options) { return cliEnvelope('agent', buildAgentData(input), options); },
      buildAgentListData: buildAgentListData,
      buildAgentList: function (input, options) { return cliEnvelope('agent list', buildAgentListData(input), options); },
      buildAgentShowData: buildAgentShowData,
      buildAgentShow: function (input, options) { return cliEnvelope('agent show', buildAgentShowData(input), options); },
      buildAgentDiffData: buildAgentDiffData,
      buildAgentDiff: function (input, options) { return cliEnvelope('agent diff', buildAgentDiffData(input), options); },
      buildAgentPolicyData: buildAgentPolicyData,
      buildAgentPolicy: function (input, options) { return cliEnvelope('agent policy', buildAgentPolicyData(input), options); },
      buildAgentCloseData: buildAgentCloseData,
      buildAgentClose: function (input, options) { return cliEnvelope('agent close', buildAgentCloseData(input), options); },
      buildOpLogData: buildOpLogData,
      buildOpLog: function (input, options) { return cliEnvelope('op log', buildOpLogData(input), options); },
      buildOpShowData: buildOpShowData,
      buildOpShow: function (input, options) { return cliEnvelope('op show', buildOpShowData(input), options); }
    });
    return api;
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = attach;
  }
  if (root && root.OrdCliEnvelope) {
    attach(root.OrdCliEnvelope);
  }
})(typeof window !== 'undefined' ? window : globalThis);
