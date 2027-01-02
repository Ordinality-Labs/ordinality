//! Inline Range Summary card, compare controls, and CLI recovery command
//! builders for the offline HTML operation timeline viewer.

pub(super) const JS_RANGE: &str = r#"
(function () {
  function buildRangeSummary(ops, opA, opB) {
    var minPos = Math.min(opA.position, opB.position);
    var maxPos = Math.max(opA.position, opB.position);
    var spanOps = [];
    for (var i = 0; i < ops.length; i++) {
      if (ops[i].position >= minPos && ops[i].position <= maxPos) {
        spanOps.push(ops[i]);
      }
    }
    spanOps.sort(function (a, b) {
      if (a.position !== b.position) return a.position - b.position;
      if (a.timeMs !== b.timeMs) return a.timeMs - b.timeMs;
      return a.idx - b.idx;
    });

    var actorCounts = { human: 0, agent: 0, bridge: 0 };
    var undoneTotal = 0;
    var runSeen = {};
    var runPrefixes = [];
    var createdTotal = 0;
    var createdOverflowTotal = 0;
    var branchOverflowTotal = 0;
    var foldedByName = {};
    var branchNames = [];

    spanOps.forEach(function (item) {
      if (actorCounts[item.actor] !== undefined) actorCounts[item.actor] += 1;
      if (item.undone) undoneTotal += 1;
      if (item.agentRun && !runSeen[item.agentRun]) {
        runSeen[item.agentRun] = true;
        runPrefixes.push(item.agentRunPrefix || item.agentRun);
      }
      createdTotal += (item.created ? item.created.length : 0) + (item.createdOverflow || 0);
      createdOverflowTotal += (item.createdOverflow || 0);
      branchOverflowTotal += (item.branchDeltasOverflow || 0);
      (item.branchDeltas || []).forEach(function (d) {
        if (!foldedByName[d.name]) {
          branchNames.push(d.name);
          foldedByName[d.name] = {
            name: d.name,
            before: d.before || null,
            after: d.after || null
          };
        } else {
          foldedByName[d.name].after = d.after || null;
        }
      });
    });

    var netDeltas = [];
    branchNames.sort();
    branchNames.forEach(function (name) {
      var entry = foldedByName[name];
      if (entry.before === entry.after) return;
      var kind = entry.before === null ? 'added' : (entry.after === null ? 'deleted' : 'moved');
      netDeltas.push({ name: entry.name, kind: kind, before: entry.before, after: entry.after });
    });

    var card = document.createElement('div');
    card.id = 'range-summary-card';
    card.className = 'range-summary';

    var title = document.createElement('h3');
    title.className = 'range-summary-title';
    title.textContent = 'Range Summary';
    card.appendChild(title);

    var pair = document.createElement('div');
    pair.className = 'range-summary-pair';
    pair.textContent = '#' + opA.position + ' ' + opA.opPrefix + ' -> #' + opB.position + ' ' + opB.opPrefix;
    card.appendChild(pair);

    var stats = document.createElement('div');
    stats.className = 'range-summary-stats';

    var actorParts = [];
    if (actorCounts.human > 0) actorParts.push(actorCounts.human + ' human');
    if (actorCounts.agent > 0) actorParts.push(actorCounts.agent + ' agent');
    if (actorCounts.bridge > 0) actorParts.push(actorCounts.bridge + ' bridge');
    var opStat = document.createElement('div');
    opStat.className = 'range-summary-stat';
    opStat.textContent = spanOps.length + (spanOps.length === 1 ? ' operation' : ' operations')
      + (actorParts.length ? ' (' + actorParts.join(', ') + ')' : '')
      + ' · ' + undoneTotal + ' undone';
    stats.appendChild(opStat);

    var runStat = document.createElement('div');
    runStat.className = 'range-summary-stat';
    runStat.textContent = runPrefixes.length + (runPrefixes.length === 1 ? ' agent run' : ' agent runs')
      + (runPrefixes.length ? ' (' + runPrefixes.join(', ') + ')' : '');
    stats.appendChild(runStat);

    var revStat = document.createElement('div');
    revStat.className = 'range-summary-stat';
    revStat.textContent = createdTotal + (createdTotal === 1 ? ' created revision' : ' created revisions');
    stats.appendChild(revStat);
    if (createdOverflowTotal > 0) {
      var revNote = document.createElement('div');
      revNote.className = 'range-delta-note';
      revNote.textContent = 'Partial revision details (' + createdOverflowTotal + ' omitted from export)';
      stats.appendChild(revNote);
    }
    card.appendChild(stats);

    var bHdr = document.createElement('div');
    bHdr.className = 'kv-label';
    bHdr.textContent = 'Net Branch Deltas (' + netDeltas.length + ')';
    card.appendChild(bHdr);

    if (netDeltas.length === 0) {
      var noneEl = document.createElement('div');
      noneEl.className = 'range-delta-note';
      noneEl.textContent = 'No net branch changes across this span.';
      card.appendChild(noneEl);
    } else {
      var bList = document.createElement('ul');
      bList.className = 'detail-list';
      netDeltas.forEach(function (d) {
        var li = document.createElement('li');
        li.className = 'detail-item';
        var hdr = document.createElement('div');
        hdr.className = 'kv-row';
        var nameEl = document.createElement('span');
        nameEl.className = 'detail-mono';
        nameEl.textContent = d.name;
        var kindEl = document.createElement('span');
        kindEl.className = 'badge badge-' + d.kind;
        kindEl.textContent = d.kind;
        hdr.appendChild(nameEl);
        hdr.appendChild(kindEl);
        li.appendChild(hdr);
        var move = document.createElement('div');
        move.className = 'detail-mono';
        move.textContent = (d.before || '(none)') + ' -> ' + (d.after || '(none)');
        li.appendChild(move);
        bList.appendChild(li);
      });
      card.appendChild(bList);
    }
    if (branchOverflowTotal > 0) {
      var bNote = document.createElement('div');
      bNote.className = 'range-delta-note';
      bNote.textContent = 'Partial branch deltas (' + branchOverflowTotal + ' omitted from export)';
      card.appendChild(bNote);
    }
    return card;
  }

  function buildRangeBanner(op, compareOp, onSwap, onClear) {
    var banner = document.createElement('div');
    banner.id = 'range-compare-banner';
    banner.className = 'range-banner';
    var lbl = document.createElement('span');
    lbl.className = 'range-banner-label';
    lbl.textContent = 'Range Compare: ' + op.opPrefix + ' .. ' + compareOp.opPrefix;
    var actions = document.createElement('div');
    actions.className = 'range-banner-actions';
    var swapBtn = document.createElement('button');
    swapBtn.id = 'swap-compare-btn';
    swapBtn.type = 'button';
    swapBtn.className = 'range-swap-btn';
    swapBtn.textContent = 'Swap';
    swapBtn.setAttribute('aria-label', 'Swap compared operations');
    swapBtn.addEventListener('click', onSwap);
    var clrBtn = document.createElement('button');
    clrBtn.id = 'clear-compare-btn';
    clrBtn.type = 'button';
    clrBtn.className = 'range-clear-btn';
    clrBtn.textContent = 'Clear';
    clrBtn.setAttribute('aria-label', 'Clear range comparison');
    clrBtn.addEventListener('click', onClear);
    actions.appendChild(swapBtn);
    actions.appendChild(clrBtn);
    banner.appendChild(lbl);
    banner.appendChild(actions);
    return banner;
  }

  function buildComparePickRow(comparePicking, onToggle) {
    var pickRow = document.createElement('div');
    pickRow.className = 'compare-pick-row';
    var pickBtn = document.createElement('button');
    pickBtn.id = 'compare-pick-btn';
    pickBtn.type = 'button';
    pickBtn.className = 'compare-pick-btn';
    pickBtn.setAttribute('aria-pressed', comparePicking ? 'true' : 'false');
    pickBtn.textContent = comparePicking ? 'Cancel compare' : 'Compare with...';
    pickBtn.addEventListener('click', onToggle);
    var pickHint = document.createElement('div');
    pickHint.id = 'compare-pick-hint';
    pickHint.className = 'compare-pick-hint';
    pickHint.textContent = 'Select another operation in the timeline to compare (Esc to cancel).';
    pickHint.hidden = !comparePicking;
    pickRow.appendChild(pickBtn);
    pickRow.appendChild(pickHint);
    return pickRow;
  }

  function buildCliCommands(op, compareOp) {
    if (compareOp) {
      return [
        'ord op diff --from ' + op.opPrefix + ' --to ' + compareOp.opPrefix,
        'ord op diff --from ' + op.opPrefix + ' --to ' + compareOp.opPrefix + ' --stat',
        'ord op diff --from ' + op.opPrefix + ' --to ' + compareOp.opPrefix + ' --patch',
        'ord op show ' + op.opPrefix,
        'ord op restore ' + op.opPrefix + ' --dry-run'
      ];
    }
    var cmds = [
      'ord op show ' + op.opPrefix,
      'ord op diff --from ' + op.opPrefix + ' --to @',
      'ord op restore ' + op.opPrefix + ' --dry-run'
    ];
    if (op.agentRunPrefix) {
      cmds.push('ord undo --run ' + op.agentRunPrefix + ' --dry-run');
    }
    return cmds;
  }

  function opSummaryText(op) {
    if (op.created && op.created.length > 0) {
      var first = op.created[0];
      var s = first.change + ' ' + first.rev + (first.description ? ' — ' + first.description : '');
      if (op.created.length > 1 || op.createdOverflow > 0) {
        var total = op.created.length + (op.createdOverflow || 0);
        s += ' (+' + (total - 1) + ' more)';
      }
      return s;
    }
    if (op.gitSync) return op.gitSync;
    if (op.branchDeltas && op.branchDeltas.length > 0) {
      var b = op.branchDeltas[0];
      return b.kind + ' branch ' + b.name + (op.branchDeltas.length > 1 ? ' (+' + (op.branchDeltas.length - 1) + ' more)' : '');
    }
    if (op.secondInputLabel && op.secondInputPrefix) {
      return op.secondInputLabel + ' ' + op.secondInputPrefix;
    }
    return op.signer;
  }

  function makeKv(label, valueText, copyVal, copyText) {
    var box = document.createElement('div');
    box.className = 'kv';
    var lbl = document.createElement('div');
    lbl.className = 'kv-label';
    lbl.textContent = label;
    box.appendChild(lbl);
    var row = document.createElement('div');
    row.className = 'kv-row';
    var val = document.createElement('div');
    val.className = 'kv-val';
    val.textContent = valueText;
    row.appendChild(val);
    if (copyVal && copyText) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'copy-btn';
      btn.textContent = 'Copy';
      btn.setAttribute('aria-label', 'Copy ' + label);
      btn.addEventListener('click', function () { copyText(copyVal, btn, label); });
      row.appendChild(btn);
    }
    box.appendChild(row);
    return box;
  }

  function buildBranchDeltaItem(d) {
    var li = document.createElement('li');
    li.className = 'detail-item';
    var hdr = document.createElement('div');
    hdr.className = 'kv-row';
    var nameEl = document.createElement('span');
    nameEl.className = 'detail-mono';
    nameEl.textContent = d.name;
    var kindEl = document.createElement('span');
    kindEl.className = 'badge badge-' + d.kind;
    kindEl.textContent = d.kind;
    hdr.appendChild(nameEl);
    hdr.appendChild(kindEl);
    li.appendChild(hdr);
    var move = document.createElement('div');
    move.className = 'detail-mono';
    move.textContent = (d.before || '(none)') + ' -> ' + (d.after || '(none)');
    li.appendChild(move);
    return li;
  }

  function buildCreatedBox(op) {
    var cBox = document.createElement('div');
    cBox.className = 'kv';
    var cLbl = document.createElement('div');
    cLbl.className = 'kv-label';
    cLbl.textContent = 'Created Revisions (' + (op.created.length + (op.createdOverflow || 0)) + ')';
    cBox.appendChild(cLbl);
    var cList = document.createElement('ul');
    cList.className = 'detail-list';
    op.created.forEach(function (rev) {
      var li = document.createElement('li');
      li.className = 'detail-item';
      var topLine = document.createElement('div');
      topLine.className = 'detail-mono';
      topLine.textContent = rev.change + ' ' + rev.rev;
      li.appendChild(topLine);
      if (rev.description) {
        var desc = document.createElement('div');
        desc.textContent = rev.description;
        li.appendChild(desc);
      }
      cList.appendChild(li);
    });
    if (op.createdOverflow > 0) {
      var more = document.createElement('li');
      more.className = 'detail-item';
      more.textContent = '... ' + op.createdOverflow + ' additional revisions omitted';
      cList.appendChild(more);
    }
    cBox.appendChild(cList);
    return cBox;
  }

  function buildBranchDeltasBox(op) {
    var bBox = document.createElement('div');
    bBox.className = 'kv';
    var bLbl = document.createElement('div');
    bLbl.className = 'kv-label';
    bLbl.textContent = 'Branch Deltas (' + (op.branchDeltas.length + (op.branchDeltasOverflow || 0)) + ')';
    bBox.appendChild(bLbl);
    var bList = document.createElement('ul');
    bList.className = 'detail-list';
    op.branchDeltas.forEach(function (d) { bList.appendChild(buildBranchDeltaItem(d)); });
    if (op.branchDeltasOverflow > 0) {
      var bMore = document.createElement('li');
      bMore.className = 'detail-item';
      bMore.textContent = '... ' + op.branchDeltasOverflow + ' additional branch deltas omitted';
      bList.appendChild(bMore);
    }
    bBox.appendChild(bList);
    return bBox;
  }

  function buildCliSection(op, compareOp, copyText) {
    var cliSec = document.createElement('div');
    cliSec.className = 'cli-actions';
    var cliTitle = document.createElement('h3');
    cliTitle.className = 'cli-actions-title';
    cliTitle.textContent = compareOp ? 'CLI Recovery Commands (Range Compare)' : 'CLI Recovery Commands';
    cliSec.appendChild(cliTitle);
    buildCliCommands(op, compareOp).forEach(function (cmd) {
      var row = document.createElement('div');
      row.className = 'cli-action-row';
      var code = document.createElement('code');
      code.className = 'cli-cmd';
      code.textContent = cmd;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'cli-copy-btn';
      btn.textContent = 'Copy';
      btn.setAttribute('aria-label', 'Copy command: ' + cmd);
      btn.addEventListener('click', function () { copyText(cmd, btn, cmd); });
      row.appendChild(code);
      row.appendChild(btn);
      cliSec.appendChild(row);
    });
    return cliSec;
  }

  window.__ordOpRange = {
    opSummaryText: opSummaryText,
    makeKv: makeKv,
    buildRangeSummary: buildRangeSummary,
    buildRangeBanner: buildRangeBanner,
    buildComparePickRow: buildComparePickRow,
    buildCliCommands: buildCliCommands,
    buildCreatedBox: buildCreatedBox,
    buildBranchDeltasBox: buildBranchDeltasBox,
    buildCliSection: buildCliSection
  };
})();
"#;
