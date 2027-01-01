if (byId('home-preview')) {
  const homeSteps = [
    {
      cmd: '$ ord save -m "Save dashboard"  # rev_4091',
      line1Label: 'Recorded: ',
      line1Val: 'charts/Sales.tsx (BarChart baseline)',
      line2Label: 'Untouched: ',
      line2Val: 'toolbar/Export.tsx (not yet added)',
      proof: 'Verified (rev_4091)'
    },
    {
      cmd: '$ ord agent --name agent --scope "charts/**" -- ./update-chart  # run 8f2a',
      line1Label: 'Changed: ',
      line1Val: 'charts/Sales.tsx (BarChart -> LineChart)',
      line2Label: 'Preserves: ',
      line2Val: 'toolbar/Export.tsx (human rev_4093)',
      proof: 'Verified (warrant allowed.acw)'
    },
    {
      cmd: '$ ord save -m "Add CSV export"  # rev_4093',
      line1Label: 'Added: ',
      line1Val: 'toolbar/Export.tsx (+24 -0)',
      line2Label: 'Separate from: ',
      line2Val: 'charts/Sales.tsx (agent run 8f2a)',
      proof: 'Verified (rev_4093)'
    }
  ];
  const dryRunState = {
    cmd: '$ ord undo --run 8f2a --dry-run',
    line1Label: 'Reverts: ',
    line1Val: 'charts/Sales.tsx',
    line2Label: 'Preserves: ',
    line2Val: 'toolbar/Export.tsx',
    proof: 'Verified'
  };

  const rows = [...document.querySelectorAll('#home-preview-list .hero-preview-row')];
  const dryRunBtn = byId('home-dry-run-btn');
  const readout = byId('home-preview-readout');
  let selectedHomeStep = 1;
  let dryRunActive = true;

  function renderHomePreview() {
    rows.forEach((row, i) => {
      const active = i === selectedHomeStep;
      row.classList.toggle('is-active', active);
      row.setAttribute('aria-pressed', String(active));
    });
    if (dryRunBtn) {
      dryRunBtn.setAttribute('aria-pressed', String(dryRunActive));
      dryRunBtn.classList.toggle('primary', dryRunActive);
      dryRunBtn.classList.toggle('outline', !dryRunActive);
    }
    if (!readout) return;
    const state = dryRunActive ? dryRunState : homeSteps[selectedHomeStep];
    readout.innerHTML = '';
    const lines = [
      ['cli-cmd', state.cmd, ''],
      ['cli-val', state.line1Val, state.line1Label],
      ['cli-val', state.line2Val, state.line2Label],
      ['cli-ok', state.proof, 'Proof change.ocp: ']
    ];
    for (const [cls, value, prefix] of lines) {
      const div = document.createElement('div');
      if (prefix) div.append(prefix);
      const span = document.createElement('span');
      span.className = cls;
      span.textContent = value;
      div.append(span);
      readout.append(div);
    }
  }

  rows.forEach(row => {
    row.addEventListener('click', () => {
      selectedHomeStep = Number(row.dataset.homeStep);
      dryRunActive = false;
      renderHomePreview();
    });
  });

  if (dryRunBtn) {
    dryRunBtn.addEventListener('click', () => {
      dryRunActive = !dryRunActive;
      if (dryRunActive) selectedHomeStep = 1;
      renderHomePreview();
    });
  }

  renderHomePreview();
}

/* @workflow-only-start */
function createSalesChartInspector({ getStep, isBarChartActive }) {
  const chartBars = [...document.querySelectorAll('#wf-chart-bars rect')];
  const chartPoints = [...document.querySelectorAll('#wf-chart-line circle.sales-point')];
  const chartMonths = [...document.querySelectorAll('#wf-sales-svg .sales-months text')];
  const chartGuide = byId('wf-chart-guide');
  const chartRing = byId('wf-chart-ring');
  const salesInspectorSummary = byId('wf-sales-inspector-summary');

  const salesMonths = [
    { month: 'Jan', value: '$58k', x: 45, y: 102 },
    { month: 'Feb', value: '$93k', x: 135, y: 67 },
    { month: 'Mar', value: '$70k', x: 225, y: 90 },
    { month: 'Apr', value: '$122k', x: 315, y: 38 },
    { month: 'May', value: '$102k', x: 405, y: 58 },
    { month: 'Jun', value: '$144k', x: 495, y: 16 }
  ];
  let selectedMonth = 3;

  function getChartAttribution(isBars) {
    if (getStep() === 0) {
      return {
        component: 'BarChart',
        source: 'You · charts/Sales.tsx · rev_4091',
        diffNote: 'Baseline snapshot'
      };
    }
    if (getStep() === 1) {
      return {
        component: 'LineChart',
        source: 'Agent run 8f2a · charts/Sales.tsx',
        diffNote: 'Changed from BarChart'
      };
    }
    if (getStep() === 2) {
      return {
        component: 'LineChart',
        source: 'Agent run 8f2a · charts/Sales.tsx',
        diffNote: 'Export CSV added separately'
      };
    }
    if (isBars) {
      return {
        component: 'BarChart',
        source: 'Reverted run 8f2a · charts/Sales.tsx',
        diffNote: 'Export CSV preserved'
      };
    }
    return {
      component: 'LineChart',
      source: 'Agent run 8f2a · charts/Sales.tsx',
      diffNote: 'Undo reverts to BarChart'
    };
  }

  function renderChartInspector(isBars) {
    const datum = salesMonths[selectedMonth] || salesMonths[3];
    if (chartGuide) {
      chartGuide.setAttribute('x1', String(datum.x));
      chartGuide.setAttribute('x2', String(datum.x));
      chartGuide.setAttribute('y1', String(datum.y));
    }
    if (chartRing) {
      chartRing.setAttribute('cx', String(datum.x));
      chartRing.setAttribute('cy', String(datum.y));
    }
    chartBars.forEach((bar, i) => {
      const selected = i === selectedMonth;
      bar.classList.toggle('is-selected', selected);
      bar.setAttribute('aria-pressed', String(selected));
    });
    chartPoints.forEach((pt, i) => {
      const selected = i === selectedMonth;
      pt.classList.toggle('is-selected', selected);
      pt.setAttribute('aria-pressed', String(selected));
    });
    chartMonths.forEach((label, i) => {
      label.classList.toggle('is-selected', i === selectedMonth);
    });
    if (salesInspectorSummary) {
      const attr = getChartAttribution(isBars);
      salesInspectorSummary.innerHTML = '';
      const monthEl = document.createElement('strong');
      monthEl.className = 'sales-inspector-month';
      monthEl.textContent = datum.month;
      const valEl = document.createElement('code');
      valEl.className = 'sales-inspector-val';
      valEl.textContent = datum.value;
      const sourceSpan = document.createElement('span');
      sourceSpan.append(`${attr.component} (`);
      const sourceCode = document.createElement('code');
      sourceCode.textContent = attr.source;
      sourceSpan.append(sourceCode, ')');
      const diffSpan = document.createElement('span');
      diffSpan.textContent = attr.diffNote;
      const makeSep = () => {
        const sep = document.createElement('span');
        sep.className = 'sales-inspector-sep';
        sep.setAttribute('aria-hidden', 'true');
        sep.textContent = '·';
        return sep;
      };
      salesInspectorSummary.append(monthEl, makeSep(), valEl, makeSep(), sourceSpan, makeSep(), diffSpan);
    }
  }

  function selectChartMonth(index, moveFocus = false) {
    const count = salesMonths.length;
    selectedMonth = ((index % count) + count) % count;
    const isBars = isBarChartActive();
    renderChartInspector(isBars);
    if (moveFocus) {
      const target = (isBars ? chartBars : chartPoints)[selectedMonth];
      if (target) target.focus();
    }
  }

  function bindChartItems(items) {
    items.forEach((item, index) => {
      item.addEventListener('click', () => selectChartMonth(index));
      item.addEventListener('focus', () => {
        if (selectedMonth !== index) selectChartMonth(index);
      });
      item.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          selectChartMonth(index);
        } else if (event.key === 'ArrowRight') {
          event.preventDefault();
          selectChartMonth(index + 1, true);
        } else if (event.key === 'ArrowLeft') {
          event.preventDefault();
          selectChartMonth(index - 1, true);
        } else if (event.key === 'Home') {
          event.preventDefault();
          selectChartMonth(0, true);
        } else if (event.key === 'End') {
          event.preventDefault();
          selectChartMonth(salesMonths.length - 1, true);
        }
      });
    });
  }

  bindChartItems(chartBars);
  bindChartItems(chartPoints);

  return renderChartInspector;
}
/* @workflow-only-end */
