//! Interactive checklist filtering and Detail Inspector script for `ord proof verify --format html`.

pub(super) const PAGE_JS: &str = r#"
(function () {
  var dataEl = document.getElementById('ord-viewer-data');
  if (!dataEl) return;
  var payload;
  try {
    payload = JSON.parse(dataEl.textContent || '{}');
  } catch (_e) {
    return;
  }
  var checks = payload.checks || {};
  var rows = document.querySelectorAll('.list-row');
  var tabs = document.querySelectorAll('.filter-tab');
  var titleEl = document.getElementById('detail-heading');
  var badgeEl = document.getElementById('inspector-badge');
  var tableEl = document.getElementById('inspector-table');

  function renderTable(items) {
    if (!tableEl) return;
    tableEl.textContent = '';
    for (var i = 0; i < items.length; i++) {
      var tr = document.createElement('tr');
      var th = document.createElement('th');
      th.textContent = items[i][0];
      var td = document.createElement('td');
      var val = items[i][1];
      if (Array.isArray(val)) {
        var ul = document.createElement('ul');
        ul.className = 'stack-list';
        for (var j = 0; j < val.length; j++) {
          var li = document.createElement('li');
          li.textContent = val[j];
          ul.appendChild(li);
        }
        td.appendChild(ul);
      } else {
        td.textContent = val;
      }
      tr.appendChild(th);
      tr.appendChild(td);
      tableEl.appendChild(tr);
    }
  }

  function selectCheck(key) {
    var item = checks[key];
    if (!item) return;
    rows.forEach(function (r) {
      var active = r.getAttribute('data-check') === key;
      r.classList.toggle('selected', active);
      r.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    if (titleEl) titleEl.textContent = item.title;
    if (badgeEl) {
      badgeEl.textContent = item.badge;
      badgeEl.className = 'badge badge-' + item.tone;
    }
    renderTable(item.rows || []);
    if (window.ordViewer) window.ordViewer.announce('Selected ' + item.title);
  }

  rows.forEach(function (row) {
    row.addEventListener('click', function () {
      selectCheck(row.getAttribute('data-check') || '');
    });
  });

  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var filter = tab.getAttribute('data-filter') || 'all';
      tabs.forEach(function (t) {
        t.setAttribute('aria-pressed', t === tab ? 'true' : 'false');
      });
      var shown = 0;
      rows.forEach(function (row) {
        var cat = row.getAttribute('data-category') || '';
        var visible = filter === 'all' || cat === filter;
        row.hidden = !visible;
        if (visible) shown++;
      });
      if (window.ordViewer) {
        window.ordViewer.announce('Showing ' + shown + ' verification checks');
      }
    });
  });
})();
"#;
