//! Pure-Rust offline HTML5 provenance viewer for `ord provenance <REVSET> --format html`.
//!
//! Zero external Cargo dependencies and zero external network assets. All
//! untrusted bytes are sanitized via `crate::display::escape` and escaped for
//! HTML and `<script>` JSON.

use std::fmt::Write as _;

use pqvcs_cli_core::html_viewer::{
    escape_html, escape_json_string, render_document, Banner, HtmlDocument, Tone,
};

use super::super::log::{hex_prefix, HEX_PREFIX, RUN_PREFIX};
use super::{ProvenanceReport, ADVISORY_NOTE};

const PAGE_JS: &str = r#"
(function () {
  var dataEl = document.getElementById('ord-viewer-data');
  if (!dataEl) return;
  var payload;
  try {
    payload = JSON.parse(dataEl.textContent || '{}');
  } catch (_e) {
    return;
  }
  var entries = payload.entries || {};
  var rows = document.querySelectorAll('.list-row');
  var trustTabs = document.querySelectorAll('.filter-tab[data-trust]');
  var kindPills = document.querySelectorAll('.filter-pill[data-kind]');
  var titleEl = document.getElementById('detail-heading');
  var badgeEl = document.getElementById('inspector-badge');
  var tableEl = document.getElementById('inspector-table');
  var filesEl = document.getElementById('inspector-files');
  var revsEl = document.getElementById('inspector-revs');
  var actionsEl = document.getElementById('inspector-actions');
  var emptyEl = document.getElementById('empty-filter-msg');

  var activeTrust = 'all';
  var activeKind = 'all';

  function renderEntry(id) {
    var item = entries[id];
    if (!item) return;
    rows.forEach(function (r) {
      var active = r.getAttribute('data-entry') === id;
      r.classList.toggle('selected', active);
      r.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    if (titleEl) titleEl.textContent = item.title;
    if (badgeEl) {
      badgeEl.textContent = item.trust;
      badgeEl.className = 'badge badge-' + item.tone;
    }
    if (tableEl) {
      tableEl.textContent = '';
      var meta = item.meta || [];
      for (var i = 0; i < meta.length; i++) {
        var tr = document.createElement('tr');
        var th = document.createElement('th');
        th.textContent = meta[i][0];
        var td = document.createElement('td');
        td.textContent = meta[i][1];
        tr.appendChild(th);
        tr.appendChild(td);
        tableEl.appendChild(tr);
      }
    }
    if (filesEl) {
      filesEl.textContent = '';
      var files = item.files || [];
      if (files.length === 0) {
        var emptyLi = document.createElement('li');
        emptyLi.textContent = '(no changed files)';
        filesEl.appendChild(emptyLi);
      } else {
        for (var f = 0; f < files.length; f++) {
          var fli = document.createElement('li');
          fli.textContent = files[f];
          filesEl.appendChild(fli);
        }
      }
    }
    if (revsEl) {
      revsEl.textContent = '';
      var revs = item.revisions || [];
      if (revs.length === 0) {
        var rEmpty = document.createElement('li');
        rEmpty.textContent = '(no revisions)';
        revsEl.appendChild(rEmpty);
      } else {
        for (var j = 0; j < revs.length; j++) {
          var rli = document.createElement('li');
          rli.textContent = revs[j];
          revsEl.appendChild(rli);
        }
      }
    }
    if (actionsEl) {
      actionsEl.textContent = '';
      var cmds = item.commands || [];
      for (var c = 0; c < cmds.length; c++) {
        var wrap = document.createElement('div');
        wrap.className = 'cli-action-row';
        var code = document.createElement('code');
        code.className = 'cli-cmd';
        code.textContent = cmds[c];
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'copy-btn js-copy-cmd';
        btn.setAttribute('data-cmd', cmds[c]);
        btn.textContent = 'Copy';
        wrap.appendChild(code);
        wrap.appendChild(btn);
        actionsEl.appendChild(wrap);
      }
    }
    if (window.ordViewer) window.ordViewer.announce('Selected ' + item.title);
  }

  function applyFilters() {
    var visibleCount = 0;
    rows.forEach(function (row) {
      var t = row.getAttribute('data-trust') || '';
      var k = row.getAttribute('data-kind') || '';
      var visible = (activeTrust === 'all' || t === activeTrust) &&
        (activeKind === 'all' || k === activeKind);
      row.hidden = !visible;
      if (visible) visibleCount++;
    });
    if (emptyEl) emptyEl.hidden = visibleCount > 0;
    if (window.ordViewer) {
      window.ordViewer.announce('Showing ' + visibleCount + ' provenance entries');
    }
  }

  rows.forEach(function (row) {
    row.addEventListener('click', function () {
      renderEntry(row.getAttribute('data-entry') || '');
    });
  });

  trustTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      activeTrust = tab.getAttribute('data-trust') || 'all';
      trustTabs.forEach(function (t) {
        t.setAttribute('aria-pressed', t === tab ? 'true' : 'false');
      });
      applyFilters();
    });
  });

  kindPills.forEach(function (pill) {
    pill.addEventListener('click', function () {
      activeKind = pill.getAttribute('data-kind') || 'all';
      kindPills.forEach(function (p) {
        p.setAttribute('aria-pressed', p === pill ? 'true' : 'false');
      });
      applyFilters();
    });
  });
})();
"#;

struct EntryView {
    id: String,
    kind: &'static str,
    title: String,
    subtitle: String,
    trust: &'static str,
    tone: Tone,
    meta: Vec<(&'static str, String)>,
    files: Vec<String>,
    revisions: Vec<String>,
    commands: Vec<String>,
}

fn trust_tone(status: &str) -> Tone {
    match status {
        "trusted" => Tone::Ok,
        "revoked" => Tone::Error,
        _ => Tone::Warn,
    }
}

fn shell_quote(raw: &str) -> String {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'$' | b'`' | b';'))
    {
        format!("'{}'", raw.replace('\'', "'\\''"))
    } else {
        raw.to_owned()
    }
}

fn collect_entries(report: &ProvenanceReport) -> Vec<EntryView> {
    let mut entries = Vec::with_capacity(
        report
            .human_signers
            .len()
            .saturating_add(report.agent_runs.len()),
    );

    for (idx, group) in report.human_signers.iter().enumerate() {
        let key_hex = hex::encode(group.key_id.as_bytes());
        let key_pref = hex_prefix(group.key_id.as_bytes(), HEX_PREFIX);
        let role_label = match (&group.label, group.is_you) {
            (Some(label), true) => format!("you ({})", crate::display::escape(label.as_bytes())),
            (None, true) => "you (local device)".to_owned(),
            (Some(label), false) => crate::display::escape(label.as_bytes()),
            (None, false) => format!("device {key_pref}"),
        };
        let trust = group.trust_status();
        let mut meta = vec![
            ("Actor Kind", "Human Signer".to_owned()),
            ("Key ID", key_hex),
            ("Local Device", group.is_you.to_string()),
            ("Trust Status", trust.to_owned()),
        ];
        if let Some(reason) = &group.revocation_reason {
            meta.push((
                "Revocation Reason",
                crate::display::escape(reason.as_bytes()),
            ));
        }
        let files: Vec<String> = group
            .changed_files
            .iter()
            .map(|p| crate::display::escape(p))
            .collect();
        let revisions: Vec<String> = group
            .revisions
            .iter()
            .map(|rev| {
                let desc = if rev.description.is_empty() {
                    "(no description)".to_owned()
                } else {
                    crate::display::escape(&rev.description)
                };
                format!("{} {}  {desc}", rev.change_id_prefix, rev.revision_prefix)
            })
            .collect();
        let mut commands = vec!["ord key list".to_owned()];
        if let Some(first_rev) = group.revisions.first() {
            commands.push(format!("ord show -r {}", first_rev.revision_prefix));
        }
        entries.push(EntryView {
            id: format!("human-{idx}"),
            kind: "human",
            title: role_label,
            subtitle: format!(
                "{key_pref} · {} rev · {} files",
                group.revisions.len(),
                group.changed_files.len()
            ),
            trust,
            tone: trust_tone(trust),
            meta,
            files,
            revisions,
            commands,
        });
    }

    for (idx, group) in report.agent_runs.iter().enumerate() {
        let run_hex = hex::encode(&group.run_id);
        let run_pref = hex_prefix(&group.run_id, RUN_PREFIX);
        let key_hex = hex::encode(group.key_id.as_bytes());
        let workload = group
            .workload
            .as_deref()
            .map(crate::display::escape)
            .unwrap_or_else(|| "(workload unknown)".to_owned());
        let trust = group.delegator.trust_status();
        let delegator_str = match (group.delegator.key_id, &group.delegator.label) {
            (Some(dk), Some(label)) => format!(
                "{} ({})",
                crate::display::escape(label.as_bytes()),
                hex_prefix(dk.as_bytes(), HEX_PREFIX)
            ),
            (Some(dk), None) => hex_prefix(dk.as_bytes(), HEX_PREFIX),
            (None, _) => "(unknown)".to_owned(),
        };
        let mut meta = vec![
            ("Actor Kind", "Delegated Agent Run".to_owned()),
            ("Run ID", run_hex),
            ("Agent Key ID", key_hex),
            ("Workload", workload.clone()),
            ("Delegator", delegator_str),
            ("Delegator Trust", trust.to_owned()),
        ];
        if let Some(reason) = &group.delegator.revocation_reason {
            meta.push((
                "Revocation Reason",
                crate::display::escape(reason.as_bytes()),
            ));
        }
        let files: Vec<String> = group
            .changed_files
            .iter()
            .map(|p| crate::display::escape(p))
            .collect();
        let revisions: Vec<String> = group
            .revisions
            .iter()
            .map(|rev| {
                let desc = if rev.description.is_empty() {
                    "(no description)".to_owned()
                } else {
                    crate::display::escape(&rev.description)
                };
                format!("{} {}  {desc}", rev.change_id_prefix, rev.revision_prefix)
            })
            .collect();
        let commands = vec![
            format!("ord agent show {run_pref}"),
            format!("ord undo --run {run_pref}"),
        ];
        entries.push(EntryView {
            id: format!("agent-{idx}"),
            kind: "agent",
            title: format!("Agent Run {run_pref}"),
            subtitle: format!(
                "{workload} · {} rev · {} files",
                group.revisions.len(),
                group.changed_files.len()
            ),
            trust,
            tone: trust_tone(trust),
            meta,
            files,
            revisions,
            commands,
        });
    }

    entries
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", escape_json_string(item));
    }
    out.push(']');
}

fn build_json_payload(entries: &[EntryView]) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("{\"entries\":{");
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\"{}\":{{\"title\":\"{}\",\"trust\":\"{}\",\"tone\":\"{}\",\"meta\":[",
            escape_json_string(&entry.id),
            escape_json_string(&entry.title),
            escape_json_string(entry.trust),
            entry.tone.as_class(),
        );
        for (m_idx, (k, v)) in entry.meta.iter().enumerate() {
            if m_idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "[\"{}\",\"{}\"]",
                escape_json_string(k),
                escape_json_string(v)
            );
        }
        out.push_str("],\"files\":");
        push_json_str_array(&mut out, &entry.files);
        out.push_str(",\"revisions\":");
        push_json_str_array(&mut out, &entry.revisions);
        out.push_str(",\"commands\":");
        push_json_str_array(&mut out, &entry.commands);
        out.push('}');
    }
    out.push_str("}}");
    out
}

/// Renders an interactive offline HTML5 provenance viewer for
/// `ord provenance <REVSET> --format html`.
pub(super) fn render_html(report: &ProvenanceReport) -> String {
    let entries = collect_entries(report);
    let json = build_json_payload(&entries);
    let revset_display = crate::display::escape(report.revset.as_bytes());
    let cli_cmd = format!("ord provenance {}", shell_quote(&revset_display));

    let mut body = String::with_capacity(4096);
    body.push_str("<div class=\"workspace\">\n");
    body.push_str("<section class=\"panel\" aria-label=\"Signers and agent runs\">\n");
    body.push_str("  <div class=\"panel-header\">\n");
    body.push_str("    <div class=\"panel-header-row\">\n");
    body.push_str("      <h2 class=\"panel-title\">Signers &amp; Agent Runs</h2>\n");
    let _ = writeln!(
        body,
        "      <span class=\"panel-meta tabular-nums\">{} human &middot; {} agent</span>",
        report.human_signers.len(),
        report.agent_runs.len(),
    );
    body.push_str("    </div>\n");
    body.push_str(
        "    <div class=\"filter-row\" role=\"group\" aria-label=\"Filter by trust status\">\n",
    );
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-trust=\"all\" aria-pressed=\"true\">All Statuses</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-trust=\"trusted\" aria-pressed=\"false\">Trusted</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-trust=\"untrusted\" aria-pressed=\"false\">Untrusted</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-trust=\"revoked\" aria-pressed=\"false\">Revoked</button>\n");
    body.push_str("    </div>\n");
    body.push_str(
        "    <div class=\"filter-row\" role=\"group\" aria-label=\"Filter by actor kind\">\n",
    );
    body.push_str("      <button type=\"button\" class=\"filter-pill\" data-kind=\"all\" aria-pressed=\"true\">All Actors</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-pill\" data-kind=\"human\" aria-pressed=\"false\">Human Signers</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-pill\" data-kind=\"agent\" aria-pressed=\"false\">Agent Runs</button>\n");
    body.push_str("    </div>\n");
    body.push_str("  </div>\n");

    body.push_str("  <div class=\"list-items\">\n");
    for (idx, entry) in entries.iter().enumerate() {
        let sel_cls = if idx == 0 { " selected" } else { "" };
        let pressed = if idx == 0 { "true" } else { "false" };
        let _ = writeln!(
            body,
            "    <button type=\"button\" class=\"list-row{sel_cls}\" data-entry=\"{}\" data-trust=\"{}\" data-kind=\"{}\" aria-pressed=\"{pressed}\">\n      <div class=\"row-main\"><div class=\"row-title\">{}</div><div class=\"row-sub tabular-nums\">{}</div></div>\n      <span class=\"badge badge-{}\">{}</span>\n    </button>",
            escape_html(&entry.id),
            escape_html(entry.trust),
            escape_html(entry.kind),
            escape_html(&entry.title),
            escape_html(&entry.subtitle),
            entry.tone.as_class(),
            escape_html(entry.trust),
        );
    }
    body.push_str("  </div>\n");
    let empty_hidden = if entries.is_empty() { "" } else { " hidden" };
    let _ = writeln!(
        body,
        "  <div id=\"empty-filter-msg\" class=\"empty-msg\"{empty_hidden}>No signers or agent runs match the active filters.</div>"
    );

    body.push_str("  <div class=\"panel-footer\">\n");
    body.push_str("    <div class=\"footer-heading\">Verification Summary</div>\n");
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Revisions</span><span class=\"summary-val tabular-nums\">{} total ({} human, {} agent)</span></div>",
        report.total_revisions(),
        report.human_revision_count(),
        report.agent_revision_count(),
    );
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Verified Store</span><span class=\"summary-val tabular-nums\">{} ops &middot; {} signers &middot; {} objects</span></div>",
        report.verification.operations,
        report.verification.signers.len(),
        report.verification.objects,
    );
    body.push_str("  </div>\n");
    body.push_str("</section>\n");

    let first = entries.first();
    body.push_str(
        "<section class=\"panel inspector\" aria-label=\"Provenance detail inspector\">\n",
    );
    body.push_str("  <div class=\"inspector-head\">\n");
    body.push_str("    <div>\n");
    body.push_str("      <div class=\"inspector-kicker\">Detail Inspector</div>\n");
    let init_title = first
        .map(|e| e.title.as_str())
        .unwrap_or("No Signers Found");
    let init_badge = first.map(|e| e.trust).unwrap_or("empty");
    let init_tone = first.map(|e| e.tone.as_class()).unwrap_or("neutral");
    let _ = writeln!(
        body,
        "      <h2 id=\"detail-heading\" class=\"inspector-title\" tabindex=\"-1\">{}</h2>",
        escape_html(init_title),
    );
    body.push_str("    </div>\n");
    let _ = writeln!(
        body,
        "    <span id=\"inspector-badge\" class=\"badge badge-{init_tone}\">{}</span>",
        escape_html(init_badge),
    );
    body.push_str("  </div>\n");

    body.push_str("  <div class=\"kv-table-wrap\">\n    <table class=\"kv-table\">\n      <tbody id=\"inspector-table\">\n");
    if let Some(entry) = first {
        for (k, v) in &entry.meta {
            let _ = writeln!(
                body,
                "        <tr><th>{}</th><td class=\"tabular-nums\">{}</td></tr>",
                escape_html(k),
                escape_html(v),
            );
        }
    }
    body.push_str("      </tbody>\n    </table>\n  </div>\n");

    body.push_str("  <div>\n    <h3 class=\"section-heading\">Changed Files</h3>\n    <div class=\"projection-card projection-list\">\n      <ul id=\"inspector-files\" class=\"stack-list summary-val\">\n");
    if let Some(entry) = first {
        if entry.files.is_empty() {
            body.push_str("        <li>(no changed files)</li>\n");
        } else {
            for file in &entry.files {
                let _ = writeln!(body, "        <li>{}</li>", escape_html(file));
            }
        }
    } else {
        body.push_str("        <li>(no changed files)</li>\n");
    }
    body.push_str("      </ul>\n    </div>\n  </div>\n");

    body.push_str("  <div>\n    <h3 class=\"section-heading\">Revisions</h3>\n    <div class=\"projection-card projection-list\">\n      <ul id=\"inspector-revs\" class=\"stack-list summary-val\">\n");
    if let Some(entry) = first {
        if entry.revisions.is_empty() {
            body.push_str("        <li>(no revisions)</li>\n");
        } else {
            for rev in &entry.revisions {
                let _ = writeln!(body, "        <li>{}</li>", escape_html(rev));
            }
        }
    } else {
        body.push_str("        <li>(no revisions)</li>\n");
    }
    body.push_str("      </ul>\n    </div>\n  </div>\n");

    body.push_str("  <div>\n    <h3 class=\"section-heading\">CLI Follow-Up Commands</h3>\n    <div id=\"inspector-actions\" class=\"stack-list\">\n");
    if let Some(entry) = first {
        for cmd in &entry.commands {
            let esc = escape_html(cmd);
            let _ = writeln!(
                body,
                "      <div class=\"cli-action-row\"><code class=\"cli-cmd\">{esc}</code><button type=\"button\" class=\"copy-btn js-copy-cmd\" data-cmd=\"{esc}\">Copy</button></div>"
            );
        }
    }
    body.push_str("    </div>\n  </div>\n");

    if !report.warnings.is_empty() {
        body.push_str("  <div>\n    <h3 class=\"section-heading\">Warnings</h3>\n    <div class=\"projection-card\">\n");
        for warning in &report.warnings {
            let _ = writeln!(
                body,
                "      <div class=\"projection-row\"><span class=\"projection-val\">{}</span></div>",
                escape_html(&crate::display::escape(warning.as_bytes())),
            );
        }
        body.push_str("    </div>\n  </div>\n");
    }

    body.push_str("  <div class=\"offline-note\">\n");
    body.push_str("    <span>Offline provenance verification. Zero network requests.</span>\n");
    body.push_str("    <span class=\"tabular-nums\">verified-offline</span>\n");
    body.push_str("  </div>\n");
    body.push_str("</section>\n");
    body.push_str("</div>");

    render_document(&HtmlDocument {
        title: "Ordinality — Offline Provenance Audit",
        heading: "Offline Provenance Audit",
        subject: Some(&revset_display),
        status_label: "VERIFIED OFFLINE",
        status_tone: Tone::Ok,
        cli_command: &cli_cmd,
        banner: Some(Banner {
            tone: Tone::Warn,
            label: "Advisory",
            message: ADVISORY_NOTE,
        }),
        body_html: &body,
        extra_css: "",
        json_payload: &json,
        page_js: PAGE_JS,
    })
}

#[cfg(test)]
#[path = "html_export_tests.rs"]
mod tests;
