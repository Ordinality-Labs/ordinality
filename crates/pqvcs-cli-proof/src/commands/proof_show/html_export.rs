//! Pure-Rust offline HTML diagnostic bundle viewer for `ord proof show --format html`.
//!
//! Strictly diagnostic (`diagnostic_only: true`): never renders an `Accepted`
//! or `Verified` badge. All untrusted fields are sanitized via
//! `pqvcs_cli_core::display::escape` and escaped for HTML and `<script>` JSON.

use std::fmt::Write as _;
use std::path::Path;

use pqvcs_cli_core::html_viewer::{
    escape_display_html, escape_display_json, escape_html, escape_json_string, render_document,
    Banner, HtmlDocument, Tone,
};
use pqvcs_wire_proofs::change_proof::{ProofEnvelope, ProofRecord, RecordKind};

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
  var sections = payload.sections || {};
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

  function selectSection(key, focusHeading) {
    var sec = sections[key];
    if (!sec) return;
    rows.forEach(function (r) {
      var active = r.getAttribute('data-section') === key;
      r.classList.toggle('selected', active);
      r.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    if (titleEl) titleEl.textContent = sec.title;
    if (badgeEl) {
      badgeEl.textContent = sec.badge;
      badgeEl.className = 'badge badge-' + sec.tone;
    }
    renderTable(sec.rows || []);
    if (focusHeading && titleEl) titleEl.focus();
    if (window.ordViewer) window.ordViewer.announce('Selected ' + sec.title);
  }

  rows.forEach(function (row) {
    row.addEventListener('click', function () {
      selectSection(row.getAttribute('data-section') || '', false);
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
        window.ordViewer.announce('Showing ' + shown + ' diagnostic sections');
      }
    });
  });
})();
"#;

fn opt_hex(record: Option<&ProofRecord>, id: u64) -> String {
    record
        .and_then(|r| r.bytes(id))
        .map(hex::encode)
        .unwrap_or_else(|| "(none)".to_owned())
}

fn opt_text_display(record: Option<&ProofRecord>, id: u64) -> String {
    record
        .and_then(|r| r.bytes(id))
        .map(crate::display::escape)
        .unwrap_or_else(|| "(none)".to_owned())
}

fn opt_bool(record: Option<&ProofRecord>, id: u64) -> &'static str {
    match record.and_then(|r| r.bool(id)) {
        Some(true) => "true",
        Some(false) => "false",
        None => "(none)",
    }
}

fn shell_quote_display(path: &Path) -> String {
    let raw = crate::display::escape(path.to_string_lossy().as_bytes());
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'$' | b'`' | b';'))
    {
        format!("'{}'", raw.replace('\'', "'\\''"))
    } else {
        raw
    }
}

fn push_json_kv_rows(out: &mut String, rows: &[(&str, Vec<String>)]) {
    out.push('[');
    for (idx, (label, values)) in rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "[\"{}\",", escape_json_string(label));
        if values.len() == 1 {
            if let Some(single) = values.first() {
                let _ = write!(out, "\"{}\"", escape_json_string(single));
            }
        } else {
            out.push('[');
            for (v_idx, val) in values.iter().enumerate() {
                if v_idx > 0 {
                    out.push(',');
                }
                let _ = write!(out, "\"{}\"", escape_json_string(val));
            }
            out.push(']');
        }
        out.push(']');
    }
    out.push(']');
}

fn push_json_section(
    out: &mut String,
    first: &mut bool,
    key: &str,
    title: &str,
    badge: &str,
    tone: &str,
    rows: &[(&str, Vec<String>)],
) {
    if !*first {
        out.push(',');
    }
    *first = false;
    let _ = write!(
        out,
        "\"{}\":{{\"title\":\"{}\",\"badge\":\"{}\",\"tone\":\"{}\",\"rows\":",
        escape_json_string(key),
        escape_json_string(title),
        escape_json_string(badge),
        escape_json_string(tone),
    );
    push_json_kv_rows(out, rows);
    out.push('}');
}

/// Renders an offline diagnostic HTML5 projection of `envelope` for
/// `ord proof show <PATH> --format html`.
pub(super) fn render_html(envelope: &ProofEnvelope, display_path: &Path) -> String {
    let record = |kind| envelope.record(kind);
    let header = record(RecordKind::Header);
    let repository = record(RecordKind::Repository);
    let proposal = record(RecordKind::Proposal);
    let warrant = record(RecordKind::Warrant);
    let publication = record(RecordKind::Publication);
    let result = record(RecordKind::Result);

    let schema = opt_text_display(header, 1);
    let producer_claim = opt_text_display(result, 5);
    let bundle_id = opt_hex(header, 2);
    let proof_digest = hex::encode(envelope.transport_digest);
    let repository_id = opt_hex(repository, 2);
    let change_id = opt_hex(proposal, 1);
    let proposal_digest = opt_hex(proposal, 9);
    let warrant_id = opt_hex(warrant, 3);

    let warrant_present = opt_bool(warrant, 1);
    let warrant_paths: Vec<String> = match warrant.and_then(|r| r.bytes_list(13)) {
        Some(items) if !items.is_empty() => {
            items.iter().map(|b| crate::display::escape(b)).collect()
        }
        Some(_) => vec!["(empty)".to_owned()],
        None => vec!["(none)".to_owned()],
    };

    let pub_kind = opt_text_display(publication, 1);
    let pub_target_ref = opt_text_display(publication, 2);
    let pub_before_git = opt_hex(publication, 3);
    let pub_after_git = opt_hex(publication, 4);
    let pub_git_tree = opt_hex(publication, 5);
    let pub_ordinal_head = opt_hex(publication, 6);
    let pub_mapping_record = opt_hex(publication, 7);
    let pub_receipt = opt_hex(publication, 8);
    let pub_reread = opt_bool(publication, 9);
    let pub_status = opt_text_display(publication, 10);

    let result_code = result.and_then(|r| r.bytes(2)).unwrap_or_default();
    let result_field = result.and_then(|r| r.bytes(3)).unwrap_or_default();
    let has_refusal =
        !((result_code.is_empty() || result_code == b"OK") && result_field.is_empty());
    let refusal_code_str = crate::display::escape(result_code);
    let refusal_field_str = crate::display::escape(result_field);

    let subject_name = display_path
        .file_name()
        .map(|n| crate::display::escape(n.to_string_lossy().as_bytes()))
        .unwrap_or_else(|| crate::display::escape(display_path.to_string_lossy().as_bytes()));
    let verify_cmd = format!("ord proof verify {}", shell_quote_display(display_path));

    let ids_rows = vec![
        ("Bundle ID", vec![bundle_id.clone()]),
        ("Proof Digest", vec![proof_digest.clone()]),
        ("Repository ID", vec![repository_id.clone()]),
        ("Change ID", vec![change_id.clone()]),
        ("Proposal Digest", vec![proposal_digest.clone()]),
        ("Warrant ID", vec![warrant_id.clone()]),
    ];
    let warrant_rows = vec![
        ("Warrant Present", vec![warrant_present.to_owned()]),
        ("Warrant ID", vec![warrant_id.clone()]),
        ("Allowed Paths", warrant_paths.clone()),
        ("Evidence Status", vec!["present_unverified".to_owned()]),
    ];
    let pub_rows = vec![
        ("Kind", vec![pub_kind.clone()]),
        ("Target Ref", vec![pub_target_ref.clone()]),
        ("Before Git Head", vec![pub_before_git.clone()]),
        ("After Git Commit", vec![pub_after_git.clone()]),
        ("Git Tree", vec![pub_git_tree.clone()]),
        ("Ordinal Head", vec![pub_ordinal_head.clone()]),
        ("Mapping Record", vec![pub_mapping_record.clone()]),
        ("Receipt", vec![pub_receipt.clone()]),
        ("Reread", vec![pub_reread.to_owned()]),
        ("Producer Status", vec![pub_status.clone()]),
    ];
    let refusal_rows = if has_refusal {
        vec![
            ("Source", vec!["producer_result_record".to_owned()]),
            ("Code", vec![refusal_code_str.clone()]),
            ("Field", vec![refusal_field_str.clone()]),
            ("Producer Status Claim", vec![producer_claim.clone()]),
        ]
    } else {
        vec![
            ("First Refusal", vec!["(none)".to_owned()]),
            ("Producer Status Claim", vec![producer_claim.clone()]),
        ]
    };

    let mut json = String::with_capacity(2048);
    json.push_str("{\"diagnostic_only\":true,\"sections\":{");
    let mut first = true;
    push_json_section(
        &mut json,
        &mut first,
        "ids",
        "Bundle & Proposal IDs",
        "Diagnostic Only",
        "warn",
        &ids_rows,
    );
    push_json_section(
        &mut json,
        &mut first,
        "warrant",
        "Warrant Scope",
        "present_unverified",
        "warn",
        &warrant_rows,
    );
    push_json_section(
        &mut json,
        &mut first,
        "publication",
        "Publication Metadata",
        "present_unverified",
        "warn",
        &pub_rows,
    );
    for (key, title) in [
        ("repository", "Repository Evidence"),
        ("proposal", "Proposal Evidence"),
        ("policy", "Policy Evidence"),
        ("authorization", "Authorization Evidence"),
        ("integration", "Integration Evidence"),
        ("durability", "Durability Evidence"),
    ] {
        let rows = vec![
            ("Section", vec![key.to_owned()]),
            ("Status", vec!["present_unverified".to_owned()]),
            (
                "Note",
                vec!["Not cryptographically verified; run 'ord proof verify <path>'.".to_owned()],
            ),
        ];
        push_json_section(
            &mut json,
            &mut first,
            key,
            title,
            "present_unverified",
            "warn",
            &rows,
        );
    }
    push_json_section(
        &mut json,
        &mut first,
        "first-refusal",
        "Producer Result & First Refusal",
        if has_refusal {
            "Producer Refusal"
        } else {
            "Producer Claim"
        },
        if has_refusal { "err" } else { "neutral" },
        &refusal_rows,
    );
    let _ = write!(
        json,
        "}},\"schema\":\"{}\"}}",
        escape_display_json(header.and_then(|r| r.bytes(1)).unwrap_or(b"(none)"))
    );

    let mut body = String::with_capacity(4096);
    body.push_str("<div class=\"workspace\">\n");
    body.push_str("<section class=\"panel\" aria-label=\"Diagnostic bundle sections\">\n");
    body.push_str("  <div class=\"panel-header\">\n");
    body.push_str("    <div class=\"panel-header-row\">\n");
    body.push_str("      <h2 class=\"panel-title\">Bundle Projection</h2>\n");
    body.push_str("      <span class=\"panel-meta tabular-nums\">8 unverified sections</span>\n");
    body.push_str("    </div>\n");
    body.push_str(
        "    <div class=\"filter-row\" role=\"group\" aria-label=\"Filter diagnostic sections\">\n",
    );
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"all\" aria-pressed=\"true\">All Sections</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"evidence\" aria-pressed=\"false\">Unverified Evidence</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"meta\" aria-pressed=\"false\">IDs &amp; Result</button>\n");
    body.push_str("    </div>\n");
    body.push_str("  </div>\n");
    body.push_str("  <div class=\"list-items\">\n");

    let list_entries: [(&str, &str, &str, &str, &str, &str, bool); 10] = [
        (
            "ids",
            "meta",
            "Bundle & Proposal IDs",
            &schema,
            "Diagnostic Only",
            "warn",
            true,
        ),
        (
            "warrant",
            "evidence",
            "Warrant Scope",
            warrant_present,
            "present_unverified",
            "warn",
            false,
        ),
        (
            "publication",
            "evidence",
            "Publication Metadata",
            &pub_target_ref,
            "present_unverified",
            "warn",
            false,
        ),
        (
            "repository",
            "evidence",
            "Repository Evidence",
            &repository_id,
            "present_unverified",
            "warn",
            false,
        ),
        (
            "proposal",
            "evidence",
            "Proposal Evidence",
            &change_id,
            "present_unverified",
            "warn",
            false,
        ),
        (
            "policy",
            "evidence",
            "Policy Evidence",
            "unverified policy record",
            "present_unverified",
            "warn",
            false,
        ),
        (
            "authorization",
            "evidence",
            "Authorization Evidence",
            "unverified signature record",
            "present_unverified",
            "warn",
            false,
        ),
        (
            "integration",
            "evidence",
            "Integration Evidence",
            "unverified merge record",
            "present_unverified",
            "warn",
            false,
        ),
        (
            "durability",
            "evidence",
            "Durability Evidence",
            "unverified receipt record",
            "present_unverified",
            "warn",
            false,
        ),
        (
            "first-refusal",
            "meta",
            "Producer Result & First Refusal",
            if has_refusal {
                &refusal_code_str
            } else {
                "(none)"
            },
            if has_refusal {
                "Producer Refusal"
            } else {
                "Producer Claim"
            },
            if has_refusal { "err" } else { "neutral" },
            false,
        ),
    ];

    for (key, cat, title, sub, badge, tone, selected) in list_entries {
        let sel_cls = if selected { " selected" } else { "" };
        let pressed = if selected { "true" } else { "false" };
        let _ = writeln!(
            body,
            "    <button type=\"button\" class=\"list-row{sel_cls}\" data-section=\"{key}\" data-category=\"{cat}\" aria-pressed=\"{pressed}\">\n      <div class=\"row-main\"><div class=\"row-title\">{title}</div><div class=\"row-sub tabular-nums\">{}</div></div>\n      <span class=\"badge badge-{tone}\">{badge}</span>\n    </button>",
            escape_html(sub),
        );
    }

    body.push_str("  </div>\n");
    body.push_str("  <div class=\"panel-footer\">\n");
    body.push_str("    <div class=\"footer-heading\">Diagnostic Summary</div>\n");
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Schema</span><span class=\"summary-val\">{}</span></div>",
        escape_html(&schema),
    );
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Producer Status Claim</span><span class=\"summary-val\">{}</span></div>",
        escape_html(&producer_claim),
    );
    body.push_str("    <div class=\"summary-row\"><span class=\"summary-key\">Verification State</span><span class=\"badge badge-warn\">diagnostic_only: true</span></div>\n");
    body.push_str("  </div>\n");
    body.push_str("</section>\n");

    body.push_str(
        "<section class=\"panel inspector\" aria-label=\"Diagnostic detail inspector\">\n",
    );
    body.push_str("  <div class=\"inspector-head\">\n");
    body.push_str("    <div>\n");
    body.push_str("      <div class=\"inspector-kicker\">Diagnostic Inspector</div>\n");
    body.push_str("      <h2 id=\"detail-heading\" class=\"inspector-title\" tabindex=\"-1\">Bundle &amp; Proposal IDs</h2>\n");
    body.push_str("    </div>\n");
    body.push_str(
        "    <span id=\"inspector-badge\" class=\"badge badge-warn\">Diagnostic Only</span>\n",
    );
    body.push_str("  </div>\n");
    body.push_str("  <div class=\"kv-table-wrap\">\n    <table class=\"kv-table\">\n      <tbody id=\"inspector-table\">\n");
    for (label, values) in &ids_rows {
        let val = values.first().map(String::as_str).unwrap_or("");
        let _ = writeln!(
            body,
            "        <tr><th>{}</th><td class=\"tabular-nums\">{}</td></tr>",
            escape_html(label),
            escape_html(val),
        );
    }
    body.push_str("      </tbody>\n    </table>\n  </div>\n");

    body.push_str("  <div>\n    <h3 class=\"section-heading\">Warrant Scope &amp; Publication</h3>\n    <div class=\"projection-card\">\n");
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Warrant Present</span><span class=\"projection-val\">{}</span></div>",
        escape_html(warrant_present),
    );
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Warrant Paths</span><span class=\"projection-val\">{}</span></div>",
        escape_html(&warrant_paths.join(", ")),
    );
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Publication Kind</span><span class=\"projection-val\">{}</span></div>",
        escape_html(&pub_kind),
    );
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Publication Target Ref</span><span class=\"projection-val\">{}</span></div>",
        escape_html(&pub_target_ref),
    );
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">After Git Commit</span><span class=\"projection-val tabular-nums\">{}</span></div>",
        escape_html(&pub_after_git),
    );
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Publication Producer Status</span><span class=\"projection-val\">{}</span></div>",
        escape_html(&pub_status),
    );
    if has_refusal {
        let _ = writeln!(
            body,
            "      <div class=\"projection-row\"><span class=\"projection-key\">First Refusal (producer_result_record)</span><span class=\"projection-val\">{} at {}</span></div>",
            escape_display_html(result_code),
            escape_display_html(result_field),
        );
    }
    body.push_str("    </div>\n  </div>\n");

    body.push_str("  <div class=\"offline-note\">\n");
    body.push_str("    <span>Diagnostic projection only (diagnostic_only: true). Zero network requests.</span>\n");
    body.push_str("    <span class=\"tabular-nums\">unverified</span>\n");
    body.push_str("  </div>\n");
    body.push_str("</section>\n");
    body.push_str("</div>");

    render_document(&HtmlDocument {
        title: "Ordinality — Diagnostic Proof Projection",
        heading: "Diagnostic Proof Projection",
        subject: Some(&subject_name),
        status_label: "DIAGNOSTIC ONLY (UNVERIFIED)",
        status_tone: Tone::Warn,
        cli_command: &verify_cmd,
        banner: Some(Banner {
            tone: Tone::Warn,
            label: "Diagnostic Only",
            message: "diagnostic_only: true — This report shows unverified producer-reported bundle fields. Run 'ord proof verify <path>' to cryptographically verify acceptance.",
        }),
        body_html: &body,
        extra_css: "",
        json_payload: &json,
        page_js: PAGE_JS,
    })
}
