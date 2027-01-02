//! Pure-Rust offline HTML5 verification viewer for `ord proof verify --format html`.
//!
//! Renders `Accepted` (exit 0), `Refused` (exit 1), and `Incomplete` (exit 3)
//! verdicts with zero external network assets and strict HTML/JSON escaping.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use pqvcs_cli_core::html_viewer::{
    escape_html, escape_json_string, render_document, Banner, HtmlDocument, Tone,
};
use pqvcs_wire_proofs::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofDigests, ProofEnvelope, ProofVersion,
    RecordKind, RefusalCode, W_EXPIRY, W_NOT_BEFORE, W_PATHS, W_PRESENT,
};

use super::super::proof_output::WitnessQuorumState;
use super::ProofVerifyArgs;

mod script;

use script::PAGE_JS;

/// Verdict payload rendered into the offline HTML verification report.
pub(crate) enum VerifyHtmlVerdict<'a> {
    Accepted {
        digests: &'a ProofDigests,
        witness_quorum: WitnessQuorumState,
    },
    Refused {
        refusal: &'a PccRefusal,
        expected_scope: Option<&'a [Vec<u8>]>,
        next_action_detail: Option<&'a str>,
    },
    Incomplete {
        incomplete: &'a IncompleteProof,
    },
}

/// Inputs for rendering `ord proof verify --format html`.
pub(crate) struct VerifyHtmlInput<'a> {
    pub(crate) bundle_path: &'a Path,
    pub(crate) cli_command: String,
    pub(crate) envelope: Option<&'a ProofEnvelope>,
    pub(crate) evaluation_time: Option<u64>,
    pub(crate) version: ProofVersion,
    pub(crate) verdict: VerifyHtmlVerdict<'a>,
}

struct CheckEntry {
    key: &'static str,
    category: &'static str,
    title: &'static str,
    subtitle: String,
    badge: &'static str,
    tone: Tone,
    rows: Vec<(&'static str, Vec<String>)>,
}

fn shell_quote_path(path: &Path) -> String {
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

/// Builds a copyable `ord proof verify` CLI command string from `args`.
pub(crate) fn build_cli_command(args: &ProofVerifyArgs) -> String {
    let mut parts = vec!["ord proof verify".to_owned()];
    if let Some(repo) = &args.repo {
        parts.push(format!("--repo {}", shell_quote_path(repo)));
    }
    if args.no_auto_repo {
        parts.push("--no-auto-repo".to_owned());
    }
    for anchor in &args.trust_anchors {
        parts.push(format!("--trust-anchors {}", shell_quote_path(anchor)));
    }
    for root in &args.object_roots {
        parts.push(format!("--object-root {}", shell_quote_path(root)));
    }
    if let Some(witness) = &args.witness_trust_anchors {
        parts.push(format!(
            "--witness-trust-anchors {}",
            shell_quote_path(witness)
        ));
    }
    if let Some(ts) = args.evaluation_time {
        parts.push(format!("--evaluation-time {ts}"));
    }
    parts.push(shell_quote_path(&args.path));
    parts.join(" ")
}

fn short_digest(hex_str: &str) -> String {
    if hex_str.len() > 20 {
        let head: String = hex_str.chars().take(10).collect();
        let tail: String = hex_str
            .chars()
            .rev()
            .take(8)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        format!("sha384:{head}...{tail}")
    } else {
        format!("sha384:{hex_str}")
    }
}

fn format_missing_items(missing: &BTreeSet<MissingDependency>) -> Vec<String> {
    if missing.is_empty() {
        return vec!["(none)".to_owned()];
    }
    missing
        .iter()
        .map(|item| match item {
            MissingDependency::Object { field, object_id } => {
                format!("object {field}: {}", hex::encode(object_id))
            }
            MissingDependency::CapsuleSection(section) => {
                format!("capsule section {section}")
            }
            other => format!("{} evidence", other.category()),
        })
        .collect()
}

fn push_json_rows(out: &mut String, rows: &[(&str, Vec<String>)]) {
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

fn build_checks(input: &VerifyHtmlInput<'_>) -> (Vec<CheckEntry>, &'static str) {
    let envelope = input.envelope;
    let header = envelope.and_then(|e| e.record(RecordKind::Header));
    let warrant = envelope.and_then(|e| e.record(RecordKind::Warrant));
    let warrant_present = warrant.and_then(|w| w.bool(W_PRESENT)).unwrap_or(false);
    let warrant_id = warrant
        .and_then(|w| w.bytes(3))
        .map(hex::encode)
        .unwrap_or_else(|| {
            if warrant_present {
                "(present)".to_owned()
            } else {
                "human device (no warrant)".to_owned()
            }
        });
    let warrant_paths: Vec<String> = match warrant.and_then(|w| w.bytes_list(W_PATHS)) {
        Some(items) if !items.is_empty() => {
            items.iter().map(|b| crate::display::escape(b)).collect()
        }
        Some(_) => vec!["(empty)".to_owned()],
        None => vec!["(none)".to_owned()],
    };
    let not_before = warrant.and_then(|w| w.uint(W_NOT_BEFORE));
    let expiry = warrant.and_then(|w| w.uint(W_EXPIRY));
    let eval_label = input
        .evaluation_time
        .map(|ts| format!("{ts} ms"))
        .unwrap_or_else(|| "(not evaluated)".to_owned());
    let window_label = match (not_before, expiry) {
        (Some(nb), Some(exp)) => format!("[{nb}, {exp}] ms"),
        _ => "not applicable".to_owned(),
    };
    let transport_hex = envelope.map(|e| hex::encode(e.transport_digest));
    let schema_str = header
        .and_then(|h| h.bytes(1))
        .map(crate::display::escape)
        .unwrap_or_else(|| match input.version {
            ProofVersion::V1 => "pqvcs/change-proof/v1".to_owned(),
            ProofVersion::V2 => "pqvcs/change-proof/v2".to_owned(),
        });

    match &input.verdict {
        VerifyHtmlVerdict::Accepted {
            digests,
            witness_quorum,
        } => {
            let env_hex = hex::encode(digests.change_proof_envelope);
            let cap_hex = hex::encode(digests.capsule);
            let (witness_badge, witness_tone, witness_sub) = match witness_quorum {
                WitnessQuorumState::Verified => ("Verified", Tone::Ok, "quorum verified"),
                WitnessQuorumState::NotRequired => {
                    ("Not Required", Tone::Neutral, "not required by policy")
                }
            };
            let checks = vec![
                CheckEntry {
                    key: "digest",
                    category: "signatures",
                    title: "SHA-384 Transport Digest",
                    subtitle: short_digest(&env_hex),
                    badge: "Verified",
                    tone: Tone::Ok,
                    rows: vec![
                        ("Algorithm", vec!["SHA-384 (FIPS 180-4)".to_owned()]),
                        ("Envelope Digest", vec![format!("sha384:{env_hex}")]),
                        ("Capsule Digest", vec![format!("sha384:{cap_hex}")]),
                        ("Format", vec![schema_str]),
                    ],
                },
                CheckEntry {
                    key: "signature",
                    category: "signatures",
                    title: "Cryptographic Signatures & Authorization",
                    subtitle: "integrity & authorization verified".to_owned(),
                    badge: "Verified",
                    tone: Tone::Ok,
                    rows: vec![
                        ("Integrity", vec!["verified".to_owned()]),
                        ("Authorization", vec!["verified".to_owned()]),
                        (
                            "Repository / Proposal / Policy",
                            vec!["verified".to_owned()],
                        ),
                        (
                            "Integration / Durability / Publication",
                            vec!["verified".to_owned()],
                        ),
                    ],
                },
                CheckEntry {
                    key: "warrant-scope",
                    category: "warrant",
                    title: "ACW Warrant Scope",
                    subtitle: warrant_id.clone(),
                    badge: "Verified",
                    tone: Tone::Ok,
                    rows: vec![
                        ("Warrant Present", vec![warrant_present.to_string()]),
                        ("Warrant ID", vec![warrant_id]),
                        ("Evaluation Time", vec![eval_label.clone()]),
                        ("Allowed Paths", warrant_paths),
                    ],
                },
                CheckEntry {
                    key: "warrant-window",
                    category: "warrant",
                    title: "Warrant Validity Window",
                    subtitle: window_label.clone(),
                    badge: "Verified",
                    tone: Tone::Ok,
                    rows: vec![
                        ("Validity Window", vec![window_label]),
                        ("Evaluation Time", vec![eval_label]),
                        ("Status", vec!["within window".to_owned()]),
                    ],
                },
                CheckEntry {
                    key: "witness",
                    category: "witness",
                    title: "Witness Quorum",
                    subtitle: witness_sub.to_owned(),
                    badge: witness_badge,
                    tone: witness_tone,
                    rows: vec![
                        ("Witness Quorum", vec![witness_quorum.as_str().to_owned()]),
                        ("Proof Version", vec![format!("{:?}", input.version)]),
                    ],
                },
            ];
            (checks, "warrant-scope")
        }
        VerifyHtmlVerdict::Refused {
            refusal,
            expected_scope,
            next_action_detail,
        } => {
            let code_str = refusal.code_str();
            let hint = next_action_detail
                .unwrap_or_else(|| refusal.next_action())
                .to_owned();
            let refused_path = refusal
                .path
                .as_deref()
                .map(crate::display::escape)
                .unwrap_or_else(|| "(none)".to_owned());
            let scope_values: Vec<String> = expected_scope
                .map(|paths| paths.iter().map(|p| crate::display::escape(p)).collect())
                .unwrap_or_else(|| warrant_paths.clone());

            let digest_failed = matches!(
                refusal.code,
                RefusalCode::PccDigestMismatch
                    | RefusalCode::PccTruncated
                    | RefusalCode::PccTrailingBytes
                    | RefusalCode::PccSchemaUnsupported
                    | RefusalCode::PccCapsuleMalformed
                    | RefusalCode::PccCapsuleIncomplete
                    | RefusalCode::PccResourceLimit
                    | RefusalCode::PccNoncanonical
            );
            let sig_failed = matches!(
                refusal.code,
                RefusalCode::PccActionSignatureInvalid
                    | RefusalCode::AcwSignatureInvalid
                    | RefusalCode::PccRepositoryMismatch
            );
            let scope_failed = matches!(
                refusal.code,
                RefusalCode::AcwScope | RefusalCode::AcwRequired
            );
            let window_failed = matches!(
                refusal.code,
                RefusalCode::AcwNotYetValid | RefusalCode::AcwExpired
            );
            let witness_failed = refusal.field.contains("witness");

            let selected_key = if scope_failed {
                "warrant-scope"
            } else if window_failed {
                "warrant-window"
            } else if witness_failed {
                "witness"
            } else if sig_failed {
                "signature"
            } else {
                "digest"
            };

            let status_for = |failed: bool, prior_ok: bool| -> (&'static str, Tone) {
                if failed {
                    ("Refused", Tone::Error)
                } else if prior_ok {
                    ("Verified", Tone::Ok)
                } else {
                    ("Not Checked", Tone::Neutral)
                }
            };

            let (d_b, d_t) = status_for(digest_failed, !digest_failed && envelope.is_some());
            let (s_b, s_t) = status_for(
                sig_failed,
                !digest_failed && !sig_failed && !scope_failed && !window_failed,
            );
            let (sc_b, sc_t) = status_for(
                scope_failed,
                !digest_failed && !sig_failed && !scope_failed && !window_failed,
            );
            let (w_b, w_t) = status_for(
                window_failed,
                !digest_failed && !sig_failed && !scope_failed && !window_failed,
            );
            let (wit_b, wit_t) = status_for(witness_failed, false);

            let mut checks = vec![
                CheckEntry {
                    key: "digest",
                    category: "signatures",
                    title: "SHA-384 Transport Digest & Envelope",
                    subtitle: transport_hex
                        .as_deref()
                        .map(short_digest)
                        .unwrap_or_else(|| code_str.to_owned()),
                    badge: d_b,
                    tone: d_t,
                    rows: vec![
                        ("Format", vec![schema_str]),
                        (
                            "Transport Digest",
                            vec![transport_hex
                                .map(|h| format!("sha384:{h}"))
                                .unwrap_or_else(|| "(unavailable)".to_owned())],
                        ),
                        ("Refusal Code", vec![code_str.to_owned()]),
                        ("Field", vec![refusal.field.to_owned()]),
                        ("Remediation", vec![hint.clone()]),
                    ],
                },
                CheckEntry {
                    key: "signature",
                    category: "signatures",
                    title: "Cryptographic Signatures & Trust Anchors",
                    subtitle: if sig_failed {
                        code_str.to_owned()
                    } else {
                        "signer & trust anchor check".to_owned()
                    },
                    badge: s_b,
                    tone: s_t,
                    rows: vec![
                        ("Refusal Code", vec![code_str.to_owned()]),
                        ("Field", vec![refusal.field.to_owned()]),
                        ("Remediation", vec![hint.clone()]),
                    ],
                },
                CheckEntry {
                    key: "warrant-scope",
                    category: "warrant",
                    title: "ACW Warrant Scope",
                    subtitle: if scope_failed {
                        format!("{code_str} ({refused_path})")
                    } else {
                        warrant_id.clone()
                    },
                    badge: sc_b,
                    tone: sc_t,
                    rows: vec![
                        ("Warrant ID", vec![warrant_id]),
                        ("Refused Path", vec![refused_path]),
                        ("Allowed Scope", scope_values),
                        ("Remediation", vec![hint.clone()]),
                    ],
                },
                CheckEntry {
                    key: "warrant-window",
                    category: "warrant",
                    title: "Warrant Validity Window",
                    subtitle: window_label.clone(),
                    badge: w_b,
                    tone: w_t,
                    rows: vec![
                        ("Validity Window", vec![window_label]),
                        ("Evaluation Time", vec![eval_label]),
                        ("Refusal Code", vec![code_str.to_owned()]),
                        ("Remediation", vec![hint.clone()]),
                    ],
                },
                CheckEntry {
                    key: "witness",
                    category: "witness",
                    title: "Witness Quorum",
                    subtitle: if witness_failed {
                        code_str.to_owned()
                    } else {
                        "not evaluated".to_owned()
                    },
                    badge: wit_b,
                    tone: wit_t,
                    rows: vec![
                        ("Field", vec![refusal.field.to_owned()]),
                        ("Remediation", vec![hint]),
                    ],
                },
            ];
            if !digest_failed
                && !sig_failed
                && !scope_failed
                && !window_failed
                && !witness_failed
                && let Some(first) = checks.first_mut()
            {
                first.badge = "Refused";
                first.tone = Tone::Error;
            }
            (checks, selected_key)
        }
        VerifyHtmlVerdict::Incomplete { incomplete } => {
            let missing_items = format_missing_items(&incomplete.missing);
            let missing_count = incomplete.missing.len();
            let checks = vec![
                CheckEntry {
                    key: "missing-deps",
                    category: "witness",
                    title: "Missing Offline Evidence",
                    subtitle: format!("{missing_count} missing dependencies"),
                    badge: "Incomplete",
                    tone: Tone::Warn,
                    rows: vec![
                        ("Status", vec!["incomplete (exit 3)".to_owned()]),
                        ("Missing Dependencies", missing_items),
                        (
                            "Remediation",
                            vec!["Supply the missing evidence via --repo or --object-root"
                                .to_owned()],
                        ),
                    ],
                },
                CheckEntry {
                    key: "digest",
                    category: "signatures",
                    title: "SHA-384 Transport Digest",
                    subtitle: transport_hex
                        .as_deref()
                        .map(short_digest)
                        .unwrap_or_else(|| "(incomplete)".to_owned()),
                    badge: if envelope.is_some() {
                        "Verified"
                    } else {
                        "Not Checked"
                    },
                    tone: if envelope.is_some() {
                        Tone::Ok
                    } else {
                        Tone::Neutral
                    },
                    rows: vec![
                        ("Format", vec![schema_str]),
                        (
                            "Transport Digest",
                            vec![transport_hex
                                .map(|h| format!("sha384:{h}"))
                                .unwrap_or_else(|| "(unavailable)".to_owned())],
                        ),
                    ],
                },
                CheckEntry {
                    key: "warrant-scope",
                    category: "warrant",
                    title: "ACW Warrant Scope",
                    subtitle: warrant_id.clone(),
                    badge: "Not Checked",
                    tone: Tone::Neutral,
                    rows: vec![
                        ("Warrant ID", vec![warrant_id]),
                        ("Allowed Paths", warrant_paths),
                        ("Evaluation Time", vec![eval_label]),
                    ],
                },
            ];
            (checks, "missing-deps")
        }
    }
}

/// Renders an offline HTML5 verification report for `ord proof verify --format html`.
pub(crate) fn render_html(input: &VerifyHtmlInput<'_>) -> String {
    let (status_label, status_tone, exit_code, banner_msg) = match &input.verdict {
        VerifyHtmlVerdict::Accepted { .. } => ("ACCEPTED (EXIT 0)", Tone::Ok, 0u8, None),
        VerifyHtmlVerdict::Refused {
            refusal,
            next_action_detail,
            ..
        } => {
            let hint = next_action_detail.unwrap_or_else(|| refusal.next_action());
            let mut msg = format!("{} at {}", refusal.code_str(), refusal.field);
            if let Some(path) = &refusal.path {
                let _ = write!(msg, " (path: {})", crate::display::escape(path));
            }
            let _ = write!(msg, " — {hint}");
            ("REFUSED (EXIT 1)", Tone::Error, 1u8, Some(("Refused", msg)))
        }
        VerifyHtmlVerdict::Incomplete { incomplete } => (
            "INCOMPLETE (EXIT 3)",
            Tone::Warn,
            3u8,
            Some((
                "Incomplete",
                format!(
                    "{} missing offline dependency item(s) — supply the missing evidence via --repo or --object-root",
                    incomplete.missing.len()
                ),
            )),
        ),
    };

    let (checks, selected_key) = build_checks(input);
    let passed_count = checks.iter().filter(|c| matches!(c.tone, Tone::Ok)).count();

    let subject_name = input
        .bundle_path
        .file_name()
        .map(|n| crate::display::escape(n.to_string_lossy().as_bytes()))
        .unwrap_or_else(|| crate::display::escape(input.bundle_path.to_string_lossy().as_bytes()));

    let mut json = String::with_capacity(2048);
    let _ = write!(
        json,
        "{{\"exit_code\":{exit_code},\"status\":\"{}\",\"checks\":{{",
        escape_json_string(status_label)
    );
    for (idx, check) in checks.iter().enumerate() {
        if idx > 0 {
            json.push(',');
        }
        let _ = write!(
            json,
            "\"{}\":{{\"title\":\"{}\",\"badge\":\"{}\",\"tone\":\"{}\",\"rows\":",
            escape_json_string(check.key),
            escape_json_string(check.title),
            escape_json_string(check.badge),
            check.tone.as_class(),
        );
        push_json_rows(&mut json, &check.rows);
        json.push('}');
    }
    json.push_str("}}");

    let header = input.envelope.and_then(|e| e.record(RecordKind::Header));
    let publication = input
        .envelope
        .and_then(|e| e.record(RecordKind::Publication));
    let bundle_id = header
        .and_then(|h| h.bytes(2))
        .map(hex::encode)
        .unwrap_or_else(|| "(unavailable)".to_owned());
    let target_ref = publication
        .and_then(|p| p.bytes(2))
        .map(crate::display::escape)
        .unwrap_or_else(|| "(none)".to_owned());
    let format_str = match input.version {
        ProofVersion::V1 => "pqvcs/change-proof/v1",
        ProofVersion::V2 => "pqvcs/change-proof/v2",
    };
    let eval_time_str = input
        .evaluation_time
        .map(|ts| format!("{ts} ms"))
        .unwrap_or_else(|| "(not evaluated)".to_owned());

    let selected = checks
        .iter()
        .find(|c| c.key == selected_key)
        .or_else(|| checks.first());

    let mut body = String::with_capacity(4096);
    body.push_str("<div class=\"workspace\">\n");
    body.push_str("<section class=\"panel\" aria-label=\"Verification checklist\">\n");
    body.push_str("  <div class=\"panel-header\">\n");
    body.push_str("    <div class=\"panel-header-row\">\n");
    body.push_str("      <h2 class=\"panel-title\">Verification Checklist</h2>\n");
    let _ = writeln!(
        body,
        "      <span class=\"panel-meta tabular-nums\">{passed_count} / {} passed</span>",
        checks.len()
    );
    body.push_str("    </div>\n");
    body.push_str(
        "    <div class=\"filter-row\" role=\"group\" aria-label=\"Filter verification checks\">\n",
    );
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"all\" aria-pressed=\"true\">All Checks</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"signatures\" aria-pressed=\"false\">Signatures</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"warrant\" aria-pressed=\"false\">Warrant Scope</button>\n");
    body.push_str("      <button type=\"button\" class=\"filter-tab\" data-filter=\"witness\" aria-pressed=\"false\">Witness</button>\n");
    body.push_str("    </div>\n");
    body.push_str("  </div>\n");
    body.push_str("  <div class=\"list-items\">\n");

    for check in &checks {
        let is_selected = check.key == selected_key;
        let sel_cls = if is_selected { " selected" } else { "" };
        let pressed = if is_selected { "true" } else { "false" };
        let _ = writeln!(
            body,
            "    <button type=\"button\" class=\"list-row{sel_cls}\" data-check=\"{}\" data-category=\"{}\" aria-pressed=\"{pressed}\">\n      <div class=\"row-main\"><div class=\"row-title\">{}</div><div class=\"row-sub tabular-nums\">{}</div></div>\n      <span class=\"badge badge-{}\">{}</span>\n    </button>",
            escape_html(check.key),
            escape_html(check.category),
            escape_html(check.title),
            escape_html(&check.subtitle),
            check.tone.as_class(),
            escape_html(check.badge),
        );
    }

    body.push_str("  </div>\n");
    body.push_str("  <div class=\"panel-footer\">\n");
    body.push_str("    <div class=\"footer-heading\">Verification Summary</div>\n");
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Proof Format</span><span class=\"summary-val\">{}</span></div>",
        escape_html(format_str),
    );
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Evaluation Time</span><span class=\"summary-val tabular-nums\">{}</span></div>",
        escape_html(&eval_time_str),
    );
    let _ = writeln!(
        body,
        "    <div class=\"summary-row\"><span class=\"summary-key\">Exit Code</span><span class=\"badge badge-{}\">exit {exit_code}</span></div>",
        status_tone.as_class(),
    );
    body.push_str("  </div>\n");
    body.push_str("</section>\n");

    body.push_str("<section class=\"panel inspector\" aria-label=\"Check detail inspector\">\n");
    body.push_str("  <div class=\"inspector-head\">\n");
    body.push_str("    <div>\n");
    body.push_str("      <div class=\"inspector-kicker\">Detail Inspector</div>\n");
    let sel_title = selected.map(|c| c.title).unwrap_or("Verification Details");
    let sel_badge = selected.map(|c| c.badge).unwrap_or("Checked");
    let sel_tone = selected.map(|c| c.tone.as_class()).unwrap_or("neutral");
    let _ = writeln!(
        body,
        "      <h2 id=\"detail-heading\" class=\"inspector-title\" tabindex=\"-1\">{}</h2>",
        escape_html(sel_title),
    );
    body.push_str("    </div>\n");
    let _ = writeln!(
        body,
        "    <span id=\"inspector-badge\" class=\"badge badge-{sel_tone}\">{}</span>",
        escape_html(sel_badge),
    );
    body.push_str("  </div>\n");

    body.push_str("  <div class=\"kv-table-wrap\">\n    <table class=\"kv-table\">\n      <tbody id=\"inspector-table\">\n");
    if let Some(sel) = selected {
        for (label, values) in &sel.rows {
            let _ = write!(
                body,
                "        <tr><th>{}</th><td class=\"tabular-nums\">",
                escape_html(label)
            );
            if values.len() == 1 {
                if let Some(v) = values.first() {
                    body.push_str(&escape_html(v));
                }
            } else {
                body.push_str("<ul class=\"stack-list\">");
                for v in values {
                    let _ = write!(body, "<li>{}</li>", escape_html(v));
                }
                body.push_str("</ul>");
            }
            body.push_str("</td></tr>\n");
        }
    }
    body.push_str("      </tbody>\n    </table>\n  </div>\n");

    body.push_str("  <div>\n    <h3 class=\"section-heading\">Diagnostic Projection</h3>\n    <div class=\"projection-card\">\n");
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Canonical Bundle ID</span><span class=\"projection-val tabular-nums\">{}</span></div>",
        escape_html(&bundle_id),
    );
    let _ = writeln!(
        body,
        "      <div class=\"projection-row\"><span class=\"projection-key\">Publication Target Ref</span><span class=\"projection-val\">{}</span></div>",
        escape_html(&target_ref),
    );
    if let VerifyHtmlVerdict::Accepted { digests, .. } = &input.verdict {
        let _ = writeln!(
            body,
            "      <div class=\"projection-row\"><span class=\"projection-key\">Capsule Digest</span><span class=\"projection-val tabular-nums\">sha384:{}</span></div>",
            escape_html(&hex::encode(digests.capsule)),
        );
    }
    body.push_str("    </div>\n  </div>\n");

    body.push_str("  <div class=\"offline-note\">\n");
    body.push_str("    <span>Offline verification only. Zero network requests.</span>\n");
    body.push_str("    <span class=\"tabular-nums\">local-anchor</span>\n");
    body.push_str("  </div>\n");
    body.push_str("</section>\n");
    body.push_str("</div>");

    let banner = banner_msg.as_ref().map(|(label, message)| Banner {
        tone: status_tone,
        label,
        message: message.as_str(),
    });

    render_document(&HtmlDocument {
        title: "Ordinality — Offline Proof Verification",
        heading: "Offline Proof Verification",
        subject: Some(&subject_name),
        status_label,
        status_tone,
        cli_command: &input.cli_command,
        banner,
        body_html: &body,
        extra_css: "",
        json_payload: &json,
        page_js: PAGE_JS,
    })
}
