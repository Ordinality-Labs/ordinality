//! Shared zero-dependency offline HTML5 viewer foundation for `ord` reports.
//!
//! Provides flat Ordinality light/dark CSS tokens, strict HTML and script-safe
//! JSON escaping helpers, accessible theme toggle and clipboard copy scripts,
//! and a single-file HTML5 document shell with zero external network assets.

use std::fmt::Write as _;

mod script;
mod styles;
#[cfg(test)]
mod tests;

use script::BASE_JS;
use styles::BASE_CSS;

/// Semantic visual tone for header badges, status pills, and top banners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Positive verified or accepted state.
    Ok,
    /// Advisory, diagnostic-only, or incomplete warning state.
    Warn,
    /// Refused, revoked, or error state.
    Error,
    /// Neutral informational state.
    Neutral,
}

impl Tone {
    /// CSS modifier suffix for badge and banner classes.
    pub const fn as_class(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "err",
            Self::Neutral => "neutral",
        }
    }
}

/// Top-level notice banner rendered below the viewer header.
#[derive(Debug, Clone, Copy)]
pub struct Banner<'a> {
    /// Visual tone for the banner.
    pub tone: Tone,
    /// Short uppercase or emphasized prefix label.
    pub label: &'a str,
    /// Escaped or plain message text (escaped automatically by [`render_document`]).
    pub message: &'a str,
}

/// Configuration for a single-file offline HTML5 viewer document.
#[derive(Debug, Clone, Copy)]
pub struct HtmlDocument<'a> {
    /// HTML `<title>` text.
    pub title: &'a str,
    /// Visible `<h1 class="brand-title">` heading in the top bar.
    pub heading: &'a str,
    /// Optional subject pill (for example bundle filename or revset expression).
    pub subject: Option<&'a str>,
    /// Verdict or mode badge label (for example `ACCEPTED (EXIT 0)`).
    pub status_label: &'a str,
    /// Semantic tone for `status_label`.
    pub status_tone: Tone,
    /// Copyable `ord` CLI command displayed in the header command bar.
    pub cli_command: &'a str,
    /// Optional top notice banner (diagnostic warning, refusal hint, or advisory note).
    pub banner: Option<Banner<'a>>,
    /// Main `<main>` inner HTML markup (caller must escape all untrusted text).
    pub body_html: &'a str,
    /// Optional page-specific CSS appended after [`BASE_CSS`].
    pub extra_css: &'a str,
    /// Script-safe JSON payload embedded in `<script type="application/json" id="ord-viewer-data">`.
    pub json_payload: &'a str,
    /// Page-specific inline JavaScript appended after [`BASE_JS`].
    pub page_js: &'a str,
}

/// Escapes untrusted text for HTML attributes and text nodes.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes untrusted text as a JSON string literal (without surrounding quotes)
/// that is also safe inside an HTML `<script>` element (`<`, `>`, `&` are
/// unicode-escaped so `</script>` and `<!--` can never appear).
pub fn escape_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes untrusted bytes via [`crate::display::escape`] and escapes the
/// resulting string for safe inclusion in HTML text nodes or attributes.
pub fn escape_display_html(bytes: &[u8]) -> String {
    escape_html(&crate::display::escape(bytes))
}

/// Sanitizes untrusted bytes via [`crate::display::escape`] and escapes the
/// resulting string for safe inclusion inside a `<script>` JSON string literal.
pub fn escape_display_json(bytes: &[u8]) -> String {
    escape_json_string(&crate::display::escape(bytes))
}

/// Renders a complete, self-contained offline HTML5 document with zero external
/// network assets.
pub fn render_document(doc: &HtmlDocument<'_>) -> String {
    let capacity = BASE_CSS
        .len()
        .saturating_add(doc.extra_css.len())
        .saturating_add(BASE_JS.len())
        .saturating_add(doc.page_js.len())
        .saturating_add(doc.body_html.len())
        .saturating_add(doc.json_payload.len())
        .saturating_add(2048);
    let mut out = String::with_capacity(capacity);

    let esc_title = escape_html(doc.title);
    let esc_heading = escape_html(doc.heading);
    let esc_status = escape_html(doc.status_label);
    let esc_cmd = escape_html(doc.cli_command);
    let status_cls = doc.status_tone.as_class();

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(out, "<title>{esc_title}</title>");
    out.push_str("<style>");
    out.push_str(BASE_CSS);
    if !doc.extra_css.is_empty() {
        out.push('\n');
        out.push_str(doc.extra_css);
    }
    out.push_str("</style>\n</head>\n<body>\n");

    out.push_str("<header class=\"topbar\">\n");
    out.push_str("  <div class=\"topbar-inner\">\n");
    out.push_str("    <div class=\"brand\">\n");
    out.push_str("      <span class=\"brand-pill\">Ordinality</span>\n");
    let _ = writeln!(out, "      <h1 class=\"brand-title\">{esc_heading}</h1>");
    if let Some(subject) = doc.subject {
        let esc_subject = escape_html(subject);
        let _ = writeln!(
            out,
            "      <span class=\"subject-pill\">{esc_subject}</span>"
        );
    }
    let _ = writeln!(
        out,
        "      <span class=\"badge badge-{status_cls}\">{esc_status}</span>"
    );
    out.push_str("    </div>\n");
    out.push_str("    <div class=\"controls\">\n");
    out.push_str("      <div class=\"cli-bar\">\n");
    let _ = writeln!(
        out,
        "        <code id=\"cli-command\" class=\"cli-cmd\">{esc_cmd}</code>"
    );
    out.push_str("        <button id=\"copy-cli-btn\" type=\"button\" class=\"cli-copy-btn\" aria-label=\"Copy CLI command\">Copy</button>\n");
    out.push_str("      </div>\n");
    out.push_str("      <button id=\"theme-toggle\" type=\"button\" class=\"theme-btn\" title=\"Cycle theme (auto, light, dark)\" aria-label=\"Theme: Auto\">Theme: Auto</button>\n");
    out.push_str("    </div>\n");
    out.push_str("  </div>\n");
    out.push_str("</header>\n");

    if let Some(banner) = doc.banner {
        let banner_cls = banner.tone.as_class();
        let esc_label = escape_html(banner.label);
        let esc_msg = escape_html(banner.message);
        let _ = writeln!(
            out,
            "<div class=\"banner banner-{banner_cls}\" role=\"note\">\n  <div class=\"banner-inner\"><strong class=\"banner-label\">{esc_label}</strong><span>{esc_msg}</span></div>\n</div>"
        );
    }

    out.push_str("<main class=\"page\">\n");
    out.push_str(doc.body_html);
    out.push_str("\n</main>\n");
    out.push_str("<div id=\"viewer-status\" class=\"sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></div>\n");
    out.push_str("<script type=\"application/json\" id=\"ord-viewer-data\">");
    out.push_str(doc.json_payload);
    out.push_str("</script>\n");
    out.push_str("<script>\n");
    out.push_str(BASE_JS);
    if !doc.page_js.is_empty() {
        out.push('\n');
        out.push_str(doc.page_js);
    }
    out.push_str("\n</script>\n</body>\n</html>\n");
    out
}
