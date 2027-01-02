use super::{
    escape_display_html, escape_display_json, escape_html, escape_json_string, render_document,
    Banner, HtmlDocument, Tone,
};

#[test]
fn escape_html_neutralizes_tags_and_quotes() {
    let raw = r#"<script>alert("x" & 'y')</script>"#;
    let escaped = escape_html(raw);
    assert_eq!(
        escaped,
        "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
    );
    assert!(!escaped.contains('<'));
    assert!(!escaped.contains('>'));
}

#[test]
fn escape_json_string_neutralizes_script_breakout_and_controls() {
    let raw = "</script><!--\n\r\t\x00\x1f\"\\&\u{2028}\u{2029}";
    let escaped = escape_json_string(raw);
    assert!(!escaped.contains("</script>"));
    assert!(!escaped.contains("<!--"));
    assert!(escaped.contains("\\u003c/script\\u003e"));
    assert!(escaped.contains("\\u003c!--"));
    assert!(escaped.contains("\\u0000"));
    assert!(escaped.contains("\\u001f"));
    assert!(escaped.contains("\\\""));
    assert!(escaped.contains("\\\\"));
    assert!(escaped.contains("\\u0026"));
    assert!(escaped.contains("\\u2028"));
    assert!(escaped.contains("\\u2029"));
}

#[test]
fn escape_display_helpers_sanitize_control_and_markup_bytes() {
    let raw = b"\x1b[31m<script>\"'&</script>\x00";
    let html = escape_display_html(raw);
    assert!(html.contains("\\x1b[31m"));
    assert!(html.contains("\\x00"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("</script>"));

    let json = escape_display_json(raw);
    assert!(json.contains("\\\\x1b[31m"));
    assert!(!json.contains("<script>"));
    assert!(!json.contains("</script>"));
}

#[test]
fn render_document_is_offline_html5_and_escapes_header_and_banner() {
    let html = render_document(&HtmlDocument {
        title: "Test <Title>",
        heading: "Offline <Viewer>",
        subject: Some("bundle\"&'.ocp"),
        status_label: "DIAGNOSTIC <ONLY>",
        status_tone: Tone::Warn,
        cli_command: "ord proof verify \"a<b>.ocp\"",
        banner: Some(Banner {
            tone: Tone::Warn,
            label: "Notice",
            message: "Unverified <script>alert(1)</script>",
        }),
        body_html: "<section>Body</section>",
        extra_css: "",
        json_payload: "{}",
        page_js: "",
    });
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("<link"));
    assert!(html.contains("<title>Test &lt;Title&gt;</title>"));
    assert!(html.contains("<h1 class=\"brand-title\">Offline &lt;Viewer&gt;</h1>"));
    assert!(html.contains("bundle&quot;&amp;&#39;.ocp"));
    assert!(html.contains("DIAGNOSTIC &lt;ONLY&gt;"));
    assert!(html.contains("Unverified &lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("id=\"theme-toggle\""));
    assert!(html.contains("id=\"copy-cli-btn\""));
}
