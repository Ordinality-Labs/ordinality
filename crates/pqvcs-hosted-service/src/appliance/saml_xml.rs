//! Strict pure-Rust XML DOM parser, Exclusive XML Canonicalization (`exc-c14n`),
//! X.509 SPKI public key extraction, and XML-DSig verification via `aws-lc-rs`
//! for SAML 2.0 assertions.
//!
//! Security properties:
//! - Rejects `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, and
//!   `<?xml-stylesheet` before parsing (fail-closed XXE/DTD defense).
//! - Enforces bounded XML nesting depth and node count against DoS.
//! - Enforces unique `ID` attributes across the entire document and verifies
//!   the exact signed `<Response>` or `<Assertion>` subtree (XSW defense).

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{digest, SHA256, SHA384, SHA512};
use aws_lc_rs::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
};

pub(super) const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const EXC_C14N_COMMENTS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const INC_C14N_URI: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED_SIG_URI: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

const SIG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SIG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const SIG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const SIG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SIG_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

const MAX_XML_DEPTH: usize = 64;
const MAX_XML_NODES: usize = 4096;

#[derive(Debug, Clone)]
pub(super) struct XmlElement {
    pub(super) name: String,
    pub(super) attrs: Vec<(String, String)>,
    pub(super) children: Vec<XmlNode>,
}

#[derive(Debug, Clone)]
pub(super) enum XmlNode {
    Element(XmlElement),
    Text(String),
}

impl XmlElement {
    pub(super) fn local_name(&self) -> &str {
        split_qname(&self.name).1
    }

    pub(super) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub(super) fn attr_local(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| split_qname(k).1 == local && !is_xmlns_attr(k))
            .map(|(_, v)| v.as_str())
    }

    pub(super) fn child_elements(&self) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(|n| match n {
            XmlNode::Element(el) => Some(el),
            XmlNode::Text(_) => None,
        })
    }

    pub(super) fn find_child_local(&self, local: &str) -> Option<&XmlElement> {
        self.child_elements().find(|c| c.local_name() == local)
    }

    pub(super) fn find_children_local<'a>(
        &'a self,
        local: &'a str,
    ) -> impl Iterator<Item = &'a XmlElement> {
        self.child_elements()
            .filter(move |c| c.local_name() == local)
    }

    pub(super) fn text_content(&self) -> String {
        let mut out = String::new();
        for child in &self.children {
            if let XmlNode::Text(t) = child {
                out.push_str(t);
            }
        }
        out
    }
}

pub(super) fn split_qname(name: &str) -> (&str, &str) {
    match name.split_once(':') {
        Some((prefix, local)) => (prefix, local),
        None => ("", name),
    }
}

fn is_xmlns_attr(name: &str) -> bool {
    name == "xmlns" || name.starts_with("xmlns:")
}

/// Rejects DTD / entity declarations (XXE defense) and parses the root XML element.
pub(super) fn parse_xml_strict(xml: &str) -> Result<XmlElement, String> {
    let trimmed = xml.trim_start_matches('\u{feff}');
    // Fail closed on any DTD or entity declaration before tokenization.
    let upper_check = trimmed.as_bytes();
    for forbidden in [
        b"<!DOCTYPE".as_slice(),
        b"<!ENTITY".as_slice(),
        b"<!ELEMENT".as_slice(),
        b"<!ATTLIST".as_slice(),
        b"<?xml-stylesheet".as_slice(),
    ] {
        if contains_ascii_case_insensitive(upper_check, forbidden) {
            return Err("XML DTD/entity declarations are forbidden (XXE defense)".to_owned());
        }
    }

    let mut parser = XmlParser {
        src: trimmed.as_bytes(),
        pos: 0,
        node_count: 0,
    };
    parser.skip_prolog()?;
    let root = parser.parse_element(0)?;
    parser.skip_ws_and_comments()?;
    if parser.pos < parser.src.len() {
        return Err("unexpected trailing content after XML root element".to_owned());
    }
    Ok(root)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

struct XmlParser<'a> {
    src: &'a [u8],
    pos: usize,
    node_count: usize,
}

impl<'a> XmlParser<'a> {
    fn remaining(&self) -> &'a [u8] {
        &self.src[self.pos..]
    }

    fn starts_with(&self, pat: &[u8]) -> bool {
        self.remaining().starts_with(pat)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.starts_with(b"<!--") {
                let end = self
                    .remaining()
                    .windows(3)
                    .position(|w| w == b"-->")
                    .ok_or_else(|| "unterminated XML comment".to_owned())?;
                self.pos += end + 3;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn skip_prolog(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws_and_comments()?;
            if self.starts_with(b"<?") {
                let end = self
                    .remaining()
                    .windows(2)
                    .position(|w| w == b"?>")
                    .ok_or_else(|| "unterminated XML processing instruction".to_owned())?;
                self.pos += end + 2;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected XML identifier".to_owned());
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|_| "XML identifier is not valid UTF-8".to_owned())
    }

    fn parse_attr_value(&mut self) -> Result<String, String> {
        if self.pos >= self.src.len() {
            return Err("unexpected EOF while parsing XML attribute value".to_owned());
        }
        let quote = self.src[self.pos];
        if quote != b'"' && quote != b'\'' {
            return Err("XML attribute value must be quoted".to_owned());
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos] != quote {
            self.pos += 1;
        }
        if self.pos >= self.src.len() {
            return Err("unterminated XML attribute value".to_owned());
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "XML attribute value is not valid UTF-8".to_owned())?;
        self.pos += 1;
        unescape_xml(raw)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement, String> {
        if depth > MAX_XML_DEPTH {
            return Err("XML nesting depth limit exceeded".to_owned());
        }
        self.node_count += 1;
        if self.node_count > MAX_XML_NODES {
            return Err("XML node count limit exceeded".to_owned());
        }
        if !self.starts_with(b"<") || self.starts_with(b"</") || self.starts_with(b"<!") {
            return Err("expected XML opening tag".to_owned());
        }
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs = Vec::new();
        let mut seen_attrs = BTreeSet::new();

        loop {
            self.skip_ws();
            if self.starts_with(b"/>") {
                self.pos += 2;
                return Ok(XmlElement {
                    name,
                    attrs,
                    children: Vec::new(),
                });
            }
            if self.starts_with(b">") {
                self.pos += 1;
                break;
            }
            let attr_name = self.parse_name()?;
            if !seen_attrs.insert(attr_name.clone()) {
                return Err(format!("duplicate XML attribute `{attr_name}`"));
            }
            self.skip_ws();
            if !self.starts_with(b"=") {
                return Err(format!("expected `=` after XML attribute `{attr_name}`"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_attr_value()?;
            attrs.push((attr_name, val));
        }

        let mut children = Vec::new();
        loop {
            if self.pos >= self.src.len() {
                return Err(format!("unclosed XML element `<{name}>`"));
            }
            if self.starts_with(b"</") {
                self.pos += 2;
                let close_name = self.parse_name()?;
                self.skip_ws();
                if !self.starts_with(b">") {
                    return Err(format!("malformed closing tag for `<{close_name}>`"));
                }
                self.pos += 1;
                if close_name != name {
                    return Err(format!(
                        "mismatched XML closing tag: expected `</{name}>`, got `</{close_name}>`"
                    ));
                }
                break;
            }
            if self.starts_with(b"<!--") {
                let end = self
                    .remaining()
                    .windows(3)
                    .position(|w| w == b"-->")
                    .ok_or_else(|| "unterminated XML comment".to_owned())?;
                self.pos += end + 3;
                continue;
            }
            if self.starts_with(b"<![CDATA[") {
                self.pos += 9;
                let end = self
                    .remaining()
                    .windows(3)
                    .position(|w| w == b"]]>")
                    .ok_or_else(|| "unterminated CDATA section".to_owned())?;
                let cdata = std::str::from_utf8(&self.src[self.pos..self.pos + end])
                    .map_err(|_| "CDATA is not valid UTF-8".to_owned())?;
                children.push(XmlNode::Text(cdata.to_owned()));
                self.pos += end + 3;
                continue;
            }
            if self.starts_with(b"<") {
                children.push(XmlNode::Element(self.parse_element(depth + 1)?));
                continue;
            }
            let start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos] != b'<' {
                self.pos += 1;
            }
            let raw_text = std::str::from_utf8(&self.src[start..self.pos])
                .map_err(|_| "XML text node is not valid UTF-8".to_owned())?;
            let normalized = raw_text.replace("\r\n", "\n").replace('\r', "\n");
            children.push(XmlNode::Text(unescape_xml(&normalized)?));
        }

        Ok(XmlElement {
            name,
            attrs,
            children,
        })
    }
}

fn unescape_xml(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &raw[i + 1..];
            let Some(semi) = rest.find(';') else {
                return Err("unterminated XML entity reference".to_owned());
            };
            let entity = &rest[..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    let cp = u32::from_str_radix(&entity[2..], 16)
                        .map_err(|_| format!("invalid hex XML char reference `&{entity};`"))?;
                    let ch = char::from_u32(cp)
                        .ok_or_else(|| format!("invalid Unicode scalar `&{entity};`"))?;
                    out.push(ch);
                }
                _ if entity.starts_with('#') => {
                    let cp = entity[1..]
                        .parse::<u32>()
                        .map_err(|_| format!("invalid decimal XML char reference `&{entity};`"))?;
                    let ch = char::from_u32(cp)
                        .ok_or_else(|| format!("invalid Unicode scalar `&{entity};`"))?;
                    out.push(ch);
                }
                other => return Err(format!("unsupported XML entity `&{other};`")),
            }
            i += semi + 2;
        } else {
            let ch = raw[i..].chars().next().ok_or("UTF-8 decode error")?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Canonicalizes `target` using Exclusive XML Canonicalization (`exc-c14n`) or
/// Inclusive C14N, optionally excluding a specific `<ds:Signature>` child pointer
/// for the `enveloped-signature` transform.
pub(super) fn canonicalize_element(
    target: &XmlElement,
    ancestor_ns: &BTreeMap<String, String>,
    inclusive_prefixes: &BTreeSet<String>,
    exclude_signature_ptr: Option<*const XmlElement>,
    inclusive_mode: bool,
) -> String {
    let mut out = String::new();
    let rendered_ns = BTreeMap::new();
    c14n_write_element(
        target,
        ancestor_ns,
        &rendered_ns,
        inclusive_prefixes,
        exclude_signature_ptr,
        inclusive_mode,
        &mut out,
    );
    out
}

fn c14n_write_element(
    el: &XmlElement,
    inherited_ns: &BTreeMap<String, String>,
    rendered_ns: &BTreeMap<String, String>,
    inclusive_prefixes: &BTreeSet<String>,
    exclude_signature_ptr: Option<*const XmlElement>,
    inclusive_mode: bool,
    out: &mut String,
) {
    if let Some(skip_ptr) = exclude_signature_ptr
        && std::ptr::eq(el, skip_ptr)
    {
        return;
    }

    let mut active_ns = inherited_ns.clone();
    for (k, v) in &el.attrs {
        if k == "xmlns" {
            active_ns.insert(String::new(), v.clone());
        } else if let Some(prefix) = k.strip_prefix("xmlns:") {
            active_ns.insert(prefix.to_owned(), v.clone());
        }
    }

    let mut needed_prefixes: BTreeSet<String> = BTreeSet::new();
    if inclusive_mode {
        for p in active_ns.keys() {
            needed_prefixes.insert(p.clone());
        }
    } else {
        let (el_prefix, _) = split_qname(&el.name);
        needed_prefixes.insert(el_prefix.to_owned());
        for (k, _) in &el.attrs {
            if !is_xmlns_attr(k) {
                let (attr_prefix, _) = split_qname(k);
                if !attr_prefix.is_empty() {
                    needed_prefixes.insert(attr_prefix.to_owned());
                }
            }
        }
        for p in inclusive_prefixes {
            if active_ns.contains_key(p) {
                needed_prefixes.insert(p.clone());
            }
        }
    }

    let mut next_rendered = rendered_ns.clone();
    let mut ns_to_emit: Vec<(String, String)> = Vec::new();
    for prefix in &needed_prefixes {
        let current_val = active_ns.get(prefix).map(String::as_str).unwrap_or("");
        let prev_val = rendered_ns.get(prefix).map(String::as_str).unwrap_or("");
        if current_val != prev_val {
            if !prefix.is_empty() && current_val.is_empty() {
                continue;
            }
            ns_to_emit.push((prefix.clone(), current_val.to_owned()));
            next_rendered.insert(prefix.clone(), current_val.to_owned());
        }
    }
    ns_to_emit.sort_by(|a, b| a.0.cmp(&b.0));

    let mut normal_attrs: Vec<(String, String, String, String)> = Vec::new();
    for (k, v) in &el.attrs {
        if is_xmlns_attr(k) {
            continue;
        }
        let (prefix, local) = split_qname(k);
        let ns_uri = if prefix.is_empty() {
            String::new()
        } else {
            active_ns.get(prefix).cloned().unwrap_or_default()
        };
        normal_attrs.push((ns_uri, local.to_owned(), k.clone(), v.clone()));
    }
    normal_attrs.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    out.push('<');
    out.push_str(&el.name);
    for (prefix, uri) in &ns_to_emit {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(prefix);
            out.push_str("=\"");
        }
        escape_c14n_attr(uri, out);
        out.push('"');
    }
    for (_, _, qname, val) in &normal_attrs {
        out.push(' ');
        out.push_str(qname);
        out.push_str("=\"");
        escape_c14n_attr(val, out);
        out.push('"');
    }
    out.push('>');

    for child in &el.children {
        match child {
            XmlNode::Element(child_el) => c14n_write_element(
                child_el,
                &active_ns,
                &next_rendered,
                inclusive_prefixes,
                exclude_signature_ptr,
                inclusive_mode,
                out,
            ),
            XmlNode::Text(text) => escape_c14n_text(text, out),
        }
    }

    out.push_str("</");
    out.push_str(&el.name);
    out.push('>');
}

fn escape_c14n_text(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_c14n_attr(val: &str, out: &mut String) {
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Verified SAML signed subtree context returned by [`verify_saml_xml_signature`].
pub(super) struct VerifiedSignedSubtree<'a> {
    /// The verified `<saml:Assertion>` element whose integrity is cryptographically bound.
    pub(super) assertion: &'a XmlElement,
    /// Whether the outer `<samlp:Response>` itself was signed (as opposed to only `<Assertion>`).
    pub(super) response_signed: bool,
}

/// Verifies an enveloped XML-DSig signature on either the root `<samlp:Response>`
/// or its single `<saml:Assertion>` child against one of `idp_certs_der`.
///
/// Defends against XML Signature Wrapping (XSW) by:
/// 1. Enforcing that `ID` attributes are globally unique across the entire document.
/// 2. Enforcing that `<Response>` contains exactly one `<Assertion>` element.
/// 3. Requiring the `<ds:Reference URI="#...">` to target either the `<Response>`
///    or that single `<Assertion>` directly, and returning only that verified
///    assertion for claim extraction.
pub(super) fn verify_saml_xml_signature<'a>(
    root: &'a XmlElement,
    idp_certs_der: &[Vec<u8>],
) -> Result<VerifiedSignedSubtree<'a>, String> {
    if root.local_name() != "Response" {
        return Err(format!(
            "expected SAML <Response> root element, got <{}>",
            root.name
        ));
    }

    // 1. Collect all ID attributes in the document and reject any duplicates (XSW defense).
    let mut seen_ids = BTreeSet::new();
    collect_unique_ids(root, &mut seen_ids)?;

    // 2. Enforce exactly one <Assertion> direct child of <Response> and zero nested/decoy assertions.
    let assertions: Vec<&XmlElement> = root.find_children_local("Assertion").collect();
    if assertions.len() != 1 {
        return Err(format!(
            "SAML Response must contain exactly one <Assertion> element (found {})",
            assertions.len()
        ));
    }
    let assertion = assertions[0];
    if count_descendant_local(assertion, "Assertion") > 0 {
        return Err("nested <Assertion> elements are forbidden".to_owned());
    }

    // 3. Locate Signature on <Response> or on <Assertion>.
    let root_ns = collect_ns_map(root, &BTreeMap::new());
    if let Some(sig_el) = root.find_child_local("Signature") {
        let resp_id = root
            .attr("ID")
            .ok_or_else(|| "signed SAML <Response> missing ID attribute".to_owned())?;
        verify_enveloped_signature(root, &BTreeMap::new(), sig_el, resp_id, idp_certs_der)?;
        return Ok(VerifiedSignedSubtree {
            assertion,
            response_signed: true,
        });
    }

    if let Some(sig_el) = assertion.find_child_local("Signature") {
        let assertion_id = assertion
            .attr("ID")
            .ok_or_else(|| "signed SAML <Assertion> missing ID attribute".to_owned())?;
        verify_enveloped_signature(assertion, &root_ns, sig_el, assertion_id, idp_certs_der)?;
        return Ok(VerifiedSignedSubtree {
            assertion,
            response_signed: false,
        });
    }

    Err("SAML Response contains no XML <Signature> on <Response> or <Assertion>".to_owned())
}

fn collect_unique_ids(el: &XmlElement, seen: &mut BTreeSet<String>) -> Result<(), String> {
    if let Some(id) = el.attr("ID") {
        if id.trim().is_empty() {
            return Err("XML element has empty ID attribute".to_owned());
        }
        if !seen.insert(id.to_owned()) {
            return Err(format!("duplicate XML ID `{id}` detected (XSW defense)"));
        }
    }
    for child in el.child_elements() {
        collect_unique_ids(child, seen)?;
    }
    Ok(())
}

fn count_descendant_local(el: &XmlElement, local: &str) -> usize {
    let mut count = 0;
    for child in el.child_elements() {
        if child.local_name() == local {
            count += 1;
        }
        count += count_descendant_local(child, local);
    }
    count
}

fn collect_ns_map(
    el: &XmlElement,
    parent_ns: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut ns = parent_ns.clone();
    for (k, v) in &el.attrs {
        if k == "xmlns" {
            ns.insert(String::new(), v.clone());
        } else if let Some(prefix) = k.strip_prefix("xmlns:") {
            ns.insert(prefix.to_owned(), v.clone());
        }
    }
    ns
}

fn verify_enveloped_signature(
    target: &XmlElement,
    target_ancestor_ns: &BTreeMap<String, String>,
    sig_el: &XmlElement,
    expected_id: &str,
    idp_certs_der: &[Vec<u8>],
) -> Result<(), String> {
    let signed_info = sig_el
        .find_child_local("SignedInfo")
        .ok_or_else(|| "XML <Signature> missing <SignedInfo>".to_owned())?;
    let sig_value_el = sig_el
        .find_child_local("SignatureValue")
        .ok_or_else(|| "XML <Signature> missing <SignatureValue>".to_owned())?;

    let c14n_alg = signed_info
        .find_child_local("CanonicalizationMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or_else(|| "<SignedInfo> missing <CanonicalizationMethod Algorithm>".to_owned())?;
    let sig_inclusive_mode = match c14n_alg {
        EXC_C14N_URI | EXC_C14N_COMMENTS_URI => false,
        INC_C14N_URI => true,
        other => return Err(format!("unsupported C14N algorithm `{other}`")),
    };
    let sig_inclusive_prefixes = signed_info
        .find_child_local("CanonicalizationMethod")
        .and_then(|el| el.find_child_local("InclusiveNamespaces"))
        .and_then(|el| el.attr("PrefixList"))
        .map(parse_prefix_list)
        .unwrap_or_default();

    let sig_alg = signed_info
        .find_child_local("SignatureMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or_else(|| "<SignedInfo> missing <SignatureMethod Algorithm>".to_owned())?;

    let references: Vec<&XmlElement> = signed_info.find_children_local("Reference").collect();
    if references.len() != 1 {
        return Err(format!(
            "<SignedInfo> must contain exactly one <Reference> (found {})",
            references.len()
        ));
    }
    let reference = references[0];
    let uri = reference.attr("URI").unwrap_or("");
    let expected_uri = format!("#{expected_id}");
    if uri != expected_uri && !uri.is_empty() {
        return Err(format!(
            "XML Signature Reference URI `{uri}` does not match signed element `#{expected_id}`"
        ));
    }

    // Parse Transforms on Reference
    let mut ref_inclusive_mode = false;
    let mut ref_inclusive_prefixes = BTreeSet::new();
    if let Some(transforms) = reference.find_child_local("Transforms") {
        for tr in transforms.find_children_local("Transform") {
            let alg = tr.attr("Algorithm").unwrap_or("");
            match alg {
                ENVELOPED_SIG_URI => {}
                EXC_C14N_URI | EXC_C14N_COMMENTS_URI => {
                    ref_inclusive_mode = false;
                    if let Some(inc) = tr
                        .find_child_local("InclusiveNamespaces")
                        .and_then(|el| el.attr("PrefixList"))
                    {
                        ref_inclusive_prefixes = parse_prefix_list(inc);
                    }
                }
                INC_C14N_URI => {
                    ref_inclusive_mode = true;
                }
                other => return Err(format!("unsupported XML Signature Transform `{other}`")),
            }
        }
    }

    // 1. Canonicalize target excluding the enveloped <Signature> and verify DigestValue.
    let c14n_target = canonicalize_element(
        target,
        target_ancestor_ns,
        &ref_inclusive_prefixes,
        Some(std::ptr::from_ref(sig_el)),
        ref_inclusive_mode,
    );
    let digest_alg = reference
        .find_child_local("DigestMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or_else(|| "<Reference> missing <DigestMethod Algorithm>".to_owned())?;
    let expected_digest_b64 = reference
        .find_child_local("DigestValue")
        .ok_or_else(|| "<Reference> missing <DigestValue>".to_owned())?
        .text_content();
    let expected_digest = base64_decode_standard(&expected_digest_b64)?;

    let computed_digest = match digest_alg {
        DIGEST_SHA256 => digest(&SHA256, c14n_target.as_bytes()),
        DIGEST_SHA384 => digest(&SHA384, c14n_target.as_bytes()),
        DIGEST_SHA512 => digest(&SHA512, c14n_target.as_bytes()),
        other => return Err(format!("unsupported XML DigestMethod `{other}`")),
    };
    if verify_slices_are_equal(computed_digest.as_ref(), &expected_digest).is_err() {
        return Err("SAML XML digest verification failed (content tampered)".to_owned());
    }

    // 2. Canonicalize <SignedInfo> and verify <SignatureValue> against pinned IdP certs.
    let target_ns = collect_ns_map(target, target_ancestor_ns);
    let sig_ns = collect_ns_map(sig_el, &target_ns);
    let c14n_signed_info = canonicalize_element(
        signed_info,
        &sig_ns,
        &sig_inclusive_prefixes,
        None,
        sig_inclusive_mode,
    );
    let sig_bytes = base64_decode_standard(&sig_value_el.text_content())?;

    for cert_der in idp_certs_der {
        if verify_xml_sig_with_cert(sig_alg, cert_der, c14n_signed_info.as_bytes(), &sig_bytes) {
            return Ok(());
        }
    }
    Err("SAML XML signature verification failed against configured IdP certificates".to_owned())
}

fn parse_prefix_list(raw: &str) -> BTreeSet<String> {
    raw.split_whitespace()
        .map(|tok| {
            if tok == "#default" {
                String::new()
            } else {
                tok.to_owned()
            }
        })
        .collect()
}

fn verify_xml_sig_with_cert(alg: &str, cert_der: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pub_key_bits) = extract_x509_spki_key_bytes(cert_der) else {
        return false;
    };
    match alg {
        SIG_RSA_SHA256 => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &pub_key_bits)
            .verify(msg, sig)
            .is_ok(),
        SIG_RSA_SHA384 => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA384, &pub_key_bits)
            .verify(msg, sig)
            .is_ok(),
        SIG_RSA_SHA512 => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA512, &pub_key_bits)
            .verify(msg, sig)
            .is_ok(),
        SIG_ECDSA_SHA256 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_key_bits)
            .verify(msg, sig)
            .is_ok(),
        SIG_ECDSA_SHA384 => UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &pub_key_bits)
            .verify(msg, sig)
            .is_ok(),
        _ => false,
    }
}

/// Extracts the raw subjectPublicKey BIT STRING payload from an X.509 DER certificate.
///
/// For RSA certificates, this payload is the PKCS#1 `RSAPublicKey` DER sequence
/// accepted directly by `aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA*`.
/// For ECDSA P-256/P-384 certificates, this payload is the uncompressed EC point
/// `0x04 || X || Y` accepted directly by `ECDSA_P256_SHA256_FIXED` / `ECDSA_P384_SHA384_FIXED`.
pub(super) fn extract_x509_spki_key_bytes(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let (cert_seq, rest) = read_der_tlv(cert_der, 0x30)?;
    if !rest.is_empty() {
        return Err("trailing bytes after X.509 Certificate SEQUENCE".to_owned());
    }
    let (tbs_seq, _) = read_der_tlv(cert_seq, 0x30)?;
    let mut cursor = tbs_seq;

    // Optional [0] EXPLICIT version
    if cursor.first() == Some(&0xA0) {
        let (_, next) = read_der_tlv(cursor, 0xA0)?;
        cursor = next;
    }
    // serialNumber (INTEGER)
    let (_, next) = read_der_tlv(cursor, 0x02)?;
    cursor = next;
    // signature (AlgorithmIdentifier SEQUENCE)
    let (_, next) = read_der_tlv(cursor, 0x30)?;
    cursor = next;
    // issuer (Name SEQUENCE)
    let (_, next) = read_der_tlv(cursor, 0x30)?;
    cursor = next;
    // validity (Validity SEQUENCE)
    let (_, next) = read_der_tlv(cursor, 0x30)?;
    cursor = next;
    // subject (Name SEQUENCE)
    let (_, next) = read_der_tlv(cursor, 0x30)?;
    cursor = next;
    // subjectPublicKeyInfo (SEQUENCE { algorithm, subjectPublicKey BIT STRING })
    let (spki_seq, _) = read_der_tlv(cursor, 0x30)?;
    let (_, after_alg) = read_der_tlv(spki_seq, 0x30)?;
    let (bit_string, _) = read_der_tlv(after_alg, 0x03)?;
    if bit_string.is_empty() || bit_string[0] != 0 {
        return Err("invalid X.509 subjectPublicKey BIT STRING".to_owned());
    }
    Ok(bit_string[1..].to_vec())
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_owned());
    }
    if input[0] != expected_tag {
        return Err(format!(
            "unexpected DER tag 0x{:02x} (expected 0x{expected_tag:02x})",
            input[0]
        ));
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid DER length encoding".to_owned());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_owned())?;
    if end > input.len() {
        return Err("DER element exceeds buffer length".to_owned());
    }
    Ok((&input[header_len..end], &input[end..]))
}

/// Decodes standard Base64 (RFC 4648 Section 4), ignoring ASCII whitespace.
pub(super) fn base64_decode_standard(input: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity((input.len() * 3) / 4);
    let mut val = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte 0x{b:02x}")),
        };
        val = (val << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push((val >> bits) as u8);
            val &= (1u32 << bits) - 1;
        }
    }
    Ok(buf)
}

/// Encodes bytes using standard padded Base64 (RFC 4648 Section 4).
#[must_use]
pub(super) fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}
