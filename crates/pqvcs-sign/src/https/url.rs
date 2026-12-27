//! Strict RFC 3986 `https://` URL parser and validator.

/// Parsed HTTPS URL (`https://<host>[:<port>][<path>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
pub struct HttpsUrl {
    /// Hostname or IP literal (without brackets for IPv6).
    pub host: String,
    /// TCP port (default 443).
    pub port: u16,
    /// Request target starting with `/` (includes query string if present).
    pub path_and_query: String,
    /// Value for the HTTP `Host` header.
    pub host_header: String,
}

fn validate_rfc3986_path_and_query(s: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let valid_hex = matches!(
                (bytes.get(i.saturating_add(1)), bytes.get(i.saturating_add(2))),
                (Some(h), Some(l)) if h.is_ascii_hexdigit() && l.is_ascii_hexdigit()
            );
            if !valid_hex {
                return Err("HTTPS URL contains malformed percent-encoding".to_owned());
            }
            i = i.saturating_add(3);
            continue;
        }
        let allowed = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
            );
        if !allowed {
            return Err("HTTPS URL contains invalid characters".to_owned());
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

impl HttpsUrl {
    /// Parses and validates an `https://` URL. Rejects `http://`, userinfo,
    /// control characters, fragments, non-RFC-3986 characters, malformed `%`
    /// escapes, and malformed hosts/ports.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some(rest) = trimmed.strip_prefix("https://") else {
            return Err(format!(
                "URL must use https:// scheme (refused '{trimmed}')"
            ));
        };
        if rest.is_empty() || rest.contains('#') {
            return Err("HTTPS URL is empty or contains a fragment".to_owned());
        }
        let (authority, path_and_query) = match rest.find(['/', '?']) {
            Some(idx) => {
                let auth = rest.get(..idx).unwrap_or("");
                let tail = rest.get(idx..).unwrap_or("/");
                if tail.starts_with('?') {
                    (auth, format!("/{tail}"))
                } else {
                    (auth, tail.to_owned())
                }
            }
            None => (rest, "/".to_owned()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("HTTPS URL authority is empty or contains credentials".to_owned());
        }
        let (host, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let Some((ipv6, tail)) = after_bracket.split_once(']') else {
                return Err("HTTPS URL has unterminated IPv6 literal".to_owned());
            };
            if ipv6.is_empty()
                || !ipv6
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            {
                return Err("HTTPS URL has invalid IPv6 host".to_owned());
            }
            let port = if tail.is_empty() {
                443
            } else if let Some(p_str) = tail.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid HTTPS port '{p_str}'"))?
            } else {
                return Err("HTTPS URL has unexpected characters after IPv6 host".to_owned());
            };
            let hdr = if port == 443 {
                format!("[{ipv6}]")
            } else {
                format!("[{ipv6}]:{port}")
            };
            (ipv6.to_owned(), port, hdr)
        } else {
            let (h, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
                if h.is_empty() || h.contains(':') {
                    return Err("HTTPS URL has invalid host".to_owned());
                }
                let port = p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid HTTPS port '{p_str}'"))?;
                (h, port)
            } else {
                (authority, 443)
            };
            if h.is_empty()
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            {
                return Err("HTTPS URL has invalid host".to_owned());
            }
            let hdr = if port == 443 {
                h.to_owned()
            } else {
                format!("{h}:{port}")
            };
            (h.to_owned(), port, hdr)
        };
        if port == 0 {
            return Err("HTTPS URL port must not be 0".to_owned());
        }
        validate_rfc3986_path_and_query(&path_and_query)?;
        Ok(Self {
            host,
            port,
            path_and_query,
            host_header,
        })
    }
}
