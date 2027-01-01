//! HTTP/1.1 wire-level request writing, response/chunked reading, and error body summarization.

use std::io::{ErrorKind, Read, Write};

use pqvcs_kernel::json::JsonValue;

use crate::display::escape;
use crate::error::CliError;
use crate::forge::http::{HttpResponse, JsonExt};
use crate::forge::parse_forge_json;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn write_request<W: Write>(
    writer: &mut W,
    header_bytes: &[u8],
    body: Option<&[u8]>,
) -> Result<(), CliError> {
    writer
        .write_all(header_bytes)
        .map_err(|e| CliError::Forge(format!("HTTP write failed: {e}")))?;
    if let Some(payload) = body {
        writer
            .write_all(payload)
            .map_err(|e| CliError::Forge(format!("HTTP body write failed: {e}")))?;
    }
    writer
        .flush()
        .map_err(|e| CliError::Forge(format!("HTTP flush failed: {e}")))?;
    Ok(())
}

pub(super) fn read_response<R: Read>(
    reader: &mut R,
    host: &str,
    no_body: bool,
) -> Result<HttpResponse, CliError> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES + 4 {
            return Err(CliError::Forge(
                "HTTP response headers exceeded 32 KiB".to_owned(),
            ));
        }
        match reader.read(&mut buf) {
            Ok(0) => {
                return Err(CliError::Forge(
                    "malformed HTTP response: missing header terminator".to_owned(),
                ));
            }
            Ok(n) => {
                if let Some(slice) = buf.get(..n) {
                    raw.extend_from_slice(slice);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
        }
    };

    let header_bytes = raw
        .get(..header_end)
        .ok_or_else(|| CliError::Forge("malformed HTTP headers".to_owned()))?;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| CliError::Forge("HTTP headers are not valid UTF-8".to_owned()))?;
    let leftover = raw.get(header_end.saturating_add(4)..).unwrap_or(&[]);

    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CliError::Forge("empty HTTP response".to_owned()))?;
    let status = parse_status_code(status_line)?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = val.trim().to_owned();
            if key == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if key == "content-length" {
                content_length = value.parse::<usize>().ok();
            }
            headers.push((key, value));
        }
    }

    let body_bytes = if no_body || status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        read_chunked(reader, leftover)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(CliError::Forge(format!(
                "HTTP response from '{}' exceeded {MAX_BODY_BYTES} bytes",
                escape(host.as_bytes())
            )));
        }
        let mut body = Vec::with_capacity(len);
        if let Some(slice) = leftover.get(..leftover.len().min(len)) {
            body.extend_from_slice(slice);
        }
        while body.len() < len {
            let want = len.saturating_sub(body.len()).min(buf.len());
            let Some(dest) = buf.get_mut(..want) else {
                break;
            };
            match reader.read(dest) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(slice) = buf.get(..n) {
                        body.extend_from_slice(slice);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
            }
        }
        body
    } else {
        let mut body = leftover.to_vec();
        let cap = (MAX_BODY_BYTES.saturating_sub(body.len())).saturating_add(1) as u64;
        match Read::take(reader, cap).read_to_end(&mut body) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof && !body.is_empty() => {}
            Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(CliError::Forge(format!(
                "HTTP response from '{}' exceeded {MAX_BODY_BYTES} bytes",
                escape(host.as_bytes())
            )));
        }
        body
    };

    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn parse_status_code(status_line: &str) -> Result<u16, CliError> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| CliError::Forge("missing HTTP version".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(CliError::Forge(format!(
            "unsupported HTTP version '{}'",
            escape(version.as_bytes())
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| CliError::Forge("missing HTTP status code".to_owned()))?;
    code_str
        .parse::<u16>()
        .map_err(|_| CliError::Forge("invalid HTTP status code".to_owned()))
}

fn read_chunked<R: Read>(reader: &mut R, initial: &[u8]) -> Result<Vec<u8>, CliError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let read_byte = |reader: &mut R, pos: &mut usize| -> Result<Option<u8>, CliError> {
        if let Some(&b) = initial.get(*pos) {
            *pos = pos.saturating_add(1);
            return Ok(Some(b));
        }
        let mut single = [0u8; 1];
        loop {
            match reader.read(&mut single) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(single[0])),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
            }
        }
    };

    loop {
        let mut line = Vec::new();
        loop {
            let Some(b) = read_byte(reader, &mut pos)? else {
                return Err(CliError::Forge(
                    "truncated chunked HTTP response".to_owned(),
                ));
            };
            line.push(b);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len().saturating_sub(2));
                break;
            }
            if line.len() > MAX_CHUNK_LINE_BYTES {
                return Err(CliError::Forge("malformed chunked HTTP body".to_owned()));
            }
        }
        let size_str = std::str::from_utf8(&line)
            .map_err(|_| CliError::Forge("invalid HTTP chunk size".to_owned()))?;
        let hex = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| CliError::Forge("invalid HTTP chunk size".to_owned()))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(CliError::Forge(
                "chunked HTTP response exceeded size limit".to_owned(),
            ));
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            if pos < initial.len() {
                let take = initial.len().saturating_sub(pos).min(remaining);
                let end = pos.saturating_add(take);
                if let Some(slice) = initial.get(pos..end) {
                    out.extend_from_slice(slice);
                }
                pos = end;
                remaining = remaining.saturating_sub(take);
            } else {
                let mut buf = [0u8; 8192];
                let want = remaining.min(buf.len());
                let Some(dest) = buf.get_mut(..want) else {
                    break;
                };
                match reader.read(dest) {
                    Ok(0) => return Err(CliError::Forge("truncated HTTP chunk".to_owned())),
                    Ok(n) => {
                        if let Some(slice) = buf.get(..n) {
                            out.extend_from_slice(slice);
                        }
                        remaining = remaining.saturating_sub(n);
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(CliError::Forge(format!("HTTP read failed: {e}"))),
                }
            }
        }
        let _ = read_byte(reader, &mut pos)?;
        let _ = read_byte(reader, &mut pos)?;
    }
    Ok(out)
}

pub(super) fn summarize_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(val) = parse_forge_json(trimmed) {
        for key in ["message", "error", "detail"] {
            if let Some(msg) = val.get(key).and_then(JsonValue::as_str) {
                return escape(msg.as_bytes());
            }
            if let Some(msg) = val
                .get(key)
                .and_then(|v| v.get("message"))
                .and_then(JsonValue::as_str)
            {
                return escape(msg.as_bytes());
            }
        }
        if let Some(first) = val
            .get("errors")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
        {
            return escape(first.as_bytes());
        }
    }
    let truncated: String = trimmed.chars().take(240).collect();
    escape(truncated.as_bytes())
}
