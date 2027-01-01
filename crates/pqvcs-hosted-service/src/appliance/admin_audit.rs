//! Audit log query handler (`GET /v1/admin/audit`) with byte-offset binary
//! search by `revision` and `RevisionProbe` pre-filtering before full JSON
//! deserialization.

use std::borrow::Cow;
#[cfg(test)]
use std::cell::Cell;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};

use super::admin_api::{append_appliance_governance_event, AuthenticatedCaller};
use super::http_safety::HttpResponse;
use super::iam::resolve_audit_log_path;
use crate::license::current_time_ms;

/// Buffer size used for binary-search probes and sequential audit scans.
/// One 4 KiB page keeps each binary-search probe read small while maintaining
/// fast sequential throughput for matched tail records.
const AUDIT_READ_BUF_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuditExportFormat {
    Both,
    Jsonl,
    Events,
}

impl AuditExportFormat {
    pub(super) fn include_jsonl(self) -> bool {
        matches!(self, Self::Both | Self::Jsonl)
    }

    pub(super) fn include_events(self) -> bool {
        matches!(self, Self::Both | Self::Events)
    }
}

pub(super) struct RevisionProbe {
    pub(super) revision: u64,
}

impl<'de> Deserialize<'de> for RevisionProbe {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RevisionVisitor;

        impl<'de> Visitor<'de> for RevisionVisitor {
            type Value = RevisionProbe;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON audit event object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut revision = 0u64;
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    if key == "revision" {
                        let val: Value = map.next_value()?;
                        if let Some(n) = val.as_u64() {
                            revision = n;
                        }
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(RevisionProbe { revision })
            }
        }

        deserializer.deserialize_map(RevisionVisitor)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct AuditQueryResult {
    pub(super) count: usize,
    pub(super) events: Vec<Value>,
    pub(super) jsonl: String,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct AuditQueryMetrics {
    pub(super) bytes_read: u64,
    pub(super) value_parses: usize,
    pub(super) used_fallback: bool,
}

#[cfg(test)]
thread_local! {
    static LAST_QUERY_METRICS: Cell<AuditQueryMetrics> = const {
        Cell::new(AuditQueryMetrics {
            bytes_read: 0,
            value_parses: 0,
            used_fallback: false,
        })
    };
}

#[cfg(test)]
pub(super) fn last_query_metrics() -> AuditQueryMetrics {
    LAST_QUERY_METRICS.with(Cell::get)
}

#[cfg(test)]
struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
}

#[cfg(test)]
impl<R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }
}

#[cfg(test)]
impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

#[cfg(test)]
impl<R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

enum ProbeOutcome {
    Record {
        line_start: u64,
        next_offset: u64,
        revision: u64,
    },
    Eof,
    Fallback,
    IoError(io::Error),
}

enum SearchOutcome {
    Offset {
        offset: u64,
        max_rev_before: Option<u64>,
    },
    Fallback,
    IoError(io::Error),
}

enum ScanOutcome {
    Done(AuditQueryResult),
    Fallback,
    IoError(io::Error),
}

/// Seeks to `offset`, aligns to the next complete JSONL line boundary when
/// `offset > 0`, skips blank lines, and extracts `revision` using
/// [`RevisionProbe`].
fn probe_line_at<R: Read + Seek>(
    reader: &mut BufReader<R>,
    offset: u64,
    file_len: u64,
    scratch: &mut Vec<u8>,
    line_buf: &mut String,
) -> ProbeOutcome {
    if let Err(err) = reader.seek(SeekFrom::Start(offset)) {
        return ProbeOutcome::IoError(err);
    }
    let mut line_start = offset;
    if offset > 0 {
        scratch.clear();
        match reader.read_until(b'\n', scratch) {
            Ok(0) => return ProbeOutcome::Eof,
            Ok(n) => {
                line_start = line_start.saturating_add(n as u64);
                if line_start >= file_len {
                    return ProbeOutcome::Eof;
                }
            }
            Err(err) => return ProbeOutcome::IoError(err),
        }
    }

    loop {
        let current_start = line_start;
        line_buf.clear();
        match reader.read_line(line_buf) {
            Ok(0) => return ProbeOutcome::Eof,
            Ok(n) => {
                line_start = line_start.saturating_add(n as u64);
                let trimmed = line_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<RevisionProbe>(trimmed) {
                    Ok(probe) => {
                        return ProbeOutcome::Record {
                            line_start: current_start,
                            next_offset: line_start,
                            revision: probe.revision,
                        };
                    }
                    Err(_) => return ProbeOutcome::Fallback,
                }
            }
            Err(err) if err.kind() == ErrorKind::InvalidData => return ProbeOutcome::Fallback,
            Err(err) => return ProbeOutcome::IoError(err),
        }
    }
}

/// Locates a line-aligned byte offset at or immediately before the first record
/// with `revision > since_revision` using `O(log file_len)` probes.
///
/// Returns [`SearchOutcome::Fallback`] if any probed line is malformed JSON,
/// invalid UTF-8, or violates monotonic revision ordering.
fn binary_search_start_offset<R: Read + Seek>(
    reader: &mut BufReader<R>,
    file_len: u64,
    since_revision: u64,
) -> SearchOutcome {
    if file_len == 0 {
        return SearchOutcome::Offset {
            offset: 0,
            max_rev_before: None,
        };
    }

    let mut scratch = Vec::new();
    let mut line_buf = String::new();

    // Probe the first line at byte 0 to catch leading malformed lines,
    // short-circuit when the very first record already exceeds `since_revision`,
    // and establish the initial monotonicity lower bound.
    let (mut lo, mut max_rev_before_lo) =
        match probe_line_at(reader, 0, file_len, &mut scratch, &mut line_buf) {
            ProbeOutcome::Eof => {
                return SearchOutcome::Offset {
                    offset: file_len,
                    max_rev_before: None,
                };
            }
            ProbeOutcome::Fallback => return SearchOutcome::Fallback,
            ProbeOutcome::IoError(err) => return SearchOutcome::IoError(err),
            ProbeOutcome::Record {
                next_offset,
                revision,
                ..
            } => {
                if revision > since_revision {
                    return SearchOutcome::Offset {
                        offset: 0,
                        max_rev_before: None,
                    };
                }
                (next_offset, Some(revision))
            }
        };

    let mut hi = file_len;
    let mut min_rev_at_or_after_hi: Option<u64> = None;

    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match probe_line_at(reader, mid, file_len, &mut scratch, &mut line_buf) {
            ProbeOutcome::Fallback => return SearchOutcome::Fallback,
            ProbeOutcome::IoError(err) => return SearchOutcome::IoError(err),
            ProbeOutcome::Eof => {
                if mid == lo {
                    break;
                }
                hi = mid;
            }
            ProbeOutcome::Record {
                line_start,
                next_offset,
                revision,
            } => {
                if line_start >= hi {
                    if mid == lo {
                        break;
                    }
                    hi = mid;
                    continue;
                }
                if max_rev_before_lo.is_some_and(|r| revision < r)
                    || min_rev_at_or_after_hi.is_some_and(|r| revision > r)
                {
                    return SearchOutcome::Fallback;
                }
                if revision <= since_revision {
                    max_rev_before_lo =
                        Some(max_rev_before_lo.map_or(revision, |r| r.max(revision)));
                    lo = next_offset;
                } else {
                    min_rev_at_or_after_hi =
                        Some(min_rev_at_or_after_hi.map_or(revision, |r| r.min(revision)));
                    hi = line_start;
                }
            }
        }
    }

    SearchOutcome::Offset {
        offset: lo,
        max_rev_before: max_rev_before_lo,
    }
}

fn scan_audit_from_offset<R: Read + Seek>(
    reader: &mut BufReader<R>,
    start_offset: u64,
    max_rev_before: Option<u64>,
    since_revision: Option<u64>,
    limit: Option<usize>,
    format: AuditExportFormat,
    #[cfg(test)] value_parses: &mut usize,
) -> ScanOutcome {
    if let Err(err) = reader.seek(SeekFrom::Start(start_offset)) {
        return ScanOutcome::IoError(err);
    }

    let validate_monotonic = start_offset > 0;
    let mut prev_rev = max_rev_before;
    let mut jsonl = String::new();
    let mut events = Vec::new();
    let mut count: usize = 0;
    let mut line_buf = String::new();

    loop {
        line_buf.clear();
        match reader.read_line(&mut line_buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if validate_monotonic && err.kind() == ErrorKind::InvalidData => {
                return ScanOutcome::Fallback;
            }
            Err(err) => return ScanOutcome::IoError(err),
        }
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Always filter `since_revision` using `RevisionProbe` BEFORE parsing
        // into `serde_json::Value` across `both`, `events`, and `jsonl` modes.
        if let Some(min_rev) = since_revision {
            let Ok(probe) = serde_json::from_str::<RevisionProbe>(trimmed) else {
                if validate_monotonic {
                    return ScanOutcome::Fallback;
                }
                continue;
            };
            if validate_monotonic && prev_rev.is_some_and(|r| probe.revision < r) {
                return ScanOutcome::Fallback;
            }
            prev_rev = Some(probe.revision);
            if probe.revision <= min_rev {
                continue;
            }
        }

        if format.include_events() {
            #[cfg(test)]
            {
                *value_parses += 1;
            }
            let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            events.push(val);
            if format.include_jsonl() {
                jsonl.push_str(trimmed);
                jsonl.push('\n');
            }
        } else {
            if since_revision.is_none() && serde_json::from_str::<RevisionProbe>(trimmed).is_err() {
                continue;
            }
            jsonl.push_str(trimmed);
            jsonl.push('\n');
        }

        count += 1;
        if let Some(max) = limit
            && count >= max
        {
            break;
        }
    }

    ScanOutcome::Done(AuditQueryResult {
        count,
        events,
        jsonl,
    })
}

pub(super) fn query_audit_reader<R: Read + Seek>(
    reader: R,
    file_len: u64,
    since_revision: Option<u64>,
    limit: Option<usize>,
    format: AuditExportFormat,
) -> io::Result<AuditQueryResult> {
    #[cfg(test)]
    let (res, metrics) =
        query_audit_reader_with_metrics(reader, file_len, since_revision, limit, format)?;
    #[cfg(test)]
    {
        LAST_QUERY_METRICS.with(|cell| cell.set(metrics));
        Ok(res)
    }

    #[cfg(not(test))]
    {
        let mut buf_reader = BufReader::with_capacity(AUDIT_READ_BUF_CAPACITY, reader);
        let (start_offset, max_rev_before) = if let Some(min_rev) = since_revision {
            match binary_search_start_offset(&mut buf_reader, file_len, min_rev) {
                SearchOutcome::Offset {
                    offset,
                    max_rev_before,
                } => (offset, max_rev_before),
                SearchOutcome::Fallback => (0, None),
                SearchOutcome::IoError(err) => return Err(err),
            }
        } else {
            (0, None)
        };

        match scan_audit_from_offset(
            &mut buf_reader,
            start_offset,
            max_rev_before,
            since_revision,
            limit,
            format,
        ) {
            ScanOutcome::Done(result) => Ok(result),
            ScanOutcome::IoError(err) => Err(err),
            ScanOutcome::Fallback => match scan_audit_from_offset(
                &mut buf_reader,
                0,
                None,
                since_revision,
                limit,
                format,
            ) {
                ScanOutcome::Done(result) => Ok(result),
                ScanOutcome::IoError(err) => Err(err),
                ScanOutcome::Fallback => unreachable!("byte-0 scan never triggers fallback"),
            },
        }
    }
}

#[cfg(test)]
pub(super) fn query_audit_reader_with_metrics<R: Read + Seek>(
    reader: R,
    file_len: u64,
    since_revision: Option<u64>,
    limit: Option<usize>,
    format: AuditExportFormat,
) -> io::Result<(AuditQueryResult, AuditQueryMetrics)> {
    let mut buf_reader =
        BufReader::with_capacity(AUDIT_READ_BUF_CAPACITY, CountingReader::new(reader));
    let mut value_parses = 0usize;
    let mut used_fallback = false;

    let (start_offset, max_rev_before) = if let Some(min_rev) = since_revision {
        match binary_search_start_offset(&mut buf_reader, file_len, min_rev) {
            SearchOutcome::Offset {
                offset,
                max_rev_before,
            } => (offset, max_rev_before),
            SearchOutcome::Fallback => {
                used_fallback = true;
                (0, None)
            }
            SearchOutcome::IoError(err) => return Err(err),
        }
    } else {
        (0, None)
    };

    let result = match scan_audit_from_offset(
        &mut buf_reader,
        start_offset,
        max_rev_before,
        since_revision,
        limit,
        format,
        &mut value_parses,
    ) {
        ScanOutcome::Done(result) => result,
        ScanOutcome::IoError(err) => return Err(err),
        ScanOutcome::Fallback => {
            used_fallback = true;
            value_parses = 0;
            match scan_audit_from_offset(
                &mut buf_reader,
                0,
                None,
                since_revision,
                limit,
                format,
                &mut value_parses,
            ) {
                ScanOutcome::Done(result) => result,
                ScanOutcome::IoError(err) => return Err(err),
                ScanOutcome::Fallback => unreachable!("byte-0 scan never triggers fallback"),
            }
        }
    };

    let bytes_read = buf_reader.into_inner().bytes_read;
    Ok((
        result,
        AuditQueryMetrics {
            bytes_read,
            value_parses,
            used_fallback,
        },
    ))
}

pub(super) fn handle_query_audit(
    appliance_dir: &Path,
    caller: &AuthenticatedCaller,
    query: Option<&str>,
) -> HttpResponse {
    let mut since_revision: Option<u64> = None;
    let mut limit: Option<usize> = None;
    let mut format = AuditExportFormat::Both;

    if let Some(q) = query {
        for pair in q.split('&').filter(|p| !p.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": format!("malformed query parameter `{pair}`")}),
                );
            };
            match k {
                "since_revision" => match v.parse::<u64>() {
                    Ok(n) => since_revision = Some(n),
                    Err(_) => {
                        return HttpResponse::json(
                            400,
                            "Bad Request",
                            &json!({"error": "invalid since_revision parameter"}),
                        );
                    }
                },
                "limit" => match v.parse::<usize>() {
                    Ok(n) if n > 0 => limit = Some(n),
                    _ => {
                        return HttpResponse::json(
                            400,
                            "Bad Request",
                            &json!({"error": "invalid limit parameter"}),
                        );
                    }
                },
                "format" => match v {
                    "jsonl" => format = AuditExportFormat::Jsonl,
                    "events" => format = AuditExportFormat::Events,
                    "both" => format = AuditExportFormat::Both,
                    _ => {
                        return HttpResponse::json(
                            400,
                            "Bad Request",
                            &json!({"error": "invalid format parameter; expected `jsonl`, `events`, or `both`"}),
                        );
                    }
                },
                other => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": format!("unknown query parameter `{other}`")}),
                    );
                }
            }
        }
    }

    let audit_path = match resolve_audit_log_path(appliance_dir) {
        Ok(path) => path,
        Err(err) => {
            return HttpResponse::json(500, "Internal Server Error", &json!({"error": err}));
        }
    };

    let result = match fs::File::open(&audit_path) {
        Ok(file) => {
            let file_len = match file.metadata() {
                Ok(meta) => meta.len(),
                Err(err) => {
                    return HttpResponse::json(
                        500,
                        "Internal Server Error",
                        &json!({"error": format!("stat audit log {}: {err}", audit_path.display())}),
                    );
                }
            };
            match query_audit_reader(file, file_len, since_revision, limit, format) {
                Ok(res) => res,
                Err(err) => {
                    return HttpResponse::json(
                        500,
                        "Internal Server Error",
                        &json!({"error": format!("read audit log {}: {err}", audit_path.display())}),
                    );
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => AuditQueryResult::default(),
        Err(err) => {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": format!("read audit log {}: {err}", audit_path.display())}),
            );
        }
    };

    let _ = append_appliance_governance_event(
        appliance_dir,
        current_time_ms(),
        &caller.identity,
        "audit-export",
        "host-accepted",
    );

    let mut resp = Map::new();
    resp.insert(
        "schema".to_owned(),
        Value::String("pqvcs/admin-audit-export/v1".to_owned()),
    );
    resp.insert("count".to_owned(), json!(result.count));
    if format.include_events() {
        resp.insert("events".to_owned(), Value::Array(result.events));
    }
    if format.include_jsonl() {
        resp.insert("jsonl".to_owned(), Value::String(result.jsonl));
    }

    HttpResponse::json(200, "OK", &Value::Object(resp))
}
