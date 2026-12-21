//! Shared internal wire-codec, retry-cache persistence, and `ServiceHandler`
//! dispatch helpers for the M8 hosted daemons.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, TransportError};
use pqvcs_server_core::rec_codec::{put_b, put_n, put_u64, Reader};

use crate::daemon_config::{hex_encode, read_bounded, write_immutable};

/// Standard 1 MiB read cap for durable daemon retry records.
pub(crate) const RETRY_MAX_READ_BYTES: u64 = 1024 * 1024;

pub(crate) fn sha384(bytes: &[u8]) -> [u8; 48] {
    let value = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(value.as_ref());
    out
}

pub(crate) fn malformed(field: &'static str) -> TransportError {
    TransportError::MalformedFrame(field)
}

pub(crate) fn rejected(code: &'static str) -> TransportError {
    TransportError::Rejected(code.to_owned())
}

pub(crate) fn read_optional_bounded(
    path: &Path,
    maximum: u64,
    err_code: &'static str,
) -> Result<Option<Vec<u8>>, TransportError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(rejected(err_code)),
        Ok(_) => read_bounded(path, maximum)
            .map(Some)
            .map_err(|_| rejected(err_code)),
    }
}

pub(crate) fn pb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    put_b(out, bytes).map_err(|_| malformed("bytes"))
}

pub(crate) fn pn(out: &mut Vec<u8>, count: usize) -> Result<(), TransportError> {
    put_n(out, count).map_err(|_| malformed("count"))
}

pub(crate) fn rb(reader: &mut Reader<'_>, field: &'static str) -> Result<Vec<u8>, TransportError> {
    Ok(reader.b().map_err(|_| malformed(field))?.bytes.to_vec())
}

pub(crate) fn ru(reader: &mut Reader<'_>, field: &'static str) -> Result<u64, TransportError> {
    reader.u64().map_err(|_| malformed(field))
}

pub(crate) fn rd16(
    reader: &mut Reader<'_>,
    field: &'static str,
) -> Result<[u8; 16], TransportError> {
    reader.d().map_err(|_| malformed(field))
}

pub(crate) fn rd48(
    reader: &mut Reader<'_>,
    field: &'static str,
) -> Result<[u8; 48], TransportError> {
    reader.k().map_err(|_| malformed(field))
}

pub(crate) fn finish(reader: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if reader.pos() == len {
        Ok(())
    } else {
        Err(malformed("trailing"))
    }
}

pub(crate) fn encode_action_header(tag: &[u8], action: u64) -> Vec<u8> {
    let mut out = Vec::from(tag);
    put_u64(&mut out, action);
    out
}

pub(crate) fn encode_tagged_request(
    tag: &[u8],
    action: u64,
    encode_fields: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut out = encode_action_header(tag, action);
    encode_fields(&mut out);
    out
}

pub(crate) fn encode_key_field(out: &mut Vec<u8>, digest: &[u8; 48]) {
    let _ = put_b(out, digest);
}

pub(crate) fn encode_bytes_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let _ = put_b(out, bytes);
}

pub(crate) fn encode_u64_field(out: &mut Vec<u8>, value: u64) {
    put_u64(out, value);
}

/// Parameterized immutable retry-cache specification shared by hosted daemons.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetryCache {
    pub(crate) subdir: &'static str,
    pub(crate) record_tag: &'static [u8],
    pub(crate) max_read_bytes: u64,
    pub(crate) corrupt_code: &'static str,
    pub(crate) conflict_code: &'static str,
    pub(crate) store_unavailable_code: &'static str,
    pub(crate) verify_post_write_conflict: bool,
}

impl RetryCache {
    pub(crate) fn path(&self, storage_dir: &Path, request_id: &[u8]) -> PathBuf {
        storage_dir
            .join(self.subdir)
            .join(hex_encode(&sha384(request_id)))
    }

    pub(crate) fn read(
        &self,
        storage_dir: &Path,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let path = self.path(storage_dir, request_id);
        let Some(bytes) = read_optional_bounded(&path, self.max_read_bytes, self.corrupt_code)?
        else {
            return Ok(None);
        };
        let mut reader = Reader::new(&bytes);
        reader
            .tag(self.record_tag)
            .map_err(|_| rejected(self.corrupt_code))?;
        let payload_hash = rd48(&mut reader, "payloadHash")?;
        let response = rb(&mut reader, "response")?;
        finish(&reader, bytes.len())?;
        if payload_hash != sha384(payload) {
            return Err(rejected(self.conflict_code));
        }
        Ok(Some(response))
    }

    pub(crate) fn write(
        &self,
        storage_dir: &Path,
        request_id: &[u8],
        payload: &[u8],
        response: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::from(self.record_tag);
        pb(&mut record, &sha384(payload))?;
        pb(&mut record, response)?;
        let created = write_immutable(&self.path(storage_dir, request_id), &record, true)
            .map_err(|_| rejected(self.store_unavailable_code))?;
        if self.verify_post_write_conflict
            && !created
            && self.read(storage_dir, request_id, payload)?.as_deref() != Some(response)
        {
            return Err(rejected(self.conflict_code));
        }
        Ok(())
    }

    pub(crate) fn handle_cached(
        &self,
        storage_dir: &Path,
        request: &HostedRequest,
        compute: impl FnOnce() -> Result<Vec<u8>, TransportError>,
    ) -> Result<HostedResponse, TransportError> {
        if let Some(response) = self.read(storage_dir, &request.request_id, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let response = compute()?;
        self.write(
            storage_dir,
            &request.request_id,
            &request.payload,
            &response,
        )?;
        HostedResponse::accepted(request.request_id.clone(), response)
    }
}

/// Shared `Mutex` `ServiceHandler` role-check, allowlist, and lock-dispatch
/// helper for hosted daemon service wrappers.
pub(crate) fn dispatch_mutex_service<D>(
    daemon: &Mutex<D>,
    role: PeerRole,
    expected_role: PeerRole,
    lock_error_code: &'static str,
    allowed_operations: Option<&[&str]>,
    request: HostedRequest,
    dispatch: impl FnOnce(&mut D, &HostedRequest) -> Result<HostedResponse, TransportError>,
) -> Result<HostedResponse, TransportError> {
    if role != expected_role {
        return Err(TransportError::ScopeDenied);
    }
    if let Some(ops) = allowed_operations {
        if !ops.contains(&request.operation.as_str()) {
            return Err(TransportError::UnknownFrame);
        }
    }
    let mut guard = daemon.lock().map_err(|_| rejected(lock_error_code))?;
    dispatch(&mut guard, &request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-daemon-common-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const TEST_CACHE_NO_POST_CHECK: RetryCache = RetryCache {
        subdir: "retries",
        record_tag: b"pqvcs/test/retry/v1\0",
        max_read_bytes: RETRY_MAX_READ_BYTES,
        corrupt_code: "ERR_TEST_CORRUPT",
        conflict_code: "ERR_TEST_CONFLICT",
        store_unavailable_code: "ERR_TEST_UNAVAILABLE",
        verify_post_write_conflict: false,
    };

    const TEST_CACHE_WITH_POST_CHECK: RetryCache = RetryCache {
        subdir: "responses",
        record_tag: b"pqvcs/test/response/v1\0",
        max_read_bytes: RETRY_MAX_READ_BYTES,
        corrupt_code: "ERR_TEST_CORRUPT",
        conflict_code: "ERR_TEST_CONFLICT",
        store_unavailable_code: "ERR_TEST_UNAVAILABLE",
        verify_post_write_conflict: true,
    };

    #[test]
    fn retry_cache_replays_exact_retry_and_rejects_payload_conflict() {
        let dir = temp_dir("replay");
        let scope =
            pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
                .unwrap();
        let request = HostedRequest {
            scope: scope.clone(),
            operation: "archive".into(),
            request_id: b"req-1".to_vec(),
            expected_revision: 0,
            payload: b"payload-a".to_vec(),
        };

        let first = TEST_CACHE_NO_POST_CHECK
            .handle_cached(&dir, &request, || Ok(b"resp-a".to_vec()))
            .unwrap();
        assert_eq!(first.outcome, "host-accepted");
        assert_eq!(first.result, b"resp-a");

        let replay = TEST_CACHE_NO_POST_CHECK
            .handle_cached(&dir, &request, || panic!("compute must not run on retry"))
            .unwrap();
        assert_eq!(replay.outcome, "host-inert-retry");
        assert_eq!(replay.result, b"resp-a");

        let conflicting = HostedRequest {
            payload: b"payload-b".to_vec(),
            ..request
        };
        let err = TEST_CACHE_NO_POST_CHECK
            .handle_cached(&dir, &conflicting, || Ok(b"resp-b".to_vec()))
            .unwrap_err();
        assert_eq!(err, rejected("ERR_TEST_CONFLICT"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn retry_cache_post_write_conflict_flag_controls_existing_mismatch() {
        let dir = temp_dir("post-check");
        TEST_CACHE_WITH_POST_CHECK
            .write(&dir, b"req-1", b"payload-a", b"resp-a")
            .unwrap();
        // Writing the exact same payload and response succeeds.
        TEST_CACHE_WITH_POST_CHECK
            .write(&dir, b"req-1", b"payload-a", b"resp-a")
            .unwrap();
        // Writing a different response for the same request_id and payload fails when post-check is enabled.
        let err = TEST_CACHE_WITH_POST_CHECK
            .write(&dir, b"req-1", b"payload-a", b"resp-different")
            .unwrap_err();
        assert_eq!(err, rejected("ERR_TEST_CONFLICT"));

        // When post-check is disabled, write_immutable returns Ok(false) without re-reading.
        TEST_CACHE_NO_POST_CHECK
            .write(&dir, b"req-2", b"payload-a", b"resp-a")
            .unwrap();
        TEST_CACHE_NO_POST_CHECK
            .write(&dir, b"req-2", b"payload-a", b"resp-different")
            .unwrap();

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn retry_cache_fails_closed_on_oversized_retry_file() {
        let dir = temp_dir("oversized");
        let path = TEST_CACHE_NO_POST_CHECK.path(&dir, b"req-oversized");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![0xCDu8; (RETRY_MAX_READ_BYTES as usize) + 1]).unwrap();
        let err = TEST_CACHE_NO_POST_CHECK
            .read(&dir, b"req-oversized", b"payload-a")
            .expect_err("oversized retry file must fail closed");
        assert_eq!(err, rejected("ERR_TEST_CORRUPT"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn dispatch_mutex_service_enforces_role_and_operations() {
        let daemon = Mutex::new(42u64);
        let scope =
            pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "target")
                .unwrap();
        let make_req = |op: &str| HostedRequest {
            scope: scope.clone(),
            operation: op.into(),
            request_id: b"r".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        };

        let denied = dispatch_mutex_service(
            &daemon,
            PeerRole::Operator,
            PeerRole::Client,
            "ERR_LOCK",
            Some(&["status"]),
            make_req("status"),
            |_, req| HostedResponse::accepted(req.request_id.clone(), Vec::new()),
        );
        assert_eq!(denied.unwrap_err(), TransportError::ScopeDenied);

        let unknown = dispatch_mutex_service(
            &daemon,
            PeerRole::Client,
            PeerRole::Client,
            "ERR_LOCK",
            Some(&["status"]),
            make_req("other"),
            |_, req| HostedResponse::accepted(req.request_id.clone(), Vec::new()),
        );
        assert_eq!(unknown.unwrap_err(), TransportError::UnknownFrame);

        let ok = dispatch_mutex_service(
            &daemon,
            PeerRole::Client,
            PeerRole::Client,
            "ERR_LOCK",
            Some(&["status"]),
            make_req("status"),
            |state, req| {
                *state += 1;
                HostedResponse::accepted(req.request_id.clone(), state.to_be_bytes().to_vec())
            },
        )
        .unwrap();
        assert_eq!(ok.outcome, "host-accepted");
        assert_eq!(*daemon.lock().unwrap(), 43);
    }
}
