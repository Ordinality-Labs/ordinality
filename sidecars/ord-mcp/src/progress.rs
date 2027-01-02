//! Progress notification streaming (`notifications/progress`) and framed JSON-RPC writers.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::client::{ClientError, OrdClient, OrdSuccess, ProcessHandle, StderrLineCallback};
use crate::protocol::{
    JsonRpcError, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, ProgressToken, RequestId,
    RootEntry, INVALID_PARAMS, RESOURCE_NOT_FOUND,
};
use crate::resources;
use crate::roots::RootsManager;
use crate::subscriptions::SubscriptionRegistry;
use crate::workspace;

pub(crate) enum PendingServerRequest {
    RootsList { generation: u64 },
}

/// Extracts `_meta.progressToken` from a `tools/call` params object when present.
pub(crate) fn extract_progress_token(params_obj: &Map<String, Value>) -> Option<ProgressToken> {
    let token_val = params_obj.get("_meta")?.get("progressToken")?;
    serde_json::from_value::<ProgressToken>(token_val.clone()).ok()
}

/// Executes a tool invocation in the resolved target repository/workspace, emitting
/// MCP 2025-06-18 `notifications/progress` frames on start, incremental stderr lines
/// or heartbeats, and completion when `progress_token` is present.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_tool_with_progress<W>(
    client: &OrdClient,
    explicit_repo: Option<&Path>,
    roots: &Arc<RootsManager>,
    tool_name: &str,
    per_call_root: Option<&str>,
    workspace_name: Option<&str>,
    ord_args: &[String],
    handle: &Arc<ProcessHandle>,
    progress_token: Option<ProgressToken>,
    heartbeat_interval: Duration,
    writer: &Arc<Mutex<W>>,
) -> Result<OrdSuccess, ClientError>
where
    W: Write + Send + 'static,
{
    let target_repo =
        roots.resolve_target_repo(explicit_repo, per_call_root, client.repo_dir(), tool_name)?;
    let scoped_client = client.clone().with_repo_dir(target_repo);

    let Some(token) = progress_token else {
        return execute_with_optional_workspace(
            &scoped_client,
            workspace_name,
            ord_args,
            handle,
            None,
        );
    };

    let progress_counter = Arc::new(AtomicU64::new(0));
    emit_progress(writer, &token, 0, None, &format!("starting {tool_name}"));

    let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let hb_done = Arc::clone(&done_pair);
    let hb_handle = Arc::clone(handle);
    let hb_counter = Arc::clone(&progress_counter);
    let hb_writer = Arc::clone(writer);
    let hb_token = token.clone();
    let hb_tool = tool_name.to_owned();

    let heartbeat = thread::spawn(move || {
        let (lock, cvar) = &*hb_done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*finished && !hb_handle.is_cancelled() {
            let (new_guard, result) = cvar
                .wait_timeout(finished, heartbeat_interval)
                .unwrap_or_else(|e| e.into_inner());
            finished = new_guard;
            if *finished || hb_handle.is_cancelled() {
                break;
            }
            if result.timed_out() {
                let next = hb_counter.fetch_add(1, Ordering::Relaxed) + 1;
                emit_progress(
                    &hb_writer,
                    &hb_token,
                    next,
                    None,
                    &format!("running {hb_tool}..."),
                );
            }
        }
    });

    let cb_counter = Arc::clone(&progress_counter);
    let cb_writer = Arc::clone(writer);
    let cb_token = token.clone();
    let cb_handle = Arc::clone(handle);
    let stderr_cb: StderrLineCallback = Arc::new(move |line: &str| {
        if cb_handle.is_cancelled() {
            return;
        }
        let next = cb_counter.fetch_add(1, Ordering::Relaxed) + 1;
        emit_progress(&cb_writer, &cb_token, next, None, line);
    });

    let outcome = execute_with_optional_workspace(
        &scoped_client,
        workspace_name,
        ord_args,
        handle,
        Some(stderr_cb),
    );

    {
        let (lock, cvar) = &*done_pair;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_all();
    }
    let _ = heartbeat.join();

    if !handle.is_cancelled() && !matches!(outcome, Err(ClientError::Cancelled { .. })) {
        let final_step = progress_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let status_msg = if outcome.is_ok() {
            format!("completed {tool_name}")
        } else {
            format!("failed {tool_name}")
        };
        emit_progress(writer, &token, final_step, Some(final_step), &status_msg);
    }

    outcome
}

pub(crate) fn execute_with_optional_workspace(
    client: &OrdClient,
    workspace_name: Option<&str>,
    ord_args: &[String],
    handle: &Arc<ProcessHandle>,
    on_stderr_line: Option<StderrLineCallback>,
) -> Result<OrdSuccess, ClientError> {
    let scoped_client = if let Some(ws_name) = workspace_name {
        let target_cmd = ord_args.first().map(String::as_str).unwrap_or("ord");
        let allow_stale =
            ord_args.len() == 2 && ord_args[0] == "workspace" && ord_args[1] == "update-stale";
        let resolved_dir = workspace::resolve_workspace_dir_with_options(
            client,
            ws_name,
            handle,
            target_cmd,
            allow_stale,
        )?;
        Some(client.clone().with_repo_dir(resolved_dir))
    } else {
        None
    };
    let effective_client = scoped_client.as_ref().unwrap_or(client);
    if ord_args.len() >= 4
        && ord_args[0] == "rehearse"
        && matches!(ord_args[1].as_str(), "pairs" | "plan")
        && ord_args[ord_args.len() - 2] == "--out"
    {
        let command = format!("rehearse {}", ord_args[1]);
        crate::tools::validate_rehearse_out_in_repo(
            effective_client.repo_dir(),
            &ord_args[ord_args.len() - 1],
            &command,
        )?;
    }
    effective_client.call_json_cancellable_with_stderr(ord_args, handle, on_stderr_line)
}

fn emit_progress<W: Write>(
    writer: &Arc<Mutex<W>>,
    token: &ProgressToken,
    progress: u64,
    total: Option<u64>,
    message: &str,
) {
    let mut params = Map::new();
    if let Ok(tok_val) = serde_json::to_value(token) {
        params.insert("progressToken".to_owned(), tok_val);
    }
    params.insert("progress".to_owned(), json!(progress));
    if let Some(t) = total {
        params.insert("total".to_owned(), json!(t));
    }
    params.insert("message".to_owned(), Value::String(message.to_owned()));
    let notif = JsonRpcNotification::new("notifications/progress", Some(Value::Object(params)));
    let _ = write_notification(writer, &notif);
}

pub(crate) fn write_response<W: Write>(
    writer: &Arc<Mutex<W>>,
    resp: &JsonRpcResponse,
) -> io::Result<()> {
    let encoded = serde_json::to_string(resp).map_err(io::Error::other)?;
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    guard.write_all(encoded.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

pub(crate) fn write_request<W: Write>(
    writer: &Arc<Mutex<W>>,
    req: &JsonRpcRequest,
) -> io::Result<()> {
    let encoded = serde_json::to_string(req).map_err(io::Error::other)?;
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    guard.write_all(encoded.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

pub(crate) fn write_notification<W: Write>(
    writer: &Arc<Mutex<W>>,
    notif: &JsonRpcNotification,
) -> io::Result<()> {
    let encoded = serde_json::to_string(notif).map_err(io::Error::other)?;
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    guard.write_all(encoded.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

pub(crate) fn send_roots_list_request<W: Write>(
    next_id: &AtomicI64,
    pending: &mut HashMap<RequestId, PendingServerRequest>,
    roots: &Arc<RootsManager>,
    writer: &Arc<Mutex<W>>,
) -> io::Result<()> {
    let seq = next_id.fetch_add(1, Ordering::Relaxed);
    let req_id = RequestId::String(format!("ord-mcp-req-{seq}"));
    let generation = roots.begin_refresh();
    pending.insert(
        req_id.clone(),
        PendingServerRequest::RootsList { generation },
    );
    let req = JsonRpcRequest::new(req_id, "roots/list", None);
    write_request(writer, &req)
}

pub(crate) fn handle_client_response(
    id: RequestId,
    result: Option<Value>,
    error: Option<JsonRpcError>,
    pending: &mut HashMap<RequestId, PendingServerRequest>,
    roots: &Arc<RootsManager>,
) {
    let Some(kind) = pending.remove(&id) else {
        return;
    };
    match kind {
        PendingServerRequest::RootsList { generation } => {
            if let Some(err) = error {
                eprintln!(
                    "ord-mcp: client returned error for roots/list (code {}): {}",
                    err.code, err.message
                );
                roots.fail_refresh(generation);
                return;
            }
            let entries = result
                .as_ref()
                .and_then(|v| v.get("roots"))
                .cloned()
                .and_then(|v| serde_json::from_value::<Vec<RootEntry>>(v).ok())
                .unwrap_or_default();
            roots.apply_roots_response(generation, entries);
        }
    }
}

pub(crate) fn handle_resource_subscribe<W: Write>(
    id: RequestId,
    params: Option<&Value>,
    subscriptions: &Arc<SubscriptionRegistry>,
    writer: &Arc<Mutex<W>>,
) -> io::Result<()> {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        let resp = JsonRpcResponse::err(
            Some(id),
            INVALID_PARAMS,
            "resources/subscribe requires a JSON object `params`",
        );
        return write_response(writer, &resp);
    };
    let Some(uri) = params_obj.get("uri").and_then(Value::as_str) else {
        let resp = JsonRpcResponse::err(
            Some(id),
            INVALID_PARAMS,
            "resources/subscribe requires string `params.uri`",
        );
        return write_response(writer, &resp);
    };
    if resources::resolve_uri(uri).is_none() {
        let resp = JsonRpcResponse::err_with_data(
            Some(id),
            RESOURCE_NOT_FOUND,
            format!("unknown resource `{uri}`"),
            Some(json!({ "uri": uri })),
        );
        return write_response(writer, &resp);
    }
    subscriptions.subscribe(uri.to_owned());
    write_response(writer, &JsonRpcResponse::ok(id, json!({})))
}

pub(crate) fn handle_resource_unsubscribe<W: Write>(
    id: RequestId,
    params: Option<&Value>,
    subscriptions: &Arc<SubscriptionRegistry>,
    writer: &Arc<Mutex<W>>,
) -> io::Result<()> {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        let resp = JsonRpcResponse::err(
            Some(id),
            INVALID_PARAMS,
            "resources/unsubscribe requires a JSON object `params`",
        );
        return write_response(writer, &resp);
    };
    let Some(uri) = params_obj.get("uri").and_then(Value::as_str) else {
        let resp = JsonRpcResponse::err(
            Some(id),
            INVALID_PARAMS,
            "resources/unsubscribe requires string `params.uri`",
        );
        return write_response(writer, &resp);
    };
    subscriptions.unsubscribe(uri);
    write_response(writer, &JsonRpcResponse::ok(id, json!({})))
}
