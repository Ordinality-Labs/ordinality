//! MCP JSON-RPC 2.0 stdio server with concurrent tool execution and preemptive cancellation.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use serde_json::{json, Value};

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::protocol::{
    negotiate_protocol_version, IncomingMessage, JsonRpcResponse, RequestId, ResourceContents,
    ResourceDefinition, ResourceReadResult, ToolCallResult, INTERNAL_ERROR, INVALID_PARAMS,
    INVALID_REQUEST, JSONRPC_VERSION, METHOD_NOT_FOUND, PARSE_ERROR, RESOURCE_NOT_FOUND,
};
use crate::tools::{build_ord_args, catalog, ToolArgsError};

/// Read-only MCP resource URI backed by `ord context --json`.
pub const CONTEXT_RESOURCE_URI: &str = "ord://context";

/// Returns the catalog of read-only MCP resources exposed by `ord-mcp`.
pub fn resource_catalog() -> Vec<ResourceDefinition> {
    vec![ResourceDefinition {
        uri: CONTEXT_RESOURCE_URI.to_owned(),
        name: "Repository Context".to_owned(),
        description: "Read-only, budget-capped repository orientation packet (`ord context --json`) containing working-copy status, diffstat counts, branch stack, recent revisions, agent guardrails, and sibling workspaces.".to_owned(),
        mime_type: "application/json".to_owned(),
    }]
}

/// Stateful MCP JSON-RPC 2.0 server backed by an [`OrdClient`].
pub struct McpServer {
    client: OrdClient,
}

impl McpServer {
    /// Creates a new MCP server using the provided `ord` subprocess client.
    pub fn new(client: OrdClient) -> Self {
        Self { client }
    }

    /// Runs the line-delimited JSON-RPC 2.0 server loop until `reader` reaches EOF.
    ///
    /// Writes protocol frames exclusively to `writer`. On EOF, all in-flight child
    /// `ord` processes are immediately terminated and reaped before returning.
    pub fn run<R, W>(&self, mut reader: R, writer: W) -> io::Result<()>
    where
        R: BufRead,
        W: Write + Send + 'static,
    {
        let writer = Arc::new(Mutex::new(writer));
        let active: Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut workers: Vec<JoinHandle<()>> = Vec::new();

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let msg: IncomingMessage = match serde_json::from_str(trimmed) {
                Ok(msg) => msg,
                Err(err) => {
                    let resp = JsonRpcResponse::err(
                        None,
                        PARSE_ERROR,
                        format!("invalid JSON-RPC frame: {err}"),
                    );
                    write_response(&writer, &resp)?;
                    continue;
                }
            };

            if msg.jsonrpc != JSONRPC_VERSION {
                if let Some(id) = msg.id {
                    let resp = JsonRpcResponse::err(
                        Some(id),
                        INVALID_REQUEST,
                        format!("unsupported jsonrpc version `{}`", msg.jsonrpc),
                    );
                    write_response(&writer, &resp)?;
                }
                continue;
            }

            let Some(method) = msg.method.as_deref() else {
                if let Some(id) = msg.id {
                    let resp =
                        JsonRpcResponse::err(Some(id), INVALID_REQUEST, "missing `method` field");
                    write_response(&writer, &resp)?;
                }
                continue;
            };

            match method {
                "initialize" => {
                    if let Some(id) = msg.id {
                        let requested = msg
                            .params
                            .as_ref()
                            .and_then(|p| p.get("protocolVersion"))
                            .and_then(Value::as_str);
                        let version = negotiate_protocol_version(requested);
                        let result = json!({
                            "protocolVersion": version,
                            "capabilities": {
                                "tools": {
                                    "listChanged": false
                                },
                                "resources": {
                                    "subscribe": false,
                                    "listChanged": false
                                }
                            },
                            "serverInfo": {
                                "name": "ord-mcp",
                                "version": env!("CARGO_PKG_VERSION")
                            }
                        });
                        write_response(&writer, &JsonRpcResponse::ok(id, result))?;
                    }
                }
                "notifications/initialized" => {
                    // Client initialization acknowledgement; no response per MCP spec.
                }
                "notifications/cancelled" => {
                    handle_cancellation(&active, msg.params.as_ref());
                }
                "ping" => {
                    if let Some(id) = msg.id {
                        write_response(&writer, &JsonRpcResponse::ok(id, json!({})))?;
                    }
                }
                "tools/list" => {
                    if let Some(id) = msg.id {
                        let result = json!({ "tools": catalog() });
                        write_response(&writer, &JsonRpcResponse::ok(id, result))?;
                    }
                }
                "tools/call" => {
                    let Some(id) = msg.id else {
                        continue;
                    };
                    if let Some(worker) =
                        self.dispatch_tool_call(id, msg.params.as_ref(), &active, &writer)?
                    {
                        workers.push(worker);
                    }
                    // Reap completed worker thread handles opportunistically.
                    workers.retain(|w| !w.is_finished());
                }
                "resources/list" => {
                    if let Some(id) = msg.id {
                        let result = json!({ "resources": resource_catalog() });
                        write_response(&writer, &JsonRpcResponse::ok(id, result))?;
                    }
                }
                "resources/read" => {
                    let Some(id) = msg.id else {
                        continue;
                    };
                    if let Some(worker) =
                        self.dispatch_resource_read(id, msg.params.as_ref(), &active, &writer)?
                    {
                        workers.push(worker);
                    }
                    workers.retain(|w| !w.is_finished());
                }
                other => {
                    if let Some(id) = msg.id {
                        let resp = JsonRpcResponse::err(
                            Some(id),
                            METHOD_NOT_FOUND,
                            format!("method `{other}` not found"),
                        );
                        write_response(&writer, &resp)?;
                    }
                }
            }
        }

        // Stdin closed: terminate and reap all in-flight child processes cleanly.
        let handles: Vec<Arc<ProcessHandle>> = {
            let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in handles {
            handle.terminate_and_reap();
        }
        for worker in workers {
            let _ = worker.join();
        }
        Ok(())
    }

    fn dispatch_tool_call<W>(
        &self,
        id: RequestId,
        params: Option<&Value>,
        active: &Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>>,
        writer: &Arc<Mutex<W>>,
    ) -> io::Result<Option<JoinHandle<()>>>
    where
        W: Write + Send + 'static,
    {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            let resp = JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                "tools/call requires a JSON object `params`",
            );
            write_response(writer, &resp)?;
            return Ok(None);
        };

        let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
            let resp = JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                "tools/call requires string `params.name`",
            );
            write_response(writer, &resp)?;
            return Ok(None);
        };

        let ord_args = match build_ord_args(tool_name, params_obj.get("arguments")) {
            Ok(args) => args,
            Err(ToolArgsError::UnknownTool(name)) => {
                let resp = JsonRpcResponse::err(
                    Some(id),
                    INVALID_PARAMS,
                    format!("unknown tool `{name}`"),
                );
                write_response(writer, &resp)?;
                return Ok(None);
            }
            Err(ToolArgsError::InvalidParams(detail)) => {
                let resp = JsonRpcResponse::err(Some(id), INVALID_PARAMS, detail);
                write_response(writer, &resp)?;
                return Ok(None);
            }
        };

        let handle = ProcessHandle::new();
        {
            let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(id.clone(), Arc::clone(&handle));
        }

        let client = self.client.clone();
        let active_ref = Arc::clone(active);
        let writer_ref = Arc::clone(writer);

        let worker = thread::spawn(move || {
            let outcome = client.call_json_cancellable(&ord_args, &handle);

            // Remove from active map before writing response.
            {
                let mut guard = active_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&id);
            }

            if handle.is_cancelled() || matches!(outcome, Err(ClientError::Cancelled { .. })) {
                return;
            }

            let tool_result = match outcome {
                Ok(success) => ToolCallResult::from_success(&success),
                Err(err) => ToolCallResult::from_client_error(&err),
            };

            let resp = match serde_json::to_value(&tool_result) {
                Ok(val) => JsonRpcResponse::ok(id, val),
                Err(err) => JsonRpcResponse::err(
                    Some(id),
                    INTERNAL_ERROR,
                    format!("failed to serialize tool result: {err}"),
                ),
            };
            if let Err(err) = write_response(&writer_ref, &resp) {
                eprintln!("ord-mcp: failed to write response: {err}");
            }
        });

        Ok(Some(worker))
    }

    fn dispatch_resource_read<W>(
        &self,
        id: RequestId,
        params: Option<&Value>,
        active: &Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>>,
        writer: &Arc<Mutex<W>>,
    ) -> io::Result<Option<JoinHandle<()>>>
    where
        W: Write + Send + 'static,
    {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            let resp = JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                "resources/read requires a JSON object `params`",
            );
            write_response(writer, &resp)?;
            return Ok(None);
        };

        let Some(uri) = params_obj.get("uri").and_then(Value::as_str) else {
            let resp = JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                "resources/read requires string `params.uri`",
            );
            write_response(writer, &resp)?;
            return Ok(None);
        };

        if uri != CONTEXT_RESOURCE_URI {
            let resp = JsonRpcResponse::err_with_data(
                Some(id),
                RESOURCE_NOT_FOUND,
                format!("unknown resource `{uri}`"),
                Some(json!({ "uri": uri })),
            );
            write_response(writer, &resp)?;
            return Ok(None);
        }

        let handle = ProcessHandle::new();
        {
            let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(id.clone(), Arc::clone(&handle));
        }

        let client = self.client.clone();
        let active_ref = Arc::clone(active);
        let writer_ref = Arc::clone(writer);
        let uri_owned = uri.to_owned();

        let worker = thread::spawn(move || {
            let ord_args = vec!["context".to_owned()];
            let outcome = client.call_json_cancellable(&ord_args, &handle);

            {
                let mut guard = active_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&id);
            }

            if handle.is_cancelled() || matches!(outcome, Err(ClientError::Cancelled { .. })) {
                return;
            }

            let resp = match outcome {
                Ok(success) => {
                    let text = serde_json::to_string(&success).unwrap_or_else(|_| "{}".to_owned());
                    let read_result = ResourceReadResult {
                        contents: vec![ResourceContents {
                            uri: uri_owned,
                            mime_type: "application/json".to_owned(),
                            text,
                        }],
                    };
                    match serde_json::to_value(&read_result) {
                        Ok(val) => JsonRpcResponse::ok(id, val),
                        Err(err) => JsonRpcResponse::err(
                            Some(id),
                            INTERNAL_ERROR,
                            format!("failed to serialize resource result: {err}"),
                        ),
                    }
                }
                Err(err) => {
                    let mut data = serde_json::Map::new();
                    data.insert("kind".to_owned(), Value::String(err.kind().to_owned()));
                    data.insert(
                        "command".to_owned(),
                        Value::String(err.command().to_owned()),
                    );
                    if let Some(hint) = err.hint() {
                        data.insert("hint".to_owned(), Value::String(hint.to_owned()));
                    }
                    JsonRpcResponse::err_with_data(
                        Some(id),
                        INTERNAL_ERROR,
                        err.message(),
                        Some(Value::Object(data)),
                    )
                }
            };
            if let Err(err) = write_response(&writer_ref, &resp) {
                eprintln!("ord-mcp: failed to write response: {err}");
            }
        });

        Ok(Some(worker))
    }
}

fn handle_cancellation(
    active: &Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>>,
    params: Option<&Value>,
) {
    let Some(req_id_val) = params.and_then(|p| p.get("requestId")) else {
        return;
    };
    let Ok(req_id) = serde_json::from_value::<RequestId>(req_id_val.clone()) else {
        return;
    };
    let handle = {
        let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&req_id)
    };
    if let Some(h) = handle {
        h.terminate_and_reap();
    }
}

fn write_response<W: Write>(writer: &Arc<Mutex<W>>, resp: &JsonRpcResponse) -> io::Result<()> {
    let encoded = serde_json::to_string(resp).map_err(io::Error::other)?;
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    guard.write_all(encoded.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}
