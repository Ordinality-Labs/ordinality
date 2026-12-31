//! MCP JSON-RPC 2.0 stdio server with concurrent tool execution and preemptive cancellation.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use serde_json::{json, Value};

use crate::client::{ClientError, OrdClient, OrdSuccess, ProcessHandle};
use crate::prompts::{self, PromptError};
use crate::protocol::{
    negotiate_protocol_version, supports_structured_content, IncomingMessage, JsonRpcResponse,
    RequestId, ResourceContents, ResourceDefinition, ResourceReadResult, ResourceTemplate,
    ToolAnnotations, ToolCallResult, DEFAULT_PROTOCOL_VERSION, DOMAIN_ERROR, INTERNAL_ERROR,
    INVALID_PARAMS, INVALID_REQUEST, JSONRPC_VERSION, METHOD_NOT_FOUND, PARSE_ERROR,
    RESOURCE_NOT_FOUND,
};
use crate::resources;
use crate::tools::{build_tool_invocation, catalog, find_tool, ToolArgsError};
use crate::toolsets::ToolsetMask;
use crate::workspace;

/// Read-only MCP resource URI backed by `ord context --json`.
pub const CONTEXT_RESOURCE_URI: &str = resources::URI_CONTEXT;

/// Returns the catalog of read-only MCP resources exposed by `ord-mcp`.
pub fn resource_catalog() -> Vec<ResourceDefinition> {
    resources::catalog()
}

/// Returns the catalog of workspace-scoped MCP resource templates exposed by `ord-mcp`.
pub fn resource_template_catalog() -> Vec<ResourceTemplate> {
    resources::template_catalog()
}

/// Server-level tool capability filter enforced across `tools/list` and `tools/call`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapabilityPolicy {
    /// When `true`, only tools with `read_only_hint == true` are exposed and allowed.
    pub read_only: bool,
    /// When `true`, only tools with `open_world_hint == false` are exposed and allowed.
    pub local_only: bool,
    /// Active composable toolset profiles (defaults to [`ToolsetMask::FULL`]).
    pub toolsets: ToolsetMask,
}

impl CapabilityPolicy {
    pub(crate) fn allows(self, tool_name: &str, annotations: &ToolAnnotations) -> bool {
        self.toolsets.allows_tool(tool_name)
            && (!self.read_only || annotations.read_only_hint)
            && (!self.local_only || !annotations.open_world_hint)
    }

    pub(crate) fn block_reason(
        self,
        tool_name: &str,
        annotations: &ToolAnnotations,
    ) -> Option<String> {
        let blocked_toolset = !self.toolsets.allows_tool(tool_name);
        let blocked_mutation = self.read_only && !annotations.read_only_hint;
        let blocked_open_world = self.local_only && annotations.open_world_hint;
        if !blocked_toolset && !blocked_mutation && !blocked_open_world {
            return None;
        }
        let mut flags = Vec::new();
        if blocked_toolset {
            flags.push(format!("--toolset {}", self.toolsets.describe()));
        }
        if blocked_mutation {
            flags.push("--read-only".to_owned());
        }
        if blocked_open_world {
            flags.push("--local-only".to_owned());
        }
        Some(format!(
            "tool `{tool_name}` is blocked by active server mode (`{}`)",
            flags.join(" ")
        ))
    }
}

/// Stateful MCP JSON-RPC 2.0 server backed by an [`OrdClient`].
pub struct McpServer {
    client: OrdClient,
    policy: CapabilityPolicy,
}

impl McpServer {
    /// Creates a new MCP server using the provided `ord` subprocess client and capability policy.
    pub fn new(client: OrdClient, policy: CapabilityPolicy) -> Self {
        Self { client, policy }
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
        let mut negotiated_version: &'static str = DEFAULT_PROTOCOL_VERSION;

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
                        negotiated_version = version;
                        let result = json!({
                            "protocolVersion": version,
                            "capabilities": {
                                "tools": {
                                    "listChanged": false
                                },
                                "resources": {
                                    "subscribe": false,
                                    "listChanged": false
                                },
                                "prompts": {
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
                        let tools: Vec<_> = catalog()
                            .into_iter()
                            .filter(|tool| self.policy.allows(&tool.name, &tool.annotations))
                            .collect();
                        let result = json!({ "tools": tools });
                        write_response(&writer, &JsonRpcResponse::ok(id, result))?;
                    }
                }
                "tools/call" => {
                    let Some(id) = msg.id else {
                        continue;
                    };
                    let include_structured = supports_structured_content(negotiated_version);
                    if let Some(worker) = self.dispatch_tool_call(
                        id,
                        msg.params.as_ref(),
                        include_structured,
                        &active,
                        &writer,
                    )? {
                        workers.push(worker);
                    }
                    // Reap completed worker thread handles opportunistically.
                    workers.retain(|w| !w.is_finished());
                }
                "resources/list" => {
                    if let Some(id) = msg.id {
                        let result = json!({ "resources": resources::catalog() });
                        write_response(&writer, &JsonRpcResponse::ok(id, result))?;
                    }
                }
                "resources/templates/list" => {
                    if let Some(id) = msg.id {
                        let result = json!({ "resourceTemplates": resources::template_catalog() });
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
                "prompts/list" => {
                    if let Some(id) = msg.id {
                        let result = json!({ "prompts": prompts::catalog(self.policy) });
                        write_response(&writer, &JsonRpcResponse::ok(id, result))?;
                    }
                }
                "prompts/get" => {
                    if let Some(id) = msg.id {
                        self.handle_prompt_get(id, msg.params.as_ref(), &writer)?;
                    }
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
        include_structured: bool,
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

        if let Some(tool_def) = find_tool(tool_name)
            && let Some(reason) = self.policy.block_reason(tool_name, &tool_def.annotations)
        {
            let resp = JsonRpcResponse::err(Some(id), INVALID_PARAMS, reason);
            write_response(writer, &resp)?;
            return Ok(None);
        }

        let invocation = match build_tool_invocation(tool_name, params_obj.get("arguments")) {
            Ok(inv) => inv,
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
            let outcome = execute_with_optional_workspace(
                &client,
                invocation.workspace.as_deref(),
                &invocation.args,
                &handle,
            );

            // Remove from active map before writing response.
            {
                let mut guard = active_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&id);
            }

            if handle.is_cancelled() || matches!(outcome, Err(ClientError::Cancelled { .. })) {
                return;
            }

            let tool_result = match outcome {
                Ok(success) => {
                    ToolCallResult::from_success_with_structured(&success, include_structured)
                }
                Err(err) => {
                    ToolCallResult::from_client_error_with_structured(&err, include_structured)
                }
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

        let Some(resolved) = resources::resolve_uri(uri) else {
            let resp = JsonRpcResponse::err_with_data(
                Some(id),
                RESOURCE_NOT_FOUND,
                format!("unknown resource `{uri}`"),
                Some(json!({ "uri": uri })),
            );
            write_response(writer, &resp)?;
            return Ok(None);
        };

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
            let outcome = execute_with_optional_workspace(
                &client,
                resolved.workspace.as_deref(),
                &resolved.ord_args,
                &handle,
            );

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
                            mime_type: resources::JSON_MIME_TYPE.to_owned(),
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
                    let code = classify_resource_read_error(&err);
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
                        code,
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

    fn handle_prompt_get<W>(
        &self,
        id: RequestId,
        params: Option<&Value>,
        writer: &Arc<Mutex<W>>,
    ) -> io::Result<()>
    where
        W: Write,
    {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            let resp = JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                "prompts/get requires a JSON object `params`",
            );
            return write_response(writer, &resp);
        };

        let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
            let resp = JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                "prompts/get requires string `params.name`",
            );
            return write_response(writer, &resp);
        };

        let resp = match prompts::get_prompt(name, params_obj.get("arguments"), self.policy) {
            Ok(result) => match serde_json::to_value(&result) {
                Ok(val) => JsonRpcResponse::ok(id, val),
                Err(err) => JsonRpcResponse::err(
                    Some(id),
                    INTERNAL_ERROR,
                    format!("failed to serialize prompt result: {err}"),
                ),
            },
            Err(PromptError::UnknownPrompt(unknown)) => JsonRpcResponse::err(
                Some(id),
                INVALID_PARAMS,
                format!("unknown prompt `{unknown}`"),
            ),
            Err(PromptError::InvalidParams(detail)) => {
                JsonRpcResponse::err(Some(id), INVALID_PARAMS, detail)
            }
        };
        write_response(writer, &resp)
    }
}

/// Maps a [`ClientError`] raised during `resources/read` to a specific JSON-RPC error code.
pub(crate) fn classify_resource_read_error(err: &ClientError) -> i64 {
    match err {
        ClientError::Envelope { error, .. } => match error.kind.as_str() {
            "workspace_not_found"
            | "workspace_unavailable"
            | "no_repository"
            | "path_not_found"
            | "unknown_revision" => RESOURCE_NOT_FOUND,
            "invalid_workspace" | "invalid_path" | "invalid_revset" | "invalid_usage" => {
                INVALID_PARAMS
            }
            _ => DOMAIN_ERROR,
        },
        ClientError::BudgetExceeded { .. } => DOMAIN_ERROR,
        ClientError::Spawn { .. }
        | ClientError::Protocol { .. }
        | ClientError::Cancelled { .. } => INTERNAL_ERROR,
    }
}

fn execute_with_optional_workspace(
    client: &OrdClient,
    workspace_name: Option<&str>,
    ord_args: &[String],
    handle: &Arc<ProcessHandle>,
) -> Result<OrdSuccess, ClientError> {
    if let Some(ws_name) = workspace_name {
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
        let scoped_client = client.clone().with_repo_dir(resolved_dir);
        scoped_client.call_json_cancellable(ord_args, handle)
    } else {
        client.call_json_cancellable(ord_args, handle)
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
