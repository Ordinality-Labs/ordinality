//! MCP JSON-RPC 2.0 stdio server with concurrent tool execution, preemptive cancellation,
//! MCP 2025-06-18 roots discovery, resource subscriptions, and live progress notifications.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{json, Value};

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::progress::{
    execute_with_optional_workspace, extract_progress_token, handle_client_response,
    handle_resource_subscribe, handle_resource_unsubscribe, run_tool_with_progress,
    send_roots_list_request, write_notification, write_response, PendingServerRequest,
};
use crate::prompts::{self, PromptError};
use crate::protocol::{
    negotiate_protocol_version, supports_structured_content, IncomingMessage, JsonRpcNotification,
    JsonRpcResponse, RequestId, ResourceContents, ResourceReadResult, ToolAnnotations,
    ToolCallResult, DEFAULT_PROTOCOL_VERSION, DOMAIN_ERROR, INTERNAL_ERROR, INVALID_PARAMS,
    INVALID_REQUEST, JSONRPC_VERSION, METHOD_NOT_FOUND, PARSE_ERROR, RESOURCE_NOT_FOUND,
};
use crate::resources;
use crate::roots::RootsManager;
use crate::subscriptions::{self, SubscriptionRegistry, DEFAULT_POLL_INTERVAL};
use crate::tools::{build_tool_invocation, catalog, find_tool, ToolArgsError};
use crate::toolsets::ToolsetMask;

/// Read-only MCP resource URI backed by `ord context --json`.
pub const CONTEXT_RESOURCE_URI: &str = resources::URI_CONTEXT;

/// Default interval between heartbeat `notifications/progress` frames during long commands.
pub const DEFAULT_PROGRESS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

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
    explicit_repo: Option<PathBuf>,
    poll_interval: Duration,
    progress_heartbeat_interval: Duration,
}

impl McpServer {
    /// Creates a new MCP server using the provided `ord` subprocess client and capability policy.
    pub fn new(client: OrdClient, policy: CapabilityPolicy) -> Self {
        Self {
            client,
            policy,
            explicit_repo: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            progress_heartbeat_interval: DEFAULT_PROGRESS_HEARTBEAT_INTERVAL,
        }
    }

    /// Configures an explicit `--repo` override that takes highest precedence over MCP roots.
    pub fn with_explicit_repo(mut self, explicit_repo: Option<PathBuf>) -> Self {
        self.explicit_repo = explicit_repo;
        self
    }

    /// Configures the background resource subscription polling interval (clamped to safe bounds).
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Configures the heartbeat interval for `notifications/progress` frames.
    pub fn with_progress_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.progress_heartbeat_interval = interval.max(Duration::from_millis(25));
        self
    }

    /// Runs the line-delimited JSON-RPC 2.0 server loop until `reader` reaches EOF.
    ///
    /// Writes protocol frames exclusively to `writer`. On EOF, all in-flight child
    /// `ord` processes and background threads are immediately terminated and joined.
    pub fn run<R, W>(&self, mut reader: R, writer: W) -> io::Result<()>
    where
        R: BufRead,
        W: Write + Send + 'static,
    {
        let writer = Arc::new(Mutex::new(writer));
        let active: Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let roots = Arc::new(RootsManager::new());
        let subscriptions = Arc::new(SubscriptionRegistry::new());
        let poll_handle = ProcessHandle::new();
        let next_server_req_id = AtomicI64::new(1);
        let mut pending_server_requests: HashMap<RequestId, PendingServerRequest> = HashMap::new();
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut negotiated_version: &'static str = DEFAULT_PROTOCOL_VERSION;

        let poller = subscriptions::spawn_poller(
            Arc::clone(&subscriptions),
            Arc::clone(&roots),
            self.client.clone(),
            self.explicit_repo.clone(),
            Arc::clone(&poll_handle),
            Arc::clone(&writer),
            self.poll_interval,
        );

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
                    if msg.result.is_some() || msg.error.is_some() {
                        handle_client_response(
                            id,
                            msg.result,
                            msg.error,
                            &mut pending_server_requests,
                            &roots,
                        );
                    } else {
                        let resp = JsonRpcResponse::err(
                            Some(id),
                            INVALID_REQUEST,
                            "missing `method` field",
                        );
                        write_response(&writer, &resp)?;
                    }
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

                        let client_supports_roots = msg
                            .params
                            .as_ref()
                            .and_then(|p| p.get("capabilities"))
                            .and_then(|c| c.get("roots"))
                            .is_some_and(|v| !v.is_null());
                        roots.set_client_supports_roots(client_supports_roots);

                        let result = json!({
                            "protocolVersion": version,
                            "capabilities": {
                                "tools": {
                                    "listChanged": false
                                },
                                "resources": {
                                    "subscribe": true,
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
                    if roots.client_supports_roots() {
                        send_roots_list_request(
                            &next_server_req_id,
                            &mut pending_server_requests,
                            &roots,
                            &writer,
                        )?;
                    }
                }
                "notifications/roots/list_changed" => {
                    send_roots_list_request(
                        &next_server_req_id,
                        &mut pending_server_requests,
                        &roots,
                        &writer,
                    )?;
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
                        &roots,
                        &subscriptions,
                        &writer,
                    )? {
                        workers.push(worker);
                    }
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
                    if let Some(worker) = self.dispatch_resource_read(
                        id,
                        msg.params.as_ref(),
                        &active,
                        &roots,
                        &subscriptions,
                        &writer,
                    )? {
                        workers.push(worker);
                    }
                    workers.retain(|w| !w.is_finished());
                }
                "resources/subscribe" => {
                    if let Some(id) = msg.id {
                        handle_resource_subscribe(
                            id,
                            msg.params.as_ref(),
                            &subscriptions,
                            &writer,
                        )?;
                    }
                }
                "resources/unsubscribe" => {
                    if let Some(id) = msg.id {
                        handle_resource_unsubscribe(
                            id,
                            msg.params.as_ref(),
                            &subscriptions,
                            &writer,
                        )?;
                    }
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

        // Stdin closed: wake waiters, terminate and reap all child processes, and join threads.
        roots.shutdown();
        subscriptions.shutdown();
        poll_handle.terminate_and_reap();

        let handles: Vec<Arc<ProcessHandle>> = {
            let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in handles {
            handle.terminate_and_reap();
        }
        let _ = poller.join();
        for worker in workers {
            let _ = worker.join();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_tool_call<W>(
        &self,
        id: RequestId,
        params: Option<&Value>,
        include_structured: bool,
        active: &Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>>,
        roots: &Arc<RootsManager>,
        subscriptions: &Arc<SubscriptionRegistry>,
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

        let tool_def = find_tool(tool_name);
        if let Some(def) = &tool_def
            && let Some(reason) = self.policy.block_reason(tool_name, &def.annotations)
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

        let progress_token = extract_progress_token(params_obj);
        let is_mutating = tool_def.is_some_and(|def| !def.annotations.read_only_hint);
        let tool_name_owned = tool_name.to_owned();

        let handle = ProcessHandle::new();
        {
            let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(id.clone(), Arc::clone(&handle));
        }

        let client = self.client.clone();
        let explicit_repo = self.explicit_repo.clone();
        let heartbeat_interval = self.progress_heartbeat_interval;
        let active_ref = Arc::clone(active);
        let roots_ref = Arc::clone(roots);
        let subs_ref = Arc::clone(subscriptions);
        let writer_ref = Arc::clone(writer);

        let worker = thread::spawn(move || {
            let outcome = run_tool_with_progress(
                &client,
                explicit_repo.as_deref(),
                &roots_ref,
                &tool_name_owned,
                invocation.root.as_deref(),
                invocation.workspace.as_deref(),
                &invocation.args,
                &handle,
                progress_token,
                heartbeat_interval,
                &writer_ref,
            );

            // Remove from active map before writing response.
            {
                let mut guard = active_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&id);
            }

            if handle.is_cancelled() || matches!(outcome, Err(ClientError::Cancelled { .. })) {
                return;
            }

            let succeeded = outcome.is_ok();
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
                return;
            }

            if is_mutating && succeeded {
                for uri in subs_ref.invalidate_all_and_list() {
                    let notif = JsonRpcNotification::new(
                        "notifications/resources/updated",
                        Some(json!({ "uri": uri })),
                    );
                    if let Err(err) = write_notification(&writer_ref, &notif) {
                        eprintln!("ord-mcp: failed to write resource update notification: {err}");
                        break;
                    }
                }
            }
        });

        Ok(Some(worker))
    }

    fn dispatch_resource_read<W>(
        &self,
        id: RequestId,
        params: Option<&Value>,
        active: &Arc<Mutex<HashMap<RequestId, Arc<ProcessHandle>>>>,
        roots: &Arc<RootsManager>,
        subscriptions: &Arc<SubscriptionRegistry>,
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

        let per_call_root = match params_obj.get("root") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(_) => {
                let resp = JsonRpcResponse::err(
                    Some(id),
                    INVALID_PARAMS,
                    "resources/read `params.root` must be a non-empty string",
                );
                write_response(writer, &resp)?;
                return Ok(None);
            }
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
        let explicit_repo = self.explicit_repo.clone();
        let active_ref = Arc::clone(active);
        let roots_ref = Arc::clone(roots);
        let subs_ref = Arc::clone(subscriptions);
        let writer_ref = Arc::clone(writer);
        let uri_owned = uri.to_owned();

        let worker = thread::spawn(move || {
            let target_repo = roots_ref.resolve_target_repo(
                explicit_repo.as_deref(),
                per_call_root.as_deref(),
                client.repo_dir(),
                "resources/read",
            );
            let outcome = match target_repo {
                Ok(repo_dir) => {
                    let scoped = client.clone().with_repo_dir(repo_dir);
                    execute_with_optional_workspace(
                        &scoped,
                        resolved.workspace.as_deref(),
                        &resolved.ord_args,
                        &handle,
                        None,
                    )
                }
                Err(err) => Err(err),
            };

            {
                let mut guard = active_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&id);
            }

            if handle.is_cancelled() || matches!(outcome, Err(ClientError::Cancelled { .. })) {
                return;
            }

            let resp = match outcome {
                Ok(success) => {
                    subs_ref.seed_hash_if_missing(&uri_owned, &success);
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
                    if let Some(details) = err.details() {
                        data.insert("details".to_owned(), details.clone());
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
            "invalid_workspace" | "invalid_root" | "ambiguous_root" | "invalid_path"
            | "invalid_revset" | "invalid_usage" => INVALID_PARAMS,
            _ => DOMAIN_ERROR,
        },
        ClientError::Root(_) => INVALID_PARAMS,
        ClientError::BudgetExceeded { .. } => DOMAIN_ERROR,
        ClientError::Spawn { .. }
        | ClientError::Protocol { .. }
        | ClientError::Cancelled { .. } => INTERNAL_ERROR,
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
