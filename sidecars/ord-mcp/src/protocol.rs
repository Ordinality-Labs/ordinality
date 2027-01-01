//! MCP JSON-RPC 2.0 protocol types for stdio transport.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::client::{ClientError, OrdSuccess, ENVELOPE_SCHEMA};

/// Default MCP protocol version advertised by `ord-mcp`.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
/// MCP 2025-06-18 protocol version supporting `structuredContent` on `tools/call`.
pub const PROTOCOL_VERSION_2025_06_18: &str = "2025-06-18";
/// Supported MCP protocol versions for negotiation.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", PROTOCOL_VERSION_2025_06_18];

/// Returns `true` when the negotiated MCP protocol version supports `structuredContent`.
pub fn supports_structured_content(version: &str) -> bool {
    version == PROTOCOL_VERSION_2025_06_18
}

/// JSON-RPC 2.0 version constant.
pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 standard error codes.
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
/// MCP domain/application server error code (e.g. budget exceeded or non-lookup domain error).
pub const DOMAIN_ERROR: i64 = -32001;
/// MCP resource-not-found error code.
pub const RESOURCE_NOT_FOUND: i64 = -32002;

/// JSON-RPC 2.0 request identifier (string or integer).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    Number(i64),
    String(String),
}

/// Incoming JSON-RPC 2.0 request, notification, or client response to a server-initiated request.
#[derive(Debug, Clone, Deserialize)]
pub struct IncomingMessage {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<RequestId>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<JsonRpcError>,
}

/// Outgoing server-initiated JSON-RPC 2.0 request.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: &'static str,
    pub id: RequestId,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Builds a server-initiated JSON-RPC 2.0 request.
    pub fn new(id: RequestId, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            method: method.into(),
            params,
        }
    }
}

/// Outgoing JSON-RPC 2.0 notification (no `id`).
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: &'static str,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcNotification {
    /// Builds a JSON-RPC 2.0 notification.
    pub fn new(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            method: method.into(),
            params,
        }
    }
}

/// MCP progress token (`_meta.progressToken`) — string or integer per MCP 2025-06-18.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProgressToken {
    Number(i64),
    String(String),
}

/// Single root descriptor returned by a client in response to `roots/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootEntry {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Option<RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a successful JSON-RPC 2.0 response.
    pub fn ok(id: RequestId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id: Some(id),
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error JSON-RPC 2.0 response.
    pub fn err(id: Option<RequestId>, code: i64, message: impl Into<String>) -> Self {
        Self::err_with_data(id, code, message, None)
    }

    /// Builds an error JSON-RPC 2.0 response with optional structured `data`.
    pub fn err_with_data(
        id: Option<RequestId>,
        code: i64,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// MCP tool safety annotations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub title: String,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

/// MCP tool definition returned by `tools/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

/// Text content item in an MCP `tools/call` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextContent {
    #[serde(rename = "type")]
    pub content_type: &'static str,
    pub text: String,
}

/// MCP `tools/call` result payload.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    pub content: Vec<TextContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl ToolCallResult {
    /// Wraps a successful `ordinality.cli.v1` envelope as MCP tool output, optionally
    /// populating `structuredContent` for MCP `2025-06-18` clients.
    pub fn from_success_with_structured(success: &OrdSuccess, include_structured: bool) -> Self {
        let structured_content = if include_structured {
            serde_json::to_value(success).ok()
        } else {
            None
        };
        let text = serde_json::to_string(success).unwrap_or_else(|_| "{}".to_owned());
        Self {
            content: vec![TextContent {
                content_type: "text",
                text,
            }],
            structured_content,
            is_error: Some(false),
        }
    }

    /// Wraps a [`ClientError`] as a structured MCP tool error (`isError: true`),
    /// optionally populating `structuredContent` for MCP `2025-06-18` clients.
    pub fn from_client_error_with_structured(err: &ClientError, include_structured: bool) -> Self {
        let mut error_obj = serde_json::Map::new();
        error_obj.insert("kind".to_owned(), Value::String(err.kind().to_owned()));
        error_obj.insert("message".to_owned(), Value::String(err.message()));
        if let Some(hint) = err.hint() {
            error_obj.insert("hint".to_owned(), Value::String(hint.to_owned()));
        }
        if let Some(details) = err.details() {
            error_obj.insert("details".to_owned(), details.clone());
        }
        let payload = json!({
            "schema": ENVELOPE_SCHEMA,
            "command": err.command(),
            "ok": false,
            "error": Value::Object(error_obj),
        });
        let text = serde_json::to_string(&payload).unwrap_or_else(|_| err.to_string());
        Self {
            content: vec![TextContent {
                content_type: "text",
                text,
            }],
            structured_content: include_structured.then_some(payload),
            is_error: Some(true),
        }
    }
}

/// MCP resource definition returned by `resources/list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDefinition {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// MCP resource template definition returned by `resources/templates/list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceTemplate {
    pub uri_template: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// One text content item in an MCP `resources/read` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContents {
    pub uri: String,
    pub mime_type: String,
    pub text: String,
}

/// MCP `resources/read` result payload.
#[derive(Debug, Clone, Serialize)]
pub struct ResourceReadResult {
    pub contents: Vec<ResourceContents>,
}

/// Negotiates the MCP protocol version with the client.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in SUPPORTED_PROTOCOL_VERSIONS {
            if req == supported {
                return supported;
            }
        }
    }
    DEFAULT_PROTOCOL_VERSION
}

/// Argument descriptor for an MCP prompt returned by `prompts/list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromptArgument {
    pub name: String,
    pub description: String,
    pub required: bool,
}

/// MCP prompt descriptor returned by `prompts/list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromptDefinition {
    pub name: String,
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub arguments: Vec<PromptArgument>,
}

/// Single prompt message returned by `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptMessage {
    pub role: &'static str,
    pub content: TextContent,
}

/// MCP `prompts/get` result payload.
#[derive(Debug, Clone, Serialize)]
pub struct GetPromptResult {
    pub description: String,
    pub messages: Vec<PromptMessage>,
}
