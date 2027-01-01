//! Manual `serde` implementations for MCP JSON-RPC 2.0 and tool protocol types.

use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::protocol::{
    IncomingMessage, JsonRpcError, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse,
    ProgressToken, RequestId, RootEntry, TextContent, ToolAnnotations, ToolCallResult,
    ToolDefinition,
};

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Number(n) => serializer.serialize_i64(*n),
            Self::String(s) => serializer.serialize_str(s),
        }
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RequestIdVisitor;

        impl Visitor<'_> for RequestIdVisitor {
            type Value = RequestId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer or string JSON-RPC request id")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(RequestId::Number(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(RequestId::Number)
                    .map_err(|_| E::custom(format!("request id out of i64 range: {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RequestId::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(RequestId::String(v))
            }
        }

        deserializer.deserialize_any(RequestIdVisitor)
    }
}

impl<'de> Deserialize<'de> for IncomingMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IncomingMessageVisitor;

        impl<'de> Visitor<'de> for IncomingMessageVisitor {
            type Value = IncomingMessage;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct IncomingMessage")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut jsonrpc: Option<String> = None;
                let mut id: Option<Option<RequestId>> = None;
                let mut method: Option<Option<String>> = None;
                let mut params: Option<Option<Value>> = None;
                let mut result: Option<Option<Value>> = None;
                let mut error: Option<Option<JsonRpcError>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "jsonrpc" => {
                            if jsonrpc.is_some() {
                                return Err(de::Error::duplicate_field("jsonrpc"));
                            }
                            jsonrpc = Some(map.next_value()?);
                        }
                        "id" => {
                            if id.is_some() {
                                return Err(de::Error::duplicate_field("id"));
                            }
                            id = Some(map.next_value()?);
                        }
                        "method" => {
                            if method.is_some() {
                                return Err(de::Error::duplicate_field("method"));
                            }
                            method = Some(map.next_value()?);
                        }
                        "params" => {
                            if params.is_some() {
                                return Err(de::Error::duplicate_field("params"));
                            }
                            params = Some(map.next_value()?);
                        }
                        "result" => {
                            if result.is_some() {
                                return Err(de::Error::duplicate_field("result"));
                            }
                            result = Some(map.next_value()?);
                        }
                        "error" => {
                            if error.is_some() {
                                return Err(de::Error::duplicate_field("error"));
                            }
                            error = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(IncomingMessage {
                    jsonrpc: jsonrpc.ok_or_else(|| de::Error::missing_field("jsonrpc"))?,
                    id: id.unwrap_or(None),
                    method: method.unwrap_or(None),
                    params: params.unwrap_or(None),
                    result: result.unwrap_or(None),
                    error: error.unwrap_or(None),
                })
            }
        }

        deserializer.deserialize_struct(
            "IncomingMessage",
            &["jsonrpc", "id", "method", "params", "result", "error"],
            IncomingMessageVisitor,
        )
    }
}

impl Serialize for JsonRpcRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 3 + usize::from(self.params.is_some());
        let mut state = serializer.serialize_struct("JsonRpcRequest", field_count)?;
        state.serialize_field("jsonrpc", self.jsonrpc)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("method", &self.method)?;
        if let Some(params) = &self.params {
            state.serialize_field("params", params)?;
        }
        state.end()
    }
}

impl Serialize for JsonRpcNotification {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 2 + usize::from(self.params.is_some());
        let mut state = serializer.serialize_struct("JsonRpcNotification", field_count)?;
        state.serialize_field("jsonrpc", self.jsonrpc)?;
        state.serialize_field("method", &self.method)?;
        if let Some(params) = &self.params {
            state.serialize_field("params", params)?;
        }
        state.end()
    }
}

impl Serialize for ProgressToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Number(n) => serializer.serialize_i64(*n),
            Self::String(s) => serializer.serialize_str(s),
        }
    }
}

impl<'de> Deserialize<'de> for ProgressToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ProgressTokenVisitor;

        impl Visitor<'_> for ProgressTokenVisitor {
            type Value = ProgressToken;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer or string MCP progress token")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(ProgressToken::Number(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(ProgressToken::Number)
                    .map_err(|_| E::custom(format!("progress token out of i64 range: {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ProgressToken::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ProgressToken::String(v))
            }
        }

        deserializer.deserialize_any(ProgressTokenVisitor)
    }
}

impl Serialize for RootEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 1 + usize::from(self.name.is_some());
        let mut state = serializer.serialize_struct("RootEntry", field_count)?;
        state.serialize_field("uri", &self.uri)?;
        if let Some(name) = &self.name {
            state.serialize_field("name", name)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for RootEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RootEntryVisitor;

        impl<'de> Visitor<'de> for RootEntryVisitor {
            type Value = RootEntry;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct RootEntry")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut uri: Option<String> = None;
                let mut name: Option<Option<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "uri" => {
                            if uri.is_some() {
                                return Err(de::Error::duplicate_field("uri"));
                            }
                            uri = Some(map.next_value()?);
                        }
                        "name" => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(RootEntry {
                    uri: uri.ok_or_else(|| de::Error::missing_field("uri"))?,
                    name: name.unwrap_or(None),
                })
            }
        }

        deserializer.deserialize_struct("RootEntry", &["uri", "name"], RootEntryVisitor)
    }
}

impl Serialize for JsonRpcError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 2 + usize::from(self.data.is_some());
        let mut state = serializer.serialize_struct("JsonRpcError", field_count)?;
        state.serialize_field("code", &self.code)?;
        state.serialize_field("message", &self.message)?;
        if let Some(data) = &self.data {
            state.serialize_field("data", data)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for JsonRpcError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonRpcErrorVisitor;

        impl<'de> Visitor<'de> for JsonRpcErrorVisitor {
            type Value = JsonRpcError;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct JsonRpcError")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut code: Option<i64> = None;
                let mut message: Option<String> = None;
                let mut data: Option<Option<Value>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "code" => {
                            if code.is_some() {
                                return Err(de::Error::duplicate_field("code"));
                            }
                            code = Some(map.next_value()?);
                        }
                        "message" => {
                            if message.is_some() {
                                return Err(de::Error::duplicate_field("message"));
                            }
                            message = Some(map.next_value()?);
                        }
                        "data" => {
                            if data.is_some() {
                                return Err(de::Error::duplicate_field("data"));
                            }
                            data = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(JsonRpcError {
                    code: code.ok_or_else(|| de::Error::missing_field("code"))?,
                    message: message.ok_or_else(|| de::Error::missing_field("message"))?,
                    data: data.unwrap_or(None),
                })
            }
        }

        deserializer.deserialize_struct(
            "JsonRpcError",
            &["code", "message", "data"],
            JsonRpcErrorVisitor,
        )
    }
}

impl Serialize for JsonRpcResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count =
            2 + usize::from(self.result.is_some()) + usize::from(self.error.is_some());
        let mut state = serializer.serialize_struct("JsonRpcResponse", field_count)?;
        state.serialize_field("jsonrpc", self.jsonrpc)?;
        state.serialize_field("id", &self.id)?;
        if let Some(result) = &self.result {
            state.serialize_field("result", result)?;
        }
        if let Some(error) = &self.error {
            state.serialize_field("error", error)?;
        }
        state.end()
    }
}

impl Serialize for ToolAnnotations {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ToolAnnotations", 5)?;
        state.serialize_field("title", &self.title)?;
        state.serialize_field("readOnlyHint", &self.read_only_hint)?;
        state.serialize_field("destructiveHint", &self.destructive_hint)?;
        state.serialize_field("idempotentHint", &self.idempotent_hint)?;
        state.serialize_field("openWorldHint", &self.open_world_hint)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for ToolAnnotations {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ToolAnnotationsVisitor;

        impl<'de> Visitor<'de> for ToolAnnotationsVisitor {
            type Value = ToolAnnotations;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct ToolAnnotations")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut title: Option<String> = None;
                let mut read_only_hint: Option<bool> = None;
                let mut destructive_hint: Option<bool> = None;
                let mut idempotent_hint: Option<bool> = None;
                let mut open_world_hint: Option<bool> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "title" => {
                            if title.is_some() {
                                return Err(de::Error::duplicate_field("title"));
                            }
                            title = Some(map.next_value()?);
                        }
                        "readOnlyHint" => {
                            if read_only_hint.is_some() {
                                return Err(de::Error::duplicate_field("readOnlyHint"));
                            }
                            read_only_hint = Some(map.next_value()?);
                        }
                        "destructiveHint" => {
                            if destructive_hint.is_some() {
                                return Err(de::Error::duplicate_field("destructiveHint"));
                            }
                            destructive_hint = Some(map.next_value()?);
                        }
                        "idempotentHint" => {
                            if idempotent_hint.is_some() {
                                return Err(de::Error::duplicate_field("idempotentHint"));
                            }
                            idempotent_hint = Some(map.next_value()?);
                        }
                        "openWorldHint" => {
                            if open_world_hint.is_some() {
                                return Err(de::Error::duplicate_field("openWorldHint"));
                            }
                            open_world_hint = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(ToolAnnotations {
                    title: title.ok_or_else(|| de::Error::missing_field("title"))?,
                    read_only_hint: read_only_hint
                        .ok_or_else(|| de::Error::missing_field("readOnlyHint"))?,
                    destructive_hint: destructive_hint
                        .ok_or_else(|| de::Error::missing_field("destructiveHint"))?,
                    idempotent_hint: idempotent_hint
                        .ok_or_else(|| de::Error::missing_field("idempotentHint"))?,
                    open_world_hint: open_world_hint
                        .ok_or_else(|| de::Error::missing_field("openWorldHint"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "ToolAnnotations",
            &[
                "title",
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ],
            ToolAnnotationsVisitor,
        )
    }
}

impl Serialize for ToolDefinition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ToolDefinition", 4)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("inputSchema", &self.input_schema)?;
        state.serialize_field("annotations", &self.annotations)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for ToolDefinition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ToolDefinitionVisitor;

        impl<'de> Visitor<'de> for ToolDefinitionVisitor {
            type Value = ToolDefinition;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct ToolDefinition")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name: Option<String> = None;
                let mut description: Option<String> = None;
                let mut input_schema: Option<Value> = None;
                let mut annotations: Option<ToolAnnotations> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        "description" => {
                            if description.is_some() {
                                return Err(de::Error::duplicate_field("description"));
                            }
                            description = Some(map.next_value()?);
                        }
                        "inputSchema" => {
                            if input_schema.is_some() {
                                return Err(de::Error::duplicate_field("inputSchema"));
                            }
                            input_schema = Some(map.next_value()?);
                        }
                        "annotations" => {
                            if annotations.is_some() {
                                return Err(de::Error::duplicate_field("annotations"));
                            }
                            annotations = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(ToolDefinition {
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    description: description
                        .ok_or_else(|| de::Error::missing_field("description"))?,
                    input_schema: input_schema
                        .ok_or_else(|| de::Error::missing_field("inputSchema"))?,
                    annotations: annotations
                        .ok_or_else(|| de::Error::missing_field("annotations"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "ToolDefinition",
            &["name", "description", "inputSchema", "annotations"],
            ToolDefinitionVisitor,
        )
    }
}

impl Serialize for TextContent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("TextContent", 2)?;
        state.serialize_field("type", self.content_type)?;
        state.serialize_field("text", &self.text)?;
        state.end()
    }
}

impl<'de: 'static> Deserialize<'de> for TextContent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextContentVisitor;

        impl<'de: 'static> Visitor<'de> for TextContentVisitor {
            type Value = TextContent;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct TextContent")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut content_type: Option<&'static str> = None;
                let mut text: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "type" => {
                            if content_type.is_some() {
                                return Err(de::Error::duplicate_field("type"));
                            }
                            content_type = Some(map.next_value()?);
                        }
                        "text" => {
                            if text.is_some() {
                                return Err(de::Error::duplicate_field("text"));
                            }
                            text = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(TextContent {
                    content_type: content_type.ok_or_else(|| de::Error::missing_field("type"))?,
                    text: text.ok_or_else(|| de::Error::missing_field("text"))?,
                })
            }
        }

        deserializer.deserialize_struct("TextContent", &["type", "text"], TextContentVisitor)
    }
}

impl Serialize for ToolCallResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 1
            + usize::from(self.structured_content.is_some())
            + usize::from(self.is_error.is_some());
        let mut state = serializer.serialize_struct("ToolCallResult", field_count)?;
        state.serialize_field("content", &self.content)?;
        if let Some(structured_content) = &self.structured_content {
            state.serialize_field("structuredContent", structured_content)?;
        }
        if let Some(is_error) = &self.is_error {
            state.serialize_field("isError", is_error)?;
        }
        state.end()
    }
}
