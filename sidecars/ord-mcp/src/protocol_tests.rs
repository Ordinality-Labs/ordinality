use serde_json::{json, Value};

use crate::client::{OrdSuccess, ENVELOPE_SCHEMA};
use crate::protocol::{
    GetPromptResult, IncomingMessage, JsonRpcError, JsonRpcResponse, PromptArgument,
    PromptDefinition, PromptMessage, RequestId, ResourceContents, ResourceDefinition,
    ResourceReadResult, ResourceTemplate, TextContent, ToolAnnotations, ToolCallResult,
    ToolDefinition, JSONRPC_VERSION,
};

#[test]
fn request_id_round_trips_numbers_and_strings() {
    let cases = [
        (RequestId::Number(0), "0"),
        (RequestId::Number(42), "42"),
        (RequestId::Number(-7), "-7"),
        (RequestId::String("req-1".to_owned()), r#""req-1""#),
    ];
    for (id, expected_json) in cases {
        let serialized = serde_json::to_string(&id).expect("serialize RequestId");
        assert_eq!(serialized, expected_json);
        let parsed: RequestId = serde_json::from_str(&serialized).expect("deserialize RequestId");
        assert_eq!(parsed, id);
    }

    assert!(serde_json::from_str::<RequestId>("true").is_err());
    assert!(serde_json::from_str::<RequestId>("{}").is_err());
}

#[test]
fn incoming_message_deserializes_with_defaults_and_unknown_fields() {
    let minimal: IncomingMessage =
        serde_json::from_str(r#"{"jsonrpc":"2.0","extra":123}"#).expect("minimal message");
    assert_eq!(minimal.jsonrpc, "2.0");
    assert_eq!(minimal.id, None);
    assert_eq!(minimal.method, None);
    assert_eq!(minimal.params, None);

    let full: IncomingMessage = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":"abc","method":"tools/list","params":{"cursor":"p1"}}"#,
    )
    .expect("full message");
    assert_eq!(full.jsonrpc, "2.0");
    assert_eq!(full.id, Some(RequestId::String("abc".to_owned())));
    assert_eq!(full.method.as_deref(), Some("tools/list"));
    assert_eq!(full.params, Some(json!({"cursor": "p1"})));

    let null_id: IncomingMessage =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":null,"method":"initialized"}"#)
            .expect("null id notification");
    assert_eq!(null_id.id, None);
    assert_eq!(null_id.method.as_deref(), Some("initialized"));
}

#[test]
fn json_rpc_response_serializes_ok_and_error_omitting_absent_fields() {
    let ok_resp = JsonRpcResponse::ok(RequestId::Number(7), json!({"ok": true}));
    let ok_val: Value = serde_json::to_value(&ok_resp).expect("serialize ok response");
    assert_eq!(
        ok_val,
        json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": 7,
            "result": {"ok": true}
        })
    );
    assert!(ok_val.get("error").is_none());

    let err_resp = JsonRpcResponse::err(None, -32600, "invalid request");
    let err_val: Value = serde_json::to_value(&err_resp).expect("serialize error response");
    assert_eq!(
        err_val,
        json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": null,
            "error": {
                "code": -32600,
                "message": "invalid request"
            }
        })
    );
    assert!(err_val.get("result").is_none());
    assert!(err_val["error"].get("data").is_none());

    let err_with_data = JsonRpcResponse::err_with_data(
        Some(RequestId::String("x".to_owned())),
        -32001,
        "domain error",
        Some(json!({"detail": "busy"})),
    );
    let err_data_val: Value =
        serde_json::to_value(&err_with_data).expect("serialize error with data");
    assert_eq!(err_data_val["error"]["data"], json!({"detail": "busy"}));

    let parsed_err: JsonRpcError =
        serde_json::from_value(err_data_val["error"].clone()).expect("deserialize JsonRpcError");
    assert_eq!(parsed_err.code, -32001);
    assert_eq!(parsed_err.message, "domain error");
    assert_eq!(parsed_err.data, Some(json!({"detail": "busy"})));
}

#[test]
fn tool_annotations_and_definition_round_trip_camel_case() {
    let annotations = ToolAnnotations {
        title: "Status".to_owned(),
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    };
    let ann_val = serde_json::to_value(&annotations).expect("serialize ToolAnnotations");
    assert_eq!(
        ann_val,
        json!({
            "title": "Status",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    let ann_parsed: ToolAnnotations =
        serde_json::from_value(ann_val).expect("deserialize ToolAnnotations");
    assert_eq!(ann_parsed, annotations);

    let def = ToolDefinition {
        name: "ord_status".to_owned(),
        description: "Show status".to_owned(),
        input_schema: json!({"type": "object", "properties": {}}),
        annotations: annotations.clone(),
    };
    let def_val = serde_json::to_value(&def).expect("serialize ToolDefinition");
    assert_eq!(def_val["name"], "ord_status");
    assert_eq!(def_val["description"], "Show status");
    assert_eq!(
        def_val["inputSchema"],
        json!({"type": "object", "properties": {}})
    );
    assert_eq!(def_val["annotations"]["readOnlyHint"], true);

    let def_parsed: ToolDefinition =
        serde_json::from_value(def_val).expect("deserialize ToolDefinition");
    assert_eq!(def_parsed.name, def.name);
    assert_eq!(def_parsed.description, def.description);
    assert_eq!(def_parsed.input_schema, def.input_schema);
    assert_eq!(def_parsed.annotations, annotations);
}

#[test]
fn tool_call_result_serializes_camel_case_and_omits_optional_fields() {
    let success = OrdSuccess {
        schema: ENVELOPE_SCHEMA,
        command: "status".to_owned(),
        ok: true,
        data: json!({"clean": true}),
    };

    let without_structured = ToolCallResult::from_success_with_structured(&success, false);
    let val = serde_json::to_value(&without_structured).expect("serialize ToolCallResult");
    assert_eq!(val["content"][0]["type"], "text");
    assert_eq!(val["isError"], false);
    assert!(val.get("structuredContent").is_none());

    let with_structured = ToolCallResult::from_success_with_structured(&success, true);
    let val_structured =
        serde_json::to_value(&with_structured).expect("serialize structured ToolCallResult");
    assert_eq!(
        val_structured["structuredContent"]["schema"],
        ENVELOPE_SCHEMA
    );
    assert_eq!(val_structured["structuredContent"]["command"], "status");
    assert_eq!(val_structured["isError"], false);

    let bare = ToolCallResult {
        content: vec![TextContent {
            content_type: "text",
            text: "hi".to_owned(),
        }],
        structured_content: None,
        is_error: None,
    };
    let bare_val = serde_json::to_value(&bare).expect("serialize bare ToolCallResult");
    assert!(bare_val.get("structuredContent").is_none());
    assert!(bare_val.get("isError").is_none());
}

#[test]
fn prompt_and_resource_types_round_trip() {
    let empty_prompt = PromptDefinition {
        name: "orient".to_owned(),
        description: "Orient in repo".to_owned(),
        arguments: Vec::new(),
    };
    let empty_val = serde_json::to_value(&empty_prompt).expect("serialize empty PromptDefinition");
    assert!(empty_val.get("arguments").is_none());
    let parsed_empty: PromptDefinition =
        serde_json::from_value(empty_val).expect("deserialize empty PromptDefinition");
    assert_eq!(parsed_empty, empty_prompt);

    let with_args = PromptDefinition {
        name: "review".to_owned(),
        description: "Review changes".to_owned(),
        arguments: vec![PromptArgument {
            name: "rev".to_owned(),
            description: "Revision".to_owned(),
            required: true,
        }],
    };
    let args_val = serde_json::to_value(&with_args).expect("serialize PromptDefinition");
    assert_eq!(args_val["arguments"][0]["name"], "rev");
    let parsed_args: PromptDefinition =
        serde_json::from_value(args_val).expect("deserialize PromptDefinition");
    assert_eq!(parsed_args, with_args);

    let res_def = ResourceDefinition {
        uri: "ord://status".to_owned(),
        name: "status".to_owned(),
        description: "Current status".to_owned(),
        mime_type: "application/json".to_owned(),
    };
    let res_def_val = serde_json::to_value(&res_def).expect("serialize ResourceDefinition");
    assert_eq!(res_def_val["mimeType"], "application/json");
    let res_def_parsed: ResourceDefinition =
        serde_json::from_value(res_def_val).expect("deserialize ResourceDefinition");
    assert_eq!(res_def_parsed, res_def);

    let res_tmpl = ResourceTemplate {
        uri_template: "ord://file/{path}".to_owned(),
        name: "file".to_owned(),
        description: "Read file".to_owned(),
        mime_type: "text/plain".to_owned(),
    };
    let res_tmpl_val = serde_json::to_value(&res_tmpl).expect("serialize ResourceTemplate");
    assert_eq!(res_tmpl_val["uriTemplate"], "ord://file/{path}");
    let res_tmpl_parsed: ResourceTemplate =
        serde_json::from_value(res_tmpl_val).expect("deserialize ResourceTemplate");
    assert_eq!(res_tmpl_parsed, res_tmpl);

    let res_contents = ResourceContents {
        uri: "ord://status".to_owned(),
        mime_type: "application/json".to_owned(),
        text: "{}".to_owned(),
    };
    let read_result = ResourceReadResult {
        contents: vec![res_contents.clone()],
    };
    let read_val = serde_json::to_value(&read_result).expect("serialize ResourceReadResult");
    let contents_parsed: ResourceContents = serde_json::from_value(read_val["contents"][0].clone())
        .expect("deserialize ResourceContents");
    assert_eq!(contents_parsed, res_contents);

    let prompt_result = GetPromptResult {
        description: "Orient".to_owned(),
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text: "Run ord_context".to_owned(),
            },
        }],
    };
    let prompt_val = serde_json::to_value(&prompt_result).expect("serialize GetPromptResult");
    assert_eq!(prompt_val["messages"][0]["role"], "user");
    assert_eq!(prompt_val["messages"][0]["content"]["type"], "text");
    assert_eq!(
        prompt_val["messages"][0]["content"]["text"],
        "Run ord_context"
    );
}
