//! Server-level capability policy and structured policy-block diagnostics.

use serde_json::{json, Value};

use crate::protocol::ToolAnnotations;
use crate::resources;
use crate::toolsets::{profiles_for_tool, ToolsetMask};

/// Server-level tool capability filter enforced across `tools/list` and `tools/call`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapabilityPolicy {
    /// When `true`, only tools with `read_only_hint == true` are exposed and allowed.
    pub read_only: bool,
    /// When `true`, only tools with `open_world_hint == false` are exposed and allowed.
    pub local_only: bool,
    /// Active composable toolset profiles (defaults to [`ToolsetMask::CORE`]).
    pub toolsets: ToolsetMask,
}

/// Structured policy-block error returned when a tool call is disallowed by [`CapabilityPolicy`].
#[derive(Debug, Clone)]
pub(crate) struct PolicyBlock {
    pub message: String,
    pub data: Value,
}

impl CapabilityPolicy {
    pub(crate) fn allows(self, tool_name: &str, annotations: &ToolAnnotations) -> bool {
        self.toolsets.allows_tool(tool_name)
            && (!self.read_only || annotations.read_only_hint)
            && (!self.local_only || !annotations.open_world_hint)
    }

    pub(crate) fn block_detail(
        self,
        tool_name: &str,
        annotations: &ToolAnnotations,
    ) -> Option<PolicyBlock> {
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

        let required_profiles: Vec<&'static str> = profiles_for_tool(tool_name)
            .into_iter()
            .map(|ts| ts.as_str())
            .collect();
        let active_toolsets: Vec<&'static str> = self
            .toolsets
            .active_toolsets()
            .into_iter()
            .map(|ts| ts.as_str())
            .collect();
        let resource_alternative = resources::resource_alternative_for_tool(tool_name);

        let mut hints = Vec::new();
        let mut message = format!(
            "tool `{tool_name}` is blocked by active server mode (`{}`)",
            flags.join(" ")
        );
        if blocked_toolset {
            let enable_hint = if let Some(&primary) = required_profiles.first() {
                if required_profiles.len() == 1 {
                    format!(
                        "enable `{tool_name}` by adding `--toolset {primary}` (or `--toolset full`)"
                    )
                } else {
                    let list = required_profiles
                        .iter()
                        .map(|p| format!("`{p}`"))
                        .collect::<Vec<_>>()
                        .join(" or ");
                    format!(
                        "enable `{tool_name}` by adding `--toolset` profile {list} (or `--toolset full`)"
                    )
                }
            } else {
                format!("enable `{tool_name}` by launching `ord-mcp` with `--toolset full`")
            };
            message.push_str("; ");
            message.push_str(&enable_hint);
            hints.push(enable_hint);
        }
        if blocked_mutation {
            let hint = "remove `--read-only` to allow mutating tools".to_owned();
            message.push_str("; ");
            message.push_str(&hint);
            hints.push(hint);
        }
        if blocked_open_world {
            let hint = "remove `--local-only` to allow network/forge tools".to_owned();
            message.push_str("; ");
            message.push_str(&hint);
            hints.push(hint);
        }
        if let Some(uri) = resource_alternative {
            let hint = format!("read-only MCP resource alternative: `{uri}`");
            message.push_str("; ");
            message.push_str(&hint);
            hints.push(hint);
        }

        let mut data = serde_json::Map::new();
        data.insert("tool".to_owned(), Value::String(tool_name.to_owned()));
        data.insert("active_flags".to_owned(), json!(flags));
        data.insert("active_toolsets".to_owned(), json!(active_toolsets));
        data.insert("required_toolsets".to_owned(), json!(required_profiles));
        if let Some(uri) = resource_alternative {
            data.insert(
                "resource_alternative".to_owned(),
                Value::String(uri.to_owned()),
            );
        }
        data.insert("recovery_hints".to_owned(), json!(hints));

        Some(PolicyBlock {
            message,
            data: Value::Object(data),
        })
    }

    pub(crate) fn block_argument_detail(
        self,
        tool_name: &str,
        raw_args: Option<&Value>,
    ) -> Option<PolicyBlock> {
        if !self.read_only || !matches!(tool_name, "ord_rehearse_pairs" | "ord_rehearse_plan") {
            return None;
        }
        let has_out = raw_args
            .and_then(Value::as_object)
            .and_then(|map| map.get("out"))
            .is_some_and(|val| !val.is_null());
        if !has_out {
            return None;
        }

        let required_profiles: Vec<&'static str> = profiles_for_tool(tool_name)
            .into_iter()
            .map(|ts| ts.as_str())
            .collect();
        let active_toolsets: Vec<&'static str> = self
            .toolsets
            .active_toolsets()
            .into_iter()
            .map(|ts| ts.as_str())
            .collect();
        let hints = vec![
            "omit `out` to receive the rehearsal JSON in the tool response without writing to disk"
                .to_owned(),
            "remove `--read-only` to allow writing rehearsal output files".to_owned(),
        ];
        let message = format!(
            "argument `out` on `{tool_name}` is blocked by active server mode (`--read-only`); {}; {}",
            hints[0], hints[1]
        );
        let data = json!({
            "tool": tool_name,
            "argument": "out",
            "active_flags": ["--read-only"],
            "active_toolsets": active_toolsets,
            "required_toolsets": required_profiles,
            "recovery_hints": hints,
        });
        Some(PolicyBlock { message, data })
    }

    #[allow(dead_code)]
    pub(crate) fn block_reason(
        self,
        tool_name: &str,
        annotations: &ToolAnnotations,
    ) -> Option<String> {
        self.block_detail(tool_name, annotations)
            .map(|detail| detail.message)
    }
}
