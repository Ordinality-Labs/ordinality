//! Manual `serde` implementations for MCP resource and prompt protocol types.

use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::protocol::{
    GetPromptResult, PromptArgument, PromptDefinition, PromptMessage, ResourceContents,
    ResourceDefinition, ResourceReadResult, ResourceTemplate, TextContent,
};

impl Serialize for ResourceDefinition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ResourceDefinition", 4)?;
        state.serialize_field("uri", &self.uri)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("mimeType", &self.mime_type)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for ResourceDefinition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ResourceDefinitionVisitor;

        impl<'de> Visitor<'de> for ResourceDefinitionVisitor {
            type Value = ResourceDefinition;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct ResourceDefinition")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut uri: Option<String> = None;
                let mut name: Option<String> = None;
                let mut description: Option<String> = None;
                let mut mime_type: Option<String> = None;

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
                        "description" => {
                            if description.is_some() {
                                return Err(de::Error::duplicate_field("description"));
                            }
                            description = Some(map.next_value()?);
                        }
                        "mimeType" => {
                            if mime_type.is_some() {
                                return Err(de::Error::duplicate_field("mimeType"));
                            }
                            mime_type = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(ResourceDefinition {
                    uri: uri.ok_or_else(|| de::Error::missing_field("uri"))?,
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    description: description
                        .ok_or_else(|| de::Error::missing_field("description"))?,
                    mime_type: mime_type.ok_or_else(|| de::Error::missing_field("mimeType"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "ResourceDefinition",
            &["uri", "name", "description", "mimeType"],
            ResourceDefinitionVisitor,
        )
    }
}

impl Serialize for ResourceTemplate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ResourceTemplate", 4)?;
        state.serialize_field("uriTemplate", &self.uri_template)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("mimeType", &self.mime_type)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for ResourceTemplate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ResourceTemplateVisitor;

        impl<'de> Visitor<'de> for ResourceTemplateVisitor {
            type Value = ResourceTemplate;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct ResourceTemplate")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut uri_template: Option<String> = None;
                let mut name: Option<String> = None;
                let mut description: Option<String> = None;
                let mut mime_type: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "uriTemplate" => {
                            if uri_template.is_some() {
                                return Err(de::Error::duplicate_field("uriTemplate"));
                            }
                            uri_template = Some(map.next_value()?);
                        }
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
                        "mimeType" => {
                            if mime_type.is_some() {
                                return Err(de::Error::duplicate_field("mimeType"));
                            }
                            mime_type = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(ResourceTemplate {
                    uri_template: uri_template
                        .ok_or_else(|| de::Error::missing_field("uriTemplate"))?,
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    description: description
                        .ok_or_else(|| de::Error::missing_field("description"))?,
                    mime_type: mime_type.ok_or_else(|| de::Error::missing_field("mimeType"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "ResourceTemplate",
            &["uriTemplate", "name", "description", "mimeType"],
            ResourceTemplateVisitor,
        )
    }
}

impl Serialize for ResourceContents {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ResourceContents", 3)?;
        state.serialize_field("uri", &self.uri)?;
        state.serialize_field("mimeType", &self.mime_type)?;
        state.serialize_field("text", &self.text)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for ResourceContents {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ResourceContentsVisitor;

        impl<'de> Visitor<'de> for ResourceContentsVisitor {
            type Value = ResourceContents;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct ResourceContents")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut uri: Option<String> = None;
                let mut mime_type: Option<String> = None;
                let mut text: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "uri" => {
                            if uri.is_some() {
                                return Err(de::Error::duplicate_field("uri"));
                            }
                            uri = Some(map.next_value()?);
                        }
                        "mimeType" => {
                            if mime_type.is_some() {
                                return Err(de::Error::duplicate_field("mimeType"));
                            }
                            mime_type = Some(map.next_value()?);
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

                Ok(ResourceContents {
                    uri: uri.ok_or_else(|| de::Error::missing_field("uri"))?,
                    mime_type: mime_type.ok_or_else(|| de::Error::missing_field("mimeType"))?,
                    text: text.ok_or_else(|| de::Error::missing_field("text"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "ResourceContents",
            &["uri", "mimeType", "text"],
            ResourceContentsVisitor,
        )
    }
}

impl Serialize for ResourceReadResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ResourceReadResult", 1)?;
        state.serialize_field("contents", &self.contents)?;
        state.end()
    }
}

impl Serialize for PromptArgument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PromptArgument", 3)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("required", &self.required)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for PromptArgument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PromptArgumentVisitor;

        impl<'de> Visitor<'de> for PromptArgumentVisitor {
            type Value = PromptArgument;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct PromptArgument")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name: Option<String> = None;
                let mut description: Option<String> = None;
                let mut required: Option<bool> = None;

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
                        "required" => {
                            if required.is_some() {
                                return Err(de::Error::duplicate_field("required"));
                            }
                            required = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(PromptArgument {
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    description: description
                        .ok_or_else(|| de::Error::missing_field("description"))?,
                    required: required.ok_or_else(|| de::Error::missing_field("required"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "PromptArgument",
            &["name", "description", "required"],
            PromptArgumentVisitor,
        )
    }
}

impl Serialize for PromptDefinition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 2 + usize::from(!self.arguments.is_empty());
        let mut state = serializer.serialize_struct("PromptDefinition", field_count)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("description", &self.description)?;
        if !self.arguments.is_empty() {
            state.serialize_field("arguments", &self.arguments)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for PromptDefinition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PromptDefinitionVisitor;

        impl<'de> Visitor<'de> for PromptDefinitionVisitor {
            type Value = PromptDefinition;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct PromptDefinition")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name: Option<String> = None;
                let mut description: Option<String> = None;
                let mut arguments: Option<Vec<PromptArgument>> = None;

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
                        "arguments" => {
                            if arguments.is_some() {
                                return Err(de::Error::duplicate_field("arguments"));
                            }
                            arguments = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(PromptDefinition {
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    description: description
                        .ok_or_else(|| de::Error::missing_field("description"))?,
                    arguments: arguments.unwrap_or_default(),
                })
            }
        }

        deserializer.deserialize_struct(
            "PromptDefinition",
            &["name", "description", "arguments"],
            PromptDefinitionVisitor,
        )
    }
}

impl Serialize for PromptMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PromptMessage", 2)?;
        state.serialize_field("role", self.role)?;
        state.serialize_field("content", &self.content)?;
        state.end()
    }
}

impl<'de: 'static> Deserialize<'de> for PromptMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PromptMessageVisitor;

        impl<'de: 'static> Visitor<'de> for PromptMessageVisitor {
            type Value = PromptMessage;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct PromptMessage")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut role: Option<&'static str> = None;
                let mut content: Option<TextContent> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "role" => {
                            if role.is_some() {
                                return Err(de::Error::duplicate_field("role"));
                            }
                            role = Some(map.next_value()?);
                        }
                        "content" => {
                            if content.is_some() {
                                return Err(de::Error::duplicate_field("content"));
                            }
                            content = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(PromptMessage {
                    role: role.ok_or_else(|| de::Error::missing_field("role"))?,
                    content: content.ok_or_else(|| de::Error::missing_field("content"))?,
                })
            }
        }

        deserializer.deserialize_struct("PromptMessage", &["role", "content"], PromptMessageVisitor)
    }
}

impl Serialize for GetPromptResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("GetPromptResult", 2)?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("messages", &self.messages)?;
        state.end()
    }
}
