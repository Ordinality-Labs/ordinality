//! Manual `serde` implementations for `ord` CLI envelope types.

use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::client::{CliEnvelope, EnvelopeError, OrdSuccess};

impl Serialize for EnvelopeError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 2 + usize::from(self.hint.is_some());
        let mut state = serializer.serialize_struct("EnvelopeError", field_count)?;
        state.serialize_field("kind", &self.kind)?;
        state.serialize_field("message", &self.message)?;
        if let Some(hint) = &self.hint {
            state.serialize_field("hint", hint)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for EnvelopeError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EnvelopeErrorVisitor;

        impl<'de> Visitor<'de> for EnvelopeErrorVisitor {
            type Value = EnvelopeError;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct EnvelopeError")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut kind: Option<String> = None;
                let mut message: Option<String> = None;
                let mut hint: Option<Option<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "message" => {
                            if message.is_some() {
                                return Err(de::Error::duplicate_field("message"));
                            }
                            message = Some(map.next_value()?);
                        }
                        "hint" => {
                            if hint.is_some() {
                                return Err(de::Error::duplicate_field("hint"));
                            }
                            hint = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(EnvelopeError {
                    kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
                    message: message.ok_or_else(|| de::Error::missing_field("message"))?,
                    hint: hint.unwrap_or(None),
                })
            }
        }

        deserializer.deserialize_struct(
            "EnvelopeError",
            &["kind", "message", "hint"],
            EnvelopeErrorVisitor,
        )
    }
}

impl<'de> Deserialize<'de> for CliEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CliEnvelopeVisitor;

        impl<'de> Visitor<'de> for CliEnvelopeVisitor {
            type Value = CliEnvelope;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("struct CliEnvelope")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut schema: Option<String> = None;
                let mut command: Option<String> = None;
                let mut ok: Option<bool> = None;
                let mut data: Option<Option<Value>> = None;
                let mut error: Option<Option<EnvelopeError>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schema" => {
                            if schema.is_some() {
                                return Err(de::Error::duplicate_field("schema"));
                            }
                            schema = Some(map.next_value()?);
                        }
                        "command" => {
                            if command.is_some() {
                                return Err(de::Error::duplicate_field("command"));
                            }
                            command = Some(map.next_value()?);
                        }
                        "ok" => {
                            if ok.is_some() {
                                return Err(de::Error::duplicate_field("ok"));
                            }
                            ok = Some(map.next_value()?);
                        }
                        "data" => {
                            if data.is_some() {
                                return Err(de::Error::duplicate_field("data"));
                            }
                            data = Some(map.next_value()?);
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

                Ok(CliEnvelope {
                    schema: schema.ok_or_else(|| de::Error::missing_field("schema"))?,
                    command: command.ok_or_else(|| de::Error::missing_field("command"))?,
                    ok: ok.ok_or_else(|| de::Error::missing_field("ok"))?,
                    data: data.unwrap_or(None),
                    error: error.unwrap_or(None),
                })
            }
        }

        deserializer.deserialize_struct(
            "CliEnvelope",
            &["schema", "command", "ok", "data", "error"],
            CliEnvelopeVisitor,
        )
    }
}

impl Serialize for OrdSuccess {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("OrdSuccess", 4)?;
        state.serialize_field("schema", self.schema)?;
        state.serialize_field("command", &self.command)?;
        state.serialize_field("ok", &self.ok)?;
        state.serialize_field("data", &self.data)?;
        state.end()
    }
}
