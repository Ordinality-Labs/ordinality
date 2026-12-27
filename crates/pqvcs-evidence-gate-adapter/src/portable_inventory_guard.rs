//! Streaming export-inventory object-count guard.
//!
//! Scans export inventory JSON in a single zero-allocation pass for descriptor
//! arrays so payloads exceeding `MAX_EXPORT_OBJECTS` fail before allocating
//! thousands of nested `serde_json::Value` maps, while preserving exact error
//! precedence for byte budgets, malformed JSON, nesting depth, duplicate keys
//! in scanned headers, non-array `objects` fields, and header pins.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::json_util::shape;
use crate::portable::{
    PortableInventoryPurpose, MAX_CONTROL_JSON_DEPTH, MAX_CONTROL_MESSAGE_BYTES,
    MAX_EXPORT_OBJECTS, MAX_SELECTED_PROOFS_PER_EXPORT,
};
use crate::strict_json::StrictValueSeed;
use crate::AdapterError;

/// Result of the streaming export-inventory budget pre-check.
pub(crate) enum InventoryBudgetPrecheck {
    /// Payload is within budget (or fails an earlier shape check such as
    /// non-object root, non-array `proofs`/`reports`/`objects`, or excess
    /// proof count); proceed with full `parse_strict_json`.
    Continue,
    /// Payload is syntactically valid strict JSON whose export descriptor count
    /// exceeds `MAX_EXPORT_OBJECTS`. Carries the parsed root header fields so
    /// the caller can run exact header validation in exact order before
    /// returning the budget refusal.
    Overlimit { header_root: Value },
}

/// Runs the streaming export-inventory budget pre-check on raw control bytes.
///
/// Always enforces `MAX_CONTROL_MESSAGE_BYTES` first. For non-export requests
/// or payloads strictly smaller than the minimum byte length of
/// `MAX_EXPORT_OBJECTS` JSON array elements, returns `Continue` immediately.
pub(crate) fn precheck_export_inventory_budget(
    bytes: &[u8],
    expected_purpose: PortableInventoryPurpose,
) -> Result<InventoryBudgetPrecheck, AdapterError> {
    if bytes.len() > MAX_CONTROL_MESSAGE_BYTES {
        return Err(shape(
            "inventory contract",
            "control message exceeds byte budget",
        ));
    }
    if expected_purpose != PortableInventoryPurpose::Export || bytes.len() < MAX_EXPORT_OBJECTS * 2
    {
        return Ok(InventoryBudgetPrecheck::Continue);
    }

    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let scan = RootScanSeed {
        max_depth: MAX_CONTROL_JSON_DEPTH,
    }
    .deserialize(&mut deserializer)
    .map_err(|error| shape("json", error))?;
    deserializer.end().map_err(|error| shape("json", error))?;

    let RootScanResult::Object(state) = scan else {
        return Ok(InventoryBudgetPrecheck::Continue);
    };
    if !state.proofs_is_array
        || state.proof_count > MAX_SELECTED_PROOFS_PER_EXPORT
        || !state.all_object_arrays
    {
        return Ok(InventoryBudgetPrecheck::Continue);
    }
    let Some(report_count) = state.report_count else {
        return Ok(InventoryBudgetPrecheck::Continue);
    };
    let Some(total_objects) = report_count.checked_add(state.proof_objects_total) else {
        return Err(shape("proofs", "aggregate object count overflows"));
    };
    if state.proof_objects_overflow {
        return Err(shape("proofs", "aggregate object count overflows"));
    }
    if total_objects > MAX_EXPORT_OBJECTS {
        return Ok(InventoryBudgetPrecheck::Overlimit {
            header_root: Value::Object(state.header_root),
        });
    }
    Ok(InventoryBudgetPrecheck::Continue)
}

/// Checks the export descriptor budget on an already-parsed JSON `Value` tree.
pub(crate) fn check_export_inventory_value_budget(
    value: &Value,
    purpose: PortableInventoryPurpose,
    proof_values: &[Value],
) -> Result<(), AdapterError> {
    if purpose == PortableInventoryPurpose::Export
        && let Some(report_values) = value.get("reports").and_then(Value::as_array)
    {
        let mut total_objects = report_values.len();
        let mut all_object_arrays = true;
        for item in proof_values {
            let Some(objects) = item.get("objects").and_then(Value::as_array) else {
                all_object_arrays = false;
                break;
            };
            let Some(next) = total_objects.checked_add(objects.len()) else {
                return Err(shape("proofs", "aggregate object count overflows"));
            };
            total_objects = next;
        }
        if all_object_arrays && total_objects > MAX_EXPORT_OBJECTS {
            return Err(shape("proofs", "export inventory exceeds fixture budget"));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct SkipKeySeed;

impl<'de> DeserializeSeed<'de> for SkipKeySeed {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for SkipKeySeed {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key string")
    }

    fn visit_str<E>(self, _value: &str) -> Result<(), E> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct SkipValueSeed {
    depth: usize,
    max_depth: usize,
}

impl SkipValueSeed {
    fn child(self) -> Self {
        Self {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        }
    }
}

impl<'de> DeserializeSeed<'de> for SkipValueSeed {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.max_depth {
            return Err(de::Error::custom("nesting depth exceeds adapter limit"));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for SkipValueSeed {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, value: f64) -> Result<(), E>
    where
        E: de::Error,
    {
        if value.is_finite() {
            Ok(())
        } else {
            Err(de::Error::custom("non-finite float"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = self.child();
        while seq.next_element_seed(child)?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
    {
        let child = self.child();
        while map.next_key_seed(SkipKeySeed)?.is_some() {
            map.next_value_seed(child)?;
        }
        Ok(())
    }
}

/// Counts elements if the value is a JSON array, otherwise skips it and returns `None`.
#[derive(Clone, Copy)]
struct CountArraySeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for CountArraySeed {
    type Value = Option<usize>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.max_depth {
            return Err(de::Error::custom("nesting depth exceeds adapter limit"));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for CountArraySeed {
    type Value = Option<usize>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.is_finite() {
            Ok(None)
        } else {
            Err(de::Error::custom("non-finite float"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = SkipValueSeed {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        };
        let mut count = 0usize;
        while seq.next_element_seed(child)?.is_some() {
            count = count.saturating_add(1);
        }
        Ok(Some(count))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let child = SkipValueSeed {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        };
        while map.next_key_seed(SkipKeySeed)?.is_some() {
            map.next_value_seed(child)?;
        }
        Ok(None)
    }
}

/// Scans one proof entry object, rejecting duplicate header keys and counting
/// its `"objects"` array if present.
#[derive(Clone, Copy)]
struct ProofEntryScanSeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for ProofEntryScanSeed {
    type Value = Option<usize>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.max_depth {
            return Err(de::Error::custom("nesting depth exceeds adapter limit"));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ProofEntryScanSeed {
    type Value = Option<usize>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.is_finite() {
            Ok(None)
        } else {
            Err(de::Error::custom("non-finite float"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = SkipValueSeed {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        };
        while seq.next_element_seed(child)?.is_some() {}
        Ok(None)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let child_depth = self.depth.saturating_add(1);
        let skip_child = SkipValueSeed {
            depth: child_depth,
            max_depth: self.max_depth,
        };
        let count_objects = CountArraySeed {
            depth: child_depth,
            max_depth: self.max_depth,
        };
        let mut seen = BTreeSet::new();
        let mut objects_count = None;
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate object key"));
            }
            if key == "objects" {
                objects_count = map.next_value_seed(count_objects)?;
            } else {
                map.next_value_seed(skip_child)?;
            }
        }
        Ok(objects_count)
    }
}

struct ProofsArrayScan {
    is_array: bool,
    proof_count: usize,
    all_object_arrays: bool,
    objects_total: usize,
    objects_overflow: bool,
}

#[derive(Clone, Copy)]
struct ProofsArraySeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for ProofsArraySeed {
    type Value = ProofsArrayScan;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.max_depth {
            return Err(de::Error::custom("nesting depth exceeds adapter limit"));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ProofsArraySeed {
    type Value = ProofsArrayScan;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(Self::non_array())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(Self::non_array())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(Self::non_array())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.is_finite() {
            Ok(Self::non_array())
        } else {
            Err(de::Error::custom("non-finite float"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(Self::non_array())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Self::non_array())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Self::non_array())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let entry_seed = ProofEntryScanSeed {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        };
        let mut proof_count = 0usize;
        let mut all_object_arrays = true;
        let mut objects_total = 0usize;
        let mut objects_overflow = false;
        while let Some(entry_objects) = seq.next_element_seed(entry_seed)? {
            proof_count = proof_count.saturating_add(1);
            match entry_objects {
                Some(count) => match objects_total.checked_add(count) {
                    Some(next) => objects_total = next,
                    None => objects_overflow = true,
                },
                None => all_object_arrays = false,
            }
        }
        Ok(ProofsArrayScan {
            is_array: true,
            proof_count,
            all_object_arrays,
            objects_total,
            objects_overflow,
        })
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let child = SkipValueSeed {
            depth: self.depth.saturating_add(1),
            max_depth: self.max_depth,
        };
        while map.next_key_seed(SkipKeySeed)?.is_some() {
            map.next_value_seed(child)?;
        }
        Ok(Self::non_array())
    }
}

impl ProofsArraySeed {
    fn non_array() -> ProofsArrayScan {
        ProofsArrayScan {
            is_array: false,
            proof_count: 0,
            all_object_arrays: false,
            objects_total: 0,
            objects_overflow: false,
        }
    }
}

struct RootScanState {
    header_root: Map<String, Value>,
    proofs_is_array: bool,
    proof_count: usize,
    all_object_arrays: bool,
    proof_objects_total: usize,
    proof_objects_overflow: bool,
    report_count: Option<usize>,
}

enum RootScanResult {
    NonObject,
    Object(RootScanState),
}

#[derive(Clone, Copy)]
struct RootScanSeed {
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for RootScanSeed {
    type Value = RootScanResult;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for RootScanSeed {
    type Value = RootScanResult;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(RootScanResult::NonObject)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(RootScanResult::NonObject)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(RootScanResult::NonObject)
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.is_finite() {
            Ok(RootScanResult::NonObject)
        } else {
            Err(de::Error::custom("non-finite float"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(RootScanResult::NonObject)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(RootScanResult::NonObject)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(RootScanResult::NonObject)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = SkipValueSeed {
            depth: 1,
            max_depth: self.max_depth,
        };
        while seq.next_element_seed(child)?.is_some() {}
        Ok(RootScanResult::NonObject)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let strict_child = StrictValueSeed::new(1, self.max_depth);
        let skip_child = SkipValueSeed {
            depth: 1,
            max_depth: self.max_depth,
        };
        let proofs_seed = ProofsArraySeed {
            depth: 1,
            max_depth: self.max_depth,
        };
        let reports_seed = CountArraySeed {
            depth: 1,
            max_depth: self.max_depth,
        };

        let mut header_root = Map::new();
        let mut proofs_is_array = false;
        let mut proof_count = 0usize;
        let mut all_object_arrays = false;
        let mut proof_objects_total = 0usize;
        let mut proof_objects_overflow = false;
        let mut report_count = None;

        while let Some(key) = map.next_key::<String>()? {
            if header_root.contains_key(&key) {
                return Err(de::Error::custom("duplicate object key"));
            }
            match key.as_str() {
                "schema" | "scope" | "outcome" | "purpose" | "inventoryRevision"
                | "verificationInputs" => {
                    let value = map.next_value_seed(strict_child)?;
                    header_root.insert(key, value);
                }
                "proofs" => {
                    let scan = map.next_value_seed(proofs_seed)?;
                    proofs_is_array = scan.is_array;
                    proof_count = scan.proof_count;
                    all_object_arrays = scan.all_object_arrays;
                    proof_objects_total = scan.objects_total;
                    proof_objects_overflow = scan.objects_overflow;
                    header_root.insert(key, Value::Array(Vec::new()));
                }
                "reports" => {
                    report_count = map.next_value_seed(reports_seed)?;
                    header_root.insert(key, Value::Array(Vec::new()));
                }
                _ => {
                    map.next_value_seed(skip_child)?;
                    header_root.insert(key, Value::Null);
                }
            }
        }

        Ok(RootScanResult::Object(RootScanState {
            header_root,
            proofs_is_array,
            proof_count,
            all_object_arrays,
            proof_objects_total,
            proof_objects_overflow,
            report_count,
        }))
    }
}
