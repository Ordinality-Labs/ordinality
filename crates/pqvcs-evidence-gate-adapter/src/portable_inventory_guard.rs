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
    /// non-object root, non-array `proofs`/`objects`, or excess proof
    /// count); proceed with full `parse_strict_json`.
    Continue,
    /// Payload is syntactically valid strict JSON whose export descriptor count
    /// exceeds `MAX_EXPORT_OBJECTS`. Carries the parsed root header fields so
    /// the caller can run exact header validation in exact order before
    /// returning the budget refusal.
    Overlimit { header_root: Value },
    /// Payload is syntactically valid strict JSON with valid `proofs` /
    /// `objects` arrays whose aggregate proof descriptor count exceeds
    /// `MAX_EXPORT_OBJECTS`, while `reports` is not a JSON array (or is
    /// missing). Carries the parsed root header fields so the caller can run
    /// exact header validation in exact order before returning the
    /// `missing array field reports` error.
    NonArrayReports { header_root: Value },
}

impl InventoryBudgetPrecheck {
    /// Extracts the parsed root header and fast-reject error, or `None` when
    /// the caller should proceed with full strict JSON parsing.
    pub(crate) fn into_header_and_rejection(self) -> Option<(Value, AdapterError)> {
        match self {
            Self::Continue => None,
            Self::Overlimit { header_root } => Some((
                header_root,
                shape("proofs", "export inventory exceeds fixture budget"),
            )),
            Self::NonArrayReports { header_root } => Some((
                header_root,
                shape("inventory contract", "missing array field reports"),
            )),
        }
    }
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
    let scan = ScanSeed::new(0, MAX_CONTROL_JSON_DEPTH, RootScanMode)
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
    if state.proof_objects_overflow {
        return Err(shape("proofs", "aggregate object count overflows"));
    }
    let Some(report_count) = state.report_count else {
        if state.proof_objects_total > MAX_EXPORT_OBJECTS {
            return Ok(InventoryBudgetPrecheck::NonArrayReports {
                header_root: Value::Object(state.header_root),
            });
        }
        return Ok(InventoryBudgetPrecheck::Continue);
    };
    let Some(total_objects) = report_count.checked_add(state.proof_objects_total) else {
        return Err(shape("proofs", "aggregate object count overflows"));
    };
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
    if purpose == PortableInventoryPurpose::Export {
        let report_values = value.get("reports").and_then(Value::as_array);
        let mut total_objects = report_values.map_or(0, Vec::len);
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
            return if report_values.is_some() {
                Err(shape("proofs", "export inventory exceeds fixture budget"))
            } else {
                Err(shape("inventory contract", "missing array field reports"))
            };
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

trait ScanMode: Sized {
    type Output;

    fn non_matching() -> Self::Output;

    fn visit_seq<'de, A>(
        self,
        child_depth: usize,
        max_depth: usize,
        mut seq: A,
    ) -> Result<Self::Output, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = ScanSeed::new(child_depth, max_depth, SkipMode);
        while seq.next_element_seed(child)?.is_some() {}
        Ok(Self::non_matching())
    }

    fn visit_map<'de, A>(
        self,
        child_depth: usize,
        max_depth: usize,
        mut map: A,
    ) -> Result<Self::Output, A::Error>
    where
        A: MapAccess<'de>,
    {
        let child = ScanSeed::new(child_depth, max_depth, SkipMode);
        while map.next_key_seed(SkipKeySeed)?.is_some() {
            map.next_value_seed(child)?;
        }
        Ok(Self::non_matching())
    }
}

#[derive(Clone, Copy)]
struct ScanSeed<M> {
    depth: usize,
    max_depth: usize,
    mode: M,
}

impl<M> ScanSeed<M> {
    const fn new(depth: usize, max_depth: usize, mode: M) -> Self {
        Self {
            depth,
            max_depth,
            mode,
        }
    }
}

impl<'de, M: ScanMode> DeserializeSeed<'de> for ScanSeed<M> {
    type Value = M::Output;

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

impl<'de, M: ScanMode> Visitor<'de> for ScanSeed<M> {
    type Value = M::Output;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(M::non_matching())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(M::non_matching())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(M::non_matching())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value.is_finite() {
            Ok(M::non_matching())
        } else {
            Err(de::Error::custom("non-finite float"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(M::non_matching())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(M::non_matching())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(M::non_matching())
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.mode
            .visit_seq(self.depth.saturating_add(1), self.max_depth, seq)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.mode
            .visit_map(self.depth.saturating_add(1), self.max_depth, map)
    }
}

/// Skips any JSON value while still enforcing nesting depth and finite floats.
#[derive(Clone, Copy)]
struct SkipMode;

impl ScanMode for SkipMode {
    type Output = ();

    fn non_matching() {}
}

/// Counts elements if the value is a JSON array, otherwise skips it and returns `None`.
#[derive(Clone, Copy)]
struct CountArrayMode;

impl ScanMode for CountArrayMode {
    type Output = Option<usize>;

    fn non_matching() -> Self::Output {
        None
    }

    fn visit_seq<'de, A>(
        self,
        child_depth: usize,
        max_depth: usize,
        mut seq: A,
    ) -> Result<Self::Output, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = ScanSeed::new(child_depth, max_depth, SkipMode);
        let mut count = 0usize;
        while seq.next_element_seed(child)?.is_some() {
            count = count.saturating_add(1);
        }
        Ok(Some(count))
    }
}

/// Scans one proof entry object, rejecting duplicate header keys and counting
/// its `"objects"` array if present.
#[derive(Clone, Copy)]
struct ProofEntryScanMode;

impl ScanMode for ProofEntryScanMode {
    type Output = Option<usize>;

    fn non_matching() -> Self::Output {
        None
    }

    fn visit_map<'de, A>(
        self,
        child_depth: usize,
        max_depth: usize,
        mut map: A,
    ) -> Result<Self::Output, A::Error>
    where
        A: MapAccess<'de>,
    {
        let skip_child = ScanSeed::new(child_depth, max_depth, SkipMode);
        let count_objects = ScanSeed::new(child_depth, max_depth, CountArrayMode);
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
struct ProofsArrayMode;

impl ScanMode for ProofsArrayMode {
    type Output = ProofsArrayScan;

    fn non_matching() -> Self::Output {
        ProofsArrayScan {
            is_array: false,
            proof_count: 0,
            all_object_arrays: false,
            objects_total: 0,
            objects_overflow: false,
        }
    }

    fn visit_seq<'de, A>(
        self,
        child_depth: usize,
        max_depth: usize,
        mut seq: A,
    ) -> Result<Self::Output, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let entry_seed = ScanSeed::new(child_depth, max_depth, ProofEntryScanMode);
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
struct RootScanMode;

impl ScanMode for RootScanMode {
    type Output = RootScanResult;

    fn non_matching() -> Self::Output {
        RootScanResult::NonObject
    }

    fn visit_map<'de, A>(
        self,
        child_depth: usize,
        max_depth: usize,
        mut map: A,
    ) -> Result<Self::Output, A::Error>
    where
        A: MapAccess<'de>,
    {
        let strict_child = StrictValueSeed::new(child_depth, max_depth);
        let skip_child = ScanSeed::new(child_depth, max_depth, SkipMode);
        let proofs_seed = ScanSeed::new(child_depth, max_depth, ProofsArrayMode);
        let reports_seed = ScanSeed::new(child_depth, max_depth, CountArrayMode);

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
