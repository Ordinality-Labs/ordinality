//! Typed arena compilation and lazy-path evaluation for Draft 2020-12 schemas.
//!
//! Lowers metaschema-checked `serde_json::Value` trees once into a flat arena
//! of typed nodes with pre-resolved `$ref` indices and embedded compiled
//! patterns, then evaluates instances without runtime keyword re-checking,
//! pointer parsing, or eager error path formatting.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;

use serde_json::{Map, Number, Value};

use super::pattern::AnchoredAsciiPattern;
use super::{
    as_nonneg_int, compare_numbers, is_json_integer, json_equal, number_as_finite_f64,
    number_as_i128, resolve_pointer, value_type_name, MAX_VALIDATION_DEPTH,
};

type NodeId = usize;

const TYPE_OBJECT: u8 = 1 << 0;
const TYPE_ARRAY: u8 = 1 << 1;
const TYPE_STRING: u8 = 1 << 2;
const TYPE_INTEGER: u8 = 1 << 3;
const TYPE_NUMBER: u8 = 1 << 4;
const TYPE_BOOLEAN: u8 = 1 << 5;
const TYPE_NULL: u8 = 1 << 6;

#[derive(Debug, Clone)]
struct TypeConstraint {
    mask: u8,
    names: Vec<&'static str>,
}

impl TypeConstraint {
    fn from_value(raw: &Value) -> Self {
        let mut mask = 0u8;
        let mut names = Vec::new();
        let mut add = |name: &str| {
            let (bit, canon) = match name {
                "object" => (TYPE_OBJECT, "object"),
                "array" => (TYPE_ARRAY, "array"),
                "string" => (TYPE_STRING, "string"),
                "integer" => (TYPE_INTEGER, "integer"),
                "number" => (TYPE_NUMBER, "number"),
                "boolean" => (TYPE_BOOLEAN, "boolean"),
                "null" => (TYPE_NULL, "null"),
                _ => return,
            };
            mask |= bit;
            names.push(canon);
        };
        match raw {
            Value::String(s) => add(s.as_str()),
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        add(s);
                    }
                }
            }
            _ => {}
        }
        Self { mask, names }
    }

    #[inline]
    fn matches(&self, value: &Value) -> bool {
        match value {
            Value::Object(_) => self.mask & TYPE_OBJECT != 0,
            Value::Array(_) => self.mask & TYPE_ARRAY != 0,
            Value::String(_) => self.mask & TYPE_STRING != 0,
            Value::Bool(_) => self.mask & TYPE_BOOLEAN != 0,
            Value::Null => self.mask & TYPE_NULL != 0,
            Value::Number(n) => {
                (self.mask & TYPE_NUMBER != 0
                    && (number_as_i128(n).is_some() || number_as_finite_f64(n).is_some()))
                    || (self.mask & TYPE_INTEGER != 0 && is_json_integer(n))
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledPattern {
    raw: String,
    regex: AnchoredAsciiPattern,
}

#[derive(Debug, Clone, Copy)]
enum AdditionalProperties {
    Allow,
    Forbid,
    Schema(NodeId),
}

#[derive(Debug, Clone, Default)]
struct CompiledObjectNode {
    ref_target: Option<NodeId>,
    type_constraint: Option<TypeConstraint>,
    const_val: Option<Value>,
    enum_vals: Option<Vec<Value>>,
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<CompiledPattern>,
    minimum: Option<Number>,
    maximum: Option<Number>,
    exclusive_minimum: Option<Number>,
    exclusive_maximum: Option<Number>,
    min_items: Option<u64>,
    max_items: Option<u64>,
    unique_items: bool,
    items: Option<NodeId>,
    required: Vec<String>,
    properties: HashMap<String, NodeId>,
    property_names: Option<NodeId>,
    additional_properties: Option<AdditionalProperties>,
    all_of: Vec<NodeId>,
    any_of: Vec<NodeId>,
    one_of: Vec<NodeId>,
    not: Option<NodeId>,
}

#[derive(Debug, Clone)]
enum CompiledNode {
    Bool(bool),
    Object(Box<CompiledObjectNode>),
}

#[derive(Debug, Clone)]
pub(super) struct CompiledSchema {
    nodes: Vec<CompiledNode>,
    root: NodeId,
}

struct SchemaCompiler<'a> {
    root: &'a Value,
    patterns: &'a HashMap<String, AnchoredAsciiPattern>,
    nodes: Vec<CompiledNode>,
    pointer_map: HashMap<String, NodeId>,
}

impl<'a> SchemaCompiler<'a> {
    fn compile_root(
        root: &'a Value,
        patterns: &'a HashMap<String, AnchoredAsciiPattern>,
    ) -> CompiledSchema {
        let mut compiler = Self {
            root,
            patterns,
            nodes: Vec::new(),
            pointer_map: HashMap::new(),
        };
        let root_id = compiler.compile_at_pointer("#", root);
        CompiledSchema {
            nodes: compiler.nodes,
            root: root_id,
        }
    }

    fn compile_at_pointer(&mut self, pointer: &str, node: &Value) -> NodeId {
        if let Some(&id) = self.pointer_map.get(pointer) {
            return id;
        }
        let id = self.nodes.len();
        self.nodes.push(CompiledNode::Bool(true));
        self.pointer_map.insert(pointer.to_owned(), id);
        let compiled = self.lower_node(node);
        self.nodes[id] = compiled;
        id
    }

    fn compile_inline(&mut self, node: &Value) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(CompiledNode::Bool(true));
        let compiled = self.lower_node(node);
        self.nodes[id] = compiled;
        id
    }

    fn compile_ref(&mut self, ref_str: &str) -> NodeId {
        if let Some(&id) = self.pointer_map.get(ref_str) {
            return id;
        }
        let target =
            resolve_pointer(self.root, ref_str).expect("metaschema-validated $ref must resolve");
        self.compile_at_pointer(ref_str, target)
    }

    fn lower_node(&mut self, node: &Value) -> CompiledNode {
        if let Some(b) = node.as_bool() {
            return CompiledNode::Bool(b);
        }
        let obj = node
            .as_object()
            .expect("metaschema-validated schema node must be object or boolean");
        CompiledNode::Object(Box::new(self.lower_object(obj)))
    }

    fn lower_object(&mut self, obj: &Map<String, Value>) -> CompiledObjectNode {
        let mut compiled = CompiledObjectNode::default();

        if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
            compiled.ref_target = Some(self.compile_ref(ref_str));
        }
        if let Some(raw_type) = obj.get("type") {
            compiled.type_constraint = Some(TypeConstraint::from_value(raw_type));
        }
        if let Some(const_val) = obj.get("const") {
            compiled.const_val = Some(const_val.clone());
        }
        if let Some(enum_arr) = obj.get("enum").and_then(Value::as_array) {
            compiled.enum_vals = Some(enum_arr.clone());
        }
        compiled.min_length = obj.get("minLength").and_then(as_nonneg_int);
        compiled.max_length = obj.get("maxLength").and_then(as_nonneg_int);
        if let Some(pat_str) = obj.get("pattern").and_then(Value::as_str) {
            let regex = self
                .patterns
                .get(pat_str)
                .cloned()
                .expect("metaschema-validated pattern must be compiled");
            compiled.pattern = Some(CompiledPattern {
                raw: pat_str.to_owned(),
                regex,
            });
        }
        if let Some(Value::Number(n)) = obj.get("minimum") {
            compiled.minimum = Some(n.clone());
        }
        if let Some(Value::Number(n)) = obj.get("maximum") {
            compiled.maximum = Some(n.clone());
        }
        if let Some(Value::Number(n)) = obj.get("exclusiveMinimum") {
            compiled.exclusive_minimum = Some(n.clone());
        }
        if let Some(Value::Number(n)) = obj.get("exclusiveMaximum") {
            compiled.exclusive_maximum = Some(n.clone());
        }
        compiled.min_items = obj.get("minItems").and_then(as_nonneg_int);
        compiled.max_items = obj.get("maxItems").and_then(as_nonneg_int);
        compiled.unique_items = obj.get("uniqueItems").and_then(Value::as_bool) == Some(true);
        if let Some(items_schema) = obj.get("items") {
            compiled.items = Some(self.compile_inline(items_schema));
        }
        if let Some(req_arr) = obj.get("required").and_then(Value::as_array) {
            compiled.required = req_arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            compiled.properties.reserve(props.len());
            for (k, sub) in props {
                let sub_id = self.compile_inline(sub);
                compiled.properties.insert(k.clone(), sub_id);
            }
        }
        if let Some(pn_schema) = obj.get("propertyNames") {
            compiled.property_names = Some(self.compile_inline(pn_schema));
        }
        if let Some(addl) = obj.get("additionalProperties") {
            compiled.additional_properties = Some(match addl {
                Value::Bool(true) => AdditionalProperties::Allow,
                Value::Bool(false) => AdditionalProperties::Forbid,
                sub => AdditionalProperties::Schema(self.compile_inline(sub)),
            });
        }
        if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
            compiled.all_of = all_of.iter().map(|s| self.compile_inline(s)).collect();
        }
        if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array) {
            compiled.any_of = any_of.iter().map(|s| self.compile_inline(s)).collect();
        }
        if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
            compiled.one_of = one_of.iter().map(|s| self.compile_inline(s)).collect();
        }
        if let Some(not_schema) = obj.get("not") {
            compiled.not = Some(self.compile_inline(not_schema));
        }

        compiled
    }
}

pub(super) fn compile_schema(
    root: &Value,
    patterns: &HashMap<String, AnchoredAsciiPattern>,
) -> CompiledSchema {
    SchemaCompiler::compile_root(root, patterns)
}

#[derive(Clone, Copy)]
enum PathSegment<'a> {
    Index(usize),
    Property(&'a str),
    PropertyName(&'a str),
}

#[derive(Clone, Copy)]
enum PathNode<'a> {
    Root,
    Segment {
        parent: &'a PathNode<'a>,
        segment: PathSegment<'a>,
    },
}

fn format_path(path: &PathNode<'_>) -> String {
    let mut segments = Vec::new();
    let mut cur = path;
    while let PathNode::Segment { parent, segment } = cur {
        segments.push(*segment);
        cur = parent;
    }
    let mut out = String::from("$");
    for seg in segments.into_iter().rev() {
        match seg {
            PathSegment::Index(idx) => {
                let _ = write!(out, "[{idx}]");
            }
            PathSegment::Property(key) => {
                out.push('.');
                out.push_str(key);
            }
            PathSegment::PropertyName(key) => {
                let _ = write!(out, ".<propertyName:'{key}'>");
            }
        }
    }
    out
}

pub(super) fn validate_compiled(schema: &CompiledSchema, instance: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_node(
        schema,
        schema.root,
        instance,
        &PathNode::Root,
        0,
        &mut Some(&mut errors),
    );
    errors
}

fn validate_node(
    schema: &CompiledSchema,
    node_id: NodeId,
    instance: &Value,
    path: &PathNode<'_>,
    depth: usize,
    errors: &mut Option<&mut Vec<String>>,
) -> bool {
    if depth > MAX_VALIDATION_DEPTH {
        if let Some(errs) = errors.as_deref_mut() {
            errs.push(format!(
                "{}: maximum schema validation depth exceeded",
                format_path(path)
            ));
        }
        return false;
    }

    let obj = match &schema.nodes[node_id] {
        CompiledNode::Bool(true) => return true,
        CompiledNode::Bool(false) => {
            if let Some(errs) = errors.as_deref_mut() {
                errs.push(format!("{}: rejected by false schema", format_path(path)));
            }
            return false;
        }
        CompiledNode::Object(obj) => obj,
    };

    let mut valid = true;

    if let Some(target_id) = obj.ref_target
        && !validate_node(schema, target_id, instance, path, depth + 1, errors)
    {
        valid = false;
        if errors.is_none() {
            return false;
        }
    }

    if let Some(tc) = &obj.type_constraint
        && !tc.matches(instance)
    {
        if let Some(errs) = errors.as_deref_mut() {
            errs.push(format!(
                "{}: expected type {:?}, got {}",
                format_path(path),
                tc.names,
                value_type_name(instance)
            ));
            valid = false;
        } else {
            return false;
        }
    }

    if let Some(expected_const) = &obj.const_val
        && !json_equal(instance, expected_const)
    {
        if let Some(errs) = errors.as_deref_mut() {
            errs.push(format!(
                "{}: expected const {expected_const:?}, got {instance:?}",
                format_path(path)
            ));
            valid = false;
        } else {
            return false;
        }
    }

    if let Some(enum_vals) = &obj.enum_vals
        && !enum_vals.iter().any(|c| json_equal(instance, c))
    {
        if let Some(errs) = errors.as_deref_mut() {
            errs.push(format!(
                "{}: value {instance:?} not in enum {enum_vals:?}",
                format_path(path)
            ));
            valid = false;
        } else {
            return false;
        }
    }

    if let Some(s) = instance.as_str() {
        if obj.min_length.is_some() || obj.max_length.is_some() {
            let char_len = if s.is_ascii() {
                s.len() as u64
            } else {
                s.chars().count() as u64
            };
            if let Some(min_len) = obj.min_length
                && char_len < min_len
            {
                if let Some(errs) = errors.as_deref_mut() {
                    errs.push(format!(
                        "{}: string length {char_len} < minLength {min_len}",
                        format_path(path)
                    ));
                    valid = false;
                } else {
                    return false;
                }
            }
            if let Some(max_len) = obj.max_length
                && char_len > max_len
            {
                if let Some(errs) = errors.as_deref_mut() {
                    errs.push(format!(
                        "{}: string length {char_len} > maxLength {max_len}",
                        format_path(path)
                    ));
                    valid = false;
                } else {
                    return false;
                }
            }
        }
        if let Some(pat) = &obj.pattern
            && !pat.regex.is_match(s)
        {
            if let Some(errs) = errors.as_deref_mut() {
                errs.push(format!(
                    "{}: string '{s}' does not match pattern '{}'",
                    format_path(path),
                    pat.raw
                ));
                valid = false;
            } else {
                return false;
            }
        }
    }

    if let Value::Number(num) = instance {
        type BoundCheck<'a> = (&'static str, Option<&'a Number>, fn(Ordering) -> bool);
        let bounds: [BoundCheck<'_>; 4] = [
            ("minimum", obj.minimum.as_ref(), Ordering::is_lt),
            ("maximum", obj.maximum.as_ref(), Ordering::is_gt),
            (
                "exclusiveMinimum",
                obj.exclusive_minimum.as_ref(),
                Ordering::is_le,
            ),
            (
                "exclusiveMaximum",
                obj.exclusive_maximum.as_ref(),
                Ordering::is_ge,
            ),
        ];
        for (kw, bound, fail_ord) in bounds {
            if let Some(bound) = bound {
                match compare_numbers(num, bound) {
                    Ok(ord) if fail_ord(ord) => {
                        if let Some(errs) = errors.as_deref_mut() {
                            errs.push(format!(
                                "{}: value {num} violates {kw} {bound}",
                                format_path(path)
                            ));
                            valid = false;
                        } else {
                            return false;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if let Some(errs) = errors.as_deref_mut() {
                            errs.push(format!("{}: {kw}: {err}", format_path(path)));
                            valid = false;
                        } else {
                            return false;
                        }
                    }
                }
            }
        }
    }

    if let Some(items) = instance.as_array() {
        let len = items.len() as u64;
        if let Some(min_i) = obj.min_items
            && len < min_i
        {
            if let Some(errs) = errors.as_deref_mut() {
                errs.push(format!(
                    "{}: array length {len} < minItems {min_i}",
                    format_path(path)
                ));
                valid = false;
            } else {
                return false;
            }
        }
        if let Some(max_i) = obj.max_items
            && len > max_i
        {
            if let Some(errs) = errors.as_deref_mut() {
                errs.push(format!(
                    "{}: array length {len} > maxItems {max_i}",
                    format_path(path)
                ));
                valid = false;
            } else {
                return false;
            }
        }
        if obj.unique_items {
            for i in 0..items.len() {
                for j in (i + 1)..items.len() {
                    if json_equal(&items[i], &items[j]) {
                        if let Some(errs) = errors.as_deref_mut() {
                            errs.push(format!(
                                "{}: duplicate array items at indices {i} and {j}",
                                format_path(path)
                            ));
                            valid = false;
                            break;
                        } else {
                            return false;
                        }
                    }
                }
            }
        }
        if let Some(item_id) = obj.items {
            for (idx, item) in items.iter().enumerate() {
                let child_path = PathNode::Segment {
                    parent: path,
                    segment: PathSegment::Index(idx),
                };
                if !validate_node(schema, item_id, item, &child_path, depth + 1, errors) {
                    valid = false;
                    if errors.is_none() {
                        return false;
                    }
                }
            }
        }
    }

    if let Some(map) = instance.as_object() {
        for req_key in &obj.required {
            if !map.contains_key(req_key) {
                if let Some(errs) = errors.as_deref_mut() {
                    errs.push(format!(
                        "{}: missing required property '{req_key}'",
                        format_path(path)
                    ));
                    valid = false;
                } else {
                    return false;
                }
            }
        }

        let check_addl = matches!(
            obj.additional_properties,
            Some(AdditionalProperties::Forbid | AdditionalProperties::Schema(_))
        );
        if !obj.properties.is_empty() || check_addl {
            for (key, val) in map {
                if let Some(&prop_id) = obj.properties.get(key) {
                    let child_path = PathNode::Segment {
                        parent: path,
                        segment: PathSegment::Property(key),
                    };
                    if !validate_node(schema, prop_id, val, &child_path, depth + 1, errors) {
                        valid = false;
                        if errors.is_none() {
                            return false;
                        }
                    }
                } else if let Some(addl) = obj.additional_properties {
                    match addl {
                        AdditionalProperties::Allow => {}
                        AdditionalProperties::Forbid => {
                            if let Some(errs) = errors.as_deref_mut() {
                                errs.push(format!(
                                    "{}: unexpected additional property '{key}'",
                                    format_path(path)
                                ));
                                valid = false;
                            } else {
                                return false;
                            }
                        }
                        AdditionalProperties::Schema(sub_id) => {
                            let child_path = PathNode::Segment {
                                parent: path,
                                segment: PathSegment::Property(key),
                            };
                            if !validate_node(schema, sub_id, val, &child_path, depth + 1, errors) {
                                valid = false;
                                if errors.is_none() {
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(pn_id) = obj.property_names {
            for key in map.keys() {
                let key_val = Value::String(key.clone());
                let child_path = PathNode::Segment {
                    parent: path,
                    segment: PathSegment::PropertyName(key),
                };
                if !validate_node(schema, pn_id, &key_val, &child_path, depth + 1, errors) {
                    valid = false;
                    if errors.is_none() {
                        return false;
                    }
                }
            }
        }
    }

    if !obj.all_of.is_empty() {
        if let Some(errs) = errors.as_deref_mut() {
            for (idx, &sub_id) in obj.all_of.iter().enumerate() {
                let start = errs.len();
                validate_node(schema, sub_id, instance, path, depth + 1, &mut Some(errs));
                if errs.len() > start {
                    valid = false;
                    let prefix = format_path(path);
                    for err in &mut errs[start..] {
                        *err = format!("{prefix} (allOf[{idx}]): {err}");
                    }
                }
            }
        } else {
            for &sub_id in &obj.all_of {
                if !validate_node(schema, sub_id, instance, path, depth + 1, &mut None) {
                    return false;
                }
            }
        }
    }

    if !obj.any_of.is_empty()
        && !obj
            .any_of
            .iter()
            .any(|&sub_id| validate_node(schema, sub_id, instance, path, depth + 1, &mut None))
    {
        if let Some(errs) = errors.as_deref_mut() {
            errs.push(format!(
                "{}: instance did not match any branch in anyOf",
                format_path(path)
            ));
            valid = false;
        } else {
            return false;
        }
    }

    if !obj.one_of.is_empty() {
        let mut matched = 0usize;
        for &sub_id in &obj.one_of {
            if validate_node(schema, sub_id, instance, path, depth + 1, &mut None) {
                matched += 1;
                if errors.is_none() && matched > 1 {
                    return false;
                }
            }
        }
        if matched != 1 {
            if let Some(errs) = errors.as_deref_mut() {
                errs.push(format!(
                    "{}: instance matched {matched} branches in oneOf (expected exactly 1)",
                    format_path(path)
                ));
                valid = false;
            } else {
                return false;
            }
        }
    }

    if let Some(not_id) = obj.not
        && validate_node(schema, not_id, instance, path, depth + 1, &mut None)
    {
        if let Some(errs) = errors.as_deref_mut() {
            errs.push(format!(
                "{}: instance unexpectedly matched `not` schema",
                format_path(path)
            ));
            valid = false;
        } else {
            return false;
        }
    }

    valid
}
