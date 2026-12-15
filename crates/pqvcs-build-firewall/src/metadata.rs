//! Typed extraction of the cargo-metadata fields the firewall uses.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{self, JsonValue};
use crate::FirewallError;

pub(crate) const KIND_NORMAL: u8 = 1;
pub(crate) const KIND_BUILD: u8 = 2;
pub(crate) const KIND_DEV: u8 = 4;

#[derive(Debug, Clone)]
pub(crate) struct Metadata {
    pub(crate) packages: BTreeMap<String, Package>,
    pub(crate) workspace_members: BTreeSet<String>,
    pub(crate) nodes: BTreeMap<String, Node>,
}

#[derive(Debug, Clone)]
pub(crate) struct Package {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) manifest_path: String,
    pub(crate) source: Option<String>,
    pub(crate) license: Option<String>,
    pub(crate) dependencies: Vec<PackageDep>,
    pub(crate) features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub(crate) struct PackageDep {
    pub(crate) package: String,
    pub(crate) rename: Option<String>,
    pub(crate) req: String,
    pub(crate) source: Option<String>,
    pub(crate) kind: u8,
    pub(crate) optional: bool,
    pub(crate) uses_default_features: bool,
    pub(crate) features: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) deps: Vec<NodeDep>,
    pub(crate) features: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct NodeDep {
    pub(crate) name: String,
    pub(crate) pkg: String,
    pub(crate) kinds: u8,
}

fn shape(path: String, expected: &'static str) -> FirewallError {
    FirewallError::MetadataShape { path, expected }
}

fn required<'a>(
    value: &'a JsonValue,
    key: &str,
    path: &str,
) -> Result<&'a JsonValue, FirewallError> {
    value
        .get(key)
        .ok_or_else(|| shape(path.to_owned(), "present"))
}

fn string_field(value: &JsonValue, key: &str, path: &str) -> Result<String, FirewallError> {
    required(value, key, path)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| shape(path.to_owned(), "a string"))
}

fn bool_field(value: &JsonValue, key: &str, path: &str) -> Result<bool, FirewallError> {
    match required(value, key, path)? {
        JsonValue::Bool(value) => Ok(*value),
        _ => Err(shape(path.to_owned(), "a boolean")),
    }
}

fn array_field<'a>(
    value: &'a JsonValue,
    key: &str,
    path: &str,
) -> Result<&'a [JsonValue], FirewallError> {
    required(value, key, path)?
        .as_array()
        .ok_or_else(|| shape(path.to_owned(), "an array"))
}

fn string_array(value: &JsonValue, path: &str) -> Result<Vec<String>, FirewallError> {
    let mut out = Vec::new();
    let items = value
        .as_array()
        .ok_or_else(|| shape(path.to_owned(), "an array"))?;
    for (index, item) in items.iter().enumerate() {
        out.push(
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| shape(format!("{path}[{index}]"), "a string"))?,
        );
    }
    Ok(out)
}

fn nullable_string_field(
    value: &JsonValue,
    key: &str,
    path: &str,
) -> Result<Option<String>, FirewallError> {
    match required(value, key, path)? {
        JsonValue::Null => Ok(None),
        JsonValue::String(text) => Ok(Some(text.clone())),
        _ => Err(shape(path.to_owned(), "null or a string")),
    }
}

fn dep_kind(value: &JsonValue, path: &str) -> Result<u8, FirewallError> {
    match value {
        JsonValue::Null => Ok(KIND_NORMAL),
        JsonValue::String(kind) if kind == "build" => Ok(KIND_BUILD),
        JsonValue::String(kind) if kind == "dev" => Ok(KIND_DEV),
        _ => Err(shape(path.to_owned(), "null, build or dev")),
    }
}

fn package_dep(value: &JsonValue, index: usize) -> Result<PackageDep, FirewallError> {
    let base = format!("package.dependencies[{index}]");
    let name = string_field(value, "name", &format!("{base}.name"))?;
    let package = match value.get("package").and_then(JsonValue::as_str) {
        Some(actual) => actual.to_owned(),
        None => name.clone(),
    };
    let source = match value.get("source") {
        Some(JsonValue::String(s)) => Some(s.clone()),
        _ => None,
    };
    let rename = match value.get("rename") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(rename)) => Some(rename.clone()),
        Some(_) => return Err(shape(format!("{base}.rename"), "null or a string")),
    };
    let kind = dep_kind(
        required(value, "kind", &format!("{base}.kind"))?,
        &format!("{base}.kind"),
    )?;
    let features = value
        .get("features")
        .map(|v| string_array(v, &format!("{base}.features")))
        .transpose()?
        .unwrap_or_default();
    Ok(PackageDep {
        package,
        rename,
        req: string_field(value, "req", &format!("{base}.req"))?,
        source,
        kind,
        optional: bool_field(value, "optional", &format!("{base}.optional"))?,
        uses_default_features: bool_field(
            value,
            "uses_default_features",
            &format!("{base}.uses_default_features"),
        )?,
        features,
    })
}

fn package(value: &JsonValue, index: usize) -> Result<Package, FirewallError> {
    let base = format!("packages[{index}]");
    let mut dependencies = Vec::new();
    for (dep_index, dep) in array_field(value, "dependencies", &format!("{base}.dependencies"))?
        .iter()
        .enumerate()
    {
        dependencies.push(package_dep(dep, dep_index)?);
    }
    let mut features = BTreeMap::new();
    let feature_entries = required(value, "features", &format!("{base}.features"))?
        .as_object()
        .ok_or_else(|| shape(format!("{base}.features"), "an object"))?;
    for (feature, enables) in feature_entries {
        features.insert(
            feature.clone(),
            string_array(enables, &format!("{base}.features.{feature}"))?,
        );
    }
    Ok(Package {
        id: string_field(value, "id", &format!("{base}.id"))?,
        name: string_field(value, "name", &format!("{base}.name"))?,
        version: string_field(value, "version", &format!("{base}.version"))?,
        manifest_path: string_field(value, "manifest_path", &format!("{base}.manifest_path"))?,
        source: nullable_string_field(value, "source", &format!("{base}.source"))?,
        license: nullable_string_field(value, "license", &format!("{base}.license"))?,
        dependencies,
        features,
    })
}

fn node_dep(value: &JsonValue, path: &str) -> Result<NodeDep, FirewallError> {
    let mut kinds = 0;
    for (index, entry) in array_field(value, "dep_kinds", &format!("{path}.dep_kinds"))?
        .iter()
        .enumerate()
    {
        kinds |= dep_kind(
            required(entry, "kind", &format!("{path}.dep_kinds[{index}].kind"))?,
            &format!("{path}.dep_kinds[{index}].kind"),
        )?;
    }
    Ok(NodeDep {
        name: string_field(value, "name", &format!("{path}.name"))?,
        pkg: string_field(value, "pkg", &format!("{path}.pkg"))?,
        kinds,
    })
}

pub(crate) fn parse_metadata(input: &str) -> Result<Metadata, FirewallError> {
    let root = json::parse(input)?;
    let mut packages = BTreeMap::new();
    for (index, package_value) in array_field(&root, "packages", "packages")?
        .iter()
        .enumerate()
    {
        let parsed = package(package_value, index)?;
        packages.insert(parsed.id.clone(), parsed);
    }

    let mut workspace_members = BTreeSet::new();
    for (index, member) in array_field(&root, "workspace_members", "workspace_members")?
        .iter()
        .enumerate()
    {
        workspace_members.insert(
            member
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| shape(format!("workspace_members[{index}]"), "a string"))?,
        );
    }

    let resolve = required(&root, "resolve", "resolve")?;
    let mut nodes = BTreeMap::new();
    for (index, node) in array_field(resolve, "nodes", "resolve.nodes")?
        .iter()
        .enumerate()
    {
        let base = format!("resolve.nodes[{index}]");
        let id = string_field(node, "id", &format!("{base}.id"))?;
        let mut deps = Vec::new();
        for (dep_index, dep) in array_field(node, "deps", &format!("{base}.deps"))?
            .iter()
            .enumerate()
        {
            deps.push(node_dep(dep, &format!("{base}.deps[{dep_index}]"))?);
        }
        let features = string_array(
            required(node, "features", &format!("{base}.features"))?,
            &format!("{base}.features"),
        )?;
        nodes.insert(id, Node { deps, features });
    }

    Ok(Metadata {
        packages,
        workspace_members,
        nodes,
    })
}
