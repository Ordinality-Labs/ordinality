//! Typed extraction of the cargo-metadata fields the firewall uses.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::Parser;
use crate::FirewallError;

pub(crate) const KIND_NORMAL: u8 = 1;
pub(crate) const KIND_BUILD: u8 = 2;
pub(crate) const KIND_DEV: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Metadata {
    pub(crate) packages: BTreeMap<String, Package>,
    pub(crate) workspace_members: BTreeSet<String>,
    pub(crate) nodes: BTreeMap<String, Node>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) deps: Vec<NodeDep>,
    pub(crate) features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeDep {
    pub(crate) name: String,
    pub(crate) pkg: String,
    pub(crate) kinds: u8,
}

fn shape(path: String, expected: &'static str) -> FirewallError {
    FirewallError::MetadataShape { path, expected }
}

fn expect_string<F>(parser: &mut Parser<'_>, depth: usize, path: F) -> Result<String, FirewallError>
where
    F: FnOnce() -> String,
{
    if parser.peek_byte(depth)? == b'\"' {
        parser.parse_string_value(depth).map(|s| s.into_owned())
    } else {
        parser.skip_value(depth)?;
        Err(shape(path(), "a string"))
    }
}

fn expect_bool<F>(parser: &mut Parser<'_>, depth: usize, path: F) -> Result<bool, FirewallError>
where
    F: FnOnce() -> String,
{
    match parser.peek_byte(depth)? {
        b't' | b'f' => parser.parse_bool_value(depth),
        _ => {
            parser.skip_value(depth)?;
            Err(shape(path(), "a boolean"))
        }
    }
}

fn expect_nullable_string<F>(
    parser: &mut Parser<'_>,
    depth: usize,
    path: F,
) -> Result<Option<String>, FirewallError>
where
    F: FnOnce() -> String,
{
    match parser.peek_byte(depth)? {
        b'n' => {
            parser.parse_null_value(depth)?;
            Ok(None)
        }
        b'\"' => parser
            .parse_string_value(depth)
            .map(|s| Some(s.into_owned())),
        _ => {
            parser.skip_value(depth)?;
            Err(shape(path(), "null or a string"))
        }
    }
}

fn expect_dep_kind<F>(parser: &mut Parser<'_>, depth: usize, path: F) -> Result<u8, FirewallError>
where
    F: FnOnce() -> String,
{
    match parser.peek_byte(depth)? {
        b'n' => {
            parser.parse_null_value(depth)?;
            Ok(KIND_NORMAL)
        }
        b'\"' => {
            let kind = parser.parse_string_value(depth)?;
            match kind.as_ref() {
                "build" => Ok(KIND_BUILD),
                "dev" => Ok(KIND_DEV),
                _ => Err(shape(path(), "null, build or dev")),
            }
        }
        _ => {
            parser.skip_value(depth)?;
            Err(shape(path(), "null, build or dev"))
        }
    }
}

fn expect_string_array<F>(
    parser: &mut Parser<'_>,
    depth: usize,
    path: F,
) -> Result<Vec<String>, FirewallError>
where
    F: Fn() -> String,
{
    if parser.peek_byte(depth)? != b'[' {
        parser.skip_value(depth)?;
        return Err(shape(path(), "an array"));
    }
    let mut out = Vec::new();
    parser.visit_array(depth, |parser, index, child_depth| {
        let item = expect_string(parser, child_depth, || format!("{}[{index}]", path()))?;
        out.push(item);
        Ok(())
    })?;
    Ok(out)
}

fn parse_package_dep(
    parser: &mut Parser<'_>,
    depth: usize,
    index: usize,
) -> Result<PackageDep, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape(
            format!("package.dependencies[{index}].name"),
            "present",
        ));
    }

    let mut name: Option<String> = None;
    let mut package: Option<Option<String>> = None;
    let mut source: Option<Option<String>> = None;
    let mut rename: Option<Option<String>> = None;
    let mut kind: Option<u8> = None;
    let mut features: Option<Vec<String>> = None;
    let mut req: Option<String> = None;
    let mut optional: Option<bool> = None;
    let mut uses_default_features: Option<bool> = None;

    parser.visit_object(depth, |parser, key, child_depth| match key.as_ref() {
        "name" if name.is_none() => {
            name = Some(expect_string(parser, child_depth, || {
                format!("package.dependencies[{index}].name")
            })?);
            Ok(())
        }
        "package" if package.is_none() => {
            if parser.peek_byte(child_depth)? == b'\"' {
                package = Some(Some(parser.parse_string_value(child_depth)?.into_owned()));
            } else {
                parser.skip_value(child_depth)?;
                package = Some(None);
            }
            Ok(())
        }
        "source" if source.is_none() => {
            if parser.peek_byte(child_depth)? == b'\"' {
                source = Some(Some(parser.parse_string_value(child_depth)?.into_owned()));
            } else {
                parser.skip_value(child_depth)?;
                source = Some(None);
            }
            Ok(())
        }
        "rename" if rename.is_none() => {
            rename = Some(expect_nullable_string(parser, child_depth, || {
                format!("package.dependencies[{index}].rename")
            })?);
            Ok(())
        }
        "kind" if kind.is_none() => {
            kind = Some(expect_dep_kind(parser, child_depth, || {
                format!("package.dependencies[{index}].kind")
            })?);
            Ok(())
        }
        "features" if features.is_none() => {
            features = Some(expect_string_array(parser, child_depth, || {
                format!("package.dependencies[{index}].features")
            })?);
            Ok(())
        }
        "req" if req.is_none() => {
            req = Some(expect_string(parser, child_depth, || {
                format!("package.dependencies[{index}].req")
            })?);
            Ok(())
        }
        "optional" if optional.is_none() => {
            optional = Some(expect_bool(parser, child_depth, || {
                format!("package.dependencies[{index}].optional")
            })?);
            Ok(())
        }
        "uses_default_features" if uses_default_features.is_none() => {
            uses_default_features = Some(expect_bool(parser, child_depth, || {
                format!("package.dependencies[{index}].uses_default_features")
            })?);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    let name =
        name.ok_or_else(|| shape(format!("package.dependencies[{index}].name"), "present"))?;
    let package = package.flatten().unwrap_or(name);
    let kind =
        kind.ok_or_else(|| shape(format!("package.dependencies[{index}].kind"), "present"))?;
    let req = req.ok_or_else(|| shape(format!("package.dependencies[{index}].req"), "present"))?;
    let optional = optional
        .ok_or_else(|| shape(format!("package.dependencies[{index}].optional"), "present"))?;
    let uses_default_features = uses_default_features.ok_or_else(|| {
        shape(
            format!("package.dependencies[{index}].uses_default_features"),
            "present",
        )
    })?;

    Ok(PackageDep {
        package,
        rename: rename.flatten(),
        req,
        source: source.flatten(),
        kind,
        optional,
        uses_default_features,
        features: features.unwrap_or_default(),
    })
}

fn parse_package(
    parser: &mut Parser<'_>,
    depth: usize,
    index: usize,
) -> Result<Package, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape(format!("packages[{index}].dependencies"), "present"));
    }

    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut source: Option<Option<String>> = None;
    let mut license: Option<Option<String>> = None;
    let mut dependencies: Option<Vec<PackageDep>> = None;
    let mut features: Option<BTreeMap<String, Vec<String>>> = None;

    parser.visit_object(depth, |parser, key, child_depth| match key.as_ref() {
        "id" if id.is_none() => {
            id = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].id")
            })?);
            Ok(())
        }
        "name" if name.is_none() => {
            name = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].name")
            })?);
            Ok(())
        }
        "version" if version.is_none() => {
            version = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].version")
            })?);
            Ok(())
        }
        "manifest_path" if manifest_path.is_none() => {
            manifest_path = Some(expect_string(parser, child_depth, || {
                format!("packages[{index}].manifest_path")
            })?);
            Ok(())
        }
        "source" if source.is_none() => {
            source = Some(expect_nullable_string(parser, child_depth, || {
                format!("packages[{index}].source")
            })?);
            Ok(())
        }
        "license" if license.is_none() => {
            license = Some(expect_nullable_string(parser, child_depth, || {
                format!("packages[{index}].license")
            })?);
            Ok(())
        }
        "dependencies" if dependencies.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape(format!("packages[{index}].dependencies"), "an array"));
            }
            let mut deps = Vec::new();
            parser.visit_array(child_depth, |parser, dep_index, dep_depth| {
                deps.push(parse_package_dep(parser, dep_depth, dep_index)?);
                Ok(())
            })?;
            dependencies = Some(deps);
            Ok(())
        }
        "features" if features.is_none() => {
            if parser.peek_byte(child_depth)? != b'{' {
                parser.skip_value(child_depth)?;
                return Err(shape(format!("packages[{index}].features"), "an object"));
            }
            let mut map = BTreeMap::new();
            parser.visit_object(child_depth, |parser, feature, feat_depth| {
                let enables = expect_string_array(parser, feat_depth, || {
                    format!("packages[{index}].features.{feature}")
                })?;
                map.insert(feature.into_owned(), enables);
                Ok(())
            })?;
            features = Some(map);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    let dependencies =
        dependencies.ok_or_else(|| shape(format!("packages[{index}].dependencies"), "present"))?;
    let features =
        features.ok_or_else(|| shape(format!("packages[{index}].features"), "present"))?;
    let id = id.ok_or_else(|| shape(format!("packages[{index}].id"), "present"))?;
    let name = name.ok_or_else(|| shape(format!("packages[{index}].name"), "present"))?;
    let version = version.ok_or_else(|| shape(format!("packages[{index}].version"), "present"))?;
    let manifest_path = manifest_path
        .ok_or_else(|| shape(format!("packages[{index}].manifest_path"), "present"))?;
    let source = source.ok_or_else(|| shape(format!("packages[{index}].source"), "present"))?;
    let license = license.ok_or_else(|| shape(format!("packages[{index}].license"), "present"))?;

    Ok(Package {
        id,
        name,
        version,
        manifest_path,
        source,
        license,
        dependencies,
        features,
    })
}

fn parse_node_dep(
    parser: &mut Parser<'_>,
    depth: usize,
    node_index: usize,
    dep_index: usize,
) -> Result<NodeDep, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds"),
            "present",
        ));
    }

    let mut kinds: Option<u8> = None;
    let mut name: Option<String> = None;
    let mut pkg: Option<String> = None;

    parser.visit_object(depth, |parser, key, child_depth| match key.as_ref() {
        "dep_kinds" if kinds.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape(
                    format!("resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds"),
                    "an array",
                ));
            }
            let mut combined = 0_u8;
            parser.visit_array(child_depth, |parser, kind_index, entry_depth| {
                if parser.peek_byte(entry_depth)? != b'{' {
                    parser.skip_value(entry_depth)?;
                    return Err(shape(
                        format!(
                            "resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                        ),
                        "present",
                    ));
                }
                let mut entry_kind: Option<u8> = None;
                parser.visit_object(entry_depth, |parser, field, field_depth| {
                    if field.as_ref() == "kind" && entry_kind.is_none() {
                        entry_kind = Some(expect_dep_kind(parser, field_depth, || {
                            format!(
                                "resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                            )
                        })?);
                        Ok(())
                    } else {
                        parser.skip_value(field_depth)
                    }
                })?;
                let parsed_kind = entry_kind.ok_or_else(|| {
                    shape(
                        format!(
                            "resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                        ),
                        "present",
                    )
                })?;
                combined |= parsed_kind;
                Ok(())
            })?;
            kinds = Some(combined);
            Ok(())
        }
        "name" if name.is_none() => {
            name = Some(expect_string(parser, child_depth, || {
                format!("resolve.nodes[{node_index}].deps[{dep_index}].name")
            })?);
            Ok(())
        }
        "pkg" if pkg.is_none() => {
            pkg = Some(expect_string(parser, child_depth, || {
                format!("resolve.nodes[{node_index}].deps[{dep_index}].pkg")
            })?);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    let kinds = kinds.ok_or_else(|| {
        shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].dep_kinds"),
            "present",
        )
    })?;
    let name = name.ok_or_else(|| {
        shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].name"),
            "present",
        )
    })?;
    let pkg = pkg.ok_or_else(|| {
        shape(
            format!("resolve.nodes[{node_index}].deps[{dep_index}].pkg"),
            "present",
        )
    })?;

    Ok(NodeDep { name, pkg, kinds })
}

fn parse_resolve_nodes(
    parser: &mut Parser<'_>,
    depth: usize,
) -> Result<BTreeMap<String, Node>, FirewallError> {
    if parser.peek_byte(depth)? != b'{' {
        parser.skip_value(depth)?;
        return Err(shape("resolve.nodes".to_owned(), "present"));
    }

    let mut nodes: Option<BTreeMap<String, Node>> = None;
    parser.visit_object(depth, |parser, key, child_depth| {
        if key.as_ref() == "nodes" && nodes.is_none() {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape("resolve.nodes".to_owned(), "an array"));
            }
            let mut map = BTreeMap::new();
            parser.visit_array(child_depth, |parser, index, node_depth| {
                if parser.peek_byte(node_depth)? != b'{' {
                    parser.skip_value(node_depth)?;
                    return Err(shape(format!("resolve.nodes[{index}].id"), "present"));
                }
                let mut id: Option<String> = None;
                let mut deps: Option<Vec<NodeDep>> = None;
                let mut features: Option<Vec<String>> = None;
                parser.visit_object(node_depth, |parser, field, field_depth| {
                    match field.as_ref() {
                        "id" if id.is_none() => {
                            id = Some(expect_string(parser, field_depth, || {
                                format!("resolve.nodes[{index}].id")
                            })?);
                            Ok(())
                        }
                        "deps" if deps.is_none() => {
                            if parser.peek_byte(field_depth)? != b'[' {
                                parser.skip_value(field_depth)?;
                                return Err(shape(
                                    format!("resolve.nodes[{index}].deps"),
                                    "an array",
                                ));
                            }
                            let mut list = Vec::new();
                            parser.visit_array(field_depth, |parser, dep_index, dep_depth| {
                                list.push(parse_node_dep(parser, dep_depth, index, dep_index)?);
                                Ok(())
                            })?;
                            deps = Some(list);
                            Ok(())
                        }
                        "features" if features.is_none() => {
                            features = Some(expect_string_array(parser, field_depth, || {
                                format!("resolve.nodes[{index}].features")
                            })?);
                            Ok(())
                        }
                        _ => parser.skip_value(field_depth),
                    }
                })?;
                let id =
                    id.ok_or_else(|| shape(format!("resolve.nodes[{index}].id"), "present"))?;
                let deps =
                    deps.ok_or_else(|| shape(format!("resolve.nodes[{index}].deps"), "present"))?;
                let features = features
                    .ok_or_else(|| shape(format!("resolve.nodes[{index}].features"), "present"))?;
                map.insert(id, Node { deps, features });
                Ok(())
            })?;
            nodes = Some(map);
            Ok(())
        } else {
            parser.skip_value(child_depth)
        }
    })?;

    nodes.ok_or_else(|| shape("resolve.nodes".to_owned(), "present"))
}

pub(crate) fn parse_metadata(input: &str) -> Result<Metadata, FirewallError> {
    let mut parser = Parser::new(input)?;
    if parser.peek_byte(0)? != b'{' {
        parser.skip_value(0)?;
        parser.finish()?;
        return Err(shape("packages".to_owned(), "present"));
    }

    let mut packages: Option<BTreeMap<String, Package>> = None;
    let mut workspace_members: Option<BTreeSet<String>> = None;
    let mut nodes: Option<BTreeMap<String, Node>> = None;

    parser.visit_object(0, |parser, key, child_depth| match key.as_ref() {
        "packages" if packages.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape("packages".to_owned(), "an array"));
            }
            let mut map = BTreeMap::new();
            parser.visit_array(child_depth, |parser, index, pkg_depth| {
                let parsed = parse_package(parser, pkg_depth, index)?;
                map.insert(parsed.id.clone(), parsed);
                Ok(())
            })?;
            packages = Some(map);
            Ok(())
        }
        "workspace_members" if workspace_members.is_none() => {
            if parser.peek_byte(child_depth)? != b'[' {
                parser.skip_value(child_depth)?;
                return Err(shape("workspace_members".to_owned(), "an array"));
            }
            let mut members = BTreeSet::new();
            parser.visit_array(child_depth, |parser, index, item_depth| {
                let member =
                    expect_string(parser, item_depth, || format!("workspace_members[{index}]"))?;
                members.insert(member);
                Ok(())
            })?;
            workspace_members = Some(members);
            Ok(())
        }
        "resolve" if nodes.is_none() => {
            nodes = Some(parse_resolve_nodes(parser, child_depth)?);
            Ok(())
        }
        _ => parser.skip_value(child_depth),
    })?;

    parser.finish()?;

    let packages = packages.ok_or_else(|| shape("packages".to_owned(), "present"))?;
    let workspace_members =
        workspace_members.ok_or_else(|| shape("workspace_members".to_owned(), "present"))?;
    let nodes = nodes.ok_or_else(|| shape("resolve".to_owned(), "present"))?;

    Ok(Metadata {
        packages,
        workspace_members,
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{self, JsonValue};

    fn dom_field<'a>(
        value: &'a JsonValue,
        key: &str,
        path: &str,
    ) -> Result<&'a JsonValue, FirewallError> {
        value
            .get(key)
            .ok_or_else(|| shape(path.to_owned(), "present"))
    }

    fn dom_string(value: &JsonValue, path: &str) -> Result<String, FirewallError> {
        value
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| shape(path.to_owned(), "a string"))
    }

    fn dom_bool(value: &JsonValue, path: &str) -> Result<bool, FirewallError> {
        match value {
            JsonValue::Bool(b) => Ok(*b),
            _ => Err(shape(path.to_owned(), "a boolean")),
        }
    }

    fn dom_nullable_string(value: &JsonValue, path: &str) -> Result<Option<String>, FirewallError> {
        match value {
            JsonValue::Null => Ok(None),
            JsonValue::String(s) => Ok(Some(s.clone())),
            _ => Err(shape(path.to_owned(), "null or a string")),
        }
    }

    fn dom_dep_kind(value: &JsonValue, path: &str) -> Result<u8, FirewallError> {
        match value {
            JsonValue::Null => Ok(KIND_NORMAL),
            JsonValue::String(s) if s == "build" => Ok(KIND_BUILD),
            JsonValue::String(s) if s == "dev" => Ok(KIND_DEV),
            _ => Err(shape(path.to_owned(), "null, build or dev")),
        }
    }

    fn dom_string_array(value: &JsonValue, path: &str) -> Result<Vec<String>, FirewallError> {
        let items = value
            .as_array()
            .ok_or_else(|| shape(path.to_owned(), "an array"))?;
        let mut out = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            out.push(dom_string(item, &format!("{path}[{index}]"))?);
        }
        Ok(out)
    }

    fn parse_metadata_dom(input: &str) -> Result<Metadata, FirewallError> {
        let root = json::parse(input)?;
        let raw_packages = dom_field(&root, "packages", "packages")?
            .as_array()
            .ok_or_else(|| shape("packages".to_owned(), "an array"))?;
        let mut packages = BTreeMap::new();
        for (index, pkg) in raw_packages.iter().enumerate() {
            let mut dependencies = Vec::new();
            let raw_deps = dom_field(
                pkg,
                "dependencies",
                &format!("packages[{index}].dependencies"),
            )?
            .as_array()
            .ok_or_else(|| shape(format!("packages[{index}].dependencies"), "an array"))?;
            for (dep_index, dep) in raw_deps.iter().enumerate() {
                let name = dom_string(
                    dom_field(
                        dep,
                        "name",
                        &format!("package.dependencies[{dep_index}].name"),
                    )?,
                    &format!("package.dependencies[{dep_index}].name"),
                )?;
                let package = dep
                    .get("package")
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or(name);
                let source = dep
                    .get("source")
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned);
                let rename = match dep.get("rename") {
                    Some(v) => dom_nullable_string(
                        v,
                        &format!("package.dependencies[{dep_index}].rename"),
                    )?,
                    None => None,
                };
                let kind = dom_dep_kind(
                    dom_field(
                        dep,
                        "kind",
                        &format!("package.dependencies[{dep_index}].kind"),
                    )?,
                    &format!("package.dependencies[{dep_index}].kind"),
                )?;
                let features = match dep.get("features") {
                    Some(v) => {
                        dom_string_array(v, &format!("package.dependencies[{dep_index}].features"))?
                    }
                    None => Vec::new(),
                };
                let req = dom_string(
                    dom_field(
                        dep,
                        "req",
                        &format!("package.dependencies[{dep_index}].req"),
                    )?,
                    &format!("package.dependencies[{dep_index}].req"),
                )?;
                let optional = dom_bool(
                    dom_field(
                        dep,
                        "optional",
                        &format!("package.dependencies[{dep_index}].optional"),
                    )?,
                    &format!("package.dependencies[{dep_index}].optional"),
                )?;
                let uses_default_features = dom_bool(
                    dom_field(
                        dep,
                        "uses_default_features",
                        &format!("package.dependencies[{dep_index}].uses_default_features"),
                    )?,
                    &format!("package.dependencies[{dep_index}].uses_default_features"),
                )?;
                dependencies.push(PackageDep {
                    package,
                    rename,
                    req,
                    source,
                    kind,
                    optional,
                    uses_default_features,
                    features,
                });
            }

            let raw_features = dom_field(pkg, "features", &format!("packages[{index}].features"))?
                .as_object()
                .ok_or_else(|| shape(format!("packages[{index}].features"), "an object"))?;
            let mut features = BTreeMap::new();
            for (feature, enables) in raw_features {
                features.insert(
                    feature.clone(),
                    dom_string_array(enables, &format!("packages[{index}].features.{feature}"))?,
                );
            }

            let parsed = Package {
                id: dom_string(
                    dom_field(pkg, "id", &format!("packages[{index}].id"))?,
                    &format!("packages[{index}].id"),
                )?,
                name: dom_string(
                    dom_field(pkg, "name", &format!("packages[{index}].name"))?,
                    &format!("packages[{index}].name"),
                )?,
                version: dom_string(
                    dom_field(pkg, "version", &format!("packages[{index}].version"))?,
                    &format!("packages[{index}].version"),
                )?,
                manifest_path: dom_string(
                    dom_field(
                        pkg,
                        "manifest_path",
                        &format!("packages[{index}].manifest_path"),
                    )?,
                    &format!("packages[{index}].manifest_path"),
                )?,
                source: dom_nullable_string(
                    dom_field(pkg, "source", &format!("packages[{index}].source"))?,
                    &format!("packages[{index}].source"),
                )?,
                license: dom_nullable_string(
                    dom_field(pkg, "license", &format!("packages[{index}].license"))?,
                    &format!("packages[{index}].license"),
                )?,
                dependencies,
                features,
            };
            packages.insert(parsed.id.clone(), parsed);
        }

        let raw_members = dom_field(&root, "workspace_members", "workspace_members")?
            .as_array()
            .ok_or_else(|| shape("workspace_members".to_owned(), "an array"))?;
        let mut workspace_members = BTreeSet::new();
        for (index, item) in raw_members.iter().enumerate() {
            workspace_members.insert(dom_string(item, &format!("workspace_members[{index}]"))?);
        }

        let resolve = dom_field(&root, "resolve", "resolve")?;
        let raw_nodes = dom_field(resolve, "nodes", "resolve.nodes")?
            .as_array()
            .ok_or_else(|| shape("resolve.nodes".to_owned(), "an array"))?;
        let mut nodes = BTreeMap::new();
        for (index, node) in raw_nodes.iter().enumerate() {
            let id = dom_string(
                dom_field(node, "id", &format!("resolve.nodes[{index}].id"))?,
                &format!("resolve.nodes[{index}].id"),
            )?;
            let raw_deps = dom_field(node, "deps", &format!("resolve.nodes[{index}].deps"))?
                .as_array()
                .ok_or_else(|| shape(format!("resolve.nodes[{index}].deps"), "an array"))?;
            let mut deps = Vec::with_capacity(raw_deps.len());
            for (dep_index, dep) in raw_deps.iter().enumerate() {
                let raw_kinds = dom_field(
                    dep,
                    "dep_kinds",
                    &format!("resolve.nodes[{index}].deps[{dep_index}].dep_kinds"),
                )?
                .as_array()
                .ok_or_else(|| {
                    shape(
                        format!("resolve.nodes[{index}].deps[{dep_index}].dep_kinds"),
                        "an array",
                    )
                })?;
                let mut kinds = 0_u8;
                for (kind_index, entry) in raw_kinds.iter().enumerate() {
                    let path = format!(
                        "resolve.nodes[{index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                    );
                    kinds |= dom_dep_kind(dom_field(entry, "kind", &path)?, &path)?;
                }
                deps.push(NodeDep {
                    name: dom_string(
                        dom_field(
                            dep,
                            "name",
                            &format!("resolve.nodes[{index}].deps[{dep_index}].name"),
                        )?,
                        &format!("resolve.nodes[{index}].deps[{dep_index}].name"),
                    )?,
                    pkg: dom_string(
                        dom_field(
                            dep,
                            "pkg",
                            &format!("resolve.nodes[{index}].deps[{dep_index}].pkg"),
                        )?,
                        &format!("resolve.nodes[{index}].deps[{dep_index}].pkg"),
                    )?,
                    kinds,
                });
            }
            let features = dom_string_array(
                dom_field(
                    node,
                    "features",
                    &format!("resolve.nodes[{index}].features"),
                )?,
                &format!("resolve.nodes[{index}].features"),
            )?;
            nodes.insert(id, Node { deps, features });
        }

        Ok(Metadata {
            packages,
            workspace_members,
            nodes,
        })
    }

    fn err_variant(err: &FirewallError) -> &'static str {
        match err {
            FirewallError::Json { .. } => "MetadataJson",
            FirewallError::MetadataShape { .. } => "MetadataShape",
            _ => "Other",
        }
    }

    #[test]
    fn streaming_parse_metadata_matches_dom_on_rich_valid_inputs() {
        let rich = r#"{
            "version": 1,
            "target_directory": "/tmp/target",
            "workspace_root": "/repo",
            "metadata": {"nested": [1, -2.5e+3, true, false, null, "escaped\n\t\"\\\/\u0041\uD83D\uDE00"]},
            "packages": [
                {
                    "id": "path+file:///repo/crates/a#0.1.0",
                    "name": "a",
                    "name": "ignored-duplicate-name",
                    "version": "0.1.0",
                    "manifest_path": "/repo/crates/a/Cargo.toml",
                    "source": null,
                    "license": "Apache-2.0 OR MIT",
                    "targets": [{"kind": ["lib"], "crate_types": ["lib"], "name": "a", "src_path": "/repo/crates/a/src/lib.rs"}],
                    "authors": ["Alice <alice@example.com>"],
                    "description": "escaped \"quote\" and unicode \u00e9",
                    "dependencies": [
                        {
                            "name": "b_alias",
                            "package": "b",
                            "rename": "b_alias",
                            "req": "=1.2.3",
                            "source": "registry+https://github.com/rust-lang/crates.io-index",
                            "kind": null,
                            "optional": true,
                            "uses_default_features": false,
                            "features": ["f1", "f2"],
                            "target": "cfg(unix)"
                        },
                        {
                            "name": "c",
                            "req": "=0.2.0",
                            "kind": "build",
                            "optional": false,
                            "uses_default_features": true
                        },
                        {
                            "name": "d",
                            "package": null,
                            "source": null,
                            "rename": null,
                            "req": "=0.3.0",
                            "kind": "dev",
                            "optional": false,
                            "uses_default_features": true,
                            "features": []
                        }
                    ],
                    "features": {
                        "default": ["old"],
                        "default": ["dep:b_alias", "b_alias?/f1"],
                        "extra": ["a\nb"]
                    }
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#b@1.2.3",
                    "name": "b",
                    "version": "1.2.3",
                    "manifest_path": "/cargo/b/Cargo.toml",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "license": null,
                    "dependencies": [],
                    "features": {"f1": [], "f2": []}
                }
            ],
            "workspace_members": ["path+file:///repo/crates/a#0.1.0"],
            "resolve": {
                "root": null,
                "nodes": [
                    {
                        "id": "path+file:///repo/crates/a#0.1.0",
                        "dependencies": ["registry+https://github.com/rust-lang/crates.io-index#b@1.2.3"],
                        "deps": [
                            {
                                "name": "b_alias",
                                "pkg": "registry+https://github.com/rust-lang/crates.io-index#b@1.2.3",
                                "dep_kinds": [
                                    {"kind": null, "target": null},
                                    {"kind": "build", "target": "cfg(unix)"}
                                ]
                            }
                        ],
                        "features": ["default"]
                    }
                ]
            }
        }"#;

        let streamed = parse_metadata(rich).expect("streamed parse must succeed");
        let dom = parse_metadata_dom(rich).expect("dom parse must succeed");
        assert_eq!(streamed, dom);
    }

    #[test]
    fn streaming_parse_metadata_matches_dom_error_variants_on_malformed_and_invalid_shapes() {
        let too_deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
        let deep_ignored = format!(
            r#"{{"ignored": {too_deep}, "packages": [], "workspace_members": [], "resolve": {{"nodes": []}}}}"#
        );

        let malformed_cases: Vec<&str> = vec![
            "",
            "{",
            r#"{"packages": [], "workspace_members": [], "resolve": {"nodes": []}} trailing"#,
            r#"{"packages": ["\uZZZZ"], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"ignored": "\uD800", "packages": [], "workspace_members": [], "resolve": {"nodes": []}}"#,
            "{\"ignored\": \"bad\x01ctrl\", \"packages\": [], \"workspace_members\": [], \"resolve\": {\"nodes\": []}}",
            r#"{"ignored": [1, 2,], "packages": [], "workspace_members": [], "resolve": {"nodes": []}}"#,
            &too_deep,
            &deep_ignored,
        ];

        for case in malformed_cases {
            let streamed = parse_metadata(case);
            let dom = parse_metadata_dom(case);
            assert!(
                streamed.is_err(),
                "expected error for malformed case: {case}"
            );
            assert!(
                dom.is_err(),
                "expected dom error for malformed case: {case}"
            );
            assert_eq!(
                err_variant(streamed.as_ref().unwrap_err()),
                err_variant(dom.as_ref().unwrap_err()),
                "error variant mismatch on malformed case: {case}"
            );
            assert_eq!(err_variant(streamed.as_ref().unwrap_err()), "MetadataJson");
        }

        let shape_cases = [
            "[]",
            "123",
            "null",
            "{}",
            r#"{"packages": {}, "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [], "workspace_members": [1], "resolve": {"nodes": []}}"#,
            r#"{"packages": [], "workspace_members": [], "resolve": []}"#,
            r#"{"packages": [], "workspace_members": [], "resolve": {"nodes": {}}}"#,
            r#"{"packages": [1], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": {}, "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": [], "features": []}], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": 42, "license": null, "dependencies": [], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": false, "dependencies": [], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": [{"name": "b", "req": "=1.0.0", "kind": "unknown", "optional": false, "uses_default_features": true}], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": [{"name": "b", "req": "=1.0.0", "kind": null, "optional": "yes", "uses_default_features": true}], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
            r#"{"packages": [], "workspace_members": [], "resolve": {"nodes": [{"id": "a", "deps": [{"name": "b", "pkg": "b", "dep_kinds": [{"kind": "other"}]}], "features": []}]}}"#,
        ];

        for case in shape_cases {
            let streamed = parse_metadata(case);
            let dom = parse_metadata_dom(case);
            assert!(streamed.is_err(), "expected error for shape case: {case}");
            assert!(dom.is_err(), "expected dom error for shape case: {case}");
            assert_eq!(
                err_variant(streamed.as_ref().unwrap_err()),
                err_variant(dom.as_ref().unwrap_err()),
                "error variant mismatch on shape case: {case}"
            );
            assert_eq!(err_variant(streamed.as_ref().unwrap_err()), "MetadataShape");
        }
    }
}
