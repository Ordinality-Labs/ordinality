//! Strict extraction of package pins from `Cargo.lock`.

use std::collections::BTreeMap;

use crate::policy::PackageKey;
use crate::qualification::QualificationRefusal;
use crate::toml_input::{
    bracket_delta, parse_integer, parse_string, strip_comment, unquote_key, TomlInputError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockedPackage {
    pub(crate) source: Option<String>,
    pub(crate) checksum: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CargoLock {
    pub(crate) packages: BTreeMap<PackageKey, LockedPackage>,
}

fn malformed(line: usize, kind: &'static str) -> QualificationRefusal {
    QualificationRefusal::MalformedLock { line, kind }
}

fn toml_error(error: TomlInputError) -> QualificationRefusal {
    malformed(error.line, error.kind)
}

#[derive(Debug, Default)]
struct PackageBuilder {
    line: usize,
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    source_seen: bool,
    checksum: Option<String>,
    checksum_seen: bool,
    dependencies_seen: bool,
}

impl PackageBuilder {
    fn new(line: usize) -> Self {
        Self {
            line,
            ..Self::default()
        }
    }

    fn finish(self) -> Result<(PackageKey, LockedPackage), QualificationRefusal> {
        let line = self.line;
        let name = self
            .name
            .ok_or_else(|| malformed(line, "package is missing name"))?;
        let version = self
            .version
            .ok_or_else(|| malformed(line, "package is missing version"))?;
        Ok((
            (name, version),
            LockedPackage {
                source: self.source,
                checksum: self.checksum,
            },
        ))
    }
}

fn finish_package(
    builder: &mut Option<PackageBuilder>,
    packages: &mut BTreeMap<PackageKey, LockedPackage>,
) -> Result<(), QualificationRefusal> {
    if let Some(builder) = builder.take() {
        let line = builder.line;
        let (key, package) = builder.finish()?;
        if packages.insert(key.clone(), package).is_some() {
            return Err(QualificationRefusal::DuplicateLockedPackage {
                name: key.0,
                version: key.1,
            });
        }
        if line == 0 {
            return Err(malformed(line, "invalid package line"));
        }
    }
    Ok(())
}

/// Parses the lockfile package entries. Dependency arrays are only balanced,
/// not interpreted: qualification pins whole packages, not lockfile edge text.
pub(crate) fn parse_cargo_lock(input: &str) -> Result<CargoLock, QualificationRefusal> {
    let mut lock_version = None;
    let mut packages = BTreeMap::new();
    let mut builder: Option<PackageBuilder> = None;
    let mut dependency_depth = 0_i32;

    for (line_index, raw) in input.lines().enumerate() {
        let line_number = line_index.saturating_add(1);
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }

        if dependency_depth > 0 {
            dependency_depth = dependency_depth.saturating_add(bracket_delta(line));
            if dependency_depth > 0 {
                continue;
            }
            if dependency_depth < 0 {
                return Err(malformed(line_number, "unbalanced dependency array"));
            }
            continue;
        }

        if line == "[[package]]" {
            finish_package(&mut builder, &mut packages)?;
            builder = Some(PackageBuilder::new(line_number));
            continue;
        }
        if line.starts_with('[') {
            return Err(malformed(line_number, "unknown lockfile section"));
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(malformed(line_number, "expected key = value"));
        };
        let key = unquote_key(raw_key);
        if builder.is_none() {
            if key != "version" {
                return Err(malformed(line_number, "unknown top-level lockfile key"));
            }
            if lock_version.is_some() {
                return Err(malformed(line_number, "duplicate lockfile version"));
            }
            lock_version = Some(parse_integer(raw_value, line_number).map_err(toml_error)?);
            continue;
        }
        let Some(current) = builder.as_mut() else {
            return Err(malformed(line_number, "package key outside package"));
        };
        match key.as_str() {
            "name" => {
                if current.name.is_some() {
                    return Err(malformed(line_number, "duplicate package name"));
                }
                current.name = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "version" => {
                if current.version.is_some() {
                    return Err(malformed(line_number, "duplicate package version"));
                }
                current.version = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "source" => {
                if current.source_seen {
                    return Err(malformed(line_number, "duplicate package source"));
                }
                current.source_seen = true;
                current.source = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "checksum" => {
                if current.checksum_seen {
                    return Err(malformed(line_number, "duplicate package checksum"));
                }
                current.checksum_seen = true;
                current.checksum = Some(parse_string(raw_value, line_number).map_err(toml_error)?);
            }
            "dependencies" => {
                if current.dependencies_seen {
                    return Err(malformed(line_number, "duplicate package dependencies"));
                }
                current.dependencies_seen = true;
                let depth = bracket_delta(raw_value);
                if depth < 0 || !raw_value.trim_start().starts_with('[') {
                    return Err(malformed(line_number, "malformed dependency array"));
                }
                dependency_depth = depth;
            }
            _ => return Err(malformed(line_number, "unknown lockfile package key")),
        }
    }
    if dependency_depth != 0 {
        return Err(malformed(0, "unterminated dependency array"));
    }
    finish_package(&mut builder, &mut packages)?;
    if lock_version != Some(4) {
        return Err(QualificationRefusal::LockfileVersion {
            actual: lock_version.unwrap_or(0),
        });
    }
    if packages.is_empty() {
        return Err(malformed(0, "lockfile has no packages"));
    }
    Ok(CargoLock { packages })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_package_pins_and_skips_dependency_arrays() {
        let input = "version = 4\n\n[[package]]\nname = \"hex\"\nversion = \"0.4.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\ndependencies = [\n \"serde\",\n]\n";
        let parsed = parse_cargo_lock(input).unwrap();
        let key = ("hex".to_owned(), "0.4.3".to_owned());
        assert_eq!(
            parsed.packages.get(&key).unwrap().checksum.as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn rejects_duplicate_package_entries() {
        let one = "name = \"a\"\nversion = \"1\"\n";
        let input = format!("version = 4\n[[package]]\n{one}\n[[package]]\n{one}");
        assert!(matches!(
            parse_cargo_lock(&input),
            Err(QualificationRefusal::DuplicateLockedPackage { .. })
        ));
    }
}
