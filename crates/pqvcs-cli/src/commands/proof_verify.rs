//! Offline proof verification command.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_server_core::change_proof::{
    evaluate_at, missing_dependencies, IncompleteProof, MissingDependency, PccRefusal,
    ProofEnvelope, ProofVerdict, RefusalCode,
};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use crate::error::CliError;
use crate::json::Json;

/// Arguments for the proof verifier.
#[derive(Debug, Args)]
pub struct ProofVerifyArgs {
    /// Canonical .ocp proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path.
    #[arg(long = "repo")]
    pub repo: Option<PathBuf>,
    /// Explicit read-only content-addressed object root.
    #[arg(long = "object-root", value_name = "PATH")]
    pub object_roots: Vec<PathBuf>,
    /// Logical evaluation time for warrant predicates.
    #[arg(long)]
    pub evaluation_time: Option<u64>,
    /// Emit the stable JSON result projection.
    #[arg(long)]
    pub json: bool,
}

const CONTRACT: &str = "pqvcs/read-only-verifier-contract/v1";
const RESULT_SCHEMA: &str = "pqvcs/proof-verify-result/v1";
const REFUSAL_SCHEMA: &str = "pqvcs/proof-refusal/v1";
const INCOMPLETE_SCHEMA: &str = "pqvcs/proof-incomplete/v1";

fn budget_json() -> Json {
    Json::Object(vec![
        ("max_bytes", Json::Number(268_435_456)),
        ("max_framed_items", Json::Number(65_536)),
        ("max_paths", Json::Number(4_096)),
        ("max_objects", Json::Number(4_096)),
        ("max_path_bytes", Json::Number(4_096)),
        ("max_path_segment_bytes", Json::Number(255)),
        ("max_nesting", Json::Number(32)),
        ("max_proof_path_nodes", Json::Number(64)),
        ("max_proof_work", Json::Number(65_536)),
    ])
}

fn input_json() -> Json {
    Json::Object(vec![
        ("format", Json::text("pqvcs/change-proof/v1")),
        ("canonical", Json::Bool(true)),
        (
            "digest_basis",
            Json::text("pqvcs/change-proof/envelope-transport-digest/v1"),
        ),
    ])
}

fn evidence(status: &str) -> Json {
    Json::Object(vec![("status", Json::text(status))])
}

fn evidence_map(statuses: [&str; 8]) -> Json {
    Json::Object(vec![
        ("repository", evidence(statuses[0])),
        ("proposal", evidence(statuses[1])),
        ("policy", evidence(statuses[2])),
        ("warrant", evidence(statuses[3])),
        ("authorization", evidence(statuses[4])),
        ("integration", evidence(statuses[5])),
        ("durability", evidence(statuses[6])),
        ("publication", evidence(statuses[7])),
    ])
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn digest(bytes: &[u8; 48]) -> Json {
    Json::text(format!("sha384:{}", hex(bytes)))
}

fn missing_json(missing: &BTreeSet<MissingDependency>) -> Json {
    Json::Array(
        missing
            .iter()
            .map(|item| match item {
                MissingDependency::Object { field, object_id } => Json::Object(vec![
                    ("category", Json::text("object")),
                    ("field", Json::text(*field)),
                    ("object_id", Json::text(hex(object_id))),
                ]),
                MissingDependency::CapsuleSection(section) => Json::Object(vec![
                    ("category", Json::text("capsule-section")),
                    ("section", Json::Number(*section)),
                ]),
                other => Json::Object(vec![("category", Json::text(other.category()))]),
            })
            .collect(),
    )
}

fn incomplete_output(incomplete: &IncompleteProof, evaluation_time: Option<u64>) -> String {
    Json::Object(vec![
        ("schema", Json::text(INCOMPLETE_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(false)),
        ("status", Json::text("incomplete")),
        ("code", Json::text("ERR_PCC_MISSING_OBJECT")),
        ("field", Json::text("proof.evidence")),
        ("path", Json::Null),
        ("next_action", Json::text("supply-evidence-object")),
        ("evidence", evidence_map(["not_checked"; 8])),
        ("missing_dependencies", missing_json(&incomplete.missing)),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
        ("offset", Json::Null),
    ])
    .render()
        + "\n"
}

fn refusal_output(
    refusal: &pqvcs_server_core::change_proof::PccRefusal,
    evaluation_time: Option<u64>,
) -> String {
    let mut statuses = ["not_checked"; 8];
    let category = if refusal.field.starts_with("repository.") {
        0
    } else if refusal.field.starts_with("proposal.") {
        1
    } else if refusal.field.starts_with("policy.") {
        2
    } else if refusal.field.starts_with("warrant.") {
        3
    } else if refusal.field.starts_with("authorization.") {
        4
    } else if refusal.field.starts_with("integration.") {
        5
    } else if refusal.field.starts_with("durability.") {
        6
    } else if refusal.field.starts_with("publication.") {
        7
    } else {
        0
    };
    for status in statuses.iter_mut().take(category) {
        *status = "verified";
    }
    if let Some(status) = statuses.get_mut(category) {
        *status = "refused";
    }
    Json::Object(vec![
        ("schema", Json::text(REFUSAL_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(false)),
        ("status", Json::text("refused")),
        ("code", Json::text(refusal.code_str())),
        ("field", Json::text(refusal.field)),
        (
            "path",
            refusal
                .path
                .as_ref()
                .map_or(Json::Null, |path| Json::text(String::from_utf8_lossy(path))),
        ),
        ("next_action", Json::text(refusal.next_action())),
        ("evidence", evidence_map(statuses)),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
        (
            "offset",
            refusal
                .offset
                .map_or(Json::Null, |offset| Json::Number(offset as u64)),
        ),
    ])
    .render()
        + "\n"
}

fn accepted_output(
    digests: &pqvcs_server_core::change_proof::ProofDigests,
    evaluation_time: Option<u64>,
) -> String {
    Json::Object(vec![
        ("schema", Json::text(RESULT_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(true)),
        ("status", Json::text("accepted")),
        ("code", Json::text("OK")),
        ("proof_digest", digest(&digests.change_proof_envelope)),
        ("capsule_digest", digest(&digests.capsule)),
        ("evidence", evidence_map(["verified"; 8])),
        (
            "verifier_status",
            Json::Object(vec![
                ("integrity", Json::text("verified")),
                ("authorization", Json::text("verified")),
                ("witness_quorum", Json::text("not_required")),
            ]),
        ),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
    ])
    .render()
        + "\n"
}

const MAX_OBJECT_ROOT_DEPTH: usize = 16;
const MAX_OBJECT_ROOT_ENTRIES: usize = 4_096;
const MAX_OBJECT_BYTES: u64 = 256 << 20;

fn refusal_error(refusal: &PccRefusal, evaluation_time: Option<u64>, json: bool) -> CliError {
    let output = if json {
        refusal_output(refusal, evaluation_time)
    } else {
        format!(
            "proof refused: {} at {}\n",
            refusal.code_str(),
            refusal.field
        )
    };
    CliError::ProofVerify {
        output,
        exit_code: 1,
    }
}

fn incomplete_error(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    json: bool,
) -> CliError {
    let output = if json {
        incomplete_output(incomplete, evaluation_time)
    } else {
        "proof incomplete: supply the missing evidence\n".to_owned()
    };
    CliError::ProofVerify {
        output,
        exit_code: 2,
    }
}

#[cfg(unix)]
fn open_regular_file(path: &Path) -> io::Result<File> {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, open, Mode, OFlags};

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    let file = require_regular(file, metadata.is_file())?;
    let flags = fcntl_getfl(&file)?;
    if flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&file, flags.difference(OFlags::NONBLOCK))?;
    }
    Ok(file)
}

#[cfg(windows)]
fn open_regular_file(path: &Path) -> io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    require_regular(
        file,
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
    )
}

fn require_regular(file: File, regular: bool) -> io::Result<File> {
    if regular {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}

fn read_bounded_bundle(
    path: &Path,
    max_bytes: usize,
    evaluation_time: Option<u64>,
    json: bool,
) -> Result<Vec<u8>, CliError> {
    let file = open_regular_file(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if metadata.len() > max_bytes_u64 {
        return Err(refusal_error(
            &PccRefusal::new(RefusalCode::PccResourceLimit, "envelope.bytes"),
            evaluation_time,
            json,
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > max_bytes {
        return Err(refusal_error(
            &PccRefusal::new(RefusalCode::PccResourceLimit, "envelope.bytes"),
            evaluation_time,
            json,
        ));
    }
    Ok(bytes)
}

fn validate_read_only(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
    }
    let _ = fs::read_dir(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn required_object_ids(envelope: &ProofEnvelope) -> BTreeSet<[u8; 48]> {
    missing_dependencies(envelope, &BTreeSet::new())
        .into_iter()
        .filter_map(|dep| match dep {
            MissingDependency::Object { object_id, .. } => <[u8; 48]>::try_from(object_id).ok(),
            _ => None,
        })
        .collect()
}

fn decode_sha384_hex(name: &str) -> Option<[u8; 48]> {
    if name.len() != 96 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 48];
    let (pairs, _) = name.as_bytes().as_chunks::<2>();
    for (slot, &[high_byte, low_byte]) in out.iter_mut().zip(pairs.iter()) {
        let high = (high_byte as char).to_digit(16)?;
        let low = (low_byte as char).to_digit(16)?;
        *slot = ((high << 4) | low) as u8;
    }
    Some(out)
}

fn decode_sharded_sha384(parent_name: Option<&str>, file_name: &str) -> Option<[u8; 48]> {
    let shard = parent_name?;
    if shard.len() != 2 || file_name.len() != 94 {
        return None;
    }
    let mut combined = String::with_capacity(96);
    combined.push_str(shard);
    combined.push_str(file_name);
    decode_sha384_hex(&combined)
}

fn candidate_without_symlinks(root: &Path, relative: &[&str]) -> io::Result<Option<PathBuf>> {
    let mut current = root.to_path_buf();
    for part in relative {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(None);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
    }
    Ok(Some(current))
}

#[cfg(unix)]
fn is_symlink_loop(err: &io::Error) -> bool {
    rustix::io::Errno::from_io_error(err) == Some(rustix::io::Errno::LOOP)
}

#[cfg(not(unix))]
fn is_symlink_loop(_err: &io::Error) -> bool {
    false
}

fn verify_object_file(path: &Path, expected_id: &[u8; 48], max_bytes: u64) -> io::Result<bool> {
    let file = match open_regular_file(path) {
        Ok(file) => file,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) || is_symlink_loop(&err) =>
        {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    if file.metadata()?.len() > max_bytes {
        return Ok(false);
    }
    let mut bounded = file.take(max_bytes.saturating_add(1));
    let (digest, total) = HashAlgorithm::Sha384.digest_reader(&mut bounded)?;
    Ok(total <= max_bytes && digest.as_slice() == expected_id.as_slice())
}

fn find_targeted_object(
    root: &Path,
    object_id: &[u8; 48],
    max_bytes: u64,
) -> Result<bool, CliError> {
    let hex_id = hex(object_id);
    let Some((shard, rest)) = hex_id.split_at_checked(2) else {
        return Ok(false);
    };
    let layouts: [&[&str]; 4] = [
        &["objects", "sha384", shard, rest],
        &["sha384", shard, rest],
        &[shard, rest],
        &[hex_id.as_str()],
    ];
    for relative in layouts {
        let candidate =
            candidate_without_symlinks(root, relative).map_err(|source| CliError::Io {
                path: root.to_path_buf(),
                source,
            })?;
        if let Some(path) = candidate {
            if verify_object_file(&path, object_id, max_bytes)
                .map_err(|source| CliError::Io { path, source })?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn object_ids_from_roots(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
    evaluation_time: Option<u64>,
    json: bool,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut available = BTreeSet::new();
    if required.is_empty() {
        return Ok(available);
    }

    let mut remaining = required.clone();

    // Phase 1: Targeted lookup at canonical FsStore sharded and flat layouts.
    for root in roots {
        let mut found = Vec::new();
        for object_id in &remaining {
            if find_targeted_object(root, object_id, MAX_OBJECT_BYTES)? {
                found.push(*object_id);
            }
        }
        for object_id in found {
            remaining.remove(&object_id);
            available.insert(object_id.to_vec());
        }
        if remaining.is_empty() {
            return Ok(available);
        }
    }

    // Phase 2: Bounded fallback traversal for non-canonical subdirectories,
    // skipping symlinks and hashing only files whose name matches a remaining
    // required object ID.
    let mut pending: Vec<(PathBuf, usize)> = roots.iter().map(|root| (root.clone(), 0)).collect();
    let mut visited_entries: usize = 0;

    while let Some((path, depth)) = pending.pop() {
        let parent_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned);
        for entry in fs::read_dir(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })? {
            visited_entries = visited_entries.saturating_add(1);
            if visited_entries > MAX_OBJECT_ROOT_ENTRIES {
                return Err(refusal_error(
                    &PccRefusal::new(RefusalCode::PccResourceLimit, "object_root.traversal"),
                    evaluation_time,
                    json,
                ));
            }
            let entry = entry.map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            let child = entry.path();
            let file_type = entry.file_type().map_err(|source| CliError::Io {
                path: child.clone(),
                source,
            })?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if next_depth > MAX_OBJECT_ROOT_DEPTH {
                    return Err(refusal_error(
                        &PccRefusal::new(RefusalCode::PccResourceLimit, "object_root.traversal"),
                        evaluation_time,
                        json,
                    ));
                }
                pending.push((child, next_depth));
            } else if file_type.is_file() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                let candidate_id = decode_sha384_hex(name_str)
                    .or_else(|| decode_sharded_sha384(parent_name.as_deref(), name_str));
                let Some(object_id) = candidate_id else {
                    continue;
                };
                if !remaining.contains(&object_id) {
                    continue;
                }
                if verify_object_file(&child, &object_id, MAX_OBJECT_BYTES).map_err(|source| {
                    CliError::Io {
                        path: child,
                        source,
                    }
                })? {
                    remaining.remove(&object_id);
                    available.insert(object_id.to_vec());
                    if remaining.is_empty() {
                        return Ok(available);
                    }
                }
            }
        }
    }

    Ok(available)
}

/// Verify a proof bundle without repository, store, network, clock, or writes.
pub fn verify(args: &ProofVerifyArgs) -> Result<(), CliError> {
    if let Some(repo) = &args.repo {
        validate_read_only(repo)?;
    }
    for root in &args.object_roots {
        validate_read_only(root)?;
    }
    let budget = OfflineBundleBudget::default();
    let bytes = read_bounded_bundle(
        &args.path,
        budget.max_bytes,
        args.evaluation_time,
        args.json,
    )?;
    let mut source = SliceBundleBytes::new(&bytes);
    let bundle = read_change_proof_bundle(&mut source, &budget).map_err(|_| {
        refusal_error(
            &PccRefusal::new(RefusalCode::PccCapsuleMismatch, "envelope.bytes"),
            args.evaluation_time,
            args.json,
        )
    })?;
    if !args.object_roots.is_empty() {
        let required = required_object_ids(&bundle.envelope);
        let available = object_ids_from_roots(
            &args.object_roots,
            &required,
            args.evaluation_time,
            args.json,
        )?;
        let missing = missing_dependencies(&bundle.envelope, &available);
        if !missing.is_empty() {
            return Err(incomplete_error(
                &IncompleteProof { missing },
                args.evaluation_time,
                args.json,
            ));
        }
    }
    let (output, exit_code, human) = match evaluate_at(&bytes, args.evaluation_time) {
        ProofVerdict::Accepted(proof) => (
            accepted_output(&proof.digests, args.evaluation_time),
            0,
            "proof accepted\n".to_owned(),
        ),
        ProofVerdict::Refused(refusal) => {
            let human = format!(
                "proof refused: {} at {}\n",
                refusal.code_str(),
                refusal.field
            );
            (refusal_output(&refusal, args.evaluation_time), 1, human)
        }
        ProofVerdict::Incomplete(incomplete) => (
            incomplete_output(&incomplete, args.evaluation_time),
            2,
            "proof incomplete: supply the missing evidence\n".to_owned(),
        ),
    };
    if args.json {
        if exit_code == 0 {
            print!("{output}");
            Ok(())
        } else {
            Err(CliError::ProofVerify { output, exit_code })
        }
    } else if exit_code == 0 {
        print!("{human}");
        Ok(())
    } else {
        Err(CliError::ProofVerify {
            output: human,
            exit_code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_verify_output_shape_is_stable() {
        let refusal = pqvcs_server_core::change_proof::PccRefusal::new(
            RefusalCode::PccSchemaUnsupported,
            "header.schema",
        );
        let output = refusal_output(&refusal, None);
        assert!(output.contains("pqvcs/proof-refusal/v1"));
        assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn object_ids_from_roots_requires_matching_sha384_content() {
        let dir = std::env::temp_dir().join(format!(
            "ord-proof-verify-unit-{}-{}",
            std::process::id(),
            "sha384-content"
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let payload = b"verified object payload";
        let digest = HashAlgorithm::Sha384.digest(payload);
        let oid: [u8; 48] = digest.as_slice().try_into().unwrap();
        let hex_id = hex(&oid);

        let mut required = BTreeSet::new();
        required.insert(oid);

        // Spoofed 0-byte file must not satisfy the required object ID.
        let flat_path = dir.join(&hex_id);
        fs::write(&flat_path, b"").unwrap();
        let available =
            object_ids_from_roots(std::slice::from_ref(&dir), &required, None, true).unwrap();
        assert!(available.is_empty());

        // Matching payload in flat layout satisfies it.
        fs::write(&flat_path, payload).unwrap();
        let available =
            object_ids_from_roots(std::slice::from_ref(&dir), &required, None, true).unwrap();
        assert!(available.contains(oid.as_slice()));

        // Matching payload in FsStore sharded layout satisfies it.
        fs::remove_file(&flat_path).unwrap();
        let (shard, rest) = hex_id.split_at(2);
        let sharded_dir = dir.join("objects").join("sha384").join(shard);
        fs::create_dir_all(&sharded_dir).unwrap();
        fs::write(sharded_dir.join(rest), payload).unwrap();
        let available =
            object_ids_from_roots(std::slice::from_ref(&dir), &required, None, true).unwrap();
        assert!(available.contains(oid.as_slice()));

        let _ = fs::remove_dir_all(&dir);
    }
}
