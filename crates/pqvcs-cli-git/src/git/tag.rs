//! Git annotated and signed tag parsing, construction, signing, and verification.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use pqvcs_cli_core::private_fs::{create_private_dir, write_private_file};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::ChangeId;

use super::binary::Git;

/// Signature format detected inside a raw Git tag object body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitTagSignatureKind {
    /// OpenPGP ASCII-armored signature (`-----BEGIN PGP SIGNATURE-----`).
    OpenPgp,
    /// OpenSSH signature (`-----BEGIN SSH SIGNATURE-----`).
    Ssh,
    /// X.509 / S/MIME signature (`-----BEGIN SIGNED MESSAGE-----` or `-----BEGIN CMS-----`).
    X509,
}

impl GitTagSignatureKind {
    /// Short lowercase name for display and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp",
            Self::Ssh => "ssh",
            Self::X509 => "x509",
        }
    }
}

/// Fields extracted from a raw Git tag object body (without the `"tag <len>\0"` header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedGitTag {
    /// Target Git object ID from the `object <hex>` header.
    pub object: GitId,
    /// Target Git object type from the `type <kind>` header (e.g. `b"commit"`).
    pub object_type: Vec<u8>,
    /// Tag name from the `tag <name>` header.
    pub tag: Vec<u8>,
    /// Tagger identity (`Name <email>`) from the `tagger` header, or empty if absent.
    pub tagger: Vec<u8>,
    /// Tagger timestamp in Unix milliseconds, or `0` if absent/unparseable.
    pub time_ms: u64,
    /// Tag message with any trailing Git signature block stripped.
    pub message: Vec<u8>,
    /// Detected Git signature format, if the tag body contains a signature block.
    pub signature_kind: Option<GitTagSignatureKind>,
}

/// Relevant Git tag-signing configuration values read from `git config`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitTagSigningConfig {
    /// Whether `tag.gpgsign` is enabled.
    pub tag_gpgsign: bool,
    /// `gpg.format` (`"openpgp"`, `"ssh"`, `"x509"`), defaulting to `"openpgp"`.
    pub gpg_format: String,
    /// `gpg.ssh.program`, if configured.
    pub ssh_program: Option<String>,
    /// `gpg.program`, if configured.
    pub gpg_program: Option<String>,
    /// `user.signingkey`, if configured.
    pub signing_key: Option<String>,
    /// `gpg.ssh.allowedSignersFile`, if configured.
    pub allowed_signers_file: Option<String>,
    /// `user.name`, if configured.
    pub user_name: Option<String>,
    /// `user.email`, if configured.
    pub user_email: Option<String>,
}

const PGP_SIG_MARKER: &[u8] = b"-----BEGIN PGP SIGNATURE-----";
const SSH_SIG_MARKER: &[u8] = b"-----BEGIN SSH SIGNATURE-----";
const X509_SIG_MARKER_1: &[u8] = b"-----BEGIN SIGNED MESSAGE-----";
const X509_SIG_MARKER_2: &[u8] = b"-----BEGIN CMS-----";

fn find_signature_start(body: &[u8]) -> Option<(usize, GitTagSignatureKind)> {
    let markers: &[(&[u8], GitTagSignatureKind)] = &[
        (SSH_SIG_MARKER, GitTagSignatureKind::Ssh),
        (PGP_SIG_MARKER, GitTagSignatureKind::OpenPgp),
        (X509_SIG_MARKER_1, GitTagSignatureKind::X509),
        (X509_SIG_MARKER_2, GitTagSignatureKind::X509),
    ];
    let mut best: Option<(usize, GitTagSignatureKind)> = None;
    for &(marker, kind) in markers {
        if let Some(pos) = find_line_prefix(body, marker)
            && best.is_none_or(|(best_pos, _)| pos < best_pos)
        {
            best = Some((pos, kind));
        }
    }
    best
}

fn find_line_prefix(haystack: &[u8], prefix: &[u8]) -> Option<usize> {
    if haystack.starts_with(prefix) {
        return Some(0);
    }
    let mut offset = 0usize;
    while let Some(nl) = haystack.get(offset..)?.iter().position(|&b| b == b'\n') {
        let next_line = offset.saturating_add(nl).saturating_add(1);
        if haystack.get(next_line..)?.starts_with(prefix) {
            return Some(next_line);
        }
        offset = next_line;
    }
    None
}

/// Parses a raw Git tag object body into structured fields.
pub(crate) fn parse_git_tag_body(
    format: ObjectFormat,
    body: &[u8],
) -> Result<ParsedGitTag, CliError> {
    let (header_bytes, raw_message) = match body.windows(2).position(|w| w == b"\n\n") {
        Some(pos) => (
            body.get(..pos).unwrap_or_default(),
            body.get(pos.saturating_add(2)..).unwrap_or_default(),
        ),
        None => (body, b"".as_slice()),
    };

    let mut object: Option<GitId> = None;
    let mut object_type: Option<Vec<u8>> = None;
    let mut tag: Option<Vec<u8>> = None;
    let mut tagger = Vec::new();
    let mut time_ms: u64 = 0;

    for line in header_bytes.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"object ") {
            let decoded =
                hex::decode(rest).map_err(|_| CliError::GitData("invalid object id in Git tag"))?;
            object = Some(
                GitId::new(format, &decoded)
                    .map_err(|_| CliError::GitData("invalid object id length in Git tag"))?,
            );
        } else if let Some(rest) = line.strip_prefix(b"type ") {
            object_type = Some(rest.to_vec());
        } else if let Some(rest) = line.strip_prefix(b"tag ") {
            tag = Some(rest.to_vec());
        } else if let Some(rest) = line.strip_prefix(b"tagger ") {
            let (ident, parsed_time_ms) = parse_tagger_line(rest);
            tagger = ident;
            time_ms = parsed_time_ms;
        }
    }

    let object = object.ok_or(CliError::GitData("Git tag missing object header"))?;
    let object_type = object_type.ok_or(CliError::GitData("Git tag missing type header"))?;
    let tag = tag.ok_or(CliError::GitData("Git tag missing tag header"))?;

    let (message, signature_kind) = match find_signature_start(raw_message) {
        Some((sig_pos, kind)) => (
            raw_message.get(..sig_pos).unwrap_or_default().to_vec(),
            Some(kind),
        ),
        None => (raw_message.to_vec(), None),
    };

    Ok(ParsedGitTag {
        object,
        object_type,
        tag,
        tagger,
        time_ms,
        message,
        signature_kind,
    })
}

/// Inspects a raw Git tag object body for a trailing Git signature block without
/// requiring the repository's Git object format.
pub fn detect_git_tag_signature_kind(body: &[u8]) -> Option<GitTagSignatureKind> {
    let raw_message = match body.windows(2).position(|w| w == b"\n\n") {
        Some(pos) => body.get(pos.saturating_add(2)..).unwrap_or_default(),
        None => b"".as_slice(),
    };
    find_signature_start(raw_message).map(|(_, kind)| kind)
}

fn parse_tagger_line(rest: &[u8]) -> (Vec<u8>, u64) {
    // Format: "Name <email> <unix_secs> <tz>"
    if let Some(gt_pos) = rest.iter().rposition(|&b| b == b'>') {
        let ident = rest.get(..=gt_pos).unwrap_or_default().to_vec();
        let tail = rest
            .get(gt_pos.saturating_add(1)..)
            .unwrap_or_default()
            .trim_ascii_start();
        let secs = tail
            .split(|&b| b == b' ')
            .next()
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let time_ms = secs.saturating_mul(1_000);
        (ident, time_ms)
    } else {
        (rest.to_vec(), 0)
    }
}

/// Formats a Git tagger identity into `"Name <email>"`.
pub(crate) fn format_git_tagger(tagger: &[u8]) -> Vec<u8> {
    let trimmed = tagger.trim_ascii();
    if trimmed.is_empty() {
        return b"Ordinality <ordinality@localhost>".to_vec();
    }
    if trimmed.contains(&b'<') && trimmed.contains(&b'>') {
        return trimmed.to_vec();
    }
    let mut out = Vec::with_capacity(trimmed.len().saturating_add(24));
    out.extend_from_slice(trimmed);
    out.extend_from_slice(b" <ordinality@localhost>");
    out
}

/// Builds an unsigned Git tag object body pointing to `commit`.
pub fn build_unsigned_git_tag_body(
    commit: &GitId,
    tag_name: &[u8],
    tagger: &[u8],
    time_ms: u64,
    message: &[u8],
) -> Vec<u8> {
    let secs = time_ms / 1_000;
    let ident = format_git_tagger(tagger);
    let mut body = Vec::with_capacity(
        128usize
            .saturating_add(tag_name.len())
            .saturating_add(ident.len())
            .saturating_add(message.len()),
    );
    body.extend_from_slice(b"object ");
    body.extend_from_slice(hex::encode(commit.bytes()).as_bytes());
    body.extend_from_slice(b"\ntype commit\ntag ");
    body.extend_from_slice(tag_name);
    body.extend_from_slice(b"\ntagger ");
    body.extend_from_slice(&ident);
    body.extend_from_slice(format!(" {secs} +0000\n\n").as_bytes());
    body.extend_from_slice(message);
    if !message.is_empty() && !message.ends_with(b"\n") {
        body.push(b'\n');
    }
    body
}

/// Reads Git tag-signing configuration in a single read-only `git config` call.
pub fn read_git_tag_signing_config(git: &Git) -> Result<GitTagSigningConfig, CliError> {
    let mut cfg = GitTagSigningConfig {
        gpg_format: "openpgp".to_owned(),
        ..GitTagSigningConfig::default()
    };
    let out = match git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--null"),
            OsStr::new("--get-regexp"),
            OsStr::new(
                "^(tag\\.gpgsign|gpg\\.format|gpg\\.ssh\\.program|gpg\\.program|user\\.signingkey|gpg\\.ssh\\.allowedSignersFile|user\\.name|user\\.email)$",
            ),
        ],
        &[],
    ) {
        Ok(out) => out,
        Err(CliError::Git {
            status: Some(1), ..
        }) => return Ok(cfg),
        Err(err) => return Err(err),
    };
    for entry in out.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(nl) = entry.iter().position(|&b| b == b'\n') else {
            continue;
        };
        let key = String::from_utf8_lossy(entry.get(..nl).unwrap_or_default()).to_ascii_lowercase();
        let val = String::from_utf8_lossy(entry.get(nl.saturating_add(1)..).unwrap_or_default())
            .into_owned();
        match key.as_str() {
            "tag.gpgsign" => {
                cfg.tag_gpgsign = matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "true" | "yes" | "on" | "1"
                );
            }
            "gpg.format" => {
                let fmt = val.trim().to_ascii_lowercase();
                if !fmt.is_empty() {
                    cfg.gpg_format = fmt;
                }
            }
            "gpg.ssh.program" if !val.trim().is_empty() => {
                cfg.ssh_program = Some(val);
            }
            "gpg.program" if !val.trim().is_empty() => {
                cfg.gpg_program = Some(val);
            }
            "user.signingkey" if !val.trim().is_empty() => {
                cfg.signing_key = Some(val);
            }
            "gpg.ssh.allowedSignersFile" | "gpg.ssh.allowedsignersfile"
                if !val.trim().is_empty() =>
            {
                cfg.allowed_signers_file = Some(val);
            }
            "user.name" if !val.trim().is_empty() => {
                cfg.user_name = Some(val);
            }
            "user.email" if !val.trim().is_empty() => {
                cfg.user_email = Some(val);
            }
            _ => {}
        }
    }
    Ok(cfg)
}

struct TempSignDir {
    dir: PathBuf,
}

impl TempSignDir {
    fn create() -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        for _ in 0..16u8 {
            let nonce = ChangeId::random()?.render();
            let candidate = base_tmp.join(format!("ord-tag-sign-{}-{nonce}", std::process::id()));
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { dir: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(CliError::io(&candidate, err)),
            }
        }
        Err(CliError::io(
            &base_tmp,
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not create a unique temporary directory for SSH tag signing",
            ),
        ))
    }
}

impl Drop for TempSignDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Signs an unsigned Git tag body using the repository's configured Git signing
/// backend (`gpg.format`, `gpg.ssh.program`, `gpg.program`, `user.signingkey`).
pub fn sign_git_tag_body(
    cfg: &GitTagSigningConfig,
    unsigned_body: &[u8],
) -> Result<Vec<u8>, CliError> {
    let mut signed = unsigned_body.to_vec();
    if !signed.is_empty() && !signed.ends_with(b"\n") {
        signed.push(b'\n');
    }
    match cfg.gpg_format.as_str() {
        "ssh" => {
            let signing_key = cfg.signing_key.as_deref().ok_or_else(|| CliError::Git {
                command: "git tag -s".to_owned(),
                status: None,
                stderr: "Git SSH tag signing requires user.signingkey to be configured; run 'ord git setup-signing'".to_owned(),
            })?;
            let program = cfg.ssh_program.as_deref().unwrap_or("ssh-keygen");
            let temp_dir = TempSignDir::create()?;
            let payload_path = temp_dir.dir.join("payload");
            let sig_path = temp_dir.dir.join("payload.sig");
            write_private_file(&payload_path, &signed)
                .map_err(|e| CliError::io(&payload_path, e))?;
            let output = Command::new(program)
                .args(["-Y", "sign", "-n", "git", "-f", signing_key])
                .arg(&payload_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| CliError::Git {
                    command: format!("{program} -Y sign"),
                    status: None,
                    stderr: format!("failed to launch SSH signing program: {e}"),
                })?;
            if !output.status.success() {
                return Err(CliError::Git {
                    command: format!("{program} -Y sign"),
                    status: output.status.code(),
                    stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                });
            }
            let sig_bytes = fs::read(&sig_path).map_err(|e| CliError::io(&sig_path, e))?;
            signed.extend_from_slice(&sig_bytes);
            if !signed.ends_with(b"\n") {
                signed.push(b'\n');
            }
            Ok(signed)
        }
        "openpgp" => {
            let program = cfg.gpg_program.as_deref().unwrap_or("gpg");
            let mut cmd = Command::new(program);
            cmd.args(["--status-fd=2", "-bsa"]);
            if let Some(key) = cfg.signing_key.as_deref() {
                cmd.args(["-u", key]);
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| CliError::Git {
                    command: format!("{program} -bsa"),
                    status: None,
                    stderr: format!("failed to launch GPG signing program: {e}"),
                })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(&signed)
                    .map_err(|e| CliError::io(program, e))?;
            }
            let output = child
                .wait_with_output()
                .map_err(|e| CliError::io(program, e))?;
            if !output.status.success() {
                return Err(CliError::Git {
                    command: format!("{program} -bsa"),
                    status: output.status.code(),
                    stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                });
            }
            signed.extend_from_slice(&output.stdout);
            if !signed.ends_with(b"\n") {
                signed.push(b'\n');
            }
            Ok(signed)
        }
        other => Err(CliError::Git {
            command: "git tag -s".to_owned(),
            status: None,
            stderr: format!("unsupported Git tag signing format gpg.format = '{other}'"),
        }),
    }
}

/// Verifies a signed Git tag using `git verify-tag` (strictly read-only).
pub fn verify_git_tag(git: &Git, tag_name: &str) -> Result<String, CliError> {
    let out = git.run(
        &[
            OsStr::new("verify-tag"),
            OsStr::new("--"),
            OsStr::new(tag_name),
        ],
        &[],
    )?;
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

/// Imports annotated/signed Git tag objects and constructs the updated `View`.
type GitObjectReader<'a> =
    &'a mut dyn FnMut(
        &GitId,
    ) -> Result<Option<(pqvcs_kernel::git::GitObjectType, Vec<u8>)>, CliError>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_imported_view(
    repo: &pqvcs_cli_core::repo::Repo,
    object_store: &dyn pqvcs_kernel::store::ObjectStore,
    format: ObjectFormat,
    old_view: &pqvcs_kernel::history::View,
    branches: std::collections::BTreeMap<Vec<u8>, pqvcs_kernel::hash::ObjectId>,
    tags: std::collections::BTreeMap<Vec<u8>, pqvcs_kernel::hash::ObjectId>,
    working_copy: pqvcs_kernel::hash::ObjectId,
    state: &super::refs::GitState,
    read_object: GitObjectReader<'_>,
) -> Result<pqvcs_kernel::history::View, CliError> {
    let tag_objects = import_tag_objects(
        repo,
        object_store,
        format,
        old_view,
        &tags,
        state,
        read_object,
    )?;
    Ok(pqvcs_kernel::history::View::new_with_tag_objects(
        old_view.default_working_copy().clone(),
        branches.into_iter().collect(),
        tags.into_iter().collect(),
        old_view.workspaces().to_vec(),
        tag_objects,
    )?
    .with_workspace_revision(repo.workspace_name().as_bytes(), working_copy)?)
}

fn import_tag_objects(
    repo: &pqvcs_cli_core::repo::Repo,
    object_store: &dyn pqvcs_kernel::store::ObjectStore,
    format: ObjectFormat,
    old_view: &pqvcs_kernel::history::View,
    tags: &std::collections::BTreeMap<Vec<u8>, pqvcs_kernel::hash::ObjectId>,
    state: &super::refs::GitState,
    read_object: GitObjectReader<'_>,
) -> Result<Vec<(Vec<u8>, pqvcs_kernel::hash::ObjectId)>, CliError> {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{git_object_id, GitObjectType};
    use pqvcs_kernel::tag::Tag;

    use super::tag_oid_cache::{TagOidCache, TagOidEntry};

    let mut tag_objects: std::collections::BTreeMap<Vec<u8>, pqvcs_kernel::hash::ObjectId> =
        old_view
            .tag_objects()
            .iter()
            .filter(|(name, _)| tags.contains_key(name.as_slice()))
            .cloned()
            .collect();
    let mut tag_oid_cache = if tag_objects.is_empty() && state.raw_tag_oids.is_empty() {
        None
    } else {
        Some(TagOidCache::load(repo))
    };
    let prefetched: Option<std::collections::HashMap<pqvcs_kernel::hash::ObjectId, Vec<u8>>> =
        if tag_objects.is_empty() {
            None
        } else {
            let ids: Vec<&pqvcs_kernel::hash::ObjectId> = tag_objects.values().collect();
            object_store
                .get_batch(&ids)
                .ok()
                .filter(|blobs| blobs.len() == ids.len())
                .map(|blobs| ids.into_iter().cloned().zip(blobs).collect())
        };
    let load_existing = |id: &pqvcs_kernel::hash::ObjectId| -> Option<Tag> {
        if let Some(map) = &prefetched {
            map.get(id).and_then(|bytes| Tag::decode(bytes).ok())
        } else {
            object_store
                .get(id)
                .ok()
                .and_then(|bytes| Tag::decode(&bytes).ok())
        }
    };
    let mut pending_puts: Vec<(Vec<u8>, Vec<u8>, GitId, GitId)> = Vec::new();
    for (tag_name, target_rev) in tags {
        let mut ref_name = Vec::with_capacity(10usize.saturating_add(tag_name.len()));
        ref_name.extend_from_slice(b"refs/tags/");
        ref_name.extend_from_slice(tag_name);
        if let Some(raw_tag_git_id) = state.raw_tag_oids.get(&ref_name) {
            let already_matches = tag_objects
                .get(tag_name)
                .and_then(|existing_id| load_existing(existing_id).map(|tag| (existing_id, tag)))
                .is_some_and(|(existing_id, existing)| {
                    if existing.target != *target_rev {
                        return false;
                    }
                    if let Some(cache) = tag_oid_cache.as_mut() {
                        if let Some(cached) = cache.get(existing_id, format) {
                            return cached.raw_tag_git_id.as_ref() == Some(raw_tag_git_id);
                        }
                        let entry = TagOidCache::derive(format, &existing);
                        let matched = entry.raw_tag_git_id.as_ref() == Some(raw_tag_git_id);
                        cache.insert(existing_id.clone(), format, entry);
                        return matched;
                    }
                    existing.git_tag_body.as_deref().is_some_and(|body| {
                        git_object_id(format, GitObjectType::Tag, body) == *raw_tag_git_id
                    })
                });
            if !already_matches {
                let Some((kind, body)) = read_object(raw_tag_git_id)? else {
                    return Err(CliError::GitData("missing Git tag object during import"));
                };
                if kind != GitObjectType::Tag {
                    return Err(CliError::GitData(
                        "unexpected Git object type for annotated tag",
                    ));
                }
                if git_object_id(format, GitObjectType::Tag, &body) != *raw_tag_git_id {
                    return Err(CliError::GitData(
                        "Git tag object content does not match its object id",
                    ));
                }
                let parsed = parse_git_tag_body(format, &body)?;
                let parsed_object = parsed.object;
                let kernel_tag = Tag {
                    target: target_rev.clone(),
                    tagger: parsed.tagger,
                    time: parsed.time_ms,
                    message: parsed.message,
                    signature: None,
                    git_tag_body: Some(body),
                };
                pending_puts.push((
                    tag_name.clone(),
                    kernel_tag.encode()?,
                    raw_tag_git_id.clone(),
                    parsed_object,
                ));
            }
        } else if let Some(existing_id) = tag_objects.get(tag_name) {
            let keep = load_existing(existing_id).is_some_and(|existing| {
                let kept = existing.target == *target_rev
                    && (existing.git_tag_body.is_none() || !state.refs.contains_key(&ref_name));
                if kept
                    && let Some(cache) = tag_oid_cache.as_mut()
                    && cache.get(existing_id, format).is_none()
                {
                    let entry = TagOidCache::derive(format, &existing);
                    cache.insert(existing_id.clone(), format, entry);
                }
                kept
            });
            if !keep {
                tag_objects.remove(tag_name);
            }
        }
    }
    if !pending_puts.is_empty() {
        let payloads: Vec<&[u8]> = pending_puts
            .iter()
            .map(|(_, bytes, _, _)| bytes.as_slice())
            .collect();
        let put_ids = object_store.put_batch(&payloads)?;
        for ((tag_name, _, raw_tag_git_id, parsed_object), tag_obj_id) in
            pending_puts.into_iter().zip(put_ids)
        {
            if let Some(cache) = tag_oid_cache.as_mut() {
                cache.insert(
                    tag_obj_id.clone(),
                    format,
                    TagOidEntry {
                        has_git_tag_body: true,
                        raw_tag_git_id: Some(raw_tag_git_id),
                        raw_target_commit: Some(parsed_object),
                    },
                );
            }
            tag_objects.insert(tag_name, tag_obj_id);
        }
    }
    if let Some(cache) = tag_oid_cache.as_mut() {
        cache.save_best_effort(repo);
    }
    Ok(tag_objects.into_iter().collect())
}

/// Emits a clear warning for each Git tag skipped because it does not point to a commit.
pub(crate) fn warn_skipped_non_commit_tags(skipped: &[Vec<u8>]) {
    for tag_ref in skipped {
        let tag_name = tag_ref.strip_prefix(b"refs/tags/").unwrap_or(tag_ref);
        pqvcs_cli_core::stderr::write_line(&format!(
            "warning: skipped Git tag '{}' because it does not point to a commit (non-commit tags are unsupported)",
            pqvcs_cli_core::display::escape(tag_name)
        ));
    }
}
