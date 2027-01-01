//! `ord tag show` and `ord tag verify` implementations.

use std::fmt::Write as _;
use std::io;

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::tag::{detect_git_tag_signature_kind, verify_git_tag};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_kernel::tag::TagSignature;
use pqvcs_kernel::KernelError;

use super::super::log::{prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::super::RunContext;
use super::{format_object_id, load_change, load_tag, load_view};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, Style, MIN_UNIQUE_PREFIX};

const MAX_SIGNER_FILE_LEN: u64 = 16 * 1024;

pub(super) fn show(name: &str, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let name_bytes = name.as_bytes();
    let Some(target) = view.tag(name_bytes) else {
        return Err(CliError::entity_not_found(
            crate::error::EntityKind::Tag,
            name_bytes,
            view.tags().iter().map(|(k, _)| k.as_slice()),
        ));
    };
    let change = load_change(&repo, target)?;
    let tag_obj_id = view.tag_object(name_bytes);
    let tag_obj = tag_obj_id.map(|id| load_tag(&repo, id)).transpose()?;

    let git_sig_kind = tag_obj
        .as_ref()
        .and_then(|t| t.git_tag_body.as_deref())
        .and_then(detect_git_tag_signature_kind);
    let native_sig: Option<&TagSignature> = tag_obj.as_ref().and_then(|t| t.signature.as_ref());

    let tag_type = match (&tag_obj, native_sig.is_some() || git_sig_kind.is_some()) {
        (None, _) => "lightweight",
        (Some(_), true) => "signed",
        (Some(_), false) => "annotated",
    };

    if ctx.is_json() {
        let name_esc = crate::display::escape_cow(name_bytes);
        let rev_str = format_object_id(target);
        let change_id = change.id.render();
        let tag_obj_str = tag_obj_id.map(format_object_id);
        let body = json::success_stream("tag show", 384, |w| {
            w.object(|obj| {
                obj.field_str("name", &name_esc);
                obj.field_str("tag_type", tag_type);
                obj.field_str("revision", &rev_str);
                obj.field_str("change_id", &change_id);
                match &tag_obj_str {
                    Some(id) => obj.field_str("tag_object_id", id),
                    None => obj.field_null("tag_object_id"),
                }
                if let Some(tag) = &tag_obj {
                    obj.field_str("tagger", &String::from_utf8_lossy(&tag.tagger));
                    obj.field_u64("time", tag.time);
                    obj.field_str("message", &String::from_utf8_lossy(&tag.message));
                } else {
                    obj.field_null("tagger");
                    obj.field_null("time");
                    obj.field_null("message");
                }
                if native_sig.is_some() || git_sig_kind.is_some() {
                    obj.field_object("signature", |sig_obj| {
                        if let Some(sig) = native_sig {
                            let signer_hex = hex::encode(sig.signer.as_bytes());
                            sig_obj.field_str("native_signer", &signer_hex);
                        } else {
                            sig_obj.field_null("native_signer");
                        }
                        if let Some(kind) = git_sig_kind {
                            sig_obj.field_str("git_format", kind.as_str());
                        } else {
                            sig_obj.field_null("git_format");
                        }
                    });
                } else {
                    obj.field_null("signature");
                }
            });
        });
        return ctx.write_stdout(&body);
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let change_id = change.id.render();
    let rev_hex = hex::encode(target.digest());

    let mut out = String::new();
    let _ = writeln!(out, "tag {}", style.branch_badge(&escape(name_bytes)));
    let _ = writeln!(out, "type: {tag_type}");
    let _ = writeln!(
        out,
        "target: {} {}",
        style.format_unique_prefix(
            prefix(&change_id, CHANGE_PREFIX),
            MIN_UNIQUE_PREFIX,
            Style::change_id_unique,
        ),
        style.format_unique_prefix(
            prefix(&rev_hex, HEX_PREFIX),
            MIN_UNIQUE_PREFIX,
            Style::revision_id_unique,
        ),
    );
    if let Some(tag) = &tag_obj {
        let _ = writeln!(out, "tagger: {}", escape(&tag.tagger));
        let _ = writeln!(
            out,
            "date: {}",
            style.timestamp(&format_timestamp(tag.time, presentation.time, now_ms))
        );
        let sig_summary = match (native_sig, git_sig_kind) {
            (Some(sig), Some(kind)) => format!(
                "native PQ (signer {}) + Git {}",
                hex::encode(sig.signer.as_bytes()),
                kind.as_str()
            ),
            (Some(sig), None) => {
                format!("native PQ (signer {})", hex::encode(sig.signer.as_bytes()))
            }
            (None, Some(kind)) => format!("Git {}", kind.as_str()),
            (None, None) => "none".to_owned(),
        };
        let _ = writeln!(out, "signature: {sig_summary}");
        if !tag.message.is_empty() {
            out.push('\n');
            out.push_str(&String::from_utf8_lossy(&tag.message));
            if !tag.message.ends_with(b"\n") {
                out.push('\n');
            }
        }
    }
    ctx.print_human(&out)
}

pub(super) fn verify(name: &str, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let name_bytes = name.as_bytes();
    if view.tag(name_bytes).is_none() {
        return Err(CliError::entity_not_found(
            crate::error::EntityKind::Tag,
            name_bytes,
            view.tags().iter().map(|(k, _)| k.as_slice()),
        ));
    }
    let Some(tag_obj_id) = view.tag_object(name_bytes) else {
        return Err(CliError::Tag(format!(
            "tag '{}' is lightweight and has no signature",
            escape(name_bytes)
        )));
    };
    let tag = load_tag(&repo, tag_obj_id)?;
    let git_sig_kind = tag
        .git_tag_body
        .as_deref()
        .and_then(detect_git_tag_signature_kind);

    if tag.signature.is_none() && git_sig_kind.is_none() {
        return Err(CliError::Tag(format!(
            "tag '{}' is not signed",
            escape(name_bytes)
        )));
    }

    let mut native_signer_hex: Option<String> = None;
    if let Some(sig) = &tag.signature {
        let pk = load_signer_public_key(&repo, &sig.signer)?;
        tag.verify_signature(&pk).map_err(|err| {
            CliError::Tag(format!(
                "invalid native signature on tag '{}': {err}",
                escape(name_bytes)
            ))
        })?;
        native_signer_hex = Some(hex::encode(sig.signer.as_bytes()));
    }

    let mut git_verified = false;
    if git_sig_kind.is_some() && colocate::is_colocated(&repo) {
        let git = Git::find(repo.root()).map_err(|u| CliError::Git {
            command: "git verify-tag".to_owned(),
            status: None,
            stderr: u.0.to_owned(),
        })?;
        verify_git_tag(&git, name).map_err(|err| {
            CliError::Tag(format!(
                "Git signature verification failed for tag '{}': {err}",
                escape(name_bytes)
            ))
        })?;
        git_verified = true;
    }

    if ctx.is_json() {
        let name_esc = crate::display::escape_cow(name_bytes);
        let body = json::success_stream("tag verify", 256, |w| {
            w.object(|obj| {
                obj.field_str("name", &name_esc);
                obj.field_bool("verified", true);
                match &native_signer_hex {
                    Some(signer) => obj.field_str("native_signer", signer),
                    None => obj.field_null("native_signer"),
                }
                match git_sig_kind {
                    Some(kind) => obj.field_str("git_format", kind.as_str()),
                    None => obj.field_null("git_format"),
                }
                obj.field_bool("git_verified", git_verified);
            });
        });
        return ctx.write_stdout(&body);
    }

    let style = ctx.presentation().style();
    let mut parts = Vec::new();
    if let Some(signer) = &native_signer_hex {
        parts.push(format!("native PQ (signer {signer})"));
    }
    if let Some(kind) = git_sig_kind {
        if git_verified {
            parts.push(format!("Git {} (verified)", kind.as_str()));
        } else {
            parts.push(format!("Git {} (present)", kind.as_str()));
        }
    }
    let text = format!(
        "{} tag {} ({})\n",
        style.ok("verified"),
        style.branch_badge(&escape(name_bytes)),
        parts.join(" + "),
    );
    ctx.print_human(&text)
}

fn load_signer_public_key(repo: &Repo, key_id: &KeyId) -> Result<PublicKey, CliError> {
    let hex_id = hex::encode(key_id.as_bytes());
    let path = repo.dir().join("signers").join(&hex_id);
    let bytes = match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::Tag(format!(
                "signer public key {hex_id} is not present in .ord/signers/"
            )));
        }
        Err(err) => return Err(CliError::io(&path, err)),
    };
    let file = PublicKeyFile::decode(&bytes)
        .map_err(|e| CliError::Tag(format!("invalid signer key file {hex_id}: {e}")))?;
    if file.key.key_id() != *key_id {
        return Err(CliError::Tag(format!(
            "signer key file {hex_id} does not match its Key_ID"
        )));
    }
    Ok(file.key)
}
