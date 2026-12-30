//! Read-only offline ref listing for `.ordb` bundles (`ord bundle list-refs <PATH>`).
//!
//! Works both inside a repository (under `LockMode::Read`) and outside any
//! repository without mutating repository state.

use std::fmt::Write as _;
use std::path::Path;

use super::refs::{branches_to_json, tags_to_json};
use super::verify::{verify_bundle_file, VerifiedBundle};
use super::BundleListRefsArgs;
use crate::commands::save::write_stdout;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::LockMode;

pub(super) fn list_refs(args: &BundleListRefsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let bundle_path = ctx.resolve_external(&args.path);
    let repo_opt = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let verified = verify_bundle_file(&bundle_path, repo_opt.as_ref(), args.local_trust_only)?;

    // Fail closed unconditionally on any revoked signer (including revoked tag signers).
    let revoked = verified.revoked_entries();
    if !revoked.is_empty() {
        return Err(CliError::RevokedSigner { entries: revoked });
    }

    if ctx.is_json() {
        let out = json::success("bundle list-refs", list_refs_json(&bundle_path, &verified));
        write_stdout(ctx, &out)
    } else {
        let msg = render_list_refs_human(&verified, ctx.presentation().style());
        ctx.print_human(&msg)
    }
}

fn list_refs_json(path: &Path, verified: &VerifiedBundle) -> Json {
    Json::Object(vec![
        ("version", Json::text(verified.version.as_str())),
        (
            "path",
            Json::text(escape(path.as_os_str().as_encoded_bytes())),
        ),
        ("digest", Json::text(verified.payload_digest.render())),
        ("branches", branches_to_json(&verified.payload.branches)),
        ("tags", tags_to_json(&verified.verified_tags)),
        (
            "tips",
            Json::Array(
                verified
                    .payload
                    .tips
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
    ])
}

fn render_list_refs_human(verified: &VerifiedBundle, style: crate::term::Style) -> String {
    let mut out = String::new();
    if verified.payload.branches.is_empty() && verified.verified_tags.is_empty() {
        let _ = writeln!(
            out,
            "no named refs in bundle ({}, {} tip(s))",
            verified.version.as_str(),
            verified.payload.tips.len(),
        );
        return out;
    }
    for (name, target) in &verified.payload.branches {
        let _ = writeln!(
            out,
            "branch {} -> {}",
            style.branch_badge(&escape(name)),
            target.render(),
        );
    }
    for tag in &verified.verified_tags {
        let _ = writeln!(
            out,
            "tag [{}] {} -> {}",
            tag.kind.as_str(),
            escape(&tag.name),
            tag.target.render(),
        );
    }
    out
}
