//! Read-only offline ref listing for `.ordb` bundles (`ord bundle list-refs <PATH>`).
//!
//! Works both inside a repository (under `LockMode::Read`) and outside any
//! repository without mutating repository state.

use std::fmt::Write as _;
use std::path::Path;

use pqvcs_kernel::json::{JsonObject, JsonSink};

use super::refs::{write_branches_json, write_tags_json};
use super::verify::{verify_bundle_file, VerifiedBundle};
use super::BundleListRefsArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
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
        json::print_success_stream(ctx, "bundle list-refs", |w| {
            w.object(|o| write_list_refs_json(o, &bundle_path, &verified));
        })
    } else {
        let msg = render_list_refs_human(&verified, ctx.presentation().style());
        ctx.print_human(&msg)
    }
}

fn write_list_refs_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    path: &Path,
    verified: &VerifiedBundle,
) {
    obj.field_str("version", verified.version.as_str());
    obj.field_str("path", &escape(path.as_os_str().as_encoded_bytes()));
    obj.field_str("digest", &verified.payload_digest.render());
    obj.field_array("branches", |a| {
        write_branches_json(a, &verified.payload.branches)
    });
    obj.field_array("tags", |a| write_tags_json(a, &verified.verified_tags));
    obj.field_array("tips", |a| {
        for id in &verified.payload.tips {
            a.str(&id.render());
        }
    });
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
