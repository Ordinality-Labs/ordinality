//! `ord bundle import <PATH>`: verifies a signed `.ordb` bundle, checks
//! prerequisite bases, stages its object closure atomically via
//! `repo.with_store_batch`, updates the requested local branch with
//! `op_type::BRANCH`, and stores a local provenance receipt outside `.ord/oplog`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::format::BUNDLE_VERSION;
use super::verify::{signers_to_json, verify_bundle_file, VerifiedBundle};
use super::BundleImportArgs;
use crate::commands::branch::{find_branch_conflict, validate_branch_name};
use crate::commands::save::write_stdout;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::ops::record;
use crate::repo::{flush_dir, LockMode, Repo};

pub(super) fn import(args: &BundleImportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let bundle_path = ctx.resolve_external(&args.path);
    let repo = ctx.open_repo(LockMode::Write)?;

    // 1. Run full cryptographic and structural verification BEFORE any write to `.ord/`.
    let verified = verify_bundle_file(&bundle_path, Some(&repo), args.local_trust_only)?;

    // 2. Refuse revoked signers unconditionally, and untrusted signers unless --allow-untrusted.
    let revoked = verified.revoked_entries();
    if !revoked.is_empty() {
        return Err(CliError::RevokedSigner { entries: revoked });
    }
    if !args.allow_untrusted {
        let untrusted = verified.untrusted_key_ids();
        if !untrusted.is_empty() {
            return Err(CliError::UntrustedSigner { key_ids: untrusted });
        }
    }

    // 3. Check hash algorithm compatibility with the target repository.
    if verified.payload.hash_alg != repo.config().hash {
        return Err(CliError::Bundle(format!(
            "bundle hash algorithm ({}) does not match target repository ({})",
            verified.payload.hash_alg.name(),
            repo.config().hash.name()
        )));
    }

    // 4. Verify every prerequisite base Change exists in the target FsStore BEFORE writing anything.
    for base_id in &verified.payload.bases {
        if !repo.store().contains(base_id)? {
            return Err(CliError::Bundle(format!(
                "missing prerequisite base revision {} in target repository; import or sync the base history first",
                base_id.render()
            )));
        }
        let raw = repo.store().get(base_id)?;
        let _ = Change::decode(&raw).map_err(|e| {
            CliError::Bundle(format!(
                "prerequisite base {} in target store is not a valid Change: {e}",
                base_id.render()
            ))
        })?;
    }

    // 5. Open index and validate branch/tip selection BEFORE mutating object store or oplog.
    let mut idx = crate::commands::open_index_write(&repo)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "bundle import requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;

    let selected_tip = select_target_tip(&verified, args.revision.as_deref())?;
    let branch_plan = if let Some(branch_name) = args.branch.as_deref() {
        validate_branch_name(branch_name)?;
        let name_bytes = branch_name.as_bytes();
        if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
            return Err(CliError::Branch(format!(
                "cannot update branch '{}': conflicts with existing branch '{}'",
                escape(name_bytes),
                escape(conflict),
            )));
        }
        let previous = view.branch(name_bytes).cloned();
        if let Some(prev_id) = &previous
            && !args.force
            && !is_fast_forward_in_bundle(repo.store(), &verified, prev_id, &selected_tip)?
        {
            return Err(CliError::Branch(format!(
                "branch '{}' already exists at {} and is not an ancestor of imported revision {}; pass --force to move it",
                escape(name_bytes),
                prev_id.render(),
                selected_tip.render(),
            )));
        }
        Some((branch_name.to_owned(), previous))
    } else {
        None
    };

    // Resolve signer before staging objects if we will record a local BRANCH operation.
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    if branch_plan.is_some() {
        let _ = signer.resolve()?;
    }

    // 6. Stage the verified object closure atomically via `repo.with_store_batch`.
    let mut stored_objects: u64 = 0;
    repo.with_store_batch(|batch| {
        for (expected_id, raw) in &verified.payload.objects {
            let written_id = batch.put(raw)?;
            if written_id != *expected_id {
                return Err(CliError::Bundle(format!(
                    "staged object digest mismatch: expected {}, got {}",
                    expected_id.render(),
                    written_id.render()
                )));
            }
            stored_objects = stored_objects.saturating_add(1);
        }
        Ok(())
    })?;

    // 7. Record local branch update using existing `op_type::BRANCH` (keeping foreign
    //    LocalOperationRecord frames completely out of `.ord/oplog`).
    let mut op_id_recorded: Option<ObjectId> = None;
    let mut branch_created: Option<bool> = None;
    if let Some((ref branch_name, ref previous)) = branch_plan {
        let name_bytes = branch_name.as_bytes();
        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        branches.push((name_bytes.to_vec(), selected_tip.clone()));
        let next_view = view.with_branches(branches)?;
        let op = record(
            &repo,
            &mut idx,
            signer.resolve()?,
            op_type::BRANCH,
            &next_view,
            &[],
            None,
        )?;
        op_id_recorded = Some(op);
        branch_created = Some(previous.is_none());
    }

    // 8. Store verified bundle provenance receipt in a separate local metadata directory
    //    (`.ord/bundles/<digest_hex>.json`) so `ord verify` continues to pass cleanly.
    let receipt_path = write_provenance_receipt(
        &repo,
        &verified,
        branch_plan.as_ref().map(|(name, _)| name.as_str()),
        &selected_tip,
        op_id_recorded.as_ref(),
    )?;

    // Decode the imported tip's Change_ID for output.
    let tip_change =
        Change::decode(&repo.store().get(&selected_tip)?).map_err(KernelError::from)?;

    if ctx.is_json() {
        let out = json::success(
            "bundle import",
            Json::Object(vec![
                ("version", Json::text(BUNDLE_VERSION)),
                ("digest", Json::text(verified.payload_digest.render())),
                (
                    "branch",
                    branch_plan
                        .as_ref()
                        .map_or(Json::Null, |(name, _)| Json::text(name.clone())),
                ),
                (
                    "branch_created",
                    branch_created.map_or(Json::Null, Json::Bool),
                ),
                ("tip", Json::text(selected_tip.render())),
                ("change_id", Json::text(tip_change.id.render())),
                (
                    "revisions",
                    Json::Number(
                        u64::try_from(verified.payload.revisions.len()).unwrap_or(u64::MAX),
                    ),
                ),
                ("objects_staged", Json::Number(stored_objects)),
                (
                    "op_id",
                    op_id_recorded
                        .as_ref()
                        .map_or(Json::Null, |id| Json::text(id.render())),
                ),
                (
                    "receipt_path",
                    Json::text(escape(receipt_path.as_os_str().as_encoded_bytes())),
                ),
                ("signers", signers_to_json(&verified.signers)),
            ]),
        );
        write_stdout(ctx, &out)
    } else {
        let style = ctx.presentation().style();
        let branch_msg = match (&branch_plan, branch_created) {
            (Some((name, _)), Some(true)) => {
                format!(
                    " and created branch {}",
                    style.branch_badge(&escape(name.as_bytes()))
                )
            }
            (Some((name, _)), Some(false)) => {
                format!(
                    " and updated branch {}",
                    style.branch_badge(&escape(name.as_bytes()))
                )
            }
            _ => String::new(),
        };
        let msg = format!(
            "{} {} revision(s) ({} object(s)){} -> {} ({})\n",
            style.ok("imported"),
            verified.payload.revisions.len(),
            stored_objects,
            branch_msg,
            tip_change.id.render(),
            selected_tip.render(),
        );
        ctx.print_human(&msg)
    }
}

fn select_target_tip(
    verified: &VerifiedBundle,
    requested: Option<&str>,
) -> Result<ObjectId, CliError> {
    if let Some(spec) = requested {
        let spec_trimmed = spec.trim();
        let matches: Vec<&ObjectId> = verified
            .payload
            .revisions
            .iter()
            .filter(|id| {
                let rendered = id.render();
                let hex_only = hex::encode(id.digest());
                rendered == spec_trimmed
                    || rendered.starts_with(spec_trimmed)
                    || hex_only.starts_with(spec_trimmed)
            })
            .collect();
        return match matches.as_slice() {
            [only] => Ok((*only).clone()),
            [] => Err(CliError::Bundle(format!(
                "revision '{}' not found in bundle",
                escape(spec_trimmed.as_bytes())
            ))),
            _ => Err(CliError::Bundle(format!(
                "revision prefix '{}' is ambiguous inside bundle",
                escape(spec_trimmed.as_bytes())
            ))),
        };
    }
    match verified.payload.tips.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(CliError::Bundle("bundle has no tip revisions".into())),
        many => Err(CliError::Bundle(format!(
            "bundle contains {} tips; pass '--revision <REV>' to choose which revision to point the branch at",
            many.len()
        ))),
    }
}

fn is_fast_forward_in_bundle(
    store: &dyn ObjectStore,
    verified: &VerifiedBundle,
    existing: &ObjectId,
    target: &ObjectId,
) -> Result<bool, CliError> {
    if existing == target {
        return Ok(true);
    }
    let bundle_objects: HashMap<&ObjectId, &[u8]> = verified
        .payload
        .objects
        .iter()
        .map(|(id, raw)| (id, raw.as_slice()))
        .collect();
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    visited.insert(target.clone());
    queue.push_back(target.clone());

    while let Some(cur) = queue.pop_front() {
        let change = if let Some(raw) = bundle_objects.get(&cur) {
            Change::decode(raw).map_err(KernelError::from)?
        } else if store.contains(&cur)? {
            Change::decode(&store.get(&cur)?).map_err(KernelError::from)?
        } else {
            continue;
        };
        for parent in &change.parents {
            if parent == existing {
                return Ok(true);
            }
            if visited.insert(parent.clone()) {
                queue.push_back(parent.clone());
            }
        }
    }
    Ok(false)
}

fn write_provenance_receipt(
    repo: &Repo,
    verified: &VerifiedBundle,
    branch: Option<&str>,
    tip: &ObjectId,
    op_id: Option<&ObjectId>,
) -> Result<PathBuf, CliError> {
    let dir = repo.dir().join("bundles");
    fs::create_dir_all(&dir).map_err(|e| CliError::io(&dir, e))?;
    let digest_hex = hex::encode(verified.payload_digest.digest());
    let receipt_path = dir.join(format!("{digest_hex}.json"));
    let receipt = Json::Object(vec![
        ("schema", Json::text("ordinality.bundle-receipt.v1")),
        ("bundle_version", Json::text(BUNDLE_VERSION)),
        (
            "bundle_digest",
            Json::text(verified.payload_digest.render()),
        ),
        (
            "source_repository",
            Json::text(hex::encode(verified.payload.source_repo)),
        ),
        (
            "exporter_key_id",
            Json::text(hex::encode(verified.exporter_key_id.as_bytes())),
        ),
        ("signing_time", Json::Number(verified.signing_time)),
        ("imported_at", Json::Number(SystemClock.now())),
        ("branch", branch.map_or(Json::Null, Json::text)),
        ("tip", Json::text(tip.render())),
        (
            "local_op_id",
            op_id.map_or(Json::Null, |id| Json::text(id.render())),
        ),
        (
            "bases",
            Json::Array(
                verified
                    .payload
                    .bases
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
        (
            "revisions",
            Json::Array(
                verified
                    .payload
                    .revisions
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
        ("signers", signers_to_json(&verified.signers)),
    ]);
    let mut rendered = receipt.render();
    rendered.push('\n');
    atomic_publish_file(
        &receipt_path,
        rendered.as_bytes(),
        AtomicPublishOptions {
            temp_prefix: Some("bundle-receipt"),
            sync_parent_dir: true,
            ..AtomicPublishOptions::default()
        },
    )
    .map_err(|e| CliError::io(&receipt_path, e.into()))?;
    flush_dir(&dir)?;
    Ok(receipt_path)
}
