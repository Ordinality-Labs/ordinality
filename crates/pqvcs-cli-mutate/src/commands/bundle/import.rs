//! `ord bundle import <PATH>`: verifies a signed `.ordb` bundle, checks
//! prerequisite bases, stages its object closure atomically via
//! `repo.with_store_batch`, updates packaged branches and tags in one atomic
//! `View` operation, and stores a local provenance receipt outside `.ord/oplog`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_git::BridgeContextGitExt;
use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::refs::{find_ref_conflict, find_tag_conflict, BundleTagKind};
use super::verify::{signers_to_json, verify_bundle_file, VerifiedBundle};
use super::BundleImportArgs;
use crate::commands::branch::validate_branch_name;
use crate::commands::integrate::after_snapshot;
use crate::commands::save::{print_snapshot_warnings, write_stdout};
use crate::commands::{BridgeContext, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::git::config::{find_and_read, FoundGitConfig};
use crate::git::refs::txn::files_name_folding;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::ops::record;
use crate::repo::{flush_dir, LockMode, Repo};

pub(super) struct PlannedBranch {
    pub(super) name: Vec<u8>,
    pub(super) target: ObjectId,
    pub(super) created: bool,
}

pub(super) struct PlannedTag {
    pub(super) name: Vec<u8>,
    pub(super) target: ObjectId,
    pub(super) kind: BundleTagKind,
    pub(super) tag_object: Option<ObjectId>,
    pub(super) created: bool,
}

pub(super) struct ImportPlan {
    /// Single-branch target tip when in single-branch/legacy mode or single-tip bundle.
    selected_tip: Option<ObjectId>,
    /// Legacy single-branch name (only set when `--branch` was passed).
    single_branch: Option<(String, bool)>,
    pub(super) branches: Vec<PlannedBranch>,
    pub(super) tags: Vec<PlannedTag>,
}

pub(super) fn import(args: &BundleImportArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.branch.is_some() && args.prefix.is_some() {
        return Err(CliError::Bundle(
            "cannot combine '--branch' with '--prefix'".into(),
        ));
    }
    if let Some(prefix) = args.prefix.as_deref()
        && prefix.is_empty()
    {
        return Err(CliError::Bundle("'--prefix' must not be empty".into()));
    }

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

    // 4. Open index and run pre-command preparation (working-copy snapshot +
    //    colocated Git import) ONLY after cryptographic verification, trust
    //    checks, and hash-algorithm compatibility have passed.
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = crate::commands::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (plan, stored_objects, op_id_recorded) = (|| -> Result<_, CliError> {
        // 5. Verify every prerequisite base Change exists in the target FsStore BEFORE writing anything.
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

        // 6. Validate branch/tag plan (including folded ref conflicts) BEFORE mutating object store or oplog.
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "bundle import requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let folding = resolve_ref_folding(&repo, &mut bridge)?;

        let plan = build_import_plan(repo.store(), &view, &verified, args, folding)?;
        let mutates_view = !plan.branches.is_empty() || !plan.tags.is_empty();

        // Resolve signer before staging objects if we will record a local View operation.
        if mutates_view {
            let _ = signer.resolve()?;
        }

        // 7. Stage the verified object closure atomically via `repo.with_store_batch`.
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

        // 8. Record one atomic local View update (keeping foreign LocalOperationRecord
        //    frames completely out of `.ord/oplog`).
        let mut op_id_recorded: Option<ObjectId> = None;
        if mutates_view {
            let mut next_branches = view.branches().to_vec();
            for pb in &plan.branches {
                next_branches.retain(|(existing, _)| existing.as_slice() != pb.name.as_slice());
                next_branches.push((pb.name.clone(), pb.target.clone()));
            }

            let mut next_tags = view.tags().to_vec();
            let mut next_tag_objects = view.tag_objects().to_vec();
            for pt in &plan.tags {
                next_tags.retain(|(existing, _)| existing.as_slice() != pt.name.as_slice());
                next_tags.push((pt.name.clone(), pt.target.clone()));
                next_tag_objects.retain(|(existing, _)| existing.as_slice() != pt.name.as_slice());
                if let Some(tag_obj_id) = &pt.tag_object {
                    next_tag_objects.push((pt.name.clone(), tag_obj_id.clone()));
                }
            }

            let next_view = View::new_with_tag_objects(
                view.default_working_copy().clone(),
                next_branches,
                next_tags,
                view.workspaces().to_vec(),
                next_tag_objects,
            )?;
            let op_kind = if !plan.branches.is_empty() {
                op_type::BRANCH
            } else {
                op_type::TAG
            };
            let op = record(
                &repo,
                &mut idx,
                signer.resolve()?,
                op_kind,
                &next_view,
                &[],
                None,
            )?;
            op_id_recorded = Some(op);
        }

        Ok((plan, stored_objects, op_id_recorded))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    // 9. Store verified bundle provenance receipt, export updated View to colocated Git,
    //    and emit command output. Wrap any failure with RecordedThenFailed when an op was recorded.
    let recorded_op = op_id_recorded.as_ref().or(report.op.as_ref());
    (|| -> Result<(), CliError> {
        let receipt_path =
            write_provenance_receipt(&repo, &verified, &plan, op_id_recorded.as_ref())?;
        crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

        // Decode the imported tip's Change_ID when a single tip is defined.
        let tip_change = match &plan.selected_tip {
            Some(tip_id) => {
                Some(Change::decode(&repo.store().get(tip_id)?).map_err(KernelError::from)?)
            }
            None => None,
        };

        if ctx.is_json() {
            let out = json::success(
                "bundle import",
                Json::Object(vec![
                    ("version", Json::text(verified.version.as_str())),
                    ("digest", Json::text(verified.payload_digest.render())),
                    (
                        "branch",
                        plan.single_branch
                            .as_ref()
                            .map_or(Json::Null, |(name, _)| Json::text(name.clone())),
                    ),
                    (
                        "branch_created",
                        plan.single_branch
                            .as_ref()
                            .map_or(Json::Null, |(_, created)| Json::Bool(*created)),
                    ),
                    ("branches", planned_branches_to_json(&plan.branches)),
                    ("tags", planned_tags_to_json(&plan.tags)),
                    (
                        "tip",
                        plan.selected_tip
                            .as_ref()
                            .map_or(Json::Null, |id| Json::text(id.render())),
                    ),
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
                    (
                        "change_id",
                        tip_change
                            .as_ref()
                            .map_or(Json::Null, |ch| Json::text(ch.id.render())),
                    ),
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
            let msg = if let Some((name, created)) = &plan.single_branch {
                let verb = if *created { "created" } else { "updated" };
                let tip_suffix = match (&tip_change, &plan.selected_tip) {
                    (Some(ch), Some(tip)) => format!(" -> {} ({})", ch.id.render(), tip.render()),
                    _ => String::new(),
                };
                format!(
                    "{} {} revision(s) ({} object(s)) and {verb} branch {}{tip_suffix}\n",
                    style.ok("imported"),
                    verified.payload.revisions.len(),
                    stored_objects,
                    style.branch_badge(&escape(name.as_bytes())),
                )
            } else if !plan.branches.is_empty() || !plan.tags.is_empty() {
                format!(
                    "{} {} revision(s) ({} object(s), {} branch(es), {} tag(s))\n",
                    style.ok("imported"),
                    verified.payload.revisions.len(),
                    stored_objects,
                    plan.branches.len(),
                    plan.tags.len(),
                )
            } else {
                let tip_suffix = match (&tip_change, &plan.selected_tip) {
                    (Some(ch), Some(tip)) => format!(" -> {} ({})", ch.id.render(), tip.render()),
                    _ => String::new(),
                };
                format!(
                    "{} {} revision(s) ({} object(s)){tip_suffix}\n",
                    style.ok("imported"),
                    verified.payload.revisions.len(),
                    stored_objects,
                )
            };
            ctx.print_human(&msg)
        }
    })()
    .map_err(|source| after_snapshot(recorded_op, source))
}

fn resolve_ref_folding(repo: &Repo, bridge: &mut BridgeContext) -> Result<NameFolding, CliError> {
    if !bridge.is_colocated(repo) {
        return Ok(NameFolding::default());
    }
    if let Some(cfg) = bridge.config() {
        return Ok(files_name_folding(cfg));
    }
    match find_and_read(repo)? {
        FoundGitConfig::Ready(git, cfg) => {
            let folding = files_name_folding(&cfg);
            bridge.set_git(git);
            bridge.set_config(*cfg);
            Ok(folding)
        }
        FoundGitConfig::Unavailable(_) => Ok(NameFolding::default()),
    }
}

pub(super) fn build_import_plan(
    store: &dyn ObjectStore,
    view: &View,
    verified: &VerifiedBundle,
    args: &BundleImportArgs,
    folding: NameFolding,
) -> Result<ImportPlan, CliError> {
    let mut ancestry = BundleAncestryChecker::new(store, &verified.payload.objects);
    let has_importable_refs = !verified.payload.branches.is_empty()
        || (!args.no_tags && !verified.verified_tags.is_empty());

    // Single-branch / legacy mode: `--branch` was passed, or the bundle carries no importable refs.
    if args.branch.is_some() || !has_importable_refs {
        if let Some(branch_name) = args.branch.as_deref() {
            let selected_tip = select_target_tip(verified, args.revision.as_deref())?;
            validate_branch_name(branch_name)?;
            let name_bytes = branch_name.as_bytes();
            if let Some(conflict) = find_ref_conflict(view.branches(), name_bytes, folding) {
                return Err(CliError::Branch(format!(
                    "cannot update branch '{}': conflicts with existing branch '{}'",
                    escape(name_bytes),
                    escape(conflict),
                )));
            }
            let previous = view.branch(name_bytes).cloned();
            if let Some(prev_id) = &previous
                && !args.force
                && !ancestry.is_fast_forward(prev_id, &selected_tip)?
            {
                return Err(CliError::Branch(format!(
                    "branch '{}' already exists at {} and is not an ancestor of imported revision {}; pass --force to move it",
                    escape(name_bytes),
                    prev_id.render(),
                    selected_tip.render(),
                )));
            }
            let created = previous.is_none();
            let planned_tags = plan_tags(view, verified, args, folding)?;
            return Ok(ImportPlan {
                selected_tip: Some(selected_tip.clone()),
                single_branch: Some((branch_name.to_owned(), created)),
                branches: vec![PlannedBranch {
                    name: name_bytes.to_vec(),
                    target: selected_tip,
                    created,
                }],
                tags: planned_tags,
            });
        }
        let selected_tip = if args.revision.is_some() {
            Some(select_target_tip(verified, args.revision.as_deref())?)
        } else {
            match verified.payload.tips.as_slice() {
                [only] => Some(only.clone()),
                _ => None,
            }
        };
        return Ok(ImportPlan {
            selected_tip,
            single_branch: None,
            branches: Vec::new(),
            tags: Vec::new(),
        });
    }

    // Multi-ref atomic mode: `--branch` omitted on a v2 bundle with packaged refs.
    if args.revision.is_some() {
        return Err(CliError::Bundle(
            "'--revision' can only be used with '--branch' or bundles without named refs".into(),
        ));
    }

    let mut planned_branches = Vec::with_capacity(verified.payload.branches.len());
    let mut planned_branch_pairs: Vec<(Vec<u8>, ObjectId)> =
        Vec::with_capacity(verified.payload.branches.len());

    for (orig_name, target) in &verified.payload.branches {
        let dest_name = match args.prefix.as_deref() {
            Some(prefix) => [prefix.as_bytes(), orig_name.as_slice()].concat(),
            None => orig_name.clone(),
        };
        let dest_str = std::str::from_utf8(&dest_name).map_err(|_| {
            CliError::Branch(format!(
                "imported branch name '{}' is not valid UTF-8",
                escape(&dest_name)
            ))
        })?;
        validate_branch_name(dest_str)?;
        if let Some(conflict) = find_ref_conflict(view.branches(), &dest_name, folding) {
            return Err(CliError::Branch(format!(
                "cannot update branch '{}': conflicts with existing branch '{}'",
                escape(&dest_name),
                escape(conflict),
            )));
        }
        if let Some(conflict) = find_ref_conflict(&planned_branch_pairs, &dest_name, folding) {
            return Err(CliError::Branch(format!(
                "cannot import branch '{}': conflicts with imported branch '{}'",
                escape(&dest_name),
                escape(conflict),
            )));
        }
        let previous = view.branch(&dest_name).cloned();
        if let Some(prev_id) = &previous
            && !args.force
            && !ancestry.is_fast_forward(prev_id, target)?
        {
            return Err(CliError::Branch(format!(
                "branch '{}' already exists at {} and is not an ancestor of imported revision {}; pass --force to move it",
                escape(&dest_name),
                prev_id.render(),
                target.render(),
            )));
        }
        planned_branch_pairs.push((dest_name.clone(), target.clone()));
        planned_branches.push(PlannedBranch {
            name: dest_name,
            target: target.clone(),
            created: previous.is_none(),
        });
    }

    let planned_tags = plan_tags(view, verified, args, folding)?;

    let selected_tip = match verified.payload.tips.as_slice() {
        [only] => Some(only.clone()),
        _ => None,
    };

    Ok(ImportPlan {
        selected_tip,
        single_branch: None,
        branches: planned_branches,
        tags: planned_tags,
    })
}

fn plan_tags(
    view: &View,
    verified: &VerifiedBundle,
    args: &BundleImportArgs,
    folding: NameFolding,
) -> Result<Vec<PlannedTag>, CliError> {
    if args.no_tags {
        return Ok(Vec::new());
    }
    let mut planned_tags = Vec::with_capacity(verified.verified_tags.len());
    let mut planned_tag_pairs: Vec<(Vec<u8>, ObjectId)> =
        Vec::with_capacity(verified.verified_tags.len());
    for tag in &verified.verified_tags {
        if let Some(conflict) = find_tag_conflict(view.tags(), &tag.name, folding) {
            return Err(CliError::Tag(format!(
                "cannot import tag '{}': conflicts with existing tag '{}'",
                escape(&tag.name),
                escape(conflict),
            )));
        }
        if let Some(conflict) = find_tag_conflict(&planned_tag_pairs, &tag.name, folding) {
            return Err(CliError::Tag(format!(
                "cannot import tag '{}': conflicts with imported tag '{}'",
                escape(&tag.name),
                escape(conflict),
            )));
        }
        let previous = view.tag(&tag.name);
        if let Some(prev_target) = previous {
            let prev_tag_obj = view.tag_object(&tag.name);
            if !args.force
                && (prev_target != &tag.target || prev_tag_obj != tag.tag_object.as_ref())
            {
                return Err(CliError::Tag(format!(
                    "tag '{}' already exists; pass --force to overwrite it",
                    escape(&tag.name),
                )));
            }
        }
        planned_tag_pairs.push((tag.name.clone(), tag.target.clone()));
        planned_tags.push(PlannedTag {
            name: tag.name.clone(),
            target: tag.target.clone(),
            kind: tag.kind,
            tag_object: tag.tag_object.clone(),
            created: previous.is_none(),
        });
    }
    Ok(planned_tags)
}

fn planned_branches_to_json(branches: &[PlannedBranch]) -> Json {
    Json::Array(
        branches
            .iter()
            .map(|b| {
                Json::Object(vec![
                    ("name", Json::text(escape(&b.name))),
                    ("target", Json::text(b.target.render())),
                    ("created", Json::Bool(b.created)),
                ])
            })
            .collect(),
    )
}

fn planned_tags_to_json(tags: &[PlannedTag]) -> Json {
    Json::Array(
        tags.iter()
            .map(|t| {
                Json::Object(vec![
                    ("name", Json::text(escape(&t.name))),
                    ("target", Json::text(t.target.render())),
                    ("kind", Json::text(t.kind.as_str())),
                    (
                        "tag_object",
                        t.tag_object
                            .as_ref()
                            .map_or(Json::Null, |id| Json::text(id.render())),
                    ),
                    ("created", Json::Bool(t.created)),
                ])
            })
            .collect(),
    )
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

pub(super) struct BundleAncestryChecker<'a> {
    store: &'a dyn ObjectStore,
    objects: &'a [(ObjectId, Vec<u8>)],
    bundle_objects: Option<HashMap<&'a ObjectId, &'a [u8]>>,
    parents_cache: HashMap<ObjectId, Option<Vec<ObjectId>>>,
}

impl<'a> BundleAncestryChecker<'a> {
    pub(super) fn new(store: &'a dyn ObjectStore, objects: &'a [(ObjectId, Vec<u8>)]) -> Self {
        Self {
            store,
            objects,
            bundle_objects: None,
            parents_cache: HashMap::new(),
        }
    }

    pub(super) fn is_fast_forward(
        &mut self,
        existing: &ObjectId,
        target: &ObjectId,
    ) -> Result<bool, CliError> {
        if existing == target {
            return Ok(true);
        }
        let mut visited: HashSet<ObjectId> = HashSet::new();
        let mut queue: VecDeque<ObjectId> = VecDeque::new();
        visited.insert(target.clone());
        queue.push_back(target.clone());

        while let Some(cur) = queue.pop_front() {
            let Some(parents) = self.parents_of(&cur)? else {
                continue;
            };
            for parent in parents {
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

    fn parents_of(&mut self, id: &ObjectId) -> Result<Option<&[ObjectId]>, CliError> {
        if !self.parents_cache.contains_key(id) {
            let bundle_objects = self.bundle_objects.get_or_insert_with(|| {
                self.objects
                    .iter()
                    .map(|(obj_id, raw)| (obj_id, raw.as_slice()))
                    .collect()
            });
            let parents = if let Some(raw) = bundle_objects.get(id) {
                let change = Change::decode(raw).map_err(KernelError::from)?;
                Some(change.parents)
            } else if self.store.contains(id)? {
                let change = Change::decode(&self.store.get(id)?).map_err(KernelError::from)?;
                Some(change.parents)
            } else {
                None
            };
            self.parents_cache.insert(id.clone(), parents);
        }
        Ok(self.parents_cache.get(id).and_then(Option::as_deref))
    }

    #[cfg(test)]
    pub(super) fn has_built_object_map(&self) -> bool {
        self.bundle_objects.is_some()
    }
}

fn write_provenance_receipt(
    repo: &Repo,
    verified: &VerifiedBundle,
    plan: &ImportPlan,
    op_id: Option<&ObjectId>,
) -> Result<PathBuf, CliError> {
    let dir = repo.dir().join("bundles");
    fs::create_dir_all(&dir).map_err(|e| CliError::io(&dir, e))?;
    let digest_hex = hex::encode(verified.payload_digest.digest());
    let receipt_path = dir.join(format!("{digest_hex}.json"));
    let receipt = Json::Object(vec![
        ("schema", Json::text("ordinality.bundle-receipt.v1")),
        ("bundle_version", Json::text(verified.version.as_str())),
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
        (
            "branch",
            plan.single_branch
                .as_ref()
                .map_or(Json::Null, |(name, _)| Json::text(name.clone())),
        ),
        ("branches", planned_branches_to_json(&plan.branches)),
        ("tags", planned_tags_to_json(&plan.tags)),
        (
            "tip",
            plan.selected_tip
                .as_ref()
                .map_or(Json::Null, |id| Json::text(id.render())),
        ),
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
