//! `ord bundle import <PATH> [--allow-untrusted] [--json]`: verify and import
//! a draft `.ordb` change bundle into the current repository.
//!
//! All cryptographic verification (transport digest, object hashes, canonical
//! decoding, per-signer operation chains, agent delegations, path scopes) and
//! `TrustStore::load_merged` checks complete BEFORE any write lock is acquired
//! or any file in `.ord/` is mutated.

use std::collections::HashSet;
use std::io;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile as KernelProfile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::{op_type, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::verify::verify_bundle_file;
use super::{write_file_atomic, BundleImportArgs};
use crate::commands::log::print;
use crate::commands::{open_index_write, RunContext};
use crate::error::CliError;
use crate::helpers::{load_view, read_bounded};
use crate::json::{self, Json};
use crate::keys::{delegation_path, ensure_signer_file, publish_delegation, LazySigner};
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::trust::TrustStore;

const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// Runs `ord bundle import <PATH> [--allow-untrusted] [--json]`.
pub fn import(args: &BundleImportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let path = ctx.resolve_external(&args.path);

    // Phase 1 (strictly read-only): open repo read-only, load merged TrustStore,
    // verify the entire bundle offline, and check trust + compatibility before
    // taking any write lock or mutating `.ord/`.
    let (raw_bytes, verified) = {
        let repo_ro = Repo::open(ctx.repo_dir(), LockMode::Read)?;
        let global_store = KeyStore::device_default().ok();
        let trust = TrustStore::load_merged(Some(&repo_ro), global_store.as_ref())?;

        let (raw_bytes, verified) = verify_bundle_file(&path, &trust)?;

        let config = repo_ro.config();
        if verified.hash != config.hash {
            return Err(CliError::Bundle(format!(
                "bundle hash algorithm ({}) does not match repository hash algorithm ({})",
                verified.hash.name(),
                config.hash.name()
            )));
        }
        if config.profile == KernelProfile::Strict && verified.profile != KernelProfile::Strict {
            return Err(CliError::Bundle(
                "strict repository refuses non-strict change bundle".to_owned(),
            ));
        }

        if !args.allow_untrusted {
            let untrusted = verified.untrusted_key_ids();
            if !untrusted.is_empty() {
                return Err(CliError::UntrustedSigner { key_ids: untrusted });
            }
        }
        (raw_bytes, verified)
    };

    // Phase 2 (exclusive write): persist verified objects, signers, delegations,
    // provenance archive, and record one signed local `BUNDLE_IMPORT` operation.
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let lazy_signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let signer = lazy_signer.resolve()?;

    // 2a. Store all verified content-addressed objects not already present.
    let store = repo.store();
    let mut to_store: Vec<&[u8]> = Vec::new();
    let mut objects_stored: usize = 0;
    for obj in &verified.decoded.bundle.objects {
        let id = ObjectId::of_encoded(verified.hash, &obj.bytes);
        if !store.contains(&id)? {
            to_store.push(obj.bytes.as_slice());
        }
    }
    if !to_store.is_empty() {
        store.put_batch(&to_store)?;
        objects_stored = to_store.len();
    }

    // 2b. Store all referenced signer public key files.
    for key in verified.signer_keys.values() {
        ensure_signer_file(&repo, key)?;
    }

    // 2c. Store all referenced agent run delegation records.
    for (run_id, signed_delegation) in &verified.delegations {
        let dest = delegation_path(&repo, run_id);
        let expected_bytes = StoredRecord::from_signed(signed_delegation).encode()?;
        match read_bounded(&dest, MAX_DELEGATION_FILE_LEN) {
            Ok(existing) if existing == expected_bytes => continue,
            Ok(_) => {
                return Err(CliError::Bundle(format!(
                    "conflicting delegation file already exists for run {}",
                    hex::encode(run_id)
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(CliError::Io { path: dest, source }),
        }
        let rec = signed_delegation
            .decode_record()
            .map_err(pqvcs_kernel::KernelError::from)?;
        let Some(delegator_key) = verified.signer_keys.get(&rec.delegator) else {
            return Err(CliError::Bundle(format!(
                "missing delegator key for run {}",
                hex::encode(run_id)
            )));
        };
        publish_delegation(&repo, run_id, signed_delegation, delegator_key)?;
    }

    // 2d. Store the verified `.ordb` provenance archive under `.ord/bundles/<digest>.ordb`.
    let digest_hex = hex::encode(verified.decoded.transport_digest);
    let archive_path = repo
        .dir()
        .join("bundles")
        .join(format!("{digest_hex}.ordb"));
    if !archive_path.exists() {
        write_file_atomic(&archive_path, &raw_bytes)?;
    }

    // 2e. Build the new View: keep working_copy, existing branches, and existing
    // tags unchanged; add non-conflicting `bundle/<short-digest>` ref(s) pointing
    // to each requested tip revision so the imported history is discoverable and
    // `ord undo` cleanly restores the previous View.
    let current_view_id = idx
        .current_view()
        .ok_or_else(|| CliError::Bundle("repository has no current view".to_owned()))?;
    let old_view = load_view(repo.store(), current_view_id)?;
    let mut branches: Vec<(Vec<u8>, ObjectId)> = old_view.branches().to_vec();
    let mut existing_names: HashSet<Vec<u8>> =
        branches.iter().map(|(name, _)| name.clone()).collect();
    let short_digest = digest_hex.get(..12).unwrap_or(&digest_hex);
    let mut created_refs: Vec<String> = Vec::with_capacity(verified.requested_revisions.len());

    for (tip_idx, tip_rev) in verified.requested_revisions.iter().enumerate() {
        let base_name = if verified.requested_revisions.len() == 1 {
            format!("bundle/{short_digest}")
        } else {
            format!("bundle/{short_digest}/{}", tip_idx.saturating_add(1))
        };
        let mut candidate = base_name.clone();
        let mut suffix: usize = 2;
        while existing_names.contains(candidate.as_bytes()) {
            candidate = format!("{base_name}-{suffix}");
            suffix = suffix.saturating_add(1);
        }
        existing_names.insert(candidate.as_bytes().to_vec());
        branches.push((candidate.as_bytes().to_vec(), tip_rev.clone()));
        created_refs.push(candidate);
    }

    let new_view = View::new_with_tags(
        old_view.working_copy.clone(),
        branches,
        old_view.tags().to_vec(),
    )?;

    let imported_revs: Vec<ObjectId> = verified
        .revisions
        .iter()
        .map(|r| r.revision_id.clone())
        .collect();

    let op_id = record(
        &repo,
        &mut idx,
        signer,
        op_type::BUNDLE_IMPORT,
        &new_view,
        &imported_revs,
        None,
    )?;

    if args.json {
        let data = Json::Object(vec![
            ("format", Json::text("pqvcs/change-bundle/v1")),
            ("draft", Json::Bool(true)),
            ("transport_digest", Json::text(digest_hex)),
            ("op_id", Json::text(op_id.render())),
            (
                "revisions_imported",
                Json::Number(u64::try_from(imported_revs.len()).unwrap_or(u64::MAX)),
            ),
            (
                "objects_stored",
                Json::Number(u64::try_from(objects_stored).unwrap_or(u64::MAX)),
            ),
            (
                "signers",
                Json::Number(u64::try_from(verified.signers.len()).unwrap_or(u64::MAX)),
            ),
            (
                "agent_runs",
                Json::Number(u64::try_from(verified.agent_runs.len()).unwrap_or(u64::MAX)),
            ),
            (
                "branches",
                Json::Array(created_refs.into_iter().map(Json::text).collect()),
            ),
            ("allow_untrusted", Json::Bool(args.allow_untrusted)),
        ]);
        print(&json::success("bundle import", data))
    } else {
        let text = format!(
            "Imported draft .ordb change bundle (sha384:{digest_hex}): {} revision(s), {} new object(s), {} signer(s), {} agent run(s)\n  Branch(es): {}\n  Operation: {}\n",
            imported_revs.len(),
            objects_stored,
            verified.signers.len(),
            verified.agent_runs.len(),
            created_refs.join(", "),
            op_id.render(),
        );
        print(&text)
    }
}
