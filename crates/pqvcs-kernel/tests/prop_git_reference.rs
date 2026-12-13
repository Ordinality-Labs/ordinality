//! M3 Git bridge encodings against the independent reference encoder (M3
//! design.md, "Correctness Properties").
//!
//! The mapping below reads struct fields and matches enum variants only;
//! every code, tag string and field order comes from the spec through
//! `tests/reference/git.rs` and `tests/reference/history.rs`.

#[path = "reference/mod.rs"]
mod reference;
#[path = "integration/strategies.rs"]
mod strategies;

use pqvcs_kernel::git::{
    ForeignEntry, GitCommitRecord, GitLink, GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::record::op_type;
use proptest::prelude::*;
use reference::encoding::{object_id, Field};
use reference::git as spec;
use reference::history as spec_history;
use strategies::{git_record, GitRecord};

fn alg_name(alg: HashAlgorithm) -> &'static str {
    match alg {
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
    }
}

fn object_id_fields(id: &ObjectId) -> Vec<Field> {
    object_id(alg_name(id.alg()), id.digest())
}

fn spec_format(format: ObjectFormat) -> spec::ObjectFormat {
    match format {
        ObjectFormat::Sha1 => spec::ObjectFormat::Sha1,
        ObjectFormat::Sha256 => spec::ObjectFormat::Sha256,
    }
}

fn spec_origin(origin: Origin) -> u64 {
    match origin {
        Origin::Exported => spec::ORIGIN_EXPORTED,
        Origin::Observed => spec::ORIGIN_OBSERVED,
    }
}

fn spec_foreign(entry: &ForeignEntry) -> spec::ForeignEntry {
    spec::ForeignEntry {
        path: entry.path.clone(),
        mode: u64::from(entry.mode),
        id: entry.id.bytes().to_vec(),
    }
}

fn spec_head(head: &HeadState) -> spec::HeadState {
    match head {
        HeadState::Attached(name) => spec::HeadState::Attached(name.clone()),
        HeadState::Detached(id) => spec::HeadState::Detached(id.bytes().to_vec()),
        HeadState::Unborn(name) => spec::HeadState::Unborn(name.clone()),
    }
}

fn spec_commit(record: &GitCommitRecord) -> Vec<u8> {
    let foreign = record
        .foreign_entries()
        .iter()
        .map(spec_foreign)
        .collect::<Vec<_>>();
    spec::git_commit(
        spec_format(record.id.format()),
        record.id.bytes(),
        &record.body,
        &object_id_fields(&record.revision),
        spec_origin(record.origin),
        &foreign,
    )
}

fn spec_sync(record: &GitSyncRecord) -> Vec<u8> {
    let refs = record
        .refs()
        .iter()
        .map(|(name, id)| (name.clone(), id.bytes().to_vec()))
        .collect::<Vec<_>>();
    let commits = record
        .commits
        .iter()
        .map(object_id_fields)
        .collect::<Vec<_>>();
    let revisions = record
        .revisions
        .iter()
        .map(object_id_fields)
        .collect::<Vec<_>>();
    spec::git_sync(
        spec_format(record.format),
        &spec_head(&record.head),
        &refs,
        &commits,
        &revisions,
    )
}

fn spec_link(record: &GitLink) -> Vec<u8> {
    spec::git_link(spec_format(record.id.format()), record.id.bytes())
}

/// The reference encoding of a record, with fields in the Data Models order.
fn spec_encoding(record: &GitRecord) -> Vec<u8> {
    match record {
        GitRecord::Commit(r) => spec_commit(r),
        GitRecord::Sync(r) => spec_sync(r),
        GitRecord::Link(r) => spec_link(r),
    }
}

/// The domain tag the spec gives each format.
fn spec_tag(record: &GitRecord) -> &'static str {
    match record {
        GitRecord::Commit(_) => spec::TAG_GIT_COMMIT,
        GitRecord::Sync(_) => spec::TAG_GIT_SYNC,
        GitRecord::Link(_) => spec::TAG_GIT_LINK,
    }
}

fn tag_prefix(tag: &str) -> Vec<u8> {
    let mut prefix = tag.as_bytes().to_vec();
    prefix.push(0);
    prefix
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // Feature: m3-colocated-git, Property 2: Bridge encodings match the reference encoder
    #[test]
    fn prop_2_bridge_encodings_match_the_reference_encoder(record in git_record()) {
        let bytes = record.encode();
        let expected = spec_encoding(&record);
        prop_assert_eq!(&bytes, &expected);
        prop_assert!(bytes.starts_with(&tag_prefix(spec_tag(&record))));
        prop_assert_eq!(record.tag_name(), spec_tag(&record));
        prop_assert_eq!(EntryKind::Submodule.code(), spec_history::KIND_SUBMODULE);
        prop_assert_eq!(op_type::GIT_IMPORT, spec::OP_GIT_IMPORT);
        prop_assert_eq!(op_type::GIT_EXPORT, spec::OP_GIT_EXPORT);
    }
}
