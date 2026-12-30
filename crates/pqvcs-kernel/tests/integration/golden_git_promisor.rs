//! Golden vectors for `GitPromisorRef` (`vectors/git/promisors.txt`).
//!
//! Separated from `golden_git.rs` to keep test files within the repository's
//! file-size ratchet; `golden_git::write_git_vectors` invokes [`write_promisors`].

use pqvcs_kernel::git::{GitId, GitPromisorRef};
use pqvcs_kernel::object::ObjectKind;

use crate::golden::{check_encoding, check_object_kind, check_reference, Out};
use crate::golden_git::{hex_bytes, opt, production_format, spec_format, FORMAT_NOTE};
use crate::reference::git as spec;
use crate::vector_file::parse;

const PROMISORS: &str = include_str!("../../vectors/git/promisors.txt");

#[test]
fn git_promisor_vectors() {
    let cases = parse(PROMISORS);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let filter = opt(case.one("filter"));
        let format = spec_format(case.u64("format"));
        check_reference(
            case,
            &spec::git_promisor(format, case.one("git_id"), filter.as_deref()),
        );

        let format = production_format(case.u64("format"));
        let promisor = GitPromisorRef {
            id: GitId::new(format, case.one("git_id")).unwrap(),
            filter,
        };
        check_encoding(case, &promisor);
        check_object_kind(case, ObjectKind::GitPromisorRef);
    }
}

pub(crate) fn write_promisors() {
    let mut out = Out::new(&format!(
        "Golden vectors for Git_Promisor_Ref objects (pqvcs/gitpromisor/v1). Part of the open file-format spec.
Fields after the domain tag: object format (u64), Git_ID (bytes), optional filter (bytes; empty when absent).
{FORMAT_NOTE}"
    ));
    let rows = [
        (
            "sha1_blob_none",
            "A Git_Promisor_Ref in the sha1 object format with partial-clone filter \"blob:none\".",
            spec::ObjectFormat::Sha1,
            hex_bytes("64ae1fb64118eb18ff1b9ba6924a86923bcf276e"),
            Some(&b"blob:none"[..]),
        ),
        (
            "sha256_no_filter",
            "A Git_Promisor_Ref in the sha256 object format with no filter metadata.",
            spec::ObjectFormat::Sha256,
            hex_bytes("7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a"),
            None,
        ),
    ];
    for (name, comment, format, id, filter) in rows {
        let encoding = spec::git_promisor(format, &id, filter);
        out.case(name, comment);
        out.kv("format", &format.code().to_be_bytes());
        out.kv("git_id", &id);
        out.kv("filter", filter.unwrap_or(b""));
        out.ids_of(&encoding);
    }
    out.write("vectors/git", "promisors.txt");
}
