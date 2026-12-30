//! Unit tests for `PrProvenanceRenderer`.

use std::collections::BTreeMap;

use pqvcs_cli_inspect::commands::provenance::{ProvenanceReport, ADVISORY_NOTE};
use pqvcs_cli_inspect::commands::verify::{ObjectKindCounts, Summary as VerifySummary};
use pqvcs_kernel::log::ReadReport;

use super::pr_provenance::PrProvenanceRenderer;
use crate::commands::RunContext;
use crate::term::Presentation;

#[test]
fn reuses_preflight_report_without_reopening_repo_or_re_verifying() {
    let ctx = RunContext::without_directory(Presentation::default());
    let report = ProvenanceReport {
        revset: "main..feat/cached".to_owned(),
        verification: VerifySummary {
            operations: 3,
            signers: Vec::new(),
            objects: 9,
            object_counts: ObjectKindCounts::default(),
            not_decoded: 0,
            report: ReadReport {
                unrecovered_tail_bytes: 0,
                unrecovered_tail_offset: 0,
            },
        },
        warnings: Vec::new(),
        human_signers: Vec::new(),
        agent_runs: Vec::new(),
    };
    let mut preflight = BTreeMap::new();
    preflight.insert(("main".to_owned(), "feat/cached".to_owned()), report);

    let mut renderer = PrProvenanceRenderer::new(&ctx, false, preflight);
    let md = renderer.render("main", "feat/cached").unwrap();
    assert_eq!(renderer.verification_calls, 0);
    assert!(md.contains("## Provenance Summary (main..feat/cached)"));
    assert!(md.contains(ADVISORY_NOTE));
}
