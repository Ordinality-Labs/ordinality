#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
#![forbid(unsafe_code)]

use pqvcs_evidence_gate_adapter::contract_vector::verify_checkpoint_packet;
use pqvcs_evidence_gate_adapter::final_unresolved_register::verify_final_unresolved_register_packet;
use pqvcs_evidence_gate_adapter::independent_acceptance::verify_independent_acceptance_packet;
use pqvcs_evidence_gate_adapter::m5_handoff::verify_m5_handoff_packet;
use pqvcs_evidence_gate_adapter::public_release::verify_public_release_packet;
use pqvcs_evidence_gate_adapter::verifier_admission::verify_verifier_admission_packet;
use pqvcs_evidence_gate_adapter::{verify_artifact_dir, AdapterError};
use pqvcs_server_qualification::public_release_gate::PublicReleaseError;
use std::path::PathBuf;

fn usage(exit: i32) -> ! {
    eprintln!("Usage:\n  pqvcs-evidence-gate-adapter verify --commit <git-commit-sha1> --tree <git-tree-sha1> <artifact-dir>\n  pqvcs-evidence-gate-adapter verify-contract-vector --commit <git-commit-sha1> --tree <git-tree-sha1> <packet.json>\n  pqvcs-evidence-gate-adapter verify-public-release --commit <git-commit-sha1> --tree <git-tree-sha1> <packet.json>\n  pqvcs-evidence-gate-adapter verify-verifier-admission --commit <git-commit-sha1> --tree <git-tree-sha1> <packet.json>\n  pqvcs-evidence-gate-adapter verify-m5-handoff --commit <git-commit-sha1> --tree <git-tree-sha1> <packet.json>\n  pqvcs-evidence-gate-adapter verify-independent-acceptance --commit <git-commit-sha1> --tree <git-tree-sha1> <packet.json>\n  pqvcs-evidence-gate-adapter verify-final-unresolved-register --commit <git-commit-sha1> --tree <git-tree-sha1> <packet.json>\n\nArtifacts are immutable runner outputs; this adapter never infers evidence from process success. Public-release verification never grants or implies publication rights; M5 handoff closure never authorizes M5; independent acceptance closure never authorizes public release; final unresolved-register verification never closes items or qualifies dependent claims.");
    std::process::exit(exit);
}
fn freeze_args(args: &[String]) -> Option<(String, String, PathBuf)> {
    if args.len() != 6
        || args.get(1).map(String::as_str) != Some("--commit")
        || args.get(3).map(String::as_str) != Some("--tree")
    {
        return None;
    }
    Some((
        args.get(2)?.clone(),
        args.get(4)?.clone(),
        PathBuf::from(args.get(5)?),
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        usage(0);
    }
    match args.first().map(String::as_str) {
        Some("verify") => {
            let Some((commit, tree, dir)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_artifact_dir(&dir, &commit, &tree) {
                Ok(verified) => println!(
                    "evidence-only gate verified: hosts={} lanes={} tests={} fuzz_targets={} mutations={}",
                    verified.hosts, verified.lanes, verified.tests, verified.fuzz_targets, verified.mutations
                ),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        Some("verify-contract-vector") => {
            let Some((commit, tree, packet)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_checkpoint_packet(&packet, &commit, &tree) {
                Ok(verified) => println!(
                    "contract-vector checkpoint closed: record_types={} vector_families={} positive_cases={} negative_cases={} error_rows={}",
                    verified.record_types,
                    verified.vector_families,
                    verified.positive_cases,
                    verified.negative_cases,
                    verified.error_rows
                ),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        Some("verify-public-release") => {
            let Some((commit, tree, packet)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_public_release_packet(&packet, &commit, &tree) {
                Ok(verified) => println!(
                    "automated public-release evidence closed: platforms={} evidence_gate_tests={} full_verifier_cases={} sanitized_bytes={} signoffs={}; publication rights are not implied and separate explicit authority is required",
                    verified.platforms(),
                    verified.evidence_gate_tests(),
                    verified.full_verifier_cases(),
                    verified.sanitized_bytes(),
                    verified.external_signoffs()
                ),
                Err(error) => {
                    let pending = matches!(
                        &error,
                        AdapterError::PublicReleaseGate(PublicReleaseError::Incomplete(report))
                            if report.is_only_external_pending()
                    );
                    eprintln!("{error}");
                    if pending {
                        eprintln!("required external sign-off or naming-hold disposition is pending; this is not publication authorization");
                    }
                    std::process::exit(if pending { 7 } else { 1 });
                }
            }
        }
        Some("verify-m5-handoff") => {
            let Some((commit, tree, packet)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_m5_handoff_packet(&packet, &commit, &tree) {
                Ok(verified) => println!(
                    "M5 handoff evidence closed: df07_rows={} experiment1_rows={} review_topics={} hot_main={:?}; M5 authorization is not implied",
                    verified.df07_rows,
                    verified.experiment1_rows,
                    verified.review_topics,
                    verified.hot_main_qualification
                ),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        Some("verify-independent-acceptance") => {
            let Some((commit, tree, packet)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_independent_acceptance_packet(&packet, &commit, &tree) {
                Ok(verified) => println!(
                    "independent acceptance evidence closed: requirements={} prerequisites={} vector_families={} positive_cases={} negative_cases={} mutant_cases={} platform_runs={} reopened_items={}; public release is not authorized",
                    verified.requirements,
                    verified.prerequisite_tasks,
                    verified.vector_families,
                    verified.positive_cases,
                    verified.negative_cases,
                    verified.mutant_cases,
                    verified.platform_runs,
                    verified.reopened_items
                ),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        Some("verify-final-unresolved-register") => {
            let Some((commit, tree, packet)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_final_unresolved_register_packet(&packet, &commit, &tree) {
                Ok(verified) => println!(
                    "final unresolved-items register verified: prerequisites={} unresolved_items={} open_items={} refused_items={} explicit_refusal_cases={}; no item is closed and no dependent claim is qualified",
                    verified.prerequisites,
                    verified.unresolved_items,
                    verified.open_items,
                    verified.refused_items,
                    verified.explicit_refusal_cases
                ),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        Some("verify-verifier-admission") => {
            let Some((commit, tree, packet)) = freeze_args(&args) else {
                usage(2);
            };
            match verify_verifier_admission_packet(&packet, &commit, &tree) {
                Ok(verified) => println!(
                    "verifier/admission checkpoint evidence closed: capabilities={} positive_cases={} mutant_cases={} requirements={} evidence_ids={} cross_platform_comparisons={}",
                    verified.capabilities,
                    verified.positive_cases,
                    verified.mutant_cases,
                    verified.requirements,
                    verified.evidence_ids,
                    verified.cross_platform_comparisons
                ),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(2),
    }
}
