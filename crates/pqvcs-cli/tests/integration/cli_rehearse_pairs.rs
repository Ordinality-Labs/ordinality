//! `ord rehearse pairs` (M9a-2, SCRUM-325): pair classes, determinism,
//! symmetry, candidates that conflict with the base, the overlay cap and
//! read-only behavior.

use std::ffi::OsStr;
use std::fs;
use std::process::Output;
use std::sync::OnceLock;

use crate::in_process_runner::{run_ord_in_process, run_ord_in_process_with_env};
use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::git::git_ok;
use pqvcs_cli_test_support::git::{init_git, RepoTemplate};
use pqvcs_cli_test_support::git_in_process::{
    init_default_in_process, save_message_in_process, write_loose_branch,
};
use pqvcs_cli_test_support::m9_support::{digest_diff, tree_digest};
use pqvcs_cli_test_support::OrdHarness;

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn git_text(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args))
        .unwrap()
        .trim()
        .to_owned()
}

fn lines(edits: &[(usize, &str)]) -> Vec<u8> {
    let mut text = String::new();
    for n in 1..=10usize {
        match edits.iter().find(|edit| edit.0 == n) {
            Some((_, replacement)) => text.push_str(&format!("{replacement}\n")),
            None => text.push_str(&format!("line {n}\n")),
        }
    }
    text.into_bytes()
}

static BASE_REPO: OnceLock<(RepoTemplate, String)> = OnceLock::new();
static FOUR_BRANCHES_REPO: OnceLock<(RepoTemplate, String)> = OnceLock::new();

/// A colocated repository whose first commit holds `a.txt` (ten lines) and
/// `b.txt`. Returns the harness and the commit's Git id.
fn base_repo(name: &str) -> (OrdHarness, String) {
    let (template, base) = BASE_REPO.get_or_init(|| {
        RepoTemplate::cached_with_metadata(
            "cli-rehearse-pairs-base",
            |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
                fs::write(ord.work().join("a.txt"), lines(&[])).unwrap();
                fs::write(ord.work().join("b.txt"), b"b\n").unwrap();
                save_message_in_process(ord, "base", false);
                git_text(ord, &["rev-parse", "HEAD"])
            },
            |base| base.as_bytes().to_vec(),
            |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
        )
    });
    (template.instantiate(name), base.clone())
}

/// A colocated repository pre-populated with `four_branches` (`f1`..`f4`).
fn four_branches_repo(name: &str) -> (OrdHarness, String) {
    let (template, base) = FOUR_BRANCHES_REPO.get_or_init(|| {
        RepoTemplate::cached_with_metadata(
            "cli-rehearse-pairs-four",
            |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
                fs::write(ord.work().join("a.txt"), lines(&[])).unwrap();
                fs::write(ord.work().join("b.txt"), b"b\n").unwrap();
                save_message_in_process(ord, "base", false);
                let base = git_text(ord, &["rev-parse", "HEAD"]);
                four_branches(ord, &base);
                base
            },
            |base| base.as_bytes().to_vec(),
            |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
        )
    });
    (template.instantiate(name), base.clone())
}

/// Creates Git branch `name` from `from` with `files` written and committed
/// in-process without spawning Git.
fn branch(ord: &OrdHarness, from: &str, name: &str, files: &[(&str, Vec<u8>)]) {
    let _ = write_loose_branch(ord, from, name, files);
}

fn pairs(ord: &OrdHarness, base: &str, extra: &[&str]) -> Output {
    let mut args = vec!["rehearse", "pairs", "--json", "--base", base];
    args.extend_from_slice(extra);
    run_ord_in_process(ord, &args)
}

/// The JSON object text of every item of the top-level array `key`.
fn items<'a>(json: &'a str, key: &str) -> Vec<&'a str> {
    let marker = format!("\"{key}\":[");
    let start = json.find(&marker).unwrap() + marker.len();
    let mut depth = 0usize;
    let mut item_start = 0usize;
    let mut found = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    for (offset, ch) in json[start..].char_indices() {
        if in_string {
            match (escaped, ch) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' | '[' => {
                if depth == 0 {
                    item_start = offset;
                }
                depth += 1;
            }
            '}' | ']' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if depth == 0 {
                    found.push(&json[start + item_start..=start + offset]);
                }
            }
            _ => {}
        }
    }
    found
}

fn field<'a>(item: &'a str, key: &str) -> &'a str {
    let marker = format!("\"{key}\":\"");
    let start = item.find(&marker).unwrap() + marker.len();
    item[start..].split('"').next().unwrap()
}

fn number(item: &str, key: &str) -> usize {
    let marker = format!("\"{key}\":");
    let start = item.find(&marker).unwrap() + marker.len();
    item[start..]
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// `(class, shared_paths_json, conflicts_json)` of the pair of two Git
/// branches, in either order.
fn pair_of<'a>(json: &'a str, first: &str, second: &str) -> &'a str {
    let candidates = items(json, "candidates");
    let index = |name: &str| {
        candidates
            .iter()
            .find(|c| field(c, "name") == format!("refs/heads/{name}"))
            .map(|c| number(c, "index"))
            .unwrap_or_else(|| panic!("no candidate {name} in {json}"))
    };
    let (a, b) = (index(first), index(second));
    let (a, b) = (a.min(b), a.max(b));
    items(json, "pairs")
        .into_iter()
        .find(|pair| number(pair, "a") == a && number(pair, "b") == b)
        .unwrap_or_else(|| panic!("no pair {first}+{second} in {json}"))
}

fn four_branches(ord: &OrdHarness, base: &str) {
    branch(ord, base, "f1", &[("a.txt", lines(&[(1, "one changed")]))]);
    branch(ord, base, "f2", &[("a.txt", lines(&[(10, "ten changed")]))]);
    branch(ord, base, "f3", &[("c.txt", b"c\n".to_vec())]);
    branch(ord, base, "f4", &[("a.txt", lines(&[(1, "one other")]))]);
}

#[test]
fn m9_rehearse_pairs_separates_file_overlap_from_true_conflict() {
    let (ord, base) = four_branches_repo("m9-pairs-classes");
    let out = pairs(&ord, &base, &[]);
    assert!(out.status.success(), "{out:?}");
    let json = stdout(&out);
    assert!(json.starts_with("{\"schema\":\"ordinality.cli.v1\",\"command\":\"rehearse pairs\""));
    assert!(json.contains("\"schema\":\"pqvcs/rehearsal/v1\",\"stage\":\"pairs\""));
    assert!(json.contains("\"complete\":true"), "{json}");

    let overlap = pair_of(&json, "f1", "f2");
    assert_eq!(field(overlap, "class"), "clean-overlap", "{overlap}");
    assert!(
        overlap.contains("\"shared_paths\":[\"a.txt\"]"),
        "{overlap}"
    );

    let disjoint = pair_of(&json, "f1", "f3");
    assert_eq!(field(disjoint, "class"), "clean-disjoint", "{disjoint}");
    assert!(disjoint.contains("\"shared_paths\":[]"), "{disjoint}");

    let conflict = pair_of(&json, "f1", "f4");
    assert_eq!(field(conflict, "class"), "conflict", "{conflict}");
    assert!(
        conflict.contains("\"shared_paths\":[\"a.txt\"]"),
        "{conflict}"
    );
    assert!(
        conflict.contains("\"conflicts\":[{\"path\":\"a.txt\",\"kind\":\"content\"}]"),
        "{conflict}"
    );
    assert_eq!(field(pair_of(&json, "f2", "f4"), "class"), "clean-overlap");
    assert_eq!(field(pair_of(&json, "f3", "f4"), "class"), "clean-disjoint");

    let text = stdout(&run_ord_in_process(
        &ord,
        &["rehearse", "pairs", "--base", &base],
    ));
    assert!(
        text.contains("conflict git-ref:refs/heads/f1 + git-ref:refs/heads/f4"),
        "{text}"
    );
    assert!(
        text.contains("clean-overlap git-ref:refs/heads/f1 + git-ref:refs/heads/f2"),
        "{text}"
    );
}

#[test]
fn m9_rehearse_pairs_output_is_byte_identical_and_symmetric() {
    let (ord, base) = four_branches_repo("m9-pairs-determinism");
    let first = pairs(&ord, &base, &[]);
    let second = pairs(&ord, &base, &[]);
    assert_eq!(first.stdout, second.stdout);

    // The same four changes under swapped branch names: every pair keeps its
    // class, so the result does not depend on which side is `a` or `b`.
    let (swapped, swapped_base) = base_repo("m9-pairs-symmetry");
    branch(
        &swapped,
        &swapped_base,
        "f1",
        &[("a.txt", lines(&[(10, "ten changed")]))],
    );
    branch(
        &swapped,
        &swapped_base,
        "f2",
        &[("a.txt", lines(&[(1, "one changed")]))],
    );
    branch(&swapped, &swapped_base, "f3", &[("c.txt", b"c\n".to_vec())]);
    branch(
        &swapped,
        &swapped_base,
        "f4",
        &[("a.txt", lines(&[(1, "one other")]))],
    );
    let json = stdout(&first);
    let other = stdout(&pairs(&swapped, &swapped_base, &[]));
    for (a, b, other_a, other_b) in [("f1", "f2", "f2", "f1"), ("f1", "f4", "f2", "f4")] {
        let class = |json: &str, x: &str, y: &str| {
            let pair = pair_of(json, x, y);
            (field(pair, "class").to_owned(), pair.contains("a.txt"))
        };
        assert_eq!(class(&json, a, b), class(&other, other_a, other_b));
    }
}

#[test]
fn m9_rehearse_pairs_a_candidate_that_conflicts_with_the_base_joins_no_pair() {
    let (ord, old_base) = base_repo("m9-pairs-base-conflict");
    // The base moves on and edits the line the candidate `stale` also edits.
    branch(
        &ord,
        &old_base,
        "moved",
        &[("a.txt", lines(&[(1, "one on the base")]))],
    );
    let base = git_text(&ord, &["rev-parse", "moved"]);
    branch(
        &ord,
        &old_base,
        "stale",
        &[("a.txt", lines(&[(1, "one on a stale branch")]))],
    );
    branch(
        &ord,
        &base,
        "fresh",
        &[("a.txt", lines(&[(1, "one on the base"), (10, "ten")]))],
    );
    let json = stdout(&pairs(&ord, &base, &[]));
    let candidates = items(&json, "candidates");
    let stale = candidates
        .iter()
        .find(|c| field(c, "name") == "refs/heads/stale")
        .unwrap();
    assert_eq!(field(stale, "state"), "conflicts-with-base", "{stale}");
    assert!(
        stale.contains("{\"path\":\"a.txt\",\"kind\":\"content\"}"),
        "{stale}"
    );
    let stale_index = number(stale, "index");
    for pair in items(&json, "pairs") {
        assert_ne!(number(pair, "a"), stale_index, "{pair}");
        assert_ne!(number(pair, "b"), stale_index, "{pair}");
    }
    let fresh = candidates
        .iter()
        .find(|c| field(c, "name") == "refs/heads/fresh")
        .unwrap();
    assert_eq!(field(fresh, "state"), "rehearsed", "{fresh}");
}

#[test]
fn m9_rehearse_pairs_lists_an_unreadable_candidate_without_failing() {
    let (ord, base) = four_branches_repo("m9-pairs-unavailable");
    let ghost = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let json = stdout(&pairs(&ord, &base, &["--candidate", ghost]));
    let ghost_row = items(&json, "candidates")
        .into_iter()
        .find(|c| c.contains(&format!("\"head\":\"{ghost}\"")))
        .unwrap_or_else(|| panic!("{json}"));
    assert_eq!(field(ghost_row, "state"), "unavailable", "{ghost_row}");
    assert_eq!(field(ghost_row, "availability"), "missing-objects");
    let index = number(ghost_row, "index");
    assert!(items(&json, "pairs")
        .iter()
        .all(|pair| number(pair, "a") != index && number(pair, "b") != index));
    assert_eq!(field(pair_of(&json, "f1", "f2"), "class"), "clean-overlap");
}

#[test]
fn m9_rehearse_pairs_without_a_base_uses_the_one_all_candidates_declare() {
    let (ord, _base) = four_branches_repo("m9-pairs-declared-base");
    let out = run_ord_in_process(&ord, &["rehearse", "pairs", "--json"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        field(pair_of(&stdout(&out), "f1", "f4"), "class"),
        "conflict"
    );
}

#[test]
fn m9_rehearse_pairs_refuses_an_unknown_base() {
    let (ord, _base) = base_repo("m9-pairs-bad-base");
    let out = run_ord_in_process(&ord, &["rehearse", "pairs", "--base", "no-such-thing"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no-such-thing"));
}

#[test]
fn m9_rehearse_pairs_changes_nothing_outside_memory() {
    let (ord, base) = four_branches_repo("m9-pairs-readonly");
    let before = tree_digest(&ord.work());
    let refs_before = git_ok(&ord, &["for-each-ref"]);
    let ok_run = pairs(&ord, &base, &[]);
    assert!(ok_run.status.success());
    let failed = run_ord_in_process(&ord, &["rehearse", "pairs", "--base", "no-such-thing"]);
    assert!(!failed.status.success());
    let capped = pairs(&ord, &base, &["--overlay-cap-mib", "1"]);
    assert!(capped.status.success());
    let after = tree_digest(&ord.work());
    assert_eq!(digest_diff(&before, &after), Vec::<String>::new());
    assert_eq!(git_ok(&ord, &["for-each-ref"]), refs_before);
}

/// Branch contents big enough that a 16 KiB test overlay cap is reached across
/// three distinct candidates without writing multi-megabyte fixture blobs.
fn noise(seed: u8) -> Vec<u8> {
    let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..10_240)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn m9_rehearse_pairs_stops_at_the_overlay_cap_and_says_incomplete() {
    let (ord, base) = base_repo("m9-pairs-cap");
    for (i, name) in ["g1", "g2", "g3"].into_iter().enumerate() {
        let file = format!("big{i}.bin");
        branch(
            &ord,
            &base,
            name,
            &[(file.as_str(), noise(u8::try_from(i).unwrap()))],
        );
    }
    let capped_out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        [
            "rehearse",
            "pairs",
            "--json",
            "--base",
            &base,
            "--overlay-cap-mib",
            "1",
        ],
        &[("ORD_TEST_OVERLAY_CAP_BYTES", Some(OsStr::new("16384")))],
    );
    let json = stdout(&capped_out);
    assert!(json.contains("\"complete\":false"), "{json}");
    assert!(json.contains("overlay reached its cap"), "{json}");
    let states: Vec<&str> = items(&json, "candidates")
        .into_iter()
        .map(|c| field(c, "state"))
        .collect();
    assert!(json.contains("the overlay reached its cap"), "{states:?}");
    let capped = items(&json, "candidates")
        .into_iter()
        .filter(|c| field(c, "name").starts_with("refs/heads/g"))
        .filter(|c| field(c, "state") == "unavailable")
        .count();
    assert!(capped >= 1, "{states:?}");
    // A generous cap rehearses all of them.
    let all = stdout(&pairs(&ord, &base, &[]));
    assert!(all.contains("\"complete\":true"), "{all}");
    assert_eq!(field(pair_of(&all, "g1", "g2"), "class"), "clean-disjoint");
}

#[test]
fn m9_rehearse_pairs_format_matrix_renders_symmetric_grid_legend_key_and_details() {
    let (ord, base) = four_branches_repo("m9-pairs-matrix");

    let plain_out = run_ord_in_process(
        &ord,
        &[
            "--color=never",
            "rehearse",
            "pairs",
            "--base",
            &base,
            "--format",
            "matrix",
        ],
    );
    assert!(plain_out.status.success(), "{plain_out:?}");
    assert!(!plain_out.stdout.contains(&0x1b));
    let plain = stdout(&plain_out);
    assert!(plain.contains("legend: . clean-disjoint"), "{plain}");
    assert!(plain.contains("candidates:\n"), "{plain}");
    assert!(plain.contains("git-ref:refs/heads/f1"), "{plain}");
    assert!(plain.contains("git-ref:refs/heads/f4"), "{plain}");
    assert!(plain.contains("conflict git-ref:refs/heads/f1 + git-ref:refs/heads/f4"));
    assert!(plain.contains("clean-overlap git-ref:refs/heads/f1 + git-ref:refs/heads/f2"));
    assert!(plain.contains("X"), "{plain}");
    assert!(plain.contains("~"), "{plain}");
    assert!(plain.contains("."), "{plain}");
    assert!(plain.contains("-"), "{plain}");

    // Deterministic across runs.
    let repeat_out = run_ord_in_process(
        &ord,
        &[
            "--color=never",
            "rehearse",
            "pairs",
            "--base",
            &base,
            "--format",
            "matrix",
        ],
    );
    assert_eq!(plain_out.stdout, repeat_out.stdout);

    // Colored mode emits ANSI codes and strips back to byte-identical plain text.
    let colored_out = run_ord_in_process(
        &ord,
        &[
            "--color=always",
            "rehearse",
            "pairs",
            "--base",
            &base,
            "--format",
            "matrix",
        ],
    );
    assert!(colored_out.status.success(), "{colored_out:?}");
    assert!(colored_out.stdout.contains(&0x1b));
    assert_eq!(strip_ansi(&stdout(&colored_out)), plain);
}

#[test]
fn m9_rehearse_pairs_format_dot_and_mermaid_emit_valid_graphs_without_ansi_or_pager() {
    let (ord, base) = four_branches_repo("m9-pairs-graphs");

    for format in ["dot", "mermaid"] {
        let plain_out = run_ord_in_process(
            &ord,
            &["rehearse", "pairs", "--base", &base, "--format", format],
        );
        assert!(plain_out.status.success(), "{plain_out:?}");
        assert!(!plain_out.stdout.contains(&0x1b));

        // Even with --color=always, CLICOLOR_FORCE=1, and a bogus pager, output is clean and identical.
        let forced_out = run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            [
                "--color=always",
                "rehearse",
                "pairs",
                "--base",
                &base,
                "--format",
                format,
            ],
            &[
                ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
                ("ORD_PAGER", Some(OsStr::new("/nonexistent-ord-pager"))),
                ("NO_COLOR", None),
            ],
        );
        assert!(forced_out.status.success(), "{forced_out:?}");
        assert!(!forced_out.stdout.contains(&0x1b));
        assert_eq!(forced_out.stdout, plain_out.stdout);

        let text = stdout(&plain_out);
        assert!(text.contains("git-ref:refs/heads/f1"), "{text}");
        assert!(text.contains("git-ref:refs/heads/f4"), "{text}");
        assert!(text.contains("conflict"), "{text}");
        assert!(text.contains("clean-overlap"), "{text}");
        assert!(!text.contains("clean-disjoint"), "{text}");
        if format == "dot" {
            assert!(text.starts_with("graph ord_rehearse_pairs {\n"), "{text}");
            assert!(text.ends_with("}\n"), "{text}");
            assert!(text.contains(" -- "), "{text}");
        } else {
            assert!(text.starts_with("flowchart LR\n"), "{text}");
            assert!(text.contains("classDef rehearsed"), "{text}");
            assert!(text.contains("==="), "{text}");
            assert!(text.contains("-.-"), "{text}");
        }
    }
}

#[test]
fn m9_rehearse_pairs_format_conflicts_with_json() {
    let (ord, base) = base_repo("m9-pairs-format-conflict");
    for format in ["text", "matrix", "dot", "mermaid"] {
        let out = run_ord_in_process(
            &ord,
            &[
                "rehearse", "pairs", "--base", &base, "--format", format, "--json",
            ],
        );
        assert!(
            !out.status.success(),
            "expected conflict for --format {format} --json"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--format") && err.contains("--json"),
            "expected clap conflict error, got: {err}"
        );
    }
}

#[test]
fn m9_rehearse_pairs_text_styling_color_always_and_never() {
    let (ord, base) = four_branches_repo("m9-pairs-color");

    let piped = run_ord_in_process(&ord, &["rehearse", "pairs", "--base", &base]);
    assert!(piped.status.success(), "{piped:?}");
    assert!(!piped.stdout.contains(&0x1b));

    let never = run_ord_in_process(
        &ord,
        &["--color=never", "rehearse", "pairs", "--base", &base],
    );
    assert!(never.status.success(), "{never:?}");
    assert!(!never.stdout.contains(&0x1b));
    assert_eq!(piped.stdout, never.stdout);

    let always = run_ord_in_process(
        &ord,
        &["--color=always", "rehearse", "pairs", "--base", &base],
    );
    assert!(always.status.success(), "{always:?}");
    assert!(always.stdout.contains(&0x1b));
    assert_eq!(strip_ansi(&stdout(&always)), stdout(&never));
}
