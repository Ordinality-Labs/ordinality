//! Engine version 2 (linear-space Myers LCS), two-pointer hunk merge, and
//! version-dispatch tests for `pqvcs_server_ops_core::merge`.

use std::collections::BTreeMap;

use pqvcs_server_ops_core::merge::{
    merge3, merge_base_set, BaseSnapshot, MergeConflictReason, MergeErrorKind, MergeInput,
    MergeLimits, MergeOutcome, TreeEntry, TreeObjectMode, TreeSnapshot,
};
use pqvcs_wire::merge::{MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2};
use pqvcs_wire::policy::{Policy, Rule, Voter};

fn text_policy() -> Policy {
    Policy {
        domain: [9; 16],
        repo: Some([8; 16]),
        epoch: 1,
        previous: vec![0; 48],
        proposer_account: [1; 16],
        proposer_key: [2; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [3; 16],
            typed_pk: b"typed-test-key".to_vec(),
            role: 1,
        }],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    }
}

fn blob(tag: u8, bytes: Vec<u8>) -> TreeEntry {
    TreeEntry::new(TreeObjectMode::Blob, vec![tag; 48], bytes).unwrap()
}

fn snapshot(path: &[u8], entry: TreeEntry) -> TreeSnapshot {
    TreeSnapshot::new(vec![(path.to_vec(), entry)]).unwrap()
}

fn run_merge_version(
    base: &[u8],
    main: &[u8],
    source: &[u8],
    version: u32,
    limits: MergeLimits,
) -> Result<MergeOutcome, MergeErrorKind> {
    let policy = text_policy();
    let base_tree = snapshot(b"file.txt", blob(1, base.to_vec()));
    let main_tree = snapshot(b"file.txt", blob(2, main.to_vec()));
    let source_tree = snapshot(b"file.txt", blob(3, source.to_vec()));
    let base_snap = BaseSnapshot {
        entry_id: vec![0x01; 48],
        tree: base_tree,
    };
    merge_base_set(MergeInput {
        bases: std::slice::from_ref(&base_snap),
        main: &main_tree,
        source: &source_tree,
        policy: &policy,
        engine_version: version,
        limits,
    })
    .map_err(|error| error.kind())
}

#[test]
fn v2_cleanly_merges_10000_line_divergent_text_file_under_default_limits() {
    let line_count = 10_000usize;
    let base_lines: Vec<String> = (0..line_count).map(|i| format!("line-{i:05}\n")).collect();
    let mut main_lines = base_lines.clone();
    let mut source_lines = base_lines.clone();

    // Localized edits spread across the file (beginning, middle, near-end) so
    // both prefix/suffix trimming AND Myers middle-snake search are exercised.
    main_lines[10] = "main-edit-top\n".to_string();
    main_lines[5_000] = "main-edit-mid\n".to_string();
    source_lines[2_500] = "source-edit-quarter\n".to_string();
    source_lines[9_990] = "source-edit-bottom\n".to_string();

    let base_bytes = base_lines.concat().into_bytes();
    let main_bytes = main_lines.concat().into_bytes();
    let source_bytes = source_lines.concat().into_bytes();

    // Engine version 1 exceeds max_diff_cells on 10,000-line files when edits
    // occur near the top (leaving ~9,990 lines after prefix trimming).
    let v1_err = run_merge_version(
        &base_bytes,
        &main_bytes,
        &source_bytes,
        MERGE_ENGINE_VERSION_V1,
        MergeLimits::interface_default(),
    )
    .unwrap_err();
    assert_eq!(v1_err, MergeErrorKind::DiffBudgetExceeded);

    // Engine version 2 cleanly merges under default limits.
    let policy = text_policy();
    let base_tree = snapshot(b"big.txt", blob(1, base_bytes));
    let main_tree = snapshot(b"big.txt", blob(2, main_bytes));
    let source_tree = snapshot(b"big.txt", blob(3, source_bytes));
    let outcome = merge3(
        &base_tree,
        &main_tree,
        &source_tree,
        &policy,
        MergeLimits::interface_default(),
    )
    .unwrap();

    let MergeOutcome::Merged(tree) = outcome else {
        panic!("expected clean merge for 10,000-line file");
    };
    let mut expected_lines = base_lines;
    expected_lines[10] = "main-edit-top\n".to_string();
    expected_lines[2_500] = "source-edit-quarter\n".to_string();
    expected_lines[5_000] = "main-edit-mid\n".to_string();
    expected_lines[9_990] = "source-edit-bottom\n".to_string();
    assert_eq!(
        tree.get(b"big.txt").unwrap().bytes,
        expected_lines.concat().into_bytes()
    );
}

#[test]
fn v2_rejects_high_edit_distance_inputs_exceeding_diff_and_work_budgets() {
    // Two completely disjoint 200-line files have edit distance D = 400.
    let base: Vec<u8> = (0..200)
        .map(|i| format!("base-{i}\n"))
        .collect::<String>()
        .into_bytes();
    let main: Vec<u8> = (0..200)
        .map(|i| format!("main-{i}\n"))
        .collect::<String>()
        .into_bytes();
    let source: Vec<u8> = (0..200)
        .map(|i| format!("source-{i}\n"))
        .collect::<String>()
        .into_bytes();

    // Tight max_diff_cells triggers DiffBudgetExceeded.
    let mut diff_limits = MergeLimits::interface_default();
    diff_limits.max_diff_cells = 500;
    let diff_err =
        run_merge_version(&base, &main, &source, MERGE_ENGINE_VERSION_V2, diff_limits).unwrap_err();
    assert_eq!(diff_err, MergeErrorKind::DiffBudgetExceeded);

    // Tight max_work_units (large enough to pass union_paths + text checks,
    // small enough to trip inside Myers) triggers WorkBudgetExceeded.
    let mut work_limits = MergeLimits::interface_default();
    work_limits.max_diff_cells = 4_194_304;
    work_limits.max_work_units = 10_000;
    let work_err =
        run_merge_version(&base, &main, &source, MERGE_ENGINE_VERSION_V2, work_limits).unwrap_err();
    assert_eq!(work_err, MergeErrorKind::WorkBudgetExceeded);
}

// --- Reference nested-scan hunk merger for equivalence testing ---

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefLineChange {
    start: usize,
    end: usize,
    lines: Vec<Vec<u8>>,
}

fn ref_split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = bytes;
    while let Some(pos) = rest.iter().position(|b| *b == b'\n' || *b == b'\r') {
        let mut consume = pos + 1;
        if rest.get(pos) == Some(&b'\r') && rest.get(consume) == Some(&b'\n') {
            consume += 1;
        }
        let (line, tail) = rest.split_at(consume);
        lines.push(line);
        rest = tail;
    }
    if !rest.is_empty() {
        lines.push(rest);
    }
    lines
}

fn ref_lcs_dp(left: &[&[u8]], right: &[&[u8]]) -> BTreeMap<usize, usize> {
    let w = right.len() + 1;
    let h = left.len() + 1;
    let mut table = vec![0usize; w * h];
    for r in (0..left.len()).rev() {
        for c in (0..right.len()).rev() {
            table[r * w + c] = if left[r] == right[c] {
                table[(r + 1) * w + (c + 1)] + 1
            } else {
                table[(r + 1) * w + c].max(table[r * w + (c + 1)])
            };
        }
    }
    let mut matches = BTreeMap::new();
    let (mut r, mut c) = (0, 0);
    while r < left.len() && c < right.len() {
        if left[r] == right[c] {
            matches.insert(r, c);
            r += 1;
            c += 1;
        } else if table[(r + 1) * w + c] >= table[r * w + (c + 1)] {
            r += 1;
        } else {
            c += 1;
        }
    }
    matches
}

fn ref_extract_changes(
    base: &[&[u8]],
    side: &[&[u8]],
    matches: &BTreeMap<usize, usize>,
) -> Vec<RefLineChange> {
    let mut changes = Vec::new();
    let (mut bp, mut sp) = (0, 0);
    for (&bi, &si) in matches {
        if base[bp..bi] != side[sp..si] {
            changes.push(RefLineChange {
                start: bp,
                end: bi,
                lines: side[sp..si].iter().map(|l| l.to_vec()).collect(),
            });
        }
        bp = bi + 1;
        sp = si + 1;
    }
    if base[bp..] != side[sp..] {
        changes.push(RefLineChange {
            start: bp,
            end: base.len(),
            lines: side[sp..].iter().map(|l| l.to_vec()).collect(),
        });
    }
    changes
}

fn ref_insertion_overlaps(pos: usize, change: &RefLineChange) -> bool {
    if change.start == change.end {
        pos == change.start
    } else {
        change.start <= pos && pos <= change.end
    }
}

fn ref_overlap(left: &RefLineChange, right: &RefLineChange) -> bool {
    match (left.start == left.end, right.start == right.end) {
        (true, true) => left.start == right.start,
        (true, false) => ref_insertion_overlaps(left.start, right),
        (false, true) => ref_insertion_overlaps(right.start, left),
        (false, false) => left.start < right.end && right.start < left.end,
    }
}

fn ref_nested_merge_changes(
    main_changes: Vec<RefLineChange>,
    source_changes: Vec<RefLineChange>,
) -> Option<Vec<RefLineChange>> {
    let mut combined = main_changes;
    for change in source_changes {
        let mut identical = false;
        for existing in &combined {
            if ref_overlap(existing, &change) {
                if existing == &change {
                    identical = true;
                } else {
                    return None;
                }
            }
        }
        if !identical {
            combined.push(change);
        }
    }
    combined.sort_by(|l, r| l.start.cmp(&r.start).then_with(|| l.end.cmp(&r.end)));
    Some(combined)
}

fn ref_merge_v1(base: &[u8], main: &[u8], source: &[u8]) -> Option<Vec<u8>> {
    if main == source {
        return Some(main.to_vec());
    }
    if source == base {
        return Some(main.to_vec());
    }
    if main == base {
        return Some(source.to_vec());
    }
    let bl = ref_split_lines(base);
    let ml = ref_split_lines(main);
    let sl = ref_split_lines(source);
    let mm = ref_lcs_dp(&bl, &ml);
    let sm = ref_lcs_dp(&bl, &sl);
    let mc = ref_extract_changes(&bl, &ml, &mm);
    let sc = ref_extract_changes(&bl, &sl, &sm);
    let changes = ref_nested_merge_changes(mc, sc)?;
    let mut out = Vec::new();
    let mut pos = 0;
    for c in changes {
        for line in &bl[pos..c.start] {
            out.extend_from_slice(line);
        }
        for line in c.lines {
            out.extend_from_slice(&line);
        }
        pos = c.end;
    }
    for line in &bl[pos..] {
        out.extend_from_slice(line);
    }
    Some(out)
}

#[test]
fn two_pointer_hunk_merge_preserves_boundary_insertion_and_identical_edit_rules() {
    // 1. Adjacent non-overlapping replacements: [0..1) and [1..2) merge cleanly.
    let base = b"a\nb\nc\n";
    let main = b"A\nb\nc\n";
    let source = b"a\nB\nc\n";
    for version in [MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2] {
        let out = run_merge_version(
            base,
            main,
            source,
            version,
            MergeLimits::interface_default(),
        )
        .unwrap();
        let MergeOutcome::Merged(tree) = out else {
            panic!("adjacent replacements must merge cleanly for v{version}");
        };
        assert_eq!(tree.get(b"file.txt").unwrap().bytes, b"A\nB\nc\n");
    }

    // 2. Zero-length insertion at start/end boundary of a replacement conflicts.
    let base = b"a\nb\nc\n";
    let main = b"a\nB\nc\n"; // replaces [1..2)
    let source_before = b"a\nINS\nb\nc\n"; // inserts at [1..1)
    let source_after = b"a\nb\nINS\nc\n"; // inserts at [2..2)
    for source in [source_before.as_slice(), source_after.as_slice()] {
        for version in [MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2] {
            let out = run_merge_version(
                base,
                main,
                source,
                version,
                MergeLimits::interface_default(),
            )
            .unwrap();
            let MergeOutcome::Conflict(set) = out else {
                panic!("insertion at replacement boundary must conflict for v{version}");
            };
            assert_eq!(set.conflicts()[0].reason, MergeConflictReason::TextConflict);
        }
    }

    // 3. Identical overlapping edits (both replacement and insertion) deduplicate cleanly
    // while distinct edits elsewhere in the same file merge.
    let base = b"1\n2\n3\n4\n5\n";
    let main = b"1\nSAME\n3\nMAIN\n5\n";
    let source = b"1\nSAME\n3\n4\nSRC\n";
    for version in [MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2] {
        let out = run_merge_version(
            base,
            main,
            source,
            version,
            MergeLimits::interface_default(),
        )
        .unwrap();
        let MergeOutcome::Merged(tree) = out else {
            panic!("identical overlapping edit must deduplicate for v{version}");
        };
        assert_eq!(
            tree.get(b"file.txt").unwrap().bytes,
            b"1\nSAME\n3\nMAIN\nSRC\n"
        );
    }

    // 4. Identical zero-length insertion at the same index deduplicates cleanly.
    let base = b"1\n2\n3\n4\n";
    let main = b"1\nINS\n2\n3\nM4\n";
    let source = b"1\nINS\n2\nS3\n4\n";
    for version in [MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2] {
        let out = run_merge_version(
            base,
            main,
            source,
            version,
            MergeLimits::interface_default(),
        )
        .unwrap();
        let MergeOutcome::Merged(tree) = out else {
            panic!("identical insertion must deduplicate for v{version}");
        };
        assert_eq!(tree.get(b"file.txt").unwrap().bytes, b"1\nINS\n2\nS3\nM4\n");
    }
}

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next() as usize) % upper
    }
}

fn mutate_lines(rng: &mut XorShift64, base: &[String], alphabet: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(base.len() + 4);
    let mut i = 0;
    while i < base.len() {
        match rng.gen_range(12) {
            0 => {
                // Delete line
                i += 1;
            }
            1 => {
                // Replace line
                out.push(alphabet[rng.gen_range(alphabet.len())].to_string());
                i += 1;
            }
            2 => {
                // Insert before line
                out.push(alphabet[rng.gen_range(alphabet.len())].to_string());
                out.push(base[i].clone());
                i += 1;
            }
            _ => {
                out.push(base[i].clone());
                i += 1;
            }
        }
    }
    if rng.gen_range(5) == 0 {
        out.push(alphabet[rng.gen_range(alphabet.len())].to_string());
    }
    out
}

#[test]
fn v1_prefix_trim_and_two_pointer_merge_are_byte_identical_to_reference_dp_and_nested_scan() {
    let alphabet = ["a\n", "b\n", "c\n", "d\n", "e\n", "f\r\n", "g\r"];
    let mut rng = XorShift64(0x5EED_CAFE_1234_5678);

    for _case in 0..400 {
        let len = rng.gen_range(24);
        let base_lines: Vec<String> = (0..len)
            .map(|_| alphabet[rng.gen_range(alphabet.len())].to_string())
            .collect();
        let main_lines = mutate_lines(&mut rng, &base_lines, &alphabet);
        let source_lines = mutate_lines(&mut rng, &base_lines, &alphabet);

        let base = base_lines.concat().into_bytes();
        let main = main_lines.concat().into_bytes();
        let source = source_lines.concat().into_bytes();

        let expected = ref_merge_v1(&base, &main, &source);
        let actual_v1 = run_merge_version(
            &base,
            &main,
            &source,
            MERGE_ENGINE_VERSION_V1,
            MergeLimits::interface_default(),
        )
        .unwrap();

        match (expected, actual_v1) {
            (Some(exp_bytes), MergeOutcome::Merged(tree)) => {
                assert_eq!(tree.get(b"file.txt").unwrap().bytes, exp_bytes);
            }
            (None, MergeOutcome::Conflict(set)) => {
                assert_eq!(set.conflicts()[0].reason, MergeConflictReason::TextConflict);
            }
            (exp, act) => {
                panic!(
                    "v1 mismatch with reference DP+nested-scan: expected_clean={} actual={act:?}",
                    exp.is_some()
                );
            }
        }

        // Also ensure v2 succeeds deterministically without Internal errors.
        let v2_first = run_merge_version(
            &base,
            &main,
            &source,
            MERGE_ENGINE_VERSION_V2,
            MergeLimits::interface_default(),
        )
        .unwrap();
        let v2_second = run_merge_version(
            &base,
            &main,
            &source,
            MERGE_ENGINE_VERSION_V2,
            MergeLimits::interface_default(),
        )
        .unwrap();
        assert_eq!(v2_first, v2_second);
    }
}
