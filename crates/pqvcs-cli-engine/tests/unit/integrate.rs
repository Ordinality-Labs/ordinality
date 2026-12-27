#![allow(unused_imports)]
use pqvcs_cli_engine::commands::integrate::{
    format_conflict_summary, format_dry_run_conflicts, rev_prefix, topo_sort_with,
};
use pqvcs_cli_runtime::term::Style;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::collections::{HashMap, HashSet};

fn oid(n: u32) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
}

#[test]
fn topo_sort_matches_deterministic_digest_order_on_large_dag() {
    // Build a 1,200-node layered DAG with fan-out and diamond merges.
    let layers = 40u32;
    let width = 30u32;
    let mut parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut ids: Vec<Vec<ObjectId>> = Vec::new();

    for layer in 0..layers {
        let mut row = Vec::new();
        for col in 0..width {
            let id = oid(layer * width + col);
            let mut p = Vec::new();
            if layer > 0 {
                let prev = &ids[(layer - 1) as usize];
                p.push(prev[col as usize].clone());
                p.push(prev[((col + 1) % width) as usize].clone());
            }
            parents.insert(id.clone(), p);
            row.push(id);
        }
        ids.push(row);
    }

    let revs: HashSet<ObjectId> = parents.keys().cloned().collect();
    let actual = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap();
    assert_eq!(actual.len(), revs.len());

    // Verify every parent precedes its children and tie-breaking picks the
    // smallest available digest at every step.
    let pos: HashMap<&ObjectId, usize> = actual.iter().enumerate().map(|(i, id)| (id, i)).collect();
    for (node, ps) in &parents {
        for p in ps {
            assert!(
                pos[p] < pos[node],
                "parent must appear before child in topo_sort"
            );
        }
    }

    // Compare against reference Vec-sorted Kahn's algorithm.
    let mut indeg: HashMap<ObjectId, usize> = revs.iter().map(|id| (id.clone(), 0)).collect();
    let mut fwd: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for (node, ps) in &parents {
        for p in ps {
            fwd.entry(p.clone()).or_default().push(node.clone());
            *indeg.get_mut(node).unwrap() += 1;
        }
    }
    let mut ready: Vec<ObjectId> = indeg
        .iter()
        .filter(|&(_, &d)| d == 0)
        .map(|(id, _)| id.clone())
        .collect();
    ready.sort_by(|a, b| a.digest().cmp(b.digest()));
    let mut expected = Vec::with_capacity(revs.len());
    while !ready.is_empty() {
        let next = ready.remove(0);
        expected.push(next.clone());
        if let Some(kids) = fwd.get(&next) {
            for kid in kids {
                let d = indeg.get_mut(kid).unwrap();
                *d -= 1;
                if *d == 0 {
                    ready.push(kid.clone());
                }
            }
            ready.sort_by(|a, b| a.digest().cmp(b.digest()));
        }
    }
    assert_eq!(actual, expected);
}

#[test]
fn topo_sort_detects_cycles() {
    let a = oid(1);
    let b = oid(2);
    let c = oid(3);
    let mut parents = HashMap::new();
    parents.insert(a.clone(), vec![c.clone()]);
    parents.insert(b.clone(), vec![a.clone()]);
    parents.insert(c.clone(), vec![b.clone()]);
    let revs: HashSet<ObjectId> = [a, b, c].into_iter().collect();

    let err = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap_err();
    assert!(err.to_string().contains("cycle"));
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn format_conflict_summary_preserves_plain_and_colored_parity() {
    let wc = oid(1);
    let other = oid(2);
    let other_prefix = rev_prefix(&other);

    assert_eq!(format_conflict_summary(&[], &wc, Style::plain()), "");
    assert_eq!(format_conflict_summary(&[], &wc, Style::colored()), "");

    let wc_only = vec![(
        wc.clone(),
        vec![b"src/lib.rs".to_vec(), b"bad\x1bpath".to_vec()],
    )];
    let plain_wc = format_conflict_summary(&wc_only, &wc, Style::plain());
    let colored_wc = format_conflict_summary(&wc_only, &wc, Style::colored());
    assert!(!plain_wc.contains('\x1b'));
    assert!(colored_wc.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_wc), plain_wc);
    assert!(plain_wc.contains("bad\\x1bpath"));
    assert!(plain_wc.contains("ord resolve --list"));

    let non_wc = vec![
        (wc.clone(), vec![b"a.txt".to_vec()]),
        (other.clone(), vec![b"b.txt".to_vec()]),
    ];
    let plain_non_wc = format_conflict_summary(&non_wc, &wc, Style::plain());
    let colored_non_wc = format_conflict_summary(&non_wc, &wc, Style::colored());
    assert!(!plain_non_wc.contains('\x1b'));
    assert!(colored_non_wc.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_non_wc), plain_non_wc);
    assert!(plain_non_wc.contains(&format!("(in {other_prefix})")));
    assert!(plain_non_wc.contains(&format!("ord resolve -r {other_prefix} --list")));
}

#[test]
fn format_dry_run_conflicts_deduplicates_and_preserves_parity() {
    let a = oid(1);
    let b = oid(2);

    assert_eq!(format_dry_run_conflicts(&[], Style::plain()), "");
    assert_eq!(format_dry_run_conflicts(&[], Style::colored()), "");

    let conflicts = vec![
        (a, vec![b"z.txt".to_vec(), b"a\nfile.txt".to_vec()]),
        (b, vec![b"z.txt".to_vec()]),
    ];
    let plain = format_dry_run_conflicts(&conflicts, Style::plain());
    let colored = format_dry_run_conflicts(&conflicts, Style::colored());
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
    assert_eq!(plain, "conflicts:\n  a\\x0afile.txt\n  z.txt\n");
}
