use super::{
    has_scoped_case_collision, has_scoped_case_collision_linear,
    has_scoped_case_collision_sorted_ascii, ZeroedTarget,
};

fn zeroed_targets<'a>(paths: &[&'a [u8]]) -> Vec<ZeroedTarget<'a>> {
    paths
        .iter()
        .enumerate()
        .map(|(slot, &path)| ZeroedTarget {
            slot,
            mode: 0o100644,
            oid: b"",
            path,
        })
        .collect()
}

fn check_parity(
    all_paths: &[&[u8]],
    zeroed_paths: &[&[u8]],
    tracked_attr_paths: &[&[u8]],
    expected: bool,
) {
    let all_ascii = all_paths.iter().all(|p| p.is_ascii());
    let sorted = all_paths.windows(2).all(|w| w[0] <= w[1]);
    let zeroed = zeroed_targets(zeroed_paths);

    let via_dispatch = has_scoped_case_collision(
        all_paths.len(),
        |idx| all_paths[idx],
        all_ascii,
        sorted,
        &zeroed,
        tracked_attr_paths,
    );
    let via_linear = has_scoped_case_collision_linear(
        all_paths.iter().copied(),
        zeroed
            .iter()
            .map(|entry| entry.path)
            .chain(tracked_attr_paths.iter().copied()),
        zeroed.len() + tracked_attr_paths.len(),
    );
    assert_eq!(via_linear, expected, "linear result mismatch");
    assert_eq!(
        via_dispatch, via_linear,
        "dispatch result must match linear fallback"
    );

    if all_ascii && sorted {
        let via_sorted_ascii = has_scoped_case_collision_sorted_ascii(
            all_paths.len(),
            &|idx| all_paths[idx],
            zeroed
                .iter()
                .map(|entry| entry.path)
                .chain(tracked_attr_paths.iter().copied()),
        );
        assert_eq!(
            via_sorted_ascii, via_linear,
            "sorted-ASCII binary search must match linear fallback"
        );
    }
}

#[test]
fn sorted_ascii_matches_linear_across_exact_collisions_prefixes_and_duplicates() {
    // 1. Exact matches only (no collision), large enough to hit binary search via dispatcher.
    let mut entries: Vec<String> = (0..64).map(|i| format!("dir/file_{i:02}.txt")).collect();
    entries.push("Dir/Other.txt".to_owned());
    entries.push("dir/file_00.txt.bak".to_owned());
    entries.sort();
    let refs: Vec<&[u8]> = entries.iter().map(String::as_bytes).collect();
    check_parity(&refs, &[b"dir/file_00.txt"], &[], false);
    check_parity(&refs, &[b"Dir/Other.txt"], &[], false);

    // 2. ASCII case collision in leaf.
    let mut with_leaf_collision = entries.clone();
    with_leaf_collision.push("dir/FILE_00.TXT".to_owned());
    with_leaf_collision.sort();
    let refs: Vec<&[u8]> = with_leaf_collision.iter().map(String::as_bytes).collect();
    check_parity(&refs, &[b"dir/file_00.txt"], &[], true);
    check_parity(&refs, &[b"dir/FILE_00.TXT"], &[], true);
    // Unrelated target still sees no collision.
    check_parity(&refs, &[b"dir/file_01.txt"], &[], false);

    // 3. ASCII case collision in ancestor directory.
    let mut with_dir_collision = entries.clone();
    with_dir_collision.push("DIR/file_05.txt".to_owned());
    with_dir_collision.sort();
    let refs: Vec<&[u8]> = with_dir_collision.iter().map(String::as_bytes).collect();
    check_parity(&refs, &[b"dir/file_05.txt"], &[], true);

    // 4. Case collision with tracked `.gitattributes` path.
    let mut with_attr_collision = entries.clone();
    with_attr_collision.push("sub/.gitattributes".to_owned());
    with_attr_collision.push("sub/.GitAttributes".to_owned());
    with_attr_collision.sort();
    let refs: Vec<&[u8]> = with_attr_collision.iter().map(String::as_bytes).collect();
    check_parity(&refs, &[b"dir/file_02.txt"], &[b"sub/.gitattributes"], true);

    // 5. Duplicate exact entries are not case collisions.
    let dupes: &[&[u8]] = &[
        b"a.txt", b"b.txt", b"c.txt", b"d.txt", b"e.txt", b"f.txt", b"g.txt", b"h.txt", b"h.txt",
        b"i.txt",
    ];
    check_parity(dupes, &[b"h.txt"], &[], false);

    // 6. Collided prefix also shared by longer entries.
    let shared_prefix: &[&[u8]] = &[
        b"Aaa/X.txt",
        b"Aaa/x.txt",
        b"Aaa/x.txt.bak",
        b"Aaa/x.txt.old",
        b"aaa/X.txt.bak",
        b"aaa/x.txt.bak",
        b"b.txt",
        b"c.txt",
        b"d.txt",
        b"e.txt",
    ];
    check_parity(shared_prefix, &[b"Aaa/X.txt"], &[], true);
    check_parity(shared_prefix, &[b"aaa/x.txt.bak"], &[], true);
}

#[test]
fn non_ascii_unicode_collisions_fall_back_to_linear_scan() {
    // Kelvin sign U+212A ('K') lowercases to ASCII 'k'.
    let mut kelvin_entries: Vec<Vec<u8>> = (0..16)
        .map(|i| format!("dir/file_{i:02}.txt").into_bytes())
        .collect();
    kelvin_entries.push("dir/key.txt".as_bytes().to_vec());
    kelvin_entries.push("dir/\u{212A}ey.txt".as_bytes().to_vec());
    kelvin_entries.sort();
    let refs: Vec<&[u8]> = kelvin_entries.iter().map(Vec::as_slice).collect();
    check_parity(&refs, &[b"dir/key.txt"], &[], true);
    check_parity(&refs, &["dir/\u{212A}ey.txt".as_bytes()], &[], true);

    // Long s U+017F ('ſ') and Latin non-ASCII case pairs ('É' / 'é').
    let mut unicode_entries: Vec<Vec<u8>> = (0..16)
        .map(|i| format!("dir/item_{i:02}.txt").into_bytes())
        .collect();
    unicode_entries.push("dir/\u{017F}ample.txt".as_bytes().to_vec());
    unicode_entries.push("dir/sample.txt".as_bytes().to_vec());
    unicode_entries.push("dir/\u{00C9}cole.txt".as_bytes().to_vec());
    unicode_entries.push("dir/\u{00E9}cole.txt".as_bytes().to_vec());
    unicode_entries.sort();
    let refs: Vec<&[u8]> = unicode_entries.iter().map(Vec::as_slice).collect();
    // Exact parity with linear `fold_index_key_into` (`str::to_lowercase()`).
    let long_s_expected = has_scoped_case_collision_linear(
        refs.iter().copied(),
        [b"dir/sample.txt".as_slice()].into_iter(),
        1,
    );
    check_parity(&refs, &[b"dir/sample.txt"], &[], long_s_expected);
    check_parity(&refs, &["dir/\u{00E9}cole.txt".as_bytes()], &[], true);
}

#[test]
fn unsorted_inputs_fall_back_to_linear_scan() {
    let unsorted: &[&[u8]] = &[
        b"z.txt", b"m.txt", b"a.txt", b"A.txt", b"b.txt", b"c.txt", b"d.txt", b"e.txt", b"f.txt",
        b"g.txt",
    ];
    check_parity(unsorted, &[b"a.txt"], &[], true);
    check_parity(unsorted, &[b"m.txt"], &[], false);
}
