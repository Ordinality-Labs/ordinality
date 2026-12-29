//! Deterministic line-level text diffing and hunk merging for the exact merge engine.
//!
//! Engine version 1 trims common prefixes (mathematically identical to untrimmed v1)
//! before running the legacy dense dynamic-programming LCS.
//! Engine version 2 trims common prefixes and suffixes and runs a deterministic
//! linear-space Myers `O((N + M) * D)` divide-and-conquer LCS using `O(N + M)`
//! working memory with fail-closed `WorkMeter` and `limits.max_diff_cells` caps.
//! Both versions use a linear `O(H_main + H_source)` two-pointer hunk merge.

use std::collections::BTreeMap;

use pqvcs_wire::merge::{MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2};

use crate::merge::{
    MergeConflictReason, MergeError, MergeErrorKind, MergeLimits, MergedEntry, PathDecision,
    TreeEntry,
};

pub(crate) struct WorkMeter {
    used: u64,
    maximum: u64,
}

impl WorkMeter {
    pub(crate) const fn new(maximum: u64) -> Self {
        Self { used: 0, maximum }
    }

    pub(crate) fn charge(&mut self, units: u64, path: Option<&[u8]>) -> Result<(), MergeError> {
        self.used = self.used.saturating_add(units.max(1));
        if self.used > self.maximum {
            Err(match path {
                Some(path) => MergeError::with_path(MergeErrorKind::WorkBudgetExceeded, path),
                None => MergeError::new(MergeErrorKind::WorkBudgetExceeded),
            })
        } else {
            Ok(())
        }
    }

    pub(crate) fn charge_len(&mut self, len: usize, path: Option<&[u8]>) -> Result<(), MergeError> {
        let units = u64::try_from(len).unwrap_or(u64::MAX);
        self.charge(units, path)
    }
}

pub(crate) fn merge_text_entries(
    path: &[u8],
    base: &TreeEntry,
    main: &TreeEntry,
    source: &TreeEntry,
    engine_version: u32,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<PathDecision, MergeError> {
    let base_text = exact_text_mergeable(path, &base.bytes, meter)?;
    let main_text = exact_text_mergeable(path, &main.bytes, meter)?;
    let source_text = exact_text_mergeable(path, &source.bytes, meter)?;
    if !(base_text && main_text && source_text) {
        return Ok(PathDecision::Conflict(MergeConflictReason::TextIneligible));
    }
    let base_lines = split_lines(&base.bytes);
    let main_lines = split_lines(&main.bytes);
    let source_lines = split_lines(&source.bytes);
    if base_lines.len() > limits.max_lines_per_file
        || main_lines.len() > limits.max_lines_per_file
        || source_lines.len() > limits.max_lines_per_file
    {
        return Err(MergeError::with_path(
            MergeErrorKind::DiffBudgetExceeded,
            path,
        ));
    }
    match merge_line_sequences(
        path,
        &base_lines,
        &main_lines,
        &source_lines,
        engine_version,
        limits,
        meter,
    )? {
        TextMergeResult::Clean(bytes) => Ok(PathDecision::Present(MergedEntry {
            mode: main.mode,
            bytes,
        })),
        TextMergeResult::Conflicted => {
            Ok(PathDecision::Conflict(MergeConflictReason::TextConflict))
        }
    }
}

fn exact_text_mergeable(
    path: &[u8],
    bytes: &[u8],
    meter: &mut WorkMeter,
) -> Result<bool, MergeError> {
    meter.charge_len(bytes.len(), Some(path))?;
    Ok(std::str::from_utf8(bytes).is_ok() && !bytes.contains(&0))
}

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = bytes;
    while let Some(position) = rest
        .iter()
        .position(|byte| *byte == b'\n' || *byte == b'\r')
    {
        let mut consume = position.saturating_add(1);
        if rest.get(position) == Some(&b'\r') && rest.get(consume) == Some(&b'\n') {
            consume = consume.saturating_add(1);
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

enum TextMergeResult {
    Clean(Vec<u8>),
    Conflicted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LineChange {
    start: usize,
    end: usize,
    lines: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
struct LineSpan {
    base_start: usize,
    base_end: usize,
    side_start: usize,
    side_end: usize,
}

fn merge_line_sequences(
    path: &[u8],
    base: &[&[u8]],
    main: &[&[u8]],
    source: &[&[u8]],
    engine_version: u32,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<TextMergeResult, MergeError> {
    let main_matches = lcs_matches(path, base, main, engine_version, limits, meter)?;
    let source_matches = lcs_matches(path, base, source, engine_version, limits, meter)?;
    let main_changes = extract_line_changes(path, base, main, &main_matches, meter)?;
    let source_changes = extract_line_changes(path, base, source, &source_matches, meter)?;
    let Some(changes) = merge_line_changes(main_changes, source_changes) else {
        return Ok(TextMergeResult::Conflicted);
    };
    let output = apply_line_changes(path, base, &changes, limits, meter)?;
    Ok(TextMergeResult::Clean(output))
}

fn extract_line_changes(
    path: &[u8],
    base: &[&[u8]],
    side: &[&[u8]],
    matches: &BTreeMap<usize, usize>,
    meter: &mut WorkMeter,
) -> Result<Vec<LineChange>, MergeError> {
    let mut changes = Vec::new();
    let mut base_position = 0usize;
    let mut side_position = 0usize;
    for (base_index, side_index) in matches {
        push_line_change(
            path,
            &mut changes,
            base,
            side,
            LineSpan {
                base_start: base_position,
                base_end: *base_index,
                side_start: side_position,
                side_end: *side_index,
            },
            meter,
        )?;
        base_position = increment(*base_index)?;
        side_position = increment(*side_index)?;
    }
    push_line_change(
        path,
        &mut changes,
        base,
        side,
        LineSpan {
            base_start: base_position,
            base_end: base.len(),
            side_start: side_position,
            side_end: side.len(),
        },
        meter,
    )?;
    Ok(changes)
}

fn push_line_change(
    path: &[u8],
    changes: &mut Vec<LineChange>,
    base: &[&[u8]],
    side: &[&[u8]],
    span: LineSpan,
    meter: &mut WorkMeter,
) -> Result<(), MergeError> {
    let base_region = line_slice(base, span.base_start, span.base_end)?;
    let side_region = line_slice(side, span.side_start, span.side_end)?;
    if base_region == side_region {
        return Ok(());
    }
    let mut lines = Vec::new();
    for line in side_region {
        meter.charge_len(line.len(), Some(path))?;
        lines.push((*line).to_vec());
    }
    changes.push(LineChange {
        start: span.base_start,
        end: span.base_end,
        lines,
    });
    Ok(())
}

fn merge_line_changes(
    main_changes: Vec<LineChange>,
    source_changes: Vec<LineChange>,
) -> Option<Vec<LineChange>> {
    let mut combined = Vec::with_capacity(main_changes.len().saturating_add(source_changes.len()));
    let mut main_iter = main_changes.into_iter().peekable();
    let mut source_iter = source_changes.into_iter().peekable();

    while let (Some(main_change), Some(source_change)) = (main_iter.peek(), source_iter.peek()) {
        if line_changes_overlap(main_change, source_change) {
            if main_change == source_change {
                if let Some(deduped) = main_iter.next() {
                    combined.push(deduped);
                }
                let _ = source_iter.next();
            } else {
                return None;
            }
        } else if (main_change.start, main_change.end) <= (source_change.start, source_change.end) {
            if let Some(next_main) = main_iter.next() {
                combined.push(next_main);
            }
        } else if let Some(next_source) = source_iter.next() {
            combined.push(next_source);
        }
    }

    combined.extend(main_iter);
    combined.extend(source_iter);
    Some(combined)
}

fn line_changes_overlap(left: &LineChange, right: &LineChange) -> bool {
    let left_insert = left.start == left.end;
    let right_insert = right.start == right.end;
    match (left_insert, right_insert) {
        (true, true) => left.start == right.start,
        (true, false) => insertion_overlaps_change(left.start, right),
        (false, true) => insertion_overlaps_change(right.start, left),
        (false, false) => left.start < right.end && right.start < left.end,
    }
}

fn insertion_overlaps_change(position: usize, change: &LineChange) -> bool {
    if change.start == change.end {
        position == change.start
    } else {
        change.start <= position && position <= change.end
    }
}

fn apply_line_changes(
    path: &[u8],
    base: &[&[u8]],
    changes: &[LineChange],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<Vec<u8>, MergeError> {
    let mut output = Vec::new();
    let mut base_position = 0usize;
    for change in changes {
        if change.start < base_position {
            return Err(MergeError::new(MergeErrorKind::Internal));
        }
        for line in line_slice(base, base_position, change.start)? {
            append_exact_line(path, &mut output, line, limits, meter)?;
        }
        for line in &change.lines {
            append_exact_line(path, &mut output, line, limits, meter)?;
        }
        base_position = change.end;
    }
    for line in line_slice(base, base_position, base.len())? {
        append_exact_line(path, &mut output, line, limits, meter)?;
    }
    Ok(output)
}

fn append_exact_line(
    path: &[u8],
    output: &mut Vec<u8>,
    line: &[u8],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<(), MergeError> {
    meter.charge_len(line.len(), Some(path))?;
    let new_len = output.len().saturating_add(line.len());
    if new_len > limits.max_file_bytes {
        return Err(MergeError::with_path(
            MergeErrorKind::ByteBudgetExceeded,
            path,
        ));
    }
    output.extend_from_slice(line);
    Ok(())
}

fn line_slice<'a, 'b>(
    lines: &'b [&'a [u8]],
    start: usize,
    end: usize,
) -> Result<&'b [&'a [u8]], MergeError> {
    lines
        .get(start..end)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn common_prefix_len(left: &[&[u8]], right: &[&[u8]]) -> usize {
    left.iter()
        .zip(right.iter())
        .take_while(|(left_line, right_line)| left_line == right_line)
        .count()
}

fn common_suffix_len(left: &[&[u8]], right: &[&[u8]]) -> usize {
    left.iter()
        .rev()
        .zip(right.iter().rev())
        .take_while(|(left_line, right_line)| left_line == right_line)
        .count()
}

fn lcs_matches(
    path: &[u8],
    left: &[&[u8]],
    right: &[&[u8]],
    engine_version: u32,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<BTreeMap<usize, usize>, MergeError> {
    match engine_version {
        MERGE_ENGINE_VERSION_V1 => lcs_matches_v1(path, left, right, limits, meter),
        MERGE_ENGINE_VERSION_V2 => lcs_matches_v2(path, left, right, limits, meter),
        _ => Err(MergeError::new(MergeErrorKind::UnsupportedEngineVersion)),
    }
}

fn lcs_matches_v1(
    path: &[u8],
    left: &[&[u8]],
    right: &[&[u8]],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<BTreeMap<usize, usize>, MergeError> {
    let prefix = common_prefix_len(left, right);
    let mut matches = BTreeMap::new();
    if prefix > 0 {
        meter.charge_len(prefix, Some(path))?;
        for index in 0..prefix {
            matches.insert(index, index);
        }
    }
    let rem_left = line_slice(left, prefix, left.len())?;
    let rem_right = line_slice(right, prefix, right.len())?;
    if rem_left.is_empty() || rem_right.is_empty() {
        return Ok(matches);
    }

    let width = rem_right
        .len()
        .checked_add(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let height = rem_left
        .len()
        .checked_add(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let cells = width
        .checked_mul(height)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    if cells > limits.max_diff_cells {
        return Err(MergeError::with_path(
            MergeErrorKind::DiffBudgetExceeded,
            path,
        ));
    }
    meter.charge_len(cells, Some(path))?;
    let mut table = vec![0usize; cells];
    for row in (0..rem_left.len()).rev() {
        for column in (0..rem_right.len()).rev() {
            let index = flat_index(row, column, width)?;
            let next_row = increment(row)?;
            let next_column = increment(column)?;
            let diagonal = table_get(&table, flat_index(next_row, next_column, width)?)?;
            let value = if rem_left.get(row).copied() == rem_right.get(column).copied() {
                diagonal.saturating_add(1)
            } else {
                let down = table_get(&table, flat_index(next_row, column, width)?)?;
                let sideways = table_get(&table, flat_index(row, next_column, width)?)?;
                down.max(sideways)
            };
            table_set(&mut table, index, value)?;
        }
    }

    let mut row = 0usize;
    let mut column = 0usize;
    while row < rem_left.len() && column < rem_right.len() {
        meter.charge(1, Some(path))?;
        if rem_left.get(row).copied() == rem_right.get(column).copied() {
            let left_idx = prefix
                .checked_add(row)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            let right_idx = prefix
                .checked_add(column)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            matches.insert(left_idx, right_idx);
            row = increment(row)?;
            column = increment(column)?;
            continue;
        }
        let next_row = increment(row)?;
        let next_column = increment(column)?;
        let down = table_get(&table, flat_index(next_row, column, width)?)?;
        let sideways = table_get(&table, flat_index(row, next_column, width)?)?;
        if down >= sideways {
            row = next_row;
        } else {
            column = next_column;
        }
    }
    Ok(matches)
}

struct DiffBudget {
    used_steps: usize,
    max_steps: usize,
}

impl DiffBudget {
    const fn new(max_steps: usize) -> Self {
        Self {
            used_steps: 0,
            max_steps,
        }
    }

    fn charge(
        &mut self,
        path: &[u8],
        steps: usize,
        meter: &mut WorkMeter,
    ) -> Result<(), MergeError> {
        let charge = steps.max(1);
        self.used_steps = self.used_steps.saturating_add(charge);
        if self.used_steps > self.max_steps {
            return Err(MergeError::with_path(
                MergeErrorKind::DiffBudgetExceeded,
                path,
            ));
        }
        meter.charge_len(charge, Some(path))
    }
}

#[derive(Debug, Clone, Copy)]
struct MiddleSnake {
    x_start: usize,
    y_start: usize,
    x_end: usize,
    y_end: usize,
}

struct MyersScratch {
    vf: Vec<usize>,
    vr: Vec<usize>,
}

impl MyersScratch {
    fn new(total_len: usize) -> Result<Self, MergeError> {
        let capacity = total_len
            .checked_add(4)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        Ok(Self {
            vf: vec![0usize; capacity],
            vr: vec![0usize; capacity],
        })
    }
}

fn lcs_matches_v2(
    path: &[u8],
    left: &[&[u8]],
    right: &[&[u8]],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<BTreeMap<usize, usize>, MergeError> {
    let mut matches = BTreeMap::new();
    let prefix = common_prefix_len(left, right);
    if prefix > 0 {
        meter.charge_len(prefix, Some(path))?;
        for index in 0..prefix {
            matches.insert(index, index);
        }
    }

    let rem_left = line_slice(left, prefix, left.len())?;
    let rem_right = line_slice(right, prefix, right.len())?;
    let suffix = common_suffix_len(rem_left, rem_right);
    if suffix > 0 {
        meter.charge_len(suffix, Some(path))?;
        let left_tail_start = left
            .len()
            .checked_sub(suffix)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        let right_tail_start = right
            .len()
            .checked_sub(suffix)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        for offset in 0..suffix {
            let left_idx = left_tail_start
                .checked_add(offset)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            let right_idx = right_tail_start
                .checked_add(offset)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            matches.insert(left_idx, right_idx);
        }
    }

    let mid_left_end = left
        .len()
        .checked_sub(suffix)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let mid_right_end = right
        .len()
        .checked_sub(suffix)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    if prefix >= mid_left_end || prefix >= mid_right_end {
        return Ok(matches);
    }

    let total_mid = mid_left_end
        .checked_sub(prefix)
        .and_then(|left_len| {
            mid_right_end
                .checked_sub(prefix)
                .and_then(|right_len| left_len.checked_add(right_len))
        })
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let mut scratch = MyersScratch::new(total_mid)?;
    let mut budget = DiffBudget::new(limits.max_diff_cells);
    let mut stack = vec![(prefix, mid_left_end, prefix, mid_right_end)];

    while let Some((mut a_start, mut a_end, mut b_start, mut b_end)) = stack.pop() {
        while a_start < a_end
            && b_start < b_end
            && left.get(a_start).copied() == right.get(b_start).copied()
        {
            budget.charge(path, 1, meter)?;
            matches.insert(a_start, b_start);
            a_start = increment(a_start)?;
            b_start = increment(b_start)?;
        }
        while a_start < a_end && b_start < b_end {
            let next_a_end = decrement(a_end)?;
            let next_b_end = decrement(b_end)?;
            if left.get(next_a_end).copied() != right.get(next_b_end).copied() {
                break;
            }
            budget.charge(path, 1, meter)?;
            matches.insert(next_a_end, next_b_end);
            a_end = next_a_end;
            b_end = next_b_end;
        }
        if a_start >= a_end || b_start >= b_end {
            continue;
        }

        budget.charge(path, 1, meter)?;
        let left_sub = line_slice(left, a_start, a_end)?;
        let right_sub = line_slice(right, b_start, b_end)?;
        let snake = find_middle_snake(path, left_sub, right_sub, &mut scratch, &mut budget, meter)?;

        let snake_len = snake
            .x_end
            .checked_sub(snake.x_start)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        for step in 0..snake_len {
            let left_idx = a_start
                .checked_add(snake.x_start)
                .and_then(|base_idx| base_idx.checked_add(step))
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            let right_idx = b_start
                .checked_add(snake.y_start)
                .and_then(|base_idx| base_idx.checked_add(step))
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            matches.insert(left_idx, right_idx);
        }

        let right_a_start = a_start
            .checked_add(snake.x_end)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        let right_b_start = b_start
            .checked_add(snake.y_end)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        let left_a_end = a_start
            .checked_add(snake.x_start)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        let left_b_end = b_start
            .checked_add(snake.y_start)
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;

        if right_a_start < a_end && right_b_start < b_end {
            stack.push((right_a_start, a_end, right_b_start, b_end));
        }
        if a_start < left_a_end && b_start < left_b_end {
            stack.push((a_start, left_a_end, b_start, left_b_end));
        }
    }

    Ok(matches)
}

fn find_middle_snake(
    path: &[u8],
    left: &[&[u8]],
    right: &[&[u8]],
    scratch: &mut MyersScratch,
    budget: &mut DiffBudget,
    meter: &mut WorkMeter,
) -> Result<MiddleSnake, MergeError> {
    let n = left.len();
    let m = right.len();
    let total = n
        .checked_add(m)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let max_d = total.div_ceil(2);
    let n_isize = to_isize(n)?;
    let m_isize = to_isize(m)?;
    let delta = n_isize
        .checked_sub(m_isize)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let odd = (total & 1) == 1;
    let offset = to_isize(increment(max_d)?)?;

    let init_idx = diagonal_index(offset, 1)?;
    table_set(&mut scratch.vf, init_idx, 0)?;
    table_set(&mut scratch.vr, init_idx, 0)?;

    for d in 0..=max_d {
        let d_isize = to_isize(d)?;
        let neg_d = d_isize
            .checked_neg()
            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;

        let mut k = neg_d;
        while k <= d_isize {
            budget.charge(path, 1, meter)?;
            let x_start = if k == neg_d {
                table_get(
                    &scratch.vf,
                    diagonal_index(
                        offset,
                        k.checked_add(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?
            } else if k == d_isize {
                increment(table_get(
                    &scratch.vf,
                    diagonal_index(
                        offset,
                        k.checked_sub(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?)?
            } else {
                let left_diag = table_get(
                    &scratch.vf,
                    diagonal_index(
                        offset,
                        k.checked_sub(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?;
                let right_diag = table_get(
                    &scratch.vf,
                    diagonal_index(
                        offset,
                        k.checked_add(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?;
                if left_diag < right_diag {
                    right_diag
                } else {
                    increment(left_diag)?
                }
            };

            let y_start_isize = to_isize(x_start)?
                .checked_sub(k)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            if x_start <= n && y_start_isize >= 0 {
                let y_start = to_usize(y_start_isize)?;
                let mut x = x_start;
                let mut y = y_start;
                while x < n && y < m && left.get(x).copied() == right.get(y).copied() {
                    budget.charge(path, 1, meter)?;
                    x = increment(x)?;
                    y = increment(y)?;
                }
                table_set(&mut scratch.vf, diagonal_index(offset, k)?, x)?;

                if odd && d > 0 {
                    let prev_d = d_isize
                        .checked_sub(1)
                        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                    let neg_prev_d = prev_d
                        .checked_neg()
                        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                    let rev_k = delta
                        .checked_sub(k)
                        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                    if rev_k >= neg_prev_d && rev_k <= prev_d {
                        let u = table_get(&scratch.vr, diagonal_index(offset, rev_k)?)?;
                        if x.saturating_add(u) >= n && y <= m {
                            return Ok(MiddleSnake {
                                x_start,
                                y_start,
                                x_end: x,
                                y_end: y,
                            });
                        }
                    }
                }
            } else {
                table_set(&mut scratch.vf, diagonal_index(offset, k)?, x_start)?;
            }

            k = k
                .checked_add(2)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        }

        let mut rev_k = neg_d;
        while rev_k <= d_isize {
            budget.charge(path, 1, meter)?;
            let u_start = if rev_k == neg_d {
                table_get(
                    &scratch.vr,
                    diagonal_index(
                        offset,
                        rev_k
                            .checked_add(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?
            } else if rev_k == d_isize {
                increment(table_get(
                    &scratch.vr,
                    diagonal_index(
                        offset,
                        rev_k
                            .checked_sub(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?)?
            } else {
                let left_diag = table_get(
                    &scratch.vr,
                    diagonal_index(
                        offset,
                        rev_k
                            .checked_sub(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?;
                let right_diag = table_get(
                    &scratch.vr,
                    diagonal_index(
                        offset,
                        rev_k
                            .checked_add(1)
                            .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?,
                    )?,
                )?;
                if left_diag < right_diag {
                    right_diag
                } else {
                    increment(left_diag)?
                }
            };

            let v_start_isize = to_isize(u_start)?
                .checked_sub(rev_k)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
            if u_start <= n && v_start_isize >= 0 {
                let v_start = to_usize(v_start_isize)?;
                let mut u = u_start;
                let mut v = v_start;
                while u < n && v < m {
                    let left_pos = n
                        .checked_sub(increment(u)?)
                        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                    let right_pos = m
                        .checked_sub(increment(v)?)
                        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                    if left.get(left_pos).copied() != right.get(right_pos).copied() {
                        break;
                    }
                    budget.charge(path, 1, meter)?;
                    u = increment(u)?;
                    v = increment(v)?;
                }
                table_set(&mut scratch.vr, diagonal_index(offset, rev_k)?, u)?;

                if !odd {
                    let fwd_k = delta
                        .checked_sub(rev_k)
                        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                    if fwd_k >= neg_d && fwd_k <= d_isize {
                        let x = table_get(&scratch.vf, diagonal_index(offset, fwd_k)?)?;
                        if x.saturating_add(u) >= n && v <= m {
                            let x_start = n
                                .checked_sub(u)
                                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                            let y_start = m
                                .checked_sub(v)
                                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                            let x_end = n
                                .checked_sub(u_start)
                                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                            let y_end = m
                                .checked_sub(v_start)
                                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
                            return Ok(MiddleSnake {
                                x_start,
                                y_start,
                                x_end,
                                y_end,
                            });
                        }
                    }
                }
            } else {
                table_set(&mut scratch.vr, diagonal_index(offset, rev_k)?, u_start)?;
            }

            rev_k = rev_k
                .checked_add(2)
                .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
        }
    }

    Err(MergeError::new(MergeErrorKind::Internal))
}

fn diagonal_index(offset: isize, diagonal: isize) -> Result<usize, MergeError> {
    let shifted = offset
        .checked_add(diagonal)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    to_usize(shifted)
}

fn to_isize(value: usize) -> Result<isize, MergeError> {
    isize::try_from(value).map_err(|_| MergeError::new(MergeErrorKind::Internal))
}

fn to_usize(value: isize) -> Result<usize, MergeError> {
    usize::try_from(value).map_err(|_| MergeError::new(MergeErrorKind::Internal))
}

fn flat_index(row: usize, column: usize, width: usize) -> Result<usize, MergeError> {
    row.checked_mul(width)
        .and_then(|value| value.checked_add(column))
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn table_get(table: &[usize], index: usize) -> Result<usize, MergeError> {
    table
        .get(index)
        .copied()
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn table_set(table: &mut [usize], index: usize, value: usize) -> Result<(), MergeError> {
    let Some(cell) = table.get_mut(index) else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    *cell = value;
    Ok(())
}

fn increment(value: usize) -> Result<usize, MergeError> {
    value
        .checked_add(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn decrement(value: usize) -> Result<usize, MergeError> {
    value
        .checked_sub(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}
