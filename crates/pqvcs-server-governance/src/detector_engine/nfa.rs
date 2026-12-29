//! Sparse-set NFA execution, 256-bit byte-class bitmasks, and reverse-NFA
//! candidate-start recovery for [`super::DetectorEngine`].

use pqvcs_server_ops::scan_input::Window;

/// Inline 256-bit byte membership mask for constant-time, zero-allocation
/// character class matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ByteClass {
    bits: [u64; 4],
}

impl ByteClass {
    pub(super) const fn empty() -> Self {
        Self { bits: [0; 4] }
    }

    pub(super) const fn one(byte: u8) -> Self {
        let mut class = Self::empty();
        class.insert(byte);
        class
    }

    pub(super) const fn insert(&mut self, byte: u8) {
        let word = byte.wrapping_shr(6);
        let bit = 1u64.wrapping_shl((byte & 63) as u32);
        let [w0, w1, w2, w3] = &mut self.bits;
        match word {
            0 => *w0 |= bit,
            1 => *w1 |= bit,
            2 => *w2 |= bit,
            _ => *w3 |= bit,
        }
    }

    pub(super) fn insert_range(&mut self, low: u8, high: u8) {
        for byte in low..=high {
            self.insert(byte);
        }
    }

    pub(super) const fn union_with(&mut self, other: Self) {
        let [a0, a1, a2, a3] = &mut self.bits;
        let [b0, b1, b2, b3] = other.bits;
        *a0 |= b0;
        *a1 |= b1;
        *a2 |= b2;
        *a3 |= b3;
    }

    pub(super) const fn negate(&mut self) {
        let [w0, w1, w2, w3] = &mut self.bits;
        *w0 = !*w0;
        *w1 = !*w1;
        *w2 = !*w2;
        *w3 = !*w3;
    }

    pub(super) const fn expand_ascii_case(&mut self) {
        // In word 1 (bytes 64..128):
        // 'A'..='Z' (65..=90) occupies bits 1..=26.
        // 'a'..='z' (97..=122) occupies bits 33..=58.
        const UPPER_MASK: u64 = 0x0000_0000_07ff_fffe;
        const LOWER_MASK: u64 = 0x07ff_fffe_0000_0000;
        let [_, w1, _, _] = &mut self.bits;
        let upper = *w1 & UPPER_MASK;
        let lower = *w1 & LOWER_MASK;
        *w1 |= upper.wrapping_shl(32) | lower.wrapping_shr(32);
    }

    pub(super) const fn contains(&self, byte: u8) -> bool {
        let word = byte.wrapping_shr(6);
        let bit = 1u64.wrapping_shl((byte & 63) as u32);
        let [w0, w1, w2, w3] = self.bits;
        let selected = match word {
            0 => w0,
            1 => w1,
            2 => w2,
            _ => w3,
        };
        (selected & bit) != 0
    }
}

pub(super) fn ascii_word_class() -> ByteClass {
    let mut class = ByteClass::empty();
    class.insert_range(b'0', b'9');
    class.insert_range(b'a', b'z');
    class.insert_range(b'A', b'Z');
    class.insert(b'_');
    class
}

pub(super) fn ascii_digit_class() -> ByteClass {
    let mut class = ByteClass::empty();
    class.insert_range(b'0', b'9');
    class
}

pub(super) const fn ascii_space_class() -> ByteClass {
    let mut class = ByteClass::empty();
    class.insert(b' ');
    class.insert(b'\t');
    class.insert(b'\n');
    class.insert(b'\r');
    class.insert(0x0b);
    class.insert(0x0c);
    class
}

pub(super) const fn dot_class() -> ByteClass {
    let mut class = ByteClass::one(b'\n');
    class.negate();
    class
}

#[derive(Debug)]
pub(super) struct State {
    pub(super) epsilon: Vec<usize>,
    pub(super) byte_edges: Vec<(ByteClass, usize)>,
    pub(super) boundary_edges: Vec<(bool, usize)>,
}

impl State {
    pub(super) const fn new() -> Self {
        Self {
            epsilon: Vec::new(),
            byte_edges: Vec::new(),
            boundary_edges: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub(super) struct Nfa {
    states: Vec<State>,
    rev_states: Vec<State>,
    start: usize,
    accept: usize,
    min_span: usize,
    max_span: usize,
}

impl Nfa {
    pub(super) fn from_forward(
        states: Vec<State>,
        start: usize,
        accept: usize,
        min_span: usize,
        max_span: usize,
    ) -> Self {
        let mut rev_states = Vec::with_capacity(states.len());
        for _ in 0..states.len() {
            rev_states.push(State::new());
        }
        for (from, state) in states.iter().enumerate() {
            for &to in &state.epsilon {
                if let Some(rev) = rev_states.get_mut(to) {
                    rev.epsilon.push(from);
                }
            }
            for &(class, to) in &state.byte_edges {
                if let Some(rev) = rev_states.get_mut(to) {
                    rev.byte_edges.push((class, from));
                }
            }
            for &(required, to) in &state.boundary_edges {
                if let Some(rev) = rev_states.get_mut(to) {
                    rev.boundary_edges.push((required, from));
                }
            }
        }
        Self {
            states,
            rev_states,
            start,
            accept,
            min_span,
            max_span,
        }
    }

    pub(super) const fn max_span(&self) -> usize {
        self.max_span
    }

    pub(super) fn state_count(&self) -> usize {
        self.states.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanFailure {
    Timeout,
    Internal,
}

pub(super) struct WorkMeter {
    used: usize,
    maximum: usize,
}

impl WorkMeter {
    pub(super) const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    pub(super) fn charge(&mut self, units: usize) -> Result<(), ScanFailure> {
        let next = self.used.saturating_add(units);
        if next > self.maximum {
            Err(ScanFailure::Timeout)
        } else {
            self.used = next;
            Ok(())
        }
    }

    pub(super) const fn used(&self) -> usize {
        self.used
    }
}

/// Generation-stamped sparse set supporting O(1) clear and iteration strictly
/// over active state indices.
struct SparseSet {
    dense: Vec<usize>,
    seen_gen: Vec<u32>,
    generation: u32,
}

impl SparseSet {
    fn new(state_capacity: usize) -> Self {
        Self {
            dense: Vec::with_capacity(state_capacity.min(64)),
            seen_gen: vec![0; state_capacity],
            generation: 1,
        }
    }

    fn prepare(&mut self, state_count: usize) {
        if self.seen_gen.len() < state_count {
            self.seen_gen.resize(state_count, 0);
        }
        self.clear();
    }

    fn clear(&mut self) {
        self.dense.clear();
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.seen_gen.fill(0);
            self.generation = 1;
        }
    }

    fn insert(&mut self, state: usize) -> Result<bool, ScanFailure> {
        let Some(slot) = self.seen_gen.get_mut(state) else {
            return Err(ScanFailure::Internal);
        };
        if *slot == self.generation {
            return Ok(false);
        }
        *slot = self.generation;
        self.dense.push(state);
        Ok(true)
    }

    fn contains(&self, state: usize) -> bool {
        self.seen_gen
            .get(state)
            .is_some_and(|seen| *seen == self.generation)
    }

    fn is_empty(&self) -> bool {
        self.dense.is_empty()
    }

    fn as_slice(&self) -> &[usize] {
        &self.dense
    }
}

struct NfaBuffers {
    active: SparseSet,
    next: SparseSet,
    stack: Vec<usize>,
}

impl NfaBuffers {
    fn new(state_capacity: usize) -> Self {
        Self {
            active: SparseSet::new(state_capacity),
            next: SparseSet::new(state_capacity),
            stack: Vec::with_capacity(state_capacity.min(64)),
        }
    }

    fn prepare(&mut self, state_count: usize) {
        self.active.prepare(state_count);
        self.next.prepare(state_count);
        self.stack.clear();
    }
}

/// Reusable scratch buffers allocated once per `scan_compiled` invocation and
/// reused across rules, windows, forward scans, reverse recovery, and anchored
/// span verification.
pub(super) struct ScanScratch {
    buffers: NfaBuffers,
    end_positions: Vec<usize>,
    candidates: Vec<usize>,
    spans: Vec<(usize, usize)>,
}

impl ScanScratch {
    pub(super) fn new(max_states: usize) -> Self {
        Self {
            buffers: NfaBuffers::new(max_states),
            end_positions: Vec::new(),
            candidates: Vec::new(),
            spans: Vec::new(),
        }
    }

    pub(super) fn spans(&self) -> &[(usize, usize)] {
        &self.spans
    }
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_word_boundary(logical: &[u8], position: usize) -> bool {
    let previous = position
        .checked_sub(1)
        .and_then(|index| logical.get(index))
        .is_some_and(|byte| is_word_byte(*byte));
    let next = logical
        .get(position)
        .is_some_and(|byte| is_word_byte(*byte));
    previous != next
}

fn add_closure(
    states: &[State],
    logical: &[u8],
    position: usize,
    state: usize,
    active: &mut SparseSet,
    stack: &mut Vec<usize>,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    stack.push(state);
    while let Some(current) = stack.pop() {
        let Some(definition) = states.get(current) else {
            return Err(ScanFailure::Internal);
        };
        if !active.insert(current)? {
            continue;
        }
        meter.charge(1)?;
        for target in &definition.epsilon {
            stack.push(*target);
        }
        for (required, target) in &definition.boundary_edges {
            meter.charge(1)?;
            if is_word_boundary(logical, position) == *required {
                stack.push(*target);
            }
        }
    }
    Ok(())
}

fn step_active(
    states: &[State],
    logical: &[u8],
    byte: u8,
    next_position: usize,
    buffers: &mut NfaBuffers,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    for &state_index in buffers.active.as_slice() {
        let Some(state) = states.get(state_index) else {
            return Err(ScanFailure::Internal);
        };
        for &(class, target) in &state.byte_edges {
            meter.charge(1)?;
            if class.contains(byte) {
                add_closure(
                    states,
                    logical,
                    next_position,
                    target,
                    &mut buffers.next,
                    &mut buffers.stack,
                    meter,
                )?;
            }
        }
    }
    Ok(())
}

fn detect_end_positions(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    buffers: &mut NfaBuffers,
    end_positions: &mut Vec<usize>,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    end_positions.clear();
    buffers.prepare(nfa.states.len());
    for position in window.start..=window.end {
        add_closure(
            &nfa.states,
            logical,
            position,
            nfa.start,
            &mut buffers.active,
            &mut buffers.stack,
            meter,
        )?;
        if position != window.start && buffers.active.contains(nfa.accept) {
            end_positions.push(position);
        }
        if position == window.end {
            break;
        }
        let Some(byte) = logical.get(position).copied() else {
            return Err(ScanFailure::Internal);
        };
        buffers.next.clear();
        step_active(
            &nfa.states,
            logical,
            byte,
            position.saturating_add(1),
            buffers,
            meter,
        )?;
        std::mem::swap(&mut buffers.active, &mut buffers.next);
    }
    Ok(())
}

fn discover_candidate_starts_for_end(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    end: usize,
    buffers: &mut NfaBuffers,
    candidates: &mut Vec<usize>,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    let earliest = end.saturating_sub(nfa.max_span).max(window.start);
    let latest = end.saturating_sub(nfa.min_span);
    if earliest > latest {
        return Ok(());
    }
    if nfa.min_span == nfa.max_span {
        meter.charge(1)?;
        candidates.push(latest);
        return Ok(());
    }

    buffers.prepare(nfa.rev_states.len());
    add_closure(
        &nfa.rev_states,
        logical,
        end,
        nfa.accept,
        &mut buffers.active,
        &mut buffers.stack,
        meter,
    )?;

    let mut position = end;
    while position > earliest {
        if buffers.active.is_empty() {
            break;
        }
        let next_position = position.saturating_sub(1);
        let Some(byte) = logical.get(next_position).copied() else {
            return Err(ScanFailure::Internal);
        };
        buffers.next.clear();
        step_active(
            &nfa.rev_states,
            logical,
            byte,
            next_position,
            buffers,
            meter,
        )?;
        std::mem::swap(&mut buffers.active, &mut buffers.next);
        position = next_position;
        if position <= latest && buffers.active.contains(nfa.start) {
            meter.charge(1)?;
            candidates.push(position);
        }
    }
    Ok(())
}

fn longest_anchored_end(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    start: usize,
    buffers: &mut NfaBuffers,
    meter: &mut WorkMeter,
) -> Result<Option<usize>, ScanFailure> {
    buffers.prepare(nfa.states.len());
    add_closure(
        &nfa.states,
        logical,
        start,
        nfa.start,
        &mut buffers.active,
        &mut buffers.stack,
        meter,
    )?;
    let limit = window.end.min(start.saturating_add(nfa.max_span));
    let mut longest = None;
    for position in start..=limit {
        if position != start && buffers.active.contains(nfa.accept) {
            longest = Some(position);
        }
        if position == limit || buffers.active.is_empty() {
            break;
        }
        let Some(byte) = logical.get(position).copied() else {
            return Err(ScanFailure::Internal);
        };
        buffers.next.clear();
        step_active(
            &nfa.states,
            logical,
            byte,
            position.saturating_add(1),
            buffers,
            meter,
        )?;
        std::mem::swap(&mut buffers.active, &mut buffers.next);
    }
    Ok(longest)
}

pub(super) fn scan_compiled_window(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    scratch: &mut ScanScratch,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    scratch.spans.clear();
    scratch.candidates.clear();
    detect_end_positions(
        nfa,
        logical,
        window,
        &mut scratch.buffers,
        &mut scratch.end_positions,
        meter,
    )?;
    for &end in &scratch.end_positions {
        discover_candidate_starts_for_end(
            nfa,
            logical,
            window,
            end,
            &mut scratch.buffers,
            &mut scratch.candidates,
            meter,
        )?;
    }
    scratch.candidates.sort_unstable();
    scratch.candidates.dedup();
    for &start in &scratch.candidates {
        if let Some(end) =
            longest_anchored_end(nfa, logical, window, start, &mut scratch.buffers, meter)?
            && end > start
        {
            scratch.spans.push((start, end));
        }
    }
    Ok(())
}
