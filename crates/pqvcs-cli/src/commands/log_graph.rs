//! Zero-dependency ASCII and Unicode DAG graph renderer for `ord log`.
//!
//! Renders topologically ordered revisions (children before parents) into
//! compact lanes with semantic node glyphs:
//! - Unicode: `@` (working copy), `×` (conflicted), `◆` (agent), `○` (regular),
//!   with box-drawing connectors (`│`, `├`, `┤`, `╭`, `╮`, `╰`, `╯`, `─`).
//! - ASCII: `@` (working copy), `!` (conflicted), `a` (agent), `o` (regular),
//!   with plain connectors (`|`, `\`, `/`, `_`).
//!
//! Optional zero-dependency ANSI SGR colors can be enabled for active lanes
//! and semantic glyphs; when disabled, zero ANSI escape sequences are emitted.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

/// Connector and glyph character set for `ord log` graph rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GraphStyle {
    /// Plain ASCII connectors and glyphs (`|`, `\`, `/`, `_`, `@`, `!`, `a`, `o`).
    Ascii,
    /// Unicode box-drawing connectors and glyphs (`│`, `├`, `┤`, `╭`, `╮`, `╰`, `╯`, `─`, `@`, `×`, `◆`, `○`).
    Unicode,
}

/// Rendering options controlling graph style and ANSI color emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RenderOptions {
    /// Connector and node glyph character set.
    pub style: GraphStyle,
    /// Whether to emit ANSI SGR color sequences for lanes and semantic glyphs.
    pub use_color: bool,
}

impl RenderOptions {
    /// Plain deterministic ASCII with no ANSI escape sequences.
    pub(crate) const fn ascii_plain() -> Self {
        Self {
            style: GraphStyle::Ascii,
            use_color: false,
        }
    }
}

/// Semantic kind of a revision node in the log DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeKind {
    /// Current `View::working_copy` revision.
    WorkingCopy,
    /// Revision whose tree contains at least one unresolved `EntryKind::Conflict`.
    Conflicted,
    /// Revision created by an agent run (`IndexedOp.run.is_some()`).
    Agent,
    /// Regular non-working-copy, non-conflicted, human/device revision.
    Regular,
}

/// One revision row to place in the DAG graph.
#[derive(Debug, Clone)]
pub(crate) struct GraphNode {
    /// This revision's Object_ID.
    pub id: ObjectId,
    /// Effective parent revisions present in the displayed DAG (in parent order).
    pub parents: Vec<ObjectId>,
    /// Semantic kind determining the node's glyph and styling.
    pub kind: NodeKind,
    /// Whether this revision's tree contains unresolved conflicts (used to style
    /// conflicted working copies distinctly while keeping the `@` glyph).
    pub has_conflict: bool,
    /// Formatted revision metadata line (without leading graph prefix).
    pub row: String,
    /// Optional multi-line detail, stat, or patch lines rendered beneath `row`.
    pub details: Vec<String>,
}

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_WORKING_COPY: &str = "\x1b[1;32m";
const ANSI_CONFLICTED: &str = "\x1b[1;31m";
const ANSI_AGENT: &str = "\x1b[1;35m";
const LANE_COLORS: [&str; 6] = [
    "\x1b[36m", // cyan
    "\x1b[32m", // green
    "\x1b[33m", // yellow
    "\x1b[35m", // magenta
    "\x1b[34m", // blue
    "\x1b[96m", // bright cyan
];

fn lane_color(col: usize) -> &'static str {
    col.checked_rem(LANE_COLORS.len())
        .and_then(|idx| LANE_COLORS.get(idx))
        .copied()
        .unwrap_or("")
}

fn node_glyph(kind: NodeKind, style: GraphStyle) -> char {
    match (style, kind) {
        (_, NodeKind::WorkingCopy) => '@',
        (GraphStyle::Unicode, NodeKind::Conflicted) => '×',
        (GraphStyle::Unicode, NodeKind::Agent) => '◆',
        (GraphStyle::Unicode, NodeKind::Regular) => '○',
        (GraphStyle::Ascii, NodeKind::Conflicted) => '!',
        (GraphStyle::Ascii, NodeKind::Agent) => 'a',
        (GraphStyle::Ascii, NodeKind::Regular) => 'o',
    }
}

fn node_color(node: &GraphNode, col: usize) -> &'static str {
    match node.kind {
        NodeKind::WorkingCopy if node.has_conflict => ANSI_CONFLICTED,
        NodeKind::WorkingCopy => ANSI_WORKING_COPY,
        NodeKind::Conflicted => ANSI_CONFLICTED,
        NodeKind::Agent => ANSI_AGENT,
        NodeKind::Regular => lane_color(col),
    }
}

fn push_colored(out: &mut String, text: &str, color: &str, use_color: bool) {
    if use_color && !color.is_empty() {
        out.push_str(color);
        out.push_str(text);
        out.push_str(ANSI_RESET);
    } else {
        out.push_str(text);
    }
}

fn push_colored_char(out: &mut String, ch: char, color: &str, use_color: bool) {
    if use_color && !color.is_empty() {
        out.push_str(color);
        out.push(ch);
        out.push_str(ANSI_RESET);
    } else {
        out.push(ch);
    }
}

/// Renders `nodes` (in topological order, children before parents) with a plain
/// ASCII DAG graph prefix and no ANSI escape sequences.
pub(crate) fn render(nodes: &[GraphNode]) -> String {
    render_with_options(nodes, RenderOptions::ascii_plain())
}

/// Renders `nodes` (in topological order, children before parents) with a DAG
/// graph prefix formatted according to `opts`.
pub(crate) fn render_with_options(nodes: &[GraphNode], opts: RenderOptions) -> String {
    let mut out = String::new();
    let mut lanes: Vec<ObjectId> = Vec::new();
    let total = nodes.len();

    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx.saturating_add(1) >= total;

        // Find the first lane waiting for this node, or open a new rightmost lane.
        let col = if let Some(pos) = lanes.iter().position(|lane| lane == &node.id) {
            pos
        } else {
            lanes.push(node.id.clone());
            lanes.len().saturating_sub(1)
        };

        // Render the revision line itself.
        let symbol = node_glyph(node.kind, opts.style);
        let pipe = match opts.style {
            GraphStyle::Ascii => "|",
            GraphStyle::Unicode => "│",
        };
        let mut prefix = String::with_capacity(lanes.len().saturating_mul(2));
        for c in 0..lanes.len() {
            if c == col {
                push_colored_char(&mut prefix, symbol, node_color(node, col), opts.use_color);
                prefix.push(' ');
            } else {
                push_colored(&mut prefix, pipe, lane_color(c), opts.use_color);
                prefix.push(' ');
            }
        }
        let _ = writeln!(out, "{prefix}{}", node.row);

        if is_last {
            if !node.details.is_empty() {
                let pad = "  ".repeat(lanes.len());
                for detail_line in &node.details {
                    if detail_line.is_empty() {
                        let _ = writeln!(out);
                    } else {
                        let _ = writeln!(out, "{pad}{detail_line}");
                    }
                }
            }
            break;
        }

        // Collapse any duplicate lanes that were also waiting for `node.id`
        // (defensive: normal updates collapse eagerly below).
        let mut extra_same: Vec<usize> = lanes
            .iter()
            .enumerate()
            .filter_map(|(i, lane)| (i > col && lane == &node.id).then_some(i))
            .collect();
        while let Some(drop_col) = extra_same.pop() {
            emit_collapse_line(&mut out, lanes.len(), col, drop_col, opts);
            lanes.remove(drop_col);
        }

        // Update active lanes according to `node.parents`.
        match node.parents.as_slice() {
            [] => {
                // Root or truncated edge: close `col` and shift lanes to its right left.
                let old_len = lanes.len();
                lanes.remove(col);
                if col.saturating_add(1) < old_len {
                    emit_shift_left_line(&mut out, old_len, col, opts);
                }
            }
            [only_parent] => {
                if let Some(slot) = lanes.get_mut(col) {
                    *slot = only_parent.clone();
                }
                collapse_duplicates(&mut out, &mut lanes, only_parent, opts);
            }
            [first_parent, rest @ ..] => {
                if let Some(slot) = lanes.get_mut(col) {
                    *slot = first_parent.clone();
                }
                // Extra parents not already tracked in a lane open new lanes to the right of `col`.
                let mut new_parents: Vec<ObjectId> = Vec::new();
                for parent in rest {
                    if parent != first_parent
                        && !lanes.contains(parent)
                        && !new_parents.contains(parent)
                    {
                        new_parents.push(parent.clone());
                    }
                }
                if !new_parents.is_empty() {
                    let old_len = lanes.len();
                    let added = new_parents.len();
                    emit_fork_line(&mut out, old_len, col, added, opts);
                    let insert_at = col.saturating_add(1);
                    for (offset, parent) in new_parents.into_iter().enumerate() {
                        lanes.insert(insert_at.saturating_add(offset), parent);
                    }
                } else {
                    // All extra parents are already tracked in existing lanes; show a
                    // merge connector if any extra parent sits in another lane.
                    if let Some(target) = rest
                        .iter()
                        .filter_map(|p| lanes.iter().position(|l| l == p))
                        .find(|&pos| pos != col)
                    {
                        emit_existing_merge_line(&mut out, lanes.len(), col, target, opts);
                    }
                }
                collapse_duplicates(&mut out, &mut lanes, first_parent, opts);
            }
        }

        if !node.details.is_empty() {
            let cont_prefix = if lanes.is_empty() {
                "  ".to_owned()
            } else {
                let mut s = String::with_capacity(lanes.len().saturating_mul(2));
                for c in 0..lanes.len() {
                    push_colored(&mut s, pipe, lane_color(c), opts.use_color);
                    s.push(' ');
                }
                s
            };
            let trimmed_cont = cont_prefix.trim_end();
            for detail_line in &node.details {
                if detail_line.is_empty() {
                    let _ = writeln!(out, "{trimmed_cont}");
                } else {
                    let _ = writeln!(out, "{cont_prefix}{detail_line}");
                }
            }
        }
    }

    out
}

/// If `target` appears in more than one lane, collapses later occurrences into
/// the leftmost occurrence and emits a merge connector line for each collapse.
fn collapse_duplicates(
    out: &mut String,
    lanes: &mut Vec<ObjectId>,
    target: &ObjectId,
    opts: RenderOptions,
) {
    let Some(keep) = lanes.iter().position(|lane| lane == target) else {
        return;
    };
    while let Some(drop_rel) = lanes
        .get(keep.saturating_add(1)..)
        .and_then(|tail| tail.iter().position(|lane| lane == target))
    {
        let drop_col = keep.saturating_add(1).saturating_add(drop_rel);
        emit_collapse_line(out, lanes.len(), keep, drop_col, opts);
        lanes.remove(drop_col);
    }
}

/// Emits a connector line when `col` forks `added` new lanes immediately to its right.
fn emit_fork_line(out: &mut String, old_len: usize, col: usize, added: usize, opts: RenderOptions) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..col {
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "|", lane_color(col), opts.use_color);
            for i in 0..added {
                let branch_col = col.saturating_add(1).saturating_add(i);
                if i == 0 {
                    push_colored(&mut line, "\\", lane_color(branch_col), opts.use_color);
                } else {
                    line.push(' ');
                    push_colored(&mut line, "\\", lane_color(branch_col), opts.use_color);
                }
            }
            let after = old_len.saturating_sub(col.saturating_add(1));
            for i in 0..after {
                let shifted_col = col
                    .saturating_add(1)
                    .saturating_add(added)
                    .saturating_add(i);
                line.push(' ');
                push_colored(&mut line, "\\", lane_color(shifted_col), opts.use_color);
            }
        }
        GraphStyle::Unicode => {
            for c in 0..col {
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "├", lane_color(col), opts.use_color);
            for i in 0..added {
                let branch_col = col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "─╮", lane_color(branch_col), opts.use_color);
            }
            let after = old_len.saturating_sub(col.saturating_add(1));
            for i in 0..after {
                let shifted_col = col
                    .saturating_add(1)
                    .saturating_add(added)
                    .saturating_add(i);
                push_colored(&mut line, "╰╮", lane_color(shifted_col), opts.use_color);
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line when `col` merges to a parent already tracked at `target`
/// without opening a new lane.
fn emit_existing_merge_line(
    out: &mut String,
    len: usize,
    col: usize,
    target: usize,
    opts: RenderOptions,
) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..len {
                let is_last = c.saturating_add(1) >= len;
                if c == col && target > col {
                    push_colored(&mut line, "|", lane_color(c), opts.use_color);
                    push_colored(&mut line, "\\", lane_color(target), opts.use_color);
                } else if c == col && target < col {
                    push_colored(&mut line, "/", lane_color(target), opts.use_color);
                    push_colored(&mut line, "|", lane_color(c), opts.use_color);
                } else {
                    push_colored(&mut line, "|", lane_color(c), opts.use_color);
                    if !is_last {
                        line.push(' ');
                    }
                }
            }
        }
        GraphStyle::Unicode => {
            let (left, right) = if col < target {
                (col, target)
            } else {
                (target, col)
            };
            let merge_color = lane_color(target);
            for c in 0..len {
                let is_last = c.saturating_add(1) >= len;
                if c < left || c > right {
                    push_colored(&mut line, "│", lane_color(c), opts.use_color);
                    if !is_last {
                        line.push(' ');
                    }
                } else if c == left {
                    push_colored(&mut line, "├", lane_color(c), opts.use_color);
                    push_colored(&mut line, "─", merge_color, opts.use_color);
                } else if c == right {
                    push_colored(&mut line, "┤", lane_color(c), opts.use_color);
                    if !is_last {
                        line.push(' ');
                    }
                } else {
                    push_colored(&mut line, "│", lane_color(c), opts.use_color);
                    push_colored(&mut line, "─", merge_color, opts.use_color);
                }
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line collapsing `drop_col` into `keep_col` (`keep_col < drop_col`)
/// and shifting lanes after `drop_col` left by one column.
fn emit_collapse_line(
    out: &mut String,
    old_len: usize,
    keep_col: usize,
    drop_col: usize,
    opts: RenderOptions,
) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..keep_col {
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "|", lane_color(keep_col), opts.use_color);
            let between = drop_col.saturating_sub(keep_col.saturating_add(1));
            for i in 0..between {
                let c = keep_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "_", lane_color(drop_col), opts.use_color);
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
            }
            push_colored(&mut line, "/", lane_color(drop_col), opts.use_color);
            let after = old_len.saturating_sub(drop_col.saturating_add(1));
            for i in 0..after {
                let c = drop_col.saturating_add(1).saturating_add(i);
                line.push(' ');
                push_colored(&mut line, "/", lane_color(c), opts.use_color);
            }
        }
        GraphStyle::Unicode => {
            for c in 0..keep_col {
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "├", lane_color(keep_col), opts.use_color);
            push_colored(&mut line, "─", lane_color(drop_col), opts.use_color);
            let between = drop_col.saturating_sub(keep_col.saturating_add(1));
            for i in 0..between {
                let c = keep_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                push_colored(&mut line, "─", lane_color(drop_col), opts.use_color);
            }
            push_colored(&mut line, "╯", lane_color(drop_col), opts.use_color);
            let after = old_len.saturating_sub(drop_col.saturating_add(1));
            for i in 0..after {
                let c = drop_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "╭╯", lane_color(c), opts.use_color);
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line shifting all lanes after closed root lane `closed_col` left by one.
fn emit_shift_left_line(out: &mut String, old_len: usize, closed_col: usize, opts: RenderOptions) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..closed_col {
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
                line.push(' ');
            }
            let after = old_len.saturating_sub(closed_col.saturating_add(1));
            for i in 0..after {
                let c = closed_col.saturating_add(1).saturating_add(i);
                line.push(' ');
                push_colored(&mut line, "/", lane_color(c), opts.use_color);
            }
        }
        GraphStyle::Unicode => {
            for c in 0..closed_col {
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                line.push(' ');
            }
            let after = old_len.saturating_sub(closed_col.saturating_add(1));
            for i in 0..after {
                let c = closed_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "╭╯", lane_color(c), opts.use_color);
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    fn id(name: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, name)
    }

    fn node(name: &[u8], parents: &[&[u8]], wc: bool, label: &str) -> GraphNode {
        GraphNode {
            id: id(name),
            parents: parents.iter().map(|p| id(p)).collect(),
            kind: if wc {
                NodeKind::WorkingCopy
            } else {
                NodeKind::Regular
            },
            has_conflict: false,
            row: label.to_owned(),
            details: Vec::new(),
        }
    }

    fn node_with_details(
        name: &[u8],
        parents: &[&[u8]],
        wc: bool,
        label: &str,
        details: &[&str],
    ) -> GraphNode {
        GraphNode {
            id: id(name),
            parents: parents.iter().map(|p| id(p)).collect(),
            kind: if wc {
                NodeKind::WorkingCopy
            } else {
                NodeKind::Regular
            },
            has_conflict: false,
            row: label.to_owned(),
            details: details.iter().map(|line| (*line).to_owned()).collect(),
        }
    }

    fn typed_node(
        name: &[u8],
        parents: &[&[u8]],
        kind: NodeKind,
        has_conflict: bool,
        label: &str,
    ) -> GraphNode {
        GraphNode {
            id: id(name),
            parents: parents.iter().map(|p| id(p)).collect(),
            kind,
            has_conflict,
            row: label.to_owned(),
            details: Vec::new(),
        }
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }
    #[test]
    fn linear_chain_is_compact_one_line_per_node() {
        let out = render(&[
            node(b"c2", &[b"c1"], true, "c2"),
            node(b"c1", &[b"c0"], false, "c1"),
            node(b"c0", &[], false, "c0"),
        ]);
        assert_eq!(out, "@ c2\no c1\no c0\n");

        let unicode = render_with_options(
            &[
                node(b"c2", &[b"c1"], true, "c2"),
                node(b"c1", &[b"c0"], false, "c1"),
                node(b"c0", &[], false, "c0"),
            ],
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: false,
            },
        );
        assert_eq!(unicode, "@ c2\n○ c1\n○ c0\n");
    }

    #[test]
    fn diamond_merge_renders_fork_and_join_in_ascii_and_unicode() {
        let nodes = [
            node(b"m", &[b"a", b"b"], true, "merge"),
            node(b"b", &[b"r0"], false, "branch"),
            node(b"a", &[b"r0"], false, "main"),
            node(b"r0", &[], false, "root"),
        ];
        let expected_ascii = "\
@ merge
|\\
| o branch
o | main
|/
o root
";
        assert_eq!(render(&nodes), expected_ascii);

        let expected_unicode = "\
@ merge
├─╮
│ ○ branch
○ │ main
├─╯
○ root
";
        let unicode = render_with_options(
            &nodes,
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: false,
            },
        );
        assert_eq!(unicode, expected_unicode);

        let colored = render_with_options(
            &nodes,
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: true,
            },
        );
        assert!(colored.contains("\x1b["));
        assert_eq!(strip_ansi(&colored), expected_unicode);
    }

    #[test]
    fn parallel_branches_converge_onto_common_ancestor() {
        let nodes = [
            node(b"wc", &[b"m1"], true, "wc"),
            node(b"t1", &[b"r0"], false, "topic"),
            node(b"m1", &[b"r0"], false, "main"),
            node(b"r0", &[], false, "root"),
        ];
        let expected_ascii = "\
@ wc
| o topic
o | main
|/
o root
";
        assert_eq!(render(&nodes), expected_ascii);

        let expected_unicode = "\
@ wc
│ ○ topic
○ │ main
├─╯
○ root
";
        let unicode = render_with_options(
            &nodes,
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: false,
            },
        );
        assert_eq!(unicode, expected_unicode);
    }

    #[test]
    fn disconnected_roots_shift_remaining_lanes_cleanly() {
        let nodes = [
            node(b"a1", &[], true, "a1"),
            node(b"b1", &[b"b0"], false, "b1"),
            node(b"b0", &[], false, "b0"),
        ];
        assert_eq!(render(&nodes), "@ a1\no b1\no b0\n");

        // Two active lanes where the leftmost root closes and shifts the right lane left.
        let shifted = [
            node(b"a1", &[b"a0"], true, "a1"),
            node(b"b1", &[b"b0"], false, "b1"),
            node(b"a0", &[], false, "a0"),
            node(b"b0", &[], false, "b0"),
        ];
        let ascii = render(&shifted);
        assert_eq!(ascii, "@ a1\n| o b1\no | a0\n /\no b0\n");
        let unicode = render_with_options(
            &shifted,
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: false,
            },
        );
        assert_eq!(unicode, "@ a1\n│ ○ b1\n○ │ a0\n╭╯\n○ b0\n");
    }

    #[test]
    fn semantic_node_glyphs_and_colors_cover_all_kinds() {
        let nodes = [
            typed_node(
                b"wc",
                &[b"c1"],
                NodeKind::WorkingCopy,
                true,
                "wc [conflict]",
            ),
            typed_node(b"c1", &[b"a1"], NodeKind::Conflicted, true, "conflicted"),
            typed_node(b"a1", &[b"r0"], NodeKind::Agent, false, "agent"),
            typed_node(b"r0", &[], NodeKind::Regular, false, "regular"),
        ];

        let ascii_plain = render_with_options(&nodes, RenderOptions::ascii_plain());
        assert_eq!(
            ascii_plain,
            "@ wc [conflict]\n! conflicted\na agent\no regular\n"
        );
        assert!(!ascii_plain.contains('\x1b'));

        let unicode_plain = render_with_options(
            &nodes,
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: false,
            },
        );
        assert_eq!(
            unicode_plain,
            "@ wc [conflict]\n× conflicted\n◆ agent\n○ regular\n"
        );
        assert!(!unicode_plain.contains('\x1b'));

        let unicode_color = render_with_options(
            &nodes,
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: true,
            },
        );
        assert!(unicode_color.contains(ANSI_CONFLICTED));
        assert!(unicode_color.contains(ANSI_AGENT));
        assert_eq!(strip_ansi(&unicode_color), unicode_plain);

        let ascii_color = render_with_options(
            &nodes,
            RenderOptions {
                style: GraphStyle::Ascii,
                use_color: true,
            },
        );
        assert!(ascii_color.contains(ANSI_CONFLICTED));
        assert!(ascii_color.contains(ANSI_AGENT));
        assert_eq!(strip_ansi(&ascii_color), ascii_plain);
    }

    #[test]
    fn empty_input_renders_empty_string() {
        assert_eq!(render(&[]), "");
        assert_eq!(
            render_with_options(
                &[],
                RenderOptions {
                    style: GraphStyle::Unicode,
                    use_color: true,
                }
            ),
            ""
        );
    }

    #[test]
    fn details_align_with_active_lanes_in_linear_and_merge_graphs() {
        let out = render(&[
            node_with_details(b"m", &[b"a", b"b"], true, "merge", &["a.txt | 1 +"]),
            node_with_details(b"b", &[b"r0"], false, "branch", &["b.txt | 1 +"]),
            node(b"a", &[b"r0"], false, "main"),
            node_with_details(b"r0", &[], false, "root", &["init.txt | 1 +"]),
        ]);
        let expected = "\
@ merge
|\\
| | a.txt | 1 +
| o branch
| | b.txt | 1 +
o | main
|/
o root
  init.txt | 1 +
";
        assert_eq!(out, expected);
    }

    #[test]
    fn renders_detail_lines_with_continuation_lanes() {
        let mut n2 = node(b"c2", &[b"c1"], true, "c2");
        n2.details = vec!["M a.txt".to_owned(), "A b.txt".to_owned()];
        let mut n1 = node(b"c1", &[], false, "c1");
        n1.details = vec!["A a.txt".to_owned()];
        let out = render(&[n2, n1]);
        let expected = "\
@ c2
| M a.txt
| A b.txt
o c1
  A a.txt
";
        assert_eq!(out, expected);
    }
}
