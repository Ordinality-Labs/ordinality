//! Parser for standard (`<<<<<<<` / `|||||||` / `=======` / `>>>>>>>`) and
//! Ordinality diff-style (`%%%%%%%` / `+++++++` / `-------` / `>>>>>>>`) 2-way
//! conflict previews.
//!
//! All untrusted preview text is sanitized with [`sanitize_code_line`] during
//! parsing so downstream syntax tokenizers and split-cell renderers only see
//! terminal-safe UTF-8.

use crate::sanitize::sanitize_code_line;

pub(crate) fn is_conflict_block_start(line: &str) -> bool {
    line.starts_with("<<<<<<<") || line.starts_with("%%%%%%%")
}

pub(crate) fn is_conflict_marker_line(line: &str) -> bool {
    is_conflict_block_start(line)
        || line.starts_with("|||||||")
        || line.starts_with("=======")
        || line.starts_with(">>>>>>>")
        || line.starts_with("+++++++")
        || line.starts_with("-------")
}

pub(crate) enum ConflictSegment {
    Context { lineno: usize, body: String },
    Block(ParsedConflictBlock),
}

pub(crate) struct ParsedConflictBlock {
    pub(crate) open_marker: String,
    pub(crate) close_marker: String,
    pub(crate) base_marker: Option<String>,
    pub(crate) base_lines: Vec<String>,
    pub(crate) left_lines: Vec<SideCodeLine>,
    pub(crate) right_lines: Vec<SideCodeLine>,
}

pub(crate) struct SideCodeLine {
    pub(crate) lineno: usize,
    pub(crate) sign: char,
    pub(crate) body: String,
}

enum ParseState {
    Outside,
    StandardLeft {
        open_marker: String,
        left_lines: Vec<SideCodeLine>,
    },
    StandardBase {
        open_marker: String,
        left_lines: Vec<SideCodeLine>,
        base_marker: String,
        base_lines: Vec<String>,
    },
    StandardRight {
        open_marker: String,
        left_lines: Vec<SideCodeLine>,
        base_marker: Option<String>,
        base_lines: Vec<String>,
        right_lines: Vec<SideCodeLine>,
    },
    DiffStyle {
        open_marker: String,
        left_lines: Vec<SideCodeLine>,
        right_lines: Vec<SideCodeLine>,
        section: DiffStyleSection,
        plus_sections: usize,
        minus_sections: usize,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffStyleSection {
    InlineDiff,
    LeftSection,
    RightSection,
}

pub(crate) fn parse_two_way_conflict_preview(preview: &str) -> Result<Vec<ConflictSegment>, ()> {
    let mut segments = Vec::new();
    let mut state = ParseState::Outside;
    let mut left_lineno = 1usize;
    let mut right_lineno = 1usize;

    for raw_line in preview.lines() {
        let sanitized = sanitize_code_line(raw_line).into_owned();
        match &mut state {
            ParseState::Outside => {
                if raw_line.starts_with("<<<<<<<") {
                    state = ParseState::StandardLeft {
                        open_marker: sanitized,
                        left_lines: Vec::new(),
                    };
                } else if raw_line.starts_with("%%%%%%%") {
                    state = ParseState::DiffStyle {
                        open_marker: sanitized,
                        left_lines: Vec::new(),
                        right_lines: Vec::new(),
                        section: DiffStyleSection::InlineDiff,
                        plus_sections: 0,
                        minus_sections: 0,
                    };
                } else if raw_line.starts_with("=======")
                    || raw_line.starts_with(">>>>>>>")
                    || raw_line.starts_with("|||||||")
                {
                    return Err(());
                } else {
                    let lineno = left_lineno.max(right_lineno);
                    segments.push(ConflictSegment::Context {
                        lineno,
                        body: sanitized,
                    });
                    left_lineno = lineno.saturating_add(1);
                    right_lineno = lineno.saturating_add(1);
                }
            }
            ParseState::StandardLeft { left_lines, .. } => {
                if is_conflict_block_start(raw_line)
                    || raw_line.starts_with(">>>>>>>")
                    || raw_line.starts_with("+++++++")
                    || raw_line.starts_with("-------")
                {
                    return Err(());
                } else if raw_line.starts_with("|||||||") {
                    let ParseState::StandardLeft {
                        open_marker,
                        left_lines,
                    } = std::mem::replace(&mut state, ParseState::Outside)
                    else {
                        unreachable!();
                    };
                    state = ParseState::StandardBase {
                        open_marker,
                        left_lines,
                        base_marker: sanitized,
                        base_lines: Vec::new(),
                    };
                } else if raw_line.starts_with("=======") {
                    let ParseState::StandardLeft {
                        open_marker,
                        left_lines,
                    } = std::mem::replace(&mut state, ParseState::Outside)
                    else {
                        unreachable!();
                    };
                    state = ParseState::StandardRight {
                        open_marker,
                        left_lines,
                        base_marker: None,
                        base_lines: Vec::new(),
                        right_lines: Vec::new(),
                    };
                } else {
                    let body = sanitized
                        .strip_prefix('+')
                        .or_else(|| sanitized.strip_prefix('-'))
                        .unwrap_or(&sanitized)
                        .to_owned();
                    left_lines.push(SideCodeLine {
                        lineno: left_lineno,
                        sign: '-',
                        body,
                    });
                    left_lineno = left_lineno.saturating_add(1);
                }
            }
            ParseState::StandardBase { base_lines, .. } => {
                if is_conflict_block_start(raw_line)
                    || raw_line.starts_with("|||||||")
                    || raw_line.starts_with(">>>>>>>")
                    || raw_line.starts_with("+++++++")
                    || raw_line.starts_with("-------")
                {
                    return Err(());
                } else if raw_line.starts_with("=======") {
                    let ParseState::StandardBase {
                        open_marker,
                        left_lines,
                        base_marker,
                        base_lines,
                    } = std::mem::replace(&mut state, ParseState::Outside)
                    else {
                        unreachable!();
                    };
                    state = ParseState::StandardRight {
                        open_marker,
                        left_lines,
                        base_marker: Some(base_marker),
                        base_lines,
                        right_lines: Vec::new(),
                    };
                } else {
                    base_lines.push(sanitized);
                }
            }
            ParseState::StandardRight { right_lines, .. } => {
                if is_conflict_block_start(raw_line)
                    || raw_line.starts_with("|||||||")
                    || raw_line.starts_with("=======")
                    || raw_line.starts_with("+++++++")
                    || raw_line.starts_with("-------")
                {
                    return Err(());
                } else if raw_line.starts_with(">>>>>>>") {
                    let ParseState::StandardRight {
                        open_marker,
                        left_lines,
                        base_marker,
                        base_lines,
                        right_lines,
                    } = std::mem::replace(&mut state, ParseState::Outside)
                    else {
                        unreachable!();
                    };
                    segments.push(ConflictSegment::Block(ParsedConflictBlock {
                        open_marker,
                        close_marker: sanitized,
                        base_marker,
                        base_lines,
                        left_lines,
                        right_lines,
                    }));
                } else {
                    let body = sanitized
                        .strip_prefix('+')
                        .or_else(|| sanitized.strip_prefix('-'))
                        .unwrap_or(&sanitized)
                        .to_owned();
                    right_lines.push(SideCodeLine {
                        lineno: right_lineno,
                        sign: '+',
                        body,
                    });
                    right_lineno = right_lineno.saturating_add(1);
                }
            }
            ParseState::DiffStyle {
                left_lines,
                right_lines,
                section,
                plus_sections,
                minus_sections,
                ..
            } => {
                if is_conflict_block_start(raw_line)
                    || raw_line.starts_with("=======")
                    || raw_line.starts_with("|||||||")
                {
                    return Err(());
                } else if raw_line.starts_with(">>>>>>>") {
                    let ParseState::DiffStyle {
                        open_marker,
                        left_lines,
                        right_lines,
                        ..
                    } = std::mem::replace(&mut state, ParseState::Outside)
                    else {
                        unreachable!();
                    };
                    segments.push(ConflictSegment::Block(ParsedConflictBlock {
                        open_marker,
                        close_marker: sanitized,
                        base_marker: None,
                        base_lines: Vec::new(),
                        left_lines,
                        right_lines,
                    }));
                } else if raw_line.starts_with("-------") {
                    *minus_sections = minus_sections.saturating_add(1);
                    if *minus_sections > 1 {
                        return Err(());
                    }
                    *section = DiffStyleSection::LeftSection;
                } else if raw_line.starts_with("+++++++") {
                    *plus_sections = plus_sections.saturating_add(1);
                    if *plus_sections > 1 {
                        return Err(());
                    }
                    *section = DiffStyleSection::RightSection;
                } else {
                    match *section {
                        DiffStyleSection::InlineDiff => {
                            if let Some(rest) = sanitized.strip_prefix('-') {
                                left_lines.push(SideCodeLine {
                                    lineno: left_lineno,
                                    sign: '-',
                                    body: rest.to_owned(),
                                });
                                left_lineno = left_lineno.saturating_add(1);
                            } else if let Some(rest) = sanitized.strip_prefix('+') {
                                right_lines.push(SideCodeLine {
                                    lineno: right_lineno,
                                    sign: '+',
                                    body: rest.to_owned(),
                                });
                                right_lineno = right_lineno.saturating_add(1);
                            } else {
                                let body =
                                    sanitized.strip_prefix(' ').unwrap_or(&sanitized).to_owned();
                                left_lines.push(SideCodeLine {
                                    lineno: left_lineno,
                                    sign: ' ',
                                    body: body.clone(),
                                });
                                right_lines.push(SideCodeLine {
                                    lineno: right_lineno,
                                    sign: ' ',
                                    body,
                                });
                                left_lineno = left_lineno.saturating_add(1);
                                right_lineno = right_lineno.saturating_add(1);
                            }
                        }
                        DiffStyleSection::LeftSection => {
                            left_lines.push(SideCodeLine {
                                lineno: left_lineno,
                                sign: '-',
                                body: sanitized,
                            });
                            left_lineno = left_lineno.saturating_add(1);
                        }
                        DiffStyleSection::RightSection => {
                            right_lines.push(SideCodeLine {
                                lineno: right_lineno,
                                sign: '+',
                                body: sanitized,
                            });
                            right_lineno = right_lineno.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    if !matches!(state, ParseState::Outside) {
        return Err(());
    }
    Ok(segments)
}
