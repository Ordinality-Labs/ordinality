//! Searchable command palette modal and deterministic zero-dependency fuzzy matcher.

use crate::custom_commands::CustomCommand;
use crate::keymap::{Action, Keymap};

/// Concrete target executed when a command palette entry is activated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteTarget {
    Builtin(Action),
    Custom(String),
}

/// Single searchable entry in the command palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteEntry {
    pub title: String,
    pub id: String,
    pub scope: String,
    pub keybinding: String,
    pub target: PaletteTarget,
}

/// Interactive fuzzy-searchable command palette modal state.
#[derive(Debug, Clone)]
pub struct CommandPaletteModal {
    pub query: String,
    /// UTF-8 character index (`0..=query.chars().count()`) of the query cursor.
    pub cursor: usize,
    pub all_entries: Vec<PaletteEntry>,
    /// Indices into `all_entries` ranked by fuzzy relevance.
    pub filtered: Vec<usize>,
    /// Selected index into `filtered`.
    pub selected: usize,
}

impl CommandPaletteModal {
    /// Creates a new [`CommandPaletteModal`] populated with all built-in actions,
    /// tab switches, and user-defined custom commands.
    pub fn new(keymap: &Keymap, custom_commands: &[CustomCommand]) -> Self {
        let all_entries = build_palette_entries(keymap, custom_commands);
        let filtered: Vec<usize> = (0..all_entries.len()).collect();
        Self {
            query: String::new(),
            cursor: 0,
            all_entries,
            filtered,
            selected: 0,
        }
    }

    pub fn selected_entry(&self) -> Option<&PaletteEntry> {
        let idx = *self.filtered.get(self.selected)?;
        self.all_entries.get(idx)
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.filtered.len() {
            self.selected += 1;
        }
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn page_down(&mut self, amount: usize) {
        if !self.filtered.is_empty() {
            self.selected = self
                .selected
                .saturating_add(amount)
                .min(self.filtered.len() - 1);
        }
    }

    pub fn page_up(&mut self, amount: usize) {
        self.selected = self.selected.saturating_sub(amount);
    }

    pub fn insert_char(&mut self, ch: char) {
        let cursor = self.cursor.min(self.query.chars().count());
        let byte_idx = self
            .query
            .char_indices()
            .nth(cursor)
            .map(|(i, _)| i)
            .unwrap_or(self.query.len());
        self.query.insert(byte_idx, ch);
        self.cursor = cursor + 1;
        self.refilter();
    }

    pub fn backspace(&mut self) {
        let cursor = self.cursor.min(self.query.chars().count());
        if cursor == 0 {
            self.cursor = 0;
            return;
        }
        let start = self
            .query
            .char_indices()
            .nth(cursor - 1)
            .map(|(i, _)| i)
            .unwrap_or(self.query.len());
        let end = self
            .query
            .char_indices()
            .nth(cursor)
            .map(|(i, _)| i)
            .unwrap_or(self.query.len());
        self.query.replace_range(start..end, "");
        self.cursor = cursor - 1;
        self.refilter();
    }

    pub fn clear_query(&mut self) {
        self.query.clear();
        self.cursor = 0;
        self.refilter();
    }

    pub fn move_left(&mut self) {
        self.cursor = self
            .cursor
            .min(self.query.chars().count())
            .saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.query.chars().count();
        self.cursor = (self.cursor.min(len) + 1).min(len);
    }

    pub fn refilter(&mut self) {
        let q = self.query.trim();
        if q.is_empty() {
            self.filtered = (0..self.all_entries.len()).collect();
            self.selected = 0;
            return;
        }

        let mut scored: Vec<(i32, usize)> = self
            .all_entries
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| score_entry(entry, q).map(|score| (score, idx)))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        self.filtered = scored.into_iter().map(|(_, idx)| idx).collect();
        self.selected = 0;
    }
}

/// Builds the full list of command palette entries from built-in [`Action`]s and custom TOML commands.
pub fn build_palette_entries(
    keymap: &Keymap,
    custom_commands: &[CustomCommand],
) -> Vec<PaletteEntry> {
    let mut entries = Vec::with_capacity(Action::ALL.len() + custom_commands.len());
    for &action in Action::ALL {
        if action == Action::CommandPalette {
            continue;
        }
        entries.push(PaletteEntry {
            title: action.label().to_owned(),
            id: action.name().to_owned(),
            scope: action.scope_label().to_owned(),
            keybinding: keymap.label(action),
            target: PaletteTarget::Builtin(action),
        });
    }
    for cmd in custom_commands {
        entries.push(PaletteEntry {
            title: cmd.title.clone(),
            id: format!("custom:{}", cmd.id),
            scope: cmd.scope_label(),
            keybinding: cmd.key_label(),
            target: PaletteTarget::Custom(cmd.id.clone()),
        });
    }
    entries
}

fn score_entry(entry: &PaletteEntry, query: &str) -> Option<i32> {
    let title_score = fuzzy_score(&entry.title, query).map(|s| s + 40);
    let id_score = fuzzy_score(&entry.id, query).map(|s| s + 20);
    let combined = format!("{} {} {}", entry.title, entry.scope, entry.keybinding);
    let combined_score = fuzzy_score(&combined, query);
    [title_score, id_score, combined_score]
        .into_iter()
        .flatten()
        .max()
}

/// Deterministic case-insensitive subsequence fuzzy scorer.
/// Returns `Some(score)` when every non-whitespace character of `query` appears in order
/// in `haystack`, rewarding consecutive runs, prefix matches, and word boundaries.
pub fn fuzzy_score(haystack: &str, query: &str) -> Option<i32> {
    let q_chars: Vec<char> = query
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if q_chars.is_empty() {
        return Some(0);
    }

    let h_chars: Vec<char> = haystack.chars().collect();
    let h_lower: Vec<char> = h_chars.iter().map(|c| c.to_ascii_lowercase()).collect();

    let mut q_idx = 0usize;
    let mut score = 0i32;
    let mut prev_match: Option<usize> = None;

    for (h_idx, &ch) in h_lower.iter().enumerate() {
        if q_idx < q_chars.len() && ch == q_chars[q_idx] {
            score += 10;
            if h_idx == 0 {
                score += 18;
            } else {
                let prev = h_chars[h_idx - 1];
                if matches!(prev, ' ' | ':' | '/' | '-' | '_' | '(' | '[') {
                    score += 12;
                }
            }
            if let Some(prev) = prev_match {
                if h_idx == prev + 1 {
                    score += 15;
                } else {
                    score -= i32::try_from((h_idx - prev - 1).min(10)).unwrap_or(10);
                }
            }
            prev_match = Some(h_idx);
            q_idx += 1;
        }
    }

    if q_idx == q_chars.len() {
        // Prefer tighter matches (shorter haystack for same query).
        let len_penalty = i32::try_from(h_chars.len().min(60)).unwrap_or(60) / 4;
        Some(score - len_penalty)
    } else {
        None
    }
}
