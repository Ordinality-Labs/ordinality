//! Centralized semantic color palette and built-in theme presets for `ord-tui`.
//!
//! All `ratatui::style::Color` literals in `ord-tui` live in this module so UI
//! renderers consume semantic theme tokens exclusively.

use ratatui::style::Color;

/// Built-in terminal color presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemePreset {
    #[default]
    Dark,
    Light,
    HighContrast,
}

impl ThemePreset {
    /// Parses a preset name from config (`dark`, `light`, `high-contrast` / `high_contrast`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dark" | "default" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            "high-contrast" | "high_contrast" | "highcontrast" | "hc" => Ok(Self::HighContrast),
            other => Err(format!(
                "unknown theme preset `{other}` (expected `dark`, `light`, or `high-contrast`)"
            )),
        }
    }

    /// Canonical preset name for display.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::HighContrast => "high-contrast",
        }
    }
}

/// Semantic color palette used across all `ord-tui` panes and modals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub preset: ThemePreset,
    pub border_focused: Color,
    pub border_unfocused: Color,
    pub highlight_bg: Color,
    pub highlight_fg: Color,
    pub accent: Color,
    pub text: Color,
    pub muted: Color,
    pub info: Color,
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub graph: Color,
    pub revision_id: Color,
    pub diff_file_header: Color,
    pub diff_meta: Color,
    pub diff_hunk_header: Color,
    pub diff_hunk_focused_bg: Color,
    pub diff_hunk_focused_fg: Color,
    pub diff_hunk_selected: Color,
    pub diff_added: Color,
    pub diff_deleted: Color,
    pub cursor_bg: Color,
    pub cursor_fg: Color,
    pub tab_active_fg: Color,
    pub tab_active_bg: Color,
    pub tab_inactive_fg: Color,
    pub tab_error_fg: Color,
    pub search_match_bg: Color,
    pub search_match_fg: Color,
    pub search_active_bg: Color,
    pub search_active_fg: Color,
}

impl Default for Theme {
    fn default() -> Self {
        Self::dark()
    }
}

/// Six-color per-lane palette matching `ord log` (`log_graph.rs`).
pub(crate) const GRAPH_LANE_COLORS: [Color; 6] = [
    Color::Cyan,
    Color::Green,
    Color::Yellow,
    Color::Magenta,
    Color::Blue,
    Color::LightCyan,
];

impl Theme {
    /// Returns the lane color for column `lane`, cycling through [`GRAPH_LANE_COLORS`].
    pub(crate) const fn graph_lane_color(&self, lane: usize) -> Color {
        GRAPH_LANE_COLORS[lane % GRAPH_LANE_COLORS.len()]
    }

    /// Constructs a theme from a built-in [`ThemePreset`].
    pub fn from_preset(preset: ThemePreset) -> Self {
        match preset {
            ThemePreset::Dark => Self::dark(),
            ThemePreset::Light => Self::light(),
            ThemePreset::HighContrast => Self::high_contrast(),
        }
    }

    /// Default dark terminal palette.
    pub fn dark() -> Self {
        Self {
            preset: ThemePreset::Dark,
            border_focused: Color::Cyan,
            border_unfocused: Color::DarkGray,
            highlight_bg: Color::DarkGray,
            highlight_fg: Color::Reset,
            accent: Color::Cyan,
            text: Color::Reset,
            muted: Color::DarkGray,
            info: Color::Cyan,
            success: Color::Green,
            warning: Color::Yellow,
            error: Color::Red,
            graph: Color::Magenta,
            revision_id: Color::Blue,
            diff_file_header: Color::Yellow,
            diff_meta: Color::DarkGray,
            diff_hunk_header: Color::Cyan,
            diff_hunk_focused_bg: Color::DarkGray,
            diff_hunk_focused_fg: Color::Yellow,
            diff_hunk_selected: Color::Green,
            diff_added: Color::Green,
            diff_deleted: Color::Red,
            cursor_bg: Color::Cyan,
            cursor_fg: Color::Black,
            tab_active_fg: Color::Black,
            tab_active_bg: Color::Cyan,
            tab_inactive_fg: Color::Reset,
            tab_error_fg: Color::Red,
            search_match_bg: Color::DarkGray,
            search_match_fg: Color::Yellow,
            search_active_bg: Color::Yellow,
            search_active_fg: Color::Black,
        }
    }

    /// High-legibility palette tuned for light terminal backgrounds.
    pub fn light() -> Self {
        Self {
            preset: ThemePreset::Light,
            border_focused: Color::Blue,
            border_unfocused: Color::Gray,
            highlight_bg: Color::Rgb(218, 232, 248),
            highlight_fg: Color::Black,
            accent: Color::Blue,
            text: Color::Black,
            muted: Color::Rgb(100, 106, 115),
            info: Color::Blue,
            success: Color::Rgb(17, 115, 48),
            warning: Color::Rgb(154, 103, 0),
            error: Color::Rgb(191, 31, 31),
            graph: Color::Rgb(130, 50, 170),
            revision_id: Color::Rgb(20, 82, 168),
            diff_file_header: Color::Rgb(138, 86, 0),
            diff_meta: Color::Rgb(100, 106, 115),
            diff_hunk_header: Color::Rgb(9, 105, 168),
            diff_hunk_focused_bg: Color::Rgb(218, 232, 248),
            diff_hunk_focused_fg: Color::Black,
            diff_hunk_selected: Color::Rgb(17, 115, 48),
            diff_added: Color::Rgb(17, 115, 48),
            diff_deleted: Color::Rgb(191, 31, 31),
            cursor_bg: Color::Blue,
            cursor_fg: Color::White,
            tab_active_fg: Color::White,
            tab_active_bg: Color::Blue,
            tab_inactive_fg: Color::Black,
            tab_error_fg: Color::Rgb(191, 31, 31),
            search_match_bg: Color::Rgb(255, 240, 179),
            search_match_fg: Color::Black,
            search_active_bg: Color::Rgb(255, 191, 0),
            search_active_fg: Color::Black,
        }
    }

    /// Maximum-contrast palette for accessibility and bright environments.
    pub fn high_contrast() -> Self {
        Self {
            preset: ThemePreset::HighContrast,
            border_focused: Color::LightYellow,
            border_unfocused: Color::White,
            highlight_bg: Color::White,
            highlight_fg: Color::Black,
            accent: Color::LightCyan,
            text: Color::White,
            muted: Color::Gray,
            info: Color::LightCyan,
            success: Color::LightGreen,
            warning: Color::LightYellow,
            error: Color::LightRed,
            graph: Color::LightMagenta,
            revision_id: Color::LightBlue,
            diff_file_header: Color::LightYellow,
            diff_meta: Color::Gray,
            diff_hunk_header: Color::LightCyan,
            diff_hunk_focused_bg: Color::LightYellow,
            diff_hunk_focused_fg: Color::Black,
            diff_hunk_selected: Color::LightGreen,
            diff_added: Color::LightGreen,
            diff_deleted: Color::LightRed,
            cursor_bg: Color::LightYellow,
            cursor_fg: Color::Black,
            tab_active_fg: Color::Black,
            tab_active_bg: Color::LightYellow,
            tab_inactive_fg: Color::White,
            tab_error_fg: Color::LightRed,
            search_match_bg: Color::Blue,
            search_match_fg: Color::White,
            search_active_bg: Color::LightYellow,
            search_active_fg: Color::Black,
        }
    }

    /// Applies a single semantic color override token from TOML config.
    pub fn apply_override(&mut self, token: &str, value: &str) -> Result<(), String> {
        let color = parse_color(value)?;
        let normalized = token.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "border_focused" => self.border_focused = color,
            "border_unfocused" => self.border_unfocused = color,
            "highlight_bg" => self.highlight_bg = color,
            "highlight_fg" => self.highlight_fg = color,
            "accent" => self.accent = color,
            "text" => self.text = color,
            "muted" => self.muted = color,
            "info" => self.info = color,
            "success" => self.success = color,
            "warning" => self.warning = color,
            "error" => self.error = color,
            "graph" => self.graph = color,
            "revision_id" => self.revision_id = color,
            "diff_file_header" => self.diff_file_header = color,
            "diff_meta" => self.diff_meta = color,
            "diff_hunk_header" => self.diff_hunk_header = color,
            "diff_hunk_focused_bg" => self.diff_hunk_focused_bg = color,
            "diff_hunk_focused_fg" => self.diff_hunk_focused_fg = color,
            "diff_hunk_selected" => self.diff_hunk_selected = color,
            "diff_added" => self.diff_added = color,
            "diff_deleted" => self.diff_deleted = color,
            "cursor_bg" => self.cursor_bg = color,
            "cursor_fg" => self.cursor_fg = color,
            "tab_active_fg" => self.tab_active_fg = color,
            "tab_active_bg" => self.tab_active_bg = color,
            "tab_inactive_fg" => self.tab_inactive_fg = color,
            "tab_error_fg" => self.tab_error_fg = color,
            "search_match_bg" => self.search_match_bg = color,
            "search_match_fg" => self.search_match_fg = color,
            "search_active_bg" => self.search_active_bg = color,
            "search_active_fg" => self.search_active_fg = color,
            other => {
                return Err(format!("unknown theme color token `{other}`"));
            }
        }
        Ok(())
    }
}

/// Parses a color specification string into a [`ratatui::style::Color`].
///
/// Supports:
/// - Named ANSI colors (`black`, `red`, `green`, `yellow`, `blue`, `magenta`,
///   `cyan`, `gray`, `dark_gray`, `light_red`, `light_green`, `light_yellow`,
///   `light_blue`, `light_magenta`, `light_cyan`, `white`, `reset`)
/// - Hex RGB colors (`#RRGGBB`)
/// - 256-color palette indices (`ansi(N)` or bare integer `0..=255`)
pub fn parse_color(raw: &str) -> Result<Color, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix('#') {
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid hex color `{trimmed}` (expected `#RRGGBB`)"
            ));
        }
        let r =
            u8::from_str_radix(&hex[0..2], 16).map_err(|_| format!("invalid hex `{trimmed}`"))?;
        let g =
            u8::from_str_radix(&hex[2..4], 16).map_err(|_| format!("invalid hex `{trimmed}`"))?;
        let b =
            u8::from_str_radix(&hex[4..6], 16).map_err(|_| format!("invalid hex `{trimmed}`"))?;
        return Ok(Color::Rgb(r, g, b));
    }

    let lower = trimmed.to_ascii_lowercase().replace('-', "_");
    if let Some(inner) = lower
        .strip_prefix("ansi(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let idx = inner
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("invalid ANSI color index `{trimmed}` (expected 0..=255)"))?;
        return Ok(Color::Indexed(idx));
    }
    if let Ok(idx) = lower.parse::<u8>() {
        return Ok(Color::Indexed(idx));
    }

    match lower.as_str() {
        "reset" | "default" => Ok(Color::Reset),
        "black" => Ok(Color::Black),
        "red" => Ok(Color::Red),
        "green" => Ok(Color::Green),
        "yellow" => Ok(Color::Yellow),
        "blue" => Ok(Color::Blue),
        "magenta" => Ok(Color::Magenta),
        "cyan" => Ok(Color::Cyan),
        "gray" | "grey" => Ok(Color::Gray),
        "dark_gray" | "dark_grey" | "darkgray" | "darkgrey" => Ok(Color::DarkGray),
        "light_red" | "lightred" => Ok(Color::LightRed),
        "light_green" | "lightgreen" => Ok(Color::LightGreen),
        "light_yellow" | "lightyellow" => Ok(Color::LightYellow),
        "light_blue" | "lightblue" => Ok(Color::LightBlue),
        "light_magenta" | "lightmagenta" => Ok(Color::LightMagenta),
        "light_cyan" | "lightcyan" => Ok(Color::LightCyan),
        "white" => Ok(Color::White),
        _ => Err(format!(
            "invalid color `{trimmed}` (expected ANSI name, `#RRGGBB`, or `0..=255`)"
        )),
    }
}
