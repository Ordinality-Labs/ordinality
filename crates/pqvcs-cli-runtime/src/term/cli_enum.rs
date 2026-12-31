//! Manual [`clap::ValueEnum`] implementations for [`ColorChoice`] and [`TimeChoice`].

use clap::builder::PossibleValue;
use clap::ValueEnum;

use super::{ColorChoice, TimeChoice};

impl ValueEnum for ColorChoice {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Auto, Self::Always, Self::Never]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(match self {
            Self::Auto => PossibleValue::new("auto").help(
                "Enable ANSI color automatically on interactive terminals unless disabled by environment",
            ),
            Self::Always => PossibleValue::new("always").help(
                "Always emit ANSI color for human-readable output (still forced off for JSON output)",
            ),
            Self::Never => PossibleValue::new("never").help("Never emit ANSI color"),
        })
    }
}

impl ValueEnum for TimeChoice {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Relative, Self::Utc]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(match self {
            Self::Relative => PossibleValue::new("relative").help(
                "Render human-friendly relative ages (e.g. `5m ago`, `3h ago`, `YYYY-MM-DD`)",
            ),
            Self::Utc => PossibleValue::new("utc")
                .help("Render exact UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`)"),
        })
    }
}
