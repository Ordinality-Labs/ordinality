//! Manual `clap` trait implementations for `format`.

use super::{GraphStyleArg, LogFormat};

impl clap::ValueEnum for GraphStyleArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Auto, Self::Unicode, Self::Ascii]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Auto => clap::builder::PossibleValue::new("auto").help("Use Unicode box-drawing connectors on an interactive terminal when `NO_COLOR` is unset, otherwise ASCII"),
            Self::Unicode => clap::builder::PossibleValue::new("unicode").help("Always use Unicode box-drawing connectors and glyphs"),
            Self::Ascii => clap::builder::PossibleValue::new("ascii").help("Always use plain ASCII connectors and glyphs"),
        })
    }
}

impl clap::ValueEnum for LogFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Text, Self::Dot, Self::Mermaid, Self::Html]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Text => clap::builder::PossibleValue::new("text")
                .help("Human-readable terminal listing with optional DAG graph"),
            Self::Dot => {
                clap::builder::PossibleValue::new("dot").help("Graphviz DOT digraph export")
            }
            Self::Mermaid => clap::builder::PossibleValue::new("mermaid")
                .help("Mermaid top-down flowchart export"),
            Self::Html => clap::builder::PossibleValue::new("html")
                .help("Self-contained offline HTML + SVG DAG viewer"),
        })
    }
}
