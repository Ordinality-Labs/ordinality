//! No-op build script that anchors host `syn/visit-mut` feature unification
//! under Cargo resolver v2 when this dev-only crate is referenced from
//! `[dev-dependencies]`.

use syn as _;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
