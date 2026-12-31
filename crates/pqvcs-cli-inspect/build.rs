//! Build script for `pqvcs-cli-inspect`: embeds the build commit SHA at
//! compile time as `ORD_GIT_SHA`.
//!
//! Resolution order:
//! 1. Explicit `ORD_BUILD_COMMIT`:
//!    - `"git"` opts into live Git metadata lookup regardless of profile.
//!    - Any other non-empty trimmed value is emitted directly without Git
//!      rerun hints.
//! 2. Cargo `PROFILE`:
//!    - Non-`"release"` profiles (`dev`, `test`, etc.) emit the stable `"dev"`
//!      sentinel and skip `.git/` rerun hints so unrelated commits do not
//!      invalidate Cargo and `sccache` artifacts for the CLI crate closure.
//!    - `"release"` profiles (`release`, `release-debug`, `release-dist`) emit
//!      Git rerun hints and embed `git rev-parse --short HEAD`, falling back to
//!      `"unknown"` outside a Git checkout.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEV_COMMIT_SENTINEL: &str = "dev";
const GIT_OPT_IN_VALUE: &str = "git";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=ORD_BUILD_COMMIT");

    let force_git = match env::var("ORD_BUILD_COMMIT") {
        Ok(explicit) => {
            let trimmed = explicit.trim();
            if trimmed == GIT_OPT_IN_VALUE {
                true
            } else if !trimmed.is_empty() {
                println!("cargo::rustc-env=ORD_GIT_SHA={trimmed}");
                return;
            } else {
                false
            }
        }
        Err(_) => false,
    };

    if !force_git && env::var("PROFILE").as_deref() != Ok("release") {
        println!("cargo::rustc-env=ORD_GIT_SHA={DEV_COMMIT_SENTINEL}");
        return;
    }

    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from);
    if let Some(ref dir) = manifest_dir {
        emit_git_rerun_hints(dir);
    }

    let sha = resolve_commit_sha(manifest_dir.as_deref()).unwrap_or_else(|| "unknown".to_owned());
    println!("cargo::rustc-env=ORD_GIT_SHA={sha}");
}

fn resolve_commit_sha(manifest_dir: Option<&Path>) -> Option<String> {
    let dir = manifest_dir?;
    let output = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout).ok()?;
    let trimmed = sha.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn emit_git_rerun_hints(start_dir: &Path) {
    let Some((git_dir, common_dir)) = find_git_dirs(start_dir) else {
        return;
    };
    let head_path = git_dir.join("HEAD");
    if head_path.is_file() {
        println!("cargo::rerun-if-changed={}", head_path.display());
        if let Ok(head_contents) = fs::read_to_string(&head_path)
            && let Some(ref_name) = head_contents.trim().strip_prefix("ref:")
        {
            let ref_rel = ref_name.trim();
            if !ref_rel.is_empty() {
                let ref_path = common_dir.join(ref_rel);
                if ref_path.is_file() {
                    println!("cargo::rerun-if-changed={}", ref_path.display());
                }
            }
        }
    }
    let packed_refs = common_dir.join("packed-refs");
    if packed_refs.is_file() {
        println!("cargo::rerun-if-changed={}", packed_refs.display());
    }
}

fn find_git_dirs(start_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    for ancestor in start_dir.ancestors() {
        let dot_git = ancestor.join(".git");
        if dot_git.is_dir() {
            return Some((dot_git.clone(), dot_git));
        }
        if dot_git.is_file()
            && let Ok(content) = fs::read_to_string(&dot_git)
            && let Some(raw) = content.trim().strip_prefix("gitdir:")
        {
            let raw_path = Path::new(raw.trim());
            let git_dir = if raw_path.is_absolute() {
                raw_path.to_path_buf()
            } else {
                ancestor.join(raw_path)
            };
            let common_dir = fs::read_to_string(git_dir.join("commondir"))
                .ok()
                .map(|c| {
                    let p = Path::new(c.trim());
                    if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        git_dir.join(p)
                    }
                })
                .unwrap_or_else(|| git_dir.clone());
            return Some((git_dir, common_dir));
        }
    }
    None
}
