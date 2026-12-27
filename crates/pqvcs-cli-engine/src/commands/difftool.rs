//! External 2-way diff tool launcher for `ord diff --tool <TOOL>` and
//! `$ORD_DIFFTOOL`.
//!
//! Writes left and right file snapshots into a private temporary directory
//! (`0o700` dir, `0o600` files on Unix), launches a built-in preset (`vimdiff`,
//! `meld`, `kdiff3`, `code`, `smerge`, `opendiff`) or a custom command template
//! from `$ORD_DIFFTOOL`, and removes the temporary directory on exit.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use crate::display::escape;
use crate::error::CliError;

use super::ext_tool::{
    safe_extension, safe_stem, substitute_placeholders, temp_file_name, tokenize_template,
    write_private_file, LaunchSpec, TempToolDir, PRESET_NAMES,
};

/// Environment variable holding a custom 2-way diff tool preset or command template.
pub const DIFFTOOL_ENV: &str = "ORD_DIFFTOOL";

/// Temporary file paths passed to an external 2-way diff tool.
#[derive(Debug, Clone)]
pub(crate) struct DiffPaths {
    /// Left / old snapshot file.
    pub(crate) left: PathBuf,
    /// Right / new snapshot file.
    pub(crate) right: PathBuf,
}

/// Resolves `--tool <tool>` and optional `$ORD_DIFFTOOL` into a concrete
/// 2-way command and argument vector for `paths`.
pub(crate) fn build_launch_spec(
    tool: &str,
    env_template: Option<&str>,
    paths: &DiffPaths,
) -> Result<LaunchSpec, CliError> {
    let trimmed = tool.trim();
    if trimmed.is_empty() {
        return Err(CliError::DiffTool(format!(
            "diff tool name cannot be empty; supported presets: {}, or use 'custom'/'env' with ${DIFFTOOL_ENV}",
            PRESET_NAMES.join(", ")
        )));
    }

    if let Some(spec) = build_preset_spec(trimmed, paths) {
        return Ok(spec);
    }

    if matches!(trimmed, "custom" | "env") {
        if let Some(template) = env_template.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(preset) = build_preset_spec(template, paths) {
                return Ok(preset);
            }
            return parse_template_spec(template, paths);
        }
        return Err(CliError::DiffTool(format!(
            "--tool {trimmed} requires ${DIFFTOOL_ENV} to be set (for example: ORD_DIFFTOOL='mytool $LOCAL $REMOTE')"
        )));
    }

    if trimmed.contains(char::is_whitespace) || trimmed.contains('$') || trimmed.contains('{') {
        return parse_template_spec(trimmed, paths);
    }

    Err(CliError::DiffTool(format!(
        "unknown diff tool '{}'; supported presets: {}, or use 'custom'/'env' with ${DIFFTOOL_ENV}",
        escape(trimmed.as_bytes()),
        PRESET_NAMES.join(", ")
    )))
}

fn build_preset_spec(tool: &str, paths: &DiffPaths) -> Option<LaunchSpec> {
    let left = paths.left.as_os_str().to_os_string();
    let right = paths.right.as_os_str().to_os_string();

    let (program, args): (&str, Vec<OsString>) = match tool {
        "vimdiff" => (
            "vimdiff",
            vec![OsString::from("-f"), OsString::from("-d"), left, right],
        ),
        "meld" => ("meld", vec![left, right]),
        "kdiff3" => ("kdiff3", vec![left, right]),
        "code" => (
            "code",
            vec![
                OsString::from("--wait"),
                OsString::from("--diff"),
                left,
                right,
            ],
        ),
        "smerge" => ("smerge", vec![left, right]),
        "opendiff" => ("opendiff", vec![left, right]),
        _ => return None,
    };

    Some(LaunchSpec {
        program: OsString::from(program),
        args,
    })
}

fn parse_template_spec(template: &str, paths: &DiffPaths) -> Result<LaunchSpec, CliError> {
    let tokens = tokenize_template(template, DIFFTOOL_ENV).map_err(|err| match err {
        CliError::Resolve(msg) => CliError::DiffTool(msg),
        other => other,
    })?;
    let (program_tok, arg_toks) = tokens
        .split_first()
        .ok_or_else(|| CliError::DiffTool(format!("${DIFFTOOL_ENV} command template is empty")))?;

    let replacements: &[(&str, &OsStr)] = &[
        ("${LOCAL}", paths.left.as_os_str()),
        ("$LOCAL", paths.left.as_os_str()),
        ("${LEFT}", paths.left.as_os_str()),
        ("$LEFT", paths.left.as_os_str()),
        ("${OLD}", paths.left.as_os_str()),
        ("$OLD", paths.left.as_os_str()),
        ("{local}", paths.left.as_os_str()),
        ("{left}", paths.left.as_os_str()),
        ("{old}", paths.left.as_os_str()),
        ("${REMOTE}", paths.right.as_os_str()),
        ("$REMOTE", paths.right.as_os_str()),
        ("${RIGHT}", paths.right.as_os_str()),
        ("$RIGHT", paths.right.as_os_str()),
        ("${NEW}", paths.right.as_os_str()),
        ("$NEW", paths.right.as_os_str()),
        ("{remote}", paths.right.as_os_str()),
        ("{right}", paths.right.as_os_str()),
        ("{new}", paths.right.as_os_str()),
    ];

    let (program, prog_substituted) = substitute_placeholders(program_tok, replacements);
    let mut any_substituted = prog_substituted;
    let mut args = Vec::with_capacity(arg_toks.len());
    for tok in arg_toks {
        let (arg, used) = substitute_placeholders(tok, replacements);
        any_substituted |= used;
        args.push(arg);
    }

    if !any_substituted {
        args.push(paths.left.as_os_str().to_os_string());
        args.push(paths.right.as_os_str().to_os_string());
    }

    Ok(LaunchSpec { program, args })
}

/// Resolves the effective diff tool selector with precedence:
/// explicit `--tool` > `$ORD_DIFFTOOL` > configured `diff.tool` (with optional
/// `diff.tool_cmd`). Returns `None` when none are set.
pub fn resolve_effective_tool(
    explicit: Option<&str>,
    configured_tool: Option<&str>,
    configured_cmd: Option<&str>,
) -> Option<(String, Option<String>)> {
    let env_template = crate::env::var(DIFFTOOL_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let pref_cmd = configured_cmd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(tool) = explicit {
        let effective_template = env_template.or(pref_cmd);
        return Some((tool.to_owned(), effective_template));
    }
    if let Some(tmpl) = env_template {
        return Some(("env".to_owned(), Some(tmpl)));
    }
    configured_tool
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|tool| (tool.to_owned(), pref_cmd))
}

/// Validates the diff tool specification up front before spawning anything,
/// consulting `$ORD_DIFFTOOL` and falling back to optional configured `diff.tool_cmd`.
pub fn validate_tool(tool: &str, configured_cmd: Option<&str>) -> Result<(), CliError> {
    let env_template = crate::env::var(DIFFTOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_template = env_template.as_deref().or(configured_cmd);
    let dummy = DiffPaths {
        left: PathBuf::from("left"),
        right: PathBuf::from("right"),
    };
    let _ = build_launch_spec(tool, effective_template, &dummy)?;
    Ok(())
}

/// Validates a custom diff tool command template (`diff.tool_cmd`) without
/// requiring `$ORD_DIFFTOOL` to be set.
pub fn validate_tool_cmd(cmd: &str) -> Result<(), CliError> {
    let dummy = DiffPaths {
        left: PathBuf::from("left"),
        right: PathBuf::from("right"),
    };
    let _ = build_launch_spec("custom", Some(cmd), &dummy)?;
    Ok(())
}

/// Writes `left_bytes` and `right_bytes` into a private temporary directory,
/// launches the selected 2-way diff tool, and removes the temporary directory
/// before returning.
pub fn run_diff_tool(
    tool: &str,
    env_template: Option<&str>,
    repo_path: &[u8],
    left_bytes: &[u8],
    right_bytes: &[u8],
) -> Result<(), CliError> {
    let tmp = TempToolDir::create("ord-diff").map_err(|err| match err {
        CliError::Resolve(msg) => CliError::DiffTool(msg),
        other => other,
    })?;
    let ext = safe_extension(repo_path);
    let stem = safe_stem(repo_path);
    let stem = stem.as_deref();
    let paths = DiffPaths {
        left: tmp.path().join(temp_file_name(stem, "left", ext)),
        right: tmp.path().join(temp_file_name(stem, "right", ext)),
    };

    let spec = build_launch_spec(tool, env_template, &paths)?;

    write_private_file(&paths.left, left_bytes)?;
    write_private_file(&paths.right, right_bytes)?;

    let mut cmd = crate::executable::command_for_script(&spec.program, None).map_err(|source| {
        CliError::DiffTool(format!(
            "failed to launch diff tool '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;
    cmd.args(&spec.args)
        .env("LOCAL", &paths.left)
        .env("REMOTE", &paths.right)
        .env("LEFT", &paths.left)
        .env("RIGHT", &paths.right)
        .env("ORD_DIFF_LEFT", &paths.left)
        .env("ORD_DIFF_RIGHT", &paths.right);

    let status = cmd.status().map_err(|source| {
        CliError::DiffTool(format!(
            "failed to launch diff tool '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::DiffTool(format!(
            "diff tool '{}' failed for {} ({detail})",
            escape(tool.as_bytes()),
            escape(repo_path)
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_paths() -> DiffPaths {
        DiffPaths {
            left: PathBuf::from("/tmp/d/left.rs"),
            right: PathBuf::from("/tmp/d/right.rs"),
        }
    }

    #[test]
    fn all_builtin_presets_build_expected_two_way_arguments() {
        let p = sample_paths();
        for name in PRESET_NAMES {
            let spec = build_launch_spec(name, None, &p).unwrap();
            assert_eq!(spec.program, OsString::from(name));
            assert!(spec.args.contains(&p.left.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.right.as_os_str().to_os_string()));
        }
    }

    #[test]
    fn env_template_substitutes_two_way_placeholders() {
        let p = sample_paths();
        let spec = build_launch_spec(
            "custom",
            Some(r#""/my tools/diff" --old=$LOCAL --new=$REMOTE"#),
            &p,
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("/my tools/diff"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("--old=/tmp/d/left.rs"),
                OsString::from("--new=/tmp/d/right.rs"),
            ]
        );
    }

    #[test]
    fn env_template_without_placeholders_appends_left_and_right() {
        let p = sample_paths();
        let spec = build_launch_spec("env", Some("/usr/local/bin/mydiff"), &p).unwrap();
        assert_eq!(spec.program, OsString::from("/usr/local/bin/mydiff"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("/tmp/d/left.rs"),
                OsString::from("/tmp/d/right.rs"),
            ]
        );
    }

    #[test]
    fn env_selector_can_name_a_builtin_preset() {
        let p = sample_paths();
        let spec = build_launch_spec("env", Some("meld"), &p).unwrap();
        assert_eq!(spec.program, OsString::from("meld"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("/tmp/d/left.rs"),
                OsString::from("/tmp/d/right.rs"),
            ]
        );
    }

    #[test]
    fn unknown_tool_returns_actionable_error() {
        let p = sample_paths();
        let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
        assert!(matches!(err, CliError::DiffTool(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("vimdiff"), "{msg}");
        assert!(msg.contains("ORD_DIFFTOOL"), "{msg}");
        let diag = err.diagnostic();
        let hint = diag.hint.as_deref().unwrap_or("");
        assert!(hint.contains("--tool"), "{hint}");
        assert!(hint.contains("ORD_DIFFTOOL"), "{hint}");
        assert!(!hint.contains("ord resolve --list"), "{hint}");
    }

    #[test]
    fn difftool_errors_emit_diff_tool_diagnostic_never_resolve_list() {
        let p = sample_paths();
        for err in [
            build_launch_spec("", None, &p).unwrap_err(),
            build_launch_spec("custom", None, &p).unwrap_err(),
            build_launch_spec("custom", Some("\"unterminated"), &p).unwrap_err(),
            run_diff_tool(
                "custom",
                Some("definitely-missing-ord-difftool-xyz $LOCAL $REMOTE"),
                b"src/lib.rs",
                b"old\n",
                b"new\n",
            )
            .unwrap_err(),
        ] {
            assert!(matches!(err, CliError::DiffTool(_)), "{err:?}");
            let rendered = err.diagnostic().render_terminal();
            assert!(rendered.contains("--tool"), "{rendered}");
            assert!(rendered.contains("ORD_DIFFTOOL"), "{rendered}");
            assert!(!rendered.contains("ord resolve --list"), "{rendered}");
        }

        // Non-zero exit from diff tool also returns CliError::DiffTool with diff-tool hint.
        let tmp = TempToolDir::create("ord-diff-exit").unwrap();
        #[cfg(windows)]
        let script = tmp.path().join("fail-diff.cmd");
        #[cfg(not(windows))]
        let script = tmp.path().join("fail-diff.sh");
        #[cfg(windows)]
        write_private_file(&script, b"@echo off\r\nexit /b 7\r\n").unwrap();
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            write_private_file(&script, b"#!/bin/sh\nexit 7\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let template = format!("\"{}\" $LOCAL $REMOTE", script.display());
        let err =
            run_diff_tool("custom", Some(&template), b"src/lib.rs", b"a\n", b"b\n").unwrap_err();
        assert!(
            matches!(err, CliError::DiffTool(ref msg) if msg.contains("exit status 7")),
            "{err:?}"
        );
        let rendered = err.diagnostic().render_terminal();
        assert!(rendered.contains("ORD_DIFFTOOL"), "{rendered}");
        assert!(!rendered.contains("ord resolve --list"), "{rendered}");
    }

    #[cfg(windows)]
    #[test]
    fn run_diff_tool_dispatches_ps1_via_powershell_and_reports_missing_interpreter() {
        let tmp = TempToolDir::create("ord-diff-ps1").unwrap();
        let script = tmp.path().join("diff-wrapper.ps1");
        let report = tmp.path().join("seen.txt");
        let ps1_body = format!(
            "param($l, $r)\r\nSet-Content -NoNewline -Path '{}' -Value ((Get-Content -Raw $l) + '|' + (Get-Content -Raw $r))\r\nexit 0\r\n",
            report.display()
        );
        write_private_file(&script, ps1_body.as_bytes()).unwrap();
        let template = format!("\"{}\" $LOCAL $REMOTE", script.display());

        // 1. Missing PowerShell interpreter propagates a clear CliError::DiffTool error.
        {
            let empty = TempToolDir::create("ord-diff-no-ps").unwrap();
            let mut env = crate::env::EnvGuard::new();
            env.set("PATH", empty.path());
            let err =
                run_diff_tool("custom", Some(&template), b"a.txt", b"left", b"right").unwrap_err();
            assert!(
                matches!(
                    err,
                    CliError::DiffTool(ref msg)
                        if msg.contains("pwsh") && msg.contains("powershell")
                ),
                "expected missing PowerShell DiffTool error, got {err:?}"
            );
        }

        // 2. With PowerShell on PATH, `.ps1` wrapper runs cleanly and receives both paths.
        run_diff_tool("custom", Some(&template), b"a.txt", b"left", b"right").unwrap();
        assert_eq!(std::fs::read_to_string(&report).unwrap(), "left|right");
    }

    #[test]
    fn resolve_effective_tool_follows_cli_env_pref_precedence() {
        let mut env = crate::env::EnvGuard::new();
        env.remove(DIFFTOOL_ENV);

        assert_eq!(resolve_effective_tool(None, None, None), None);
        assert_eq!(
            resolve_effective_tool(None, Some("meld"), None),
            Some(("meld".to_owned(), None))
        );
        assert_eq!(
            resolve_effective_tool(None, Some("custom"), Some("mydiff $LOCAL $REMOTE")),
            Some((
                "custom".to_owned(),
                Some("mydiff $LOCAL $REMOTE".to_owned())
            ))
        );

        env.set(DIFFTOOL_ENV, "envdiff $LOCAL $REMOTE");
        assert_eq!(
            resolve_effective_tool(None, Some("meld"), Some("mydiff $LOCAL $REMOTE")),
            Some(("env".to_owned(), Some("envdiff $LOCAL $REMOTE".to_owned())))
        );
        assert_eq!(
            resolve_effective_tool(Some("vimdiff"), Some("meld"), None),
            Some((
                "vimdiff".to_owned(),
                Some("envdiff $LOCAL $REMOTE".to_owned())
            ))
        );

        assert!(validate_tool_cmd("mydiff $LOCAL $REMOTE").is_ok());
        assert!(validate_tool_cmd("   ").is_err());
    }
}
