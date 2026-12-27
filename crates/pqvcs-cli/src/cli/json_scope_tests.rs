use std::ffi::OsString;

use clap::Command as ClapCommand;

use super::build_cli_command;
use super::dispatch::{build_scoped_command, parse_cli_from, scan_stage_one};

#[test]
fn json_flag_help_and_parser_match_supports_json_for_every_leaf_command() {
    fn collect_command_paths(
        cmd: &ClapCommand,
        prefix: &mut Vec<String>,
        out: &mut Vec<Vec<String>>,
    ) {
        let children: Vec<&ClapCommand> = cmd
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help")
            .collect();
        if children.is_empty() {
            if !prefix.is_empty() {
                out.push(prefix.clone());
            }
            return;
        }
        // Hybrid commands (`branch`, `stash`, `agent`) can be invoked directly
        // without a subcommand in addition to having nested subcommands.
        if !prefix.is_empty() && !cmd.is_subcommand_required_set() {
            out.push(prefix.clone());
        }
        for child in children {
            prefix.push(child.get_name().to_owned());
            collect_command_paths(child, prefix, out);
            prefix.pop();
        }
    }

    fn find_subcommand<'a>(root: &'a ClapCommand, path: &[String]) -> &'a ClapCommand {
        let mut current = root;
        for segment in path {
            current = current
                .get_subcommands()
                .find(|sub| sub.get_name() == segment)
                .unwrap_or_else(|| panic!("subcommand path {path:?} missing segment {segment:?}"));
        }
        current
    }

    let mut full = build_cli_command();
    full.build();
    let mut paths = Vec::new();
    collect_command_paths(&full, &mut Vec::new(), &mut paths);

    let excluded_paths: &[&[&str]] = &[
        &["completions"],
        &["file", "show"],
        &["agent"],
        &["git", "lfs", "pull"],
        &["git", "lfs", "fetch"],
        &["git", "lfs", "push"],
        &["git", "lfs", "checkout"],
        &["git", "lfs", "status"],
        &["git", "submodule", "init"],
        &["git", "submodule", "update"],
        &["git", "submodule", "sync"],
        &["git", "submodule", "status"],
        &["git", "submodule", "add"],
    ];

    let mut excluded_seen = 0usize;
    let mut supported_seen = 0usize;

    for path in &paths {
        let path_refs: Vec<&str> = path.iter().map(String::as_str).collect();
        let expected_json = !excluded_paths.contains(&path_refs.as_slice());
        if expected_json {
            supported_seen += 1;
        } else {
            excluded_seen += 1;
        }

        // 1. Check full command tree argument definition and rendered `--help`.
        let full_leaf = find_subcommand(&full, path);
        let has_json_arg = full_leaf
            .get_arguments()
            .any(|arg| arg.get_long() == Some("json"));
        assert_eq!(
            has_json_arg,
            expected_json,
            "full command tree `--json` arg mismatch for `ord {}`",
            path.join(" ")
        );

        let mut help_args = vec![OsString::from("ord")];
        help_args.extend(path.iter().map(OsString::from));
        help_args.push(OsString::from("--help"));
        let help_err = parse_cli_from(&help_args).unwrap_err();
        assert_eq!(help_err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help_text = help_err.render().to_string();
        assert_eq!(
            help_text.contains("--json"),
            expected_json,
            "rendered `--help` mismatch for `ord {}`:\n{help_text}",
            path.join(" ")
        );

        // 2. Check two-stage lazy scoped command tree matches full tree.
        let mut stage_args = vec![OsString::from("ord")];
        stage_args.extend(path.iter().map(OsString::from));
        let stage_one = scan_stage_one(&stage_args)
            .unwrap_or_else(|| panic!("stage-one scan missed `ord {}`", path.join(" ")));
        let mut scoped = build_scoped_command(stage_one);
        scoped.build();
        let scoped_leaf = find_subcommand(&scoped, path);
        let scoped_has_json = scoped_leaf
            .get_arguments()
            .any(|arg| arg.get_long() == Some("json"));
        assert_eq!(
            scoped_has_json,
            expected_json,
            "scoped command tree `--json` arg mismatch for `ord {}`",
            path.join(" ")
        );

        // 3. For excluded commands, verify parse-time rejection (exit code 2)
        // whether `--json` is passed before or after the command.
        if !expected_json {
            let mut trailing = vec![OsString::from("ord")];
            trailing.extend(path.iter().map(OsString::from));
            if path_refs.as_slice() == ["completions"] {
                trailing.push(OsString::from("bash"));
            } else if path_refs.as_slice() == ["file", "show"] {
                trailing.push(OsString::from("README.md"));
            } else if path_refs.as_slice() == ["agent"] {
                trailing.push(OsString::from("--json"));
                trailing.push(OsString::from("--"));
                trailing.push(OsString::from("echo"));
            }
            if path_refs.as_slice() != ["agent"] {
                trailing.push(OsString::from("--json"));
            }
            let trailing_err = parse_cli_from(&trailing).unwrap_err();
            assert_eq!(
                trailing_err.exit_code(),
                2,
                "expected exit code 2 for `{trailing:?}`, got:\n{}",
                trailing_err.render()
            );

            let mut leading = vec![OsString::from("ord"), OsString::from("--json")];
            leading.extend(path.iter().map(OsString::from));
            if path_refs.as_slice() == ["completions"] {
                leading.push(OsString::from("bash"));
            } else if path_refs.as_slice() == ["file", "show"] {
                leading.push(OsString::from("README.md"));
            } else if path_refs.as_slice() == ["agent"] {
                leading.push(OsString::from("--"));
                leading.push(OsString::from("echo"));
            }
            let leading_err = parse_cli_from(&leading).unwrap_err();
            assert_eq!(
                leading_err.exit_code(),
                2,
                "expected exit code 2 for `{leading:?}`, got:\n{}",
                leading_err.render()
            );
        }
    }

    assert_eq!(
        excluded_seen,
        excluded_paths.len(),
        "expected every excluded command path to be visited"
    );
    assert!(
        supported_seen >= 110,
        "expected >= 110 JSON-supporting leaf commands, got {supported_seen}"
    );
}
