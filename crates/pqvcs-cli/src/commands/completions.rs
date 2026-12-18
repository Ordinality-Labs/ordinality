//! `ord completions <shell>`: generate shell completion scripts for `ord` and
//! `ordinality` by introspecting the `clap::Command` definition.

use std::fmt::Write as _;

use clap::{Arg, Args, Command, ValueEnum};

use crate::error::CliError;
use crate::output;

/// Command names registered in every generated completion script.
const COMMAND_NAMES: [&str; 2] = ["ord", "ordinality"];

/// Shells supported by `ord completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    /// Bourne Again SHell (`bash`).
    Bash,
    /// Z shell (`zsh`).
    Zsh,
    /// Friendly Interactive SHell (`fish`).
    Fish,
    /// PowerShell (`pwsh` / Windows PowerShell).
    Powershell,
}

/// Arguments of `ord completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for.
    #[arg(value_enum)]
    pub shell: Shell,
}

/// Writes the completion script for `args.shell` to standard output.
pub fn completions(args: &CompletionsArgs, cmd: &Command) -> Result<(), CliError> {
    let script = render(args.shell, cmd);
    output::write_stdout(&script)
}

/// Renders a completion script for `shell` from `cmd` covering both `ord` and
/// `ordinality`.
pub fn render(shell: Shell, cmd: &Command) -> String {
    let mut built = cmd.clone();
    built.build();
    match shell {
        Shell::Bash => render_bash(&built),
        Shell::Zsh => render_zsh(&built),
        Shell::Fish => render_fish(&built),
        Shell::Powershell => render_powershell(&built),
    }
}

fn visible_subcommands(cmd: &Command) -> Vec<&Command> {
    cmd.get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .collect()
}

fn visible_options(cmd: &Command) -> Vec<&Arg> {
    cmd.get_arguments()
        .filter(|arg| !arg.is_hide_set() && !arg.is_positional())
        .collect()
}

fn visible_positionals(cmd: &Command) -> Vec<&Arg> {
    cmd.get_arguments()
        .filter(|arg| !arg.is_hide_set() && arg.is_positional())
        .collect()
}

fn possible_values(arg: &Arg) -> Vec<String> {
    arg.get_possible_values()
        .into_iter()
        .filter(|val| !val.is_hide_set())
        .map(|val| val.get_name().to_owned())
        .collect()
}

fn first_line(text: Option<&clap::builder::StyledStr>) -> String {
    text.map(|s| s.to_string())
        .and_then(|s| s.lines().next().map(str::trim).map(str::to_owned))
        .unwrap_or_default()
}

fn flag_tokens(cmd: &Command) -> Vec<String> {
    let mut tokens = Vec::new();
    for arg in visible_options(cmd) {
        if let Some(short) = arg.get_short() {
            tokens.push(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            tokens.push(format!("--{long}"));
        }
    }
    tokens
}

fn value_taking_flags(cmd: &Command) -> Vec<String> {
    let mut tokens = Vec::new();
    for arg in visible_options(cmd) {
        if !arg.get_action().takes_values() {
            continue;
        }
        if let Some(short) = arg.get_short() {
            tokens.push(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            tokens.push(format!("--{long}"));
        }
    }
    tokens
}

fn collect_commands<'a>(
    cmd: &'a Command,
    path: Vec<&'a str>,
    out: &mut Vec<(Vec<&'a str>, &'a Command)>,
) {
    out.push((path.clone(), cmd));
    for sub in visible_subcommands(cmd) {
        let mut child_path = path.clone();
        child_path.push(sub.get_name());
        collect_commands(sub, child_path, out);
    }
}

fn collect_option_values(cmd: &Command, out: &mut Vec<(String, Vec<String>)>) {
    for arg in visible_options(cmd) {
        let vals = possible_values(arg);
        if vals.is_empty() {
            continue;
        }
        if let Some(short) = arg.get_short() {
            let key = format!("-{short}");
            if !out.iter().any(|(k, _)| k == &key) {
                out.push((key, vals.clone()));
            }
        }
        if let Some(long) = arg.get_long() {
            let key = format!("--{long}");
            if !out.iter().any(|(k, _)| k == &key) {
                out.push((key, vals.clone()));
            }
        }
    }
    for sub in visible_subcommands(cmd) {
        collect_option_values(sub, out);
    }
}

fn collect_all_value_flags(cmd: &Command, out: &mut Vec<String>) {
    for flag in value_taking_flags(cmd) {
        if !out.contains(&flag) {
            out.push(flag);
        }
    }
    for sub in visible_subcommands(cmd) {
        collect_all_value_flags(sub, out);
    }
}

fn render_bash(cmd: &Command) -> String {
    let mut all_cmds = Vec::new();
    collect_commands(cmd, Vec::new(), &mut all_cmds);

    let mut opt_values = Vec::new();
    collect_option_values(cmd, &mut opt_values);

    let mut val_flags = Vec::new();
    collect_all_value_flags(cmd, &mut val_flags);

    let mut out = String::new();
    let _ = writeln!(out, "# Bash completion for ord and ordinality.");
    let _ = writeln!(out, "# Generated by `ord completions bash`.");
    let _ = writeln!(out);
    let _ = writeln!(out, "_ord_completions() {{");
    let _ = writeln!(out, "    local cur prev i word cmd_path");
    let _ = writeln!(out, "    COMPREPLY=()");
    let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
    let _ = writeln!(out, "    prev=\"\"");
    let _ = writeln!(out, "    if [[ $COMP_CWORD -gt 0 ]]; then");
    let _ = writeln!(out, "        prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"");
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out);

    if !opt_values.is_empty() {
        let _ = writeln!(out, "    case \"$prev\" in");
        for (flag, vals) in &opt_values {
            let joined = vals.join(" ");
            let _ = writeln!(out, "        {flag})");
            let _ = writeln!(
                out,
                "            COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )"
            );
            let _ = writeln!(out, "            return 0");
            let _ = writeln!(out, "            ;;");
        }
        let _ = writeln!(out, "    esac");
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "    cmd_path=\"\"");
    let _ = writeln!(out, "    local skip_next=0");
    let _ = writeln!(out, "    for ((i = 1; i < COMP_CWORD; i++)); do");
    let _ = writeln!(out, "        word=\"${{COMP_WORDS[i]}}\"");
    let _ = writeln!(out, "        if [[ $skip_next -eq 1 ]]; then");
    let _ = writeln!(out, "            skip_next=0");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        fi");
    let _ = writeln!(out, "        case \"$word\" in");
    let _ = writeln!(out, "            --) break ;;");
    if !val_flags.is_empty() {
        let _ = writeln!(out, "            {}) skip_next=1 ;;", val_flags.join("|"));
    }
    let _ = writeln!(out, "            -*) ;;");
    let _ = writeln!(out, "            *)");
    let _ = writeln!(out, "                if [[ -z \"$cmd_path\" ]]; then");
    let _ = writeln!(out, "                    cmd_path=\"$word\"");
    let _ = writeln!(out, "                else");
    let _ = writeln!(
        out,
        "                    cmd_path=\"${{cmd_path}}__${{word}}\""
    );
    let _ = writeln!(out, "                fi");
    let _ = writeln!(out, "                ;;");
    let _ = writeln!(out, "        esac");
    let _ = writeln!(out, "    done");
    let _ = writeln!(out);
    let _ = writeln!(out, "    local opts=\"\"");
    let _ = writeln!(out, "    case \"$cmd_path\" in");
    for (path, subcmd) in &all_cmds {
        let key = path.join("__");
        let mut words: Vec<String> = visible_subcommands(subcmd)
            .into_iter()
            .map(|s| s.get_name().to_owned())
            .collect();
        for pos in visible_positionals(subcmd) {
            words.extend(possible_values(pos));
        }
        words.extend(flag_tokens(subcmd));
        let _ = writeln!(out, "        \"{key}\")");
        let _ = writeln!(out, "            opts=\"{}\"", words.join(" "));
        let _ = writeln!(out, "            ;;");
    }
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out);
    let _ = writeln!(out, "    if [[ -n \"$opts\" ]]; then");
    let _ = writeln!(
        out,
        "        COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    for bin in COMMAND_NAMES {
        let _ = writeln!(
            out,
            "complete -F _ord_completions -o bashdefault -o default {bin}"
        );
    }
    out
}

fn zsh_escape_single(text: &str) -> String {
    text.replace('\'', "'\\''")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace(':', "\\:")
}

fn zsh_func_name(path: &[&str]) -> String {
    if path.is_empty() {
        "_ord".to_owned()
    } else {
        format!("_ord_{}", path.join("_").replace('-', "_"))
    }
}

fn render_zsh_function(out: &mut String, path: &[&str], cmd: &Command) {
    let func_name = zsh_func_name(path);
    let subs = visible_subcommands(cmd);
    let _ = writeln!(out, "{func_name}() {{");
    if !subs.is_empty() {
        let _ = writeln!(out, "    local context state state_descr line");
        let _ = writeln!(out, "    typeset -A opt_args");
    }
    let _ = writeln!(out, "    _arguments -C \\");
    for arg in visible_options(cmd) {
        let help = zsh_escape_single(&first_line(arg.get_help()));
        let vals = possible_values(arg);
        let value_spec = if !vals.is_empty() {
            format!(":value:({})", vals.join(" "))
        } else if arg.get_action().takes_values() {
            ":value:".to_owned()
        } else {
            String::new()
        };
        if let Some(short) = arg.get_short() {
            let _ = writeln!(out, "        '-{short}[{help}]{value_spec}' \\");
        }
        if let Some(long) = arg.get_long() {
            let _ = writeln!(out, "        '--{long}[{help}]{value_spec}' \\");
        }
    }
    if !subs.is_empty() {
        let _ = writeln!(out, "        '1:command:->subcmd' \\");
        let _ = writeln!(out, "        '*::arg:->args'");
        let _ = writeln!(out);
        let _ = writeln!(out, "    case \"$state\" in");
        let _ = writeln!(out, "        subcmd)");
        let _ = writeln!(out, "            local -a commands");
        let _ = writeln!(out, "            commands=(");
        for sub in &subs {
            let about = zsh_escape_single(&first_line(sub.get_about()));
            let _ = writeln!(out, "                '{}:{about}'", sub.get_name());
        }
        let _ = writeln!(out, "            )");
        let _ = writeln!(out, "            _describe -t commands 'command' commands");
        let _ = writeln!(out, "            ;;");
        let _ = writeln!(out, "        args)");
        let _ = writeln!(out, "            case \"$line[1]\" in");
        for sub in &subs {
            let mut child_path = path.to_vec();
            child_path.push(sub.get_name());
            let child_fn = zsh_func_name(&child_path);
            let _ = writeln!(out, "                {}) {child_fn} ;;", sub.get_name());
        }
        let _ = writeln!(out, "            esac");
        let _ = writeln!(out, "            ;;");
        let _ = writeln!(out, "    esac");
    } else {
        for pos in visible_positionals(cmd) {
            let vals = possible_values(pos);
            if !vals.is_empty() {
                let help = zsh_escape_single(&first_line(pos.get_help()));
                let _ = writeln!(out, "        '1:{help}:({})' \\", vals.join(" "));
            }
        }
        let _ = writeln!(out, "        '*:file:_files'");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn render_zsh(cmd: &Command) -> String {
    let mut all_cmds = Vec::new();
    collect_commands(cmd, Vec::new(), &mut all_cmds);

    let mut out = String::new();
    let _ = writeln!(out, "#compdef ord ordinality");
    let _ = writeln!(out, "# Zsh completion for ord and ordinality.");
    let _ = writeln!(out, "# Generated by `ord completions zsh`.");
    let _ = writeln!(out);
    for (path, subcmd) in &all_cmds {
        render_zsh_function(&mut out, path, subcmd);
    }
    let _ = writeln!(out, "if [ \"$funcstack[1]\" = \"_ord\" ]; then");
    let _ = writeln!(out, "    _ord \"$@\"");
    let _ = writeln!(out, "else");
    let _ = writeln!(out, "    compdef _ord ord ordinality");
    let _ = writeln!(out, "fi");
    out
}

fn fish_escape_single(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\'', "\\'")
}

fn render_fish_for_bin(out: &mut String, bin: &str, cmd: &Command) {
    let top_subs = visible_subcommands(cmd);
    for sub in &top_subs {
        let desc = fish_escape_single(&first_line(sub.get_about()));
        let _ = writeln!(
            out,
            "complete -c {bin} -n \"__fish_use_subcommand\" -f -a \"{}\" -d '{desc}'",
            sub.get_name()
        );
    }
    for arg in visible_options(cmd) {
        write_fish_option(out, bin, "__fish_use_subcommand", arg);
    }
    for sub in &top_subs {
        let sub_name = sub.get_name();
        let nested = visible_subcommands(sub);
        if nested.is_empty() {
            let cond = format!("__fish_seen_subcommand_from {sub_name}");
            for arg in visible_options(sub) {
                write_fish_option(out, bin, &cond, arg);
            }
            for pos in visible_positionals(sub) {
                let vals = possible_values(pos);
                if !vals.is_empty() {
                    let _ = writeln!(
                        out,
                        "complete -c {bin} -n \"{cond}\" -f -a \"{}\"",
                        vals.join(" ")
                    );
                }
            }
        } else {
            let nested_names: Vec<&str> = nested.iter().map(|c| c.get_name()).collect();
            let parent_cond = format!(
                "__fish_seen_subcommand_from {sub_name}; and not __fish_seen_subcommand_from {}",
                nested_names.join(" ")
            );
            for child in &nested {
                let desc = fish_escape_single(&first_line(child.get_about()));
                let _ = writeln!(
                    out,
                    "complete -c {bin} -n \"{parent_cond}\" -f -a \"{}\" -d '{desc}'",
                    child.get_name()
                );
            }
            for arg in visible_options(sub) {
                write_fish_option(out, bin, &parent_cond, arg);
            }
            for child in &nested {
                let child_cond = format!(
                    "__fish_seen_subcommand_from {sub_name}; and __fish_seen_subcommand_from {}",
                    child.get_name()
                );
                for arg in visible_options(child) {
                    write_fish_option(out, bin, &child_cond, arg);
                }
                for pos in visible_positionals(child) {
                    let vals = possible_values(pos);
                    if !vals.is_empty() {
                        let _ = writeln!(
                            out,
                            "complete -c {bin} -n \"{child_cond}\" -f -a \"{}\"",
                            vals.join(" ")
                        );
                    }
                }
            }
        }
    }
}

fn write_fish_option(out: &mut String, bin: &str, cond: &str, arg: &Arg) {
    let mut line = format!("complete -c {bin} -n \"{cond}\"");
    if let Some(short) = arg.get_short() {
        let _ = write!(line, " -s {short}");
    }
    if let Some(long) = arg.get_long() {
        let _ = write!(line, " -l {long}");
    }
    let vals = possible_values(arg);
    if !vals.is_empty() {
        let _ = write!(line, " -x -a \"{}\"", vals.join(" "));
    } else if arg.get_action().takes_values() {
        line.push_str(" -r");
    }
    let desc = fish_escape_single(&first_line(arg.get_help()));
    if !desc.is_empty() {
        let _ = write!(line, " -d '{desc}'");
    }
    let _ = writeln!(out, "{line}");
}

fn render_fish(cmd: &Command) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Fish completion for ord and ordinality.");
    let _ = writeln!(out, "# Generated by `ord completions fish`.");
    let _ = writeln!(out);
    for bin in COMMAND_NAMES {
        render_fish_for_bin(&mut out, bin, cmd);
        let _ = writeln!(out);
    }
    out
}

fn ps_escape_single(text: &str) -> String {
    text.replace('\'', "''")
}

fn render_powershell(cmd: &Command) -> String {
    let mut all_cmds = Vec::new();
    collect_commands(cmd, Vec::new(), &mut all_cmds);

    let mut opt_values = Vec::new();
    collect_option_values(cmd, &mut opt_values);

    let mut val_flags = Vec::new();
    collect_all_value_flags(cmd, &mut val_flags);

    let mut out = String::new();
    let _ = writeln!(out, "# PowerShell completion for ord and ordinality.");
    let _ = writeln!(out, "# Generated by `ord completions powershell`.");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Register-ArgumentCompleter -Native -CommandName @('ord', 'ordinality') -ScriptBlock {{"
    );
    let _ = writeln!(
        out,
        "    param($wordToComplete, $commandAst, $cursorPosition)"
    );
    let _ = writeln!(out, "    $elements = $commandAst.CommandElements");
    let _ = writeln!(out, "    $tokens = @()");
    let _ = writeln!(out, "    for ($i = 1; $i -lt $elements.Count; $i++) {{");
    let _ = writeln!(out, "        $text = $elements[$i].Extent.Text");
    let _ = writeln!(
        out,
        "        if ($elements[$i].Extent.EndOffset -lt $cursorPosition) {{"
    );
    let _ = writeln!(out, "            $tokens += $text");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    $prev = if ($tokens.Count -gt 0) {{ $tokens[$tokens.Count - 1] }} else {{ '' }}"
    );

    if !opt_values.is_empty() {
        let _ = writeln!(out, "    switch ($prev) {{");
        for (flag, vals) in &opt_values {
            let quoted: Vec<String> = vals
                .iter()
                .map(|v| format!("'{}'", ps_escape_single(v)))
                .collect();
            let _ = writeln!(out, "        '{}' {{", ps_escape_single(flag));
            let _ = writeln!(
                out,
                "            return @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{",
                quoted.join(", ")
            );
            let _ = writeln!(
                out,
                "                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)"
            );
            let _ = writeln!(out, "            }}");
            let _ = writeln!(out, "        }}");
        }
        let _ = writeln!(out, "    }}");
    }

    let val_flag_list: Vec<String> = val_flags
        .iter()
        .map(|f| format!("'{}'", ps_escape_single(f)))
        .collect();
    let _ = writeln!(out, "    $valueFlags = @({})", val_flag_list.join(", "));
    let _ = writeln!(out, "    $pathParts = @()");
    let _ = writeln!(out, "    $skipNext = $false");
    let _ = writeln!(out, "    foreach ($tok in $tokens) {{");
    let _ = writeln!(
        out,
        "        if ($skipNext) {{ $skipNext = $false; continue }}"
    );
    let _ = writeln!(out, "        if ($tok -eq '--') {{ break }}");
    let _ = writeln!(
        out,
        "        if ($valueFlags -contains $tok) {{ $skipNext = $true; continue }}"
    );
    let _ = writeln!(out, "        if ($tok.StartsWith('-')) {{ continue }}");
    let _ = writeln!(out, "        $pathParts += $tok");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    $cmdPath = $pathParts -join '__'");
    let _ = writeln!(out, "    $items = @()");
    let _ = writeln!(out, "    switch ($cmdPath) {{");
    for (path, subcmd) in &all_cmds {
        let key = path.join("__");
        let _ = writeln!(out, "        '{key}' {{");
        let _ = writeln!(out, "            $items = @(");
        for sub in visible_subcommands(subcmd) {
            let desc = ps_escape_single(&first_line(sub.get_about()));
            let _ = writeln!(
                out,
                "                @('{}', '{desc}'),",
                ps_escape_single(sub.get_name())
            );
        }
        for pos in visible_positionals(subcmd) {
            for val in possible_values(pos) {
                let escaped = ps_escape_single(&val);
                let _ = writeln!(out, "                @('{escaped}', '{escaped}'),");
            }
        }
        for arg in visible_options(subcmd) {
            let desc = ps_escape_single(&first_line(arg.get_help()));
            if let Some(short) = arg.get_short() {
                let _ = writeln!(out, "                @('-{short}', '{desc}'),");
            }
            if let Some(long) = arg.get_long() {
                let _ = writeln!(out, "                @('--{long}', '{desc}'),");
            }
        }
        let _ = writeln!(out, "            )");
        let _ = writeln!(out, "        }}");
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    $items | Where-Object {{ $_[0] -like \"$wordToComplete*\" }} | ForEach-Object {{"
    );
    let _ = writeln!(
        out,
        "        [System.Management.Automation.CompletionResult]::new($_[0], $_[0], 'ParameterValue', $_[1])"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{ArgAction, Command};

    fn sample_command() -> Command {
        Command::new("ord")
            .arg(
                Arg::new("color")
                    .long("color")
                    .global(true)
                    .value_parser(["auto", "always", "never"]),
            )
            .arg(
                Arg::new("no_pager")
                    .long("no-pager")
                    .global(true)
                    .action(ArgAction::SetTrue),
            )
            .subcommand(Command::new("status").about("Show status"))
            .subcommand(
                Command::new("git")
                    .about("Git bridge")
                    .subcommand(Command::new("sync").about("Sync with Git")),
            )
            .subcommand(
                Command::new("completions")
                    .about("Generate completions")
                    .arg(Arg::new("shell").value_parser(["bash", "zsh", "fish", "powershell"])),
            )
    }

    #[test]
    fn renders_all_shells_for_ord_and_ordinality() {
        let cmd = sample_command();

        let bash = render(Shell::Bash, &cmd);
        assert!(bash.contains("complete -F _ord_completions -o bashdefault -o default ord"));
        assert!(bash.contains("complete -F _ord_completions -o bashdefault -o default ordinality"));
        assert!(bash.contains("--color"));
        assert!(bash.contains("auto always never"));
        assert!(bash.contains("git__sync"));

        let zsh = render(Shell::Zsh, &cmd);
        assert!(zsh.contains("#compdef ord ordinality"));
        assert!(zsh.contains("compdef _ord ord ordinality"));
        assert!(zsh.contains("--color"));
        assert!(zsh.contains("_ord_git"));

        let fish = render(Shell::Fish, &cmd);
        assert!(fish.contains("complete -c ord "));
        assert!(fish.contains("complete -c ordinality "));
        assert!(fish.contains("-l color"));
        assert!(fish.contains("bash zsh fish powershell"));

        let ps = render(Shell::Powershell, &cmd);
        assert!(ps.contains("-CommandName @('ord', 'ordinality')"));
        assert!(ps.contains("'--color'"));
        assert!(ps.contains("'git__sync'"));
    }
}
