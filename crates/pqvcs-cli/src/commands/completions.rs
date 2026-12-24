//! `ord completions <shell>`: generates dynamic shell completion scripts by
//! walking `Cli::command()` at runtime without an external completion crate.

use std::fmt::Write as _;

use clap::{Args, Command as ClapCommand, ValueEnum};

use crate::error::CliError;

/// Target shell for `ord completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Shell {
    /// Generate a Bourne Again SHell (bash) completion script.
    Bash,
    /// Generate a Z shell (zsh) completion script.
    Zsh,
    /// Generate a Friendly Interactive SHell (fish) completion script.
    Fish,
    /// Generate a PowerShell completion script.
    Powershell,
}

/// Arguments of `ord completions`.
#[derive(Debug, Args)]
pub(crate) struct CompletionsArgs {
    /// Shell to generate a completion script for.
    #[arg(value_enum)]
    pub(crate) shell: Shell,
}

/// Generates and writes the requested shell completion script to stdout.
pub(crate) fn completions(args: &CompletionsArgs) -> Result<(), CliError> {
    let mut cmd = crate::cli::build_cli_command();
    cmd.build();
    let script = generate_for_command(&cmd, args.shell);
    super::save::write_stdout(&script)
}

/// Generates a completion script for `cmd` and `shell` by walking the `clap`
/// command tree dynamically.
pub(crate) fn generate_for_command(cmd: &ClapCommand, shell: Shell) -> String {
    let spec = CommandSpec::from_clap(cmd);
    match shell {
        Shell::Bash => generate_bash(&spec),
        Shell::Zsh => generate_zsh(&spec),
        Shell::Fish => generate_fish(&spec),
        Shell::Powershell => generate_powershell(&spec),
    }
}

#[derive(Debug, Clone)]
struct OptionSpec {
    short: Option<char>,
    long: Option<String>,
    takes_value: bool,
    possible_values: Vec<String>,
    help: String,
}

#[derive(Debug, Clone)]
struct CommandSpec {
    name: String,
    about: String,
    options: Vec<OptionSpec>,
    positional_values: Vec<String>,
    subcommands: Vec<CommandSpec>,
}

impl CommandSpec {
    fn from_clap(cmd: &ClapCommand) -> Self {
        let name = cmd.get_name().to_owned();
        let about = cmd.get_about().map(ToString::to_string).unwrap_or_default();

        let mut options = Vec::new();
        let mut positional_values = Vec::new();

        for arg in cmd.get_arguments() {
            if arg.is_hide_set() {
                continue;
            }
            let possible_values: Vec<String> = arg
                .get_possible_values()
                .into_iter()
                .filter(|v| !v.is_hide_set())
                .map(|v| v.get_name().to_owned())
                .collect();

            if arg.is_positional() {
                for val in possible_values {
                    if !positional_values.contains(&val) {
                        positional_values.push(val);
                    }
                }
                continue;
            }

            let short = arg.get_short();
            let long = arg.get_long().map(ToOwned::to_owned);
            if short.is_none() && long.is_none() {
                continue;
            }
            let help = arg.get_help().map(ToString::to_string).unwrap_or_default();
            options.push(OptionSpec {
                short,
                long,
                takes_value: arg.get_action().takes_values(),
                possible_values,
                help,
            });
        }

        let mut subcommands = Vec::new();
        for sub in cmd.get_subcommands() {
            if sub.is_hide_set() {
                continue;
            }
            subcommands.push(Self::from_clap(sub));
        }

        Self {
            name,
            about,
            options,
            positional_values,
            subcommands,
        }
    }

    fn all_option_tokens(&self) -> Vec<String> {
        let mut tokens = Vec::new();
        for opt in &self.options {
            if let Some(long) = &opt.long {
                tokens.push(format!("--{long}"));
            }
            if let Some(short) = opt.short {
                tokens.push(format!("-{short}"));
            }
        }
        tokens
    }

    fn value_taking_option_tokens(&self) -> Vec<String> {
        let mut tokens = Vec::new();
        for opt in &self.options {
            if !opt.takes_value {
                continue;
            }
            if let Some(long) = &opt.long {
                tokens.push(format!("--{long}"));
            }
            if let Some(short) = opt.short {
                tokens.push(format!("-{short}"));
            }
        }
        tokens
    }
}

fn sanitize_ident(path: &[&str]) -> String {
    let mut out = String::new();
    for (idx, part) in path.iter().enumerate() {
        if idx > 0 {
            out.push_str("__");
        }
        for ch in part.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
    }
    out
}

fn escape_fish_single_quotes(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('\n', " ")
}

fn escape_zsh_desc(text: &str) -> String {
    let first_line = text.lines().next().unwrap_or("");
    first_line
        .replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace(':', "\\:")
}

fn escape_ps_single_quotes(text: &str) -> String {
    text.lines().next().unwrap_or("").replace('\'', "''")
}

fn generate_bash(root: &CommandSpec) -> String {
    let mut out = String::new();
    let bin = &root.name;
    let _ = writeln!(
        out,
        "# Bash completion for {bin} (generated dynamically by `{bin} completions bash`)"
    );
    let _ = writeln!(out, "_{bin}_completions() {{");
    let _ = writeln!(out, "    local cur prev cmd i word skip_next");
    let _ = writeln!(out, "    COMPREPLY=()");
    let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
    let _ = writeln!(out, "    prev=\"\"");
    let _ = writeln!(out, "    if (( COMP_CWORD > 0 )); then");
    let _ = writeln!(out, "        prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"");
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out, "    cmd=\"{bin}\"");
    let _ = writeln!(out, "    skip_next=0");
    let _ = writeln!(out, "    for (( i=1; i < COMP_CWORD; i++ )); do");
    let _ = writeln!(out, "        word=\"${{COMP_WORDS[i]}}\"");
    let _ = writeln!(out, "        if (( skip_next )); then");
    let _ = writeln!(out, "            skip_next=0");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        fi");
    let _ = writeln!(out, "        if [[ \"$word\" == \"--\" ]]; then");
    let _ = writeln!(out, "            break");
    let _ = writeln!(out, "        fi");
    let value_opts = root.value_taking_option_tokens().join("|");
    if !value_opts.is_empty() {
        let _ = writeln!(out, "        case \"$word\" in");
        let _ = writeln!(out, "            {value_opts}) skip_next=1; continue ;;");
        let _ = writeln!(out, "        esac");
    }
    let _ = writeln!(out, "        if [[ \"$word\" == -* ]]; then");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        fi");
    let _ = writeln!(out, "        local candidate=\"${{cmd}}__${{word//-/_}}\"");
    let _ = writeln!(out, "        case \"$candidate\" in");
    let mut all_keys = Vec::new();
    collect_bash_keys(root, &[bin.as_str()], &mut all_keys);
    for key in &all_keys {
        if key != bin {
            let _ = writeln!(out, "            {key}) cmd=\"$candidate\" ;;");
        }
    }
    let _ = writeln!(out, "        esac");
    let _ = writeln!(out, "    done");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$cmd\" in");
    emit_bash_cases(root, &[bin.as_str()], &mut out);
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "}}");
    let _ = writeln!(
        out,
        "complete -F _{bin}_completions -o bashdefault -o default {bin}"
    );
    out
}

fn collect_bash_keys(cmd: &CommandSpec, path: &[&str], out: &mut Vec<String>) {
    out.push(sanitize_ident(path));
    for sub in &cmd.subcommands {
        let mut next_path = path.to_vec();
        next_path.push(sub.name.as_str());
        collect_bash_keys(sub, &next_path, out);
    }
}

fn emit_bash_cases(cmd: &CommandSpec, path: &[&str], out: &mut String) {
    let key = sanitize_ident(path);
    let _ = writeln!(out, "        {key})");

    let value_opts: Vec<&OptionSpec> = cmd
        .options
        .iter()
        .filter(|o| !o.possible_values.is_empty())
        .collect();
    if !value_opts.is_empty() {
        let _ = writeln!(out, "            case \"$prev\" in");
        for opt in value_opts {
            let mut patterns = Vec::new();
            if let Some(long) = &opt.long {
                patterns.push(format!("--{long}"));
            }
            if let Some(short) = opt.short {
                patterns.push(format!("-{short}"));
            }
            let vals = opt.possible_values.join(" ");
            let _ = writeln!(
                out,
                "                {}) COMPREPLY=( $(compgen -W \"{vals}\" -- \"$cur\") ); return 0 ;;",
                patterns.join("|")
            );
        }
        let _ = writeln!(out, "            esac");
    }

    let mut words = Vec::new();
    for sub in &cmd.subcommands {
        words.push(sub.name.clone());
    }
    words.extend(cmd.positional_values.iter().cloned());
    words.extend(cmd.all_option_tokens());
    let joined = words.join(" ");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");

    for sub in &cmd.subcommands {
        let mut next_path = path.to_vec();
        next_path.push(sub.name.as_str());
        emit_bash_cases(sub, &next_path, out);
    }
}

fn generate_zsh(root: &CommandSpec) -> String {
    let mut out = String::new();
    let bin = &root.name;
    let _ = writeln!(out, "#compdef {bin}");
    let _ = writeln!(
        out,
        "# Zsh completion for {bin} (generated dynamically by `{bin} completions zsh`)"
    );
    let _ = writeln!(out);
    emit_zsh_fn(root, &[bin.as_str()], &mut out);
    let _ = writeln!(out, "if [ \"$funcstack[1]\" = \"_{bin}\" ]; then");
    let _ = writeln!(out, "    _{bin} \"$@\"");
    let _ = writeln!(out, "else");
    let _ = writeln!(out, "    compdef _{bin} {bin}");
    let _ = writeln!(out, "fi");
    out
}

fn emit_zsh_fn(cmd: &CommandSpec, path: &[&str], out: &mut String) {
    let fn_name = format!("_{}", sanitize_ident(path));
    let _ = writeln!(out, "{fn_name}() {{");
    if !cmd.subcommands.is_empty() {
        let _ = writeln!(out, "    local context state state_descr line");
        let _ = writeln!(out, "    typeset -A opt_args");
    }
    let _ = writeln!(out, "    _arguments -C \\");
    for opt in &cmd.options {
        let desc = escape_zsh_desc(&opt.help);
        let value_spec = if !opt.possible_values.is_empty() {
            format!(":value:({})", opt.possible_values.join(" "))
        } else if opt.takes_value {
            ":value:_files".to_owned()
        } else {
            String::new()
        };
        if let Some(long) = &opt.long {
            let _ = writeln!(out, "        '--{long}[{desc}]{value_spec}' \\");
        }
        if let Some(short) = opt.short {
            let _ = writeln!(out, "        '-{short}[{desc}]{value_spec}' \\");
        }
    }
    if !cmd.subcommands.is_empty() {
        let _ = writeln!(out, "        '1:command:->cmd' \\");
        let _ = writeln!(out, "        '*::arg:->args'");
        let _ = writeln!(out, "    case \"$state\" in");
        let _ = writeln!(out, "        cmd)");
        let _ = writeln!(out, "            local -a commands");
        let _ = writeln!(out, "            commands=(");
        for sub in &cmd.subcommands {
            let about = escape_zsh_desc(&sub.about);
            let _ = writeln!(out, "                '{}:{about}'", sub.name);
        }
        let _ = writeln!(out, "            )");
        let _ = writeln!(out, "            _describe -t commands 'command' commands");
        let _ = writeln!(out, "            ;;");
        let _ = writeln!(out, "        args)");
        let _ = writeln!(out, "            case \"$line[1]\" in");
        for sub in &cmd.subcommands {
            let mut next_path = path.to_vec();
            next_path.push(sub.name.as_str());
            let child_fn = format!("_{}", sanitize_ident(&next_path));
            let _ = writeln!(out, "                {}) {child_fn} ;;", sub.name);
        }
        let _ = writeln!(out, "            esac");
        let _ = writeln!(out, "            ;;");
        let _ = writeln!(out, "    esac");
    } else if !cmd.positional_values.is_empty() {
        let vals = cmd.positional_values.join(" ");
        let _ = writeln!(out, "        '1:value:({vals})'");
    } else {
        let _ = writeln!(out, "        '*:file:_files'");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    for sub in &cmd.subcommands {
        let mut next_path = path.to_vec();
        next_path.push(sub.name.as_str());
        emit_zsh_fn(sub, &next_path, out);
    }
}

fn generate_fish(root: &CommandSpec) -> String {
    let mut out = String::new();
    let bin = &root.name;
    let _ = writeln!(
        out,
        "# Fish completion for {bin} (generated dynamically by `{bin} completions fish`)"
    );
    let _ = writeln!(out, "function __fish_{bin}_using_subcommand");
    let _ = writeln!(out, "    set -l cmd (commandline -opc)");
    let _ = writeln!(out, "    set -e cmd[1]");
    let _ = writeln!(out, "    set -l found");
    let _ = writeln!(out, "    set -l skip 0");
    let _ = writeln!(out, "    for tok in $cmd");
    let _ = writeln!(out, "        if test $skip -eq 1");
    let _ = writeln!(out, "            set skip 0");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        end");
    let _ = writeln!(out, "        switch $tok");
    let value_opts = root.value_taking_option_tokens();
    if !value_opts.is_empty() {
        let _ = writeln!(out, "            case {}", value_opts.join(" "));
        let _ = writeln!(out, "                set skip 1");
        let _ = writeln!(out, "                continue");
    }
    let _ = writeln!(out, "            case '--'");
    let _ = writeln!(out, "                break");
    let _ = writeln!(out, "            case '-*'");
    let _ = writeln!(out, "                continue");
    let _ = writeln!(out, "            case '*'");
    let _ = writeln!(out, "                set -a found $tok");
    let _ = writeln!(out, "        end");
    let _ = writeln!(out, "    end");
    let _ = writeln!(out, "    if test (count $found) -ne (count $argv)");
    let _ = writeln!(out, "        return 1");
    let _ = writeln!(out, "    end");
    let _ = writeln!(out, "    for i in (seq (count $argv))");
    let _ = writeln!(out, "        if test \"$found[$i]\" != \"$argv[$i]\"");
    let _ = writeln!(out, "            return 1");
    let _ = writeln!(out, "        end");
    let _ = writeln!(out, "    end");
    let _ = writeln!(out, "    return 0");
    let _ = writeln!(out, "end");
    let _ = writeln!(out);

    emit_fish_rules(bin, root, &[], &mut out);
    out
}

fn emit_fish_rules(bin: &str, cmd: &CommandSpec, sub_path: &[&str], out: &mut String) {
    let cond = if sub_path.is_empty() {
        format!("__fish_{bin}_using_subcommand")
    } else {
        format!("__fish_{bin}_using_subcommand {}", sub_path.join(" "))
    };

    for opt in &cmd.options {
        let mut line = format!("complete -c {bin} -n '{cond}'");
        if let Some(short) = opt.short {
            let _ = write!(line, " -s {short}");
        }
        if let Some(long) = &opt.long {
            let _ = write!(line, " -l {long}");
        }
        if !opt.possible_values.is_empty() {
            let vals = opt.possible_values.join(" ");
            let _ = write!(line, " -r -f -a '{vals}'");
        } else if opt.takes_value {
            let _ = write!(line, " -r");
        }
        if !opt.help.is_empty() {
            let desc = escape_fish_single_quotes(&opt.help);
            let _ = write!(line, " -d '{desc}'");
        }
        let _ = writeln!(out, "{line}");
    }

    for sub in &cmd.subcommands {
        let desc = escape_fish_single_quotes(&sub.about);
        let _ = writeln!(
            out,
            "complete -c {bin} -n '{cond}' -f -a '{}' -d '{desc}'",
            sub.name
        );
    }

    if !cmd.positional_values.is_empty() {
        let vals = cmd.positional_values.join(" ");
        let _ = writeln!(out, "complete -c {bin} -n '{cond}' -f -a '{vals}'");
    }

    for sub in &cmd.subcommands {
        let mut next = sub_path.to_vec();
        next.push(sub.name.as_str());
        emit_fish_rules(bin, sub, &next, out);
    }
}

fn generate_powershell(root: &CommandSpec) -> String {
    let mut out = String::new();
    let bin = &root.name;
    let _ = writeln!(
        out,
        "# PowerShell completion for {bin} (generated dynamically by `{bin} completions powershell`)"
    );
    let _ = writeln!(out, "using namespace System.Management.Automation");
    let _ = writeln!(out, "using namespace System.Management.Automation.Language");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Register-ArgumentCompleter -Native -CommandName '{bin}' -ScriptBlock {{"
    );
    let _ = writeln!(
        out,
        "    param($wordToComplete, $commandAst, $cursorPosition)"
    );
    let _ = writeln!(
        out,
        "    $elements = @($commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }})"
    );
    let _ = writeln!(out, "    $cmd = '{bin}'");
    let _ = writeln!(out, "    $prev = ''");
    let _ = writeln!(out, "    $skipNext = $false");
    let value_opts: Vec<String> = root
        .value_taking_option_tokens()
        .into_iter()
        .map(|t| format!("'{}'", escape_ps_single_quotes(&t)))
        .collect();
    let _ = writeln!(out, "    $valueFlags = @({})", value_opts.join(", "));
    let _ = writeln!(out, "    $knownPaths = @(");
    let mut all_keys = Vec::new();
    collect_bash_keys(root, &[bin.as_str()], &mut all_keys);
    for key in &all_keys {
        if key != bin {
            let _ = writeln!(out, "        '{key}'");
        }
    }
    let _ = writeln!(out, "    )");
    let _ = writeln!(out, "    for ($i = 1; $i -lt $elements.Count; $i++) {{");
    let _ = writeln!(out, "        $tok = $elements[$i]");
    let _ = writeln!(out, "        if ($i -eq ($elements.Count - 1) -and $tok -eq $wordToComplete -and $wordToComplete -ne '') {{");
    let _ = writeln!(out, "            break");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        $prev = $tok");
    let _ = writeln!(out, "        if ($skipNext) {{");
    let _ = writeln!(out, "            $skipNext = $false");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        if ($tok -eq '--') {{ break }}");
    let _ = writeln!(
        out,
        "        if ($valueFlags -contains $tok) {{ $skipNext = $true; continue }}"
    );
    let _ = writeln!(out, "        if ($tok.StartsWith('-')) {{ continue }}");
    let _ = writeln!(
        out,
        "        $candidate = $cmd + '__' + ($tok -replace '-', '_')"
    );
    let _ = writeln!(
        out,
        "        if ($knownPaths -contains $candidate) {{ $cmd = $candidate }}"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    $completions = switch ($cmd) {{");
    emit_ps_cases(root, &[bin.as_str()], &mut out);
    let _ = writeln!(out, "        default {{ @() }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    $completions | Where-Object {{ $_.CompletionText -like \"$wordToComplete*\" }}"
    );
    let _ = writeln!(out, "}}");
    out
}

fn emit_ps_cases(cmd: &CommandSpec, path: &[&str], out: &mut String) {
    let key = sanitize_ident(path);
    let _ = writeln!(out, "        '{key}' {{");

    let value_opts: Vec<&OptionSpec> = cmd
        .options
        .iter()
        .filter(|o| !o.possible_values.is_empty())
        .collect();
    if !value_opts.is_empty() {
        let _ = writeln!(out, "            switch ($prev) {{");
        for opt in value_opts {
            let mut pats = Vec::new();
            if let Some(long) = &opt.long {
                pats.push(format!("'--{long}'"));
            }
            if let Some(short) = opt.short {
                pats.push(format!("'-{short}'"));
            }
            for pat in pats {
                let _ = writeln!(out, "                {pat} {{");
                for val in &opt.possible_values {
                    let _ = writeln!(
                        out,
                        "                    [CompletionResult]::new('{val}', '{val}', [CompletionResultType]::ParameterValue, '{val}')"
                    );
                }
                let _ = writeln!(out, "                    break");
                let _ = writeln!(out, "                }}");
            }
        }
        let _ = writeln!(out, "                default {{");
        emit_ps_entries(cmd, "                    ", out);
        let _ = writeln!(out, "                }}");
        let _ = writeln!(out, "            }}");
    } else {
        emit_ps_entries(cmd, "            ", out);
    }
    let _ = writeln!(out, "            break");
    let _ = writeln!(out, "        }}");

    for sub in &cmd.subcommands {
        let mut next = path.to_vec();
        next.push(sub.name.as_str());
        emit_ps_cases(sub, &next, out);
    }
}

fn emit_ps_entries(cmd: &CommandSpec, indent: &str, out: &mut String) {
    for sub in &cmd.subcommands {
        let desc = escape_ps_single_quotes(&sub.about);
        let tip = if desc.is_empty() {
            sub.name.as_str()
        } else {
            desc.as_str()
        };
        let _ = writeln!(
            out,
            "{indent}[CompletionResult]::new('{}', '{}', [CompletionResultType]::Command, '{tip}')",
            sub.name, sub.name
        );
    }
    for val in &cmd.positional_values {
        let _ = writeln!(
            out,
            "{indent}[CompletionResult]::new('{val}', '{val}', [CompletionResultType]::ParameterValue, '{val}')"
        );
    }
    for opt in &cmd.options {
        let desc = escape_ps_single_quotes(&opt.help);
        if let Some(long) = &opt.long {
            let flag = format!("--{long}");
            let tip = if desc.is_empty() {
                flag.as_str()
            } else {
                desc.as_str()
            };
            let _ = writeln!(
                out,
                "{indent}[CompletionResult]::new('{flag}', '{flag}', [CompletionResultType]::ParameterName, '{tip}')"
            );
        }
        if let Some(short) = opt.short {
            let flag = format!("-{short}");
            let tip = if desc.is_empty() {
                flag.as_str()
            } else {
                desc.as_str()
            };
            let _ = writeln!(
                out,
                "{indent}[CompletionResult]::new('{flag}', '{flag}', [CompletionResultType]::ParameterName, '{tip}')"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_shells_include_every_top_level_and_nested_subcommand_and_global_flags() {
        let mut cmd = crate::cli::build_cli_command();
        cmd.build();

        let top_commands: Vec<String> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name().to_owned())
            .collect();
        assert!(top_commands.len() >= 30);

        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::Powershell] {
            let script = generate_for_command(&cmd, shell);
            assert!(!script.trim().is_empty(), "{shell:?} script was empty");
            for top in &top_commands {
                assert!(
                    script.contains(top),
                    "{shell:?} script missing top-level subcommand `{top}`"
                );
            }
            for nested in [
                "colocate",
                "mapping",
                "annotate",
                "inventory",
                "policy-import",
            ] {
                assert!(
                    script.contains(nested),
                    "{shell:?} script missing nested subcommand `{nested}`"
                );
            }
            let expected_globals: &[&str] = match shell {
                Shell::Fish => &["-l color", "-l no-pager", "-l time", "-l repository"],
                _ => &["--color", "--no-pager", "--time", "--repository"],
            };
            for global in expected_globals {
                assert!(
                    script.contains(global),
                    "{shell:?} script missing global flag `{global}`"
                );
            }
            for shell_val in ["bash", "zsh", "fish", "powershell"] {
                assert!(
                    script.contains(shell_val),
                    "{shell:?} script missing completions enum value `{shell_val}`"
                );
            }
        }
    }

    #[test]
    fn single_quote_escaping_helpers_handle_special_chars() {
        assert_eq!(escape_fish_single_quotes("a'b\\c\nd"), "a\\'b\\\\c d");
        assert_eq!(escape_zsh_desc("a:b [c]\nsecond"), "a\\:b \\[c\\]");
        assert_eq!(escape_ps_single_quotes("don't\nmore"), "don''t");
    }
}
