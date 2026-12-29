use super::{
    tokenize_command, tokenize_command_with_mode, CommandTokenizeError, CommandTokenizerMode,
};

#[test]
fn windows_mode_preserves_unc_extended_paths_and_trailing_backslashes() {
    // Unquoted UNC path
    assert_eq!(
        tokenize_command_with_mode(
            r"\\server\share\bin\vim.exe -f",
            CommandTokenizerMode::Windows,
        )
        .unwrap(),
        vec![r"\\server\share\bin\vim.exe", "-f"]
    );

    // Double-quoted UNC path with spaces
    assert_eq!(
        tokenize_command_with_mode(
            r#""\\server\share\Program Files\Code.exe" --wait"#,
            CommandTokenizerMode::Windows,
        )
        .unwrap(),
        vec![r"\\server\share\Program Files\Code.exe", "--wait"]
    );

    // Extended-length paths (unquoted and quoted)
    assert_eq!(
        tokenize_command_with_mode(
            r"\\?\C:\tools\meld.exe $LOCAL $REMOTE",
            CommandTokenizerMode::Windows,
        )
        .unwrap(),
        vec![r"\\?\C:\tools\meld.exe", "$LOCAL", "$REMOTE"]
    );
    assert_eq!(
        tokenize_command_with_mode(
            r#""\\?\C:\Program Files\meld.exe" --diff"#,
            CommandTokenizerMode::Windows,
        )
        .unwrap(),
        vec![r"\\?\C:\Program Files\meld.exe", "--diff"]
    );

    // Quoted directory argument with trailing backslash
    assert_eq!(
        tokenize_command_with_mode(r#"vim -c "C:\foo\""#, CommandTokenizerMode::Windows).unwrap(),
        vec!["vim", "-c", r"C:\foo\"]
    );

    // Adjacent unquoted + quoted segment with trailing backslash
    assert_eq!(
        tokenize_command_with_mode(r#"tool --dir="C:\foo\bar\""#, CommandTokenizerMode::Windows)
            .unwrap(),
        vec!["tool", r"--dir=C:\foo\bar\"]
    );

    // Literal double quote embedded by wrapping in single quotes
    assert_eq!(
        tokenize_command_with_mode(r#"vim -c 'say "hi"'"#, CommandTokenizerMode::Windows).unwrap(),
        vec!["vim", "-c", r#"say "hi""#]
    );
}

#[test]
fn posix_mode_preserves_backslash_escapes_and_quotes() {
    // Escaped spaces, quotes, and backslashes outside quotes
    assert_eq!(
        tokenize_command_with_mode(
            r#"/usr/local/My\ Editor/vim --arg \'quoted\' \"dbl\" \\slash"#,
            CommandTokenizerMode::Posix,
        )
        .unwrap(),
        vec![
            "/usr/local/My Editor/vim",
            "--arg",
            "'quoted'",
            "\"dbl\"",
            r"\slash",
        ]
    );

    // Escaped quotes and backslashes inside double quotes
    assert_eq!(
        tokenize_command_with_mode(
            r#"vim -c "echo \"hi\" \\ C:\foo""#,
            CommandTokenizerMode::Posix,
        )
        .unwrap(),
        vec!["vim", "-c", r#"echo "hi" \ C:\foo"#]
    );

    // Single quotes keep backslashes and double quotes literal
    assert_eq!(
        tokenize_command_with_mode(r#"vim -c 'a\b "c" \\'"#, CommandTokenizerMode::Posix).unwrap(),
        vec!["vim", "-c", r#"a\b "c" \\"#]
    );

    // Trailing backslash at end of unquoted input stays literal
    assert_eq!(
        tokenize_command_with_mode(r"foo\", CommandTokenizerMode::Posix).unwrap(),
        vec![r"foo\"]
    );

    // Quoted trailing backslash before closing quote is an escape in POSIX mode
    assert_eq!(
        tokenize_command_with_mode(r#"vim -c "C:\foo\""#, CommandTokenizerMode::Posix),
        Err(CommandTokenizeError::UnterminatedDoubleQuote)
    );
}

#[test]
fn both_modes_report_typed_unterminated_quote_errors_and_handle_empty_tokens() {
    for mode in [CommandTokenizerMode::Windows, CommandTokenizerMode::Posix] {
        assert_eq!(
            tokenize_command_with_mode("", mode).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            tokenize_command_with_mode("   \t\n  ", mode).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(tokenize_command_with_mode("\"\"", mode).unwrap(), vec![""]);
        assert_eq!(tokenize_command_with_mode("''", mode).unwrap(), vec![""]);
        assert_eq!(
            tokenize_command_with_mode("vim 'unterminated", mode),
            Err(CommandTokenizeError::UnterminatedSingleQuote)
        );
        assert_eq!(
            tokenize_command_with_mode("vim \"unterminated", mode),
            Err(CommandTokenizeError::UnterminatedDoubleQuote)
        );
    }
}

#[test]
fn host_default_matches_target_os() {
    #[cfg(windows)]
    assert_eq!(
        CommandTokenizerMode::default(),
        CommandTokenizerMode::Windows
    );
    #[cfg(not(windows))]
    assert_eq!(CommandTokenizerMode::default(), CommandTokenizerMode::Posix);

    assert_eq!(tokenize_command("less -FRX").unwrap(), vec!["less", "-FRX"]);
}
