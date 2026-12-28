use pqvcs_cli_core::test_env::EnvGuard;

use crate::console::{parse_columns_env, terminal_columns};

#[test]
fn parse_columns_env_validates_positive_integers() {
    assert_eq!(parse_columns_env("120"), Some(120));
    assert_eq!(parse_columns_env("  80\n"), Some(80));
    assert_eq!(parse_columns_env("0"), None);
    assert_eq!(parse_columns_env("-10"), None);
    assert_eq!(parse_columns_env("wide"), None);
    assert_eq!(parse_columns_env(""), None);
}

#[test]
fn terminal_columns_prefers_valid_columns_env_override() {
    let mut env = EnvGuard::new();
    env.set("COLUMNS", "132");
    assert_eq!(terminal_columns(), Some(132));

    // Invalid or zero `COLUMNS` falls through to OS detection without panicking.
    env.set("COLUMNS", "0");
    let _ = terminal_columns();
    env.set("COLUMNS", "not-a-number");
    let _ = terminal_columns();
}
