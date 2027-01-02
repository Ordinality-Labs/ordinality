use clap::{Args, Command, FromArgMatches};

use super::OpRestoreArgs;

fn parse(argv: &[&str]) -> Result<OpRestoreArgs, clap::Error> {
    let cmd = OpRestoreArgs::augment_args(
        Command::new("restore").arg(
            pqvcs_cli_runtime::cli_args::flag("json")
                .long("json")
                .global(true),
        ),
    );
    let matches = cmd.try_get_matches_from(argv)?;
    OpRestoreArgs::from_arg_matches(&matches)
}

#[test]
fn op_restore_cli_args_accepts_op_or_interactive_and_rejects_conflicts() {
    let explicit = parse(&["restore", "deadbeef"]).unwrap();
    assert_eq!(explicit.op.as_deref(), Some("deadbeef"));
    assert!(!explicit.interactive);

    let interactive = parse(&["restore", "-i"]).unwrap();
    assert_eq!(interactive.op, None);
    assert!(interactive.interactive);

    let interactive_yes = parse(&["restore", "--interactive", "--yes", "--stat", "-p"]).unwrap();
    assert!(interactive_yes.interactive);
    assert!(interactive_yes.yes);
    assert!(interactive_yes.stat);
    assert!(interactive_yes.patch);

    for invalid in [
        &["restore"][..],
        &["restore", "deadbeef", "-i"][..],
        &["restore", "-i", "--dry-run"][..],
        &["restore", "-i", "--json"][..],
        &["restore", "--json", "-i"][..],
    ] {
        assert!(
            parse(invalid).is_err(),
            "expected clap to reject {invalid:?}"
        );
    }
}
