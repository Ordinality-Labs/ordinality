use pqvcs_cli_mutate::commands::stash_ops::{encode_stash_description, parse_stash_description};

#[test]
fn stash_description_round_trips_named_and_unnamed() {
    let unnamed = encode_stash_description(None, Some("quick wip")).unwrap();
    assert_eq!(unnamed, b"quick wip");
    assert_eq!(
        parse_stash_description(&unnamed),
        (None, "quick wip".to_owned())
    );

    let named_with_msg = encode_stash_description(Some("auth-wip"), Some("refactor")).unwrap();
    assert_eq!(
        parse_stash_description(&named_with_msg),
        (Some("auth-wip".to_owned()), "refactor".to_owned())
    );

    let named_no_msg = encode_stash_description(Some("only-name"), None).unwrap();
    assert_eq!(
        parse_stash_description(&named_no_msg),
        (Some("only-name".to_owned()), String::new())
    );
}
