use std::ffi::OsString;

use super::parse_cli_from;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn inspect_help_documents_pqsig_and_pqbundle_inputs() {
    let args = &["pqvcs-sign", "inspect", "--help"][..];
    let rendered = parse_cli_from(&os_args(args))
        .expect_err("expected help for pqvcs-sign inspect --help")
        .render()
        .to_string();
    let flat = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
    for required in [".pqsig", ".pqbundle", "<FILE>"] {
        assert!(
            flat.contains(required),
            "{args:?} missing {required:?}:\n{rendered}"
        );
    }
    assert!(
        !flat.contains("<FILE.pqsig>"),
        "{args:?} contains stale <FILE.pqsig>:\n{rendered}"
    );
}
