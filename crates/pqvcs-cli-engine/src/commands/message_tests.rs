use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli_runtime::RunContext;

use super::message::{compose_message, read_message_source, MessageArgs};

#[test]
fn message_args_validate_rejects_m_with_f_and_stdin_with_patch() {
    let both = MessageArgs {
        message: Some("hi".to_owned()),
        file: Some(PathBuf::from("msg.txt")),
        trailer: Vec::new(),
        signoff: false,
    };
    let err = both.validate(false, "ord save -p").unwrap_err();
    assert!(err.to_string().contains("-m/--message"), "{err}");

    let stdin_with_patch = MessageArgs {
        message: None,
        file: Some(PathBuf::from("-")),
        trailer: Vec::new(),
        signoff: false,
    };
    let err = stdin_with_patch.validate(true, "ord save -p").unwrap_err();
    assert!(err.to_string().contains("stdin"), "{err}");
    assert!(stdin_with_patch.validate(false, "ord save -p").is_ok());
}

#[test]
fn read_message_source_reads_file_stdin_and_rejects_missing_or_oversized() {
    let dir = std::env::temp_dir().join(format!("ord-msg-source-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let msg_file = dir.join("msg.txt");
    fs::write(&msg_file, "Subject line\n\nBody text.\n").unwrap();

    let ctx = RunContext::resolve_from(&dir, &[], None).unwrap();
    let mut empty = Cursor::new(Vec::<u8>::new());

    // Relative file path resolved against external_dir.
    let from_file = MessageArgs {
        file: Some(PathBuf::from("msg.txt")),
        ..MessageArgs::default()
    };
    assert_eq!(
        read_message_source(&from_file, &ctx, &mut empty)
            .unwrap()
            .as_deref(),
        Some("Subject line\n\nBody text.")
    );

    // Stdin via `-F -`.
    let from_stdin = MessageArgs {
        file: Some(PathBuf::from("-")),
        ..MessageArgs::default()
    };
    let mut stdin = Cursor::new(b"From stdin\r\n".to_vec());
    assert_eq!(
        read_message_source(&from_stdin, &ctx, &mut stdin)
            .unwrap()
            .as_deref(),
        Some("From stdin")
    );

    // Missing file returns clear error.
    let missing = MessageArgs {
        file: Some(PathBuf::from("does-not-exist.txt")),
        ..MessageArgs::default()
    };
    let err = read_message_source(&missing, &ctx, &mut empty).unwrap_err();
    assert!(
        err.to_string().contains("failed to read message file"),
        "{err}"
    );

    // Directory returns clear error.
    let dir_arg = MessageArgs {
        file: Some(dir.clone()),
        ..MessageArgs::default()
    };
    let err = read_message_source(&dir_arg, &ctx, &mut empty).unwrap_err();
    assert!(err.to_string().contains("directory"), "{err}");

    // Oversized stdin returns clear error.
    let mut huge = Cursor::new(vec![b'a'; 1024 * 1024 + 8]);
    let err = read_message_source(&from_stdin, &ctx, &mut huge).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum supported size"),
        "{err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compose_message_appends_trailers_with_standard_spacing() {
    let trailers = vec!["Reviewed-by: Alice".to_owned()];
    assert_eq!(
        compose_message("Fix bug", &trailers),
        "Fix bug\n\nReviewed-by: Alice"
    );
}
