use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Command, FromArgMatches};
use pqvcs_cli_runtime::run_context::{OutputBuffer, RunContext, NON_INTERACTIVE_VAR};
use pqvcs_cli_runtime::term::{Presentation, Verbosity};

use super::crc32::Crc32;
use super::deflate::DeflateWriter;
use super::gzip_writer::GzipWriter;
use super::output::{
    confirm_overwrite, emit_submodule_warning, ensure_stdout_allowed, print_archive_dry_run_json,
    ArchiveDryRunSummary,
};
use super::tar_writer::TarWriter;
use super::zip_writer::{unix_secs_to_dos, ZipWriter};
use super::{normalize_prefix, resolve_format, ArchiveArgs, ArchiveFormat};
use crate::env::EnvGuard;
use crate::error::CliError;
use crate::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};

#[test]
fn crc32_matches_standard_check_value() {
    let mut crc = Crc32::new();
    crc.update(b"123456789");
    assert_eq!(crc.finalize(), 0xCBF4_3926);
}

#[test]
fn format_inference_and_override() {
    assert_eq!(resolve_format(None, None).unwrap(), ArchiveFormat::Tar);
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.tar"))).unwrap(),
        ArchiveFormat::Tar
    );
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.tar.gz"))).unwrap(),
        ArchiveFormat::TarGz
    );
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.tgz"))).unwrap(),
        ArchiveFormat::TarGz
    );
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.ZIP"))).unwrap(),
        ArchiveFormat::Zip
    );
    assert_eq!(
        resolve_format(Some(ArchiveFormat::Zip), Some(Path::new("dist/app.out"))).unwrap(),
        ArchiveFormat::Zip
    );
    assert!(resolve_format(None, Some(Path::new("dist/app.unknown"))).is_err());
}

#[test]
fn prefix_normalization_and_safety() {
    assert_eq!(normalize_prefix(None).unwrap(), b"");
    assert_eq!(normalize_prefix(Some("")).unwrap(), b"");
    assert_eq!(normalize_prefix(Some("rel-1.0")).unwrap(), b"rel-1.0/");
    assert_eq!(normalize_prefix(Some("rel-1.0/")).unwrap(), b"rel-1.0/");
    assert_eq!(normalize_prefix(Some("a/b/c")).unwrap(), b"a/b/c/");
    assert!(normalize_prefix(Some("../escape")).is_err());
    assert!(normalize_prefix(Some("a/../b")).is_err());
    assert!(normalize_prefix(Some("a\0b")).is_err());
    assert!(normalize_prefix(Some("/abs/path")).is_err());
    assert!(normalize_prefix(Some(".ord/evil")).is_err());
    assert!(normalize_prefix(Some(".git/evil")).is_err());
}

#[test]
fn dos_timestamp_clamps_pre_1980_and_formats_utc() {
    // Unix epoch clamps to 1980-01-01 00:00:00.
    assert_eq!(unix_secs_to_dos(0), (0, (1 << 5) | 1));
    // 2025-01-02T03:04:06Z -> 1735787046
    let (time, date) = unix_secs_to_dos(1_735_787_046);
    assert_eq!(time, (3 << 11) | (4 << 5) | (6 >> 1));
    assert_eq!(date, ((2025 - 1980) << 9) | (1 << 5) | 2);
}

#[test]
fn deflate_and_gzip_are_deterministic_and_non_empty() {
    let payload = b"hello world! ".repeat(200);
    let mut gz1 = GzipWriter::new(Vec::new(), 1_700_000_000).unwrap();
    gz1.write_all(&payload).unwrap();
    let bytes1 = gz1.finish().unwrap();

    let mut gz2 = GzipWriter::new(Vec::new(), 1_700_000_000).unwrap();
    gz2.write_all(&payload).unwrap();
    let bytes2 = gz2.finish().unwrap();

    assert_eq!(bytes1, bytes2);
    assert!(bytes1.len() < payload.len());
    assert_eq!(&bytes1[..2], &[0x1F, 0x8B]);

    // Empty deflate stream succeeds.
    let (_out, comp_len) = DeflateWriter::new(Vec::new()).finish().unwrap();
    assert!(comp_len > 0);
}

#[test]
fn empty_tar_and_zip_archives_have_valid_trailers() {
    let tar_bytes = TarWriter::new(Vec::new(), 0).finish().unwrap();
    assert_eq!(tar_bytes.len(), 1024);
    assert!(tar_bytes.iter().all(|&b| b == 0));

    let zip_bytes = ZipWriter::new(Vec::new(), 0).finish().unwrap();
    assert_eq!(zip_bytes.len(), 22);
    assert_eq!(&zip_bytes[..4], &[0x50, 0x4B, 0x05, 0x06]);
}

#[test]
fn cli_args_parse_force_yes_and_dry_run_flags() {
    let cmd = ArchiveArgs::augment_args(Command::new("archive"));

    let short = cmd
        .clone()
        .try_get_matches_from(["archive", "-f", "-n", "-o", "out.tar"])
        .unwrap();
    let parsed_short = ArchiveArgs::from_arg_matches(&short).unwrap();
    assert!(parsed_short.force);
    assert!(!parsed_short.yes);
    assert!(parsed_short.dry_run);
    assert_eq!(parsed_short.output.as_deref(), Some(Path::new("out.tar")));

    let long = cmd
        .try_get_matches_from(["archive", "--force", "--yes", "--dry-run"])
        .unwrap();
    let parsed_long = ArchiveArgs::from_arg_matches(&long).unwrap();
    assert!(parsed_long.force);
    assert!(parsed_long.yes);
    assert!(parsed_long.dry_run);
    assert!(parsed_long.output.is_none());
}

#[test]
fn tty_guard_refuses_stdout_terminal_unless_output_or_dry_run() {
    let ctx = RunContext::without_directory(Presentation::plain());
    let bare = ArchiveArgs::default();

    let err = ensure_stdout_allowed(&bare, &ctx, true).unwrap_err();
    assert!(matches!(err, CliError::InvalidUsage(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("-o <PATH>"), "{msg}");
    assert!(msg.contains("redirect stdout"), "{msg}");

    // Piped stdout is allowed.
    ensure_stdout_allowed(&bare, &ctx, false).unwrap();

    // Explicit -o is allowed on a TTY.
    let with_output = ArchiveArgs {
        output: Some(PathBuf::from("out.tar")),
        ..ArchiveArgs::default()
    };
    ensure_stdout_allowed(&with_output, &ctx, true).unwrap();

    // --dry-run is allowed on a TTY even without -o, including with --json.
    let dry_run = ArchiveArgs {
        dry_run: true,
        ..ArchiveArgs::default()
    };
    ensure_stdout_allowed(&dry_run, &ctx, true).unwrap();
    let json_ctx = RunContext::without_directory(Presentation::json());
    ensure_stdout_allowed(&dry_run, &json_ctx, true).unwrap();

    // --json without -o (and without --dry-run) is still refused.
    let json_err = ensure_stdout_allowed(&bare, &json_ctx, false).unwrap_err();
    assert!(
        matches!(json_err, CliError::InvalidUsage(_)),
        "{json_err:?}"
    );
}

#[test]
fn confirm_overwrite_enforces_interactive_and_non_interactive_guards() {
    struct PanicReader;
    impl io::Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("must not read stdin when non-interactive or forced");
        }
    }
    impl io::BufRead for PanicReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            panic!("must not read stdin when non-interactive or forced");
        }
        fn consume(&mut self, _amt: usize) {}
    }

    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let stdout_buf = OutputBuffer::default();
    let stderr_buf = OutputBuffer::default();
    let ctx = RunContext::without_directory(Presentation::plain())
        .with_output_buffers(stdout_buf.clone(), stderr_buf);

    // 1. --force / --yes bypasses prompting even when non-interactive.
    assert!(confirm_overwrite(
        &ctx.clone().with_non_interactive(true),
        true,
        "out.tar",
        Some((false, &mut PanicReader)),
    )
    .unwrap());

    // 2. Non-TTY fails closed with NeedsYes.
    let err =
        confirm_overwrite(&ctx, false, "out.tar", Some((false, &mut PanicReader))).unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 3. --non-interactive fails closed on a TTY.
    let err = confirm_overwrite(
        &ctx.clone().with_non_interactive(true),
        false,
        "out.tar",
        Some((true, &mut PanicReader)),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 4. --json fails closed on a TTY.
    let json_ctx = RunContext::without_directory(Presentation::json());
    let err =
        confirm_overwrite(&json_ctx, false, "out.tar", Some((true, &mut PanicReader))).unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 5. ORD_NON_INTERACTIVE=1 fails closed on a TTY.
    env.set(NON_INTERACTIVE_VAR, "1");
    let err =
        confirm_overwrite(&ctx, false, "out.tar", Some((true, &mut PanicReader))).unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(NON_INTERACTIVE_VAR);

    // 6. Active agent run fails closed on a TTY.
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err = confirm_overwrite(&agent_ctx, false, "out.tar", Some((true, &mut PanicReader)))
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 7. Interactive TTY accepts 'y' and rejects 'n'.
    let mut yes_in = io::Cursor::new(b"y\n".to_vec());
    assert!(confirm_overwrite(&ctx, false, "out.tar", Some((true, &mut yes_in))).unwrap());
    let mut no_in = io::Cursor::new(b"n\n".to_vec());
    assert!(!confirm_overwrite(&ctx, false, "out.tar", Some((true, &mut no_in))).unwrap());
    let prompt_text = String::from_utf8(stdout_buf.take_bytes()).unwrap();
    assert!(prompt_text.contains("[y/N]"), "{prompt_text}");
    assert!(prompt_text.contains("out.tar"), "{prompt_text}");
}

#[test]
fn dry_run_json_and_human_submodule_warning_formatting() {
    let summary = ArchiveDryRunSummary {
        revision_hex: "0123456789abcdef0123456789abcdef".to_owned(),
        format: ArchiveFormat::TarGz,
        output_display: "release.tar.gz".to_owned(),
        is_stdout: false,
        would_overwrite: true,
        entry_count: 4,
        submodules: vec!["vendor/a".to_owned(), "vendor/b".to_owned()],
    };
    let json_out = OutputBuffer::default();
    let json_ctx = RunContext::without_directory(Presentation::json())
        .with_output_buffers(json_out.clone(), OutputBuffer::default());
    print_archive_dry_run_json(&json_ctx, &summary).unwrap();
    let rendered = String::from_utf8(json_out.take_bytes()).unwrap();
    assert!(rendered.contains("\"dry_run\":true"), "{rendered}");
    assert!(rendered.contains("\"would_overwrite\":true"), "{rendered}");
    assert!(rendered.contains("\"format\":\"tar.gz\""), "{rendered}");
    assert!(rendered.contains("\"entry_count\":4"), "{rendered}");
    assert!(
        rendered.contains("\"submodules\":[\"vendor/a\",\"vendor/b\"]"),
        "{rendered}"
    );

    let out = OutputBuffer::default();
    let err = OutputBuffer::default();
    let ctx = RunContext::without_directory(Presentation::plain())
        .with_output_buffers(out.clone(), err.clone());
    emit_submodule_warning(&ctx, &summary.submodules);
    assert!(out.take_bytes().is_empty());
    let warning = String::from_utf8(err.take_bytes()).unwrap();
    assert!(warning.contains("vendor/a"), "{warning}");
    assert!(warning.contains("vendor/b"), "{warning}");
    assert!(warning.contains("empty directories"), "{warning}");

    // Quiet mode suppresses submodule warning.
    let quiet_err = OutputBuffer::default();
    let quiet_presentation = Presentation {
        verbosity: Verbosity::Quiet,
        ..Presentation::plain()
    };
    let quiet_ctx = RunContext::without_directory(quiet_presentation)
        .with_output_buffers(OutputBuffer::default(), quiet_err.clone());
    emit_submodule_warning(&quiet_ctx, &summary.submodules);
    assert!(quiet_err.take_bytes().is_empty());
}
