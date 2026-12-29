//! Integration tests verifying semantic styling, unit formatting,
//! `strip_ansi(colored) == plain`, paging/quiet behavior, and unchanged JSON
//! schemas across `ord gc`, `ord doctor`, `ord hosted`, `ord absorb`, and
//! `ord cherry-pick`.

use std::fs;

use pqvcs_cli_test_support::{text, OrdHarness};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut bytes = s.bytes().peekable();
    while let Some(b) = bytes.next() {
        if b == 0x1b && bytes.peek() == Some(&b'[') {
            bytes.next();
            for c in bytes.by_ref() {
                if (0x40..=0x7e).contains(&c) {
                    break;
                }
            }
        } else {
            out.push(b as char);
        }
    }
    out
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr),
    );
}

fn hosted_preview_args(extra: &[&str]) -> Vec<String> {
    let mut out = vec![
        "hosted".to_owned(),
        "preview".to_owned(),
        "--team".to_owned(),
        hex::encode([1u8; 16]),
        "--authority-journal".to_owned(),
        hex::encode([2u8; 16]),
        "--target-log".to_owned(),
        hex::encode([3u8; 16]),
        "--target".to_owned(),
        "refs/heads/main".to_owned(),
        "--trusted-policy-publisher".to_owned(),
        hex::encode([4u8; 48]),
        "--witness-roster-digest".to_owned(),
        hex::encode([5u8; 48]),
        "--grant".to_owned(),
        "enrolled-reader".to_owned(),
        "--transfer".to_owned(),
        "policy-distribution".to_owned(),
        "--evidence".to_owned(),
        "policy-releases".to_owned(),
        "--retention-ms".to_owned(),
        "90000".to_owned(),
        "--cancellation-export-ms".to_owned(),
        "5000".to_owned(),
    ];
    out.extend(extra.iter().map(|s| (*s).to_owned()));
    out
}

#[test]
fn gc_human_output_formats_units_and_preserves_strip_ansi_parity() {
    let ord = OrdHarness::shared("gc-styling");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("payload.txt"), "hello world\n".repeat(200)).unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let dry_plain = ord.run_in_process(["--color", "never", "gc", "--dry-run"]);
    let dry_colored = ord.run_in_process(["--color", "always", "gc", "--dry-run"]);
    assert_ok(&dry_plain, "gc --dry-run plain");
    assert_ok(&dry_colored, "gc --dry-run colored");

    let plain_text = text(&dry_plain.stdout);
    let colored_text = text(&dry_colored.stdout);
    assert!(!plain_text.contains('\x1b'), "{plain_text}");
    assert!(colored_text.contains('\x1b'), "{colored_text}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    assert!(plain_text.contains("dry-run:"), "{plain_text}");
    assert!(plain_text.contains("  pack:"), "{plain_text}");
    assert!(plain_text.contains("  reclaimable:"), "{plain_text}");
    assert!(
        plain_text.contains(" KiB") || plain_text.contains(" B"),
        "expected formatted byte units in gc dry-run output:\n{plain_text}"
    );

    let real_colored = ord.run_in_process(["--color", "always", "gc"]);
    assert_ok(&real_colored, "gc colored");
    let real_text = text(&real_colored.stdout);
    assert!(real_text.contains('\x1b'), "{real_text}");
    let stripped = strip_ansi(&real_text);
    assert!(
        stripped.contains("gc: compacted repository\n"),
        "{stripped}"
    );
    assert!(stripped.contains("  packed:"), "{stripped}");
    assert!(stripped.contains("  reclaimed:"), "{stripped}");

    let json_out = ord.run_in_process(["--color", "always", "gc", "--dry-run", "--json"]);
    assert_ok(&json_out, "gc --dry-run --json");
    let json_text = text(&json_out.stdout);
    assert!(!json_text.contains('\x1b'), "{json_text}");
    assert!(json_text.contains("\"command\":\"gc\""), "{json_text}");
    assert!(json_text.contains("\"dry_run\":true"), "{json_text}");
}

#[test]
fn doctor_human_output_styles_orphans_respects_quiet_and_no_pager_and_preserves_json() {
    let ord = OrdHarness::shared("doctor-styling");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");
    // Create an unsaved working-copy edit so doctor reports an orphan item with [blocks gc].
    fs::write(ord.work().join("tracked.txt"), b"v2 unsaved\n").unwrap();

    let plain = ord.run_in_process(["--color", "never", "--no-pager", "doctor"]);
    let colored = ord.run_in_process(["--color", "always", "--no-pager", "doctor"]);
    assert_ok(&plain, "doctor plain");
    assert_ok(&colored, "doctor colored");

    let plain_text = text(&plain.stdout);
    let colored_text = text(&colored.stdout);
    assert!(!plain_text.contains('\x1b'), "{plain_text}");
    assert!(colored_text.contains('\x1b'), "{colored_text}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    assert!(plain_text.contains("[unsaved files]"), "{plain_text}");
    assert!(plain_text.contains("[blocks gc]"), "{plain_text}");
    assert!(plain_text.contains("next: run 'ord save"), "{plain_text}");

    let quiet = ord.run_in_process(["--quiet", "doctor"]);
    assert_ok(&quiet, "doctor --quiet");
    assert!(
        quiet.stdout.is_empty(),
        "expected empty stdout under --quiet: {}",
        text(&quiet.stdout)
    );

    let json_out = ord.run_in_process(["--color", "always", "doctor", "--json"]);
    assert_ok(&json_out, "doctor --json");
    let json_text = text(&json_out.stdout);
    assert!(!json_text.contains('\x1b'), "{json_text}");
    assert!(
        json_text.contains("\"schema\":\"ordinality.doctor.v1\""),
        "{json_text}"
    );
}

#[test]
fn hosted_preview_and_status_style_output_preserve_full_digest_and_json_schema() {
    let ord = OrdHarness::shared("hosted-styling");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    // Unenrolled status parity.
    let unenrolled_plain = ord.run_in_process(["--color", "never", "hosted", "status"]);
    let unenrolled_colored = ord.run_in_process(["--color", "always", "hosted", "status"]);
    assert_ok(&unenrolled_plain, "hosted status unenrolled plain");
    assert_ok(&unenrolled_colored, "hosted status unenrolled colored");
    let u_plain = text(&unenrolled_plain.stdout);
    let u_colored = text(&unenrolled_colored.stdout);
    assert!(!u_plain.contains('\x1b'));
    assert!(u_colored.contains('\x1b'));
    assert_eq!(strip_ansi(&u_colored), u_plain);
    assert!(u_plain.contains("enrolled = false\n"), "{u_plain}");

    // Preview parity, formatted durations, and full 96-char hex digest.
    let mut preview_plain_args = vec!["--color".to_owned(), "never".to_owned()];
    preview_plain_args.extend(hosted_preview_args(&[]));
    let mut preview_colored_args = vec!["--color".to_owned(), "always".to_owned()];
    preview_colored_args.extend(hosted_preview_args(&[]));

    let preview_plain = ord.run_in_process(preview_plain_args);
    let preview_colored = ord.run_in_process(preview_colored_args);
    assert_ok(&preview_plain, "hosted preview plain");
    assert_ok(&preview_colored, "hosted preview colored");
    let p_plain = text(&preview_plain.stdout);
    let p_colored = text(&preview_colored.stdout);
    assert!(!p_plain.contains('\x1b'));
    assert!(p_colored.contains('\x1b'));
    assert_eq!(strip_ansi(&p_colored), p_plain);
    assert!(
        p_plain.contains("retention_ms = 1m 30s (90000 ms)\n"),
        "{p_plain}"
    );
    assert!(
        p_plain.contains("cancellation_export_ms = 5s (5000 ms)\n"),
        "{p_plain}"
    );
    let digest = p_plain
        .lines()
        .find_map(|line| line.strip_prefix("preview_digest = "))
        .expect("preview_digest line must exist");
    assert_eq!(
        digest.len(),
        96,
        "preview_digest must remain complete 96-char hex"
    );

    // JSON output must remain uncolored with unchanged schema.
    let mut preview_json_args = vec!["--color".to_owned(), "always".to_owned()];
    preview_json_args.extend(hosted_preview_args(&["--json"]));
    let preview_json = ord.run_in_process(preview_json_args);
    assert_ok(&preview_json, "hosted preview --json");
    let j_text = text(&preview_json.stdout);
    assert!(!j_text.contains('\x1b'));
    assert!(
        j_text.contains("\"schema\":\"ordinality.hosted-enrollment-preview.v1\""),
        "{j_text}"
    );
    assert!(j_text.contains("\"retention_ms\":90000"), "{j_text}");
}

#[test]
fn absorb_human_output_styles_summaries_and_preserves_json_schema() {
    let ord = OrdHarness::shared("absorb-styling");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("app.txt"), "alpha-1\nalpha-2\nalpha-3\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "commit A"]), "save A");
    fs::write(ord.work().join("other.txt"), "other-1\nother-2\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "commit B"]), "save B");

    // Modify app.txt (absorbable into commit A) and add new.txt (skipped as new_file).
    fs::write(
        ord.work().join("app.txt"),
        "alpha-1\nalpha-2-fixed\nalpha-3\n",
    )
    .unwrap();
    fs::write(ord.work().join("new.txt"), "brand new\n").unwrap();

    let dry_plain = ord.run_in_process(["--color", "never", "absorb", "--dry-run"]);
    let dry_colored = ord.run_in_process(["--color", "always", "absorb", "--dry-run"]);
    assert_ok(&dry_plain, "absorb --dry-run plain");
    assert_ok(&dry_colored, "absorb --dry-run colored");

    let plain_text = text(&dry_plain.stdout);
    let colored_text = text(&dry_colored.stdout);
    assert!(!plain_text.contains('\x1b'), "{plain_text}");
    assert!(colored_text.contains('\x1b'), "{colored_text}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    assert!(plain_text.contains("would absorb 1 hunk"), "{plain_text}");
    assert!(plain_text.contains("skipped 1 hunk:"), "{plain_text}");

    let dry_json = ord.run_in_process(["--color", "always", "absorb", "--dry-run", "--json"]);
    assert_ok(&dry_json, "absorb --dry-run --json");
    let dry_json_text = text(&dry_json.stdout);
    assert!(!dry_json_text.contains('\x1b'), "{dry_json_text}");
    assert!(
        dry_json_text.contains("\"schema\":\"pqvcs/absorb/v1\""),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"dry_run\":true"),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"absorbed_hunk_count\":1"),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"skipped_hunk_count\":1"),
        "{dry_json_text}"
    );

    let real_colored = ord.run_in_process(["--color", "always", "absorb"]);
    assert_ok(&real_colored, "absorb colored");
    let real_text = text(&real_colored.stdout);
    assert!(real_text.contains('\x1b'), "{real_text}");
    let stripped = strip_ansi(&real_text);
    assert!(stripped.contains("absorbed 1 hunk"), "{stripped}");
    assert!(stripped.contains("skipped 1 hunk:"), "{stripped}");

    // Remaining new.txt produces a no-op with skipped hunks.
    let noop_plain = ord.run_in_process(["--color", "never", "absorb", "--dry-run"]);
    let noop_colored = ord.run_in_process(["--color", "always", "absorb", "--dry-run"]);
    assert_ok(&noop_plain, "absorb noop plain");
    assert_ok(&noop_colored, "absorb noop colored");
    let np = text(&noop_plain.stdout);
    let nc = text(&noop_colored.stdout);
    assert!(!np.contains('\x1b'), "{np}");
    assert!(nc.contains('\x1b'), "{nc}");
    assert_eq!(strip_ansi(&nc), np);
    assert!(np.contains("nothing to absorb (1 hunk skipped):"), "{np}");
}

#[test]
fn cherry_pick_human_output_styles_summaries_and_preserves_json_schema() {
    let ord = OrdHarness::shared("cherry-pick-styling");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("base.txt"), "base\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "base"]), "save base");

    assert_ok(
        &ord.run_in_process(["branch", "create", "feature"]),
        "branch create feature",
    );
    assert_ok(&ord.run_in_process(["switch", "feature"]), "switch feature");
    fs::write(ord.work().join("feat.txt"), "feature work\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "feature commit"]),
        "save feature",
    );
    assert_ok(&ord.run_in_process(["switch", "main"]), "switch main");

    // Dry-run commit-creating cherry-pick (each run mints a fresh random ChangeId,
    // so compare source prefix, format, and trailing wc-diff lines after stripping ANSI).
    let dry_plain = ord.run_in_process(["--color", "never", "cherry-pick", "--dry-run", "feature"]);
    let dry_colored =
        ord.run_in_process(["--color", "always", "cherry-pick", "--dry-run", "feature"]);
    assert_ok(&dry_plain, "cherry-pick --dry-run plain");
    assert_ok(&dry_colored, "cherry-pick --dry-run colored");
    let plain_text = text(&dry_plain.stdout);
    let colored_text = text(&dry_colored.stdout);
    assert!(!plain_text.contains('\x1b'), "{plain_text}");
    assert!(colored_text.contains('\x1b'), "{colored_text}");
    let stripped_dry = strip_ansi(&colored_text);
    let (plain_head, plain_tail) = plain_text.split_once('\n').expect("summary line");
    let (stripped_head, stripped_tail) = stripped_dry.split_once('\n').expect("summary line");
    assert_eq!(stripped_tail, plain_tail);
    let (plain_prefix, _) = plain_head
        .split_once(" as ")
        .expect("would cherry-pick <rev> as <chg> (<rev>)");
    let (stripped_prefix, stripped_rest) = stripped_head
        .split_once(" as ")
        .expect("would cherry-pick <rev> as <chg> (<rev>)");
    assert!(
        plain_prefix.starts_with("would cherry-pick "),
        "{plain_head}"
    );
    assert_eq!(stripped_prefix, plain_prefix);
    assert!(stripped_rest.ends_with(')'), "{stripped_head}");

    // Dry-run --no-commit cherry-pick.
    let nc_plain = ord.run_in_process([
        "--color",
        "never",
        "cherry-pick",
        "--dry-run",
        "--no-commit",
        "feature",
    ]);
    let nc_colored = ord.run_in_process([
        "--color",
        "always",
        "cherry-pick",
        "--dry-run",
        "--no-commit",
        "feature",
    ]);
    assert_ok(&nc_plain, "cherry-pick --dry-run --no-commit plain");
    assert_ok(&nc_colored, "cherry-pick --dry-run --no-commit colored");
    let ncp = text(&nc_plain.stdout);
    let ncc = text(&nc_colored.stdout);
    assert!(!ncp.contains('\x1b'), "{ncp}");
    assert!(ncc.contains('\x1b'), "{ncc}");
    assert_eq!(strip_ansi(&ncc), ncp);
    assert!(ncp.contains("would apply "), "{ncp}");
    assert!(ncp.contains(" into working copy"), "{ncp}");

    // Dry-run JSON payload must remain uncolored with unchanged schema and plain summary strings.
    let dry_json = ord.run_in_process([
        "--color",
        "always",
        "cherry-pick",
        "--dry-run",
        "--json",
        "feature",
    ]);
    assert_ok(&dry_json, "cherry-pick --dry-run --json");
    let dry_json_text = text(&dry_json.stdout);
    assert!(!dry_json_text.contains('\x1b'), "{dry_json_text}");
    assert!(
        dry_json_text.contains("\"schema\":\"pqvcs/cherry-pick/v1\""),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"summary\":[\"would cherry-pick "),
        "{dry_json_text}"
    );

    // Real commit-creating cherry-pick with --color always.
    let real_colored = ord.run_in_process(["--color", "always", "cherry-pick", "feature"]);
    assert_ok(&real_colored, "cherry-pick colored");
    let real_text = text(&real_colored.stdout);
    assert!(real_text.contains('\x1b'), "{real_text}");
    let stripped = strip_ansi(&real_text);
    assert!(stripped.starts_with("cherry-picked "), "{stripped}");
}
