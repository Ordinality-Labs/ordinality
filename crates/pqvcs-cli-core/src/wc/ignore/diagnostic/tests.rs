use super::{ExcludeSource, IgnoreMatchSource, IgnoreTracer, PathBuf};

#[test]
fn tracer_reports_exact_line_and_bom_crlf() {
    let mut tracer = IgnoreTracer::with_ignore_case(false);
    tracer.add_file(b"", b"\xef\xbb\xbf# comment\r\n\r\n*.log\r\n!keep.log\r\n");

    let m1 = tracer.check_path(b"app.log", false).expect("app.log match");
    assert_eq!(
        m1.source,
        IgnoreMatchSource::Gitignore(b".gitignore".to_vec())
    );
    assert_eq!(m1.line, 3);
    assert_eq!(m1.pattern, "*.log");
    assert!(!m1.negated);
    assert!(m1.ignored);
    assert_eq!(m1.matched_path, b"app.log");

    let m2 = tracer
        .check_path(b"keep.log", false)
        .expect("keep.log match");
    assert_eq!(m2.line, 4);
    assert_eq!(m2.pattern, "!keep.log");
    assert!(m2.negated);
    assert!(!m2.ignored);
}

#[test]
fn tracer_precedence_nested_info_excludes() {
    let mut tracer = IgnoreTracer::with_ignore_case(false);
    tracer.add_exclude_file(
        ExcludeSource::ExcludesFile,
        PathBuf::from("/home/user/.config/git/ignore"),
        b"*.tmp\n",
    );
    tracer.add_exclude_file(
        ExcludeSource::InfoExclude,
        PathBuf::from(".git/info/exclude"),
        b"*.bak\n!special.tmp\n",
    );
    tracer.add_file(b"", b"*.log\n");
    tracer.add_file(b"sub", b"!debug.log\n*.out\n");

    let nested = tracer
        .check_path(b"sub/debug.log", false)
        .expect("nested negation");
    assert_eq!(
        nested.source,
        IgnoreMatchSource::Gitignore(b"sub/.gitignore".to_vec())
    );
    assert_eq!(nested.line, 1);
    assert_eq!(nested.pattern, "!debug.log");
    assert!(nested.negated);
    assert!(!nested.ignored);

    let info = tracer
        .check_path(b"special.tmp", false)
        .expect("info exclude overrides excludesFile");
    assert_eq!(info.source, IgnoreMatchSource::InfoExclude);
    assert_eq!(info.line, 2);
    assert!(info.negated);
    assert!(!info.ignored);

    let global = tracer
        .check_path(b"foo.tmp", false)
        .expect("excludesFile match");
    assert_eq!(
        global.source,
        IgnoreMatchSource::ExcludesFile(PathBuf::from("/home/user/.config/git/ignore"))
    );
    assert_eq!(global.line, 1);
    assert!(global.ignored);
}

#[test]
fn tracer_reports_ignored_ancestor_directory() {
    let mut tracer = IgnoreTracer::with_ignore_case(false);
    tracer.add_file(b"", b"build/\n");
    tracer.add_file(b"build", b"!keep.txt\n");

    let m = tracer
        .check_path(b"build/keep.txt", false)
        .expect("ancestor dir ignored");
    assert_eq!(
        m.source,
        IgnoreMatchSource::Gitignore(b".gitignore".to_vec())
    );
    assert_eq!(m.line, 1);
    assert_eq!(m.pattern, "build/");
    assert!(m.ignored);
    assert_eq!(m.matched_path, b"build");
}

#[test]
fn tracer_respects_ignore_case() {
    let mut tracer = IgnoreTracer::with_ignore_case(true);
    tracer.add_file(b"Src", b"*.ENV\n");

    let m = tracer
        .check_path(b"src/local.env", false)
        .expect("case-insensitive match");
    assert_eq!(
        m.source,
        IgnoreMatchSource::Gitignore(b"Src/.gitignore".to_vec())
    );
    assert_eq!(m.line, 1);
    assert_eq!(m.pattern, "*.ENV");
    assert!(m.ignored);
}
