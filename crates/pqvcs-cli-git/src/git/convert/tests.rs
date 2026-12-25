use std::fs;
use std::process::Command;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use super::*;
use crate::git::attributes::tests::config;
use pqvcs_cli_core::ops::test_support::{fixture, TestDir};

fn attrs(text: Text) -> PathAttrs {
    PathAttrs {
        text,
        eol: None,
        crlf: None,
        filter: None,
        ident: false,
        encoding: None,
    }
}

fn cleaned(attrs: &PathAttrs, cfg: &GitConfig, bytes: &[u8], parent: Option<&[u8]>) -> Vec<u8> {
    let Cleaned::Bytes(out) = clean(attrs, cfg, bytes, parent).unwrap() else {
        panic!("unexpected Git delegation")
    };
    out
}

fn smudged(attrs: &PathAttrs, cfg: &GitConfig, bytes: &[u8]) -> Vec<u8> {
    let Smudged::Bytes(out) = smudge(attrs, cfg, bytes).unwrap() else {
        panic!("unexpected Git delegation")
    };
    out
}

fn stored_tree(repo: &Repo, entries: Vec<TreeEntry>) -> pqvcs_kernel::hash::ObjectId {
    let tree = Tree::new(entries).unwrap();
    repo.store().put(&tree.encode().unwrap()).unwrap()
}

fn file_entry(repo: &Repo, name: &[u8], bytes: &[u8]) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::File,
        target: store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap(),
    }
}

#[cfg(windows)]
fn attribute_dir(repo: &Repo, name: &[u8]) -> TreeEntry {
    let attributes = file_entry(repo, b".gitattributes", b"*.txt filter=example\n");
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target: stored_tree(repo, vec![attributes]),
    }
}

#[cfg(windows)]
fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(files_below(&path));
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn automatic_clean_protects_text_crlf_in_index() {
    let cfg = config(AutoCrlf::True, Eol::Lf);
    let automatic = attrs(Text::Unspecified);
    let bytes = b"changed\r\n";
    assert_eq!(cleaned(&automatic, &cfg, bytes, None), b"changed\n");
    assert_eq!(cleaned(&automatic, &cfg, bytes, Some(b"old\r\n")), bytes);
    for parent in [b"old\n".as_slice(), b"old\r", b"old\0\r\n"] {
        assert_eq!(cleaned(&automatic, &cfg, bytes, Some(parent)), b"changed\n");
    }
    let forced = attrs(Text::Set);
    assert_eq!(cleaned(&forced, &cfg, bytes, Some(bytes)), b"changed\n");
}

#[test]
fn parent_blob_is_needed_only_for_automatic_text_crlf() {
    let cfg = config(AutoCrlf::True, Eol::Lf);
    let automatic = attrs(Text::Unspecified);
    assert!(needs_parent(&automatic, &cfg, b"changed\r\n"));
    assert!(!needs_parent(&automatic, &cfg, b"changed\n"));
    assert!(!needs_parent(&automatic, &cfg, b"\0\r\n"));
    assert!(!needs_parent(&automatic, &cfg, b"lone\rend"));
    assert!(!needs_parent(&attrs(Text::Unset), &cfg, b"changed\r\n"));
    assert!(!needs_parent(&attrs(Text::Set), &cfg, b"changed\r\n"));
    let mut filtered = attrs(Text::Auto);
    filtered.filter = Some(b"example".to_vec());
    assert!(!needs_parent(&filtered, &cfg, b"changed\r\n"));
}

#[test]
fn binary_detection_counts_printable_bytes_like_git() {
    let cfg = config(AutoCrlf::True, Eol::Native);
    let automatic = attrs(Text::Auto);
    for bytes in [b"\0\r\n".as_slice(), b"\r\r\n", b"\x7f\r\n", b"\x01\n\r\n"] {
        assert_eq!(cleaned(&automatic, &cfg, bytes, None), bytes);
    }
    for byte in [8, 9, 12, 27, 32, 126, 128, 255] {
        let mut bytes = vec![byte; 127];
        bytes.extend_from_slice(b"\x01\r\n");
        assert_eq!(cleaned(&automatic, &cfg, &bytes, None), bytes);
        bytes.insert(0, byte);
        assert_eq!(
            cleaned(&automatic, &cfg, &bytes, None).len(),
            bytes.len() - 1
        );
    }
    assert_eq!(cleaned(&automatic, &cfg, b"\r\n\x1a", None), b"\n\x1a");
}

#[test]
fn automatic_and_forced_smudge_differ_on_mixed_content() {
    let cfg = config(AutoCrlf::False, Eol::Lf);
    let mut attr = attrs(Text::Auto);
    attr.eol = Some(Eol::Crlf);
    assert_eq!(smudged(&attr, &cfg, b"one\ntwo\n"), b"one\r\ntwo\r\n");
    for bytes in [b"\r\n\n".as_slice(), b"lone\rend\n", b"\0\n", b"\x01\n"] {
        assert_eq!(smudged(&attr, &cfg, bytes), bytes);
    }
    attr.text = Text::Set;
    assert_eq!(smudged(&attr, &cfg, b"\r\n\n\0\r"), b"\r\n\r\n\0\r");
    assert_eq!(cleaned(&attr, &cfg, b"\0\r\r\n", None), b"\0\r\n");
    attr.text = Text::Unset;
    assert_eq!(smudged(&attr, &cfg, b"a\n"), b"a\n");
    assert_eq!(cleaned(&attr, &cfg, b"a\r\n", None), b"a\r\n");
}

#[test]
fn attributes_and_configuration_select_checkout_ending() {
    let mut attr = attrs(Text::Unspecified);
    let disabled = config(AutoCrlf::False, Eol::Crlf);
    let input = config(AutoCrlf::Input, Eol::Crlf);
    let both = config(AutoCrlf::True, Eol::Lf);
    assert_eq!(cleaned(&attr, &disabled, b"\r\n", None), b"\r\n");
    assert_eq!(cleaned(&attr, &input, b"\r\n", None), b"\n");
    assert_eq!(smudged(&attr, &disabled, b"\n"), b"\n");
    attr.crlf = Some(CrlfAttr::Set);
    assert_eq!(smudged(&attr, &disabled, b"\n"), b"\r\n");
    assert_eq!(smudged(&attr, &input, b"\n"), b"\n");
    attr.crlf = Some(CrlfAttr::Input);
    assert_eq!(smudged(&attr, &both, b"\n"), b"\n");
    attr.eol = Some(Eol::Crlf);
    assert_eq!(smudged(&attr, &input, b"\n"), b"\r\n");
    attr.crlf = Some(CrlfAttr::Unset);
    assert_eq!(cleaned(&attr, &both, b"\r\n", None), b"\r\n");
    attr.text = Text::Set;
    assert_eq!(cleaned(&attr, &both, b"\r\n", None), b"\n");
    attr.eol = Some(Eol::Lf);
    assert_eq!(smudged(&attr, &both, b"\n"), b"\n");
}

#[cfg(windows)]
#[test]
fn native_checkout_of_explicit_text_uses_crlf_on_windows() {
    let cfg = config(AutoCrlf::False, Eol::Native);
    assert_eq!(smudged(&attrs(Text::Set), &cfg, b"a\n"), b"a\r\n");
}

#[test]
fn delegates_even_when_text_conversion_is_off() {
    let cfg = config(AutoCrlf::False, Eol::Lf);
    for (filter, ident, encoding) in [
        (Some(b"example".to_vec()), false, None),
        (None, true, None),
        (None, false, Some(b"UTF-16".to_vec())),
    ] {
        let attr = PathAttrs {
            filter,
            ident,
            encoding,
            ..attrs(Text::Unset)
        };
        assert!(matches!(clean(&attr, &cfg, b"", None), Ok(Cleaned::AskGit)));
        assert!(matches!(smudge(&attr, &cfg, b""), Ok(Smudged::AskGit)));
    }
}

#[test]
fn add_and_checkout_agree_with_conversion_of_indexed_mixed_text() {
    let dir = TestDir::new();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .env("XDG_CONFIG_HOME", &dir.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(["-c", "core.autocrlf=true"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git(&["init", "-q"]);
    let cfg = config(AutoCrlf::True, Eol::Lf);
    let attributes = dir.0.join(".gitattributes");
    let file = dir.0.join("file");
    let parent = b"old\r\n";
    fs::write(&attributes, b"* -text").unwrap();
    fs::write(&file, parent).unwrap();
    git(&["add", "file"]);
    let bytes = b"mixed\r\nand\nnew\n";
    fs::write(&attributes, b"* text=auto eol=crlf").unwrap();
    fs::write(&file, bytes).unwrap();
    git(&["add", "file"]);
    let mut attr = attrs(Text::Auto);
    attr.eol = Some(Eol::Crlf);
    let blob = git(&["show", ":file"]);
    assert_eq!(cleaned(&attr, &cfg, bytes, Some(parent)), blob);
    for (line, text) in [
        ("* text=auto eol=crlf", Text::Auto),
        ("* text eol=crlf", Text::Set),
    ] {
        fs::write(&attributes, line).unwrap();
        fs::remove_file(&file).unwrap();
        git(&["checkout-index", "--", "file"]);
        attr.text = text;
        assert_eq!(smudged(&attr, &cfg, &blob), fs::read(&file).unwrap());
    }
}

#[cfg(unix)]
#[test]
fn unix_colon_attribute_directory_rules_are_applied() {
    let f = fixture();
    let repo = &f.repo;
    let home = repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    crate::git::binary::test_support::isolate_git_env(&mut env, &home);
    let root = repo.root().to_path_buf();
    let git_output = |args: &[&str]| {
        let output = crate::git::binary::test_support::real_git(&root, args);
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git_output(&["init", "--template=", "-qb", "main"]);
    fs::create_dir(root.join("docs:legacy")).unwrap();
    fs::write(root.join("docs:legacy").join("version.txt"), b"$Id$\n").unwrap();
    let blob_hex = String::from_utf8(git_output(&[
        "hash-object",
        "-w",
        "docs:legacy/version.txt",
    ]))
    .unwrap()
    .trim()
    .to_owned();
    let blob_bytes = hex::decode(&blob_hex).unwrap();
    let blob = GitId::new(ObjectFormat::Sha1, &blob_bytes).unwrap();

    let cfg = config(AutoCrlf::False, Eol::Lf);
    let attributes = file_entry(repo, b".gitattributes", b"version.txt ident\n");
    let legacy = stored_tree(repo, vec![attributes]);
    let root_tree = stored_tree(
        repo,
        vec![TreeEntry {
            name: b"docs:legacy".to_vec(),
            kind: EntryKind::Directory,
            target: legacy,
        }],
    );
    let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
    let git = Git::find(&root).unwrap();
    let mut scratch = AttributeScratch::new(repo, &cfg);

    let converted = smudge_with_attributes(
        &git,
        &mut scratch,
        &attrs,
        b"docs:legacy/version.txt",
        &blob,
    )
    .unwrap();
    assert_eq!(converted, format!("$Id: {blob_hex} $\n").into_bytes());
}

#[cfg(windows)]
#[test]
fn unsafe_attribute_directories_are_never_joined_onto_the_scratch_tree() {
    let f = fixture();
    let repo = &f.repo;
    let cfg = config(AutoCrlf::False, Eol::Lf);
    let traversal = b"..\\..\\outside".as_slice();
    let root_tree = stored_tree(
        repo,
        vec![
            attribute_dir(repo, traversal),
            attribute_dir(repo, b"C:"),
            attribute_dir(repo, b"NUL"),
            attribute_dir(repo, b"safe"),
        ],
    );
    let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, &cfg);

    scratch
        .prepare(&attrs, b"..\\..\\outside/payload.txt")
        .unwrap();
    let outside = repo
        .dir()
        .join("git")
        .join("outside")
        .join(".gitattributes");
    assert!(
        !outside.exists(),
        "traversal wrote attribute rules outside the scratch tree"
    );
    let literal = scratch
        .work_tree()
        .join(os_path(traversal).unwrap())
        .join(".gitattributes");
    assert!(
        !literal.exists(),
        "traversal attribute rules were written under the scratch tree"
    );

    for path in [
        b"C:/payload.txt".as_slice(),
        b"NUL/payload.txt".as_slice(),
        b"safe/payload.txt".as_slice(),
    ] {
        scratch.prepare(&attrs, path).unwrap();
    }
    assert_eq!(
        files_below(&scratch.work_tree()),
        vec![scratch.work_tree().join("safe").join(".gitattributes")]
    );
}

#[test]
fn only_work_tree_relative_attribute_files_are_re_anchored() {
    assert!(from_work_tree(Path::new("attrs")));
    assert!(from_work_tree(Path::new("dir/attrs")));
    assert!(!from_work_tree(Path::new("~user/attrs")));
    assert!(!from_work_tree(Path::new("%(prefix)/etc/attrs")));
    assert!(!from_work_tree(&std::env::temp_dir().join("attrs")));
    assert!(!from_work_tree(Path::new("/attrs")));
}

#[test]
fn filter_settings_emit_nothing_without_configured_filters() {
    let f = fixture();
    let cfg = config(AutoCrlf::False, Eol::Lf);
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);
    assert!(scratch.filter_settings().unwrap().is_empty());

    let mut cfg_with_filter = config(AutoCrlf::False, Eol::Lf);
    cfg_with_filter
        .filters
        .insert(b"filter.custom.clean".to_vec(), b"cat".to_vec());
    let mut scratch_with_filter = AttributeScratch::new(&f.repo, &cfg_with_filter);
    let settings = scratch_with_filter.filter_settings().unwrap();
    assert_eq!(settings.len(), 2);
    assert_eq!(settings[0], OsStr::new("-c"));
    let setting_text = settings[1].to_string_lossy();
    assert!(setting_text.starts_with("filter.custom.clean="));
    assert!(setting_text.contains(WORK_TREE_ENV));
}

#[cfg(unix)]
#[test]
fn batch_smudge_handles_ident_encoding_empty_fallback_and_error_recovery() {
    let f = fixture();
    let repo = &f.repo;
    let home = repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    crate::git::binary::test_support::isolate_git_env(&mut env, &home);
    let root = repo.root().to_path_buf();
    let git_output = |args: &[&str]| {
        let output = crate::git::binary::test_support::real_git(&root, args);
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git_output(&["init", "--template=", "-qb", "main"]);
    git_output(&["config", "filter.empty.smudge", "true"]);
    git_output(&["config", "filter.reqfail.smudge", "exit 1"]);
    git_output(&["config", "filter.reqfail.required", "true"]);

    let hash_raw = |bytes: &[u8]| -> (GitId, String) {
        let tmp = root.join(".tmp-blob");
        fs::write(&tmp, bytes).unwrap();
        let hex = String::from_utf8(git_output(&["hash-object", "-w", ".tmp-blob"]))
            .unwrap()
            .trim()
            .to_owned();
        fs::remove_file(&tmp).unwrap();
        let id = GitId::new(ObjectFormat::Sha1, &hex::decode(&hex).unwrap()).unwrap();
        (id, hex)
    };

    let (id_ident, hex_ident) = hash_raw(b"$Id$\n");
    let (id_no_nl, hex_no_nl) = hash_raw(b"$Id$");
    let (id_utf16, _) = hash_raw(b"hello\n");
    let (id_empty, _) = hash_raw(b"discarded\n");
    let (id_fail, _) = hash_raw(b"fail\n");

    let git = Git::find(&root).unwrap();
    let cfg = crate::git::config::read(&git, repo).unwrap();
    let rules = b"*.i ident\n*.u working-tree-encoding=UTF-16LE\n*.e filter=empty\n*.bad filter=reqfail\n\" leading.i\" ident\n\"line\\nbreak.i\" ident\n";
    let root_tree = stored_tree(repo, vec![file_entry(repo, b".gitattributes", rules)]);
    let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, &cfg);

    // Multiple reads through the same FilteredCatFile batch process.
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b"sub dir/a.i", &id_ident).unwrap(),
        format!("$Id: {hex_ident} $\n").into_bytes()
    );
    assert!(scratch.batch_smudge.is_some());
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b"no_nl.i", &id_no_nl).unwrap(),
        format!("$Id: {hex_no_nl} $").into_bytes()
    );
    let expected_utf16: Vec<u8> = "hello\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b"text.u", &id_utf16).unwrap(),
        expected_utf16
    );
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b"zero.e", &id_empty).unwrap(),
        b""
    );

    // Fallback paths (newline and leading space) use single-file smudge cleanly.
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b"line\nbreak.i", &id_ident).unwrap(),
        format!("$Id: {hex_ident} $\n").into_bytes()
    );
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b" leading.i", &id_ident).unwrap(),
        format!("$Id: {hex_ident} $\n").into_bytes()
    );

    // Required filter failure drops the broken batch child, and a subsequent valid read recovers.
    assert!(smudge_with_attributes(&git, &mut scratch, &attrs, b"boom.bad", &id_fail).is_err());
    assert!(scratch.batch_smudge.is_none());
    assert_eq!(
        smudge_with_attributes(&git, &mut scratch, &attrs, b"after.i", &id_ident).unwrap(),
        format!("$Id: {hex_ident} $\n").into_bytes()
    );
    assert!(scratch.batch_smudge.is_some());
}

#[test]
fn deterministic_clean_filter_classification() {
    let make_cfg = |entries: &[(&[u8], &[u8])]| {
        let mut cfg = config(AutoCrlf::False, Eol::Native);
        for &(k, v) in entries {
            cfg.filters.insert(k.to_vec(), v.to_vec());
        }
        cfg
    };

    // Standard Git LFS configurations are deterministic.
    for entries in [
        &[(
            b"filter.lfs.clean".as_slice(),
            b"git-lfs clean -- %f".as_slice(),
        )][..],
        &[(b"filter.lfs.clean", b"git-lfs clean %f")],
        &[(b"filter.lfs.clean", b"git lfs clean -- %f")],
        &[(b"filter.lfs.clean", b"git lfs clean %f")],
        &[(b"filter.lfs.process", b"git-lfs filter-process")],
        &[(b"filter.lfs.process", b"git lfs filter-process")],
        &[
            (b"filter.lfs.clean", b"git-lfs clean -- %f"),
            (b"filter.lfs.process", b"git-lfs filter-process"),
        ],
    ] {
        let cfg = make_cfg(entries);
        assert!(
            is_deterministic_clean_filter(b"lfs", &cfg),
            "expected deterministic classification for {entries:?}"
        );
    }

    // Unconfigured, empty-name, custom, or mixed custom/LFS configs are opaque.
    let empty_cfg = make_cfg(&[]);
    assert!(!is_deterministic_clean_filter(b"lfs", &empty_cfg));
    assert!(!is_deterministic_clean_filter(b"", &empty_cfg));

    for entries in [
        &[(
            b"filter.lfs.clean".as_slice(),
            b"sh tools/custom.sh".as_slice(),
        )][..],
        &[(
            b"filter.lfs.clean",
            b"git-lfs clean -- %f && echo side-effect",
        )],
        &[
            (b"filter.lfs.clean", b"git-lfs clean -- %f"),
            (b"filter.lfs.process", b"sh tools/custom-process.sh"),
        ],
        &[
            (b"filter.lfs.clean", b"sh tools/custom.sh"),
            (b"filter.lfs.process", b"git-lfs filter-process"),
        ],
    ] {
        let cfg = make_cfg(entries);
        assert!(
            !is_deterministic_clean_filter(b"lfs", &cfg),
            "expected opaque classification for {entries:?}"
        );
    }
}

#[test]
fn stage_path_is_safe_rejects_case_variant_gitattributes() {
    for rejected in [
        b".gitattributes".as_slice(),
        b".GITATTRIBUTES",
        b".GitAttributes",
        b"a/.gitattributes",
        b"a/b/.GiTaTtRiBuTeS",
        b"sub/.GitAttributes",
    ] {
        assert!(
            !stage_path_is_safe(rejected),
            "expected stage_path_is_safe to reject {}",
            String::from_utf8_lossy(rejected)
        );
    }

    for allowed in [
        b"a.txt".as_slice(),
        b"sub/data.txt",
        b"foo.gitattributes",
        b".gitattributes.bak",
        b"a/b/file.txt",
    ] {
        assert!(
            stage_path_is_safe(allowed),
            "expected stage_path_is_safe to allow {}",
            String::from_utf8_lossy(allowed)
        );
    }
}

#[test]
fn clean_batch_with_git_matches_per_file_clean_with_case_variant_gitattributes() {
    let f = fixture();
    let repo = &f.repo;
    let home = repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    crate::git::binary::test_support::isolate_git_env(&mut env, &home);
    let root = repo.root().to_path_buf();
    let git_output = |args: &[&str]| {
        let output = crate::git::binary::test_support::real_git(&root, args);
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git_output(&["init", "--template=", "-qb", "main"]);
    git_output(&["config", "filter.poison.clean", "tr a-z A-Z"]);
    git_output(&["config", "filter.real.clean", "tr a-z A-Z"]);

    let git = Git::find(&root).unwrap();
    let cfg = crate::git::config::read(&git, repo).unwrap();

    // Tree has no root .gitattributes and only a real rule for `*.real` in `sub/`.
    let sub_tree = stored_tree(
        repo,
        vec![file_entry(repo, b".gitattributes", b"*.real filter=real\n")],
    );
    let root_tree = stored_tree(
        repo,
        vec![TreeEntry {
            name: b"sub".to_vec(),
            kind: EntryKind::Directory,
            target: sub_tree,
        }],
    );
    let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();

    let items: [(&[u8], &[u8]); 6] = [
        (b".GITATTRIBUTES", b"* text=auto\n* filter=poison\n"),
        (b"sibling.txt", b"hello\r\nworld\r\n"),
        (b"other.txt", b"lowercase\n"),
        (b"sub/.GitAttributes", b"* text=auto\n* filter=poison\n"),
        (b"sub/data.txt", b"nested\r\nlines\r\n"),
        (b"sub/legit.real", b"convert me\n"),
    ];

    let mut batch_scratch = AttributeScratch::new(repo, &cfg);
    let batch_ids =
        clean_batch_with_git(&git, &mut batch_scratch, &attrs, ObjectFormat::Sha1, &items).unwrap();

    let mut single_scratch = AttributeScratch::new(repo, &cfg);
    let single_ids: Vec<GitId> = items
        .iter()
        .map(|&(path, bytes)| {
            clean_with_git(
                &git,
                &mut single_scratch,
                &attrs,
                ObjectFormat::Sha1,
                path,
                bytes,
            )
            .unwrap()
        })
        .collect();

    assert_eq!(batch_ids, single_ids);

    // Verify sibling blobs were not poisoned by `.GITATTRIBUTES` or `sub/.GitAttributes`,
    // while `sub/legit.real` still received the legitimate lowercase `sub/.gitattributes` rule.
    let read_blob = |id: &GitId| git_output(&["cat-file", "blob", &hex::encode(id.bytes())]);
    assert_eq!(read_blob(&batch_ids[1]), b"hello\r\nworld\r\n");
    assert_eq!(read_blob(&batch_ids[2]), b"lowercase\n");
    assert_eq!(read_blob(&batch_ids[4]), b"nested\r\nlines\r\n");
    assert_eq!(read_blob(&batch_ids[5]), b"CONVERT ME\n");
}

#[cfg(unix)]
#[test]
fn clean_batch_with_git_routes_case_variants_to_fallback_and_keeps_normal_batches_single_process() {
    let f = fixture();
    let repo = &f.repo;
    let home = repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    crate::git::binary::test_support::isolate_git_env(&mut env, &home);
    let root = repo.root().to_path_buf();
    let git_output = |args: &[&str]| {
        let output = crate::git::binary::test_support::real_git(&root, args);
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git_output(&["init", "--template=", "-qb", "main"]);
    git_output(&["config", "filter.poison.clean", "tr a-z A-Z"]);

    let log_path = repo.dir().join("hash-object-spawns.log");
    let staged_log_path = repo.dir().join("staged-files.log");
    let real_git_path = crate::git::binary::find_on_path().unwrap();
    let bin_dir = crate::git::binary::test_support::TestDir::new_executable("convert-batch-log");
    let wrapper = crate::git::binary::test_support::fake_git(
        bin_dir.path(),
        "git-convert-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--stdin-paths\" ]; then\n    find . -type f | sort >> {}\n  fi\ndone\nexec {} \"$@\"\n",
            crate::git::binary::test_support::shell_quote(&log_path),
            crate::git::binary::test_support::shell_quote(&staged_log_path),
            crate::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&root).unwrap();
    let cfg = crate::git::config::read(&git, repo).unwrap();
    let root_tree = stored_tree(repo, vec![]);
    let attrs = Attributes::from_tree(repo, &root_tree, &cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, &cfg);

    // 1. Normal multi-file batch executes in a single `git hash-object -w --stdin-paths` call.
    fs::write(&log_path, b"").unwrap();
    fs::write(&staged_log_path, b"").unwrap();
    let normal_items: [(&[u8], &[u8]); 3] = [
        (b"a.txt", b"alpha\n"),
        (b"sub/b.txt", b"beta\n"),
        (b"foo.gitattributes", b"* text=auto\n"),
    ];
    let normal_ids = clean_batch_with_git(
        &git,
        &mut scratch,
        &attrs,
        ObjectFormat::Sha1,
        &normal_items,
    )
    .unwrap();
    assert_eq!(normal_ids.len(), 3);
    let normal_spawns = fs::read_to_string(&log_path).unwrap();
    let normal_lines: Vec<&str> = normal_spawns.lines().collect();
    assert_eq!(
        normal_lines.len(),
        1,
        "normal batch must spawn exactly one git process: {normal_spawns}"
    );
    assert!(
        normal_lines[0].contains("hash-object -w --stdin-paths"),
        "expected single --stdin-paths invocation: {normal_spawns}"
    );

    // 2. Batch with root and nested case-variant `.gitattributes` never stages them into
    // `scratch.work_tree()` and routes them through single-file `--stdin --path=...`.
    fs::write(&log_path, b"").unwrap();
    fs::write(&staged_log_path, b"").unwrap();
    let mixed_items: [(&[u8], &[u8]); 4] = [
        (b".GITATTRIBUTES", b"* text=auto\n* filter=poison\n"),
        (b"sibling.txt", b"hello\r\n"),
        (b"sub/.GitAttributes", b"* text=auto\n* filter=poison\n"),
        (b"sub/data.txt", b"nested\r\n"),
    ];
    let mixed_ids =
        clean_batch_with_git(&git, &mut scratch, &attrs, ObjectFormat::Sha1, &mixed_items).unwrap();
    assert_eq!(mixed_ids.len(), 4);

    let staged = fs::read_to_string(&staged_log_path).unwrap();
    assert!(
        staged.contains("./sibling.txt") && staged.contains("./sub/data.txt"),
        "expected sibling files to be staged: {staged}"
    );
    assert!(
        !staged.contains(".GITATTRIBUTES") && !staged.contains(".GitAttributes"),
        "case-variant attribute files must never be staged in scratch work tree: {staged}"
    );

    let mixed_spawns = fs::read_to_string(&log_path).unwrap();
    let mixed_lines: Vec<&str> = mixed_spawns.lines().collect();
    assert_eq!(
        mixed_lines.len(),
        3,
        "expected 1 batch --stdin-paths + 2 fallback --stdin calls: {mixed_spawns}"
    );
    assert!(
        mixed_lines[0].contains("hash-object -w --stdin-paths"),
        "first call should batch safe paths: {mixed_spawns}"
    );
    assert!(
        mixed_lines[1].contains("hash-object -w --stdin --path=.GITATTRIBUTES"),
        "root case-variant should use stdin fallback: {mixed_spawns}"
    );
    assert!(
        mixed_lines[2].contains("hash-object -w --stdin --path=sub/.GitAttributes"),
        "nested case-variant should use stdin fallback: {mixed_spawns}"
    );
}

#[test]
fn marker_searcher_matches_edge_cases() {
    assert_eq!(MarkerSearcher::new(b"").find(b"anything"), Some(0));
    assert_eq!(MarkerSearcher::new(b"abc").find(b"ab"), None);
    assert_eq!(MarkerSearcher::new(b"abc").find(b"abc"), Some(0));
    assert_eq!(MarkerSearcher::new(b"abc").find(b"zzabc"), Some(2));
    assert_eq!(MarkerSearcher::new(b"abc").find(b"zzabczzabc"), Some(2));
    assert_eq!(MarkerSearcher::new(b"aaab").find(b"aaaaaab"), Some(3));
    assert_eq!(
        MarkerSearcher::new(b"__ord_smudge_end_deadbeef__ missing\n").find(
            b"prefix __ord_smudge_end_deadbeef__ almost\n__ord_smudge_end_deadbeef__ missing\n"
        ),
        Some(42)
    );
    assert_eq!(
        MarkerSearcher::new(b"xyz").find(b"abcdefghijklmnopqrstuvw"),
        None
    );
}

#[cfg(unix)]
#[test]
fn parallel_clean_and_smudge_match_serial_and_clean_up_worker_scratch() {
    let f = fixture();
    let repo = &f.repo;
    let home = repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    crate::git::binary::test_support::isolate_git_env(&mut env, &home);
    let root = repo.root().to_owned();
    let store_bytes = |bytes: &[u8]| {
        pqvcs_kernel::chunk::store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &pqvcs_kernel::chunk::ChunkerParams::default(),
        )
        .unwrap()
    };
    let git_output = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    git_output(&["init", "--template=", "-qb", "main"]);
    git_output(&["config", "filter.rev.clean", "tr a-z A-Z"]);
    git_output(&["config", "filter.rev.smudge", "tr A-Z a-z"]);
    git_output(&["config", "filter.rev.required", "true"]);

    let count = 64_usize;
    let attr_bytes = b"*.txt filter=rev\n".to_vec();
    let mut payloads: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
    for i in 0..count {
        let rel = format!("dir_{}/file_{i:02}.txt", i % 4);
        let content = if i == 0 {
            Vec::new()
        } else if i % 5 == 0 {
            format!("no trailing newline {i}").into_bytes()
        } else {
            format!("payload line {i}\nsecond line\n").into_bytes()
        };
        let full = root.join(&rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, &content).unwrap();
        payloads.push((rel.into_bytes(), content));
    }

    let git = Git::find(&root).unwrap();
    let cfg = crate::git::config::read(&git, repo).unwrap();
    let attr_blob = store_bytes(&attr_bytes);
    let tree_with_attrs = stored_tree(
        repo,
        vec![TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: attr_blob,
        }],
    );
    let attrs = Attributes::from_tree(repo, &tree_with_attrs, &cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, &cfg);

    let items: Vec<(&[u8], &[u8])> = payloads
        .iter()
        .map(|(p, b)| (p.as_slice(), b.as_slice()))
        .collect();

    // Compute serial baseline (clean + smudge).
    let mut serial_clean_ids = Vec::with_capacity(count);
    for (path, bytes) in &items {
        serial_clean_ids.push(
            clean_with_git(&git, &mut scratch, &attrs, ObjectFormat::Sha1, path, bytes).unwrap(),
        );
    }
    let mut serial_smudged = Vec::with_capacity(count);
    for ((path, _), id) in items.iter().zip(serial_clean_ids.iter()) {
        serial_smudged.push(smudge_with_attributes(&git, &mut scratch, &attrs, path, id).unwrap());
    }

    let assert_no_worker_dirs = || {
        let base = repo.dir().join("git").join("attributes");
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                assert!(
                    !name.starts_with('w'),
                    "leftover worker scratch directory in {}: {name}",
                    base.display()
                );
            }
        }
    };

    // Case 1: `.gitattributes` in the working tree MATCHES the target tree
    // (exercises direct work-tree bypass + parallel sharding).
    fs::write(root.join(".gitattributes"), &attr_bytes).unwrap();
    assert!(work_tree_matches_attributes(
        git.work_tree(),
        &attrs,
        items.iter().map(|(p, _)| *p),
    ));

    let parallel_clean_direct =
        clean_batch_with_git(&git, &mut scratch, &attrs, ObjectFormat::Sha1, &items).unwrap();
    assert_eq!(parallel_clean_direct, serial_clean_ids);
    assert_no_worker_dirs();

    let smudge_items: Vec<(&[u8], &GitId)> = payloads
        .iter()
        .zip(serial_clean_ids.iter())
        .map(|((p, _), id)| (p.as_slice(), id))
        .collect();
    let parallel_smudge_direct =
        smudge_batch_with_attributes(&git, &mut scratch, &attrs, &smudge_items).unwrap();
    assert_eq!(parallel_smudge_direct, serial_smudged);
    assert_no_worker_dirs();

    // Case 2: `.gitattributes` in the working tree DIFFERS from the target tree
    // (exercises isolated per-worker scratch directories + parallel sharding).
    fs::write(root.join(".gitattributes"), b"*.txt -filter\n").unwrap();
    assert!(!work_tree_matches_attributes(
        git.work_tree(),
        &attrs,
        items.iter().map(|(p, _)| *p),
    ));

    let parallel_clean_scratch =
        clean_batch_with_git(&git, &mut scratch, &attrs, ObjectFormat::Sha1, &items).unwrap();
    assert_eq!(parallel_clean_scratch, serial_clean_ids);
    assert_no_worker_dirs();

    let parallel_smudge_scratch =
        smudge_batch_with_attributes(&git, &mut scratch, &attrs, &smudge_items).unwrap();
    assert_eq!(parallel_smudge_scratch, serial_smudged);
    assert_no_worker_dirs();

    // Case 3: Failing required filter cleans up isolated worker scratch dirs on error.
    git_output(&["config", "filter.fail.clean", "exit 1"]);
    git_output(&["config", "filter.fail.smudge", "exit 1"]);
    git_output(&["config", "filter.fail.required", "true"]);
    let cfg_fail = crate::git::config::read(&git, repo).unwrap();
    let fail_attr_blob = store_bytes(b"*.txt filter=fail\n");
    let fail_tree = stored_tree(
        repo,
        vec![TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: fail_attr_blob,
        }],
    );
    let fail_attrs = Attributes::from_tree(repo, &fail_tree, &cfg_fail).unwrap();
    let mut fail_scratch = AttributeScratch::new(repo, &cfg_fail);

    assert!(clean_batch_with_git(
        &git,
        &mut fail_scratch,
        &fail_attrs,
        ObjectFormat::Sha1,
        &items,
    )
    .is_err());
    assert_no_worker_dirs();

    assert!(
        smudge_batch_with_attributes(&git, &mut fail_scratch, &fail_attrs, &smudge_items).is_err()
    );
    assert_no_worker_dirs();
}
