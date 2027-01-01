use super::format::format_stat_bar;
use super::{
    format_time, hex_prefix, prefix, resolve_render_options, type_name, GraphStyle, GraphStyleArg,
    RenderOptions, Style,
};

#[test]
fn times_are_utc_dates() {
    assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(999), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(1_000_000_000_000), "2001-09-09T01:46:40Z");
    // A leap day, and the day after it.
    assert_eq!(format_time(951_782_400_000), "2000-02-29T00:00:00Z");
    assert_eq!(format_time(951_868_800_000), "2000-03-01T00:00:00Z");
    // 2100 is not a leap year.
    assert_eq!(format_time(4_107_542_400_000), "2100-03-01T00:00:00Z");
    assert_eq!(format_time(4_107_456_000_000), "2100-02-28T00:00:00Z");
    assert_eq!(format_time(253_402_300_799_999), "9999-12-31T23:59:59Z");
}

#[test]
fn times_past_year_9999_and_u64_max_do_not_panic() {
    assert_eq!(format_time(253_402_300_800_000), "ms:253402300800000");
    assert_eq!(format_time(u64::MAX), format!("ms:{}", u64::MAX));
}

#[test]
fn prefixes_cut_and_never_panic() {
    assert_eq!(prefix("abcdef", 3), "abc");
    assert_eq!(prefix("ab", 3), "ab");
    assert_eq!(hex_prefix(&[0xab, 0xcd, 0xef], 4), "abcd");
    assert_eq!(hex_prefix(&[], 4), "");
}

#[test]
fn type_names_cover_every_type() {
    for t in 1..=12 {
        assert!(!type_name(t).starts_with("type "), "type {t}");
    }
    assert_eq!(type_name(99), "type 99");
    assert_eq!(type_name(0), "type 0");
}

#[test]
fn render_options_respect_terminal_and_no_color() {
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, true, true, true),
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: true,
        }
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, false, false, true),
        RenderOptions::ascii_plain()
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, false, true, false),
        RenderOptions::ascii_plain()
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Unicode, false, false, false),
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        }
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Ascii, true, false, false),
        RenderOptions {
            style: GraphStyle::Ascii,
            use_color: true,
        }
    );
}

#[test]
fn env_guard_controls_no_color_detection() {
    let mut guard = crate::env::EnvGuard::new();
    guard.remove("NO_COLOR");
    assert!(crate::env::var_os("NO_COLOR").is_none());
    guard.set("NO_COLOR", "1");
    assert!(crate::env::var_os("NO_COLOR").is_some());
}

#[test]
fn format_stat_bar_styles_added_and_deleted_segments() {
    assert_eq!(format_stat_bar(0, 0, Style::plain()), "");
    assert_eq!(format_stat_bar(0, 0, Style::colored()), "");

    let plain = format_stat_bar(3, 2, Style::plain());
    assert_eq!(plain, "+++--");
    assert!(!plain.as_bytes().contains(&0x1b));

    let colored = format_stat_bar(3, 2, Style::colored());
    assert_eq!(colored, "\x1b[32m+++\x1b[0m\x1b[31m--\x1b[0m");

    let add_only = format_stat_bar(2, 0, Style::colored());
    assert_eq!(add_only, "\x1b[32m++\x1b[0m");

    let del_only = format_stat_bar(0, 4, Style::colored());
    assert_eq!(del_only, "\x1b[31m----\x1b[0m");

    let scaled = format_stat_bar(100, 1, Style::colored());
    assert!(scaled.contains("\x1b[32m"));
    assert!(scaled.contains("\x1b[31m-\x1b[0m"));
}

#[test]
fn cached_read_store_get_batch_batches_unique_misses_populates_cache_and_preserves_order() {
    use std::cell::Cell;
    use std::collections::HashMap;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::{MemoryStore, ObjectStore};
    use pqvcs_kernel::KernelError;

    use super::format::CachedReadStore;

    struct SpyStore {
        inner: MemoryStore,
        gets: Cell<usize>,
        batch_gets: Cell<usize>,
        batch_get_items: Cell<usize>,
    }

    impl SpyStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                gets: Cell::new(0),
                batch_gets: Cell::new(0),
                batch_get_items: Cell::new(0),
            }
        }
    }

    impl ObjectStore for SpyStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }

        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.batch_gets.set(self.batch_gets.get() + 1);
            self.batch_get_items
                .set(self.batch_get_items.get() + ids.len());
            self.inner.get_batch(ids)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let encoded = |data: &[u8]| {
        Blob {
            content: data.to_vec(),
        }
        .encode()
        .unwrap()
    };

    let backing = SpyStore::new(HashAlgorithm::Sha384);
    let a_bytes = encoded(b"obj-a");
    let a_id = backing.put(&a_bytes).unwrap();
    let b_bytes = encoded(b"obj-b");
    let b_id = backing.put(&b_bytes).unwrap();
    let c_bytes = encoded(b"obj-c");
    let c_id = backing.put(&c_bytes).unwrap();
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded(b"missing"));

    let mut cache = HashMap::new();
    let store = CachedReadStore::new(&backing, &mut cache);

    // Empty slice makes zero backing calls.
    assert!(store.get_batch(&[]).unwrap().is_empty());
    assert_eq!(backing.gets.get(), 0);
    assert_eq!(backing.batch_gets.get(), 0);

    // Single-item slice delegates to `get` and populates cache.
    assert_eq!(store.get_batch(&[&a_id]).unwrap(), vec![a_bytes.clone()]);
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 0);

    // Multi-item batch serves cached `a_id`, deduplicates `b_id` and `c_id`,
    // calls `inner.get_batch` once, and preserves input order.
    let got = store
        .get_batch(&[&c_id, &a_id, &b_id, &c_id, &a_id])
        .unwrap();
    assert_eq!(
        got,
        vec![
            c_bytes.clone(),
            a_bytes.clone(),
            b_bytes.clone(),
            c_bytes.clone(),
            a_bytes.clone(),
        ]
    );
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 1);
    assert_eq!(backing.batch_get_items.get(), 2);

    // Repeated batch read hits cache with zero extra backing reads.
    let got_again = store.get_batch(&[&a_id, &b_id, &c_id]).unwrap();
    assert_eq!(got_again, vec![a_bytes, b_bytes, c_bytes]);
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 1);

    // Backing error propagates without polluting cache.
    let d_bytes = encoded(b"obj-d");
    let d_id = backing.put(&d_bytes).unwrap();
    let err = store.get_batch(&[&d_id, &missing_id]).unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)), "got {err:?}");
    assert!(!cache.contains_key(&d_id));
    assert!(!cache.contains_key(&missing_id));
}

#[test]
fn listing_defers_device_key_and_trust_store_until_needed() {
    use std::cell::Cell;

    use pqvcs_kernel::record::op_type;

    use super::Listing;
    use crate::ops::test_support::{fixture, init};
    use crate::ops::IndexedOp;
    use crate::term::Presentation;

    let mut f = fixture();
    let _first = init(&mut f);
    let device_key = f.device.key().key_id();
    let find_you_calls = Cell::new(0usize);

    let mut listing = Listing::open_with_store_and_presentation(
        &f.repo,
        f.repo.store(),
        &f.idx,
        |_| {
            find_you_calls.set(find_you_calls.get().saturating_add(1));
            Some(device_key)
        },
        Presentation::plain(),
    )
    .unwrap();

    // Opening a Listing must not eagerly invoke `find_you` or load `TrustStore`.
    assert_eq!(find_you_calls.get(), 0);
    assert!(listing.you.get().is_none());
    assert!(listing.trust.get().is_none());

    // Formatting an agent operation must not load `you` or `trust`.
    let base_op = f.idx.ops().first().unwrap().clone();
    let agent_op = IndexedOp {
        run: Some(vec![0xab; 16]),
        op_type: op_type::SNAPSHOT,
        ..base_op.clone()
    };
    let agent_label = listing.signer(&agent_op);
    assert!(
        agent_label.starts_with("agent abababab"),
        "unexpected agent signer label: {agent_label}"
    );
    assert_eq!(find_you_calls.get(), 0);
    assert!(listing.you.get().is_none());
    assert!(listing.trust.get().is_none());

    // Formatting a human operation lazily loads `you` and `trust` once.
    let human_label = listing.signer(&base_op);
    assert!(
        human_label.starts_with("you "),
        "unexpected human signer label: {human_label}"
    );
    assert_eq!(find_you_calls.get(), 1);
    assert_eq!(listing.you(), Some(&device_key));
    assert!(listing.trust.get().is_some());

    // Subsequent calls reuse cached OnceCell values without re-invoking `find_you`.
    let _ = listing.signer(&base_op);
    let _ = listing.trust();
    assert_eq!(find_you_calls.get(), 1);
}

#[test]
fn pure_working_copy_revset_and_cli_template_alias_detection() {
    use super::prefs::{cli_template_may_use_alias, is_pure_working_copy_revset};

    for pure in [
        "@", " @ ", "@-", "@--", "@~1", "@~12", "@^", "@^2", "@-~2^1",
    ] {
        assert!(
            is_pure_working_copy_revset(pure),
            "expected '{pure}' to be treated as pure working-copy revset"
        );
    }
    for non_pure in [
        "",
        "@~",
        "@~abc",
        "@~999999999999999999999999999999999",
        "@^999999999999999999999999999999999",
        "main",
        "my_alias",
        "@..main",
        "ancestors(@)",
        "mine()",
        "ws@",
    ] {
        assert!(
            !is_pure_working_copy_revset(non_pure),
            "expected '{non_pure}' to allow revset alias lookup"
        );
    }

    let too_long = "a".repeat(65);
    for no_alias in [
        "oneline",
        "compact",
        "detailed",
        "full",
        "{change_id}\\n",
        r#"separate(" ", change_id, description)"#,
        "foo bar",
        "",
        "-bad",
        too_long.as_str(),
    ] {
        assert!(
            !cli_template_may_use_alias(no_alias),
            "expected '{no_alias}' to skip template alias lookup"
        );
    }
    for maybe_alias in ["my_tpl", "custom-1", "a"] {
        assert!(
            cli_template_may_use_alias(maybe_alias),
            "expected '{maybe_alias}' to check template aliases"
        );
    }
}

#[test]
fn lazy_find_you_skips_limit_zero_and_non_signer_templates_and_runs_once_for_signer_or_mine() {
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    use super::super::diff::{PatchRenderMode, WhitespaceOptions};
    use super::{Listing, LogFormat, RevisionQuery};
    use crate::ops::record;
    use crate::ops::test_support::{fixture, init};
    use crate::prefs::LogTemplate;

    let mut f = fixture();
    let first = init(&mut f);
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let second_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![first],
        predecessors: Vec::new(),
        tree: empty_tree,
        description: b"second commit".to_vec(),
        time: 20_000,
    };
    let second = f
        .repo
        .store()
        .put(&second_change.encode().unwrap())
        .unwrap();
    let view = View::new(second.clone(), vec![(b"main".to_vec(), second.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&second),
        None,
    )
    .unwrap();
    let device_key_id = f.device.key().key_id();

    let base_query = |limit: usize, revision: Option<&'static str>| RevisionQuery {
        limit,
        revision,
        revset_aliases: None,
        all: false,
        no_graph: true,
        format: LogFormat::Text,
        render_options: RenderOptions::ascii_plain(),
        grep: None,
        diff_filter: None,
        author: None,
        template: None,
        since_ms: None,
        until_ms: None,
        stat: false,
        name_status: false,
        patch: false,
        no_patch: false,
        patch_mode: PatchRenderMode::Raw,
        whitespace: WhitespaceOptions::default(),
        reverse: false,
        follow: false,
        find_renames: None,
        show_signature: false,
        json: false,
        paths: &[],
        line_ranges: &[],
    };

    // 1. `-n 0` (text and JSON) must not invoke `find_you`.
    let calls = Cell::new(0usize);
    let mut listing = Listing::open(&f.repo, &f.idx, |_| {
        calls.set(calls.get() + 1);
        Some(device_key_id)
    })
    .unwrap();
    assert_eq!(
        calls.get(),
        0,
        "Listing::open must not eagerly call find_you"
    );
    let _ = listing.revisions(&base_query(0, None)).unwrap();
    let mut json_zero = base_query(0, Some("@"));
    json_zero.json = true;
    let _ = listing.revisions(&json_zero).unwrap();
    assert_eq!(calls.get(), 0, "-n 0 must not invoke find_you");

    // 2. Templates without `{signer}` (`{change_id}\n` and `oneline`) must not invoke `find_you`.
    let empty_aliases = BTreeMap::new();
    let change_id_tpl = LogTemplate::resolve_cli("{change_id}\\n", &empty_aliases).unwrap();
    let mut q_tpl = base_query(10, None);
    q_tpl.template = Some(&change_id_tpl);
    let rendered = listing.revisions(&q_tpl).unwrap();
    assert!(rendered.lines().count() >= 2);
    assert_eq!(
        calls.get(),
        0,
        "template without {{signer}} must not invoke find_you"
    );

    let oneline_tpl = LogTemplate::resolve_cli("oneline", &empty_aliases).unwrap();
    let mut q_oneline = base_query(10, None);
    q_oneline.template = Some(&oneline_tpl);
    let _ = listing.revisions(&q_oneline).unwrap();
    assert_eq!(
        calls.get(),
        0,
        "oneline preset without {{signer}} must not invoke find_you"
    );

    // 3. Template with `{signer}` invokes `find_you` exactly once across multiple revisions.
    let signer_tpl = LogTemplate::resolve_cli("{signer}", &empty_aliases).unwrap();
    let mut q_signer = base_query(10, None);
    q_signer.template = Some(&signer_tpl);
    let signer_out = listing.revisions(&q_signer).unwrap();
    assert!(signer_out.contains("you "), "got: {signer_out}");
    assert_eq!(
        calls.get(),
        1,
        "template with {{signer}} must invoke find_you exactly once"
    );

    // 4. `mine()` revset invokes `find_you` exactly once even with a non-signer template.
    let mine_calls = Cell::new(0usize);
    let mut mine_listing = Listing::open(&f.repo, &f.idx, |_| {
        mine_calls.set(mine_calls.get() + 1);
        Some(device_key_id)
    })
    .unwrap();
    let mut q_mine = base_query(10, Some("mine()"));
    q_mine.template = Some(&change_id_tpl);
    let mine_out = mine_listing.revisions(&q_mine).unwrap();
    assert!(mine_out.lines().count() >= 2);
    assert_eq!(
        mine_calls.get(),
        1,
        "mine() revset must invoke find_you exactly once"
    );

    // 5. `open_local_trust` pre-populates `you` as None and fails immediately on corrupt local trust.
    let local_listing = Listing::open_local_trust(&f.repo, &f.idx).unwrap();
    assert_eq!(local_listing.you(), None);
    std::fs::write(f.repo.dir().join("key-trust"), b"not valid trust\n").unwrap();
    assert!(
        Listing::open_local_trust(&f.repo, &f.idx).is_err(),
        "open_local_trust must still fail immediately on corrupt repo-local key-trust"
    );
}

#[test]
fn log_skips_preferences_when_unused_and_honors_configured_defaults_and_aliases() {
    use pqvcs_cli_runtime::run_context::OutputBuffer;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    use super::super::diff::DiffWhitespaceArgs;
    use super::super::RunContext;
    use super::{log, LogArgs, LogFormat};
    use crate::env::EnvGuard;
    use crate::ops::record;
    use crate::ops::test_support::{fixture, init};
    use crate::term::Presentation;

    let mut f = fixture();
    let first = init(&mut f);
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let first_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![first],
        predecessors: Vec::new(),
        tree: empty_tree.clone(),
        description: b"alpha-rev".to_vec(),
        time: 10_000,
    };
    let first_rev = f.repo.store().put(&first_change.encode().unwrap()).unwrap();
    let second_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![first_rev.clone()],
        predecessors: Vec::new(),
        tree: empty_tree,
        description: b"beta-rev".to_vec(),
        time: 20_000,
    };
    let second_rev = f
        .repo
        .store()
        .put(&second_change.encode().unwrap())
        .unwrap();
    let view = View::new(
        second_rev.clone(),
        vec![(b"main".to_vec(), second_rev.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        &[first_rev, second_rev],
        None,
    )
    .unwrap();

    let repo_root = f.repo.root().to_path_buf();
    let prefs_path = f.repo.dir().join("preferences");
    let config_dir = repo_root.join(".test-config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let _repo_dir = f._dir;
    drop(f.repo);

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &config_dir);

    let default_args = || LogArgs {
        count: Some(1),
        ops: false,
        revision: None,
        all: false,
        no_graph: true,
        graph_style: GraphStyleArg::Auto,
        format: LogFormat::Text,
        grep: None,
        pickaxe: None,
        diff_regex: None,
        author: None,
        template: None,
        op_type: None,
        since: None,
        until: None,
        stat: false,
        name_status: false,
        patch: false,
        no_patch: false,
        line_ranges: Vec::new(),
        reverse: false,
        follow: false,
        find_renames: None,
        show_signature: false,
        whitespace: DiffWhitespaceArgs::default(),
        paths: Vec::new(),
    };

    let run_log = |args: &LogArgs, json: bool| -> Result<String, crate::error::CliError> {
        let stdout = OutputBuffer::new();
        let stderr = OutputBuffer::new();
        let ctx = RunContext::resolve_from(&repo_root, &[], None)
            .unwrap()
            .with_presentation(Presentation::plain())
            .with_output_buffers(stdout.clone(), stderr)
            .with_json(json);
        log(args, &ctx)?;
        Ok(String::from_utf8(stdout.take_bytes()).unwrap())
    };

    // Write a corrupt repo-local preferences file: any path that loads
    // preferences will fail immediately.
    std::fs::write(&prefs_path, b"corrupt-line-without-equals\n").unwrap();

    // 1. `--all --json` skips preferences completely.
    let mut args = default_args();
    args.all = true;
    let out = run_log(&args, true).expect("--all --json must skip preference loading");
    assert!(out.contains("beta-rev"), "got: {out}");

    // 2. `-r @ --json` and `-r @- --json` skip preferences completely.
    let mut args = default_args();
    args.revision = Some("@".to_owned());
    let out = run_log(&args, true).expect("-r @ --json must skip preference loading");
    assert!(out.contains("beta-rev"), "got: {out}");

    let mut args = default_args();
    args.revision = Some("@-".to_owned());
    let out = run_log(&args, true).expect("-r @- --json must skip preference loading");
    assert!(out.contains("alpha-rev"), "got: {out}");

    // 3. Literal `-T '{change_id}\n'` and built-in `-T oneline` with `-r @` or `--all` skip preferences.
    let mut args = default_args();
    args.revision = Some("@".to_owned());
    args.template = Some("{change_id}\\n".to_owned());
    let out = run_log(&args, false).expect("-r @ -T literal must skip preference loading");
    assert!(!out.trim().is_empty());

    let mut args = default_args();
    args.all = true;
    args.template = Some("oneline".to_owned());
    let out = run_log(&args, false).expect("--all -T oneline must skip preference loading");
    assert!(out.contains("beta-rev"), "got: {out}");

    // 4. Paths that genuinely need preferences still load them (and fail on corrupt prefs).
    let mut args = default_args();
    args.revision = Some("prev".to_owned());
    assert!(
        run_log(&args, true).is_err(),
        "non-symbol revset must load preferences for revset aliases"
    );

    let mut args = default_args();
    args.revision = Some("@".to_owned());
    args.template = Some("desc-only".to_owned());
    assert!(
        run_log(&args, false).is_err(),
        "bare template alias candidate must load preferences"
    );

    let args = default_args();
    assert!(
        run_log(&args, false).is_err(),
        "default log without -r/--all/-T must load preferences"
    );

    // 5. Replace with valid preferences and verify defaults and aliases still work.
    std::fs::write(
        &prefs_path,
        b"log.default_revset = @-\nrevset-alias.prev = @-\nlog.template = {description}\ntemplate-alias.desc-only = {description}\n",
    )
    .unwrap();

    let args = default_args();
    let out = run_log(&args, false)
        .expect("default log should honor log.default_revset and log.template");
    assert_eq!(out.trim(), "alpha-rev");

    let mut args = default_args();
    args.revision = Some("prev".to_owned());
    let out = run_log(&args, true).expect("revset alias should resolve");
    assert!(out.contains("alpha-rev"), "got: {out}");

    let mut args = default_args();
    args.revision = Some("@".to_owned());
    args.template = Some("desc-only".to_owned());
    let out = run_log(&args, false).expect("template alias should resolve");
    assert_eq!(out.trim(), "beta-rev");
}
