use pqvcs_cli_git::git::{colocate, mapping};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use super::{
    base_query, fixture, init, log, op_type, record, revision_with_tree, store_commit, view,
    Fixture, GitSyncRecord, GraphStyleArg, HeadState, Listing, LogArgs, LogFormat, LogTemplate,
    ObjectId, Origin, RevisionQuery, RunContext, FORMAT,
};

fn setup_large_single_sync_colocated_fixture(commit_count: usize) -> (Fixture, Vec<ObjectId>) {
    let mut f = fixture();
    let _wc = init(&mut f);
    let empty_tree_bytes = pqvcs_kernel::history::Tree::new(vec![])
        .unwrap()
        .encode()
        .unwrap();
    let empty_tree = f.repo.store().put(&empty_tree_bytes).unwrap();

    let mut parent_rev: Option<ObjectId> = None;
    let mut parent_git: Option<pqvcs_kernel::git::GitId> = None;
    let mut batch_commits = Vec::with_capacity(commit_count);
    let mut batch_revs = Vec::with_capacity(commit_count);

    for i in 0..commit_count {
        let desc = format!("imported commit {i:04}");
        let rev = revision_with_tree(
            &f.repo,
            parent_rev.clone().into_iter().collect(),
            empty_tree.clone(),
            desc.as_bytes(),
            1_000_000 + (i as u64) * 1_000,
        );
        let mut body = String::from("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
        if let Some(pg) = &parent_git {
            body.push_str(&format!("parent {}\n", hex::encode(pg.bytes())));
        }
        let author = if i == commit_count - 1 {
            "Target Author <target@example.invalid>"
        } else {
            "Other Author <other@example.invalid>"
        };
        body.push_str(&format!(
            "author {author} {} +0000\n\
             committer Committer {i} <committer{i}@example.invalid> {} +0000\n\n\
             {desc}\n",
            1_000 + i,
            1_000 + i
        ));
        let (git, commit_id) = store_commit(&f, &rev, body.into_bytes(), Origin::Observed);
        parent_rev = Some(rev.clone());
        parent_git = Some(git);
        batch_commits.push(commit_id);
        batch_revs.push(rev);
    }

    let head_rev = parent_rev.unwrap();
    let head_git = parent_git.unwrap();
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), head_git.clone()),
            (b"refs/remotes/origin/main".to_vec(), head_git),
        ],
        batch_commits,
        batch_revs.clone(),
    )
    .unwrap();
    let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    let imported_view = view(&head_rev, Some(&head_rev));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &imported_view,
        std::slice::from_ref(&sync_id),
        None,
    )
    .unwrap();

    // Mark repository as colocated with `.ord/git/config` and warm v3 cache.
    let bridge_dir = f.repo.dir().join("git");
    std::fs::create_dir_all(&bridge_dir).unwrap();
    std::fs::create_dir_all(f.repo.root().join(".git")).unwrap();
    colocate::write_config(
        &bridge_dir,
        &colocate::BridgeConfig {
            object_format: FORMAT,
        },
    )
    .unwrap();
    let _ = mapping::load(&f.repo, &f.idx).unwrap();
    (f, batch_revs)
}

#[test]
fn warm_v3_bounded_log_performs_zero_full_cache_reads_and_matches_corrupt_or_missing_fallback() {
    let (f, _revs) = setup_large_single_sync_colocated_fixture(120);
    let cache_path = mapping::cache_path(&f.repo);
    let good_cache = std::fs::read(&cache_path).expect("v3 mapping-cache should exist");
    assert_eq!(&good_cache[..8], b"ORDMAP\x00\x03");

    let run_log = |no_graph: bool, template: Option<&LogTemplate>| -> String {
        let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        listing
            .revisions(&RevisionQuery {
                no_graph,
                template,
                ..base_query(10)
            })
            .unwrap()
    };

    // 1. Warm v3 cache: graph log -n 10 performs 0 full cache reads, 1 header read, and
    //    only touched index pages.
    mapping::reset_cache_read_counts();
    let warm_graph = run_log(false, None);
    assert_eq!(mapping::full_cache_read_count(), 0);
    assert_eq!(mapping::header_cache_read_count(), 1);
    assert!(mapping::page_cache_read_count() > 0);
    assert!(warm_graph.contains("[origin/main]"), "{warm_graph}");
    assert!(warm_graph.contains("Target Author"), "{warm_graph}");

    // 2. Warm v3 cache: template with {git} {git_author} {git_committer} performs 0 full reads.
    let tpl = LogTemplate::parse("{git} {git_author} {git_committer}").unwrap();
    mapping::reset_cache_read_counts();
    let warm_tpl = run_log(true, Some(&tpl));
    assert_eq!(mapping::full_cache_read_count(), 0);
    assert_eq!(mapping::header_cache_read_count(), 1);

    // 3. Corrupted data page falls back cleanly (read-only) with byte-for-byte identical output.
    let mut corrupt_page = good_cache.clone();
    let mid_body = corrupt_page.len() - 10;
    corrupt_page[mid_body] ^= 0xff;
    std::fs::write(&cache_path, &corrupt_page).unwrap();
    let corrupt_graph = run_log(false, None);
    let corrupt_tpl = run_log(true, Some(&tpl));
    assert_eq!(corrupt_graph, warm_graph);
    assert_eq!(corrupt_tpl, warm_tpl);
    assert_eq!(std::fs::read(&cache_path).unwrap(), corrupt_page);

    // 4. Missing cache falls back cleanly (read-only) with byte-for-byte identical output.
    std::fs::remove_file(&cache_path).unwrap();
    let missing_graph = run_log(false, None);
    let missing_tpl = run_log(true, Some(&tpl));
    assert_eq!(missing_graph, warm_graph);
    assert_eq!(missing_tpl, warm_tpl);
    assert!(
        !cache_path.exists(),
        "read-only ord log must not recreate deleted mapping-cache"
    );
}

#[test]
fn streaming_author_filter_does_not_retain_raw_commit_payloads_or_non_matching_identities() {
    let (f, _revs) = setup_large_single_sync_colocated_fixture(100);
    let cache_path = mapping::cache_path(&f.repo);
    let cache_before = std::fs::read(&cache_path).unwrap();

    mapping::reset_cache_read_counts();
    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    let out = listing
        .revisions(&RevisionQuery {
            no_graph: false,
            author: Some("target@example.invalid"),
            ..base_query(usize::MAX)
        })
        .unwrap();
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.contains("imported commit 0099"), "{out}");
    assert_eq!(mapping::full_cache_read_count(), 0);
    assert!(
        listing.git_object_cache.is_empty(),
        "streaming ord log --author must not retain raw GitCommitRecord payloads"
    );
    assert!(
        listing.observed_identities.is_empty(),
        "streaming ord log --author must not retain non-matching or emitted ObservedIdentity entries"
    );
    assert_eq!(std::fs::read(&cache_path).unwrap(), cache_before);
}

#[test]
fn colocated_text_log_staleness_check_skips_full_mapping_cache_decode() {
    let (f, _revs) = setup_large_single_sync_colocated_fixture(80);
    let cache_path = mapping::cache_path(&f.repo);
    let cache_before = std::fs::read(&cache_path).unwrap();
    let repo_root = f.repo.root().to_path_buf();
    let _keep_dir = f._dir;
    drop(f.repo);

    let stdout = pqvcs_cli_runtime::run_context::OutputBuffer::new();
    let stderr = pqvcs_cli_runtime::run_context::OutputBuffer::new();
    let ctx = RunContext::resolve_from(&repo_root, &[], None)
        .unwrap()
        .with_output_buffers(stdout.clone(), stderr.clone());
    let args = LogArgs {
        count: Some(10),
        ops: false,
        revision: None,
        all: false,
        no_graph: false,
        graph_style: GraphStyleArg::Ascii,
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
        whitespace: crate::commands::diff::DiffWhitespaceArgs::default(),
        no_patch: false,
        line_ranges: vec![],
        reverse: false,
        follow: false,
        find_renames: None,
        show_signature: false,
        ..LogArgs::default()
    };

    mapping::reset_cache_read_counts();
    log(&args, &ctx).unwrap();
    assert_eq!(
        mapping::full_cache_read_count(),
        0,
        "colocated `ord log -n 10` (including staleness check) must perform 0 full cache reads"
    );
    assert!(mapping::header_cache_read_count() >= 1);
    let text = String::from_utf8(stdout.take_bytes()).unwrap();
    assert_eq!(text.lines().count(), 10, "{text}");
    assert!(text.contains("[origin/main]"), "{text}");
    assert_eq!(std::fs::read(&cache_path).unwrap(), cache_before);
}

#[test]
fn listing_git_lookups_do_not_hydrate_lazy_opindex() {
    let mut f = fixture();
    let wc = init(&mut f);
    let (ro, _) = pqvcs_cli_core::ops::OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro.is_full_index_loaded());

    let mut listing = Listing::open(&f.repo, &ro, |_| None).unwrap();
    assert!(listing.git_remote_branches().unwrap().is_empty());
    assert!(!ro.is_full_index_loaded());
    assert_eq!(listing.git_for_revision(&wc).unwrap(), None);
    assert!(!ro.is_full_index_loaded());
}
