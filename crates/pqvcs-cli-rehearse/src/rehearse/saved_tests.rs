use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use pqvcs_kernel::crypto::keys::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::git_probe::{GitAccess, Resolved};
use super::inventory::render_id;
use super::saved::{load_and_verify_rehearsal_wave, RehearsalVerifier, VerifiedHead};
use super::types::Source;
use crate::display::escape;
use crate::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use pqvcs_cli_core::keys::Signer;

struct SavedTestRepo {
    dir: PathBuf,
    repo: Repo,
    idx: OpIndex,
    device: Signer,
}

impl SavedTestRepo {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-rehearse-saved-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
        Self {
            dir,
            repo,
            idx,
            device,
        }
    }

    fn init_git(&self) -> LooseWriter {
        let status = std::process::Command::new("git")
            .args(["init", "--quiet", "--template=", "-b", "main"])
            .current_dir(&self.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &self.dir)
            .status()
            .expect("git init");
        assert!(status.success());
        crate::git::colocate::colocate(&self.repo).unwrap();
        LooseWriter::new(self.dir.join(".git").join("objects"), ObjectFormat::Sha1)
    }

    fn write_git_ref(&self, ref_name: &str, commit_hex: &str) {
        let path = self.dir.join(".git").join(ref_name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, format!("{commit_hex}\n")).unwrap();
    }

    fn put_ord_change(&self, tree: &ObjectId, parents: Vec<ObjectId>, desc: &str) -> ObjectId {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents,
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: desc.as_bytes().to_vec(),
            time: 1_700_000_000,
        };
        self.repo
            .store()
            .put(&change.encode().unwrap())
            .expect("put change")
    }

    fn record_view(
        &mut self,
        wc: ObjectId,
        branches: Vec<(Vec<u8>, ObjectId)>,
        workspaces: Vec<(Vec<u8>, ObjectId)>,
    ) {
        let init_view = View::new(wc.clone(), Vec::new()).unwrap();
        record(
            &self.repo,
            &mut self.idx,
            &self.device,
            op_type::INIT,
            &init_view,
            std::slice::from_ref(&wc),
            None,
        )
        .expect("record init");

        let view = View::new_with_workspaces(wc, branches, Vec::new(), workspaces).unwrap();
        record(
            &self.repo,
            &mut self.idx,
            &self.device,
            op_type::BRANCH,
            &view,
            &[],
            None,
        )
        .expect("record view");
    }
}

impl Drop for SavedTestRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_git_commit(writer: &LooseWriter, tree_hex: &[u8], parents: &[&str], msg: &str) -> String {
    let mut body = format!("tree {}\n", hex::encode(tree_hex));
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(
        "author Test <test@ord.invalid> 1700000000 +0000\n\
         committer Test <test@ord.invalid> 1700000000 +0000\n\n",
    );
    body.push_str(msg);
    body.push('\n');
    let id = writer
        .write(GitObjectType::Commit, body.as_bytes())
        .unwrap();
    hex::encode(id.bytes())
}

struct ScaleFixture {
    tmp: SavedTestRepo,
    base_tree: ObjectId,
    base_rev: ObjectId,
    ord_branches: Vec<(String, ObjectId)>,
    git_refs: Vec<(String, String)>,
}

fn build_scale_fixture(label: &str, ord_count: usize, git_count: usize) -> ScaleFixture {
    let mut tmp = SavedTestRepo::new(label);
    let empty_tree = tmp
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let base_rev = tmp.put_ord_change(&empty_tree, Vec::new(), "base");

    let mut branches = vec![(b"main".to_vec(), base_rev.clone())];
    let mut ord_branches = Vec::with_capacity(ord_count);
    for i in 0..ord_count {
        let name = format!("ord-branch-{i:03}");
        let rev = tmp.put_ord_change(&empty_tree, vec![base_rev.clone()], &name);
        branches.push((name.as_bytes().to_vec(), rev.clone()));
        ord_branches.push((name, rev));
    }
    tmp.record_view(base_rev.clone(), branches, Vec::new());

    let writer = tmp.init_git();
    let blob = writer.write(GitObjectType::Blob, b"base\n").unwrap();
    let tree_bytes = tree_body(&[GitTreeEntry {
        mode: 0o100644,
        name: b"base.txt".to_vec(),
        id: blob,
    }])
    .unwrap();
    let git_tree_id = writer.write(GitObjectType::Tree, &tree_bytes).unwrap();
    let git_base = write_git_commit(&writer, git_tree_id.bytes(), &[], "git-base");
    tmp.write_git_ref("refs/heads/main", &git_base);

    let mut git_refs = Vec::with_capacity(git_count);
    for i in 0..git_count {
        let ref_name = format!("refs/heads/git-branch-{i:03}");
        let commit = write_git_commit(&writer, git_tree_id.bytes(), &[&git_base], &ref_name);
        tmp.write_git_ref(&ref_name, &commit);
        git_refs.push((ref_name, commit));
    }
    writer.flush().unwrap();

    ScaleFixture {
        tmp,
        base_tree: empty_tree,
        base_rev,
        ord_branches,
        git_refs,
    }
}

#[test]
fn verifier_caches_view_git_refs_and_ord_heads_for_100_ord_and_100_git_candidates() {
    let fx = build_scale_fixture("scale-100", 100, 100);
    let git = GitAccess::open(&fx.tmp.repo);
    let hash_alg = fx.tmp.repo.config().hash;
    let base_head = render_id(&fx.base_rev);

    // 1. `verify_head` + `resolve_head_to_ord_rev` path (used by `load_and_verify_rehearsal_wave`).
    let mut verifier = RehearsalVerifier::new(&fx.tmp.repo, &fx.tmp.idx, &git, hash_alg);
    let verified_base = verifier.verify_head(None, &base_head, "base").unwrap();
    assert_eq!(verified_base, VerifiedHead::Ord(fx.base_rev.clone()));
    assert_eq!(
        verifier
            .resolve_head_to_ord_rev(&base_head, "base")
            .unwrap(),
        fx.base_rev
    );

    for (branch_name, rev) in &fx.ord_branches {
        let head = render_id(rev);
        let verified = verifier
            .verify_head(Some((Source::OrdBranch, branch_name)), &head, "wave member")
            .unwrap();
        assert_eq!(verified, VerifiedHead::Ord(rev.clone()));
        let resolved = verifier
            .resolve_head_to_ord_rev(&head, branch_name)
            .unwrap();
        assert_eq!(&resolved, rev);
    }

    for (ref_name, oid) in &fx.git_refs {
        let verified = verifier
            .verify_head(Some((Source::GitRef, ref_name)), oid, "candidate")
            .unwrap();
        assert_eq!(verified, VerifiedHead::Git);
    }

    let stats = verifier.stats();
    assert_eq!(stats.view_loads, 1);
    assert_eq!(stats.git_list_refs_calls, 1);
    assert_eq!(stats.git_resolve_calls, 0);
    assert_eq!(stats.ord_store_gets, 101);
    assert_eq!(stats.ord_change_decodes, 101);
    assert_eq!(stats.head_digests_computed, 0);

    // 2. `verify_and_digest_head` path (used by `package::build`).
    let mut digest_verifier = RehearsalVerifier::new(&fx.tmp.repo, &fx.tmp.idx, &git, hash_alg);
    let base_digest = digest_verifier
        .verify_and_digest_head(None, &base_head, "base")
        .unwrap();
    let expected_base_raw = fx.tmp.repo.store().get(&fx.base_rev).unwrap();
    assert_eq!(
        base_digest,
        format!(
            "{}:{}",
            hash_alg.name(),
            hex::encode(hash_alg.digest(&expected_base_raw))
        )
    );

    for (branch_name, rev) in &fx.ord_branches {
        let head = render_id(rev);
        let digest = digest_verifier
            .verify_and_digest_head(
                Some((Source::OrdBranch, branch_name)),
                &head,
                "conflicting candidate",
            )
            .unwrap();
        let raw = fx.tmp.repo.store().get(rev).unwrap();
        assert_eq!(
            digest,
            format!("{}:{}", hash_alg.name(), hex::encode(hash_alg.digest(&raw)))
        );
    }

    for (ref_name, oid) in &fx.git_refs {
        let digest = digest_verifier
            .verify_and_digest_head(
                Some((Source::GitRef, ref_name)),
                oid,
                "conflicting candidate",
            )
            .unwrap();
        let GitAccess::Ready(ctx) = &git else {
            panic!("expected ready GitCtx");
        };
        let raw = ctx.read_commit_body(oid).unwrap();
        assert_eq!(
            digest,
            format!("{}:{}", hash_alg.name(), hex::encode(hash_alg.digest(&raw)))
        );
    }

    let dstats = digest_verifier.stats();
    assert_eq!(dstats.view_loads, 1);
    assert_eq!(dstats.git_list_refs_calls, 1);
    assert_eq!(dstats.git_resolve_calls, 0);
    assert_eq!(dstats.ord_store_gets, 101);
    assert_eq!(dstats.ord_change_decodes, 101);
    assert_eq!(dstats.head_digests_computed, 201);

    // Re-verifying the same Ord and Git heads reuses cached digests without extra reads/hashes.
    let repeat_ord = digest_verifier
        .verify_and_digest_head(None, &base_head, "base")
        .unwrap();
    assert_eq!(repeat_ord, base_digest);
    let repeat_git = digest_verifier
        .verify_and_digest_head(
            Some((Source::GitRef, &fx.git_refs[0].0)),
            &fx.git_refs[0].1,
            "candidate",
        )
        .unwrap();
    assert!(repeat_git.starts_with(hash_alg.name()));
    assert_eq!(digest_verifier.stats(), dstats);
}

#[test]
fn non_standard_git_ref_falls_back_to_resolve_with_exact_messages() {
    let fx = build_scale_fixture("git-fallback", 1, 2);
    let (ref0, oid0) = &fx.git_refs[0];
    let (_, oid1) = &fx.git_refs[1];

    // Add a lightweight tag (not returned by `list_refs`, which queries `refs/heads` and `refs/remotes`).
    fx.tmp.write_git_ref("refs/tags/v1.0", oid0);

    let git = GitAccess::open(&fx.tmp.repo);
    let hash_alg = fx.tmp.repo.config().hash;
    let mut verifier = RehearsalVerifier::new(&fx.tmp.repo, &fx.tmp.idx, &git, hash_alg);

    // Standard branch ref hits the `list_refs()` cache with zero `resolve` calls.
    assert_eq!(
        verifier
            .verify_head(Some((Source::GitRef, ref0)), oid0, "candidate")
            .unwrap(),
        VerifiedHead::Git
    );
    assert_eq!(verifier.stats().git_list_refs_calls, 1);
    assert_eq!(verifier.stats().git_resolve_calls, 0);

    // Tag ref and short branch name both miss the cache and fall back to `GitCtx::resolve`.
    assert_eq!(
        verifier
            .verify_head(Some((Source::GitRef, "refs/tags/v1.0")), oid0, "candidate")
            .unwrap(),
        VerifiedHead::Git
    );
    assert_eq!(
        verifier
            .verify_head(Some((Source::GitRef, "git-branch-000")), oid0, "candidate")
            .unwrap(),
        VerifiedHead::Git
    );
    assert_eq!(verifier.stats().git_list_refs_calls, 1);
    assert_eq!(verifier.stats().git_resolve_calls, 2);

    // Moved tag ref produces the exact drift refusal message.
    let moved_err = verifier
        .verify_head(Some((Source::GitRef, "refs/tags/v1.0")), oid1, "candidate")
        .unwrap_err()
        .to_string();
    assert_eq!(
        moved_err,
        format!(
            "refusing stale rehearsal: candidate Git ref 'refs/tags/v1.0' moved (pinned '{oid1}', local '{oid0}')"
        )
    );

    // Missing non-standard ref produces the exact not-found refusal message.
    let missing_err = verifier
        .verify_head(
            Some((Source::GitRef, "refs/tags/missing")),
            oid0,
            "candidate",
        )
        .unwrap_err()
        .to_string();
    assert_eq!(
        missing_err,
        "refusing stale rehearsal: candidate Git ref 'refs/tags/missing' no longer exists locally"
    );
}

#[test]
fn ord_branch_and_workspace_drift_and_error_messages_match() {
    let mut tmp = SavedTestRepo::new("ord-drift");
    let empty_tree = tmp
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let base_rev = tmp.put_ord_change(&empty_tree, Vec::new(), "base");
    let branch_rev = tmp.put_ord_change(&empty_tree, vec![base_rev.clone()], "branch");
    let ws_rev = tmp.put_ord_change(&empty_tree, vec![base_rev.clone()], "ws");
    tmp.record_view(
        base_rev.clone(),
        vec![
            (b"main".to_vec(), base_rev.clone()),
            (b"feat".to_vec(), branch_rev.clone()),
        ],
        vec![(b"agent-a".to_vec(), ws_rev.clone())],
    );

    let git = GitAccess::open(&tmp.repo);
    let hash_alg = tmp.repo.config().hash;
    let mut verifier = RehearsalVerifier::new(&tmp.repo, &tmp.idx, &git, hash_alg);

    // Matching workspace succeeds.
    assert_eq!(
        verifier
            .verify_head(
                Some((Source::OrdWorkspace, "agent-a")),
                &render_id(&ws_rev),
                "candidate",
            )
            .unwrap(),
        VerifiedHead::Ord(ws_rev.clone())
    );

    // Default workspace is excluded from secondary workspace lookup.
    let default_ws_err = verifier
        .verify_head(
            Some((Source::OrdWorkspace, "default")),
            &render_id(&base_rev),
            "candidate",
        )
        .unwrap_err()
        .to_string();
    assert_eq!(
        default_ws_err,
        "refusing stale rehearsal: candidate ord workspace 'default' no longer exists locally"
    );

    // Moved branch & workspace messages.
    let moved_branch = verifier
        .verify_head(
            Some((Source::OrdBranch, "feat")),
            &render_id(&base_rev),
            "wave member",
        )
        .unwrap_err()
        .to_string();
    assert_eq!(
        moved_branch,
        format!(
            "refusing stale rehearsal: wave member ord branch 'feat' moved (pinned '{}', local '{}')",
            render_id(&base_rev),
            render_id(&branch_rev)
        )
    );

    let moved_ws = verifier
        .verify_head(
            Some((Source::OrdWorkspace, "agent-a")),
            &render_id(&base_rev),
            "candidate",
        )
        .unwrap_err()
        .to_string();
    assert_eq!(
        moved_ws,
        format!(
            "refusing stale rehearsal: candidate ord workspace 'agent-a' moved (pinned '{}', local '{}')",
            render_id(&base_rev),
            render_id(&ws_rev)
        )
    );

    // Non-Ord head on OrdBranch produces the exact JSON validation message.
    let bad_head = verifier
        .verify_head(
            Some((Source::OrdBranch, "feat")),
            "0123456789abcdef0123456789abcdef01234567",
            "candidate",
        )
        .unwrap_err()
        .to_string();
    assert_eq!(
        bad_head,
        "invalid rehearsal JSON: candidate 'feat' must pin an ord revision id, got '0123456789abcdef0123456789abcdef01234567'"
    );

    // Valid ObjectId pointing to a Tree (not a Change) fails with unreadable change error.
    let not_change_err = verifier
        .verify_head(None, &render_id(&empty_tree), "base")
        .unwrap_err()
        .to_string();
    assert!(
        not_change_err.starts_with(&format!(
            "refusing stale rehearsal: base revision '{}' is not a readable change:",
            render_id(&empty_tree)
        )),
        "unexpected error: {not_change_err}"
    );

    // Only one `load_view` call was needed across all Ord branch/workspace checks.
    assert_eq!(verifier.stats().view_loads, 1);
}

#[test]
fn load_and_verify_rehearsal_wave_strict_mode_with_100_ord_and_100_git_candidates() {
    let fx = build_scale_fixture("wave-strict-100", 100, 100);
    let base_head = render_id(&fx.base_rev);
    let base_tree = render_id(&fx.base_tree);

    let mut cand_json = Vec::with_capacity(200);
    let mut wave_members = Vec::with_capacity(100);
    for (idx, (name, rev)) in fx.ord_branches.iter().enumerate() {
        let head = render_id(rev);
        cand_json.push(format!(
            r#"{{"source":"ord-branch","name":"{name}","head":"{head}","availability":"available","state":"rehearsed","reason":null,"conflicts":[]}}"#
        ));
        wave_members.push(format!(r#"{{"index":{idx},"explanation":"disjoint"}}"#));
    }
    for (ref_name, oid) in &fx.git_refs {
        cand_json.push(format!(
            r#"{{"source":"git-ref","name":"{ref_name}","head":"{oid}","availability":"available","state":"rehearsed","reason":null,"conflicts":[]}}"#
        ));
    }

    let plan_json = format!(
        r#"{{
  "schema": "ordinality.cli.v1",
  "ok": true,
  "data": {{
    "schema": "pqvcs/rehearsal/v1",
    "stage": "plan",
    "base": {{ "head": "{base_head}", "tree": "{base_tree}" }},
    "complete": true,
    "incomplete_reason": null,
    "overlay_cap_bytes": 67108864,
    "candidates": [{}],
    "pairs": [],
    "waves": {{
      "real_conflict_waves": 1,
      "file_overlap_waves": 1,
      "waves": [{{
        "wave": 1,
        "members": [{}],
        "verified": true,
        "tree": "{base_tree}"
      }}]
    }}
  }}
}}"#,
        cand_json.join(","),
        wave_members.join(",")
    );

    let plan_path = fx.tmp.dir.join("plan.json");
    fs::write(&plan_path, plan_json).unwrap();

    let verified =
        load_and_verify_rehearsal_wave(&fx.tmp.repo, &fx.tmp.idx, &plan_path, 1, true).unwrap();
    assert_eq!(verified.wave, 1);
    assert_eq!(verified.base_rev, fx.base_rev);
    assert_eq!(verified.base_tree, fx.base_tree);
    assert_eq!(verified.member_revs.len(), 100);
    assert_eq!(verified.expected_tree, fx.base_tree);
}

#[test]
fn benchmark_cached_verifier_outperforms_uncached_baseline() {
    let fx = build_scale_fixture("bench-100", 100, 100);
    let git = GitAccess::open(&fx.tmp.repo);
    let hash_alg = fx.tmp.repo.config().hash;
    let base_head = render_id(&fx.base_rev);

    // Baseline: old per-candidate waterfall (reload + linear scan View, store.get +
    // load_change_from_store + digest, and `ctx.resolve` per Git ref).
    let baseline_start = Instant::now();
    {
        let GitAccess::Ready(ctx) = &git else {
            panic!("expected ready GitCtx");
        };
        for (branch_name, rev) in &fx.ord_branches {
            let head = render_id(rev);
            let current = fx
                .tmp
                .idx
                .current_view()
                .map(|vid| load_view(fx.tmp.repo.store(), vid))
                .transpose()
                .unwrap()
                .and_then(|view| {
                    view.branches()
                        .iter()
                        .find(|(name, _)| escape(name) == *branch_name)
                        .map(|(_, id)| render_id(id))
                });
            assert_eq!(current.as_deref(), Some(head.as_str()));
            let raw = fx.tmp.repo.store().get(rev).unwrap();
            let _ = load_change_from_store(fx.tmp.repo.store(), rev).unwrap();
            let _ = hash_alg.digest(&raw);
            let _ = load_change_from_store(fx.tmp.repo.store(), rev).unwrap();
        }
        for (ref_name, oid) in &fx.git_refs {
            assert_eq!(ctx.resolve(ref_name), Resolved::Oid(oid.clone()));
            let raw = ctx.read_commit_body(oid).unwrap();
            let _ = hash_alg.digest(&raw);
        }
    }
    let baseline_elapsed = baseline_start.elapsed();

    // Cached: single scoped `RehearsalVerifier`.
    let cached_start = Instant::now();
    {
        let mut verifier = RehearsalVerifier::new(&fx.tmp.repo, &fx.tmp.idx, &git, hash_alg);
        let _ = verifier.verify_head(None, &base_head, "base").unwrap();
        for (branch_name, rev) in &fx.ord_branches {
            let head = render_id(rev);
            let _ = verifier
                .verify_head(Some((Source::OrdBranch, branch_name)), &head, "wave member")
                .unwrap();
            let _ = verifier
                .resolve_head_to_ord_rev(&head, branch_name)
                .unwrap();
        }
        for (ref_name, oid) in &fx.git_refs {
            let _ = verifier
                .verify_head(Some((Source::GitRef, ref_name)), oid, "candidate")
                .unwrap();
        }
        let stats = verifier.stats();
        assert_eq!(stats.view_loads, 1);
        assert_eq!(stats.git_list_refs_calls, 1);
        assert_eq!(stats.git_resolve_calls, 0);
        assert_eq!(stats.head_digests_computed, 0);
    }
    let cached_elapsed = cached_start.elapsed();

    eprintln!(
        "rehearsal verification benchmark (100 ord + 100 git): uncached={baseline_elapsed:?}, cached={cached_elapsed:?}"
    );
    assert!(
        cached_elapsed < baseline_elapsed,
        "expected cached verification ({cached_elapsed:?}) to be faster than uncached baseline ({baseline_elapsed:?})"
    );
}
