//! End-to-end integration tests for `ord bundle {export, inspect, import}`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_wire::change_bundle::{
    decode_change_bundle, encode_change_bundle, ChangeBundleBudget, EncodeOptions,
};

use crate::common::{
    agent_signer as build_agent_signer, current_view, key_store, stderr, stdout, OrdHarness,
};

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                if let Ok(bytes) = fs::read(&path) {
                    out.insert(rel, bytes);
                }
            }
        }
    }
    out
}

fn device_signer_file(ord_h: &OrdHarness) -> PathBuf {
    let repo = Repo::open(&ord_h.work(), LockMode::Read).unwrap();
    let keys = key_store(ord_h);
    let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let key_hex = hex::encode(device.key().key_id().as_bytes());
    let path = ord_h.work().join(".ord").join("signers").join(key_hex);
    assert!(path.is_file(), "expected signer file at {}", path.display());
    path
}

fn first_parent_of_wc(ord_h: &OrdHarness) -> String {
    let repo = Repo::open(&ord_h.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents[0].render()
}

fn record_agent_save(
    ord_h: &OrdHarness,
    run: [u8; 16],
    workload: &[u8],
    file_name: &str,
    content: &[u8],
    message: &[u8],
) -> String {
    let repo = Repo::open(&ord_h.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord_h);
    let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let agent: Signer = build_agent_signer(&repo, &device, run, workload, true);

    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();

    fs::write(ord_h.work().join(file_name), content).unwrap();
    scan::snapshot(&repo, &mut idx, &agent).unwrap();

    let view = current_view(&repo, &idx);
    let mut wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.description = message.to_vec();
    let saved_rev = repo.store().put(&wc.encode().unwrap()).unwrap();
    let next_wc = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![saved_rev.clone()],
        predecessors: vec![],
        tree: wc.tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let next_rev = repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), view.branches().to_vec()).unwrap();
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::SAVE,
        &next_view,
        &[saved_rev.clone(), next_rev],
        None,
    )
    .unwrap();

    let view = current_view(&repo, &idx);
    record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    saved_rev.render()
}

#[test]
fn bundle_export_inspect_import_human_roundtrip_and_undo() {
    let src = OrdHarness::new("bundle-human-src");
    let _ = key_store(&src);
    let init = src.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(src.work().join("hello.txt"), b"hello signed bundle\n").unwrap();
    let save = src.run(["save", "-m", "hello bundle"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    let saved_rev = first_parent_of_wc(&src);

    let bundle_path = src.work().parent().unwrap().join("human.ordb");
    let export = src.run([
        "bundle",
        "export",
        "@-",
        "-o",
        bundle_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(export.status.code(), Some(0), "{}", stderr(&export));
    let export_out = stdout(&export);
    assert!(
        export_out.contains("pqvcs/change-bundle/v1"),
        "{export_out}"
    );
    assert!(export_out.contains("\"draft\":true"), "{export_out}");
    assert!(bundle_path.is_file());

    // Inspect read-only outside any repository (no `.ord` directory present).
    let outside_dir = src.work().parent().unwrap().join("outside-no-repo");
    fs::create_dir_all(&outside_dir).unwrap();
    let inspect_outside = std::process::Command::new(env!("CARGO_BIN_EXE_ord"))
        .current_dir(&outside_dir)
        .args(["bundle", "inspect", bundle_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        inspect_outside.status.code(),
        Some(0),
        "{}",
        stderr(&inspect_outside)
    );
    let outside_out = stdout(&inspect_outside);
    assert!(outside_out.contains("\"verified\":true"), "{outside_out}");
    assert!(outside_out.contains(&saved_rev), "{outside_out}");

    // Inspect read-only inside target repo before trusting signer.
    let dst = OrdHarness::new("bundle-human-dst");
    let _ = key_store(&dst);
    let init_dst = dst.run(["init", "--no-git"]);
    assert_eq!(init_dst.status.code(), Some(0), "{}", stderr(&init_dst));

    let inspect_json = dst.run(["bundle", "inspect", bundle_path.to_str().unwrap(), "--json"]);
    assert_eq!(
        inspect_json.status.code(),
        Some(0),
        "{}",
        stderr(&inspect_json)
    );
    let inspect_out = stdout(&inspect_json);
    assert!(
        inspect_out.contains("pqvcs/change-bundle/v1"),
        "{inspect_out}"
    );
    assert!(inspect_out.contains("\"trusted\":false"), "{inspect_out}");
    assert!(
        inspect_out.contains("\"all_trusted\":false"),
        "{inspect_out}"
    );
    assert!(inspect_out.contains(&saved_rev), "{inspect_out}");

    // Import without trusting signer must fail with zero `.ord/` mutations.
    let before_ord = snapshot_tree(&dst.work().join(".ord"));
    let rejected = dst.run(["bundle", "import", bundle_path.to_str().unwrap()]);
    assert_ne!(
        rejected.status.code(),
        Some(0),
        "expected untrusted rejection"
    );
    assert!(
        stderr(&rejected).contains("untrusted"),
        "expected untrusted error, got: {}",
        stderr(&rejected)
    );
    let after_rejected_ord = snapshot_tree(&dst.work().join(".ord"));
    assert_eq!(
        before_ord, after_rejected_ord,
        "failed bundle import must not mutate .ord/"
    );

    // Trust both dst's own device key and source signer key, then import succeeds.
    let dst_signer_file = device_signer_file(&dst);
    let trust_self = dst.run([
        "key",
        "trust",
        dst_signer_file.to_str().unwrap(),
        "--label",
        "bob",
    ]);
    assert_eq!(trust_self.status.code(), Some(0), "{}", stderr(&trust_self));

    let signer_file = device_signer_file(&src);
    let trust = dst.run([
        "key",
        "trust",
        signer_file.to_str().unwrap(),
        "--label",
        "alice",
    ]);
    assert_eq!(trust.status.code(), Some(0), "{}", stderr(&trust));

    let import_ok = dst.run(["bundle", "import", bundle_path.to_str().unwrap(), "--json"]);
    assert_eq!(import_ok.status.code(), Some(0), "{}", stderr(&import_ok));
    let import_out = stdout(&import_ok);
    assert!(import_out.contains("\"bundle import\""), "{import_out}");
    assert!(import_out.contains("bundle/"), "{import_out}");

    // `ord verify` and `ord verify --trusted-only` both pass in target repo.
    let verify = dst.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));
    let verify_trusted = dst.run(["verify", "--trusted-only"]);
    assert_eq!(
        verify_trusted.status.code(),
        Some(0),
        "{}",
        stderr(&verify_trusted)
    );

    // `ord log --all` shows imported revision attributed to `alice`.
    let log_all = dst.run(["log", "--all", "--no-graph"]);
    assert_eq!(log_all.status.code(), Some(0), "{}", stderr(&log_all));
    let log_out = stdout(&log_all);
    assert!(log_out.contains("hello bundle"), "{log_out}");
    assert!(log_out.contains("alice"), "{log_out}");

    // `ord log --ops` shows the `bundle import` operation.
    let log_ops = dst.run(["log", "--ops"]);
    assert_eq!(log_ops.status.code(), Some(0), "{}", stderr(&log_ops));
    assert!(
        stdout(&log_ops).contains("bundle import"),
        "{}",
        stdout(&log_ops)
    );

    // `ord provenance` attributes the imported revision to the original signer.
    let src_key_hex = signer_file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let prov = dst.run(["provenance", &saved_rev, "--format", "json"]);
    assert_eq!(prov.status.code(), Some(0), "{}", stderr(&prov));
    let prov_out = stdout(&prov);
    assert!(prov_out.contains("\"human_revisions\":1"), "{prov_out}");
    assert!(prov_out.contains(&src_key_hex), "{prov_out}");

    // `ord undo` cleanly reverts the bundle import view update.
    let undo = dst.run(["undo"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    let verify_after_undo = dst.run(["verify"]);
    assert_eq!(
        verify_after_undo.status.code(),
        Some(0),
        "{}",
        stderr(&verify_after_undo)
    );
    let log_after_undo = dst.run(["log", "--all", "--no-graph"]);
    assert_eq!(
        log_after_undo.status.code(),
        Some(0),
        "{}",
        stderr(&log_after_undo)
    );
    assert!(
        !stdout(&log_after_undo).contains("hello bundle"),
        "expected imported branch to be removed after undo: {}",
        stdout(&log_after_undo)
    );
}

#[test]
fn bundle_export_import_agent_run_preserves_attribution_and_verifies() {
    let src = OrdHarness::new("bundle-agent-src");
    let _ = key_store(&src);
    let init = src.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let run_id = [0x42u8; 16];
    let saved_rev = record_agent_save(
        &src,
        run_id,
        b"claude-bundle-test",
        "agent.txt",
        b"written by agent\n",
        b"agent bundle change",
    );

    let bundle_path = src.work().parent().unwrap().join("agent.ordb");
    let export = src.run([
        "bundle",
        "export",
        "@-",
        "-o",
        bundle_path.to_str().unwrap(),
    ]);
    assert_eq!(export.status.code(), Some(0), "{}", stderr(&export));

    let dst = OrdHarness::new("bundle-agent-dst");
    let _ = key_store(&dst);
    let init_dst = dst.run(["init", "--no-git"]);
    assert_eq!(init_dst.status.code(), Some(0), "{}", stderr(&init_dst));

    let inspect = dst.run(["bundle", "inspect", bundle_path.to_str().unwrap(), "--json"]);
    assert_eq!(inspect.status.code(), Some(0), "{}", stderr(&inspect));
    let inspect_out = stdout(&inspect);
    assert!(inspect_out.contains("claude-bundle-test"), "{inspect_out}");
    assert!(inspect_out.contains(&hex::encode(run_id)), "{inspect_out}");

    // Trust both dst's own device key and delegator key in dst, then import.
    let dst_signer_file = device_signer_file(&dst);
    let trust_self = dst.run([
        "key",
        "trust",
        dst_signer_file.to_str().unwrap(),
        "--label",
        "bob",
    ]);
    assert_eq!(trust_self.status.code(), Some(0), "{}", stderr(&trust_self));

    let signer_file = device_signer_file(&src);
    let trust = dst.run([
        "key",
        "trust",
        signer_file.to_str().unwrap(),
        "--label",
        "delegator-dev",
    ]);
    assert_eq!(trust.status.code(), Some(0), "{}", stderr(&trust));

    let import = dst.run(["bundle", "import", bundle_path.to_str().unwrap()]);
    assert_eq!(import.status.code(), Some(0), "{}", stderr(&import));

    let verify = dst.run(["verify", "--trusted-only"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));

    let log_all = dst.run(["log", "--all", "--no-graph"]);
    assert_eq!(log_all.status.code(), Some(0), "{}", stderr(&log_all));
    let log_out = stdout(&log_all);
    assert!(log_out.contains("agent bundle change"), "{log_out}");
    assert!(log_out.contains("claude-bundle-test"), "{log_out}");

    let prov = dst.run(["provenance", &saved_rev, "--format", "json"]);
    assert_eq!(prov.status.code(), Some(0), "{}", stderr(&prov));
    let prov_out = stdout(&prov);
    assert!(prov_out.contains("\"agent_revisions\":1"), "{prov_out}");
    assert!(prov_out.contains("claude-bundle-test"), "{prov_out}");
}

#[test]
fn bundle_import_allow_untrusted_flags_on_verify_trusted_only() {
    let src = OrdHarness::new("bundle-untrusted-src");
    let _ = key_store(&src);
    assert_eq!(src.run(["init", "--no-git"]).status.code(), Some(0));
    fs::write(src.work().join("u.txt"), b"untrusted\n").unwrap();
    assert_eq!(
        src.run(["save", "-m", "untrusted change"]).status.code(),
        Some(0)
    );

    let bundle_path = src.work().parent().unwrap().join("untrusted.ordb");
    let export = src.run([
        "bundle",
        "export",
        "@-",
        "-o",
        bundle_path.to_str().unwrap(),
    ]);
    assert_eq!(export.status.code(), Some(0), "{}", stderr(&export));

    let dst = OrdHarness::new("bundle-untrusted-dst");
    let _ = key_store(&dst);
    assert_eq!(dst.run(["init", "--no-git"]).status.code(), Some(0));
    // Trust dst's own key so `verify --trusted-only` fails specifically due to
    // the untrusted imported bundle signer.
    let dst_signer_file = device_signer_file(&dst);
    assert_eq!(
        dst.run(["key", "trust", dst_signer_file.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(dst.run(["verify", "--trusted-only"]).status.code(), Some(0));

    let import = dst.run([
        "bundle",
        "import",
        bundle_path.to_str().unwrap(),
        "--allow-untrusted",
    ]);
    assert_eq!(import.status.code(), Some(0), "{}", stderr(&import));

    // Plain `ord verify` passes (cryptographically valid).
    let verify = dst.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));

    // `ord verify --trusted-only` fails because imported signer is untrusted.
    let verify_trusted = dst.run(["verify", "--trusted-only"]);
    assert_ne!(
        verify_trusted.status.code(),
        Some(0),
        "expected verify --trusted-only to flag untrusted imported signer"
    );
}

#[test]
fn bundle_rejects_tampered_digest_object_and_signature_without_mutating_repo() {
    let src = OrdHarness::new("bundle-tamper-src");
    let _ = key_store(&src);
    assert_eq!(src.run(["init", "--no-git"]).status.code(), Some(0));
    fs::write(src.work().join("t.txt"), b"tamper test\n").unwrap();
    assert_eq!(
        src.run(["save", "-m", "tamper target"]).status.code(),
        Some(0)
    );

    let out_dir = src.work().parent().unwrap().to_path_buf();
    let valid_path = out_dir.join("valid.ordb");
    let export = src.run(["bundle", "export", "@-", "-o", valid_path.to_str().unwrap()]);
    assert_eq!(export.status.code(), Some(0), "{}", stderr(&export));
    let valid_bytes = fs::read(&valid_path).unwrap();

    let dst = OrdHarness::new("bundle-tamper-dst");
    let _ = key_store(&dst);
    assert_eq!(dst.run(["init", "--no-git"]).status.code(), Some(0));
    let before_ord = snapshot_tree(&dst.work().join(".ord"));

    // 1. Tampered transport digest.
    let mut bad_digest_bytes = valid_bytes.clone();
    *bad_digest_bytes.last_mut().unwrap() ^= 0xFF;
    let bad_digest_path = out_dir.join("bad-digest.ordb");
    fs::write(&bad_digest_path, &bad_digest_bytes).unwrap();
    assert_ne!(
        dst.run(["bundle", "inspect", bad_digest_path.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    assert_ne!(
        dst.run([
            "bundle",
            "import",
            bad_digest_path.to_str().unwrap(),
            "--allow-untrusted"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(before_ord, snapshot_tree(&dst.work().join(".ord")));

    // 2. Tampered object bytes (re-encoded with valid transport digest).
    let mut bad_obj_bundle = decode_change_bundle(&valid_bytes, ChangeBundleBudget::default())
        .unwrap()
        .bundle;
    bad_obj_bundle.objects[0].bytes[0] ^= 0x01;
    let (bad_obj_bytes, _) =
        encode_change_bundle(&bad_obj_bundle, EncodeOptions::default()).unwrap();
    let bad_obj_path = out_dir.join("bad-object.ordb");
    fs::write(&bad_obj_path, &bad_obj_bytes).unwrap();
    assert_ne!(
        dst.run(["bundle", "inspect", bad_obj_path.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    assert_ne!(
        dst.run([
            "bundle",
            "import",
            bad_obj_path.to_str().unwrap(),
            "--allow-untrusted"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(before_ord, snapshot_tree(&dst.work().join(".ord")));

    // 3. Tampered signature in operation record (re-encoded with valid transport digest).
    let mut bad_sig_bundle = decode_change_bundle(&valid_bytes, ChangeBundleBudget::default())
        .unwrap()
        .bundle;
    let op = bad_sig_bundle.operations.last_mut().unwrap();
    let last_idx = op.len() - 1;
    op[last_idx] ^= 0x55;
    let (bad_sig_bytes, _) =
        encode_change_bundle(&bad_sig_bundle, EncodeOptions::default()).unwrap();
    let bad_sig_path = out_dir.join("bad-sig.ordb");
    fs::write(&bad_sig_path, &bad_sig_bytes).unwrap();
    assert_ne!(
        dst.run(["bundle", "inspect", bad_sig_path.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    assert_ne!(
        dst.run([
            "bundle",
            "import",
            bad_sig_path.to_str().unwrap(),
            "--allow-untrusted"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(before_ord, snapshot_tree(&dst.work().join(".ord")));
}
