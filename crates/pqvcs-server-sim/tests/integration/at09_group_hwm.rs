use aws_lc_rs::digest;
use pqvcs_server_core::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, Hwm, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    FrameErrorKind, GroupInstallError, GroupInstallInput, GroupInstallOutcome, GroupInstaller,
    GroupPaths, JournalRootVerifier,
};
use pqvcs_server_core::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::proof_preimage::NativeHasher;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::{BoundedStorageFs, PublishMode, StorageBounds, StorageFs, StoragePath};
use pqvcs_server_sim::SimFs;

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

fn bootstrap_fs() -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, StorageRole::A, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

#[derive(Default)]
struct Rfc9162Roots {
    leaves: Vec<Vec<u8>>,
}

impl NativeHasher for Rfc9162Roots {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

impl JournalRootVerifier for Rfc9162Roots {
    fn reset(&mut self) {
        self.leaves.clear();
    }

    fn add_frame(&mut self, _position: u64, payload: &[u8]) {
        self.leaves.push(payload.to_vec());
    }

    fn root(&self) -> Option<Vec<u8>> {
        let limits = HarnessLimits {
            max_input_bytes: 1_048_568,
            max_tree_leaves: 1_000_000,
            max_proof_nodes: 64,
            max_cases: 1,
            max_artifact_bytes: 1024,
        };
        merkle_root_oracle(
            self,
            HashAlg::Sha384,
            &self.leaves,
            self.leaves.len() as u64,
            &limits,
        )
        .ok()
    }
}

fn root_of(payloads: &[&[u8]]) -> Vec<u8> {
    let mut verifier = Rfc9162Roots::default();
    verifier.reset();
    for (position, payload) in payloads.iter().enumerate() {
        verifier.add_frame(position as u64, payload);
    }
    verifier.root().expect("test root")
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

fn group_input(payloads: &[&[u8]]) -> (GroupInstallInput, Vec<u8>) {
    assert!(!payloads.is_empty());
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: 16u64
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    let descriptor = Descriptor {
        old: Tuple {
            count: 0,
            end: 16,
            root: vec![0; 48],
        },
        new,
        deny_generation: 1,
    };
    (
        GroupInstallInput::new(descriptor, frame_bytes, 1),
        Vec::new(),
    )
}

fn installer(fs: SimFs) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

fn install_one(fs: SimFs) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let mut installer = installer(fs);
    installer.install(&input).expect("install test group");
    (installer, input)
}

fn hwm_tuple(fs: &SimFs) -> Tuple {
    let bytes = fs
        .volatile_bytes(&path("authority/test/hwm.bin"))
        .expect("hwm");
    Hwm::decode(bytes, StorageRole::A, NativeHash::Sha384)
        .expect("valid hwm")
        .tuple
}

#[test]
fn at09_positive_installs_complete_descriptor_journal_and_hwm_then_exact_retry_revalidates() {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let paths = paths();
    let mut installer = installer(bootstrap_fs());
    let outcome = installer.install(&input).expect("install sealed group");
    let report = match outcome {
        GroupInstallOutcome::Installed(report) => report,
        GroupInstallOutcome::AlreadyInstalled => panic!("first install must install"),
    };
    assert!(report.descriptor_created);
    assert!(!report.tail_aborted);
    assert_eq!(report.journal_receipt.generation, 1);
    assert_eq!(report.hwm_receipt.generation, 1);
    assert_eq!(hwm_tuple(installer.storage()), input.descriptor().new);

    let descriptor_path = paths
        .descriptor_path(input.descriptor())
        .expect("descriptor path");
    assert_eq!(
        installer.storage().volatile_bytes(&descriptor_path),
        Some(
            input
                .descriptor()
                .encode(StorageRole::A, NativeHash::Sha384)
                .expect("descriptor")
                .as_slice()
        )
    );
    assert_eq!(
        installer
            .storage()
            .volatile_bytes(paths.journal())
            .map(|bytes| bytes.len() as u64),
        Some(input.descriptor().new.end)
    );
    assert!(installer
        .storage()
        .dir_was_synced(&paths.journal().parent()));
    assert!(installer.storage().dir_was_synced(&paths.hwm().parent()));

    assert_eq!(
        installer.install(&input).expect("exact retry"),
        GroupInstallOutcome::AlreadyInstalled
    );
    assert_eq!(
        installer.storage().volatile_metadata(paths.journal()),
        Some((1, report.journal_receipt.fence))
    );
    assert_eq!(
        installer.storage().volatile_metadata(paths.hwm()),
        Some((1, report.hwm_receipt.fence))
    );
}

#[test]
fn at09_mutant_lease_or_frame_bytes_are_refused_before_any_storage_write() {
    let (input, _) = group_input(&[b"genesis payload"]);
    let wrong_lease =
        GroupInstallInput::new(input.descriptor().clone(), input.frame_bytes().to_vec(), 2);
    let mut installer = installer(bootstrap_fs());
    let operations_before = installer.storage().operation_count();
    assert_eq!(
        installer.install(&wrong_lease),
        Err(GroupInstallError::LeaseMismatch {
            descriptor: 1,
            lease: 2
        })
    );
    assert_eq!(installer.storage().operation_count(), operations_before);

    let mut mutated_frames = input.frame_bytes().to_vec();
    let crc_byte = mutated_frames.len().saturating_sub(1);
    mutated_frames[crc_byte] ^= 1;
    let mutated = GroupInstallInput::new(input.descriptor().clone(), mutated_frames, 1);
    let before = installer.storage().volatile_snapshot();
    let error = installer
        .install(&mutated)
        .expect_err("mutated frame CRC must fail");
    assert!(matches!(error, GroupInstallError::Frame(_)));
    assert_eq!(installer.storage().volatile_snapshot(), before);
    assert!(installer
        .storage()
        .volatile_snapshot()
        .keys()
        .all(|path| !path.as_bytes().starts_with(b"authority/test/descriptors")));
}

#[test]
fn at10_torn_hwm_is_failstop_and_does_not_rewrite_journal_or_descriptor() {
    let (mut installer, input) = install_one(bootstrap_fs());
    let paths = paths();
    let journal_before = installer
        .storage()
        .volatile_bytes(paths.journal())
        .expect("journal")
        .to_vec();
    let descriptor_path = paths
        .descriptor_path(input.descriptor())
        .expect("descriptor path");
    let descriptor_before = installer
        .storage()
        .volatile_bytes(&descriptor_path)
        .expect("descriptor")
        .to_vec();

    let mut torn = installer
        .storage()
        .volatile_bytes(paths.hwm())
        .expect("hwm")
        .to_vec();
    let last = torn.len().saturating_sub(1);
    torn[last] ^= 1;
    let metadata = installer
        .storage()
        .volatile_metadata(paths.hwm())
        .expect("metadata");
    installer
        .storage_mut()
        .publish(
            paths.hwm(),
            &torn,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("inject torn hwm");

    let error = installer
        .install(&input)
        .expect_err("torn HWM must stop writes");
    assert!(matches!(error, GroupInstallError::TornHwm(_)));
    assert!(error.is_fail_stop());
    assert_eq!(error.code(), "ERR_GROUP_HWM_TORN");
    assert_eq!(
        installer.storage().volatile_bytes(paths.journal()),
        Some(journal_before.as_slice())
    );
    assert_eq!(
        installer.storage().volatile_bytes(&descriptor_path),
        Some(descriptor_before.as_slice())
    );
}

#[test]
fn at11_every_crash_point_recovers_to_old_abort_or_validated_new_mark() {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let seed = bootstrap_fs();
    let closure_input = input.clone();
    let runs = seed
        .enumerate_crashes(move |fs| {
            let mut installing = installer(std::mem::take(fs));
            installing
                .install(&closure_input)
                .expect("enumerated install succeeds");
            *fs = installing.into_storage();
        })
        .expect("enumerate install crash points");
    assert!(
        runs.len() >= 20,
        "install closure should expose a nontrivial crash closure"
    );

    let mut already_installed = 0usize;
    let mut old_mark_aborts = 0usize;
    let mut installed_after_abort = 0usize;
    for run in runs {
        let plan = run.plan();
        let mut recovered = installer(run.into_fs());
        let outcome = recovered
            .install(&input)
            .unwrap_or_else(|error| panic!("recovery at {plan:?} failed: {error:?}"));
        match outcome {
            GroupInstallOutcome::AlreadyInstalled => {
                already_installed = already_installed.saturating_add(1)
            }
            GroupInstallOutcome::Installed(report) => {
                if report.tail_aborted {
                    old_mark_aborts = old_mark_aborts.saturating_add(1);
                    assert!(
                        recovered.storage().volatile_snapshot().keys().any(|path| {
                            path.segments().any(|segment| segment == b"journal-tail")
                        }),
                        "old-mark abort at {plan:?} must isolate the tail in quarantine"
                    );
                } else {
                    installed_after_abort = installed_after_abort.saturating_add(1);
                }
            }
        }
        assert_eq!(
            hwm_tuple(recovered.storage()),
            input.descriptor().new,
            "final mark at {plan:?}"
        );
    }
    assert!(
        already_installed > 0,
        "some crash points must already be at the new mark"
    );
    assert!(
        old_mark_aborts > 0,
        "some crash points must abort an uncommitted tail"
    );
    assert!(
        installed_after_abort > 0,
        "some crash points must install from the old mark without a tail"
    );
}

fn continuing_input(old: Tuple, payloads: &[&[u8]]) -> GroupInstallInput {
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let mut all = Vec::new();
    all.extend_from_slice(&[
        b"genesis payload".as_slice(),
        b"first land payload".as_slice(),
    ]);
    all.extend_from_slice(payloads);
    let new = Tuple {
        count: old.count.checked_add(payloads.len() as u64).expect("count"),
        end: old.end.checked_add(frame_bytes.len() as u64).expect("end"),
        root: root_of(&all),
    };
    GroupInstallInput::new(
        Descriptor {
            old,
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

#[test]
fn at09_positive_second_group_chains_from_validated_committed_prefix() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let second = continuing_input(first.descriptor().new.clone(), &[b"second land payload"]);
    let outcome = installer.install(&second).expect("install chained group");
    assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));
    assert_eq!(hwm_tuple(installer.storage()), second.descriptor().new);
    assert_eq!(
        installer.install(&second),
        Ok(GroupInstallOutcome::AlreadyInstalled)
    );
}

#[test]
fn at09_retry_rejects_different_crc_bytes_and_syncs_the_hwm_directory() {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let mut installer = installer(bootstrap_fs());
    installer.storage_mut().inject_failure_after(
        pqvcs_server_sim::SimStorageOperation::SyncDir,
        3,
        pqvcs_server_core::StorageFailure::Corrupted,
    );
    assert!(matches!(
        installer.install(&input),
        Err(GroupInstallError::Storage(
            pqvcs_server_core::StorageFailure::Corrupted
        ))
    ));
    let mut changed = input.frame_bytes().to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let changed = GroupInstallInput::new(input.descriptor().clone(), changed, 1);
    assert!(matches!(
        installer.install(&changed),
        Err(GroupInstallError::InvalidInput("frameBytes.retryMismatch"))
    ));

    let hwm = path("authority/test/hwm.bin");
    assert_eq!(
        installer.install(&input),
        Ok(GroupInstallOutcome::AlreadyInstalled)
    );
    installer.storage_mut().crash();
    assert_eq!(
        installer.storage().volatile_bytes(&hwm),
        Some(
            Hwm {
                tuple: input.descriptor().new.clone()
            }
            .encode(StorageRole::A, NativeHash::Sha384)
            .expect("hwm")
            .as_slice()
        )
    );
}

#[test]
fn at09_bounded_reads_install_and_retry() {
    let (input, _) = group_input(&[b"bounded read payload"]);
    let bounded = BoundedStorageFs::new(
        bootstrap_fs(),
        StorageBounds::new(7, 1_048_576, 1024).expect("bounds"),
    );
    let mut installer = GroupInstaller::new(
        bounded,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    );
    assert!(matches!(
        installer.install(&input),
        Ok(GroupInstallOutcome::Installed(_))
    ));
    assert_eq!(
        installer.install(&input),
        Ok(GroupInstallOutcome::AlreadyInstalled)
    );
}

#[test]
fn at09_oversized_committed_end_is_failstop_without_large_allocation() {
    let mut storage = bootstrap_fs();
    let huge_old = Tuple {
        count: 1,
        end: 16_777_217,
        root: vec![0x31; 48],
    };
    let frame_bytes = frame(b"small next group");
    let descriptor = Descriptor {
        old: huge_old.clone(),
        new: Tuple {
            count: 2,
            end: huge_old.end + frame_bytes.len() as u64,
            root: root_of(&[b"small next group"]),
        },
        deny_generation: 1,
    };
    let input = GroupInstallInput::new(descriptor, frame_bytes, 1);
    let hwm_path = paths().hwm().clone();
    let metadata = storage.volatile_metadata(&hwm_path).expect("hwm metadata");
    let hwm = Hwm { tuple: huge_old };
    storage
        .publish(
            &hwm_path,
            &hwm.encode(StorageRole::A, NativeHash::Sha384)
                .expect("valid oversized hwm"),
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("publish hwm");
    let mut installer = installer(storage);
    let before = installer.storage().volatile_snapshot();
    let error = installer
        .install(&input)
        .expect_err("truncated oversized committed journal");
    assert_eq!(error, GroupInstallError::CommittedJournalTruncated);
    assert!(error.is_fail_stop());
    assert_eq!(installer.storage().volatile_snapshot(), before);
}

#[test]
fn at09_corrupt_predecessor_descriptor_blocks_chained_writes() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let predecessor = paths()
        .descriptor_path(first.descriptor())
        .expect("predecessor path");
    let metadata = installer
        .storage()
        .volatile_metadata(&predecessor)
        .expect("descriptor metadata");
    installer
        .storage_mut()
        .publish(
            &predecessor,
            b"corrupt",
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("corrupt descriptor");
    let next = continuing_input(first.descriptor().new.clone(), &[b"next payload"]);
    let before = installer.storage().volatile_snapshot();
    assert!(matches!(
        installer.install(&next),
        Err(GroupInstallError::InvalidDescriptor(_))
    ));
    assert_eq!(installer.storage().volatile_snapshot(), before);
}

#[test]
fn at09_rejected_candidate_preserves_staged_journal_tail() {
    let (input, _) = group_input(&[b"candidate payload"]);
    let mut installer = installer(bootstrap_fs());
    let journal = paths().journal().clone();
    let mut staged = installer
        .storage()
        .volatile_bytes(&journal)
        .expect("journal")
        .to_vec();
    staged.extend_from_slice(b"partial staged tail");
    let metadata = installer
        .storage()
        .volatile_metadata(&journal)
        .expect("metadata");
    installer
        .storage_mut()
        .publish(
            &journal,
            &staged,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("stage tail");
    let before = installer.storage().volatile_snapshot();
    let mut bad = input.frame_bytes().to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let rejected = GroupInstallInput::new(input.descriptor().clone(), bad, 1);
    assert!(matches!(
        installer.install(&rejected),
        Err(GroupInstallError::Frame(_))
    ));
    assert_eq!(installer.storage().volatile_snapshot(), before);
}

#[test]
fn at09_recovery_quarantines_distinct_tails_across_a_crash() {
    let (input, _) = group_input(&[b"recovery payload"]);
    let mut seed = bootstrap_fs();
    let journal = paths().journal().clone();
    let mut staged = seed.volatile_bytes(&journal).expect("journal").to_vec();
    staged.extend_from_slice(b"partial staged tail");
    let metadata = seed.volatile_metadata(&journal).expect("metadata");
    seed.publish(
        &journal,
        &staged,
        PublishMode::ReplaceExpected {
            generation: metadata.0,
            fence: metadata.1,
        },
    )
    .expect("stage tail");
    let runs = seed
        .enumerate_crashes({
            let input = input.clone();
            move |fs| {
                let mut current = installer(std::mem::take(fs));
                let _ = current.install(&input);
                *fs = current.into_storage();
            }
        })
        .expect("enumerate recovery crashes");
    let mut recovered_crash = false;
    for run in runs {
        let crashed = run.into_fs();
        if crashed.volatile_bytes(&journal)
            != Some(
                input
                    .descriptor()
                    .new
                    .end
                    .checked_sub(input.frame_bytes().len() as u64)
                    .and_then(|len| usize::try_from(len).ok())
                    .and_then(|start| {
                        crashed
                            .volatile_bytes(&journal)
                            .and_then(|bytes| bytes.get(..start + input.frame_bytes().len()))
                            .map(|bytes| bytes.to_vec())
                    })
                    .as_deref()
                    .unwrap_or_default(),
            )
        {
            continue;
        }
        if hwm_tuple(&crashed) != input.descriptor().old {
            continue;
        }
        let mut retry = installer(crashed);
        retry.install(&input).expect("retry after journal sync");
        let quarantined = retry
            .storage()
            .volatile_snapshot()
            .keys()
            .filter(|path| path.segments().any(|segment| segment == b"journal-tail"))
            .count();
        assert_eq!(quarantined, 2);
        recovered_crash = true;
        break;
    }
    assert!(
        recovered_crash,
        "enumeration should include journal-synced, old-mark state"
    );
}

#[test]
fn at09_mutant_nonmatching_predecessor_is_mixed_generation_failstop_without_writes() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let (competing, _) = group_input(&[b"different competing genesis"]);
    let before = installer.storage().volatile_snapshot();
    let error = installer
        .install(&competing)
        .expect_err("wrong predecessor must stop");
    assert!(matches!(error, GroupInstallError::MixedGeneration { .. }));
    assert!(error.is_fail_stop());
    assert_eq!(installer.storage().volatile_snapshot(), before);
    assert_eq!(hwm_tuple(installer.storage()), first.descriptor().new);
}

#[test]
fn at10_missing_post_hwm_journal_bytes_are_failstop_not_repair() {
    let (mut installer, input) = install_one(bootstrap_fs());
    let journal = path("authority/test/journal.log");
    let hwm_end = usize::try_from(input.descriptor().new.end).expect("small end");
    let truncated = installer
        .storage()
        .volatile_bytes(&journal)
        .expect("journal")[..hwm_end.saturating_sub(1)]
        .to_vec();
    let metadata = installer
        .storage()
        .volatile_metadata(&journal)
        .expect("metadata");
    installer
        .storage_mut()
        .publish(
            &journal,
            &truncated,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("inject truncated committed journal");
    let error = installer
        .install(&input)
        .expect_err("missing committed bytes must fail closed");
    assert_eq!(error, GroupInstallError::CommittedJournalTruncated);
    assert!(error.is_fail_stop());
}

#[test]
fn at09_additional_checkpoint_root_is_verified_on_install_and_exact_retry() {
    let payloads: [&[u8]; 2] = [b"genesis payload", b"first land payload"];
    let (input, _) = group_input(&payloads);
    let first = payloads[0];
    let checkpoint = Tuple {
        count: 1,
        end: 16 + frame(first).len() as u64,
        root: root_of(&[first]),
    };
    let valid = input.clone().with_additional_checkpoint(checkpoint.clone());
    let mut bad_checkpoint = checkpoint;
    bad_checkpoint.root[0] ^= 1;
    let invalid = input.with_additional_checkpoint(bad_checkpoint);
    let mut installer = installer(bootstrap_fs());

    let err = installer
        .install(&invalid)
        .expect_err("bad checkpoint root");
    assert!(matches!(
        err,
        GroupInstallError::Frame(error) if error.kind == FrameErrorKind::RootMismatch
    ));

    let outcome = installer
        .install(&valid)
        .expect("valid checkpoint installs");
    assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));
    assert_eq!(
        installer.install(&valid).expect("exact retry revalidates"),
        GroupInstallOutcome::AlreadyInstalled
    );
    let err = installer
        .exact_group_is_installed(&invalid)
        .expect_err("exact retry also checks the signed checkpoint");
    assert!(matches!(
        err,
        GroupInstallError::InvalidCommittedJournal(error)
            if error.kind == FrameErrorKind::RootMismatch
    ));
}

#[test]
fn at09_committed_interior_group_exact_retry_survives_later_hwm_advance() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let second = continuing_input(first.descriptor().new.clone(), &[b"second land payload"]);
    assert!(matches!(
        installer.install(&second).expect("second install"),
        GroupInstallOutcome::Installed(_)
    ));

    assert_eq!(
        installer.install(&first).expect("interior exact retry"),
        GroupInstallOutcome::AlreadyInstalled
    );
    assert_eq!(hwm_tuple(installer.storage()), second.descriptor().new);
}

#[test]
fn at09_install_binding_is_durable_and_exact_retry_cannot_change_or_omit_it() {
    let fs = bootstrap_fs();
    let (input, _) = group_input(&[b"bound payload"]);
    let input = input.with_install_binding(b"sealed-install-accounting".to_vec());
    let mut installer = installer(fs);
    assert!(matches!(
        installer.install(&input).expect("first install"),
        GroupInstallOutcome::Installed(_)
    ));

    let changed = input
        .clone()
        .with_install_binding(b"other-accounting".to_vec());
    assert_eq!(
        installer.install(&changed).expect_err("changed binding"),
        GroupInstallError::InstallBindingMismatch
    );

    let omitted = GroupInstallInput::new(
        input.descriptor().clone(),
        input.frame_bytes().to_vec(),
        input.lease_deny_generation(),
    );
    assert_eq!(
        installer.install(&omitted).expect_err("omitted binding"),
        GroupInstallError::InstallBindingMismatch
    );
    assert_eq!(
        installer.install(&input).expect("exact retry"),
        GroupInstallOutcome::AlreadyInstalled
    );

    let descriptor_path = paths()
        .descriptor_path(input.descriptor())
        .expect("descriptor path");
    let descriptor_segments: Vec<Vec<u8>> =
        descriptor_path.segments().map(<[u8]>::to_vec).collect();
    let binding_path = installer
        .storage()
        .volatile_snapshot()
        .keys()
        .find(|path| path.segments().any(|segment| segment == b"install-binding"))
        .expect("durable install binding path")
        .clone();
    let binding_segments: Vec<Vec<u8>> = binding_path.segments().map(<[u8]>::to_vec).collect();
    assert!(
        !binding_segments
            .iter()
            .zip(&descriptor_segments)
            .all(|(binding, descriptor)| binding == descriptor)
            || binding_segments.len() <= descriptor_segments.len(),
        "binding path must not be a child of the descriptor file"
    );
}
