//! Parallel transparency log submission and deduplicated directory flushing
//! for `pqvcs-sign sign`.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::ToolError;
use crate::keys::sync_dir;
use crate::output::{BatchOut, OutputMode};
use crate::tlog::{
    default_tlog_proof_path, submit_statement_to_tlog, write_tlog_proof_atomic_nosync,
    VerifiedTlogProof, TLOG_URL_VAR,
};

use super::SignArgs;

/// Maximum concurrent transparency log submission workers.
const MAX_TLOG_WORKERS: usize = 8;

/// Verified `.pqsig` payload retained in memory for transparency log submission.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct TlogItem<'a> {
    pub(super) sig_path: &'a Path,
    pub(super) dir: &'a Path,
    pub(super) canonical_dir: &'a Path,
    pub(super) sig_bytes: Vec<u8>,
}

pub(super) fn resolve_tlog_url(
    args: &SignArgs,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<String>, ToolError> {
    if let Some(url) = &args.tlog_url {
        return Ok(Some(url.clone()));
    }
    match env(TLOG_URL_VAR).filter(|v| !v.is_empty()) {
        Some(v) => v
            .into_string()
            .map(Some)
            .map_err(|_| ToolError::TlogVerification(format!("{TLOG_URL_VAR} is not valid UTF-8"))),
        None => Ok(None),
    }
}

fn submit_one_tlog(
    url: &str,
    item: &TlogItem<'_>,
    ca_bundle: Option<&Path>,
) -> Result<(PathBuf, VerifiedTlogProof), ToolError> {
    let (proof_json, verified) = submit_statement_to_tlog(url, &item.sig_bytes, ca_bundle)?;
    let proof_path = default_tlog_proof_path(item.sig_path);
    write_tlog_proof_atomic_nosync(&proof_path, &proof_json)?;
    Ok((proof_path, verified))
}

pub(super) fn submit_and_publish_tlog_batch(
    url: &str,
    items: &[TlogItem<'_>],
    ca_bundle: Option<&Path>,
    mode: OutputMode,
    out: &mut BatchOut,
) -> Result<(), ToolError> {
    if items.is_empty() {
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_TLOG_WORKERS)
        .min(items.len())
        .max(1);

    let outcomes: Vec<Result<(PathBuf, VerifiedTlogProof), ToolError>> = if workers <= 1 {
        items
            .iter()
            .map(|item| submit_one_tlog(url, item, ca_bundle))
            .collect()
    } else {
        let next = AtomicUsize::new(0);
        let worker_results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers.saturating_sub(1))
                .map(|_| {
                    let next = &next;
                    scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            let Some(item) = items.get(idx) else {
                                break;
                            };
                            local.push((idx, submit_one_tlog(url, item, ca_bundle)));
                        }
                        local
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(workers);
            let mut local = Vec::new();
            loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(idx) else {
                    break;
                };
                local.push((idx, submit_one_tlog(url, item, ca_bundle)));
            }
            all.push(local);
            for handle in handles {
                match handle.join() {
                    Ok(res) => all.push(res),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            all
        });
        let mut slots: Vec<Option<Result<(PathBuf, VerifiedTlogProof), ToolError>>> =
            std::iter::repeat_with(|| None).take(items.len()).collect();
        for batch in worker_results {
            for (idx, outcome) in batch {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(outcome);
                }
            }
        }
        slots
            .into_iter()
            .map(|slot| {
                slot.unwrap_or_else(|| {
                    Err(ToolError::TlogVerification(
                        "tlog worker did not produce a result".to_owned(),
                    ))
                })
            })
            .collect()
    };

    struct TlogDirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_proof: PathBuf,
    }

    let mut dir_groups: Vec<TlogDirGroup<'_>> = Vec::new();
    let mut succeeded: Vec<(PathBuf, VerifiedTlogProof)> = Vec::with_capacity(outcomes.len());
    let mut first_err: Option<ToolError> = None;

    for (item, outcome) in items.iter().zip(outcomes) {
        match outcome {
            Ok((proof_path, verified)) => {
                if !dir_groups
                    .iter()
                    .any(|g| g.canonical_dir == item.canonical_dir)
                {
                    dir_groups.push(TlogDirGroup {
                        canonical_dir: item.canonical_dir,
                        dir: item.dir,
                        first_proof: proof_path.clone(),
                    });
                }
                succeeded.push((proof_path, verified));
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    // Flush each unique proof output directory once on the main thread.
    let mut first_sync_err: Option<ToolError> = None;
    for group in &dir_groups {
        if let Err(source) = sync_dir_for_publish(group.dir)
            && first_sync_err.is_none()
        {
            first_sync_err = Some(ToolError::PublicationUncertain {
                path: group.first_proof.clone(),
                source,
            });
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    if let Some(err) = first_sync_err {
        return Err(err);
    }

    if mode == OutputMode::Human {
        for (proof_path, verified) in succeeded {
            out.line(format_args!(
                "  tlog {} (index {}, tree_size {})",
                proof_path.display(),
                verified.log_index,
                verified.tree_size
            ));
        }
    }
    Ok(())
}

#[cfg(not(debug_assertions))]
pub(super) fn sync_dir_for_publish(dir: &Path) -> io::Result<()> {
    sync_dir(dir)
}

#[cfg(debug_assertions)]
pub(super) fn sync_dir_for_publish(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(fault) = take_dir_sync_fault(dir) {
        return match fault {
            DirSyncFault::Open => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory open failure",
            )),
            DirSyncFault::Flush => Err(io::Error::other("injected directory flush failure")),
        };
    }
    sync_dir(dir)
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub enum DirSyncFault {
    Open,
    Flush,
}

#[cfg(all(debug_assertions, unix))]
thread_local! {
    static DIR_SYNC_FAULTS: std::cell::RefCell<std::collections::VecDeque<(PathBuf, DirSyncFault)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn fail_next_dir_sync_for_test(dir: impl Into<PathBuf>, fault: DirSyncFault) {
    DIR_SYNC_FAULTS.with(|faults| faults.borrow_mut().push_back((dir.into(), fault)));
}

#[cfg(all(debug_assertions, unix))]
fn take_dir_sync_fault(dir: &Path) -> Option<DirSyncFault> {
    DIR_SYNC_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let index = faults.iter().position(|(target, _)| target == dir)?;
        faults.remove(index).map(|(_, fault)| fault)
    })
}
