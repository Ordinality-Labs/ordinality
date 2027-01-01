//! Linux-specific [`DirFdCache`] helpers for `st_dev` tracking and single-pass
//! parent resolution during Barrier 2 pre-staging.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use rustix::fs::fstat;

use super::{DirFdCache, SlotLookup};

impl DirFdCache {
    /// Returns the cached `st_dev` for verified directory `dir` (`b""` for the
    /// working-copy root), populating it via a single `fstat` on the cached
    /// directory FD on first use. Returns `Ok(None)` if `dir` is not cached.
    pub(in crate::wc::checkout) fn cached_dev(&mut self, dir: &[u8]) -> io::Result<Option<u64>> {
        if dir.is_empty() {
            if let Some(dev) = self.root_dev {
                return Ok(Some(dev));
            }
            let st = fstat(&self.root_fd).map_err(io::Error::from)?;
            #[allow(clippy::unnecessary_cast)]
            let dev = st.st_dev as u64;
            self.root_dev = Some(dev);
            return Ok(Some(dev));
        }
        let Some(&idx) = self.index.get(dir) else {
            return Ok(None);
        };
        let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return Ok(None);
        };
        if let Some(dev) = entry.dev {
            return Ok(Some(dev));
        }
        let st = fstat(&entry.fd).map_err(io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        let dev = st.st_dev as u64;
        entry.dev = Some(dev);
        Ok(Some(dev))
    }

    /// Resolves `dir` (`b""` for the working-copy root) to a verified real
    /// directory FD and its cached `st_dev` in a single cache lookup.
    ///
    /// Returns `Ok(None)` if `dir` is absent, blocked, unnameable, or if
    /// `fstat` on the directory FD fails.
    pub(in crate::wc::checkout) fn resolve_with_dev(
        &mut self,
        root: &Path,
        dir: &[u8],
    ) -> Result<Option<(BorrowedFd<'_>, u64)>, CliError> {
        #[cfg(test)]
        {
            self.resolve_calls = self.resolve_calls.saturating_add(1);
        }
        if dir.is_empty() {
            let dev = match self.root_dev {
                Some(dev) => dev,
                None => {
                    let Ok(st) = fstat(&self.root_fd) else {
                        return Ok(None);
                    };
                    #[allow(clippy::unnecessary_cast)]
                    let dev = st.st_dev as u64;
                    self.root_dev = Some(dev);
                    dev
                }
            };
            return Ok(Some((self.root_fd.as_fd(), dev)));
        }
        let SlotLookup::Slot(idx) = self.resolve_slot(root, dir)? else {
            return Ok(None);
        };
        let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return Ok(None);
        };
        let dev = match entry.dev {
            Some(dev) => dev,
            None => {
                let Ok(st) = fstat(&entry.fd) else {
                    return Ok(None);
                };
                #[allow(clippy::unnecessary_cast)]
                let dev = st.st_dev as u64;
                entry.dev = Some(dev);
                dev
            }
        };
        Ok(Some((entry.fd.as_fd(), dev)))
    }

    /// Test-only helper to override the cached `st_dev` of an already-cached
    /// directory so multi-mount `syncfs` barriers can be tested without root
    /// privileges.
    #[cfg(test)]
    pub(in crate::wc::checkout) fn set_cached_dev_for_test(
        &mut self,
        dir: &[u8],
        dev: u64,
    ) -> bool {
        if dir.is_empty() {
            self.root_dev = Some(dev);
            return true;
        }
        if let Some(&idx) = self.index.get(dir)
            && let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut)
        {
            entry.dev = Some(dev);
            return true;
        }
        false
    }
}
