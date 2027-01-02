//! Regular-file fingerprints and cached prepass inspection metadata.

#[cfg(unix)]
use rustix::fs::Stat as UnixStat;

#[cfg(any(unix, windows))]
use super::super::Disk;
#[cfg(unix)]
use super::{stat_ctime_ns, stat_mtime_ns};
#[cfg(any(unix, windows))]
use crate::wc::state::WcFingerprint;

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::wc::checkout) struct FileFingerprint {
    pub(in crate::wc::checkout) dev: u64,
    pub(in crate::wc::checkout) ino: u64,
    pub(in crate::wc::checkout) size: u64,
    pub(in crate::wc::checkout) mtime_ns: u64,
    pub(in crate::wc::checkout) ctime_ns: u64,
    pub(in crate::wc::checkout) mode: u32,
}

#[cfg(unix)]
impl FileFingerprint {
    #[allow(clippy::unnecessary_cast)]
    pub(in crate::wc::checkout) fn from_stat(st: &UnixStat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: stat_mtime_ns(st),
            ctime_ns: stat_ctime_ns(st),
            mode: st.st_mode as u32,
        }
    }

    pub(in crate::wc::checkout) fn to_record_metadata(self) -> (u64, u64, Option<WcFingerprint>) {
        (
            self.size,
            self.mtime_ns,
            Some(WcFingerprint::Unix {
                dev: self.dev,
                ino: self.ino,
                ctime_ns: self.ctime_ns,
                mode: self.mode,
            }),
        )
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::wc::checkout) struct FileFingerprint {
    pub(in crate::wc::checkout) volume_serial: u32,
    pub(in crate::wc::checkout) file_index: u64,
    pub(in crate::wc::checkout) size: u64,
    pub(in crate::wc::checkout) mtime_ns: u64,
    pub(in crate::wc::checkout) creation_time_ns: u64,
    pub(in crate::wc::checkout) file_attributes: u32,
}

#[cfg(windows)]
impl FileFingerprint {
    pub(in crate::wc::checkout) fn from_windows_info(
        info: &pqvcs_cli_core::windows_file_info::WindowsFileInfo,
    ) -> Self {
        Self {
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            size: info.size,
            mtime_ns: info.mtime_ns,
            creation_time_ns: info.creation_time_ns,
            file_attributes: info.file_attributes,
        }
    }

    pub(in crate::wc::checkout) fn to_record_metadata(self) -> (u64, u64, Option<WcFingerprint>) {
        (
            self.size,
            self.mtime_ns,
            Some(WcFingerprint::Windows {
                volume_serial: self.volume_serial,
                file_index: self.file_index,
                creation_time_ns: self.creation_time_ns,
                file_attributes: self.file_attributes,
            }),
        )
    }
}

#[cfg(any(unix, windows))]
#[derive(Debug, Clone)]
pub(in crate::wc::checkout) struct PrepassFile {
    pub(in crate::wc::checkout) fingerprint: FileFingerprint,
    pub(in crate::wc::checkout) observed_ns: u64,
    pub(in crate::wc::checkout) disk: Disk,
}

#[cfg(unix)]
impl super::DirFdCache {
    /// Returns a verified cached directory FD for `dir` (`b""` for the
    /// working-copy root) without mutating LRU state or triggering evictions.
    ///
    /// Used to borrow parent directory FDs immutably across a
    /// `std::thread::scope` parallel staging phase after the main thread has
    /// pre-resolved all parents in the wave or batch.
    pub(crate) fn get_cached(&self, dir: &[u8]) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        if dir.is_empty() {
            return Some(self.root_fd.as_fd());
        }
        let &idx = self.index.get(dir)?;
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .map(|entry| entry.fd.as_fd())
    }
}
