//! Filesystem metadata stamps used to detect changes to `.idx` files and `packs_dir`.

use std::path::Path;
use std::time::SystemTime;
use std::{fs, io};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MetadataStamp {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

pub(super) fn read_metadata_stamp(path: &Path) -> io::Result<Option<MetadataStamp>> {
    match fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(Some(MetadataStamp {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    ctime: meta.ctime(),
                    ctime_nsec: meta.ctime_nsec(),
                }))
            }
            #[cfg(not(unix))]
            {
                Ok(Some(MetadataStamp {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                }))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
