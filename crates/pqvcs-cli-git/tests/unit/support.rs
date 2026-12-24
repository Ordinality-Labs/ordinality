#![allow(dead_code)]
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

pub const MAIN_REF: &[u8] = b"refs/heads/main";

pub fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

pub fn store(repo: &Repo, object: &impl Canonical) -> Result<ObjectId, CliError> {
    Ok(repo.store().put(&object.encode()?)?)
}

pub fn git_hex(id: &GitId) -> String {
    let mut s = String::with_capacity(id.bytes().len() * 2);
    for b in id.bytes() {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn loose_object_exists(git_dir: &Path, id: &GitId) -> bool {
    let hex = git_hex(id);
    let (dir, name) = hex.split_at(2);
    git_dir.join("objects").join(dir).join(name).is_file()
}

pub fn fake_git(dir: &Path, name: &str, _unix: &str, _windows: &str) -> PathBuf {
    #[cfg(windows)]
    let path = dir.join(format!("{name}.bat"));
    #[cfg(not(windows))]
    let path = dir.join(name);
    #[cfg(windows)]
    fs::write(&path, _windows).unwrap();
    #[cfg(not(windows))]
    {
        fs::write(&path, _unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[cfg(not(windows))]
pub fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}
