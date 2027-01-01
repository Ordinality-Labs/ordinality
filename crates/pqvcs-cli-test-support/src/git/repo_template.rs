//! Pre-initialized repository templates for fast per-case instantiation.

use std::path::{Path, PathBuf};

use super::{rebase_config_cache_paths, SharedTemplateCache};
use crate::OrdHarness;

pub(crate) enum TemplateBacking {
    Local(OrdHarness),
    Cached {
        root: PathBuf,
        work: PathBuf,
        key_dir: PathBuf,
        sign_key_dir: PathBuf,
    },
}

/// A pre-initialized repository directory kept read-only after creation so
/// parallel cases within a shard (or across shards in a run via
/// [`SharedTemplateCache`]) can copy its worktree and share its key
/// directories instead of spawning per-case initialization subprocesses.
pub struct RepoTemplate {
    backing: TemplateBacking,
    readonly: bool,
}

impl RepoTemplate {
    pub(crate) fn from_backing(backing: TemplateBacking) -> Self {
        Self {
            backing,
            readonly: false,
        }
    }

    /// Builds a clean template repository in a fresh isolated environment.
    pub fn new(name: &str, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::new(name);
        init(&ord);
        Self {
            backing: TemplateBacking::Local(ord),
            readonly: false,
        }
    }

    /// Builds a clean template repository sharing `keys`'s key directories.
    pub fn sharing_keys(name: &str, keys: &OrdHarness, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::sharing_keys(name, keys);
        init(&ord);
        Self {
            backing: TemplateBacking::Local(ord),
            readonly: false,
        }
    }

    /// Loads or builds a run-scoped shared template repository under `key`.
    pub fn cached(key: &str, init: impl FnOnce(&OrdHarness)) -> Self {
        SharedTemplateCache::global().get_or_init(key, init)
    }

    /// Loads or builds a run-scoped shared template repository under `key`,
    /// seeding its key directories from `keys` when building.
    pub fn cached_sharing_keys(
        key: &str,
        keys: &RepoTemplate,
        init: impl FnOnce(&OrdHarness),
    ) -> Self {
        SharedTemplateCache::global()
            .get_or_init_with_metadata(
                key,
                Some(keys),
                |ord| {
                    init(ord);
                },
                |()| Vec::new(),
                |_| (),
            )
            .0
    }

    /// Loads or builds a run-scoped shared template repository and serialized
    /// metadata `M` under `key`.
    pub fn cached_with_metadata<M>(
        key: &str,
        init: impl FnOnce(&OrdHarness) -> M,
        encode: impl FnOnce(&M) -> Vec<u8>,
        decode: impl FnOnce(&[u8]) -> M,
    ) -> (Self, M) {
        SharedTemplateCache::global().get_or_init_with_metadata(key, None, init, encode, decode)
    }

    /// Loads or builds a run-scoped shared template repository and serialized
    /// metadata `M` under `key`, seeding its key directories from `keys` when
    /// building.
    pub fn cached_with_metadata_sharing_keys<M>(
        key: &str,
        keys: &RepoTemplate,
        init: impl FnOnce(&OrdHarness) -> M,
        encode: impl FnOnce(&M) -> Vec<u8>,
        decode: impl FnOnce(&[u8]) -> M,
    ) -> (Self, M) {
        SharedTemplateCache::global().get_or_init_with_metadata(
            key,
            Some(keys),
            init,
            encode,
            decode,
        )
    }

    /// Wraps an already-published persistent read-only template directory on disk.
    pub(crate) fn from_persistent_dir(path: PathBuf) -> Self {
        Self {
            backing: TemplateBacking::Local(OrdHarness::from_persistent_dir(path)),
            readonly: true,
        }
    }

    /// The underlying read-only process-local template environment.
    ///
    /// Panics if called on a run-scoped cached template; use [`Self::work`],
    /// [`Self::dir`], [`Self::key_dir`], or [`Self::sign_key_dir`] instead.
    pub fn ord(&self) -> &OrdHarness {
        match &self.backing {
            TemplateBacking::Local(ord) => ord,
            TemplateBacking::Cached { .. } => {
                panic!("RepoTemplate::ord() is only valid for process-local templates")
            }
        }
    }

    /// Root directory (HOME) of the read-only template.
    pub fn dir(&self) -> &Path {
        match &self.backing {
            TemplateBacking::Local(ord) => ord.dir(),
            TemplateBacking::Cached { root, .. } => root,
        }
    }

    /// Worktree directory of the read-only template.
    pub fn work(&self) -> PathBuf {
        match &self.backing {
            TemplateBacking::Local(ord) => ord.work(),
            TemplateBacking::Cached { work, .. } => work.clone(),
        }
    }

    /// Device key directory of the read-only template.
    pub fn key_dir(&self) -> PathBuf {
        match &self.backing {
            TemplateBacking::Local(ord) => ord.key_dir(),
            TemplateBacking::Cached { key_dir, .. } => key_dir.clone(),
        }
    }

    /// Signing key directory of the read-only template.
    pub fn sign_key_dir(&self) -> PathBuf {
        match &self.backing {
            TemplateBacking::Local(ord) => ord.sign_key_dir(),
            TemplateBacking::Cached { sign_key_dir, .. } => sign_key_dir.clone(),
        }
    }

    /// Copies a directory from this template into `to`, normalizing copied
    /// non-linked files to be writable when the template itself is stored
    /// read-only on disk.
    pub(crate) fn copy_dir(&self, from: &Path, to: &Path) {
        if self.readonly {
            crate::fixture::copy_dir_linking_objects_writable(from, to);
        } else {
            crate::fixture::copy_dir_linking_objects(from, to);
        }
    }

    /// Instantiates a fresh case environment by copying the template worktree
    /// without rebasing `.ord/git/config-cache`.
    pub(crate) fn instantiate_raw(&self, name: &str) -> OrdHarness {
        let ord = OrdHarness::with_key_dirs(name, self.key_dir(), self.sign_key_dir());
        let src_work = self.work();
        self.copy_dir(&src_work, &ord.work());
        ord
    }

    /// Instantiates a fresh case environment by copying the template worktree
    /// (hardlinking immutable object files when supported), rebasing
    /// `.ord/git/config-cache`, and sharing the template's key directories.
    pub fn instantiate(&self, name: &str) -> OrdHarness {
        let ord = self.instantiate_raw(name);
        rebase_config_cache_paths(&self.work(), &ord.work(), self.dir(), ord.dir());
        ord
    }

    /// Like [`Self::instantiate`], rooted in an executable temp directory for
    /// tests that execute scripts (such as Git hooks) from the worktree.
    pub fn instantiate_executable(&self, name: &str) -> OrdHarness {
        let ord = OrdHarness::with_shared_keys(
            crate::TestDir::new_executable(name),
            (self.key_dir(), self.sign_key_dir()),
        );
        let src_work = self.work();
        self.copy_dir(&src_work, &ord.work());
        rebase_config_cache_paths(&self.work(), &ord.work(), self.dir(), ord.dir());
        ord
    }
}
