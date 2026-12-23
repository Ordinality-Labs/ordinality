//! Process environment lookups with thread-local test overlays.
//!
//! In production release builds (neither `test` nor `debug_assertions`), this
//! module delegates directly to `std::env` with zero thread-local state.
//! In test and debug builds, [`EnvGuard`] installs per-thread overrides
//! that are consulted before `std::env::var_os` and applied to child
//! [`std::process::Command`]s via [`apply_to_command`], eliminating process-wide
//! `std::env::set_var` / `std::env::remove_var` mutations.

#[cfg(not(any(test, debug_assertions)))]
mod prod {
    use std::ffi::OsString;
    use std::process::Command;

    /// Looks up an environment variable as an [`OsString`].
    pub fn var_os(name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    /// Looks up an environment variable as UTF-8.
    pub fn var(name: &str) -> Result<String, std::env::VarError> {
        std::env::var(name)
    }

    /// No-op in release builds without thread-local environment overrides.
    pub fn apply_to_command(_command: &mut Command) {}
}

#[cfg(not(any(test, debug_assertions)))]
pub use prod::{apply_to_command, var, var_os};

#[cfg(any(test, debug_assertions))]
mod overlay {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::marker::PhantomData;
    use std::process::Command;
    use std::rc::Rc;

    thread_local! {
        static OVERRIDES: RefCell<BTreeMap<String, Option<OsString>>> =
            const { RefCell::new(BTreeMap::new()) };
    }

    /// Looks up an environment variable as an [`OsString`], consulting active
    /// thread-local [`EnvGuard`] overrides first.
    pub fn var_os(name: &str) -> Option<OsString> {
        OVERRIDES.with(|cell| {
            if let Some(entry) = cell.borrow().get(name) {
                return entry.clone();
            }
            std::env::var_os(name)
        })
    }

    /// Looks up an environment variable as UTF-8, consulting active
    /// thread-local [`EnvGuard`] overrides first.
    pub fn var(name: &str) -> Result<String, std::env::VarError> {
        match var_os(name) {
            Some(value) => value.into_string().map_err(std::env::VarError::NotUnicode),
            None => Err(std::env::VarError::NotPresent),
        }
    }

    /// Applies the calling thread's active environment overrides to `command`.
    pub fn apply_to_command(command: &mut Command) {
        OVERRIDES.with(|cell| {
            for (name, value) in cell.borrow().iter() {
                match value {
                    Some(value) => {
                        command.env(name, value);
                    }
                    None => {
                        command.env_remove(name);
                    }
                }
            }
        });
    }

    /// Restores thread-local environment overrides when dropped.
    #[derive(Debug, Default)]
    pub struct EnvGuard {
        saved: BTreeMap<String, Option<Option<OsString>>>,
        _not_send: PhantomData<Rc<()>>,
    }

    impl EnvGuard {
        /// Starts recording thread-local environment overrides.
        pub fn new() -> Self {
            Self {
                saved: BTreeMap::new(),
                _not_send: PhantomData,
            }
        }

        /// Sets `name` to `value` in the calling thread's overlay, remembering
        /// the previous overlay entry once.
        pub fn set(&mut self, name: &str, value: impl AsRef<OsStr>) {
            self.remember(name);
            let value = value.as_ref().to_os_string();
            OVERRIDES.with(|cell| {
                cell.borrow_mut().insert(name.to_owned(), Some(value));
            });
        }

        /// Marks `name` as unset in the calling thread's overlay, remembering
        /// the previous overlay entry once.
        pub fn remove(&mut self, name: &str) {
            self.remember(name);
            OVERRIDES.with(|cell| {
                cell.borrow_mut().insert(name.to_owned(), None);
            });
        }

        fn remember(&mut self, name: &str) {
            if !self.saved.contains_key(name) {
                let previous = OVERRIDES.with(|cell| cell.borrow().get(name).cloned());
                self.saved.insert(name.to_owned(), previous);
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            OVERRIDES.with(|cell| {
                let mut map = cell.borrow_mut();
                for (name, previous) in &self.saved {
                    match previous {
                        Some(value) => {
                            map.insert(name.clone(), value.clone());
                        }
                        None => {
                            map.remove(name);
                        }
                    }
                }
            });
        }
    }
}

#[cfg(any(test, debug_assertions))]
pub use overlay::{apply_to_command, EnvGuard};
#[cfg(any(test, debug_assertions))]
pub use overlay::{var, var_os};

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    #[test]
    fn nested_guards_restore_previous_overrides_and_isolate_threads() {
        const KEY: &str = "ORD_TEST_THREAD_LOCAL_OVERLAY_KEY";
        assert_eq!(var_os(KEY), std::env::var_os(KEY));

        let mut outer = EnvGuard::new();
        outer.set(KEY, "outer");
        assert_eq!(var_os(KEY), Some(OsString::from("outer")));
        assert_eq!(var(KEY).as_deref(), Ok("outer"));

        // Another thread does not see this thread's override.
        let other_thread = std::thread::spawn(|| var_os(KEY)).join().unwrap();
        assert_eq!(other_thread, std::env::var_os(KEY));

        {
            let mut inner = EnvGuard::new();
            inner.remove(KEY);
            assert_eq!(var_os(KEY), None);
            inner.set(KEY, "inner");
            assert_eq!(var_os(KEY), Some(OsString::from("inner")));
        }

        assert_eq!(var_os(KEY), Some(OsString::from("outer")));
        drop(outer);
        assert_eq!(var_os(KEY), std::env::var_os(KEY));
    }
}
