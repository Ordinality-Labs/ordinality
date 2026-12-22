//! Property 7 of M2 (design.md, "Correctness Properties"). Task 4.2.
//!
//! Runs on Linux and, through `scripts/windows-check.sh`, on Windows.
//! Locations come from a made-up environment passed to `KeyStore::locate`,
//! so the real user's variables and key directories are never touched.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::{default_composite_algorithm, Profile, SigAlgorithm};
use pqvcs_keystore::file::{DEVICE_KEY_DIR_NAME, DEVICE_KEY_DIR_VAR};
use pqvcs_keystore::{device_entry_name, Created, KeyStore, KeyStoreError};
use proptest::prelude::*;

/// A directory under the system temp dir, removed on drop (no `tempfile`
/// crate is pinned; as in `crates/pqvcs-kernel/tests/test_dir.rs`).
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("pqks-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Copy)]
enum Call {
    Load,
    LoadOrCreate,
}

fn calls() -> impl Strategy<Value = Call> {
    prop_oneof![Just(Call::Load), Just(Call::LoadOrCreate)]
}

fn profiles() -> impl Strategy<Value = Profile> {
    prop_oneof![Just(Profile::Default), Just(Profile::Strict)]
}

fn entry_for(profile: Profile) -> &'static str {
    device_entry_name(match profile {
        Profile::Default => default_composite_algorithm(),
        Profile::Strict => SigAlgorithm::MlDsa87,
    })
}

fn names(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// How a made-up environment sets one variable.
#[derive(Debug, Clone, Copy)]
enum Var {
    Unset,
    Empty,
    Set,
}

fn vars() -> impl Strategy<Value = Var> {
    prop_oneof![Just(Var::Unset), Just(Var::Empty), Just(Var::Set)]
}

const LOCATION_VARS: [&str; 5] = [
    "PQVCS_KEY_DIR",
    "PQVCS_SIGN_KEY_DIR",
    "LOCALAPPDATA",
    "XDG_DATA_HOME",
    "HOME",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    // Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
    #[test]
    fn a_changed_key_file_fails_every_later_call_and_is_left_unchanged(
        change in prop_oneof![
            (any::<usize>(), any::<u8>()).prop_map(|(i, b)| (0u8, i, b)),
            any::<usize>().prop_map(|i| (1u8, i, 0)),
            Just((2u8, 0usize, 0u8)),
        ],
        later in proptest::collection::vec((calls(), profiles()), 1..4),
        profile in profiles(),
    ) {
        let t = TestDir::new("dmg");
        let store = KeyStore::file(t.path().join("keys"));
        let entry = entry_for(profile);
        store.load_or_create(entry, profile).unwrap();
        let path = store.path(entry);
        let mut bytes = std::fs::read(&path).unwrap();
        match change {
            // Change one byte to a different value.
            (0, i, b) => {
                let i = i % bytes.len();
                bytes[i] = if bytes[i] == b { b.wrapping_add(1) } else { b };
            }
            // Truncate; dropping only the final newline would leave a valid key.
            (1, i, _) => bytes.truncate(i % (bytes.len() - 1)),
            // Empty it.
            _ => bytes.clear(),
        }
        // Rewrite in place, keeping the file and its mode.
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
            .unwrap();

        for (call, p) in later {
            let err = match call {
                Call::Load => store.load(entry).map(|_| ()).unwrap_err(),
                Call::LoadOrCreate => store.load_or_create(entry, p).map(|_| ()).unwrap_err(),
            };
            prop_assert!(
                matches!(&err, KeyStoreError::Damaged { entry: e } if e == entry),
                "{:?}",
                err
            );
            prop_assert!(err.to_string().contains(entry), "{}", err);
            prop_assert_eq!(&std::fs::read(&path).unwrap(), &bytes);
            prop_assert_eq!(names(store.dir()), vec![OsString::from(entry)]);
        }
    }

    // Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
    #[test]
    fn device_keys_are_created_only_in_the_device_key_dir(
        settings in proptest::array::uniform5(vars()),
        profile in profiles(),
    ) {
        let t = TestDir::new("loc");
        let mut map: HashMap<&str, OsString> = HashMap::new();
        let mut value = HashMap::new();
        for (name, setting) in LOCATION_VARS.iter().zip(settings) {
            let v = t.path().join(name.to_ascii_lowercase());
            match setting {
                Var::Unset => {}
                Var::Empty => {
                    map.insert(*name, OsString::new());
                }
                Var::Set => {
                    map.insert(*name, v.clone().into_os_string());
                    value.insert(*name, v);
                }
            }
        }
        let env = |name: &str| map.get(name).cloned();

        // The Device_Key_Dir rule (Requirement 7.2), written out again.
        let expected = if let Some(v) = value.get("PQVCS_KEY_DIR") {
            Some(v.clone())
        } else if cfg!(windows) {
            value.get("LOCALAPPDATA").map(|v| v.join("pqvcs"))
        } else if let Some(v) = value.get("XDG_DATA_HOME") {
            Some(v.join("pqvcs"))
        } else {
            value.get("HOME").map(|v| v.join(".local").join("share").join("pqvcs"))
        };
        let device = KeyStore::locate(DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_NAME, env);
        prop_assert_eq!(device.as_ref().map(|s| s.dir().to_owned()), expected);
        let sign = KeyStore::locate("PQVCS_SIGN_KEY_DIR", "pqvcs-sign", env);

        if let Some(device) = device {
            if let Some(sign) = &sign {
                prop_assert_ne!(device.dir(), sign.dir());
            }
            let entry = entry_for(profile);
            let (_, created) = device.load_or_create(entry, profile).unwrap();
            prop_assert_eq!(created, Created::New);
            prop_assert_eq!(names(device.dir()), vec![OsString::from(entry)]);
            if let Some(sign) = &sign {
                prop_assert!(!sign.dir().exists(), "{}", sign.dir().display());
            }
        }
    }
}
