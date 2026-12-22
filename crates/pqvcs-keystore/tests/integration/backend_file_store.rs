//! Key-file examples (M2 Requirements 7.2 to 7.7, 7.9, 17.4). Task 4.1.
//!
//! Locations are resolved through `KeyStore::locate` with a made-up
//! environment, so no test reads or changes the real user's variables or key
//! directories.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::{default_composite_algorithm, Profile, SigAlgorithm};
#[cfg(unix)]
use pqvcs_keystore::file::{fail_next_dir_sync_for_test, DirSyncFault};
use pqvcs_keystore::file::{
    unsupported_rename_error_for_test, DEVICE_KEY_DIR_NAME, DEVICE_KEY_DIR_VAR, MAX_KEY_FILE_LEN,
};
use pqvcs_keystore::{device_entry_name, durability_marker_name, Created, KeyStore, KeyStoreError};

/// A directory under the system temp dir, removed on drop (no `tempfile`
/// crate is pinned; as in `crates/pqvcs-kernel/tests/test_dir.rs`).
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("pqvcs-keystore-{name}-{}-{n}", std::process::id()));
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

/// A made-up environment.
fn env<'a>(vars: &'a [(&'a str, &'a Path)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    let map: HashMap<&str, OsString> = vars
        .iter()
        .map(|(k, v)| (*k, v.as_os_str().to_owned()))
        .collect();
    move |name| map.get(name).cloned()
}

/// The Device_Key_Dir in a made-up environment.
fn device_dir(vars: &[(&str, &Path)]) -> Option<PathBuf> {
    KeyStore::locate(DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_NAME, env(vars)).map(|s| s.dir().to_owned())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The lowercase hex digits of the Secret_Key_Text in `path`.
fn key_hex(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    text.trim_end()
        .strip_prefix("pqvcs-secret-key-v1:")
        .unwrap()
        .to_owned()
}

fn hex_decode(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn golden_secret_text(file: &str) -> String {
    let hex_text = file
        .lines()
        .find_map(|line| line.strip_prefix("text = "))
        .unwrap();
    String::from_utf8(hex_decode(hex_text)).unwrap()
}

/// The fixed 512-byte key-file cap is checked against the published golden
/// Secret_Key vectors, including CRLF, rather than only against freshly
/// generated keys.
#[test]
fn golden_secret_key_vectors_fit_the_fixed_file_cap() {
    let cases = [
        (
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-strict.txt"),
            260,
        ),
        (
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt"),
            426,
        ),
        (
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-interim-composite.txt"),
            448,
        ),
    ];
    for (vector, len) in cases {
        let text = golden_secret_text(vector);
        assert_eq!(text.len(), len);
        assert!(text.len() + 2 <= MAX_KEY_FILE_LEN, "with CRLF");
    }
}

#[test]
fn pqvcs_key_dir_comes_first_on_every_platform() {
    let t = TestDir::new("loc-var");
    let keys = t.path().join("keys");
    let other = t.path().join("other");
    let all = [
        ("PQVCS_KEY_DIR", keys.as_path()),
        ("LOCALAPPDATA", other.as_path()),
        ("XDG_DATA_HOME", other.as_path()),
        ("HOME", other.as_path()),
    ];
    assert_eq!(device_dir(&all), Some(keys.clone()));
    assert_eq!(device_dir(&all[..1]), Some(keys));
}

#[test]
fn an_empty_variable_counts_as_unset() {
    let t = TestDir::new("loc-empty");
    let home = t.path().join("home");
    let base = t.path().join("base");
    let empty = Path::new("");
    let vars = [
        ("PQVCS_KEY_DIR", empty),
        ("LOCALAPPDATA", base.as_path()),
        ("XDG_DATA_HOME", base.as_path()),
        ("HOME", home.as_path()),
    ];
    assert_eq!(device_dir(&vars), Some(base.join("pqvcs")));
    assert_eq!(device_dir(&[("PQVCS_KEY_DIR", empty)]), None);
}

#[cfg(not(windows))]
#[test]
fn xdg_data_home_then_home_local_share() {
    let t = TestDir::new("loc-xdg");
    let home = t.path().join("home");
    let xdg = t.path().join("xdg");
    let empty = Path::new("");
    assert_eq!(
        device_dir(&[("XDG_DATA_HOME", &xdg), ("HOME", &home)]),
        Some(xdg.join("pqvcs"))
    );
    for vars in [
        vec![("HOME", home.as_path())],
        vec![("XDG_DATA_HOME", empty), ("HOME", home.as_path())],
    ] {
        assert_eq!(
            device_dir(&vars),
            Some(home.join(".local").join("share").join("pqvcs"))
        );
    }
    // LOCALAPPDATA means nothing off Windows.
    assert_eq!(device_dir(&[("LOCALAPPDATA", &xdg)]), None);
    assert_eq!(device_dir(&[]), None);
}

#[cfg(windows)]
#[test]
fn local_app_data_on_windows() {
    let t = TestDir::new("loc-lad");
    let lad = t.path().join("LocalAppData");
    let other = t.path().join("other");
    assert_eq!(
        device_dir(&[
            ("LOCALAPPDATA", &lad),
            ("XDG_DATA_HOME", &other),
            ("HOME", &other)
        ]),
        Some(lad.join("pqvcs"))
    );
    // XDG_DATA_HOME and HOME mean nothing on Windows.
    assert_eq!(
        device_dir(&[("XDG_DATA_HOME", &other), ("HOME", &other)]),
        None
    );
}

#[test]
fn device_default_uses_the_device_variable_and_directory() {
    // Reads the real environment without changing it.
    let real = KeyStore::locate(DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_NAME, |n| {
        std::env::var_os(n)
    });
    match (KeyStore::device_default(), real) {
        (Ok(store), Some(expected)) => assert_eq!(store.dir(), expected.dir()),
        (Err(KeyStoreError::NoLocation), None) => {}
        (got, want) => panic!("{got:?} vs {want:?}"),
    }
}

#[test]
fn device_keys_never_use_the_signing_tool_directory() {
    let t = TestDir::new("loc-sign");
    let base = t.path().join("base");
    let home = t.path().join("home");
    let vars = [
        ("LOCALAPPDATA", base.as_path()),
        ("XDG_DATA_HOME", base.as_path()),
        ("HOME", home.as_path()),
        ("PQVCS_SIGN_KEY_DIR", t.path()),
    ];
    let device = device_dir(&vars).unwrap();
    let sign = KeyStore::locate("PQVCS_SIGN_KEY_DIR", "pqvcs-sign", env(&vars)).unwrap();
    assert_ne!(device, sign.dir());
    assert_eq!(device, base.join("pqvcs"));
}

/// On Windows this runs over SSH through `scripts/windows-check.sh`.
#[test]
fn each_location_variable_gets_the_key_file() {
    let t = TestDir::new("create-at");
    let mut cases: Vec<(&str, PathBuf, PathBuf)> =
        vec![("PQVCS_KEY_DIR", t.path().join("var"), t.path().join("var"))];
    if cfg!(windows) {
        cases.push((
            "LOCALAPPDATA",
            t.path().join("lad"),
            t.path().join("lad").join("pqvcs"),
        ));
    } else {
        cases.push((
            "XDG_DATA_HOME",
            t.path().join("xdg"),
            t.path().join("xdg").join("pqvcs"),
        ));
        cases.push((
            "HOME",
            t.path().join("home"),
            t.path().join("home/.local/share/pqvcs"),
        ));
    }
    for (var, value, expected) in cases {
        let store = KeyStore::locate(
            DEVICE_KEY_DIR_VAR,
            DEVICE_KEY_DIR_NAME,
            env(&[(var, &value)]),
        )
        .unwrap();
        assert_eq!(store.dir(), expected, "{var}");
        let entry = device_entry_name(default_composite_algorithm());
        let (key, created) = store.load_or_create(entry, Profile::Default).unwrap();
        assert_eq!(created, Created::New, "{var}");
        let file = expected.join(entry);
        assert!(file.is_file(), "{var}");
        let mut names: Vec<_> = std::fs::read_dir(&expected)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        let mut expected_names = vec![
            OsString::from(entry),
            OsString::from(durability_marker_name(entry)),
        ];
        expected_names.sort();
        assert_eq!(names, expected_names, "{var}");
        let again = store.load(entry).unwrap().unwrap();
        assert_eq!(again.key_id(), key.key_id(), "{var}");
    }
}

#[cfg(windows)]
#[test]
fn windows_local_app_data_over_ssh_creates_the_key_file_there() {
    let t = TestDir::new("win-lad");
    let lad = t.path().join("Local");
    let store = KeyStore::locate(
        DEVICE_KEY_DIR_VAR,
        DEVICE_KEY_DIR_NAME,
        env(&[("LOCALAPPDATA", &lad)]),
    )
    .unwrap();
    let (_, created) = store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    assert!(lad.join("pqvcs").join("device-key-strict").is_file());
}

#[test]
fn entry_names_per_algorithm_binding() {
    assert_eq!(
        device_entry_name(SigAlgorithm::CompositeMlDsa87EcdsaP384),
        "device-key-default"
    );
    assert_eq!(
        device_entry_name(SigAlgorithm::InterimMlDsa87EcdsaP384),
        "device-key-default-interim"
    );
    assert_eq!(
        device_entry_name(SigAlgorithm::MlDsa87),
        "device-key-strict"
    );
    // This build's Default_Profile binding.
    let expected = if cfg!(feature = "mldsa-context") {
        "device-key-default"
    } else {
        "device-key-default-interim"
    };
    assert_eq!(device_entry_name(default_composite_algorithm()), expected);

    // A created key is bound to the algorithm its entry name says.
    let t = TestDir::new("entry-alg");
    let store = KeyStore::file(t.path().join("keys"));
    for profile in [Profile::Default, Profile::Strict] {
        let alg = match profile {
            Profile::Default => default_composite_algorithm(),
            Profile::Strict => SigAlgorithm::MlDsa87,
        };
        let (key, _) = store
            .load_or_create(device_entry_name(alg), profile)
            .unwrap();
        assert_eq!(key.alg(), alg);
    }
}

#[test]
fn load_of_a_missing_entry_creates_nothing() {
    let t = TestDir::new("load-missing");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    assert!(store.load("device-key-strict").unwrap().is_none());
    assert!(!dir.exists());
}

#[test]
fn load_or_create_keeps_the_first_key() {
    let t = TestDir::new("keep");
    let store = KeyStore::file(t.path().join("keys"));
    let (first, created) = store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    let path = store.path("device-key-strict");
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"pqvcs-secret-key-v1:") && bytes.ends_with(b"\n"));
    // A later call with another profile still gets the stored key.
    let (second, created) = store
        .load_or_create("device-key-strict", Profile::Default)
        .unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(second.key_id(), first.key_id());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[cfg(unix)]
#[test]
fn unix_modes_on_creation_and_refusal_on_load() {
    let t = TestDir::new("modes");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    let file = store.path("device-key-strict");
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&file), 0o600);
    let before = std::fs::read(&file).unwrap();
    for (path, bad, good) in [
        (&file, 0o640, 0o600),
        (&file, 0o604, 0o600),
        (&dir, 0o750, 0o700),
    ] {
        set_mode(path, bad);
        for result in [
            store.load("device-key-strict").map(|_| ()),
            store
                .load_or_create("device-key-strict", Profile::Strict)
                .map(|_| ()),
        ] {
            match result {
                Err(KeyStoreError::Permissions { path: p }) => assert_eq!(&p, path),
                other => panic!("mode {bad:o}: {other:?}"),
            }
        }
        set_mode(path, good);
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }
    assert!(store.load("device-key-strict").unwrap().is_some());
}

#[test]
fn a_damaged_entry_is_named_and_left_unchanged() {
    let t = TestDir::new("damaged");
    let source = KeyStore::file(t.path().join("source"));
    source.load_or_create("k", Profile::Strict).unwrap();
    let good = std::fs::read(source.path("k")).unwrap();
    let mut flipped = good.clone();
    let i = flipped.len() - 2;
    flipped[i] = if flipped[i] == b'0' { b'1' } else { b'0' };
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"pqvcs-secret-key-v1:zz\n".to_vec(),
        good[..good.len() / 2].to_vec(),
        flipped,
        vec![0xff; 40],
        vec![b'a'; 600],
    ];
    for (n, bytes) in cases.into_iter().enumerate() {
        let dir = t.path().join(format!("case-{n}"));
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        set_mode(&dir, 0o700);
        let store = KeyStore::file(&dir);
        let file = store.path("device-key-strict");
        std::fs::write(&file, &bytes).unwrap();
        #[cfg(unix)]
        set_mode(&file, 0o600);
        for result in [
            store.load("device-key-strict").map(|_| ()),
            store
                .load_or_create("device-key-strict", Profile::Strict)
                .map(|_| ()),
        ] {
            let err = result.unwrap_err();
            assert!(
                matches!(&err, KeyStoreError::Damaged { entry } if entry == "device-key-strict"),
                "case {n}: {err:?}"
            );
            assert!(err.to_string().contains("device-key-strict"), "{err}");
            assert!(err.to_string().contains("damaged or incomplete"), "{err}");
        }
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "case {n}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "case {n}");
    }
}

#[cfg(not(feature = "mldsa-context"))]
fn rfc10073_composite_secret_text() -> String {
    use pqvcs_kernel::crypto::PublicKey;
    use pqvcs_kernel::encoding::{DomainTag, Encoder};

    fn hex_decode(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2));
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0xf)] as char);
        }
        out
    }

    let vectors =
        include_str!("../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
    let field = |name: &str| {
        let line = vectors
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap();
        hex_decode(line.split_once(" = ").unwrap().1)
    };
    let public = field("pk");
    let private = field("sk");
    let alg = SigAlgorithm::CompositeMlDsa87EcdsaP384;
    let key_id = PublicKey::from_encoded(alg, &public).unwrap().key_id();
    let mut e = Encoder::new(DomainTag::SECRET_KEY);
    e.bytes(alg.id());
    e.bytes(&private);
    e.bytes(key_id.as_bytes());
    format!("pqvcs-secret-key-v1:{}", hex_encode(&e.finish().unwrap()))
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn an_rfc_bound_key_is_context_unavailable_not_damaged_in_an_interim_build() {
    let t = TestDir::new("rfc-bound-interim");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let file = store.path("device-key-default");
    let bytes = format!("{}\n", rfc10073_composite_secret_text()).into_bytes();
    std::fs::write(&file, &bytes).unwrap();
    #[cfg(unix)]
    set_mode(&file, 0o600);

    let err = store.load("device-key-default").map(|_| ()).unwrap_err();
    assert!(
        matches!(
            err,
            KeyStoreError::Kernel(pqvcs_kernel::KernelError::ContextUnavailable)
        ),
        "{err:?}"
    );
    assert!(!err.to_string().contains("damaged or incomplete"), "{err}");
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

#[test]
fn no_key_hex_in_debug_or_display() {
    let t = TestDir::new("no-hex");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let (key, created) = store.load_or_create("k", Profile::Default).unwrap();
    let digits = key_hex(&store.path("k"));
    // Any 32-digit run of the key text would be a leak, except within the
    // Key_ID, which the text also carries and which is public.
    let key_id = format!("{:?}", key.key_id());
    let pieces: Vec<&str> = (0..digits.len() - 32)
        .step_by(16)
        .map(|i| &digits[i..i + 32])
        .filter(|p| !key_id.contains(p))
        .collect();
    assert!(pieces.len() >= 8);
    let mut shown = vec![
        format!("{key:?}"),
        format!("{created:?}"),
        format!("{store:?}"),
        store.describe(),
        format!("{:?}", store.load("k").unwrap()),
    ];

    // A damaged copy of the real key text.
    let damaged = KeyStore::file(t.path().join("damaged"));
    std::fs::create_dir(damaged.dir()).unwrap();
    #[cfg(unix)]
    set_mode(damaged.dir(), 0o700);
    let mut text = std::fs::read(store.path("k")).unwrap();
    let last = text.len() - 2;
    text[last] = if text[last] == b'0' { b'1' } else { b'0' };
    std::fs::write(damaged.path("k"), &text).unwrap();
    #[cfg(unix)]
    set_mode(&damaged.path("k"), 0o600);
    let mut errors = vec![damaged.load("k").unwrap_err()];

    // An entry that is a directory can't be read.
    let unreadable = KeyStore::file(t.path().join("unreadable"));
    std::fs::create_dir_all(unreadable.path("k")).unwrap();
    #[cfg(unix)]
    {
        set_mode(unreadable.dir(), 0o700);
        set_mode(&unreadable.path("k"), 0o700);
    }
    errors.push(unreadable.load("k").unwrap_err());

    #[cfg(unix)]
    {
        set_mode(&store.path("k"), 0o644);
        errors.push(store.load("k").unwrap_err());
        set_mode(&store.path("k"), 0o600);
    }
    errors.push(KeyStoreError::NoLocation);

    for e in &errors {
        shown.push(format!("{e:?}"));
        shown.push(e.to_string());
    }
    assert!(matches!(errors[0], KeyStoreError::Damaged { .. }));
    assert!(
        matches!(&errors[1], KeyStoreError::Unreadable { entry, .. } if entry == "k"),
        "{:?}",
        errors[1]
    );
    for s in &shown {
        for p in &pieces {
            assert!(!s.contains(p), "{s}");
        }
    }
}

/// 100,000 concurrent `nonce()` calls give 100,000 different values, each of
/// 19 or 20 decimal digits (the width `pqvcs-sign` budgets for in names).
// Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
#[test]
fn concurrent_nonces_never_repeat() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};

    const THREADS: usize = 8;
    const PER_THREAD: usize = 12_500;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                (0..PER_THREAD)
                    .map(|_| pqvcs_keystore::file::nonce())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut seen = HashSet::with_capacity(THREADS * PER_THREAD);
    for handle in handles {
        for n in handle.join().unwrap() {
            let digits = n.to_string().len();
            assert!((19..=20).contains(&digits), "{n} has {digits} digits");
            assert!(seen.insert(n), "duplicate nonce {n}");
        }
    }
    assert_eq!(seen.len(), 100_000);
}

/// A taken temporary name is skipped for a fresh one; the taken file is left
/// alone. Any other error is returned at once.
#[test]
fn create_temp_retries_a_taken_name_and_only_that() {
    use pqvcs_keystore::file::{create_private, create_temp};
    use std::cell::RefCell;
    use std::io;

    let t = TestDir::new("create-temp");
    let tried = RefCell::new(Vec::new());
    let (path, file) = create_temp(t.path(), "k".as_ref(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        if tried.borrow().len() <= 3 {
            // Taken: someone else's file now holds this name.
            std::fs::write(p, b"theirs")?;
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        create_private(p)
    });
    file.unwrap();
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 4);
    assert_eq!(tried.last(), Some(&path));
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 4, "{tried:?}");
    let prefix = format!("k.tmp-{}-", std::process::id());
    for p in &tried {
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&prefix), "{name}");
    }
    for p in &tried[..3] {
        assert_eq!(std::fs::read(p).unwrap(), b"theirs");
    }

    let calls = RefCell::new(0u32);
    let (_, file) = create_temp(t.path(), "k".as_ref(), |_| {
        *calls.borrow_mut() += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    });
    assert_eq!(file.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.into_inner(), 1);
}

#[test]
fn create_temp_stops_after_a_thousand_taken_names() {
    use pqvcs_keystore::file::{create_private, create_temp};
    use std::cell::RefCell;
    use std::io;

    let t = TestDir::new("create-temp-cap");
    let tried = RefCell::new(Vec::new());
    let (path, file) = create_temp(t.path(), "k".as_ref(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        Err(io::ErrorKind::AlreadyExists.into())
    });
    assert_eq!(file.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 1_000);
    assert_eq!(tried.last(), Some(&path));
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 1_000, "{tried:?}");

    let (path, file) = create_temp(t.path(), "k".as_ref(), create_private);
    file.unwrap();
    assert!(path.exists());
}

#[test]
fn unsupported_rename_error_classifier_covers_only_the_unsupported_class() {
    use std::io;

    assert!(unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::Unsupported,
        "no no-replace rename"
    )));
    assert!(!unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "permission denied"
    )));
    assert!(!unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::NotFound,
        "missing directory"
    )));

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::io::Errno;

        for errno in [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS] {
            assert!(
                unsupported_rename_error_for_test(&io::Error::from(errno)),
                "{errno:?}"
            );
        }
        for errno in [
            Errno::ACCESS,
            Errno::PERM,
            Errno::NOENT,
            Errno::NOSPC,
            Errno::ROFS,
        ] {
            assert!(
                !unsupported_rename_error_for_test(&io::Error::from(errno)),
                "{errno:?}"
            );
        }
    }
}

/// A real no-replace rename failure that is not platform support becomes the
/// store's ordinary I/O error, not the "use another volume" error.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[test]
fn a_rename_failure_other_than_unsupported_maps_to_io() {
    let t = TestDir::new("rename-io");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let tmp = dir.join("missing-tmp");
    let path = store.path("device-key-strict");

    let err = store
        .publish_no_replace_error_for_test("device-key-strict", &tmp, &path)
        .unwrap_err();
    match err {
        KeyStoreError::Io { path: p, source } => {
            assert_eq!(p, path);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            assert!(!unsupported_rename_error_for_test(&source));
        }
        other => panic!("{other:?}"),
    }
    assert!(!path.exists());
}

/// Whether this platform has a rename that refuses to replace, so the publish
/// where hard links fail can run (issue #30).
const FALLBACK_PUBLISHES: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
));

/// The names in `dir`, sorted.
fn sorted_names(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// Devin Review on PR #42, finding 1: the store never deletes or changes a
/// file it didn't make, such as a key saved by `pqvcs-sign keygen --out
/// <dir>/<entry>.lock`.
#[test]
fn the_fallback_leaves_a_file_named_like_a_lock_byte_for_byte() {
    let t = TestDir::new("sidecar");
    let dir = t.path().join("keys");
    // A real key, made by another store, saved under the sidecar's name.
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    KeyStore::file(&other)
        .load_or_create(entry, Profile::Default)
        .unwrap();
    let saved = std::fs::read(other.join(entry)).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let sidecar = dir.join(format!("{entry}.lock"));
    std::fs::write(&sidecar, &saved).unwrap();
    #[cfg(unix)]
    set_mode(&sidecar, 0o600);

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .load_or_create(entry, Profile::Default);
    let mut expected = vec![OsString::from(format!("{entry}.lock"))];
    if FALLBACK_PUBLISHES {
        assert!(matches!(r, Ok((_, Created::New))), "{r:?}");
        expected.push(OsString::from(entry));
        expected.push(OsString::from(durability_marker_name(entry)));
        expected.sort();
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(&sidecar).unwrap(), saved);
    assert_eq!(sorted_names(&dir), expected);
}

/// Devin Review on PR #42, finding 2: a key another tool creates at the entry
/// after this store found it absent, as `pqvcs-sign keygen --out <entry>`
/// can, is never replaced. The store loads it as a lost race, or, where no
/// no-replace rename exists, fails and leaves it as it was.
#[test]
fn the_fallback_keeps_a_key_created_just_before_its_publish() {
    let t = TestDir::new("rival");
    let dir = t.path().join("keys");
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    let (rival_key, _) = KeyStore::file(&other)
        .load_or_create(entry, Profile::Default)
        .unwrap();
    let rival = std::fs::read(other.join(entry)).unwrap();

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .with_rival_before_publish(&rival)
        .load_or_create(entry, Profile::Default);
    if FALLBACK_PUBLISHES {
        let (key, created) = r.unwrap();
        assert_eq!(created, Created::Existing);
        assert_eq!(key.key_id(), rival_key.key_id());
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(dir.join(entry)).unwrap(), rival);
    // The temporary file is gone and only the entry (and, after confirmed
    // lost-race recovery, its durability marker) is present.
    let mut expected = vec![OsString::from(entry)];
    if FALLBACK_PUBLISHES {
        expected.push(OsString::from(durability_marker_name(entry)));
        expected.sort();
    }
    assert_eq!(sorted_names(&dir), expected);
}

/// Where no no-replace rename exists, a store without hard links creates
/// nothing and says why.
#[test]
fn the_fallback_without_a_no_replace_rename_creates_nothing() {
    if FALLBACK_PUBLISHES {
        return;
    }
    let t = TestDir::new("norename");
    let dir = t.path().join("keys");
    let entry = device_entry_name(default_composite_algorithm());
    let r = KeyStore::file(&dir)
        .without_hard_links()
        .load_or_create(entry, Profile::Default);
    let e = r.unwrap_err();
    assert!(matches!(e, KeyStoreError::NoAtomicCreate { .. }), "{e:?}");
    assert!(e.to_string().contains("another volume"), "{e}");
    assert_eq!(sorted_names(&dir), Vec::<OsString>::new());
}

/// A directory-open or directory-flush failure after a successful publish is
/// uncertain, and a retry reuses the key already published instead of
/// generating a replacement. Covers both the hard-link publish and the
/// no-replace rename fallback. The failures are simulated in disposable
/// directories; they are not physical power-loss evidence.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn directory_sync_failure_after_publish_is_uncertain_and_retry_preserves_the_key() {
    for hard_links in [true, false] {
        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            let t = TestDir::new("publish-uncertain");
            let dir = t.path().join(if hard_links { "link" } else { "rename" });
            let store = KeyStore::file(&dir);
            let store = if hard_links {
                store
            } else {
                store.without_hard_links()
            };
            // Precreate the key directory so the injected fault is consumed by
            // the post-publish barrier, not by the parent-directory barrier.
            std::fs::create_dir(&dir).unwrap();
            set_mode(&dir, 0o700);
            fail_next_dir_sync_for_test(&dir, fault);

            let err = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap_err();
            match err {
                KeyStoreError::PublicationUncertain {
                    entry,
                    dir: reported,
                    source,
                } => {
                    assert_eq!(entry, "device-key-strict");
                    assert_eq!(reported, dir);
                    assert!(
                        source.to_string().contains("injected directory"),
                        "{source}"
                    );
                }
                other => panic!("{other:?}"),
            }
            let path = store.path("device-key-strict");
            let published = std::fs::read(&path).unwrap();

            // The retry repeats the barrier before it uses the visible key.
            // A second injected failure is therefore still uncertain rather
            // than an unconfirmed success.
            fail_next_dir_sync_for_test(&dir, fault);
            let retry_err = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap_err();
            assert!(
                matches!(retry_err, KeyStoreError::PublicationUncertain { .. }),
                "{retry_err:?}"
            );

            let (key, created) = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap();
            assert_eq!(created, Created::Existing);
            assert_eq!(std::fs::read(&path).unwrap(), published);
            let (again, created) = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap();
            assert_eq!(created, Created::Existing);
            assert_eq!(again.key_id(), key.key_id());
        }
    }
}

/// The same injected directory failure before publication is an ordinary
/// clean failure: no key was generated or published, so a retry creates a new
/// key normally.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn directory_sync_failure_before_publish_is_not_uncertain_publication() {
    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let t = TestDir::new("prepublish-sync-failure");
        let dir = t.path().join("keys");
        let store = KeyStore::file(&dir);
        fail_next_dir_sync_for_test(t.path(), fault);

        let err = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap_err();
        assert!(matches!(err, KeyStoreError::Io { .. }), "{err:?}");
        assert!(!store.path("device-key-strict").exists());

        // The retry must repeat the parent barrier even though the first
        // attempt left the key directory visible.
        assert!(store.dir().is_dir());
        fail_next_dir_sync_for_test(t.path(), fault);
        let retry_err = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap_err();
        assert!(
            matches!(retry_err, KeyStoreError::Io { .. }),
            "{retry_err:?}"
        );
        assert!(!store.path("device-key-strict").exists());

        let (_, created) = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap();
        assert_eq!(created, Created::New);
    }
}

/// Once a key's durability has been confirmed, subsequent `load_or_create` and
/// `confirm_durability` calls skip `sync_dir_and_parents` completely.
#[cfg(unix)]
#[test]
fn confirmed_key_skips_directory_and_parent_sync_on_subsequent_loads() {
    let t = TestDir::new("confirmed-skip-sync");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let entry = "device-key-strict";
    let (created_key, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::New);
    let marker_path = store.durability_marker_path(entry);
    assert!(marker_path.is_file());
    let marker_text = std::fs::read_to_string(&marker_path).unwrap();
    let secret_text = created_key.to_text().unwrap();
    assert!(!marker_text.contains(secret_text.as_str()));

    // Queue faults on both the keystore directory and its parent. Because the
    // entry is already confirmed, neither fault should be triggered.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    fail_next_dir_sync_for_test(t.path(), DirSyncFault::Flush);

    let (loaded, status) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(status, Created::Existing);
    assert_eq!(loaded.key_id(), created_key.key_id());
    store.confirm_durability(entry).unwrap();

    // Removing the marker makes the entry unconfirmed again, so the queued
    // faults are now hit and return PublicationUncertain.
    std::fs::remove_file(&marker_path).unwrap();
    let err = store.confirm_durability(entry).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert!(!marker_path.exists());
    // Drain the remaining fault on `dir`.
    let err2 = store.confirm_durability(entry).unwrap_err();
    assert!(
        matches!(err2, KeyStoreError::PublicationUncertain { .. }),
        "{err2:?}"
    );
    assert!(!marker_path.exists());
    // Now confirmation succeeds and recreates the marker.
    store.confirm_durability(entry).unwrap();
    assert!(marker_path.is_file());
}

/// An externally created key (no confirmation marker) is flushed once on first
/// load, then confirmed so later loads skip directory syncs.
#[cfg(unix)]
#[test]
fn external_unconfirmed_key_is_confirmed_once_then_skips_sync() {
    let t = TestDir::new("external-confirm-once");
    let other = t.path().join("other");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    let (ext_key, _) = KeyStore::file(&other)
        .load_or_create(entry, Profile::Strict)
        .unwrap();
    let raw = std::fs::read(other.join(entry)).unwrap();

    std::fs::create_dir(&dir).unwrap();
    set_mode(&dir, 0o700);
    std::fs::write(dir.join(entry), &raw).unwrap();
    set_mode(&dir.join(entry), 0o600);

    let store = KeyStore::file(&dir);
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.load_or_create(entry, Profile::Strict).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert!(!store.durability_marker_path(entry).exists());

    // Retry succeeds and writes the confirmation marker.
    let (loaded, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(loaded.key_id(), ext_key.key_id());
    assert!(store.durability_marker_path(entry).is_file());

    // Subsequent load skips sync_dir_and_parents.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let (again, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(again.key_id(), ext_key.key_id());
    // Clean up unused fault on this thread.
    let _ = pqvcs_keystore::file::sync_dir(&dir);
}

/// A rival file sitting at `<entry>.durable` (without our marker header) is
/// never overwritten or deleted, and the store conservatively re-runs
/// `confirm_durability`.
#[cfg(unix)]
#[test]
fn rival_file_at_marker_path_is_never_overwritten_and_remains_unconfirmed() {
    let t = TestDir::new("rival-marker");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    std::fs::create_dir(&dir).unwrap();
    set_mode(&dir, 0o700);
    let rival_path = dir.join(durability_marker_name(entry));
    let rival_bytes = b"not a durability marker - rival user file\n";
    std::fs::write(&rival_path, rival_bytes).unwrap();
    set_mode(&rival_path, 0o600);

    let store = KeyStore::file(&dir);
    let (key, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::New);
    assert_eq!(std::fs::read(&rival_path).unwrap(), rival_bytes);

    // Because the rival file was not overwritten, the entry stays unconfirmed
    // and conservatively flushes on load.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.load_or_create(entry, Profile::Strict).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&rival_path).unwrap(), rival_bytes);
    let (loaded, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(loaded.key_id(), key.key_id());
    assert_eq!(std::fs::read(&rival_path).unwrap(), rival_bytes);
}

/// A stale marker with our header for a different Key_ID is treated as
/// unconfirmed, runs `sync_dir_and_parents`, and updates the marker to match.
#[cfg(unix)]
#[test]
fn stale_marker_for_different_key_id_reconfirms_and_updates() {
    let t = TestDir::new("stale-marker");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    let store = KeyStore::file(&dir);
    let (key, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    let marker_path = store.durability_marker_path(entry);
    std::fs::write(
        &marker_path,
        b"pqvcs-keystore-durable-v1\n0000000000000000000000000000000000000000000000000000000000000000\n",
    )
    .unwrap();
    set_mode(&marker_path, 0o600);

    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.load_or_create(entry, Profile::Strict).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );

    let (loaded, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(loaded.key_id(), key.key_id());

    // Now updated: subsequent load skips sync.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    store.confirm_durability(entry).unwrap();
    let _ = pqvcs_keystore::file::sync_dir(&dir);
}
