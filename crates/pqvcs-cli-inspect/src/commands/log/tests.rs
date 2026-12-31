use super::format::format_stat_bar;
use super::{
    format_time, hex_prefix, prefix, resolve_render_options, type_name, GraphStyle, GraphStyleArg,
    RenderOptions, Style,
};

#[test]
fn times_are_utc_dates() {
    assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(999), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(1_000_000_000_000), "2001-09-09T01:46:40Z");
    // A leap day, and the day after it.
    assert_eq!(format_time(951_782_400_000), "2000-02-29T00:00:00Z");
    assert_eq!(format_time(951_868_800_000), "2000-03-01T00:00:00Z");
    // 2100 is not a leap year.
    assert_eq!(format_time(4_107_542_400_000), "2100-03-01T00:00:00Z");
    assert_eq!(format_time(4_107_456_000_000), "2100-02-28T00:00:00Z");
    assert_eq!(format_time(253_402_300_799_999), "9999-12-31T23:59:59Z");
}

#[test]
fn times_past_year_9999_and_u64_max_do_not_panic() {
    assert_eq!(format_time(253_402_300_800_000), "ms:253402300800000");
    assert_eq!(format_time(u64::MAX), format!("ms:{}", u64::MAX));
}

#[test]
fn prefixes_cut_and_never_panic() {
    assert_eq!(prefix("abcdef", 3), "abc");
    assert_eq!(prefix("ab", 3), "ab");
    assert_eq!(hex_prefix(&[0xab, 0xcd, 0xef], 4), "abcd");
    assert_eq!(hex_prefix(&[], 4), "");
}

#[test]
fn type_names_cover_every_type() {
    for t in 1..=12 {
        assert!(!type_name(t).starts_with("type "), "type {t}");
    }
    assert_eq!(type_name(99), "type 99");
    assert_eq!(type_name(0), "type 0");
}

#[test]
fn render_options_respect_terminal_and_no_color() {
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, true, true, true),
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: true,
        }
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, false, false, true),
        RenderOptions::ascii_plain()
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Auto, false, true, false),
        RenderOptions::ascii_plain()
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Unicode, false, false, false),
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        }
    );
    assert_eq!(
        resolve_render_options(GraphStyleArg::Ascii, true, false, false),
        RenderOptions {
            style: GraphStyle::Ascii,
            use_color: true,
        }
    );
}

#[test]
fn env_guard_controls_no_color_detection() {
    let mut guard = crate::env::EnvGuard::new();
    guard.remove("NO_COLOR");
    assert!(crate::env::var_os("NO_COLOR").is_none());
    guard.set("NO_COLOR", "1");
    assert!(crate::env::var_os("NO_COLOR").is_some());
}

#[test]
fn format_stat_bar_styles_added_and_deleted_segments() {
    assert_eq!(format_stat_bar(0, 0, Style::plain()), "");
    assert_eq!(format_stat_bar(0, 0, Style::colored()), "");

    let plain = format_stat_bar(3, 2, Style::plain());
    assert_eq!(plain, "+++--");
    assert!(!plain.as_bytes().contains(&0x1b));

    let colored = format_stat_bar(3, 2, Style::colored());
    assert_eq!(colored, "\x1b[32m+++\x1b[0m\x1b[31m--\x1b[0m");

    let add_only = format_stat_bar(2, 0, Style::colored());
    assert_eq!(add_only, "\x1b[32m++\x1b[0m");

    let del_only = format_stat_bar(0, 4, Style::colored());
    assert_eq!(del_only, "\x1b[31m----\x1b[0m");

    let scaled = format_stat_bar(100, 1, Style::colored());
    assert!(scaled.contains("\x1b[32m"));
    assert!(scaled.contains("\x1b[31m-\x1b[0m"));
}

#[test]
fn cached_read_store_get_batch_batches_unique_misses_populates_cache_and_preserves_order() {
    use std::cell::Cell;
    use std::collections::HashMap;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::{MemoryStore, ObjectStore};
    use pqvcs_kernel::KernelError;

    use super::format::CachedReadStore;

    struct SpyStore {
        inner: MemoryStore,
        gets: Cell<usize>,
        batch_gets: Cell<usize>,
        batch_get_items: Cell<usize>,
    }

    impl SpyStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                gets: Cell::new(0),
                batch_gets: Cell::new(0),
                batch_get_items: Cell::new(0),
            }
        }
    }

    impl ObjectStore for SpyStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }

        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.batch_gets.set(self.batch_gets.get() + 1);
            self.batch_get_items
                .set(self.batch_get_items.get() + ids.len());
            self.inner.get_batch(ids)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let encoded = |data: &[u8]| {
        Blob {
            content: data.to_vec(),
        }
        .encode()
        .unwrap()
    };

    let backing = SpyStore::new(HashAlgorithm::Sha384);
    let a_bytes = encoded(b"obj-a");
    let a_id = backing.put(&a_bytes).unwrap();
    let b_bytes = encoded(b"obj-b");
    let b_id = backing.put(&b_bytes).unwrap();
    let c_bytes = encoded(b"obj-c");
    let c_id = backing.put(&c_bytes).unwrap();
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded(b"missing"));

    let mut cache = HashMap::new();
    let store = CachedReadStore::new(&backing, &mut cache);

    // Empty slice makes zero backing calls.
    assert!(store.get_batch(&[]).unwrap().is_empty());
    assert_eq!(backing.gets.get(), 0);
    assert_eq!(backing.batch_gets.get(), 0);

    // Single-item slice delegates to `get` and populates cache.
    assert_eq!(store.get_batch(&[&a_id]).unwrap(), vec![a_bytes.clone()]);
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 0);

    // Multi-item batch serves cached `a_id`, deduplicates `b_id` and `c_id`,
    // calls `inner.get_batch` once, and preserves input order.
    let got = store
        .get_batch(&[&c_id, &a_id, &b_id, &c_id, &a_id])
        .unwrap();
    assert_eq!(
        got,
        vec![
            c_bytes.clone(),
            a_bytes.clone(),
            b_bytes.clone(),
            c_bytes.clone(),
            a_bytes.clone(),
        ]
    );
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 1);
    assert_eq!(backing.batch_get_items.get(), 2);

    // Repeated batch read hits cache with zero extra backing reads.
    let got_again = store.get_batch(&[&a_id, &b_id, &c_id]).unwrap();
    assert_eq!(got_again, vec![a_bytes, b_bytes, c_bytes]);
    assert_eq!(backing.gets.get(), 1);
    assert_eq!(backing.batch_gets.get(), 1);

    // Backing error propagates without polluting cache.
    let d_bytes = encoded(b"obj-d");
    let d_id = backing.put(&d_bytes).unwrap();
    let err = store.get_batch(&[&d_id, &missing_id]).unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)), "got {err:?}");
    assert!(!cache.contains_key(&d_id));
    assert!(!cache.contains_key(&missing_id));
}

#[test]
fn listing_defers_device_key_and_trust_store_until_needed() {
    use std::cell::Cell;

    use pqvcs_kernel::record::op_type;

    use super::Listing;
    use crate::ops::test_support::{fixture, init};
    use crate::ops::IndexedOp;
    use crate::term::Presentation;

    let mut f = fixture();
    let _first = init(&mut f);
    let device_key = f.device.key().key_id();
    let find_you_calls = Cell::new(0usize);

    let mut listing = Listing::open_with_store_and_presentation(
        &f.repo,
        f.repo.store(),
        &f.idx,
        |_| {
            find_you_calls.set(find_you_calls.get().saturating_add(1));
            Some(device_key)
        },
        Presentation::plain(),
    )
    .unwrap();

    // Opening a Listing must not eagerly invoke `find_you` or load `TrustStore`.
    assert_eq!(find_you_calls.get(), 0);
    assert!(listing.you.get().is_none());
    assert!(listing.trust.get().is_none());

    // Formatting an agent operation must not load `you` or `trust`.
    let base_op = f.idx.ops().first().unwrap().clone();
    let agent_op = IndexedOp {
        run: Some(vec![0xab; 16]),
        op_type: op_type::SNAPSHOT,
        ..base_op.clone()
    };
    let agent_label = listing.signer(&agent_op);
    assert!(
        agent_label.starts_with("agent abababab"),
        "unexpected agent signer label: {agent_label}"
    );
    assert_eq!(find_you_calls.get(), 0);
    assert!(listing.you.get().is_none());
    assert!(listing.trust.get().is_none());

    // Formatting a human operation lazily loads `you` and `trust` once.
    let human_label = listing.signer(&base_op);
    assert!(
        human_label.starts_with("you "),
        "unexpected human signer label: {human_label}"
    );
    assert_eq!(find_you_calls.get(), 1);
    assert_eq!(listing.you(), Some(&device_key));
    assert!(listing.trust.get().is_some());

    // Subsequent calls reuse cached OnceCell values without re-invoking `find_you`.
    let _ = listing.signer(&base_op);
    let _ = listing.trust();
    assert_eq!(find_you_calls.get(), 1);
}
