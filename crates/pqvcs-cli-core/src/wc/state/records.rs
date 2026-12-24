//! Sorted-`Vec` storage for [`super::WcState`] records.
//!
//! Keeps `(path, WcRecord)` entries strictly ascending by path bytes so
//! decoding from `.ord/wc-state` is linear time without rebuilding a
//! `BTreeMap`, while supporting binary-search lookup, mutation, and
//! prefix-range iteration.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::{Bound, Range, RangeBounds};

use super::WcRecord;

/// Sorted map of `/`-separated working-copy paths to [`WcRecord`]s backed by a
/// contiguous `Vec<(Vec<u8>, WcRecord)>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WcRecords {
    entries: Vec<(Vec<u8>, WcRecord)>,
}

impl WcRecords {
    /// An empty record collection.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// An empty record collection with space for `capacity` entries.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// Wraps entries already verified to be strictly ascending by path bytes.
    pub(crate) fn from_sorted_unique(entries: Vec<(Vec<u8>, WcRecord)>) -> Self {
        debug_assert!(entries
            .iter()
            .zip(entries.iter().skip(1))
            .all(|(a, b)| a.0 < b.0));
        Self { entries }
    }

    /// Number of stored records.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are no stored records.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all records.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The underlying sorted slice of `(path, record)` pairs.
    pub fn as_slice(&self) -> &[(Vec<u8>, WcRecord)] {
        &self.entries
    }

    /// Binary-searches for `key`, returning its index if present.
    pub fn index_of<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> Option<usize> {
        let needle = key.borrow();
        self.entries
            .binary_search_by(|(p, _)| p.as_slice().cmp(needle))
            .ok()
    }

    /// Returns a reference to the record for `key`, if present.
    pub fn get<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> Option<&WcRecord> {
        let idx = self.index_of(key)?;
        self.entries.get(idx).map(|(_, v)| v)
    }

    /// Returns a mutable reference to the record for `key`, if present.
    pub fn get_mut<Q: Borrow<[u8]> + ?Sized>(&mut self, key: &Q) -> Option<&mut WcRecord> {
        let idx = self.index_of(key)?;
        self.entries.get_mut(idx).map(|(_, v)| v)
    }

    /// Whether `key` is present.
    pub fn contains_key<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> bool {
        self.index_of(key).is_some()
    }

    /// Inserts `key` -> `value`, returning the previous record if `key` existed.
    pub fn insert(&mut self, key: Vec<u8>, value: WcRecord) -> Option<WcRecord> {
        match self
            .entries
            .binary_search_by(|(p, _)| p.as_slice().cmp(key.as_slice()))
        {
            Ok(i) => self
                .entries
                .get_mut(i)
                .map(|(_, v)| std::mem::replace(v, value)),
            Err(i) => {
                self.entries.insert(i, (key, value));
                None
            }
        }
    }

    /// Removes `key`, returning its record if it was present.
    pub fn remove<Q: Borrow<[u8]> + ?Sized>(&mut self, key: &Q) -> Option<WcRecord> {
        let idx = self.index_of(key)?;
        Some(self.entries.remove(idx).1)
    }

    /// Retains only the entries for which `f` returns `true`.
    pub fn retain(&mut self, mut f: impl FnMut(&Vec<u8>, &mut WcRecord) -> bool) {
        self.entries.retain_mut(|(k, v)| f(k, v));
    }

    /// Iterates over `(&path, &record)` pairs in ascending path order.
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            inner: self.entries.iter(),
        }
    }

    /// Iterates over `(&path, &mut record)` pairs in ascending path order.
    pub fn iter_mut(&mut self) -> IterMut<'_> {
        IterMut {
            inner: self.entries.iter_mut(),
        }
    }

    /// Iterates over paths in ascending order.
    pub fn keys(&self) -> Keys<'_> {
        Keys {
            inner: self.entries.iter(),
        }
    }

    /// Iterates over records in ascending path order.
    pub fn values(&self) -> Values<'_> {
        Values {
            inner: self.entries.iter(),
        }
    }

    /// Iterates over mutable records in ascending path order.
    pub fn values_mut(&mut self) -> ValuesMut<'_> {
        ValuesMut {
            inner: self.entries.iter_mut(),
        }
    }

    /// Computes the index range `[lo, hi)` corresponding to `bounds`.
    pub fn range_indices<R: RangeBounds<[u8]>>(&self, bounds: R) -> Range<usize> {
        let lo = match bounds.start_bound() {
            Bound::Unbounded => 0,
            Bound::Included(k) => self.entries.partition_point(|(p, _)| p.as_slice() < k),
            Bound::Excluded(k) => self.entries.partition_point(|(p, _)| p.as_slice() <= k),
        };
        let hi = match bounds.end_bound() {
            Bound::Unbounded => self.entries.len(),
            Bound::Included(k) => self.entries.partition_point(|(p, _)| p.as_slice() <= k),
            Bound::Excluded(k) => self.entries.partition_point(|(p, _)| p.as_slice() < k),
        };
        if lo > hi {
            lo..lo
        } else {
            lo..hi
        }
    }

    /// Iterates over `(&path, &record)` pairs whose path falls within `bounds`.
    pub fn range<R: RangeBounds<[u8]>>(&self, bounds: R) -> Iter<'_> {
        let idx = self.range_indices(bounds);
        let slice = self.entries.get(idx).unwrap_or(&[]);
        Iter {
            inner: slice.iter(),
        }
    }

    /// Removes all entries in the index range `range` in a single shift.
    pub fn drain_indices(&mut self, range: Range<usize>) {
        self.entries.drain(range);
    }

    /// Retains entries in `range` where `keep` returns `true`, removing the
    /// rest in a single O(N) pass.
    pub fn retain_in_indices(
        &mut self,
        range: Range<usize>,
        mut keep: impl FnMut(&Vec<u8>, &WcRecord) -> bool,
    ) {
        if range.is_empty() {
            return;
        }
        let mut idx = 0usize;
        self.entries.retain(|(k, v)| {
            let cur = idx;
            idx = idx.saturating_add(1);
            if cur >= range.start && cur < range.end {
                keep(k, v)
            } else {
                true
            }
        });
    }

    /// Returns the index range of strict descendants of `path` (i.e., keys
    /// starting with `path/`). When `path` is empty, returns `0..self.len()`.
    pub fn descendant_indices(&self, path: &[u8]) -> Range<usize> {
        if path.is_empty() {
            return 0..self.entries.len();
        }
        let mut lo = Vec::with_capacity(path.len().saturating_add(1));
        lo.extend_from_slice(path);
        lo.push(b'/');
        let mut hi = Vec::with_capacity(path.len().saturating_add(1));
        hi.extend_from_slice(path);
        hi.push(b'0');
        self.range_indices((
            Bound::Included(lo.as_slice()),
            Bound::Excluded(hi.as_slice()),
        ))
    }

    /// Returns all keys at `path` and below it.
    pub fn keys_under(&self, path: &[u8]) -> Vec<Vec<u8>> {
        if path.is_empty() {
            return self.entries.iter().map(|(k, _)| k.clone()).collect();
        }
        let desc = self.descendant_indices(path);
        let mut keys = Vec::with_capacity(desc.len().saturating_add(1));
        if let Some(slice) = self.entries.get(desc) {
            for (k, _) in slice {
                keys.push(k.clone());
            }
        }
        if self.contains_key(path) {
            keys.push(path.to_vec());
        }
        keys
    }

    /// Returns whether any record at `path` or below it satisfies `pred`, without
    /// allocating a key list.
    pub fn any_under(&self, path: &[u8], mut pred: impl FnMut(&WcRecord) -> bool) -> bool {
        if path.is_empty() {
            return self.entries.iter().any(|(_, r)| pred(r));
        }
        if let Some(rec) = self.get(path) {
            if pred(rec) {
                return true;
            }
        }
        let desc = self.descendant_indices(path);
        self.entries
            .get(desc)
            .is_some_and(|slice| slice.iter().any(|(_, r)| pred(r)))
    }

    /// Applies a batch of record upserts and deletions while maintaining
    /// strictly ascending path order.
    ///
    /// Small deltas update in place via binary search; larger deltas perform a
    /// single linear-time sorted merge.
    pub fn apply_delta(&mut self, upserts: &[(Vec<u8>, WcRecord)], deletes: &[Vec<u8>]) {
        if upserts.is_empty() && deletes.is_empty() {
            return;
        }
        const SMALL_DELTA_THRESHOLD: usize = 16;
        if upserts.len().saturating_add(deletes.len()) <= SMALL_DELTA_THRESHOLD {
            for path in deletes {
                self.remove(path);
            }
            for (path, rec) in upserts {
                self.insert(path.clone(), rec.clone());
            }
            return;
        }

        // Prepare sorted, deduplicated deletes and upserts (last upsert wins).
        let mut sorted_deletes: Vec<&[u8]> = deletes.iter().map(Vec::as_slice).collect();
        sorted_deletes.sort_unstable();
        sorted_deletes.dedup();

        let mut sorted_upserts: Vec<(usize, &Vec<u8>, &WcRecord)> = upserts
            .iter()
            .enumerate()
            .map(|(i, (k, v))| (i, k, v))
            .collect();
        sorted_upserts.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(&b.0)));
        // Deduplicate keeping the last entry for each path.
        let mut dedup_upserts: Vec<(&Vec<u8>, &WcRecord)> =
            Vec::with_capacity(sorted_upserts.len());
        for (_, k, v) in sorted_upserts {
            if let Some(last) = dedup_upserts.last_mut() {
                if last.0 == k {
                    last.1 = v;
                    continue;
                }
            }
            dedup_upserts.push((k, v));
        }

        let old = std::mem::take(&mut self.entries);
        let mut out = Vec::with_capacity(old.len().saturating_add(dedup_upserts.len()));
        let mut old_iter = old.into_iter().peekable();
        let mut del_iter = sorted_deletes.into_iter().peekable();
        let mut ups_iter = dedup_upserts.into_iter().peekable();

        while old_iter.peek().is_some() || ups_iter.peek().is_some() {
            let next_cmp = match (old_iter.peek(), ups_iter.peek()) {
                (Some((ok, _)), Some((uk, _))) => ok.as_slice().cmp(uk.as_slice()),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match next_cmp {
                Ordering::Less => {
                    if let Some((ok, ov)) = old_iter.next() {
                        while del_iter.peek().is_some_and(|&d| d < ok.as_slice()) {
                            let _ = del_iter.next();
                        }
                        if del_iter.peek().is_some_and(|&d| d == ok.as_slice()) {
                            let _ = del_iter.next();
                        } else {
                            out.push((ok, ov));
                        }
                    }
                }
                Ordering::Equal => {
                    let _ = old_iter.next();
                    if let Some((uk, uv)) = ups_iter.next() {
                        out.push((uk.clone(), uv.clone()));
                    }
                }
                Ordering::Greater => {
                    if let Some((uk, uv)) = ups_iter.next() {
                        out.push((uk.clone(), uv.clone()));
                    }
                }
            }
        }
        self.entries = out;
    }
}

impl<Q: Borrow<[u8]> + ?Sized> std::ops::Index<&Q> for WcRecords {
    type Output = WcRecord;

    #[allow(clippy::expect_used)]
    fn index(&self, key: &Q) -> &Self::Output {
        self.get(key).expect("no entry found for key")
    }
}

impl From<BTreeMap<Vec<u8>, WcRecord>> for WcRecords {
    fn from(map: BTreeMap<Vec<u8>, WcRecord>) -> Self {
        Self::from_sorted_unique(map.into_iter().collect())
    }
}

impl FromIterator<(Vec<u8>, WcRecord)> for WcRecords {
    fn from_iter<T: IntoIterator<Item = (Vec<u8>, WcRecord)>>(iter: T) -> Self {
        let mut indexed: Vec<(usize, Vec<u8>, WcRecord)> = iter
            .into_iter()
            .enumerate()
            .map(|(i, (k, v))| (i, k, v))
            .collect();
        indexed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let mut entries: Vec<(Vec<u8>, WcRecord)> = Vec::with_capacity(indexed.len());
        for (_, k, v) in indexed {
            if let Some(last) = entries.last_mut() {
                if last.0 == k {
                    last.1 = v;
                    continue;
                }
            }
            entries.push((k, v));
        }
        Self::from_sorted_unique(entries)
    }
}

impl IntoIterator for WcRecords {
    type Item = (Vec<u8>, WcRecord);
    type IntoIter = std::vec::IntoIter<(Vec<u8>, WcRecord)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

/// Borrowing iterator over `(&Vec<u8>, &WcRecord)` in ascending path order.
#[derive(Debug)]
pub struct Iter<'a> {
    inner: std::slice::Iter<'a, (Vec<u8>, WcRecord)>,
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Vec<u8>, &'a WcRecord);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, v)| (k, v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Iter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(k, v)| (k, v))
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a WcRecords {
    type Item = (&'a Vec<u8>, &'a WcRecord);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        Iter {
            inner: self.entries.iter(),
        }
    }
}

/// Mutably borrowing iterator over `(&Vec<u8>, &mut WcRecord)` in ascending path order.
#[derive(Debug)]
pub struct IterMut<'a> {
    inner: std::slice::IterMut<'a, (Vec<u8>, WcRecord)>,
}

impl<'a> Iterator for IterMut<'a> {
    type Item = (&'a Vec<u8>, &'a mut WcRecord);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, v)| (&*k, v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for IterMut<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(k, v)| (&*k, v))
    }
}

impl ExactSizeIterator for IterMut<'_> {}

impl<'a> IntoIterator for &'a mut WcRecords {
    type Item = (&'a Vec<u8>, &'a mut WcRecord);
    type IntoIter = IterMut<'a>;

    fn into_iter(self) -> Self::IntoIter {
        IterMut {
            inner: self.entries.iter_mut(),
        }
    }
}

/// Borrowing iterator over `&Vec<u8>` paths in ascending order.
#[derive(Debug)]
pub struct Keys<'a> {
    inner: std::slice::Iter<'a, (Vec<u8>, WcRecord)>,
}

impl<'a> Iterator for Keys<'a> {
    type Item = &'a Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, _)| k)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Keys<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(k, _)| k)
    }
}

impl ExactSizeIterator for Keys<'_> {}

/// Borrowing iterator over `&WcRecord` values in ascending path order.
#[derive(Debug)]
pub struct Values<'a> {
    inner: std::slice::Iter<'a, (Vec<u8>, WcRecord)>,
}

impl<'a> Iterator for Values<'a> {
    type Item = &'a WcRecord;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Values<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(_, v)| v)
    }
}

impl ExactSizeIterator for Values<'_> {}

/// Mutably borrowing iterator over `&mut WcRecord` values in ascending path order.
#[derive(Debug)]
pub struct ValuesMut<'a> {
    inner: std::slice::IterMut<'a, (Vec<u8>, WcRecord)>,
}

impl<'a> Iterator for ValuesMut<'a> {
    type Item = &'a mut WcRecord;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for ValuesMut<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(_, v)| v)
    }
}

impl ExactSizeIterator for ValuesMut<'_> {}
