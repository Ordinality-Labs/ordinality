//! Batch delta application for [`WcRecords`].

use std::cmp::Ordering;

use super::{span_slice, PathArenaMap, WcRecord, WcRecords};

#[cfg(test)]
std::thread_local! {
    static APPLY_DELTA_TRUSTED_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
impl WcRecords {
    /// Resets the test-only `apply_delta_trusted` invocation counter on the current thread.
    pub(in crate::wc::state) fn reset_apply_delta_trusted_count() {
        APPLY_DELTA_TRUSTED_COUNT.with(|c| c.set(0));
    }

    /// Returns the number of `apply_delta_trusted` invocations on the current thread.
    pub(in crate::wc::state) fn apply_delta_trusted_count() -> usize {
        APPLY_DELTA_TRUSTED_COUNT.with(std::cell::Cell::get)
    }
}

impl WcRecords {
    /// Applies a batch of record upserts and deletions while maintaining
    /// strictly ascending path order.
    ///
    /// Small deltas update in place via binary search; larger deltas perform a
    /// single linear-time sorted merge into a compact arena.
    pub fn apply_delta(&mut self, upserts: &[(Vec<u8>, WcRecord)], deletes: &[Vec<u8>]) {
        if upserts.is_empty() && deletes.is_empty() {
            return;
        }
        self.summary_dirty = true;
        self.apply_delta_trusted(upserts, deletes);
    }

    /// Internal delta application used by [`super::super::WcState`] when
    /// summary flags are updated alongside the delta.
    pub(crate) fn apply_delta_trusted(
        &mut self,
        upserts: &[(Vec<u8>, WcRecord)],
        deletes: &[Vec<u8>],
    ) {
        #[cfg(test)]
        APPLY_DELTA_TRUSTED_COUNT.with(|c| c.set(c.get().saturating_add(1)));
        if upserts.is_empty() && deletes.is_empty() {
            return;
        }
        const SMALL_DELTA_THRESHOLD: usize = 16;
        if upserts.len().saturating_add(deletes.len()) <= SMALL_DELTA_THRESHOLD {
            for path in deletes {
                self.inner.remove(path.as_slice());
            }
            for (path, rec) in upserts {
                self.inner.insert(path.as_slice(), rec.clone());
            }
            return;
        }

        // Prepare sorted, deduplicated deletes and upserts (last upsert wins).
        let mut sorted_deletes: Vec<&[u8]> = deletes.iter().map(Vec::as_slice).collect();
        sorted_deletes.sort_unstable();
        sorted_deletes.dedup();

        let mut sorted_upserts: Vec<(usize, &[u8], &WcRecord)> = upserts
            .iter()
            .enumerate()
            .map(|(i, (k, v))| (i, k.as_slice(), v))
            .collect();
        sorted_upserts.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(&b.0)));
        let mut dedup_upserts: Vec<(&[u8], &WcRecord)> = Vec::with_capacity(sorted_upserts.len());
        for (_, k, v) in sorted_upserts {
            if let Some(last) = dedup_upserts.last_mut()
                && last.0 == k
            {
                last.1 = v;
                continue;
            }
            dedup_upserts.push((k, v));
        }

        let old = std::mem::take(&mut self.inner);
        let mut out = PathArenaMap::with_capacity(old.len().saturating_add(dedup_upserts.len()));
        out.path_bytes.reserve(old.live_path_bytes);
        let old_bytes = old.path_bytes;
        let mut old_iter = old.entries.into_iter().peekable();
        let mut del_iter = sorted_deletes.into_iter().peekable();
        let mut ups_iter = dedup_upserts.into_iter().peekable();

        while old_iter.peek().is_some() || ups_iter.peek().is_some() {
            let next_cmp = match (old_iter.peek(), ups_iter.peek()) {
                (Some((os, _)), Some((uk, _))) => span_slice(&old_bytes, *os).cmp(uk),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match next_cmp {
                Ordering::Less => {
                    if let Some((os, ov)) = old_iter.next() {
                        let ok = span_slice(&old_bytes, os);
                        while del_iter.peek().is_some_and(|&d| d < ok) {
                            let _ = del_iter.next();
                        }
                        if del_iter.peek().is_some_and(|&d| d == ok) {
                            let _ = del_iter.next();
                        } else {
                            out.push_raw(ok, ov);
                        }
                    }
                }
                Ordering::Equal => {
                    let _ = old_iter.next();
                    if let Some((uk, uv)) = ups_iter.next() {
                        out.push_raw(uk, uv.clone());
                    }
                }
                Ordering::Greater => {
                    if let Some((uk, uv)) = ups_iter.next() {
                        out.push_raw(uk, uv.clone());
                    }
                }
            }
        }
        self.inner = out;
    }
}
