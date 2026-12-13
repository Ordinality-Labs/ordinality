//! Order statistics for the benchmark's measurements (Requirement 15.5).
//!
//! Percentiles use the nearest-rank method: the `p`th percentile of `n`
//! sorted values is the value at rank `ceil(p * n / 100)`, counting from 1.
//! That is always one of the measured values. The median is the 50th
//! percentile, so for an even count it is the lower of the two middle values.
//! With fewer than 100 samples the 99th percentile is the maximum.

/// The median, 99th percentile and maximum of a set of measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// The 50th percentile (nearest rank).
    pub median: u64,
    /// The 99th percentile (nearest rank).
    pub p99: u64,
    /// The largest value.
    pub max: u64,
}

impl Summary {
    /// Summarizes `values`, which need not be sorted. `None` if it is empty.
    pub fn of(values: &[u64]) -> Option<Self> {
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        Some(Self {
            median: nearest_rank(&sorted, 50)?,
            p99: nearest_rank(&sorted, 99)?,
            max: sorted.last().copied()?,
        })
    }
}

/// The `percent`th percentile (1 to 100) of `sorted` by nearest rank.
/// `None` if `sorted` is empty.
pub fn nearest_rank(sorted: &[u64], percent: u64) -> Option<u64> {
    let n = u64::try_from(sorted.len()).ok()?;
    if n == 0 {
        return None;
    }
    let rank = percent
        .saturating_mul(n)
        .saturating_add(99)
        .checked_div(100)?;
    let index = usize::try_from(rank.max(1).saturating_sub(1)).ok()?;
    sorted
        .get(index.min(sorted.len().saturating_sub(1)))
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_has_no_summary() {
        assert_eq!(Summary::of(&[]), None);
    }

    #[test]
    fn single_value() {
        let s = Summary::of(&[7]).unwrap();
        assert_eq!((s.median, s.p99, s.max), (7, 7, 7));
    }

    #[test]
    fn nearest_rank_on_one_to_hundred() {
        let values: Vec<u64> = (1..=100).rev().collect();
        let s = Summary::of(&values).unwrap();
        assert_eq!((s.median, s.p99, s.max), (50, 99, 100));
    }

    #[test]
    fn even_count_takes_the_lower_middle_and_small_p99_is_the_max() {
        let s = Summary::of(&[10, 40, 20, 30]).unwrap();
        assert_eq!((s.median, s.p99, s.max), (20, 40, 40));
    }
}
