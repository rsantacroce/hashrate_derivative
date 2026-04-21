//! Quantization of the continuous realized-difficulty value into a finite
//! outcome set. Enum-style DLC encoding: each bucket is a distinct message
//! the oracle can attest to.
//!
//! Liquid's covenant operates on `realized` directly; DLCs cannot, so we
//! trade continuity for a CET set of size `count`. The payoff evaluated at
//! a bucket's midpoint approximates the true payoff curve with error bounded
//! by `(bucket_width * notional_sats_per_unit) / 2` — tune `count` vs. grid
//! span to keep this below the caller's tolerance.

use serde::{Deserialize, Serialize};

pub type BucketIndex = u32;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BucketGrid {
    pub lo: i64,
    pub hi: i64,
    pub count: BucketIndex,
}

impl BucketGrid {
    pub fn new(lo: i64, hi: i64, count: BucketIndex) -> anyhow::Result<Self> {
        anyhow::ensure!(hi > lo, "grid hi must exceed lo");
        anyhow::ensure!(count >= 2, "need at least 2 buckets");
        Ok(Self { lo, hi, count })
    }

    pub fn width(&self) -> i64 {
        (self.hi - self.lo) / self.count as i64
    }

    /// Map a realized value to a bucket index, clamping to edges.
    pub fn bucket_of(&self, realized: i64) -> BucketIndex {
        if realized <= self.lo {
            return 0;
        }
        if realized >= self.hi {
            return self.count - 1;
        }
        let w = self.width();
        let idx = ((realized - self.lo) / w) as BucketIndex;
        idx.min(self.count - 1)
    }

    /// Representative value for a bucket — midpoint, used to compute payoff.
    pub fn midpoint(&self, idx: BucketIndex) -> i64 {
        let w = self.width();
        self.lo + (idx as i64) * w + w / 2
    }

    pub fn indices(&self) -> impl Iterator<Item = BucketIndex> {
        0..self.count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_edges_clamp() {
        let g = BucketGrid::new(100, 200, 10).unwrap();
        assert_eq!(g.bucket_of(50), 0);
        assert_eq!(g.bucket_of(100), 0);
        assert_eq!(g.bucket_of(250), 9);
        assert_eq!(g.bucket_of(200), 9);
    }

    #[test]
    fn bucket_midpoints_span_grid() {
        let g = BucketGrid::new(0, 100, 10).unwrap();
        assert_eq!(g.midpoint(0), 5);
        assert_eq!(g.midpoint(9), 95);
    }

    #[test]
    fn bucket_round_trip() {
        let g = BucketGrid::new(100, 200, 10).unwrap();
        for i in 0..10 {
            let m = g.midpoint(i);
            assert_eq!(g.bucket_of(m), i);
        }
    }

    #[test]
    fn tiny_grid_rejected() {
        assert!(BucketGrid::new(100, 100, 4).is_err());
        assert!(BucketGrid::new(100, 200, 1).is_err());
    }
}
