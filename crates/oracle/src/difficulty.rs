//! Difficulty data sources.
//!
//! The oracle attests to an integer `realized`. For the MVP we use Bitcoin
//! network difficulty scaled down by `DIFFICULTY_SCALE` so the value fits
//! comfortably in i64 (raw mainnet difficulty exceeds 10^14 today).
//!
//! Contract params must use the same scale when specifying strike.

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Deserialize;

/// Scale factor applied to raw difficulty before attestation.
/// Raw difficulty ≈ 1e14 → scaled ≈ 1e8, which leaves headroom for
/// (realized - strike) * notional to stay within i64.
pub const DIFFICULTY_SCALE: f64 = 1_000_000.0;

#[async_trait]
pub trait DifficultySource: Send + Sync {
    /// Realized difficulty at the retargeting period containing `height`.
    async fn difficulty_at_height(&self, height: u32) -> Result<i64>;

    /// Current tip block height.
    async fn current_height(&self) -> Result<u32>;
}

/// Difficulty source backed by the public mempool.space REST API.
pub struct MempoolSpace {
    base_url: String,
    http: reqwest::Client,
}

impl MempoolSpace {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            http: reqwest::Client::new(),
        }
    }

    pub fn mainnet() -> Self {
        Self::new("https://mempool.space/api")
    }

    pub fn testnet() -> Self {
        Self::new("https://mempool.space/testnet/api")
    }
}

#[derive(Debug, Deserialize)]
struct BlockStats {
    difficulty: f64,
}

#[async_trait]
impl DifficultySource for MempoolSpace {
    async fn difficulty_at_height(&self, height: u32) -> Result<i64> {
        // Snap to the retargeting boundary of the interval containing `height`.
        let boundary = height - (height % 2016);
        let hash_url = format!("{}/block-height/{}", self.base_url, boundary);
        let hash = self
            .http
            .get(&hash_url)
            .send()
            .await
            .with_context(|| format!("GET {hash_url}"))?
            .error_for_status()?
            .text()
            .await?;
        let stats_url = format!("{}/block/{}", self.base_url, hash.trim());
        let stats: BlockStats = self
            .http
            .get(&stats_url)
            .send()
            .await
            .with_context(|| format!("GET {stats_url}"))?
            .error_for_status()?
            .json()
            .await?;
        Ok(scale_difficulty(stats.difficulty))
    }

    async fn current_height(&self) -> Result<u32> {
        let url = format!("{}/blocks/tip/height", self.base_url);
        let txt = self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        Ok(txt.trim().parse()?)
    }
}

fn scale_difficulty(d: f64) -> i64 {
    (d / DIFFICULTY_SCALE).round() as i64
}

/// Deterministic in-memory source for tests and local integration.
pub struct StubSource {
    pub difficulty: i64,
    pub tip_height: u32,
}

#[async_trait]
impl DifficultySource for StubSource {
    async fn difficulty_at_height(&self, _height: u32) -> Result<i64> {
        Ok(self.difficulty)
    }
    async fn current_height(&self) -> Result<u32> {
        Ok(self.tip_height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaling_round_trips() {
        assert_eq!(scale_difficulty(120_000_000_000_000.0), 120_000_000);
        assert_eq!(scale_difficulty(0.0), 0);
    }

    #[tokio::test]
    async fn stub_source_works() {
        let s = StubSource {
            difficulty: 120_000_000,
            tip_height: 900_000,
        };
        assert_eq!(s.difficulty_at_height(900_000).await.unwrap(), 120_000_000);
        assert_eq!(s.current_height().await.unwrap(), 900_000);
    }
}
