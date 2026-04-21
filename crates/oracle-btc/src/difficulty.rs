//! Difficulty source — same shape as the Liquid crate. Copy kept so the
//! btc crates stand alone.

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Deserialize;

pub const DIFFICULTY_SCALE: f64 = 1_000_000.0;

#[async_trait]
pub trait DifficultySource: Send + Sync {
    async fn difficulty_at_height(&self, height: u32) -> Result<i64>;
    async fn current_height(&self) -> Result<u32>;
}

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
        let boundary = height - (height % 2016);
        let hash_url = format!("{}/block-height/{}", self.base_url, boundary);
        let hash = self.http.get(&hash_url).send().await
            .with_context(|| format!("GET {hash_url}"))?
            .error_for_status()?.text().await?;
        let stats_url = format!("{}/block/{}", self.base_url, hash.trim());
        let stats: BlockStats = self.http.get(&stats_url).send().await
            .with_context(|| format!("GET {stats_url}"))?
            .error_for_status()?.json().await?;
        Ok((stats.difficulty / DIFFICULTY_SCALE).round() as i64)
    }
    async fn current_height(&self) -> Result<u32> {
        let url = format!("{}/blocks/tip/height", self.base_url);
        let txt = self.http.get(&url).send().await?.error_for_status()?.text().await?;
        Ok(txt.trim().parse()?)
    }
}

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
