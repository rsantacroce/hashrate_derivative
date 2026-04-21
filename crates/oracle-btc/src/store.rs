//! On-disk persistence of per-contract nonces. The nonce secret must
//! survive across process restarts — otherwise the oracle cannot sign the
//! same outcome twice with the same R, which would invalidate pre-signed
//! CETs. A JSON file is fine for MVP; production would want a proper
//! transactional store and ideally a HSM.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NonceRecord {
    #[serde(with = "hex::serde")]
    pub nonce_sk: [u8; 32],
    pub maturity_height: u32,
    pub bucket_count: u32,
    /// If set, the oracle has attested to this bucket. Further attests
    /// against the same contract must match or be rejected (double-sign
    /// guard).
    pub attested_bucket: Option<u32>,
}

#[derive(Default, Serialize, Deserialize)]
struct FileBody {
    records: HashMap<String, NonceRecord>,
}

pub struct Store {
    path: PathBuf,
    body: FileBody,
}

impl Store {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let body = if path.exists() {
            let s = fs::read_to_string(&path)
                .with_context(|| format!("reading store {}", path.display()))?;
            serde_json::from_str(&s).context("parsing store")?
        } else {
            FileBody::default()
        };
        Ok(Self { path, body })
    }

    pub fn save(&self) -> Result<()> {
        if let Some(p) = self.path.parent() {
            fs::create_dir_all(p).ok();
        }
        fs::write(&self.path, serde_json::to_string_pretty(&self.body)?)?;
        Ok(())
    }

    pub fn get(&self, contract_id: &[u8; 32]) -> Option<&NonceRecord> {
        self.body.records.get(&hex::encode(contract_id))
    }

    pub fn insert(&mut self, contract_id: &[u8; 32], rec: NonceRecord) {
        self.body.records.insert(hex::encode(contract_id), rec);
    }

    pub fn mark_attested(&mut self, contract_id: &[u8; 32], bucket: u32) -> Result<()> {
        let key = hex::encode(contract_id);
        let rec = self
            .body
            .records
            .get_mut(&key)
            .ok_or_else(|| anyhow::anyhow!("contract not known to oracle"))?;
        if let Some(prev) = rec.attested_bucket {
            anyhow::ensure!(
                prev == bucket,
                "oracle refuses to double-sign {key}: previously attested {prev}, now {bucket}"
            );
        }
        rec.attested_bucket = Some(bucket);
        Ok(())
    }
}

impl Store {
    pub fn path(&self) -> &Path {
        &self.path
    }
}
