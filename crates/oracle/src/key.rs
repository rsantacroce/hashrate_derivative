//! Oracle keypair persistence.
//!
//! Secret key is stored as raw 32 hex-encoded bytes in a file. The oracle
//! loads it on startup; if the file is absent a fresh key is generated and
//! written. The public x-only key is what contracts commit to.

use anyhow::{Context, Result};
use secp256k1::{rand::rngs::OsRng, Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use std::fs;
use std::path::Path;

pub struct OracleKey {
    pub secp: Secp256k1<secp256k1::All>,
    pub keypair: Keypair,
}

impl OracleKey {
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let secp = Secp256k1::new();
        let sk = if path.exists() {
            let hex_str = fs::read_to_string(path)
                .with_context(|| format!("reading oracle key from {}", path.display()))?;
            let bytes = hex::decode(hex_str.trim()).context("decoding oracle key hex")?;
            SecretKey::from_slice(&bytes).context("invalid oracle key bytes")?
        } else {
            let sk = SecretKey::new(&mut OsRng);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).ok();
            }
            fs::write(path, hex::encode(sk.secret_bytes()))
                .with_context(|| format!("writing oracle key to {}", path.display()))?;
            sk
        };
        let keypair = Keypair::from_secret_key(&secp, &sk);
        Ok(Self { secp, keypair })
    }

    pub fn xonly(&self) -> XOnlyPublicKey {
        self.keypair.x_only_public_key().0
    }
}
