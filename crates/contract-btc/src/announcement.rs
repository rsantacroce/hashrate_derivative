//! Oracle announcement and attestation wire formats.
//!
//! Announcement (pre-contract):
//!   - one fresh nonce `R` per contract
//!   - the enumerated outcome messages (bucket indices, canonically encoded)
//!   - oracle's long-term pubkey
//! The offer party uses this to derive the per-outcome "anticipation points"
//! `T_i = R - H(R || P || m_i) * P` that key the adaptor signatures.
//!
//! Attestation (post-maturity):
//!   - the revealed `s` scalar, which completes the BIP-340 signature for
//!     exactly one outcome. Decrypts all adaptor sigs for that outcome.

use crate::bucket::BucketIndex;
use bitcoin::hashes::{sha256, Hash, HashEngine};
use secp256k1::{scalar::Scalar, schnorr, Keypair, Secp256k1, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

/// Canonical encoding of the message the oracle signs for bucket `idx` of
/// contract `contract_id` at height `maturity_height`.
///
/// 32-byte contract_id || 4-byte height BE || 4-byte bucket BE = 40 bytes.
pub fn outcome_message(contract_id: &[u8; 32], maturity_height: u32, idx: BucketIndex) -> [u8; 40] {
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(contract_id);
    buf[32..36].copy_from_slice(&maturity_height.to_be_bytes());
    buf[36..40].copy_from_slice(&idx.to_be_bytes());
    buf
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Announcement {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub maturity_height: u32,
    pub bucket_count: BucketIndex,
    /// Oracle's long-term pubkey.
    pub oracle_xonly: XOnlyPublicKey,
    /// Per-contract fresh nonce point (x-only).
    pub nonce_xonly: XOnlyPublicKey,
    /// Schnorr signature over the announcement body by the oracle.
    pub sig: schnorr::Signature,
}

impl Announcement {
    pub fn body_hash(&self) -> [u8; 32] {
        let mut eng = sha256::Hash::engine();
        eng.input(b"hrd/btc/announcement");
        eng.input(&self.contract_id);
        eng.input(&self.maturity_height.to_be_bytes());
        eng.input(&self.bucket_count.to_be_bytes());
        eng.input(&self.oracle_xonly.serialize());
        eng.input(&self.nonce_xonly.serialize());
        sha256::Hash::from_engine(eng).to_byte_array()
    }

    pub fn verify<C: secp256k1::Verification>(&self, secp: &Secp256k1<C>) -> anyhow::Result<()> {
        let msg = secp256k1::Message::from_digest(self.body_hash());
        secp.verify_schnorr(&self.sig, &msg, &self.oracle_xonly)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attestation {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub maturity_height: u32,
    pub bucket: BucketIndex,
    /// The revealed BIP-340 `s` scalar for outcome `bucket`. Represented
    /// as a 32-byte big-endian scalar.
    #[serde(with = "hex::serde")]
    pub s: [u8; 32],
}

impl Attestation {
    pub fn s_scalar(&self) -> anyhow::Result<Scalar> {
        Scalar::from_be_bytes(self.s).map_err(|e| anyhow::anyhow!("bad scalar: {e:?}"))
    }
}

/// Helper: sign an announcement body with the oracle key. The nonce used
/// here is independent of the per-contract nonce `R` — it's a standard
/// BIP-340 signature over the announcement's integrity.
pub fn sign_announcement(
    secp: &Secp256k1<secp256k1::All>,
    oracle_kp: &Keypair,
    body_hash: [u8; 32],
) -> schnorr::Signature {
    let msg = secp256k1::Message::from_digest(body_hash);
    secp.sign_schnorr(&msg, oracle_kp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    #[test]
    fn outcome_message_is_canonical() {
        let m = outcome_message(&[0xAA; 32], 100, 7);
        assert_eq!(&m[..32], &[0xAA; 32]);
        assert_eq!(&m[32..36], &[0, 0, 0, 100]);
        assert_eq!(&m[36..40], &[0, 0, 0, 7]);
    }

    #[test]
    fn announcement_roundtrip() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
        let kp = Keypair::from_secret_key(&secp, &sk);
        let nonce_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
        let nonce_kp = Keypair::from_secret_key(&secp, &nonce_sk);
        let mut ann = Announcement {
            contract_id: [0x11; 32],
            maturity_height: 1_000,
            bucket_count: 16,
            oracle_xonly: kp.x_only_public_key().0,
            nonce_xonly: nonce_kp.x_only_public_key().0,
            sig: schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
        };
        ann.sig = sign_announcement(&secp, &kp, ann.body_hash());
        ann.verify(&secp).unwrap();
    }
}
