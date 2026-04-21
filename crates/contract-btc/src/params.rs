//! Contract parameters. Mirrors the Liquid crate's `ContractParams` with
//! two additions: a `BucketGrid` to discretize realized values, and
//! per-party funding pubkeys (needed for MuSig2 2-of-2 funding).

use crate::bucket::BucketGrid;
use bitcoin::{ScriptBuf, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractParams {
    /// 32-byte unique identifier for this contract (hex encoded on the wire).
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    /// Strike difficulty (scaled — see Liquid crate docs).
    pub strike: i64,
    /// Sats per unit of (realized - strike).
    pub notional_sats_per_unit: i64,
    /// Collateral each side must post.
    pub collateral_sats: i64,
    /// Bitcoin block height at which the oracle attests.
    pub maturity_height: u32,
    /// Blocks past maturity before the refund tx becomes spendable.
    pub refund_delay_blocks: u32,
    /// Oracle's long-term x-only pubkey.
    pub oracle_xonly: XOnlyPublicKey,
    /// Grid defining the discrete outcome space.
    pub grid: BucketGrid,
    /// Miner's CET payout scriptPubKey.
    #[serde(with = "script_hex")]
    pub miner_script: ScriptBuf,
    /// Buyer's CET payout scriptPubKey.
    #[serde(with = "script_hex")]
    pub buyer_script: ScriptBuf,
    /// Miner's funding key (goes into MuSig2 aggregate).
    pub miner_funding_xonly: XOnlyPublicKey,
    /// Buyer's funding key (goes into MuSig2 aggregate).
    pub buyer_funding_xonly: XOnlyPublicKey,
}

impl ContractParams {
    pub fn total_locked_sats(&self) -> i64 {
        2 * self.collateral_sats
    }
}

mod script_hex {
    use bitcoin::ScriptBuf;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(s: &ScriptBuf, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(s.as_bytes()))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ScriptBuf, D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(&s).map_err(serde::de::Error::custom)?;
        Ok(ScriptBuf::from_bytes(b))
    }
}
