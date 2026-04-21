//! DLC ceremony message types: Offer, Accept, Sign.
//!
//! These are JSON-serializable envelopes exchanged out of band between
//! miner and buyer before the funding tx is broadcast. The CLI writes
//! them to disk and e.g. a Nostr DM or email conveys them to the peer.

use crate::params::ContractParams;
use bitcoin::{OutPoint, ScriptBuf};
use serde::{Deserialize, Serialize};

/// One adaptor signature per bucket, serialized as 65-byte hex
/// (33-byte `r_pre` || 32-byte `s_pre`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdaptorSigBundle {
    #[serde(with = "vec_hex")]
    pub sigs: Vec<[u8; 65]>,
}

/// Sent by the offerer (miner, in our hedging narrative).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offer {
    pub params: ContractParams,
    pub funding_inputs: Vec<FundingInput>,
    pub change_script: Option<ScriptBuf>,
    pub adaptor_sigs: AdaptorSigBundle,
    #[serde(with = "hex::serde")]
    pub refund_partial_sig: [u8; 64],
}

/// Sent by the acceptor (buyer).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Accept {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub funding_inputs: Vec<FundingInput>,
    pub change_script: Option<ScriptBuf>,
    pub adaptor_sigs: AdaptorSigBundle,
    #[serde(with = "hex::serde")]
    pub refund_partial_sig: [u8; 64],
}

/// Sent by the offerer after receiving an Accept — the completed
/// funding-tx signature that lets the acceptor broadcast.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sign {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    /// Funding-tx witness data, per-input.
    pub funding_witnesses: Vec<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FundingInput {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub script_pubkey: ScriptBuf,
}

mod vec_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Vec<[u8; 65]>, s: S) -> Result<S::Ok, S::Error> {
        let v: Vec<String> = v.iter().map(hex::encode).collect();
        use serde::Serialize;
        v.serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 65]>, D::Error> {
        let raw = Vec::<String>::deserialize(d)?;
        raw.into_iter()
            .map(|s| {
                let b = hex::decode(&s).map_err(serde::de::Error::custom)?;
                let arr: [u8; 65] = b.as_slice().try_into().map_err(|_| {
                    serde::de::Error::custom(format!("expected 65 bytes, got {}", b.len()))
                })?;
                Ok(arr)
            })
            .collect()
    }
}
