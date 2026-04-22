//! DLC ceremony message types: Offer, Accept, Sign.
//!
//! Exchanged out-of-band between miner and buyer before the funding UTXO
//! is spent. The funding UTXO itself is created externally (the user
//! sends `2·collateral + fees` to the 2-of-2 address printed by
//! `hrd-btc address`) and passed in by the offerer, so both parties can
//! pin the CET / refund sighashes to a concrete outpoint and amount.

use crate::params::ContractParams;
use bitcoin::{Amount, OutPoint};
use serde::{Deserialize, Serialize};

/// One adaptor signature per bucket, serialized as 65-byte hex
/// (32-byte `R_hat` || 32-byte `s_pre` || 1 parity byte).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdaptorSigBundle {
    #[serde(with = "vec_hex")]
    pub sigs: Vec<[u8; 65]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FundingRef {
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub fee_sats: u64,
}

impl FundingRef {
    pub fn amount(&self) -> Amount {
        Amount::from_sat(self.amount_sats)
    }
}

/// Sent by the offerer (miner). Embeds the funding reference both parties
/// will commit to in their sighashes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offer {
    pub params: ContractParams,
    pub funding: FundingRef,
    pub miner_adaptor_sigs: AdaptorSigBundle,
    #[serde(with = "hex::serde")]
    pub miner_refund_sig: [u8; 64],
}

/// Sent by the acceptor (buyer) after verifying the offer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Accept {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub buyer_adaptor_sigs: AdaptorSigBundle,
    #[serde(with = "hex::serde")]
    pub buyer_refund_sig: [u8; 64],
}

/// Sent by the offerer after verifying the accept. In this simplified
/// ceremony where the funding UTXO is pre-created, `Sign` is just an
/// acknowledgement that both sides hold a complete sig set; either party
/// can now broadcast the appropriate CET once the oracle attests.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sign {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub ack: bool,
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
