use elements::Script;
use secp256k1::XOnlyPublicKey;
use serde::{Deserialize, Serialize};

/// Parameters of a single hashrate-forward contract.
///
/// `strike` and `notional` are expressed so the payoff
/// `(realized - strike) * notional` stays in the i64 range permitted by
/// Liquid's 64-bit arithmetic opcodes. See `payoff.rs` for the scaling rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractParams {
    /// 32-byte identifier; committed into every oracle attestation.
    pub contract_id: [u8; 32],

    /// Strike difficulty. Typically network difficulty / 1_000_000 so the
    /// numbers fit comfortably in i64 before multiplication by notional.
    pub strike: i64,

    /// Sats paid per 1 unit of (realized - strike). Positive integer.
    pub notional_sats_per_unit: i64,

    /// Each side posts `collateral_sats`. Payoff is clamped to ±collateral.
    pub collateral_sats: i64,

    /// Liquid block height at which settlement becomes valid.
    pub maturity_height: u32,

    /// Oracle's x-only public key.
    #[serde(with = "xonly_hex")]
    pub oracle_xonly: XOnlyPublicKey,

    /// Miner's payout scriptPubKey (L-BTC destination on settlement).
    #[serde(with = "script_hex")]
    pub miner_script: Script,

    /// Buyer's payout scriptPubKey.
    #[serde(with = "script_hex")]
    pub buyer_script: Script,
}

impl ContractParams {
    /// Twice the collateral — total locked in escrow.
    pub fn total_locked_sats(&self) -> i64 {
        self.collateral_sats
            .checked_mul(2)
            .expect("collateral * 2 overflows i64")
    }
}

mod xonly_hex {
    use secp256k1::XOnlyPublicKey;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(k: &XOnlyPublicKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(k.serialize()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<XOnlyPublicKey, D::Error> {
        let hex_str = String::deserialize(d)?;
        let bytes = hex::decode(&hex_str).map_err(serde::de::Error::custom)?;
        XOnlyPublicKey::from_slice(&bytes).map_err(serde::de::Error::custom)
    }
}

mod script_hex {
    use elements::Script;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(s: &Script, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(s.as_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Script, D::Error> {
        let hex_str = String::deserialize(d)?;
        let bytes = hex::decode(&hex_str).map_err(serde::de::Error::custom)?;
        Ok(Script::from(bytes))
    }
}
