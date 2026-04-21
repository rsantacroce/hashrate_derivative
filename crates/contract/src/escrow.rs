//! Escrow address derivation.
//!
//! The escrow is a P2TR output on Liquid whose taproot tree has a single
//! leaf — the settlement tapscript — and an internal key equal to the
//! MuSig2-aggregated (miner, buyer) pubkeys.
//!
//! Spending paths:
//!   * Cooperative (key-path): miner+buyer sign together. Anytime.
//!     Invisible on-chain — just a plain taproot key spend.
//!   * Settlement (script-path): anyone reveals the oracle attestation
//!     in the witness. The covenant enforces the deterministic split.
//!     Usable only after maturity_height (enforced by OP_CLTV in the leaf).

use crate::params::ContractParams;
use crate::script::settlement_script;
use elements::taproot::{TaprootBuilder, TaprootSpendInfo};
use elements::{Address, AddressParams};
use secp256k1::{Secp256k1, XOnlyPublicKey};

pub struct Escrow {
    pub spend_info: TaprootSpendInfo,
    pub params: ContractParams,
    pub internal_key: XOnlyPublicKey,
}

impl Escrow {
    /// Derive the escrow from the pre-aggregated cooperative internal key.
    /// In production this internal key is a MuSig2 aggregation of the
    /// miner's and buyer's pubkeys. For testing, a plain x-only pubkey.
    pub fn new(params: ContractParams, internal_key: XOnlyPublicKey) -> Self {
        let secp = Secp256k1::verification_only();
        let script = settlement_script(&params);
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, script)
            .expect("single-leaf tree")
            .finalize(&secp, internal_key)
            .expect("finalize taproot");
        Self {
            spend_info,
            params,
            internal_key,
        }
    }

    /// Liquid address (script-pubkey wrapper around the taproot output key).
    pub fn address(&self, net: &'static AddressParams) -> Address {
        Address::p2tr_tweaked(self.spend_info.output_key(), None, net)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::ContractParams;
    use secp256k1::{Secp256k1, SecretKey};

    fn mk() -> ContractParams {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x77; 32]).unwrap();
        let (xonly, _) = sk.public_key(&secp).x_only_public_key();
        ContractParams {
            contract_id: [0x01; 32],
            strike: 120,
            notional_sats_per_unit: 1_000_000,
            collateral_sats: 50_000_000,
            maturity_height: 2_800_000,
            oracle_xonly: xonly,
            miner_script: elements::Script::from(hex::decode("0014aa".repeat(1)).unwrap()),
            buyer_script: elements::Script::from(hex::decode("0014bb".repeat(1)).unwrap()),
        }
    }

    #[test]
    fn escrow_address_is_stable() {
        let p = mk();
        let secp = Secp256k1::new();
        let internal = SecretKey::from_slice(&[0x33; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;
        let e1 = Escrow::new(p.clone(), internal);
        let e2 = Escrow::new(p, internal);
        assert_eq!(
            e1.address(&AddressParams::LIQUID_TESTNET).to_string(),
            e2.address(&AddressParams::LIQUID_TESTNET).to_string()
        );
    }

    #[test]
    fn different_params_yield_different_addresses() {
        let secp = Secp256k1::new();
        let internal = SecretKey::from_slice(&[0x33; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;
        let mut p1 = mk();
        let mut p2 = mk();
        p2.strike = 130;
        let e1 = Escrow::new(p1, internal);
        let e2 = Escrow::new(p2, internal);
        assert_ne!(
            e1.address(&AddressParams::LIQUID_TESTNET).to_string(),
            e2.address(&AddressParams::LIQUID_TESTNET).to_string()
        );
    }
}
