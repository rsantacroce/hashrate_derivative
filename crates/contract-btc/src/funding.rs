//! Funding output: a P2TR with a NUMS internal key (no key-path spend)
//! and a single tapscript leaf enforcing 2-of-2 by the two funding keys.
//!
//! Using a tapscript leaf (rather than MuSig2 key-path) keeps each party's
//! signature single-signer, which is what the adaptor signing module
//! assumes. The privacy cost is small: taproot script-path spends still
//! hide the counterparty structure from anyone not given the leaf.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::key::Secp256k1;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL};
use bitcoin::script::Builder;
use bitcoin::taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{Address, Network, ScriptBuf, XOnlyPublicKey};

/// The Nothing-Up-My-Sleeve internal key used to disable key-path spend.
/// Value from BIP-341 recommendations: hash-to-curve of the generator.
pub fn nums_internal_key() -> XOnlyPublicKey {
    // Well-known NUMS point: 50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0
    let bytes =
        hex::decode("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0").unwrap();
    XOnlyPublicKey::from_slice(&bytes).expect("valid NUMS point")
}

/// The 2-of-2 tapscript leaf:
///
/// ```text
/// <miner_pk> OP_CHECKSIG <buyer_pk> OP_CHECKSIGADD OP_2 OP_NUMEQUAL
/// ```
///
/// Witness order: `[miner_sig, buyer_sig, script, control_block]`.
pub fn funding_leaf(miner: &XOnlyPublicKey, buyer: &XOnlyPublicKey) -> ScriptBuf {
    Builder::new()
        .push_x_only_key(miner)
        .push_opcode(OP_CHECKSIG)
        .push_x_only_key(buyer)
        .push_opcode(OP_CHECKSIGADD)
        .push_int(2)
        .push_opcode(OP_NUMEQUAL)
        .into_script()
}

pub fn spend_info(miner: &XOnlyPublicKey, buyer: &XOnlyPublicKey) -> TaprootSpendInfo {
    let secp = Secp256k1::verification_only();
    let leaf = funding_leaf(miner, buyer);
    TaprootBuilder::new()
        .add_leaf(0, leaf)
        .expect("single-leaf")
        .finalize(&secp, nums_internal_key())
        .expect("finalize")
}

pub fn address(
    miner: &XOnlyPublicKey,
    buyer: &XOnlyPublicKey,
    network: Network,
) -> Address {
    let si = spend_info(miner, buyer);
    Address::p2tr_tweaked(si.output_key(), network)
}

/// Hash used to commit the funding output parameters into the contract_id,
/// so replay of a stale announcement on a new contract is detectable.
pub fn funding_commitment(miner: &XOnlyPublicKey, buyer: &XOnlyPublicKey) -> [u8; 32] {
    use bitcoin::hashes::HashEngine;
    let mut eng = sha256::Hash::engine();
    eng.input(b"hrd/btc/funding");
    eng.input(&miner.serialize());
    eng.input(&buyer.serialize());
    sha256::Hash::from_engine(eng).to_byte_array()
}

pub fn control_block_for_leaf(
    si: &TaprootSpendInfo,
    leaf: &ScriptBuf,
) -> anyhow::Result<bitcoin::taproot::ControlBlock> {
    si.control_block(&(leaf.clone(), LeafVersion::TapScript))
        .ok_or_else(|| anyhow::anyhow!("leaf not in tree"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    #[test]
    fn funding_address_is_stable() {
        let secp = Secp256k1::new();
        let m = SecretKey::from_slice(&[0x11; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;
        let b = SecretKey::from_slice(&[0x22; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;
        let a1 = address(&m, &b, Network::Regtest).to_string();
        let a2 = address(&m, &b, Network::Regtest).to_string();
        assert_eq!(a1, a2);
    }

    #[test]
    fn swap_parties_changes_address() {
        let secp = Secp256k1::new();
        let m = SecretKey::from_slice(&[0x11; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;
        let b = SecretKey::from_slice(&[0x22; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;
        assert_ne!(
            address(&m, &b, Network::Regtest).to_string(),
            address(&b, &m, Network::Regtest).to_string()
        );
    }
}
