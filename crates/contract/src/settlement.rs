//! Builds an unsigned settlement transaction ready to be completed by a
//! Liquid wallet (fee funding, blinding, broadcasting).
//!
//! Inputs:
//!   - the escrow UTXO (identified by `escrow_outpoint`, holding
//!     `2 * collateral_sats` of L-BTC, plus the silica asset if any).
//!
//! Outputs:
//!   - output 0: `miner_take` L-BTC to `params.miner_script`
//!   - output 1: `buyer_take` L-BTC to `params.buyer_script`
//!   - (optional) output 2: fee output — added by the caller's wallet.
//!
//! The covenant in `script::settlement_script` enforces outputs 0 and 1
//! exactly. The tapscript witness is populated here.

use crate::attestation::Attestation;
use crate::escrow::Escrow;
use crate::params::ContractParams;
use crate::payoff::compute_split;
use crate::script::settlement_script;

use elements::confidential::{Asset, Nonce, Value};
use elements::taproot::{ControlBlock, LeafVersion};
use elements::{OutPoint, Script, Sequence, Transaction, TxIn, TxInWitness, TxOut, TxOutWitness};

/// Asset id of L-BTC on the target network (policy asset). Caller provides
/// this because it differs between mainnet Liquid and testnet.
pub fn build_settlement_tx(
    params: &ContractParams,
    escrow: &Escrow,
    escrow_outpoint: OutPoint,
    attestation: &Attestation,
    lbtc_asset: elements::AssetId,
) -> anyhow::Result<Transaction> {
    anyhow::ensure!(
        attestation.contract_id == params.contract_id,
        "attestation contract_id mismatch"
    );
    anyhow::ensure!(
        attestation.maturity_height == params.maturity_height,
        "attestation height mismatch"
    );

    let split = compute_split(params, attestation.realized);

    let script = settlement_script(params);
    let control_block: ControlBlock = escrow
        .spend_info
        .control_block(&(script.clone(), LeafVersion::default()))
        .ok_or_else(|| anyhow::anyhow!("control block unavailable — script not in tree"))?;

    // Witness for the tapscript spend:
    //   stack[0] = oracle_sig (64 bytes)
    //   stack[1] = realized_be (8 bytes) — for sig reconstruction
    //   stack[2] = realized_le (8 bytes) — for arithmetic
    //   then: script bytes, control block.
    let sig_bytes = attestation.signature.as_ref().to_vec();
    let realized_be = attestation.realized.to_be_bytes().to_vec();
    let realized_le = attestation.realized.to_le_bytes().to_vec();

    let txin_witness = TxInWitness {
        amount_rangeproof: None,
        inflation_keys_rangeproof: None,
        script_witness: vec![
            sig_bytes,
            realized_be,
            realized_le,
            script.into_bytes(),
            control_block.serialize(),
        ],
        pegin_witness: vec![],
    };

    let txin = TxIn {
        previous_output: escrow_outpoint,
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::from_height(0xfffffffe_u32 as u16), // CLTV-enabled
        asset_issuance: Default::default(),
        witness: txin_witness,
    };

    let mk_out = |amount: i64, spk: Script| TxOut {
        asset: Asset::Explicit(lbtc_asset),
        value: Value::Explicit(amount as u64),
        nonce: Nonce::Null,
        script_pubkey: spk,
        witness: TxOutWitness::default(),
    };

    let miner_out = mk_out(split.miner_sats, params.miner_script.clone());
    let buyer_out = mk_out(split.buyer_sats, params.buyer_script.clone());

    let tx = Transaction {
        version: 2,
        lock_time: elements::LockTime::from_height(params.maturity_height)
            .map_err(|e| anyhow::anyhow!("bad locktime: {e:?}"))?,
        input: vec![txin],
        output: vec![miner_out, buyer_out],
    };

    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::AttestationMessage;
    use elements::hashes::Hash;
    use elements::Txid;
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    fn mk_params(oracle_xonly: secp256k1::XOnlyPublicKey) -> ContractParams {
        ContractParams {
            contract_id: [0xBE; 32],
            strike: 120,
            notional_sats_per_unit: 1_000_000,
            collateral_sats: 50_000_000,
            maturity_height: 100,
            oracle_xonly,
            miner_script: Script::from(vec![0x00, 0x14, 0xaa, 0xaa]),
            buyer_script: Script::from(vec![0x00, 0x14, 0xbb, 0xbb]),
        }
    }

    #[test]
    fn build_settlement_tx_splits_correctly() {
        let secp = Secp256k1::new();
        let oracle_sk = SecretKey::from_slice(&[0x55; 32]).unwrap();
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let oracle_xonly = oracle_kp.x_only_public_key().0;
        let internal_sk = SecretKey::from_slice(&[0x66; 32]).unwrap();
        let internal = internal_sk.public_key(&secp).x_only_public_key().0;

        let params = mk_params(oracle_xonly);
        let escrow = Escrow::new(params.clone(), internal);

        let msg = AttestationMessage {
            contract_id: params.contract_id,
            maturity_height: params.maturity_height,
            realized: 140, // buyer wins 20 * 1M = 20M sats
        };
        let sig = msg.sign(&secp, &oracle_kp);
        let att = Attestation {
            contract_id: msg.contract_id,
            maturity_height: msg.maturity_height,
            realized: msg.realized,
            signature: sig,
        };

        let lbtc = elements::AssetId::from_slice(&[0xEE; 32]).unwrap();
        let outpoint = OutPoint::new(Txid::from_slice(&[0xAB; 32]).unwrap(), 0);

        let tx = build_settlement_tx(&params, &escrow, outpoint, &att, lbtc).unwrap();
        assert_eq!(tx.output.len(), 2);
        // miner_out value
        match tx.output[0].value {
            Value::Explicit(v) => assert_eq!(v, 30_000_000),
            _ => panic!("not explicit"),
        }
        match tx.output[1].value {
            Value::Explicit(v) => assert_eq!(v, 70_000_000),
            _ => panic!("not explicit"),
        }
        // witness stack has 5 elements
        assert_eq!(tx.input[0].witness.script_witness.len(), 5);
    }

    #[test]
    fn mismatched_attestation_rejected() {
        let secp = Secp256k1::new();
        let oracle_sk = SecretKey::from_slice(&[0x55; 32]).unwrap();
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let oracle_xonly = oracle_kp.x_only_public_key().0;
        let internal = SecretKey::from_slice(&[0x66; 32])
            .unwrap()
            .public_key(&secp)
            .x_only_public_key()
            .0;

        let params = mk_params(oracle_xonly);
        let escrow = Escrow::new(params.clone(), internal);

        let wrong = AttestationMessage {
            contract_id: [0xFF; 32],
            maturity_height: params.maturity_height,
            realized: 140,
        };
        let att = Attestation {
            contract_id: wrong.contract_id,
            maturity_height: wrong.maturity_height,
            realized: wrong.realized,
            signature: wrong.sign(&secp, &oracle_kp),
        };

        let lbtc = elements::AssetId::from_slice(&[0xEE; 32]).unwrap();
        let outpoint = OutPoint::new(Txid::from_slice(&[0xAB; 32]).unwrap(), 0);
        assert!(build_settlement_tx(&params, &escrow, outpoint, &att, lbtc).is_err());
    }
}
