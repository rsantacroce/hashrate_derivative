//! Refund transaction — returns each side's collateral if the oracle
//! fails to publish an attestation. Activates at
//! `maturity_height + refund_delay_blocks`.

use crate::params::ContractParams;
use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};

pub fn build_refund_tx(
    params: &ContractParams,
    funding_outpoint: OutPoint,
    fee_sats: u64,
) -> anyhow::Result<Transaction> {
    let half_fee = fee_sats / 2;
    let each = (params.collateral_sats as u64).saturating_sub(half_fee);
    let lock = params
        .maturity_height
        .checked_add(params.refund_delay_blocks)
        .ok_or_else(|| anyhow::anyhow!("refund height overflow"))?;

    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(lock)?,
        input: vec![TxIn {
            previous_output: funding_outpoint,
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(each),
                script_pubkey: params.miner_script.clone(),
            },
            TxOut {
                value: Amount::from_sat(each),
                script_pubkey: params.buyer_script.clone(),
            },
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::BucketGrid;
    use bitcoin::hashes::Hash;
    use bitcoin::{ScriptBuf, Txid, XOnlyPublicKey};
    use secp256k1::{Secp256k1, SecretKey};

    #[test]
    fn refund_locktime_respects_delay() {
        let secp = Secp256k1::new();
        let xonly = |b: u8| {
            SecretKey::from_slice(&[b; 32])
                .unwrap()
                .public_key(&secp)
                .x_only_public_key()
                .0
        };
        let p = ContractParams {
            contract_id: [0; 32],
            strike: 100,
            notional_sats_per_unit: 1,
            collateral_sats: 10_000,
            maturity_height: 1_000,
            refund_delay_blocks: 144,
            oracle_xonly: xonly(0x10),
            grid: BucketGrid::new(0, 200, 2).unwrap(),
            miner_script: ScriptBuf::from_bytes(vec![0x51]),
            buyer_script: ScriptBuf::from_bytes(vec![0x51]),
            miner_funding_xonly: xonly(0x11),
            buyer_funding_xonly: xonly(0x22),
        };
        let tx = build_refund_tx(&p, OutPoint::new(Txid::all_zeros(), 0), 1_000).unwrap();
        assert_eq!(tx.lock_time.to_consensus_u32(), 1_144);
        assert_eq!(tx.output[0].value, Amount::from_sat(9_500));
        assert_eq!(tx.output[1].value, Amount::from_sat(9_500));
    }
}
