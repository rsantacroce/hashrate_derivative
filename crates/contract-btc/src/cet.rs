//! Contract Execution Transaction (CET) builder.
//!
//! For each bucket `i`, both parties pre-sign a tx that:
//!   - consumes the funding output (single input)
//!   - pays `compute_split(params, grid.midpoint(i))` to miner / buyer
//!     scripts, minus a fixed tx fee
//!   - has nLockTime = `maturity_height` so it cannot be broadcast early
//!
//! The sighash used for adaptor signing is the standard BIP-341
//! `SIGHASH_DEFAULT` tapscript sighash over this template.

use crate::bucket::BucketIndex;
use crate::params::ContractParams;
use crate::payoff::compute_split;
use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};

pub struct CetTemplate<'a> {
    pub params: &'a ContractParams,
    pub funding_outpoint: OutPoint,
    pub funding_amount: Amount,
    /// Per-party fee contribution, split equally off the top of the payout.
    pub fee_sats: u64,
}

impl<'a> CetTemplate<'a> {
    pub fn build(&self, bucket: BucketIndex) -> anyhow::Result<Transaction> {
        let realized = self.params.grid.midpoint(bucket);
        let split = compute_split(self.params, realized);

        let half_fee = self.fee_sats / 2;
        let miner_amt = (split.miner_sats as u64).saturating_sub(half_fee);
        let buyer_amt = (split.buyer_sats as u64).saturating_sub(half_fee);

        let txin = TxIn {
            previous_output: self.funding_outpoint,
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
            witness: Witness::new(),
        };

        let mut output = Vec::with_capacity(2);
        if miner_amt > 0 {
            output.push(TxOut {
                value: Amount::from_sat(miner_amt),
                script_pubkey: self.params.miner_script.clone(),
            });
        }
        if buyer_amt > 0 {
            output.push(TxOut {
                value: Amount::from_sat(buyer_amt),
                script_pubkey: self.params.buyer_script.clone(),
            });
        }
        anyhow::ensure!(!output.is_empty(), "cet has no non-dust outputs");

        Ok(Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(self.params.maturity_height)?,
            input: vec![txin],
            output,
        })
    }

    pub fn build_all(&self) -> anyhow::Result<Vec<Transaction>> {
        self.params.grid.indices().map(|i| self.build(i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::BucketGrid;
    use bitcoin::hashes::Hash;
    use bitcoin::{ScriptBuf, Txid, XOnlyPublicKey};
    use secp256k1::{Secp256k1, SecretKey};

    fn mk_params() -> ContractParams {
        let secp = Secp256k1::new();
        let xonly = |b: u8| -> XOnlyPublicKey {
            SecretKey::from_slice(&[b; 32])
                .unwrap()
                .public_key(&secp)
                .x_only_public_key()
                .0
        };
        ContractParams {
            contract_id: [0; 32],
            strike: 100,
            notional_sats_per_unit: 1_000_000,
            collateral_sats: 50_000_000,
            maturity_height: 2_000_000,
            refund_delay_blocks: 144,
            oracle_xonly: xonly(0x10),
            grid: BucketGrid::new(0, 200, 4).unwrap(),
            miner_script: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xaa]),
            buyer_script: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xbb, 0xbb]),
            miner_funding_xonly: xonly(0x11),
            buyer_funding_xonly: xonly(0x22),
        }
    }

    #[test]
    fn cet_outputs_match_payoff_at_midpoint() {
        let p = mk_params();
        let outpoint = OutPoint::new(Txid::all_zeros(), 0);
        let tpl = CetTemplate {
            params: &p,
            funding_outpoint: outpoint,
            funding_amount: Amount::from_sat(100_000_000),
            fee_sats: 0,
        };
        // Grid [0,200)/4 ⇒ width 50, bucket 0 midpoint 25, raw (25-100)*1M
        // = -75M, clamped to -50M ⇒ buyer 0, miner 100M.
        let tx = tpl.build(0).unwrap();
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value, Amount::from_sat(100_000_000));
        assert_eq!(tx.output[0].script_pubkey, p.miner_script);
    }

    #[test]
    fn cet_set_has_correct_cardinality() {
        let p = mk_params();
        let tpl = CetTemplate {
            params: &p,
            funding_outpoint: OutPoint::new(Txid::all_zeros(), 0),
            funding_amount: Amount::from_sat(100_000_000),
            fee_sats: 1_000,
        };
        assert_eq!(tpl.build_all().unwrap().len(), 4);
    }
}
