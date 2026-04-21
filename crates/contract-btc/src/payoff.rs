//! Payoff math — identical to the Liquid crate. Kept inline (not a
//! cross-crate re-export) because we want contract-btc to stand alone
//! even if the Liquid crates are removed.

use crate::params::ContractParams;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayoffSplit {
    pub miner_sats: i64,
    pub buyer_sats: i64,
}

pub fn compute_split(params: &ContractParams, realized: i64) -> PayoffSplit {
    let raw = realized
        .saturating_sub(params.strike)
        .saturating_mul(params.notional_sats_per_unit);
    let clamped = raw.clamp(-params.collateral_sats, params.collateral_sats);
    PayoffSplit {
        buyer_sats: params.collateral_sats + clamped,
        miner_sats: params.collateral_sats - clamped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::BucketGrid;
    use bitcoin::{ScriptBuf, XOnlyPublicKey};
    use secp256k1::{Secp256k1, SecretKey};

    fn mk() -> ContractParams {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x77; 32]).unwrap();
        let (xonly, _) = sk.public_key(&secp).x_only_public_key();
        let fk = |b: u8| -> XOnlyPublicKey {
            let sk = SecretKey::from_slice(&[b; 32]).unwrap();
            sk.public_key(&secp).x_only_public_key().0
        };
        ContractParams {
            contract_id: [0; 32],
            strike: 100,
            notional_sats_per_unit: 1_000_000,
            collateral_sats: 50_000_000,
            maturity_height: 1_000,
            refund_delay_blocks: 144,
            oracle_xonly: xonly,
            grid: BucketGrid::new(50, 150, 10).unwrap(),
            miner_script: ScriptBuf::new(),
            buyer_script: ScriptBuf::new(),
            miner_funding_xonly: fk(0x11),
            buyer_funding_xonly: fk(0x22),
        }
    }

    #[test]
    fn at_strike_even_split() {
        let p = mk();
        let s = compute_split(&p, 100);
        assert_eq!(s.miner_sats, 50_000_000);
        assert_eq!(s.buyer_sats, 50_000_000);
    }

    #[test]
    fn buyer_wins_within_range() {
        let p = mk();
        let s = compute_split(&p, 120);
        assert_eq!(s.buyer_sats, 50_000_000 + 20_000_000);
        assert_eq!(s.miner_sats, 50_000_000 - 20_000_000);
    }

    #[test]
    fn clamps_at_collateral() {
        let p = mk();
        let s = compute_split(&p, 10_000);
        assert_eq!(s.buyer_sats, 100_000_000);
        assert_eq!(s.miner_sats, 0);
        let s = compute_split(&p, -10_000);
        assert_eq!(s.buyer_sats, 0);
        assert_eq!(s.miner_sats, 100_000_000);
    }

    #[test]
    fn sum_invariant() {
        let p = mk();
        for r in (-5_000..5_000).step_by(17) {
            let s = compute_split(&p, r);
            assert_eq!(s.miner_sats + s.buyer_sats, 2 * p.collateral_sats);
        }
    }
}
