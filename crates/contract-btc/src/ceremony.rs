//! DLC ceremony glue: sighashes for the funding tapscript spend, adaptor
//! fan-out across all buckets, refund partial-sig handling, and final
//! CET / refund witness assembly.
//!
//! The funding tx itself is created out-of-band (the user funds the
//! 2-of-2 taproot address with `bitcoin-cli`); the ceremony only needs
//! its outpoint + amount to compute tapscript sighashes.

use crate::adaptor::{self, AdaptorSignature};
use crate::announcement::{Announcement, Attestation};
use crate::bucket::BucketIndex;
use crate::cet::CetTemplate;
use crate::funding;
use crate::params::ContractParams;
use crate::refund::build_refund_tx;
use crate::session::AdaptorSigBundle;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::LeafVersion;
use bitcoin::{Amount, Network, OutPoint, TapLeafHash, TapSighashType, Transaction, TxOut, Witness};
use secp256k1::{schnorr, Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

#[derive(Clone, Debug)]
pub struct FundingUtxo {
    pub outpoint: OutPoint,
    pub amount: Amount,
}

fn funding_prevout(params: &ContractParams, amount: Amount) -> TxOut {
    // The address helper re-derives the spend_info and tweaked output key;
    // using it here guarantees we hash against the exact same scriptPubKey
    // the user funded.
    let addr = funding::address(
        &params.miner_funding_xonly,
        &params.buyer_funding_xonly,
        Network::Regtest, // network is irrelevant to script_pubkey bytes
    );
    TxOut {
        value: amount,
        script_pubkey: addr.script_pubkey(),
    }
}

fn tapscript_sighash(
    params: &ContractParams,
    fund: &FundingUtxo,
    tx: &Transaction,
) -> anyhow::Result<[u8; 32]> {
    use bitcoin::hashes::Hash;
    let leaf = funding::funding_leaf(&params.miner_funding_xonly, &params.buyer_funding_xonly);
    let leaf_hash = TapLeafHash::from_script(&leaf, LeafVersion::TapScript);
    let prevout = funding_prevout(params, fund.amount);
    let mut cache = SighashCache::new(tx);
    let h = cache.taproot_script_spend_signature_hash(
        0,
        &Prevouts::All(&[prevout]),
        leaf_hash,
        TapSighashType::Default,
    )?;
    Ok(h.to_byte_array())
}

fn cet_sighash(
    params: &ContractParams,
    fund: &FundingUtxo,
    fee_sats: u64,
    bucket: BucketIndex,
) -> anyhow::Result<[u8; 32]> {
    let tpl = CetTemplate {
        params,
        funding_outpoint: fund.outpoint,
        funding_amount: fund.amount,
        fee_sats,
    };
    let tx = tpl.build(bucket)?;
    tapscript_sighash(params, fund, &tx)
}

fn refund_sighash(
    params: &ContractParams,
    fund: &FundingUtxo,
    fee_sats: u64,
) -> anyhow::Result<[u8; 32]> {
    let tx = build_refund_tx(params, fund.outpoint, fee_sats)?;
    tapscript_sighash(params, fund, &tx)
}

/// Produce one adaptor signature per bucket, keyed to the corresponding
/// anticipation point. Used by both parties at offer / accept time.
pub fn sign_all_adaptor(
    secp: &Secp256k1<secp256k1::All>,
    params: &ContractParams,
    ann: &Announcement,
    fund: &FundingUtxo,
    fee_sats: u64,
    signer_sk: &SecretKey,
) -> anyhow::Result<AdaptorSigBundle> {
    let mut sigs = Vec::with_capacity(params.grid.count as usize);
    for bucket in params.grid.indices() {
        let sighash = cet_sighash(params, fund, fee_sats, bucket)?;
        let t = adaptor::anticipation_point(secp, ann, bucket)?;
        let sig = adaptor::sign_adaptor(secp, signer_sk, &t, &sighash)?;
        sigs.push(sig.to_bytes());
    }
    Ok(AdaptorSigBundle { sigs })
}

/// Verify a counterparty's full adaptor bundle: one sig per bucket,
/// each checked against the corresponding CET sighash + anticipation point.
pub fn verify_all_adaptor<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    params: &ContractParams,
    ann: &Announcement,
    fund: &FundingUtxo,
    fee_sats: u64,
    signer_xonly: &XOnlyPublicKey,
    bundle: &AdaptorSigBundle,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        bundle.sigs.len() == params.grid.count as usize,
        "adaptor bundle has {} sigs, expected {}",
        bundle.sigs.len(),
        params.grid.count
    );
    for (i, bucket) in params.grid.indices().enumerate() {
        let sighash = cet_sighash(params, fund, fee_sats, bucket)?;
        let t = adaptor::anticipation_point(secp, ann, bucket)?;
        let sig = AdaptorSignature::from_bytes(&bundle.sigs[i])?;
        adaptor::verify_adaptor(secp, signer_xonly, &t, &sighash, &sig)
            .map_err(|e| anyhow::anyhow!("bucket {bucket}: {e}"))?;
    }
    Ok(())
}

/// Sign the refund tx sighash with a plain BIP-340 schnorr signature.
pub fn sign_refund_partial(
    secp: &Secp256k1<secp256k1::All>,
    params: &ContractParams,
    fund: &FundingUtxo,
    fee_sats: u64,
    signer_kp: &Keypair,
) -> anyhow::Result<[u8; 64]> {
    let sighash = refund_sighash(params, fund, fee_sats)?;
    let msg = secp256k1::Message::from_digest(sighash);
    let sig = secp.sign_schnorr(&msg, signer_kp);
    let bytes: &[u8] = sig.as_ref();
    Ok(bytes.try_into().unwrap())
}

pub fn verify_refund_partial_sig<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    params: &ContractParams,
    fund: &FundingUtxo,
    fee_sats: u64,
    signer_xonly: &XOnlyPublicKey,
    sig_bytes: &[u8; 64],
) -> anyhow::Result<()> {
    let sighash = refund_sighash(params, fund, fee_sats)?;
    let msg = secp256k1::Message::from_digest(sighash);
    let sig = schnorr::Signature::from_slice(sig_bytes)?;
    secp.verify_schnorr(&sig, &msg, signer_xonly)?;
    Ok(())
}

/// Decrypt both parties' adaptor sigs for the attested bucket and
/// assemble the final CET with its 2-of-2 tapscript witness.
pub fn assemble_cet<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    params: &ContractParams,
    fund: &FundingUtxo,
    fee_sats: u64,
    miner_bundle: &AdaptorSigBundle,
    buyer_bundle: &AdaptorSigBundle,
    attestation: &Attestation,
) -> anyhow::Result<Transaction> {
    anyhow::ensure!(
        attestation.contract_id == params.contract_id,
        "attestation contract_id mismatch"
    );
    anyhow::ensure!(
        attestation.maturity_height == params.maturity_height,
        "attestation maturity_height mismatch"
    );
    let bucket = attestation.bucket;
    let idx = bucket as usize;
    anyhow::ensure!(idx < miner_bundle.sigs.len(), "bucket out of range");
    let miner_adaptor = AdaptorSignature::from_bytes(&miner_bundle.sigs[idx])?;
    let buyer_adaptor = AdaptorSignature::from_bytes(&buyer_bundle.sigs[idx])?;
    let s = attestation.s_scalar()?;

    let miner_full = adaptor::decrypt_adaptor(&miner_adaptor, &s)?;
    let buyer_full = adaptor::decrypt_adaptor(&buyer_adaptor, &s)?;

    let sighash = cet_sighash(params, fund, fee_sats, bucket)?;
    let msg = secp256k1::Message::from_digest(sighash);
    secp.verify_schnorr(&miner_full, &msg, &params.miner_funding_xonly)
        .map_err(|e| anyhow::anyhow!("miner sig after decrypt: {e}"))?;
    secp.verify_schnorr(&buyer_full, &msg, &params.buyer_funding_xonly)
        .map_err(|e| anyhow::anyhow!("buyer sig after decrypt: {e}"))?;

    let tpl = CetTemplate {
        params,
        funding_outpoint: fund.outpoint,
        funding_amount: fund.amount,
        fee_sats,
    };
    let mut tx = tpl.build(bucket)?;
    populate_witness(&mut tx, params, &miner_full, &buyer_full)?;
    Ok(tx)
}

pub fn assemble_refund<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    params: &ContractParams,
    fund: &FundingUtxo,
    fee_sats: u64,
    miner_sig_bytes: &[u8; 64],
    buyer_sig_bytes: &[u8; 64],
) -> anyhow::Result<Transaction> {
    let miner_sig = schnorr::Signature::from_slice(miner_sig_bytes)?;
    let buyer_sig = schnorr::Signature::from_slice(buyer_sig_bytes)?;
    let sighash = refund_sighash(params, fund, fee_sats)?;
    let msg = secp256k1::Message::from_digest(sighash);
    secp.verify_schnorr(&miner_sig, &msg, &params.miner_funding_xonly)?;
    secp.verify_schnorr(&buyer_sig, &msg, &params.buyer_funding_xonly)?;

    let mut tx = build_refund_tx(params, fund.outpoint, fee_sats)?;
    populate_witness(&mut tx, params, &miner_sig, &buyer_sig)?;
    Ok(tx)
}

fn populate_witness(
    tx: &mut Transaction,
    params: &ContractParams,
    miner_sig: &schnorr::Signature,
    buyer_sig: &schnorr::Signature,
) -> anyhow::Result<()> {
    let si = funding::spend_info(&params.miner_funding_xonly, &params.buyer_funding_xonly);
    let leaf = funding::funding_leaf(&params.miner_funding_xonly, &params.buyer_funding_xonly);
    let ctrl = funding::control_block_for_leaf(&si, &leaf)?;
    // `<miner_pk> CHECKSIG <buyer_pk> CHECKSIGADD 2 NUMEQUAL` executes
    // top-down: CHECKSIG consumes (miner_pk, miner_sig), CHECKSIGADD
    // consumes (buyer_pk, prev_result, buyer_sig). So the initial stack
    // (deepest first) is: buyer_sig, miner_sig.
    let mut witness = Witness::new();
    witness.push(buyer_sig.as_ref());
    witness.push(miner_sig.as_ref());
    witness.push(leaf.as_bytes());
    witness.push(ctrl.serialize());
    tx.input[0].witness = witness;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announcement::{outcome_message, sign_announcement};
    use crate::bucket::BucketGrid;
    use crate::payoff::compute_split;
    use bitcoin::hashes::Hash;
    use bitcoin::{ScriptBuf, Txid};
    use secp256k1::{Secp256k1, SecretKey};

    fn mk_params(oracle_x: XOnlyPublicKey, miner_x: XOnlyPublicKey, buyer_x: XOnlyPublicKey)
        -> ContractParams
    {
        ContractParams {
            contract_id: [0x42; 32],
            strike: 100,
            notional_sats_per_unit: 1_000_000,
            collateral_sats: 50_000_000,
            maturity_height: 800_000,
            refund_delay_blocks: 144,
            oracle_xonly: oracle_x,
            grid: BucketGrid::new(0, 200, 4).unwrap(),
            miner_script: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xaa]),
            buyer_script: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xbb, 0xbb]),
            miner_funding_xonly: miner_x,
            buyer_funding_xonly: buyer_x,
        }
    }

    #[test]
    fn full_ceremony_ends_in_valid_bip340_sigs() {
        let secp = Secp256k1::new();

        let oracle_sk = SecretKey::from_slice(&[0xAA; 32]).unwrap();
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let nonce_sk = SecretKey::from_slice(&[0xBB; 32]).unwrap();
        let nonce_kp = Keypair::from_secret_key(&secp, &nonce_sk);

        let miner_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let miner_kp = Keypair::from_secret_key(&secp, &miner_sk);
        let buyer_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let buyer_kp = Keypair::from_secret_key(&secp, &buyer_sk);

        let params = mk_params(
            oracle_kp.x_only_public_key().0,
            miner_kp.x_only_public_key().0,
            buyer_kp.x_only_public_key().0,
        );

        let mut ann = Announcement {
            contract_id: params.contract_id,
            maturity_height: params.maturity_height,
            bucket_count: params.grid.count,
            oracle_xonly: oracle_kp.x_only_public_key().0,
            nonce_xonly: nonce_kp.x_only_public_key().0,
            sig: schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
        };
        ann.sig = sign_announcement(&secp, &oracle_kp, ann.body_hash());

        let fund = FundingUtxo {
            outpoint: OutPoint::new(Txid::all_zeros(), 0),
            amount: Amount::from_sat(100_000_000),
        };
        let fee = 1_000u64;

        // Both parties adaptor-sign every bucket.
        let miner_bundle =
            sign_all_adaptor(&secp, &params, &ann, &fund, fee, &miner_sk).unwrap();
        let buyer_bundle =
            sign_all_adaptor(&secp, &params, &ann, &fund, fee, &buyer_sk).unwrap();

        verify_all_adaptor(
            &secp, &params, &ann, &fund, fee,
            &params.miner_funding_xonly, &miner_bundle,
        ).unwrap();
        verify_all_adaptor(
            &secp, &params, &ann, &fund, fee,
            &params.buyer_funding_xonly, &buyer_bundle,
        ).unwrap();

        // Both sign the refund partial.
        let miner_refund =
            sign_refund_partial(&secp, &params, &fund, fee, &miner_kp).unwrap();
        let buyer_refund =
            sign_refund_partial(&secp, &params, &fund, fee, &buyer_kp).unwrap();
        verify_refund_partial_sig(
            &secp, &params, &fund, fee, &params.miner_funding_xonly, &miner_refund,
        ).unwrap();
        verify_refund_partial_sig(
            &secp, &params, &fund, fee, &params.buyer_funding_xonly, &buyer_refund,
        ).unwrap();

        // Oracle attests bucket 2.
        let bucket = 2;
        let om = outcome_message(&params.contract_id, params.maturity_height, bucket);
        let attest_sig = adaptor::sign_with_fixed_nonce(
            &secp, &oracle_sk, &nonce_sk, &om,
        ).unwrap();
        let s: [u8; 32] = attest_sig.as_ref()[32..].try_into().unwrap();
        let attestation = Attestation {
            contract_id: params.contract_id,
            maturity_height: params.maturity_height,
            bucket,
            s,
        };

        // Assemble CET; verifies the decrypted sigs internally.
        let cet = assemble_cet(
            &secp, &params, &fund, fee, &miner_bundle, &buyer_bundle, &attestation,
        ).unwrap();
        assert_eq!(cet.input[0].witness.len(), 4);
        // Check the CET matches the payoff at the bucket midpoint.
        let mid = params.grid.midpoint(bucket);
        let split = compute_split(&params, mid);
        let half_fee = fee / 2;
        let expected_miner = (split.miner_sats as u64).saturating_sub(half_fee);
        let expected_buyer = (split.buyer_sats as u64).saturating_sub(half_fee);
        let miner_out: u64 = cet.output.iter()
            .find(|o| o.script_pubkey == params.miner_script)
            .map(|o| o.value.to_sat()).unwrap_or(0);
        let buyer_out: u64 = cet.output.iter()
            .find(|o| o.script_pubkey == params.buyer_script)
            .map(|o| o.value.to_sat()).unwrap_or(0);
        assert_eq!(miner_out, expected_miner);
        assert_eq!(buyer_out, expected_buyer);

        // Refund assembly.
        let rtx = assemble_refund(
            &secp, &params, &fund, fee, &miner_refund, &buyer_refund,
        ).unwrap();
        assert_eq!(rtx.input[0].witness.len(), 4);
    }

    #[test]
    fn tampered_adaptor_bundle_is_rejected() {
        let secp = Secp256k1::new();
        let oracle_sk = SecretKey::from_slice(&[0xAA; 32]).unwrap();
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let nonce_sk = SecretKey::from_slice(&[0xBB; 32]).unwrap();
        let nonce_kp = Keypair::from_secret_key(&secp, &nonce_sk);
        let miner_sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
        let miner_kp = Keypair::from_secret_key(&secp, &miner_sk);
        let buyer_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
        let buyer_kp = Keypair::from_secret_key(&secp, &buyer_sk);

        let params = mk_params(
            oracle_kp.x_only_public_key().0,
            miner_kp.x_only_public_key().0,
            buyer_kp.x_only_public_key().0,
        );
        let mut ann = Announcement {
            contract_id: params.contract_id,
            maturity_height: params.maturity_height,
            bucket_count: params.grid.count,
            oracle_xonly: oracle_kp.x_only_public_key().0,
            nonce_xonly: nonce_kp.x_only_public_key().0,
            sig: schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
        };
        ann.sig = sign_announcement(&secp, &oracle_kp, ann.body_hash());

        let fund = FundingUtxo {
            outpoint: OutPoint::new(Txid::all_zeros(), 0),
            amount: Amount::from_sat(100_000_000),
        };

        let mut bundle =
            sign_all_adaptor(&secp, &params, &ann, &fund, 0, &miner_sk).unwrap();
        // Tamper: flip the negate bit of the first sig.
        bundle.sigs[0][64] ^= 1;
        assert!(verify_all_adaptor(
            &secp, &params, &ann, &fund, 0, &params.miner_funding_xonly, &bundle,
        ).is_err());
    }
}
