//! `hrd-btc` — Bitcoin DLC orchestrator.
//!
//! Stitches together the `contract-btc` library into the offer / accept /
//! sign ceremony and on-chain settlement. The CLI does not talk to a
//! Bitcoin node directly: funding, broadcast, and UTXO selection are
//! delegated to `bitcoin-cli` or a wallet of choice. In particular the
//! 2-of-2 funding UTXO must be created externally (the user sends
//! `2 · collateral + fees` sats to the address printed by `hrd-btc
//! address`), then its outpoint + amount is passed into `offer`.
//!
//! Subcommands:
//!   keygen      Generate a funding keypair.
//!   announce    Ask the oracle for an announcement for a fresh contract.
//!   new         Create a contract.json from params + announcement.
//!   address     Print the 2-of-2 funding address.
//!   offer       Miner: adaptor-sign every CET + partial-sign refund.
//!   accept      Buyer: verify offer, produce matching bundle.
//!   sign        Miner: verify accept, emit ack.
//!   execute     Given attestation.json, assemble + emit the winning CET hex.
//!   refund      After the delay, assemble + emit the refund tx hex.
//!   simulate    Dry-run the payoff for any realized value.

use anyhow::{Context, Result};
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Txid, XOnlyPublicKey};
use clap::{Parser, Subcommand};
use hrd_contract_btc::{
    announcement::{Announcement, Attestation},
    bucket::BucketGrid,
    ceremony::{
        assemble_cet, assemble_refund, sign_all_adaptor, sign_refund_partial,
        verify_all_adaptor, verify_refund_partial_sig, FundingUtxo,
    },
    compute_split, funding,
    session::{Accept, FundingRef, Offer, Sign},
    ContractParams,
};
use secp256k1::{rand::rngs::OsRng, Keypair, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Parser)]
#[command(name = "hrd-btc", about = "Bitcoin DLC hashrate derivative CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Keygen {
        #[arg(long)]
        path: PathBuf,
    },
    Announce {
        #[arg(long)] contract_id: String,
        #[arg(long)] maturity_height: u32,
        #[arg(long)] bucket_count: u32,
        #[arg(long)] oracle_url: String,
        #[arg(long, default_value = "announcement.json")] out: PathBuf,
    },
    New {
        #[arg(long)] announcement: PathBuf,
        #[arg(long)] strike: i64,
        #[arg(long)] notional: i64,
        #[arg(long)] collateral: i64,
        #[arg(long)] refund_delay: u32,
        #[arg(long)] grid_lo: i64,
        #[arg(long)] grid_hi: i64,
        #[arg(long)] miner_destination: String,
        #[arg(long)] buyer_destination: String,
        #[arg(long)] miner_funding_xonly: String,
        #[arg(long)] buyer_funding_xonly: String,
        #[arg(long, default_value = "regtest")] network: String,
        #[arg(long, default_value = "contract.json")] out: PathBuf,
    },
    Address {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
    },
    Offer {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long)] funding_sk: PathBuf,
        #[arg(long)] funding_txid: String,
        #[arg(long)] funding_vout: u32,
        #[arg(long)] funding_amount: u64,
        #[arg(long, default_value_t = 1000)] fee_sats: u64,
        #[arg(long, default_value = "offer.json")] out: PathBuf,
    },
    Accept {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long, default_value = "offer.json")] offer: PathBuf,
        #[arg(long)] funding_sk: PathBuf,
        #[arg(long, default_value = "accept.json")] out: PathBuf,
    },
    Sign {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long, default_value = "offer.json")] offer: PathBuf,
        #[arg(long, default_value = "accept.json")] accept: PathBuf,
        #[arg(long, default_value = "sign.json")] out: PathBuf,
    },
    Execute {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long, default_value = "offer.json")] offer: PathBuf,
        #[arg(long, default_value = "accept.json")] accept: PathBuf,
        #[arg(long)] attestation: PathBuf,
    },
    Refund {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long, default_value = "offer.json")] offer: PathBuf,
        #[arg(long, default_value = "accept.json")] accept: PathBuf,
    },
    Simulate {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long)] realized: i64,
    },
}

#[derive(Serialize, Deserialize)]
struct ContractFile {
    params: ContractParams,
    network: String,
    announcement: Announcement,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { path } => keygen(&path),
        Cmd::Announce { contract_id, maturity_height, bucket_count, oracle_url, out } => {
            announce(&contract_id, maturity_height, bucket_count, &oracle_url, &out).await
        }
        Cmd::New { announcement, strike, notional, collateral, refund_delay,
                   grid_lo, grid_hi, miner_destination, buyer_destination,
                   miner_funding_xonly, buyer_funding_xonly, network, out } => {
            new_contract(&announcement, strike, notional, collateral, refund_delay,
                         grid_lo, grid_hi, &miner_destination, &buyer_destination,
                         &miner_funding_xonly, &buyer_funding_xonly, &network, &out)
        }
        Cmd::Address { contract } => show_address(&contract),
        Cmd::Offer { contract, funding_sk, funding_txid, funding_vout,
                     funding_amount, fee_sats, out } => {
            offer_cmd(&contract, &funding_sk, &funding_txid, funding_vout,
                      funding_amount, fee_sats, &out)
        }
        Cmd::Accept { contract, offer, funding_sk, out } => {
            accept_cmd(&contract, &offer, &funding_sk, &out)
        }
        Cmd::Sign { contract, offer, accept, out } => {
            sign_cmd(&contract, &offer, &accept, &out)
        }
        Cmd::Execute { contract, offer, accept, attestation } => {
            execute_cmd(&contract, &offer, &accept, &attestation)
        }
        Cmd::Refund { contract, offer, accept } => {
            refund_cmd(&contract, &offer, &accept)
        }
        Cmd::Simulate { contract, realized } => simulate(&contract, realized),
    }
}

fn keygen(path: &Path) -> Result<()> {
    let secp = Secp256k1::new();
    let sk = SecretKey::new(&mut OsRng);
    let kp = Keypair::from_secret_key(&secp, &sk);
    let (xonly, _) = kp.x_only_public_key();
    fs::write(path, hex::encode(sk.secret_bytes()))?;
    println!("secret key written to {}", path.display());
    println!("xonly pubkey: {}", hex::encode(xonly.serialize()));
    Ok(())
}

async fn announce(
    contract_id: &str,
    maturity_height: u32,
    bucket_count: u32,
    oracle_url: &str,
    out: &Path,
) -> Result<()> {
    let body = serde_json::json!({
        "contract_id": contract_id,
        "maturity_height": maturity_height,
        "bucket_count": bucket_count,
    });
    let ann: Announcement = reqwest::Client::new()
        .post(format!("{oracle_url}/announce"))
        .json(&body)
        .send().await?
        .error_for_status()?
        .json().await?;
    let secp = Secp256k1::verification_only();
    ann.verify(&secp).context("oracle returned invalid announcement signature")?;
    fs::write(out, serde_json::to_string_pretty(&ann)?)?;
    println!("announcement written to {}", out.display());
    Ok(())
}

fn network_from(s: &str) -> Result<Network> {
    Ok(match s {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" => Network::Testnet,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        other => anyhow::bail!("unknown network {other}"),
    })
}

fn destination_to_script(s: &str, net: Network) -> Result<ScriptBuf> {
    if let Some(hex_str) = s.strip_prefix("script:") {
        let bytes = hex::decode(hex_str).context("parsing script: hex")?;
        return Ok(ScriptBuf::from_bytes(bytes));
    }
    let a = bitcoin::Address::from_str(s)
        .with_context(|| format!("parsing address {s}"))?
        .require_network(net)?;
    Ok(a.script_pubkey())
}

#[allow(clippy::too_many_arguments)]
fn new_contract(
    announcement: &Path,
    strike: i64,
    notional: i64,
    collateral: i64,
    refund_delay: u32,
    grid_lo: i64,
    grid_hi: i64,
    miner_dest: &str,
    buyer_dest: &str,
    miner_funding_xonly: &str,
    buyer_funding_xonly: &str,
    network: &str,
    out: &Path,
) -> Result<()> {
    let ann: Announcement = serde_json::from_str(&fs::read_to_string(announcement)?)?;
    let secp = Secp256k1::verification_only();
    ann.verify(&secp).context("announcement signature invalid")?;

    let net = network_from(network)?;
    let grid = BucketGrid::new(grid_lo, grid_hi, ann.bucket_count)?;
    let params = ContractParams {
        contract_id: ann.contract_id,
        strike,
        notional_sats_per_unit: notional,
        collateral_sats: collateral,
        maturity_height: ann.maturity_height,
        refund_delay_blocks: refund_delay,
        oracle_xonly: ann.oracle_xonly,
        grid,
        miner_script: destination_to_script(miner_dest, net)?,
        buyer_script: destination_to_script(buyer_dest, net)?,
        miner_funding_xonly: XOnlyPublicKey::from_slice(&hex::decode(miner_funding_xonly)?)?,
        buyer_funding_xonly: XOnlyPublicKey::from_slice(&hex::decode(buyer_funding_xonly)?)?,
    };
    let cf = ContractFile { params, network: network.to_string(), announcement: ann };
    fs::write(out, serde_json::to_string_pretty(&cf)?)?;
    println!("contract written to {}", out.display());
    Ok(())
}

fn load_contract(path: &Path) -> Result<ContractFile> {
    let s = fs::read_to_string(path)
        .with_context(|| format!("reading contract {}", path.display()))?;
    Ok(serde_json::from_str(&s)?)
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let s = fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(serde_json::from_str(&s)?)
}

fn load_sk(path: &Path) -> Result<SecretKey> {
    let hex_str = fs::read_to_string(path)
        .with_context(|| format!("reading key file {}", path.display()))?;
    let bytes = hex::decode(hex_str.trim()).context("key file is not hex")?;
    Ok(SecretKey::from_slice(&bytes)?)
}

fn show_address(path: &Path) -> Result<()> {
    let cf = load_contract(path)?;
    let net = network_from(&cf.network)?;
    let addr = funding::address(
        &cf.params.miner_funding_xonly,
        &cf.params.buyer_funding_xonly,
        net,
    );
    println!("funding address: {addr}");
    println!("each side must fund: {} sats", cf.params.collateral_sats);
    println!("total locked at settlement: {} sats", cf.params.total_locked_sats());
    Ok(())
}

fn simulate(path: &Path, realized: i64) -> Result<()> {
    let cf = load_contract(path)?;
    let split = compute_split(&cf.params, realized);
    let bucket = cf.params.grid.bucket_of(realized);
    let midpoint = cf.params.grid.midpoint(bucket);
    let quantized = compute_split(&cf.params, midpoint);
    println!("realized:            {}", realized);
    println!("  exact:  miner={} buyer={}", split.miner_sats, split.buyer_sats);
    println!("  bucket: {} (midpoint={})", bucket, midpoint);
    println!("  quant.: miner={} buyer={}", quantized.miner_sats, quantized.buyer_sats);
    let loss_sats = (split.miner_sats - quantized.miner_sats).abs();
    println!("  quantization drift: {} sats", loss_sats);
    Ok(())
}

fn funding_ref(txid: &str, vout: u32, amount_sats: u64, fee_sats: u64) -> Result<FundingRef> {
    let txid = Txid::from_str(txid).context("parsing funding_txid")?;
    Ok(FundingRef {
        outpoint: OutPoint::new(txid, vout),
        amount_sats,
        fee_sats,
    })
}

fn funding_utxo(fr: &FundingRef) -> FundingUtxo {
    FundingUtxo {
        outpoint: fr.outpoint,
        amount: Amount::from_sat(fr.amount_sats),
    }
}

fn offer_cmd(
    contract: &Path,
    funding_sk_path: &Path,
    funding_txid: &str,
    funding_vout: u32,
    funding_amount: u64,
    fee_sats: u64,
    out: &Path,
) -> Result<()> {
    let cf = load_contract(contract)?;
    let sk = load_sk(funding_sk_path)?;
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &sk);
    anyhow::ensure!(
        kp.x_only_public_key().0 == cf.params.miner_funding_xonly,
        "funding_sk does not match miner_funding_xonly in contract"
    );

    let fr = funding_ref(funding_txid, funding_vout, funding_amount, fee_sats)?;
    let fu = funding_utxo(&fr);

    let adaptor_bundle = sign_all_adaptor(
        &secp, &cf.params, &cf.announcement, &fu, fee_sats, &sk,
    )?;
    let refund_sig = sign_refund_partial(&secp, &cf.params, &fu, fee_sats, &kp)?;

    let offer = Offer {
        params: cf.params,
        funding: fr,
        miner_adaptor_sigs: adaptor_bundle,
        miner_refund_sig: refund_sig,
    };
    fs::write(out, serde_json::to_string_pretty(&offer)?)?;
    println!("offer written to {} ({} adaptor sigs + 1 refund sig)",
             out.display(), offer.miner_adaptor_sigs.sigs.len());
    Ok(())
}

fn accept_cmd(
    contract: &Path,
    offer_path: &Path,
    funding_sk_path: &Path,
    out: &Path,
) -> Result<()> {
    let cf = load_contract(contract)?;
    let offer: Offer = load_json(offer_path)?;
    anyhow::ensure!(
        offer.params.contract_id == cf.params.contract_id,
        "offer/contract contract_id mismatch"
    );
    let sk = load_sk(funding_sk_path)?;
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &sk);
    anyhow::ensure!(
        kp.x_only_public_key().0 == cf.params.buyer_funding_xonly,
        "funding_sk does not match buyer_funding_xonly in contract"
    );

    let fu = funding_utxo(&offer.funding);

    // Verify miner's adaptor sigs + refund partial before committing our own.
    verify_all_adaptor(
        &secp, &cf.params, &cf.announcement, &fu, offer.funding.fee_sats,
        &cf.params.miner_funding_xonly, &offer.miner_adaptor_sigs,
    ).context("miner's adaptor sigs did not verify")?;
    verify_refund_partial_sig(
        &secp, &cf.params, &fu, offer.funding.fee_sats,
        &cf.params.miner_funding_xonly, &offer.miner_refund_sig,
    ).context("miner's refund partial sig did not verify")?;

    let buyer_adaptor = sign_all_adaptor(
        &secp, &cf.params, &cf.announcement, &fu, offer.funding.fee_sats, &sk,
    )?;
    let buyer_refund = sign_refund_partial(
        &secp, &cf.params, &fu, offer.funding.fee_sats, &kp,
    )?;

    let accept = Accept {
        contract_id: cf.params.contract_id,
        buyer_adaptor_sigs: buyer_adaptor,
        buyer_refund_sig: buyer_refund,
    };
    fs::write(out, serde_json::to_string_pretty(&accept)?)?;
    println!("accept written to {} (verified miner's bundle; signed ours)",
             out.display());
    Ok(())
}

fn sign_cmd(
    contract: &Path,
    offer_path: &Path,
    accept_path: &Path,
    out: &Path,
) -> Result<()> {
    let cf = load_contract(contract)?;
    let offer: Offer = load_json(offer_path)?;
    let accept: Accept = load_json(accept_path)?;
    anyhow::ensure!(
        accept.contract_id == cf.params.contract_id,
        "accept/contract contract_id mismatch"
    );
    let secp = Secp256k1::new();
    let fu = funding_utxo(&offer.funding);

    verify_all_adaptor(
        &secp, &cf.params, &cf.announcement, &fu, offer.funding.fee_sats,
        &cf.params.buyer_funding_xonly, &accept.buyer_adaptor_sigs,
    ).context("buyer's adaptor sigs did not verify")?;
    verify_refund_partial_sig(
        &secp, &cf.params, &fu, offer.funding.fee_sats,
        &cf.params.buyer_funding_xonly, &accept.buyer_refund_sig,
    ).context("buyer's refund partial sig did not verify")?;

    let sign = Sign {
        contract_id: cf.params.contract_id,
        ack: true,
    };
    fs::write(out, serde_json::to_string_pretty(&sign)?)?;
    println!("sign written to {} (accept verified; both sides have complete sigs)",
             out.display());
    Ok(())
}

fn execute_cmd(
    contract: &Path,
    offer_path: &Path,
    accept_path: &Path,
    attestation_path: &Path,
) -> Result<()> {
    let cf = load_contract(contract)?;
    let offer: Offer = load_json(offer_path)?;
    let accept: Accept = load_json(accept_path)?;
    let attestation: Attestation = load_json(attestation_path)?;
    let secp = Secp256k1::new();
    let fu = funding_utxo(&offer.funding);

    let tx = assemble_cet(
        &secp,
        &cf.params,
        &fu,
        offer.funding.fee_sats,
        &offer.miner_adaptor_sigs,
        &accept.buyer_adaptor_sigs,
        &attestation,
    )?;

    print_tx(&tx, "cet");
    Ok(())
}

fn refund_cmd(
    contract: &Path,
    offer_path: &Path,
    accept_path: &Path,
) -> Result<()> {
    let cf = load_contract(contract)?;
    let offer: Offer = load_json(offer_path)?;
    let accept: Accept = load_json(accept_path)?;
    let secp = Secp256k1::new();
    let fu = funding_utxo(&offer.funding);

    let tx = assemble_refund(
        &secp,
        &cf.params,
        &fu,
        offer.funding.fee_sats,
        &offer.miner_refund_sig,
        &accept.buyer_refund_sig,
    )?;
    print_tx(&tx, "refund");
    Ok(())
}

fn print_tx(tx: &bitcoin::Transaction, label: &str) {
    use bitcoin::consensus::encode::serialize_hex;
    println!("{label} txid: {}", tx.compute_txid());
    println!("{label} locktime: {}", tx.lock_time.to_consensus_u32());
    for (i, o) in tx.output.iter().enumerate() {
        println!("  out[{i}]: {} sats → {}", o.value.to_sat(), o.script_pubkey);
    }
    println!("{label} raw hex:");
    println!("{}", serialize_hex(tx));
    println!();
    println!("broadcast with: bitcoin-cli sendrawtransaction <hex>");
}

// Unused now; kept as the escape hatch if a subcommand fails to wire.
#[allow(dead_code)]
fn ceremony_stub(name: &str) -> Result<()> {
    anyhow::bail!(
        "subcommand `{name}` not implemented — see contract-btc/src/ceremony.rs"
    )
}
