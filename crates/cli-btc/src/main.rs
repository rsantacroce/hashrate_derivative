//! `hrd-btc` — Bitcoin DLC orchestrator.
//!
//! Stitches together the contract-btc library into the offer/accept/sign
//! ceremony and on-chain settlement. Like the Liquid `hrd`, this CLI does
//! not talk to a Bitcoin node directly: funding, broadcast, and UTXO
//! selection are delegated to `bitcoin-cli` or a wallet of choice.
//!
//! Subcommands (MVP scope — bodies stubbed where adaptor crypto is not
//! yet implemented):
//!   keygen      Generate a funding keypair.
//!   announce    Ask the oracle for an announcement for a fresh contract.
//!   new         Create a contract.json from params + announcement.
//!   address     Print the 2-of-2 funding address.
//!   offer       Build offer.json (CET adaptor sigs + refund partial sig).
//!   accept      From an offer.json, build accept.json.
//!   sign        From an accept.json, build sign.json (funding witnesses).
//!   execute     Given attestation.json, broadcast the matching CET.
//!   refund      After the delay, broadcast the refund tx.
//!   simulate    Dry-run the payoff for any realized value.

use anyhow::{Context, Result};
use bitcoin::{Network, ScriptBuf, XOnlyPublicKey};
use clap::{Parser, Subcommand};
use hrd_contract_btc::{
    announcement::Announcement, bucket::BucketGrid, compute_split, funding, ContractParams,
};
use secp256k1::{rand::rngs::OsRng, Keypair, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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
        #[arg(long)] funding_sk: PathBuf,
        #[arg(long, default_value = "sign.json")] out: PathBuf,
    },
    Execute {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long)] attestation: PathBuf,
        #[arg(long)] funding_txid: String,
        #[arg(long)] funding_vout: u32,
    },
    Refund {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long)] funding_txid: String,
        #[arg(long)] funding_vout: u32,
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
        Cmd::Offer { .. }   => ceremony_stub("offer"),
        Cmd::Accept { .. }  => ceremony_stub("accept"),
        Cmd::Sign { .. }    => ceremony_stub("sign"),
        Cmd::Execute { .. } => ceremony_stub("execute"),
        Cmd::Refund { .. }  => ceremony_stub("refund"),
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

use std::str::FromStr;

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

fn ceremony_stub(name: &str) -> Result<()> {
    anyhow::bail!(
        "subcommand `{name}` depends on schnorr adaptor-sig implementation \
         which is a skeleton in this MVP — see crates/contract-btc/src/adaptor.rs"
    )
}
