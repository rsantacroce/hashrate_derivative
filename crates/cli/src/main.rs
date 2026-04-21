//! `hrd` — command-line orchestration for hashrate-derivative contracts.
//!
//! This CLI is deliberately thin: it writes signed JSON artifacts and hex
//! transactions but does NOT talk to a Liquid node directly. Funding, fee
//! estimation, blinding, and broadcasting are delegated to elements-cli or
//! lwk_cli. See README for the full walkthrough.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use elements::{hashes::Hash, AddressParams, AssetId, OutPoint, Txid};
use hrd_contract::{
    attestation::Attestation, compute_split, params::ContractParams, Escrow,
};
use secp256k1::{rand::rngs::OsRng, Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "hrd", about = "Hashrate derivative CLI (Liquid)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a fresh keypair and write it as hex to `path`.
    Keygen {
        #[arg(long)]
        path: PathBuf,
    },
    /// Create a new contract by gathering parameters and the oracle pubkey.
    ///
    /// Writes a contract.json containing ContractParams plus the
    /// cooperative internal key (MuSig2 agg key; for MVP this is a plain
    /// x-only pubkey from `cooperative_key`).
    New {
        #[arg(long)] contract_id: String,
        #[arg(long)] strike: i64,
        #[arg(long)] notional: i64,
        #[arg(long)] collateral: i64,
        #[arg(long)] maturity_height: u32,
        #[arg(long)] oracle_url: String,
        /// Miner payout: either a Liquid address OR raw scriptPubKey hex
        /// (prefixed with "script:"). A real deploy will always use an
        /// address; the script-hex form is for local testing only.
        #[arg(long)] miner_destination: String,
        #[arg(long)] buyer_destination: String,
        #[arg(long)] cooperative_key: String,
        #[arg(long, default_value = "testnet")] network: String,
        #[arg(long, default_value = "contract.json")] out: PathBuf,
    },
    /// Print the funding (escrow) address and the amount each side must send.
    Address {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
    },
    /// Fetch a signed attestation from the oracle.
    Attest {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long)] oracle_url: String,
        #[arg(long, default_value = "attestation.json")] out: PathBuf,
    },
    /// Build the settlement transaction in hex form.
    /// Pipe the output to `elements-cli sendrawtransaction` after funding
    /// the fee output with a Liquid wallet.
    Settle {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long, default_value = "attestation.json")] attestation: PathBuf,
        #[arg(long)] escrow_txid: String,
        #[arg(long)] escrow_vout: u32,
        #[arg(long)] lbtc_asset: String,
    },
    /// Dry-run: compute payoff split for a hypothetical realized value.
    Simulate {
        #[arg(long, default_value = "contract.json")] contract: PathBuf,
        #[arg(long)] realized: i64,
    },
}

#[derive(Serialize, Deserialize)]
struct ContractFile {
    params: ContractParams,
    #[serde(with = "xonly_hex")]
    cooperative_key: XOnlyPublicKey,
    network: String,
    oracle_url: String,
}

mod xonly_hex {
    use secp256k1::XOnlyPublicKey;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(k: &XOnlyPublicKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(k.serialize()))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<XOnlyPublicKey, D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(&s).map_err(serde::de::Error::custom)?;
        XOnlyPublicKey::from_slice(&b).map_err(serde::de::Error::custom)
    }
}

fn network_params(net: &str) -> Result<&'static AddressParams> {
    match net {
        "mainnet" | "liquid" => Ok(&AddressParams::LIQUID),
        "testnet" => Ok(&AddressParams::LIQUID_TESTNET),
        other => anyhow::bail!("unknown network {other}"),
    }
}

fn destination_to_script(s: &str, net: &'static AddressParams) -> Result<elements::Script> {
    if let Some(hex_str) = s.strip_prefix("script:") {
        let bytes = hex::decode(hex_str).context("parsing script: hex")?;
        return Ok(elements::Script::from(bytes));
    }
    let a = elements::Address::parse_with_params(s, net)
        .with_context(|| format!("parsing address {s}"))?;
    Ok(a.script_pubkey())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { path } => keygen(&path),
        Cmd::New { contract_id, strike, notional, collateral, maturity_height,
                   oracle_url, miner_destination, buyer_destination, cooperative_key,
                   network, out } => {
            new_contract(contract_id, strike, notional, collateral, maturity_height,
                         &oracle_url, &miner_destination, &buyer_destination, &cooperative_key,
                         &network, &out).await
        }
        Cmd::Address { contract } => show_address(&contract),
        Cmd::Attest { contract, oracle_url, out } => {
            fetch_attestation(&contract, &oracle_url, &out).await
        }
        Cmd::Settle { contract, attestation, escrow_txid, escrow_vout, lbtc_asset } => {
            settle(&contract, &attestation, &escrow_txid, escrow_vout, &lbtc_asset)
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

#[allow(clippy::too_many_arguments)]
async fn new_contract(
    contract_id: String,
    strike: i64,
    notional: i64,
    collateral: i64,
    maturity: u32,
    oracle_url: &str,
    miner_addr: &str,
    buyer_addr: &str,
    coop_key_hex: &str,
    network: &str,
    out: &Path,
) -> Result<()> {
    let net = network_params(network)?;
    let cid_bytes = hex::decode(&contract_id)?;
    anyhow::ensure!(cid_bytes.len() == 32, "contract_id must be 32 bytes (64 hex)");
    let mut cid = [0u8; 32];
    cid.copy_from_slice(&cid_bytes);

    // Fetch oracle pubkey.
    let pk_resp: serde_json::Value = reqwest::get(format!("{oracle_url}/pubkey"))
        .await?
        .error_for_status()?
        .json()
        .await?;
    let xonly_hex = pk_resp["xonly"].as_str().context("oracle pubkey missing")?;
    let oracle_xonly = XOnlyPublicKey::from_slice(&hex::decode(xonly_hex)?)?;

    let coop_key = XOnlyPublicKey::from_slice(&hex::decode(coop_key_hex)?)?;

    let params = ContractParams {
        contract_id: cid,
        strike,
        notional_sats_per_unit: notional,
        collateral_sats: collateral,
        maturity_height: maturity,
        oracle_xonly,
        miner_script: destination_to_script(miner_addr, net)?,
        buyer_script: destination_to_script(buyer_addr, net)?,
    };

    let cf = ContractFile {
        params,
        cooperative_key: coop_key,
        network: network.to_string(),
        oracle_url: oracle_url.to_string(),
    };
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
    let net = network_params(&cf.network)?;
    let escrow = Escrow::new(cf.params.clone(), cf.cooperative_key);
    let addr = escrow.address(net);
    println!("escrow address: {addr}");
    println!("each side must fund: {} sats", cf.params.collateral_sats);
    println!("total locked at settlement: {} sats", cf.params.total_locked_sats());
    Ok(())
}

async fn fetch_attestation(contract: &Path, oracle_url: &str, out: &Path) -> Result<()> {
    let cf = load_contract(contract)?;
    let body = serde_json::json!({
        "contract_id": hex::encode(cf.params.contract_id),
        "maturity_height": cf.params.maturity_height,
    });
    let att: Attestation = reqwest::Client::new()
        .post(format!("{oracle_url}/attest"))
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    // Verify before persisting.
    let secp = Secp256k1::new();
    att.verify(&secp, &cf.params.oracle_xonly)
        .context("oracle returned invalid signature")?;

    fs::write(out, serde_json::to_string_pretty(&att)?)?;
    println!("attestation (realized={}) written to {}", att.realized, out.display());
    Ok(())
}

fn settle(
    contract: &Path,
    attestation_path: &Path,
    escrow_txid: &str,
    escrow_vout: u32,
    lbtc_asset_hex: &str,
) -> Result<()> {
    let cf = load_contract(contract)?;
    let att: Attestation = serde_json::from_str(&fs::read_to_string(attestation_path)?)?;
    let escrow = Escrow::new(cf.params.clone(), cf.cooperative_key);

    let txid = Txid::from_slice(&hex::decode(escrow_txid)?)?;
    let outpoint = OutPoint::new(txid, escrow_vout);

    let lbtc_bytes = hex::decode(lbtc_asset_hex)?;
    anyhow::ensure!(lbtc_bytes.len() == 32, "lbtc_asset must be 32 bytes");
    let lbtc = AssetId::from_slice(&lbtc_bytes)?;

    let tx = hrd_contract::build_settlement_tx(&cf.params, &escrow, outpoint, &att, lbtc)?;
    let split = compute_split(&cf.params, att.realized);

    println!("settlement tx (unsigned, fees not attached):");
    println!("  miner_take: {} sats → {}", split.miner_sats, cf.params.miner_script.asm());
    println!("  buyer_take: {} sats → {}", split.buyer_sats, cf.params.buyer_script.asm());
    println!();
    println!("raw hex (pipe through wallet to attach fee output):");
    println!("{}", hex::encode(elements::encode::serialize(&tx)));
    Ok(())
}

fn simulate(contract: &Path, realized: i64) -> Result<()> {
    let cf = load_contract(contract)?;
    let split = compute_split(&cf.params, realized);
    println!("realized:    {}", realized);
    println!("strike:      {}", cf.params.strike);
    println!("notional:    {}", cf.params.notional_sats_per_unit);
    println!("collateral:  {} sats (each side)", cf.params.collateral_sats);
    println!("-----");
    println!("miner_sats:  {}", split.miner_sats);
    println!("buyer_sats:  {}", split.buyer_sats);
    Ok(())
}
