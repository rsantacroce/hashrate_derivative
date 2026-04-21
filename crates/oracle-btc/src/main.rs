use anyhow::Result;
use clap::Parser;
use hrd_oracle_btc::{difficulty::StubSource, serve, OracleKey, ServerState, Store};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(name = "hrd-oracle-btc", about = "Bitcoin DLC hashrate oracle")]
struct Cli {
    #[arg(long, default_value = "oracle-btc.key")]
    key: PathBuf,
    #[arg(long, default_value = "oracle-btc.store.json")]
    store: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8081")]
    bind: String,
    /// Difficulty source: "mempool-mainnet", "mempool-testnet", or "stub:<value>".
    #[arg(long, default_value = "mempool-mainnet")]
    source: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let key = OracleKey::load_or_create(&cli.key)?;
    tracing::info!("oracle xonly pubkey: {}", hex::encode(key.xonly().serialize()));

    let source: Arc<dyn hrd_oracle_btc::difficulty::DifficultySource> = match cli.source.as_str() {
        "mempool-mainnet" => Arc::new(hrd_oracle_btc::difficulty::MempoolSpace::mainnet()),
        "mempool-testnet" => Arc::new(hrd_oracle_btc::difficulty::MempoolSpace::testnet()),
        s if s.starts_with("stub:") => {
            let value: i64 = s[5..].parse()?;
            Arc::new(StubSource {
                difficulty: value,
                tip_height: u32::MAX,
            })
        }
        other => anyhow::bail!("unknown source: {other}"),
    };

    let store = Store::load(&cli.store)?;
    let state = Arc::new(ServerState {
        key,
        source,
        store: Mutex::new(store),
    });
    serve(state, &cli.bind).await
}
