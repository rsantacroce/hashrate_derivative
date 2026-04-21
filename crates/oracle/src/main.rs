use anyhow::Result;
use clap::Parser;
use hrd_oracle::{difficulty::StubSource, serve, MempoolSpace, OracleKey, ServerState};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "hrd-oracle", about = "Hashrate derivative difficulty oracle")]
struct Cli {
    /// Path to the oracle's secret key file. Auto-created if missing.
    #[arg(long, default_value = "oracle.key")]
    key: PathBuf,

    /// HTTP bind address.
    #[arg(long, default_value = "127.0.0.1:8080")]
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

    let source: Arc<dyn hrd_oracle::DifficultySource> = match cli.source.as_str() {
        "mempool-mainnet" => Arc::new(MempoolSpace::mainnet()),
        "mempool-testnet" => Arc::new(MempoolSpace::testnet()),
        s if s.starts_with("stub:") => {
            let value: i64 = s[5..].parse()?;
            Arc::new(StubSource {
                difficulty: value,
                tip_height: u32::MAX,
            })
        }
        other => anyhow::bail!("unknown source: {other}"),
    };

    let state = Arc::new(ServerState { key, source });
    serve(state, &cli.bind).await
}
