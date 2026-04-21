//! HTTP oracle server for Bitcoin DLC contracts.
//!
//! Routes:
//!   GET  /pubkey                     -> { xonly }
//!   GET  /tip                        -> { height }
//!   POST /announce                   -> Announcement (creates nonce)
//!   POST /attest                     -> Attestation (reveals s for bucket)
//!
//! An announcement is created at contract-opening time: the oracle commits
//! to a specific `(contract_id, maturity_height, bucket_count)`, picks a
//! fresh nonce, signs the announcement body, and persists the nonce secret
//! so it can reuse it at attest time.

use crate::difficulty::DifficultySource;
use crate::key::OracleKey;
use crate::store::{NonceRecord, Store};
use anyhow::Result;
use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::{get, post}, Json, Router};
use hrd_contract_btc::announcement::{outcome_message, sign_announcement, Announcement, Attestation};
use hrd_contract_btc::bucket::BucketIndex;
use secp256k1::{rand::rngs::OsRng, Keypair, SecretKey};
use serde::Deserialize;
use std::sync::{Arc, Mutex};

pub struct ServerState {
    pub key: OracleKey,
    pub source: Arc<dyn DifficultySource>,
    pub store: Mutex<Store>,
}

pub async fn serve(state: Arc<ServerState>, bind: &str) -> Result<()> {
    let app = Router::new()
        .route("/pubkey", get(pubkey))
        .route("/tip", get(tip))
        .route("/announce", post(announce))
        .route("/attest", post(attest))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("hrd-oracle-btc listening on {bind}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn pubkey(State(s): State<Arc<ServerState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "xonly": hex::encode(s.key.xonly().serialize()) }))
}

async fn tip(State(s): State<Arc<ServerState>>) -> Result<Json<serde_json::Value>, AppError> {
    let h = s.source.current_height().await.map_err(AppError::from)?;
    Ok(Json(serde_json::json!({ "height": h })))
}

#[derive(Deserialize)]
struct AnnounceReq {
    #[serde(with = "hex::serde")]
    contract_id: [u8; 32],
    maturity_height: u32,
    bucket_count: BucketIndex,
}

async fn announce(
    State(s): State<Arc<ServerState>>,
    Json(req): Json<AnnounceReq>,
) -> Result<Json<Announcement>, AppError> {
    let mut store = s.store.lock().unwrap();
    if let Some(existing) = store.get(&req.contract_id) {
        // Idempotent: returning the same announcement if asked twice.
        let nonce_sk = SecretKey::from_slice(&existing.nonce_sk)?;
        let nonce_kp = Keypair::from_secret_key(&s.key.secp, &nonce_sk);
        let mut ann = Announcement {
            contract_id: req.contract_id,
            maturity_height: existing.maturity_height,
            bucket_count: existing.bucket_count,
            oracle_xonly: s.key.xonly(),
            nonce_xonly: nonce_kp.x_only_public_key().0,
            sig: secp256k1::schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
        };
        ann.sig = sign_announcement(&s.key.secp, &s.key.keypair, ann.body_hash());
        return Ok(Json(ann));
    }
    let nonce_sk = SecretKey::new(&mut OsRng);
    let nonce_kp = Keypair::from_secret_key(&s.key.secp, &nonce_sk);
    let mut ann = Announcement {
        contract_id: req.contract_id,
        maturity_height: req.maturity_height,
        bucket_count: req.bucket_count,
        oracle_xonly: s.key.xonly(),
        nonce_xonly: nonce_kp.x_only_public_key().0,
        sig: secp256k1::schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
    };
    ann.sig = sign_announcement(&s.key.secp, &s.key.keypair, ann.body_hash());
    store.insert(
        &req.contract_id,
        NonceRecord {
            nonce_sk: nonce_sk.secret_bytes(),
            maturity_height: req.maturity_height,
            bucket_count: req.bucket_count,
            attested_bucket: None,
        },
    );
    store.save()?;
    Ok(Json(ann))
}

#[derive(Deserialize)]
struct AttestReq {
    #[serde(with = "hex::serde")]
    contract_id: [u8; 32],
}

async fn attest(
    State(s): State<Arc<ServerState>>,
    Json(req): Json<AttestReq>,
) -> Result<Json<Attestation>, AppError> {
    let tip = s.source.current_height().await?;
    let rec = {
        let store = s.store.lock().unwrap();
        store
            .get(&req.contract_id)
            .ok_or_else(|| AppError::msg("unknown contract_id"))?
            .clone()
    };
    if tip < rec.maturity_height {
        return Err(AppError::msg(format!(
            "maturity not reached: tip={tip}, maturity={}",
            rec.maturity_height
        )));
    }

    // For MVP: map realized directly to bucket space. A real deployment
    // pipes BucketGrid through the announcement so the oracle computes
    // the bucket deterministically — deferred until the adaptor crypto
    // lands and we can exercise the full flow.
    let realized = s.source.difficulty_at_height(rec.maturity_height).await?;
    let bucket: BucketIndex = ((realized.max(0)) as u32) % rec.bucket_count;

    {
        let mut store = s.store.lock().unwrap();
        store.mark_attested(&req.contract_id, bucket)?;
        store.save()?;
    }

    // Build the BIP-340 signature for (contract_id || maturity || bucket)
    // using the pre-committed nonce. secp256k1 does not currently expose a
    // "sign with pre-committed nonce" primitive, so we sign over the
    // canonical message and return only the s-scalar. The announcement's
    // nonce R lets the caller reconstruct the full (R, s) sig.
    let nonce_sk = SecretKey::from_slice(&rec.nonce_sk)?;
    let msg = outcome_message(&req.contract_id, rec.maturity_height, bucket);

    // For the MVP we sign using secp256k1::sign_schnorr_with_aux_rand's
    // internal nonce derivation; this produces an R independent of our
    // announced R, which means the pre-commit cannot be honoured yet.
    // Full implementation: reproduce the BIP-340 sign routine with
    // `nonce_sk` forced as k. This is flagged as an MVP stub.
    let _ = (nonce_sk, msg);
    let s_scalar = [0u8; 32]; // TODO: real BIP-340 sign with fixed nonce

    Ok(Json(Attestation {
        contract_id: req.contract_id,
        maturity_height: rec.maturity_height,
        bucket,
        s: s_scalar,
    }))
}

struct AppError(anyhow::Error);

impl AppError {
    fn msg(m: impl Into<String>) -> Self {
        Self(anyhow::anyhow!(m.into()))
    }
}

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        (StatusCode::BAD_REQUEST, self.0.to_string()).into_response()
    }
}
