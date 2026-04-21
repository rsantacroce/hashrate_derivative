//! HTTP server exposing the oracle's attestation API.
//!
//! Endpoints:
//!   GET  /pubkey               → { "xonly": "<hex>" }
//!   POST /attest               body: { "contract_id": "<hex>", "maturity_height": u32 }
//!                              → hrd_contract::Attestation as JSON
//!   GET  /tip                  → current Bitcoin tip height
//!
//! The oracle refuses to attest to a contract whose maturity is in the
//! future: the realized difficulty is not yet knowable.

use anyhow::Result;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use hrd_contract::attestation::{Attestation, AttestationMessage};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::{DifficultySource, OracleKey};

pub struct ServerState {
    pub key: OracleKey,
    pub source: Arc<dyn DifficultySource>,
}

#[derive(Debug, Deserialize)]
pub struct AttestRequest {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub maturity_height: u32,
}

#[derive(Debug, Serialize)]
struct PubkeyResponse {
    xonly: String,
}

#[derive(Debug, Serialize)]
struct TipResponse {
    height: u32,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

async fn pubkey_handler(State(s): State<Arc<ServerState>>) -> Json<PubkeyResponse> {
    Json(PubkeyResponse {
        xonly: hex::encode(s.key.xonly().serialize()),
    })
}

async fn tip_handler(State(s): State<Arc<ServerState>>) -> impl IntoResponse {
    match s.source.current_height().await {
        Ok(h) => Json(TipResponse { height: h }).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: e.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn attest_handler(
    State(s): State<Arc<ServerState>>,
    Json(req): Json<AttestRequest>,
) -> impl IntoResponse {
    let tip = match s.source.current_height().await {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: format!("tip query failed: {e}"),
                }),
            )
                .into_response();
        }
    };
    if req.maturity_height > tip {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("maturity {} not yet reached (tip {})", req.maturity_height, tip),
            }),
        )
            .into_response();
    }

    let realized = match s.source.difficulty_at_height(req.maturity_height).await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: format!("difficulty lookup failed: {e}"),
                }),
            )
                .into_response();
        }
    };

    let msg = AttestationMessage {
        contract_id: req.contract_id,
        maturity_height: req.maturity_height,
        realized,
    };
    let sig = msg.sign(&s.key.secp, &s.key.keypair);
    let att = Attestation {
        contract_id: msg.contract_id,
        maturity_height: msg.maturity_height,
        realized: msg.realized,
        signature: sig,
    };
    Json(att).into_response()
}

pub fn router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/pubkey", get(pubkey_handler))
        .route("/tip", get(tip_handler))
        .route("/attest", post(attest_handler))
        .with_state(state)
}

pub async fn serve(state: Arc<ServerState>, bind: &str) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("oracle listening on {bind}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StubSource;
    use hrd_contract::attestation::Attestation;
    use secp256k1::Secp256k1;
    use std::sync::Arc;

    fn make_state() -> Arc<ServerState> {
        let secp = Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[0x99; 32]).unwrap();
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &sk);
        let key = OracleKey { secp, keypair };
        let source = Arc::new(StubSource {
            difficulty: 120_000_000,
            tip_height: 2_800_000,
        });
        Arc::new(ServerState { key, source })
    }

    #[tokio::test]
    async fn attestation_is_self_consistent() {
        let state = make_state();
        let msg = AttestationMessage {
            contract_id: [0xAB; 32],
            maturity_height: 2_799_000,
            realized: 120_000_000,
        };
        let sig = msg.sign(&state.key.secp, &state.key.keypair);
        let att = Attestation {
            contract_id: msg.contract_id,
            maturity_height: msg.maturity_height,
            realized: msg.realized,
            signature: sig,
        };
        att.verify(&state.key.secp, &state.key.xonly()).unwrap();
    }
}
