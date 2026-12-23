//! A local MPP `"stellar"`/`"charge"` resource server for end-to-end testing
//! against Stellar testnet. It issues a `WWW-Authenticate: Payment`
//! challenge at `/resource`, and on a retried request carrying an
//! `Authorization: Payment` credential it verifies and settles the payment
//! via `MppServer::settle_credential`, returning `200` with `Payment-Receipt`.
//!
//! This example owns the challenge store that `MppServer` deliberately
//! leaves to its caller: it maps each issued challenge id to the
//! `ChargeRequest` it was issued for, and consumes the entry on first use.
//!
//! Requires:
//!   SOROCHARGE_TESTNET_FACILITATOR_SECRET_KEY - funded `S...` seed; sponsors fees and is the payee
//!   SOROCHARGE_TESTNET_ASSET_CONTRACT         - SEP-41 SAC contract (`C...`)
//!   SOROCHARGE_TESTNET_AMOUNT                 - (optional) base units, default "1000000"
//!   SOROCHARGE_RESOURCE_BIND                  - (optional) default "127.0.0.1:8403"
//!   SOROCHARGE_TESTNET_RPC_URL                - (optional) default https://soroban-testnet.stellar.org
//!   SOROCHARGE_MPP_FEE_PAYER                  - (optional) "false" for unsponsored, client-paid fees; default sponsored
//!
//! Run with:
//!   cargo run --example resource_server_mpp -p sorocharge-mpp

// An example exits on any failure, so unwrap/expect/panic are the clearest
// way to say so here. The workspace denies these lints in library code only
// (see [workspace.lints.clippy] in Cargo.toml, #397), and allows them in
// examples explicitly, here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing
)]

use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use base64::Engine;
use sorocharge_mpp::{
    encode_receipt_header, ChargeRequest, Credential, MethodDetails, MppServer, MppServerConfig,
    Payload, SettlementOutcome,
};
use sorocharge_signer::{Ed25519Signer, Signer};

const NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";

struct AppState {
    /// The address clients reach this server at. A client only accepts a
    /// challenge whose realm names the host it requested, so the realm is
    /// the bind address rather than a fixed name.
    realm: String,
    rpc: stellar_rpc_client::Client,
    signer: Ed25519Signer,
    charge: ChargeRequest,
    /// Challenge id -> the request it was issued for. Entries are removed
    /// on first use, so a credential can only ever settle once.
    ///
    /// DEMO ONLY: this in-memory map is lost on every restart. A production
    /// store must be durable and shared across all server instances.
    issued: Mutex<HashMap<String, (ChargeRequest, u64)>>,
    /// Push-mode transaction hashes already settled. The spec requires a
    /// server to reject a hash it has consumed, even on a fresh challenge.
    ///
    /// DEMO ONLY: an in-memory `HashSet` loses all replay-protection state on
    /// restart and is not shared between instances, so a hash settled before
    /// a restart (or on another instance) would be accepted again. A
    /// production store needs durability plus an atomic check-and-mark
    /// operation (e.g. an insert-if-absent on a unique key), so two concurrent
    /// requests for the same hash cannot both observe it as unconsumed.
    consumed_hashes: Mutex<HashSet<String>>,
    counter: AtomicU64,
}

fn fresh_challenge_id(state: &AppState) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after the epoch")
        .as_nanos() as u64;
    let n = state.counter.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}{:08x}", nanos, n)
}

fn issue_challenge(state: &AppState) -> Response {
    let id = fresh_challenge_id(state);
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after the epoch")
        .as_secs()
        .saturating_add(300);
    let server = MppServer::new(
        &state.rpc,
        &state.signer,
        NETWORK_PASSPHRASE.to_string(),
        MppServerConfig::default(),
    );
    let header = match server.build_challenge_header(&id, &state.realm, &state.charge, expires) {
        Ok(h) => h,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    state
        .issued
        .lock()
        .expect("challenge store poisoned")
        .insert(id, (state.charge.clone(), expires));

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&header).expect("challenge is a valid header value"),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    (StatusCode::PAYMENT_REQUIRED, headers, "payment required\n").into_response()
}

fn payment_error_response(
    state: &AppState,
    server: &MppServer<'_>,
    error: &sorocharge_mpp::MppError,
    request: &ChargeRequest,
) -> Response {
    let challenge_id = fresh_challenge_id(state);
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
        .saturating_add(300);
    let response = match server.error_response(error, &challenge_id, &state.realm, request, expires)
    {
        Ok(response) => response,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to construct payment error response: {error}"),
            )
                .into_response()
        }
    };

    let status = match StatusCode::from_u16(response.status) {
        Ok(status) => status,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("invalid payment error status: {error}"),
            )
                .into_response()
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    if let Some(challenge) = response.www_authenticate {
        match state.issued.lock() {
            Ok(mut issued) => {
                issued.insert(challenge_id, (request.clone(), expires));
            }
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "challenge store is unavailable",
                )
                    .into_response()
            }
        }
        let value = match HeaderValue::from_str(&challenge) {
            Ok(value) => value,
            Err(error) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("invalid payment challenge header: {error}"),
                )
                    .into_response()
            }
        };
        headers.insert(axum::http::header::WWW_AUTHENTICATE, value);
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    (status, headers, axum::Json(response.problem)).into_response()
}

/// Returns the credential sent in either the default `Authorization` header
/// or the alternate `Payment-Authorization` header.
fn credential_from_headers(headers: &HeaderMap) -> Option<Result<Credential, String>> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .or_else(|| headers.get("payment-authorization"))?
        .to_str()
        .ok()?;
    let encoded = raw.strip_prefix("Payment ")?;
    Some(
        BASE64URL
            .decode(encoded.trim())
            .map_err(|e| format!("base64url: {e}"))
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("json: {e}"))),
    )
}

async fn resource(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let credential = match credential_from_headers(&headers) {
        None => return issue_challenge(&state),
        Some(Err(reason)) => {
            eprintln!("rejected malformed credential: {reason}");
            return issue_challenge(&state);
        }
        Some(Ok(c)) => c,
    };

    let entry = state
        .issued
        .lock()
        .expect("challenge store poisoned")
        .remove(&credential.challenge.id);
    let Some((expected, _expires)) = entry else {
        eprintln!("rejected credential for unknown or already-used challenge id");
        return issue_challenge(&state);
    };

    let server = MppServer::new(
        &state.rpc,
        &state.signer,
        NETWORK_PASSPHRASE.to_string(),
        MppServerConfig::default(),
    );
    let pushed_hash = match &credential.payload {
        Payload::Hash { hash } => Some(hash.clone()),
        Payload::Transaction { .. } => None,
        _ => None,
    };
    let already_consumed = pushed_hash.as_ref().is_some_and(|h| {
        state
            .consumed_hashes
            .lock()
            .expect("hash store poisoned")
            .contains(h)
    });
    match server
        .settle_credential(
            &credential,
            &expected,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock is after the epoch")
                .as_secs(),
            already_consumed,
        )
        .await
    {
        Ok(SettlementOutcome::Settled(receipt)) => {
            if let Some(hash) = pushed_hash {
                state
                    .consumed_hashes
                    .lock()
                    .expect("hash store poisoned")
                    .insert(hash);
            }
            let encoded = match encode_receipt_header(&receipt) {
                Ok(encoded) => encoded,
                Err(error) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("failed to encode payment receipt: {error}"),
                    )
                        .into_response()
                }
            };
            let mut out = HeaderMap::new();
            out.insert(
                "payment-receipt",
                HeaderValue::from_str(&encoded).expect("receipt is a valid header value"),
            );
            (StatusCode::OK, out, "paid resource contents\n").into_response()
        }
        Ok(SettlementOutcome::Pending(pending)) => (
            StatusCode::ACCEPTED,
            axum::Json(serde_json::json!({
                "status": "pending",
                "transactionHash": pending.transaction_hash,
            })),
        )
            .into_response(),
        Err(e) => {
            eprintln!("settlement rejected: {e}");
            payment_error_response(&state, &server, &e, &expected)
        }
    }
}

#[tokio::main]
async fn main() {
    let facilitator_seed = env::var("SOROCHARGE_TESTNET_FACILITATOR_SECRET_KEY").expect(
        "set SOROCHARGE_TESTNET_FACILITATOR_SECRET_KEY to a funded testnet server's secret seed",
    );
    let asset = env::var("SOROCHARGE_TESTNET_ASSET_CONTRACT")
        .expect("set SOROCHARGE_TESTNET_ASSET_CONTRACT to a SEP-41 SAC contract address");
    let amount = env::var("SOROCHARGE_TESTNET_AMOUNT").unwrap_or_else(|_| "1000000".to_string());
    let bind =
        env::var("SOROCHARGE_RESOURCE_BIND").unwrap_or_else(|_| "127.0.0.1:8403".to_string());
    let rpc_url = env::var("SOROCHARGE_TESTNET_RPC_URL")
        .unwrap_or_else(|_| "https://soroban-testnet.stellar.org".to_string());
    let fee_payer = env::var("SOROCHARGE_MPP_FEE_PAYER")
        .map(|v| v != "false")
        .unwrap_or(true);

    let signer = Ed25519Signer::from_secret_seed(&facilitator_seed)
        .expect("secret key must be a valid S... secret seed");
    let charge = ChargeRequest {
        amount,
        currency: asset,
        recipient: signer.address().to_string(),
        description: Some("local test resource".to_string()),
        external_id: None,
        method_details: MethodDetails {
            network: "stellar:testnet".to_string(),
            fee_payer,
        },
    };

    let state = Arc::new(AppState {
        realm: bind.clone(),
        rpc: stellar_rpc_client::Client::new(&rpc_url).expect("invalid RPC URL"),
        signer,
        charge,
        issued: Mutex::new(HashMap::new()),
        consumed_hashes: Mutex::new(HashSet::new()),
        counter: AtomicU64::new(0),
    });

    let app = Router::new()
        .route("/resource", get(resource))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .expect("failed to bind resource server address");
    println!("MPP resource server listening on http://{bind}/resource");
    axum::serve(listener, app).await.expect("server error");
}
