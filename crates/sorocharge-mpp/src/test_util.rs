//! Test-only doubles shared by the client and server unit tests: an
//! in-process mock Stellar RPC JSON-RPC server and a mock MPP resource
//! server.
//!
//! Both stand in for a real network at the HTTP boundary rather than behind
//! a trait, matching how the crate is actually wired: `MppClient`/`MppServer`
//! take a concrete `stellar_rpc_client::Client`, and the client takes a
//! `reqwest::Client`, so pointing each at a local server exercises the real
//! transport and JSON shapes without an API change.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use sorocharge_signer::{Address, Ed25519Signer, Signer, SorochargeError};
use stellar_xdr::{
    AccountEntry, LedgerEntryData, Limits, SequenceNumber, SorobanTransactionData,
    TransactionEnvelope, WriteXdr,
};

use crate::header::{build_www_authenticate_header, decode_base64url_json, encode_base64url_jcs};
use crate::types::{ChargeRequest, Credential};

/// A deterministic signer for tests, using the library's own in-memory
/// ed25519 implementation instead of a hand-rolled key-to-address twin.
pub(crate) type TestSigner = Ed25519Signer;

/// A signer that always fails to sign, used for testing error paths.
pub(crate) struct FailingSigner {
    address: Address,
    error: SorochargeError,
}

impl FailingSigner {
    pub(crate) fn new(address: Address, error: SorochargeError) -> Self {
        Self { address, error }
    }
}

impl Signer for FailingSigner {
    fn sign_preimage(&self, _preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
        Err(self.error.clone())
    }

    fn address(&self) -> Address {
        self.address.clone()
    }
}

/// Serves `router` on an ephemeral localhost port; returns its base URL with
/// a trailing slash.
async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind an ephemeral localhost port");
    let addr = listener.local_addr().expect("read the bound address");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("mock server");
    });
    format!("http://{addr}/")
}

/// A mock Stellar RPC endpoint, answering the handful of JSON-RPC methods
/// this crate's flows call.
pub(crate) struct MockRpc {
    pub(crate) url: String,
    pub(crate) state: Arc<MockRpcState>,
}

/// What `getTransaction` should answer, for tests that need a result other
/// than the default "method not implemented" error.
#[allow(dead_code)]
#[derive(Clone)]
pub(crate) enum MockGetTransaction {
    /// A JSON-RPC error, as a transport/RPC failure produces.
    RpcError,
    /// A successful response whose on-chain transaction failed.
    Failed,
    /// A successful response whose transaction is still pending.
    Pending,
    /// A successful response for a transaction the RPC has not seen.
    NotFound,
    /// A successful response reporting a confirmed transaction without its envelope.
    Confirmed,
    /// A successful response containing a confirmed transaction envelope.
    Success(Box<TransactionEnvelope>),
}

pub(crate) struct MockRpcState {
    latest_ledger: u32,
    account_seq_num: AtomicI64,
    latest_ledger_close_time: u32,
    min_resource_fee: u64,
    methods: Mutex<Vec<String>>,
    simulation_events: Mutex<Option<Vec<String>>>,
    get_transaction: Mutex<Option<MockGetTransaction>>,
    method_delay: Mutex<Option<(String, Duration)>>,
    send_transaction_status: Mutex<Option<String>>,
    submitted_transactions: Mutex<Vec<String>>,
    /// The average close time `getLedgers` reports, in milliseconds. `None`
    /// leaves `getLedgers` unimplemented, so callers fall back to 5 s.
    ledger_close_millis: Mutex<Option<u64>>,
}

impl MockRpc {
    /// `account_seq_num` is the sequence number `get_account` reports; the
    /// client builds its next transaction with `seq_num + 1`.
    pub(crate) async fn spawn(latest_ledger: u32, account_seq_num: i64) -> Self {
        let state = Arc::new(MockRpcState {
            latest_ledger,
            account_seq_num: AtomicI64::new(account_seq_num),
            latest_ledger_close_time: latest_ledger.saturating_sub(10),
            min_resource_fee: 100,
            methods: Mutex::new(Vec::new()),
            simulation_events: Mutex::new(None),
            get_transaction: Mutex::new(None),
            method_delay: Mutex::new(None),
            send_transaction_status: Mutex::new(None),
            submitted_transactions: Mutex::new(Vec::new()),
            ledger_close_millis: Mutex::new(None),
        });
        let router = Router::new()
            .route("/", post(handle_rpc))
            .with_state(state.clone());
        let url = serve(router).await;
        Self { url, state }
    }

    /// Sets custom simulation events returned by each `simulateTransaction` call.
    /// The events should be base64-encoded XDR DiagnosticEvent structures.
    #[allow(dead_code)]
    pub(crate) fn set_simulation_events(&self, events: Vec<String>) {
        *self
            .state
            .simulation_events
            .lock()
            .expect("simulation events lock") = Some(events);
    }

    /// Controls how the next `getTransaction` call is answered.
    #[allow(dead_code)]
    pub(crate) fn set_get_transaction(&self, outcome: MockGetTransaction) {
        *self
            .state
            .get_transaction
            .lock()
            .expect("get transaction lock") = Some(outcome);
    }

    pub(crate) fn set_account_seq_num(&self, sequence: i64) {
        self.state.account_seq_num.store(sequence, Ordering::SeqCst);
    }

    pub(crate) fn set_send_transaction_status(&self, status: &str) {
        *self
            .state
            .send_transaction_status
            .lock()
            .expect("send transaction status lock") = Some(status.to_string());
    }

    pub(crate) fn submitted_transactions(&self) -> Vec<String> {
        self.state
            .submitted_transactions
            .lock()
            .expect("submitted transactions lock")
            .clone()
    }

    /// Makes `getLedgers` answer as a network whose ledgers close every
    /// `millis` milliseconds on average.
    pub(crate) fn set_ledger_close_millis(&self, millis: u64) {
        *self
            .state
            .ledger_close_millis
            .lock()
            .expect("ledger close lock") = Some(millis);
    }

    /// Delays the named RPC method, allowing callers' deadlines to be tested.
    pub(crate) fn set_method_delay(&self, method: &str, delay: Duration) {
        *self.state.method_delay.lock().expect("method delay lock") =
            Some((method.to_string(), delay));
    }

    /// The JSON-RPC methods the client called, in order.
    pub(crate) fn methods(&self) -> Vec<String> {
        self.state.methods.lock().expect("methods lock").clone()
    }
}

async fn handle_rpc(
    State(state): State<Arc<MockRpcState>>,
    Json(request): Json<Value>,
) -> Json<Value> {
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    state
        .methods
        .lock()
        .expect("methods lock")
        .push(method.clone());
    let delay = state
        .method_delay
        .lock()
        .expect("method delay lock")
        .as_ref()
        .filter(|(delayed_method, _)| delayed_method == &method)
        .map(|(_, duration)| *duration);
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }

    let result = match method.as_str() {
        "getLatestLedger" => json!({
            "id": "mock-ledger",
            "protocolVersion": 28,
            "sequence": state.latest_ledger,
        }),
        "getLedgerEntries" => {
            let account = AccountEntry {
                seq_num: SequenceNumber(state.account_seq_num.load(Ordering::SeqCst)),
                ..Default::default()
            };
            let xdr = LedgerEntryData::Account(account)
                .to_xdr_base64(Limits::none())
                .expect("encode a ledger entry");
            json!({
                "entries": [{
                    "key": "",
                    "xdr": xdr,
                    "lastModifiedLedgerSeq": state.latest_ledger,
                }],
                "latestLedger": i64::from(state.latest_ledger),
            })
        }
        "getTransaction" => {
            let outcome = state
                .get_transaction
                .lock()
                .expect("get transaction lock")
                .clone();
            match outcome {
                Some(MockGetTransaction::RpcError) => {
                    return Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "mock RPC failure" },
                    }))
                }
                Some(MockGetTransaction::Failed) => json!({
                    "status": "FAILED",
                    "latestLedger": state.latest_ledger,
                    "latestLedgerCloseTime": state.latest_ledger_close_time,
                }),
                Some(MockGetTransaction::NotFound) => json!({
                    "status": "NOT_FOUND",
                    "latestLedger": state.latest_ledger,
                    "latestLedgerCloseTime": state.latest_ledger_close_time,
                }),
                Some(MockGetTransaction::Pending) => json!({
                    "status": "PENDING",
                    "latestLedger": state.latest_ledger,
                    "latestLedgerCloseTime": state.latest_ledger_close_time,
                }),
                Some(MockGetTransaction::Confirmed) => json!({
                    "status": "SUCCESS",
                    "latestLedger": state.latest_ledger,
                    "latestLedgerCloseTime": state.latest_ledger_close_time,
                    "txHash": "aa".repeat(32),
                }),
                Some(MockGetTransaction::Success(envelope)) => json!({
                    "status": "SUCCESS",
                    "envelopeXdr": envelope.to_xdr_base64(Limits::none())
                        .expect("encode a transaction envelope"),
                    "latestLedger": state.latest_ledger,
                    "latestLedgerCloseTime": state.latest_ledger_close_time,
                }),
                None => json!({
                    "error": {
                        "code": -32601,
                        "message": "mock RPC has no getTransaction behavior configured",
                    }
                }),
            }
        }
        "sendTransaction" => {
            if let Some(transaction) = request
                .get("params")
                .and_then(|params| params.get("transaction"))
                .and_then(Value::as_str)
            {
                state
                    .submitted_transactions
                    .lock()
                    .expect("submitted transactions lock")
                    .push(transaction.to_string());
            }
            let status = state
                .send_transaction_status
                .lock()
                .expect("send transaction status lock")
                .clone()
                .unwrap_or_else(|| "ERROR".to_string());
            json!({
                "hash": "aa".repeat(32),
                "status": status,
                "latestLedger": state.latest_ledger,
                "latestLedgerCloseTime": 0,
            })
        }
        "simulateTransaction" => {
            let transaction_data = SorobanTransactionData::default()
                .to_xdr_base64(Limits::none())
                .expect("encode transaction data");
            let events = state
                .simulation_events
                .lock()
                .expect("simulation events lock")
                .clone()
                .unwrap_or_default();
            json!({
                "minResourceFee": state.min_resource_fee.to_string(),
                "transactionData": transaction_data,
                "latestLedger": state.latest_ledger,
                "events": events,
            })
        }
        "getLedgers"
            if state
                .ledger_close_millis
                .lock()
                .expect("ledger close lock")
                .is_some() =>
        {
            let millis = state
                .ledger_close_millis
                .lock()
                .expect("ledger close lock")
                .unwrap_or_default();
            let start = request
                .get("params")
                .and_then(|params| params.get("startLedger"))
                .and_then(Value::as_u64)
                .and_then(|start| u32::try_from(start).ok())
                .expect("getLedgers startLedger");
            let latest_close: i64 = 1_700_000_000;
            let span = u64::from(state.latest_ledger.saturating_sub(start));
            let first_close =
                latest_close - i64::try_from(span * millis / 1_000).expect("close time fits");
            json!({
                "latestLedger": state.latest_ledger,
                "latestLedgerCloseTime": latest_close.to_string(),
                "oldestLedger": 1,
                "oldestLedgerCloseTime": 0,
                "cursor": start.to_string(),
                "ledgers": [{
                    "hash": "00".repeat(32),
                    "sequence": start,
                    "ledgerCloseTime": first_close.to_string(),
                    "headerXdr": "",
                    "metadataXdr": "",
                }],
            })
        }
        other => json!({
            "error": { "code": -32601, "message": format!("mock RPC has no method {other}") }
        }),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// A mock MPP resource server: issues a `WWW-Authenticate: Payment`
/// challenge on a request with no credential, and returns `200` while
/// capturing the credential on a request that carries one.
pub(crate) struct MockResource {
    pub(crate) url: String,
    pub(crate) state: Arc<MockResourceState>,
}

pub(crate) struct MockResourceState {
    charge: ChargeRequest,
    id: String,
    realm: String,
    expires: Option<String>,
    paid_status: StatusCode,
    paid_headers: HeaderMap,
    paid_body: String,
    captured: Mutex<Option<Credential>>,
    requests: Mutex<u32>,
}

impl MockResource {
    pub(crate) async fn spawn(charge: ChargeRequest, expires: Option<String>) -> Self {
        Self::spawn_with_paid_response(
            charge,
            expires,
            StatusCode::OK,
            HeaderMap::new(),
            "paid resource body\n".to_string(),
        )
        .await
    }

    pub(crate) async fn spawn_with_paid_response(
        charge: ChargeRequest,
        expires: Option<String>,
        paid_status: StatusCode,
        paid_headers: HeaderMap,
        paid_body: String,
    ) -> Self {
        Self::spawn_full(
            charge,
            expires,
            paid_status,
            paid_headers,
            paid_body,
            // The mock serves on 127.0.0.1, so this realm names its host.
            "127.0.0.1",
        )
        .await
    }

    /// A mock whose challenge carries `realm` instead of its own host.
    pub(crate) async fn spawn_with_realm(
        charge: ChargeRequest,
        expires: Option<String>,
        realm: &str,
    ) -> Self {
        Self::spawn_full(
            charge,
            expires,
            StatusCode::OK,
            HeaderMap::new(),
            "paid resource body\n".to_string(),
            realm,
        )
        .await
    }

    async fn spawn_full(
        charge: ChargeRequest,
        expires: Option<String>,
        paid_status: StatusCode,
        paid_headers: HeaderMap,
        paid_body: String,
        realm: &str,
    ) -> Self {
        let state = Arc::new(MockResourceState {
            charge,
            id: "test-challenge".to_string(),
            realm: realm.to_string(),
            expires,
            paid_status,
            paid_headers,
            paid_body,
            captured: Mutex::new(None),
            requests: Mutex::new(0),
        });
        let router = Router::new()
            .route("/resource", get(handle_resource))
            .with_state(state.clone());
        let url = format!("{}resource", serve(router).await);
        Self { url, state }
    }

    /// The credential the client sent on its retry.
    pub(crate) fn captured_credential(&self) -> Credential {
        self.state
            .captured
            .lock()
            .expect("credential lock")
            .clone()
            .expect("the client should have sent a credential")
    }

    /// How many requests the resource received (1 = only the challenge).
    pub(crate) fn request_count(&self) -> u32 {
        *self.state.requests.lock().expect("requests lock")
    }
}

async fn handle_resource(
    State(state): State<Arc<MockResourceState>>,
    headers: HeaderMap,
) -> Response {
    *state.requests.lock().expect("requests lock") += 1;

    let credential_header = headers
        .get(header::AUTHORIZATION)
        .or_else(|| headers.get("payment-authorization"));
    let Some(raw) = credential_header else {
        let request_b64 = encode_base64url_jcs(&state.charge).expect("encode the charge request");
        let challenge = build_www_authenticate_header(
            &state.id,
            &state.realm,
            &request_b64,
            state.expires.as_deref(),
        )
        .expect("challenge header should build");
        let mut out = HeaderMap::new();
        out.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_str(&challenge).expect("challenge is a valid header value"),
        );
        return (StatusCode::PAYMENT_REQUIRED, out).into_response();
    };

    let raw = raw.to_str().expect("credential header is ASCII");
    let encoded = raw.strip_prefix("Payment ").expect("Payment auth scheme");
    let credential: Credential =
        decode_base64url_json(encoded).expect("credential base64url-decodes to JSON");
    *state.captured.lock().expect("credential lock") = Some(credential);
    (
        state.paid_status,
        state.paid_headers.clone(),
        state.paid_body.clone(),
    )
        .into_response()
}
