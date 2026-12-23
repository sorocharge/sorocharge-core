//! The payer side of MPP's `"stellar"` `"charge"` method: `GET` a resource,
//! receive a `Payment` challenge, build and sign a charge (pull mode,
//! sponsored or unsponsored), and retry with the credential attached.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use sorocharge_signer::{
    build_charge_entry, network_id_hash, sign_entry, ChargeParams, CredentialKind,
    LedgerCloseEstimator, Signer,
};
use stellar_xdr::{
    AccountId, Limits, PublicKey, ReadXdr, ScAddress, SorobanTransactionData, WriteXdr,
};

use crate::error::MppError;
use crate::header::{decode_base64url_json, encode_base64url_jcs};
use crate::network::caip2_for_passphrase;
use crate::rpc::call_with_timeout;
use crate::time::{now_unix_seconds, parse_rfc3339};
use crate::tx::{build_sponsored_envelope, build_unsponsored_transaction, sign_transaction};
use crate::types::{Challenge, ChargeRequest, Credential, Payload, Receipt};

const DEFAULT_CHALLENGE_EXPIRY_SECONDS: i64 = 300;
const SETTLEMENT_FEE_BUFFER_STROOPS: i64 = 100;
const DEFAULT_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Configuration for the MPP payer client, controlling fee safety and
/// authorization lifetime bounds.
#[derive(Debug, Clone)]
pub struct MppClientConfig {
    /// Maximum fee in stroops that the client will allow a simulated
    /// transaction to charge.  A value of `u32::MAX` (the Rust default)
    /// effectively disables the ceiling; operators should set this to a
    /// conservative value matching their deployment's fee tolerance.
    pub max_transaction_fee_stroops: i64,
    /// Stroops added on top of the simulated minimum resource fee to
    /// cover priority and variable on‑chain cost.
    pub inclusion_buffer_stroops: i64,
    /// Maximum amount (in base units) that the payer will authorize.
    /// Transactions exceeding this amount are rejected.
    pub max_amount: i128,
    /// Which credential payload mode the payer should use for fee-payer=false
    /// challenges. Pull remains the default for backward compatibility.
    pub payment_mode: MppPaymentMode,
}

/// The MPP credential payload mode selected by a payer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MppPaymentMode {
    /// The payer signs and returns a transaction for the server to submit.
    Pull,
    /// The payer submits the transaction and returns its transaction hash.
    Push,
}

impl Default for MppClientConfig {
    fn default() -> Self {
        // Conservative default matching the MPP server's own posture.
        Self {
            max_transaction_fee_stroops: 50_000,
            inclusion_buffer_stroops: 100,
            max_amount: i128::MAX,
            payment_mode: MppPaymentMode::Pull,
        }
    }
}

fn parse_expires(expires: Option<&str>) -> Result<u64, MppError> {
    let default = now_unix_seconds()
        .saturating_add(u64::try_from(DEFAULT_CHALLENGE_EXPIRY_SECONDS).unwrap_or(300));
    match expires {
        None => Ok(default),
        Some(s) => parse_rfc3339(s).ok_or_else(|| MppError::InvalidChallenge {
            reason: format!("malformed expires field: expected RFC 3339 timestamp, got: {s}"),
        }),
    }
}

/// Retries an HTTP GET request with bounded backoff for transient failures.
///
/// Thin wrapper around [`sorocharge_signer::retry_get`] that translates the
/// failure reason into [`MppError::HttpRequestFailed`]. The retry/backoff
/// logic itself lives in `sorocharge-signer` so it cannot drift between the
/// x402 and MPP clients.
async fn retry_get<T: reqwest::IntoUrl + Clone>(
    http: &reqwest::Client,
    url: T,
) -> Result<reqwest::Response, MppError> {
    sorocharge_signer::retry_get(http, url, |reason| MppError::HttpRequestFailed { reason }).await
}

fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", BASE64.encode(Sha256::digest(body)))
}

async fn send_request_once(
    http: &reqwest::Client,
    url: &str,
    method: reqwest::Method,
    headers: reqwest::header::HeaderMap,
    body: Option<Vec<u8>>,
) -> Result<reqwest::Response, MppError> {
    let mut request = http.request(method, url).headers(headers);
    if let Some(body) = body {
        request = request.body(body);
    }
    request
        .send()
        .await
        .map_err(|error| MppError::HttpRequestFailed {
            reason: error.to_string(),
        })
}

/// A successful HTTP response from [`MppClient::get_with_payment`], with its
/// optional decoded MPP settlement receipt.
#[derive(Debug)]
pub struct MppResponse {
    /// The original HTTP response, including its body and headers.
    pub response: reqwest::Response,
    /// The decoded `Payment-Receipt`, if the server provided one.
    pub receipt: Option<Receipt>,
}

impl MppResponse {
    /// Returns the original HTTP response status.
    pub fn status(&self) -> reqwest::StatusCode {
        self.response.status()
    }

    /// Consumes the wrapper and reads the original response body as text.
    pub async fn text(self) -> Result<String, reqwest::Error> {
        self.response.text().await
    }
}

async fn parse_success_response(response: reqwest::Response) -> Result<MppResponse, MppError> {
    let Some(header) = response.headers().get("payment-receipt").cloned() else {
        return Ok(MppResponse {
            response,
            receipt: None,
        });
    };

    let receipt = header
        .to_str()
        .map_err(|error| error.to_string())
        .and_then(decode_base64url_json::<Receipt>);
    match receipt {
        Ok(receipt) => Ok(MppResponse {
            response,
            receipt: Some(receipt),
        }),
        Err(reason) => {
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let (body, body_read_error) = match response.bytes().await {
                Ok(body) => (Some(body.to_vec()), None),
                Err(error) => (None, Some(error.to_string())),
            };
            Err(MppError::InvalidReceipt {
                reason,
                response: Box::new(crate::error::MppResponseSnapshot {
                    status,
                    headers,
                    body,
                    body_read_error,
                }),
            })
        }
    }
}

/// Whether a challenge's `realm` names the host of `url`: as a bare host
/// (`api.example.com`, optionally with `:port` or a path) or as a URL whose
/// host it is. Hosts compare without regard to case; ports are ignored.
fn realm_names_host(realm: &str, url: &str) -> bool {
    let Some(request_host) = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    else {
        return false;
    };
    let realm_host = match reqwest::Url::parse(realm) {
        Ok(parsed) if parsed.has_host() => parsed.host_str().map(str::to_ascii_lowercase),
        _ => reqwest::Url::parse(&format!("http://{realm}"))
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase)),
    };
    realm_host.is_some_and(|host| host == request_host)
}

/// The MPP payer client. Owns a Stellar RPC client because, unlike x402,
/// the unsponsored flow needs the payer's own account sequence number and a
/// fee/resource-data simulation before it can build a fully-signed
/// transaction — pushing that onto the caller would just move the same RPC
/// calls one layer up.
pub struct MppClient<'a> {
    http: reqwest::Client,
    rpc: &'a stellar_rpc_client::Client,
    config: MppClientConfig,
    rpc_timeout: std::time::Duration,
    /// Realms accepted whatever host the request went to (issue #480).
    /// Empty by default: a challenge's realm must name the requested host.
    allowed_realms: std::collections::HashSet<String>,
    /// Measures how long the network's ledgers actually take to close, so
    /// an expiry in seconds becomes the right number of ledgers.
    ledger_close: LedgerCloseEstimator,
}

impl<'a> MppClient<'a> {
    /// Build a client around an existing Stellar RPC client. HTTP requests
    /// are bounded by `request_timeout`; each RPC call defaults to a
    /// 30-second deadline, adjustable with [`MppClient::with_rpc_timeout`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::time::Duration;
    /// use sorocharge_mpp::MppClient;
    ///
    /// let rpc = stellar_rpc_client::Client::new(
    ///     "https://soroban-testnet.stellar.org",
    /// )
    /// .unwrap();
    /// let client = MppClient::new(&rpc, Duration::from_secs(30)).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`MppError::HttpClientBuildFailed`] if the underlying HTTP
    /// client fails to construct.
    pub fn new(
        rpc: &'a stellar_rpc_client::Client,
        request_timeout: std::time::Duration,
    ) -> Result<Self, MppError> {
        Self::new_with_config(rpc, request_timeout, MppClientConfig::default())
    }

    /// Build a client with a custom configuration.
    ///
    /// # Errors
    ///
    /// Returns [`MppError::HttpRequestFailed`] if the underlying HTTP
    /// client fails to construct.
    pub fn new_with_config(
        rpc: &'a stellar_rpc_client::Client,
        request_timeout: std::time::Duration,
        config: MppClientConfig,
    ) -> Result<Self, MppError> {
        let http = reqwest::Client::builder()
            .timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| MppError::HttpClientBuildFailed {
                reason: e.to_string(),
            })?;
        Ok(Self {
            http,
            rpc,
            config,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            allowed_realms: std::collections::HashSet::new(),
            ledger_close: LedgerCloseEstimator::new(),
        })
    }

    /// Sets the deadline applied independently to every Stellar RPC call.
    ///
    /// The default is 30 seconds; this can be lowered for request handlers
    /// with tighter latency budgets or raised for slower RPC providers.
    #[must_use]
    pub fn with_rpc_timeout(mut self, rpc_timeout: std::time::Duration) -> Self {
        self.rpc_timeout = rpc_timeout;
        self
    }

    /// Accepts challenges whose `realm` is one of `realms`, even when it does
    /// not name the host the request went to.
    ///
    /// By default a challenge is refused unless its realm names the requested
    /// host, either as a bare host (`api.example.com`, optionally with a
    /// port) or as a URL whose host it is (issue #480). Use this when a
    /// trusted payment host answers for resources on another host. Each
    /// entry is compared exactly against the challenge's realm.
    #[must_use]
    pub fn with_allowed_realms(
        mut self,
        realms: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_realms = realms.into_iter().map(Into::into).collect();
        self
    }

    /// Performs the full MPP client flow against `url`: `GET`, decode the
    /// `WWW-Authenticate: Payment` challenge, build and sign a charge per
    /// the challenge's `feePayer` setting, and retry with the credential
    /// attached in the header the challenge selected (`Authorization` by
    /// default, or `Payment-Authorization` when the challenge requested
    /// it).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::time::Duration;
    /// use sorocharge_mpp::MppClient;
    /// use sorocharge_signer::Ed25519Signer;
    ///
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (resource_url, rpc_url) = mock_services()?;
    /// let signer = Ed25519Signer::from_seed([0x11; 32]);
    /// let rpc = stellar_rpc_client::Client::new(&rpc_url)?;
    /// let client = MppClient::new(&rpc, Duration::from_secs(30))?;
    ///
    /// let response = client
    ///     .get_with_payment(
    ///         &resource_url,
    ///         &signer,
    ///         "Test SDF Network ; September 2015",
    ///     )
    ///     .await?;
    /// assert_eq!(response.status(), reqwest::StatusCode::OK);
    /// # Ok(())
    /// # }
    /// #
    /// # fn mock_services() -> Result<(String, String), Box<dyn std::error::Error>> {
    /// #     use std::io::{Read, Write};
    /// #     use std::net::TcpListener;
    /// #
    /// #     use base64::Engine as _;
    /// #
    /// #     let listener = TcpListener::bind("127.0.0.1:0")?;
    /// #     let addr = listener.local_addr()?;
    /// #     let charge = sorocharge_mpp::ChargeRequest {
    /// #         amount: "10000000".to_string(),
    /// #         currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
    /// #             .to_string(),
    /// #         recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
    /// #             .to_string(),
    /// #         description: None,
    /// #         external_id: None,
    /// #         method_details: sorocharge_mpp::MethodDetails {
    /// #             network: "stellar:testnet".to_string(),
    /// #             fee_payer: true,
    /// #         },
    /// #     };
    /// #     let request = base64::engine::general_purpose::URL_SAFE_NO_PAD
    /// #         .encode(serde_json::to_vec(&charge)?);
    /// #     let expires = "2099-01-01T00:00:00Z";
    /// #     let challenge = format!(
    /// #         "Payment id=\"example\", realm=\"127.0.0.1\", method=\"stellar\", \
    /// #          intent=\"charge\", request=\"{request}\", expires=\"{expires}\""
    /// #     );
    /// #
    /// #     std::thread::spawn(move || {
    /// #         for stream in listener.incoming() {
    /// #             let Ok(mut stream) = stream else { continue };
    /// #             let mut request = Vec::new();
    /// #             let mut buf = [0_u8; 1024];
    /// #             let (head_end, content_length) = loop {
    /// #                 let Ok(n) = stream.read(&mut buf) else { break (None, 0) };
    /// #                 if n == 0 {
    /// #                     break (None, 0);
    /// #                 }
    /// #                 request.extend_from_slice(&buf[..n]);
    /// #                 if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
    /// #                     let head = String::from_utf8_lossy(&request[..pos]);
    /// #                     let content_length = head
    /// #                         .lines()
    /// #                         .find_map(|line| {
    /// #                             let (name, value) = line.split_once(':')?;
    /// #                             name.eq_ignore_ascii_case("content-length")
    /// #                                 .then(|| value.trim().parse::<usize>().ok())
    /// #                                 .flatten()
    /// #                         })
    /// #                         .unwrap_or(0);
    /// #                     if request.len() >= pos + 4 + content_length {
    /// #                         break (Some(pos), content_length);
    /// #                     }
    /// #                 }
    /// #             };
    /// #             let Some(head_end) = head_end else { continue };
    /// #             let head = String::from_utf8_lossy(&request[..head_end]);
    /// #             let lower = head.to_ascii_lowercase();
    /// #             let request_body = &request[head_end + 4..head_end + 4 + content_length];
    /// #             let path = head
    /// #                 .lines()
    /// #                 .next()
    /// #                 .and_then(|line| line.split_whitespace().nth(1))
    /// #                 .unwrap_or("/");
    /// #             let response = if path == "/rpc" {
    /// #                 let id = serde_json::from_slice::<serde_json::Value>(request_body)
    /// #                     .ok()
    /// #                     .and_then(|request| request.get("id").cloned())
    /// #                     .unwrap_or(serde_json::json!(1));
    /// #                 let body = serde_json::json!({
    /// #                     "jsonrpc": "2.0",
    /// #                     "id": id,
    /// #                     "result": {
    /// #                         "id": "mock-ledger",
    /// #                         "protocolVersion": 28,
    /// #                         "sequence": 1000
    /// #                     }
    /// #                 })
    /// #                 .to_string();
    /// #                 format!(
    /// #                     "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
    /// #                     body.len()
    /// #                 )
    /// #             } else if lower.contains("authorization:") {
    /// #                 "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npaid".to_string()
    /// #             } else {
    /// #                 format!(
    /// #                     "HTTP/1.1 402 Payment Required\r\nWWW-Authenticate: {challenge}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    /// #                 )
    /// #             };
    /// #             let _ = stream.write_all(response.as_bytes());
    /// #         }
    /// #     });
    /// #
    /// #     Ok((
    /// #         format!("http://{addr}/resource"),
    /// #         format!("http://{addr}/rpc"),
    /// #     ))
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// See [`MppError`] for the specific failure modes.
    pub async fn get_with_payment(
        &self,
        url: &str,
        signer: &dyn Signer,
        network_passphrase: &str,
    ) -> Result<MppResponse, MppError> {
        self.request_with_payment(
            url,
            reqwest::Method::GET,
            reqwest::header::HeaderMap::new(),
            None,
            signer,
            network_passphrase,
        )
        .await
    }

    /// Performs an MPP payment flow for an HTTP request with an explicit
    /// method, headers, and repeatable byte body. The same request is sent
    /// before and after the challenge; when a body exists, its RFC 9530
    /// `Content-Digest` is computed and sent on both attempts. A challenge
    /// digest that does not match the body is rejected before signing.
    ///
    /// Non-GET requests are sent once per payment attempt, without automatic
    /// transport retries that could duplicate caller-side effects.
    ///
    /// # Errors
    ///
    /// Returns [`MppError::DigestMismatch`] when the challenge binds a
    /// different body, or another [`MppError`] for the usual HTTP, challenge,
    /// signing, or RPC failures.
    pub async fn request_with_payment(
        &self,
        url: &str,
        request_method: reqwest::Method,
        headers: reqwest::header::HeaderMap,
        body: Option<Vec<u8>>,
        signer: &dyn Signer,
        network_passphrase: &str,
    ) -> Result<MppResponse, MppError> {
        let body_digest = body.as_deref().map(content_digest);
        let mut request_headers = headers;
        if let Some(digest) = &body_digest {
            let header_value = reqwest::header::HeaderValue::from_str(digest).map_err(|error| {
                MppError::InvalidRequestDigest {
                    reason: error.to_string(),
                }
            })?;
            request_headers.insert(
                reqwest::header::HeaderName::from_static("content-digest"),
                header_value,
            );
        }

        let first = if request_method == reqwest::Method::GET
            && body.is_none()
            && request_headers.is_empty()
        {
            retry_get(&self.http, url).await?
        } else {
            send_request_once(
                &self.http,
                url,
                request_method.clone(),
                request_headers.clone(),
                body.clone(),
            )
            .await?
        };

        if first.status() == reqwest::StatusCode::OK {
            return parse_success_response(first).await;
        }
        // Only a 402 starts the payment flow. Any other status is an error,
        // including 5xx: retry_get retries transport failures only and returns
        // every HTTP response as is.
        if first.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            return Err(MppError::UnexpectedStatus {
                status: first.status().as_u16(),
            });
        }

        let www_authenticate: Vec<_> = first
            .headers()
            .get_all(reqwest::header::WWW_AUTHENTICATE)
            .iter()
            .cloned()
            .collect();
        let params = crate::header::find_payment_challenge(&www_authenticate)?;

        let id = params
            .get("id")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| MppError::InvalidChallenge {
                reason: "missing \"id\"".to_string(),
            })?
            .clone();
        let realm = params
            .get("realm")
            .ok_or_else(|| MppError::InvalidChallenge {
                reason: "missing \"realm\"".to_string(),
            })?
            .clone();
        // A challenge may only ask for payment on behalf of the host that
        // was asked (issue #480), so a server cannot claim another realm.
        if !self.allowed_realms.contains(&realm) && !realm_names_host(&realm, url) {
            return Err(MppError::InvalidChallenge {
                reason: format!("realm \"{realm}\" does not name the host of \"{url}\""),
            });
        }
        let method = params
            .get("method")
            .ok_or_else(|| MppError::InvalidChallenge {
                reason: "missing \"method\"".to_string(),
            })?
            .clone();
        if method != "stellar" {
            return Err(MppError::UnsupportedMethod { method });
        }
        let intent = params
            .get("intent")
            .ok_or_else(|| MppError::InvalidChallenge {
                reason: "missing \"intent\"".to_string(),
            })?
            .clone();
        if intent != "charge" {
            return Err(MppError::UnsupportedIntent { intent });
        }
        let request_b64 = params
            .get("request")
            .ok_or_else(|| MppError::InvalidChallenge {
                reason: "missing \"request\"".to_string(),
            })?
            .clone();
        let expires = params.get("expires").cloned();
        let header_field = params.get("header").cloned();
        if let Some(expected_digest) = params.get("digest") {
            let actual_digest = body_digest.as_deref().unwrap_or("no request body");
            if expected_digest != actual_digest {
                return Err(MppError::DigestMismatch {
                    expected: expected_digest.clone(),
                    actual: actual_digest.to_string(),
                });
            }
        }

        let charge_request: ChargeRequest = decode_base64url_json(&request_b64)
            .map_err(|reason| MppError::InvalidChargeRequest { reason })?;

        let network = caip2_for_passphrase(network_passphrase)?;
        if charge_request.method_details.network != network {
            return Err(MppError::UnsupportedNetwork {
                network: charge_request.method_details.network,
            });
        }

        let expires_at = parse_expires(expires.as_deref())?;
        let now = now_unix_seconds();
        if expires_at <= now {
            return Err(MppError::ChallengeExpired);
        }

        let current_ledger = call_with_timeout(
            self.rpc_timeout,
            "getLatestLedger",
            self.rpc.get_latest_ledger(),
            |error| MppError::RpcFailed {
                reason: error.to_string(),
            },
        )
        .await?
        .sequence;
        let seconds_until_expiry = expires_at.saturating_sub(now);
        // The server converts the same seconds into ledgers with the live
        // close time it measures, so the client measures too (falling back
        // to the spec's 5s if it cannot). Half the allowance is still kept
        // as a margin: the two measurements are taken at different moments,
        // and a shorter window is also less exposed.
        let ledger_close = self
            .ledger_close
            .estimate(self.rpc, current_ledger, self.rpc_timeout)
            .await;
        let ledger_timeout = ledger_close
            .ledgers_within(seconds_until_expiry)
            .div_ceil(2);
        let valid_until_ledger =
            // ledger_timeout is half of seconds_until_expiry in ledgers at the
            // measured close time (at least 2s each). The result should fit in
            // u32 for any reasonable expiry, but we defensively cap at u32::MAX
            // rather than error out, since the downstream verify_entry check
            // against valid_until_ledger will catch any genuine overflow.
            current_ledger.saturating_add(u32::try_from(ledger_timeout).unwrap_or(u32::MAX));

        let asset_contract: sorocharge_signer::Address =
            charge_request
                .currency
                .parse()
                .map_err(|_| MppError::InvalidChargeRequest {
                    reason: format!("invalid currency address: {}", charge_request.currency),
                })?;
        if !matches!(asset_contract, ScAddress::Contract(_)) {
            return Err(MppError::InvalidChargeRequest {
                reason: format!(
                    "currency must be a contract address: {}",
                    charge_request.currency
                ),
            });
        }
        let amount = charge_request
            .amount
            .parse()
            .map_err(|_| MppError::InvalidChargeRequest {
                reason: format!("invalid amount: {}", charge_request.amount),
            })?;
        if amount <= 0 {
            return Err(MppError::InvalidChargeRequest {
                reason: format!("amount must be positive: {}", charge_request.amount),
            });
        }
        let recipient =
            charge_request
                .recipient
                .parse()
                .map_err(|_| MppError::InvalidChargeRequest {
                    reason: format!("invalid recipient address: {}", charge_request.recipient),
                })?;
        if !matches!(recipient, ScAddress::Account(_) | ScAddress::Contract(_)) {
            return Err(MppError::InvalidChargeRequest {
                reason: format!(
                    "recipient must be a Stellar account or contract address: {}",
                    charge_request.recipient
                ),
            });
        }
        let params_ = ChargeParams {
            asset_contract,
            amount,
            payer: signer.address(),
            recipient,
            valid_until_ledger,
        };

        let unsigned = build_charge_entry(&params_, CredentialKind::Legacy)?;
        let signed = sign_entry(unsigned, signer, network_passphrase)?;

        let payload = if charge_request.method_details.fee_payer {
            let envelope = build_sponsored_envelope(&params_, &signed)?;
            let transaction = envelope.to_xdr_base64(Limits::none()).map_err(|e| {
                MppError::XdrEncodingFailed {
                    reason: e.to_string(),
                }
            })?;
            Payload::Transaction { transaction }
        } else {
            let ScAddress::Account(payer_account_id) = params_.payer.clone() else {
                return Err(MppError::XdrEncodingFailed {
                    reason: "payer must be an Ed25519 account for unsponsored payments".to_string(),
                });
            };
            let account = call_with_timeout(
                self.rpc_timeout,
                "getAccount",
                self.rpc.get_account(&params_.payer.to_string()),
                |error| MppError::RpcFailed {
                    reason: error.to_string(),
                },
            )
            .await?;
            let next_seq = stellar_xdr::SequenceNumber(account.seq_num.0 + 1);
            let max_time_unix = expires_at;

            let draft_tx = build_unsponsored_transaction(
                &params_,
                &signed,
                payer_account_id.clone(),
                next_seq.clone(),
                0,
                SorobanTransactionData::default(),
                max_time_unix,
            )?;
            let draft_envelope =
                stellar_xdr::TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
                    tx: draft_tx,
                    signatures: Default::default(),
                });
            let simulation = call_with_timeout(
                self.rpc_timeout,
                "simulateTransaction",
                self.rpc
                    .simulate_transaction_envelope(&draft_envelope, None),
                |error| MppError::RpcFailed {
                    reason: error.to_string(),
                },
            )
            .await?;
            if let Some(error) = simulation.error {
                return Err(MppError::VerificationFailed {
                    reason: format!("simulation failed: {error}"),
                });
            }
            let fee = i64::try_from(simulation.min_resource_fee)
                .unwrap_or(i64::MAX)
                // min_resource_fee is u64; a value too large for i64 saturates to
                // i64::MAX before the buffer is added.
                .saturating_add(SETTLEMENT_FEE_BUFFER_STROOPS);
            // Enforce a ceiling on the total fee the client will sign.
            // This prevents a buggy or malicious server from inflating the
            // resource fee beyond what is reasonable for the charge amount.
            if fee > self.config.max_transaction_fee_stroops {
                return Err(MppError::FeeExceedsCeiling {
                    fee_stroops: fee,
                    ceiling_stroops: self.config.max_transaction_fee_stroops,
                });
            }
            let soroban_data = SorobanTransactionData::from_xdr_base64(
                &simulation.transaction_data,
                Limits::none(),
            )
            .map_err(|e| MppError::XdrDecodingFailed {
                reason: e.to_string(),
            })?;

            let final_tx = build_unsponsored_transaction(
                &params_,
                &signed,
                payer_account_id,
                next_seq,
                // `fee` has already passed the FeeExceedsCeiling check above
                // (issue #433). If it still does not fit in u32 (possible only
                // with a configured ceiling above u32::MAX), it is clamped to
                // u32::MAX (4,294,967,295 stroops, about 429.5 XLM) and the payer
                // signs a transaction with that fee; no error is returned.
                u32::try_from(fee).unwrap_or(u32::MAX),
                soroban_data,
                max_time_unix,
            )?;
            let network_id = network_id_hash(network_passphrase);
            let signed_envelope = sign_transaction(final_tx, signer, network_id)?;
            if self.config.payment_mode == crate::MppPaymentMode::Push {
                let response = call_with_timeout(
                    self.rpc_timeout,
                    "sendTransaction",
                    self.rpc.send_transaction_polling(&signed_envelope),
                    |error| MppError::SettlementFailed {
                        reason: error.to_string(),
                    },
                )
                .await?;
                if response.status != "SUCCESS" {
                    return Err(MppError::SettlementFailed {
                        reason: response.status,
                    });
                }
                let hash = response.tx_hash.ok_or_else(|| MppError::SettlementFailed {
                    reason: "successful push submission returned no transaction hash".to_string(),
                })?;
                Payload::Hash { hash }
            } else {
                let transaction = signed_envelope.to_xdr_base64(Limits::none()).map_err(|e| {
                    MppError::XdrEncodingFailed {
                        reason: e.to_string(),
                    }
                })?;
                Payload::Transaction { transaction }
            }
        };

        let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(_))) = params_.payer
        else {
            return Err(MppError::XdrEncodingFailed {
                reason: "payer must be an Ed25519 account".to_string(),
            });
        };
        let source = format!("did:pkh:{network}:{}", params_.payer);

        let credential = Credential {
            challenge: Challenge {
                id,
                realm,
                method,
                intent,
                request: request_b64,
                description: params.get("description").cloned(),
                opaque: params.get("opaque").cloned(),
                digest: params.get("digest").cloned(),
                expires,
                header: header_field.clone(),
            },
            payload,
            source: Some(source),
        };
        let credential_value = encode_base64url_jcs(&credential)?;

        let header_name = match header_field.as_deref() {
            Some("Payment-Authorization") => {
                reqwest::header::HeaderName::from_static("payment-authorization")
            }
            _ => reqwest::header::AUTHORIZATION,
        };
        let authorization =
            reqwest::header::HeaderValue::from_str(&format!("Payment {credential_value}"))
                .map_err(|error| MppError::HttpRequestFailed {
                    reason: error.to_string(),
                })?;
        let mut paid_headers = request_headers;
        paid_headers.insert(header_name, authorization);
        let second = send_request_once(&self.http, url, request_method, paid_headers, body).await?;

        if second.status() != reqwest::StatusCode::OK {
            let status = second.status().as_u16();
            let problem = second
                .bytes()
                .await
                .ok()
                .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok());
            return Err(MppError::UnexpectedStatusAfterPayment { status, problem });
        }
        parse_success_response(second).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::HeaderValue;
    use axum::response::IntoResponse;
    use axum::routing::any;
    use axum::Router;
    use sorocharge_signer::SorochargeError;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;
    use stellar_xdr::{AccountId, MuxedAccount, Preconditions, TransactionEnvelope, Uint256};

    use crate::test_util::{FailingSigner, MockResource, MockRpc, TestSigner};
    use crate::types::MethodDetails;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;

    const NETWORK: &str = "Test SDF Network ; September 2015";
    const CURRENT_LEDGER: u32 = 1_000;
    const ACCOUNT_SEQ_NUM: i64 = 5;
    const ASSET_CONTRACT: &str = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
    const RECIPIENT: &str = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";
    const AMOUNT: i128 = 42_000_000;

    fn charge_request(fee_payer: bool) -> ChargeRequest {
        ChargeRequest {
            amount: AMOUNT.to_string(),
            currency: ASSET_CONTRACT.to_string(),
            recipient: RECIPIENT.to_string(),
            description: None,
            external_id: None,
            method_details: MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer,
            },
        }
    }

    fn expires_in(seconds: i64) -> String {
        let now = crate::time::now_unix_seconds();
        let timestamp = if seconds >= 0 {
            now.saturating_add(seconds as u64)
        } else {
            now.saturating_sub(seconds.unsigned_abs())
        };
        crate::time::format_rfc3339(timestamp)
    }

    fn transaction_from(credential: &Credential) -> TransactionEnvelope {
        let Payload::Transaction { transaction } = &credential.payload else {
            panic!("expected a transaction payload");
        };
        TransactionEnvelope::from_xdr_base64(transaction, Limits::none()).expect("decode envelope")
    }

    async fn serve_test_router(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind an ephemeral localhost port");
        let address = listener.local_addr().expect("read listener address");
        tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("serve test router");
        });
        format!("http://{address}")
    }

    #[derive(Clone)]
    struct CapturedRequest {
        method: axum::http::Method,
        headers: axum::http::HeaderMap,
        body: Bytes,
    }

    struct BodyChallengeState {
        challenge: HeaderValue,
        requests: std::sync::Mutex<Vec<CapturedRequest>>,
    }

    async fn handle_body_challenge(
        State(state): State<Arc<BodyChallengeState>>,
        method: axum::http::Method,
        headers: axum::http::HeaderMap,
        body: Bytes,
    ) -> axum::response::Response {
        let paid = headers.contains_key(axum::http::header::AUTHORIZATION)
            || headers.contains_key("payment-authorization");
        state
            .requests
            .lock()
            .expect("captured request lock")
            .push(CapturedRequest {
                method,
                headers,
                body,
            });
        if paid {
            (axum::http::StatusCode::OK, "paid").into_response()
        } else {
            (
                axum::http::StatusCode::PAYMENT_REQUIRED,
                [(
                    axum::http::header::WWW_AUTHENTICATE,
                    state.challenge.clone(),
                )],
            )
                .into_response()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_body_and_content_digest_are_repeated_through_payment_flow() {
        const EXPECTED_DIGEST: &str = "sha-256=:k6I5cakU5erL8KjSUVTNownDwccvu5kU1Hxg88toFYg=:";
        let body = b"{\"hello\":\"world\"}".to_vec();
        assert_eq!(content_digest(&body), EXPECTED_DIGEST);

        let request_b64 =
            crate::header::encode_base64url_jcs(&charge_request(true)).expect("encode request");
        let challenge = HeaderValue::from_str(&format!(
            "Payment id=\"test\", realm=\"127.0.0.1\", method=\"stellar\", \
             intent=\"charge\", request=\"{request_b64}\", expires=\"{}\", digest=\"{EXPECTED_DIGEST}\"",
            expires_in(300)
        ))
        .expect("challenge is a valid header");
        let state = Arc::new(BodyChallengeState {
            challenge,
            requests: std::sync::Mutex::new(Vec::new()),
        });
        let url = format!(
            "{}/resource",
            serve_test_router(
                Router::new()
                    .route("/resource", any(handle_body_challenge))
                    .with_state(state.clone()),
            )
            .await
        );
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert("x-request-id", HeaderValue::from_static("mpp-post-test"));

        let response = client
            .request_with_payment(
                &url,
                reqwest::Method::POST,
                headers,
                Some(body.clone()),
                &signer,
                NETWORK,
            )
            .await
            .expect("POST payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let requests = state.requests.lock().expect("captured request lock");
        assert_eq!(requests.len(), 2);
        for request in requests.iter() {
            assert_eq!(request.method, reqwest::Method::POST);
            assert_eq!(request.body.as_ref(), body.as_slice());
            assert_eq!(
                request.headers[axum::http::header::CONTENT_TYPE],
                "application/json"
            );
            assert_eq!(request.headers["x-request-id"], "mpp-post-test");
            assert_eq!(request.headers["content-digest"], EXPECTED_DIGEST);
        }
        assert!(!requests[0]
            .headers
            .contains_key(axum::http::header::AUTHORIZATION));
        let authorization = requests[1]
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .expect("paid retry carries Authorization")
            .to_str()
            .expect("authorization is ASCII")
            .strip_prefix("Payment ")
            .expect("payment auth scheme");
        let credential: Credential =
            decode_base64url_json(authorization).expect("decode paid credential");
        assert_eq!(
            credential.challenge.digest.as_deref(),
            Some(EXPECTED_DIGEST)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mismatched_challenge_digest_is_rejected_before_signing() {
        let body = b"{\"hello\":\"world\"}".to_vec();
        let request_b64 =
            crate::header::encode_base64url_jcs(&charge_request(true)).expect("encode request");
        let challenge = HeaderValue::from_str(&format!(
            "Payment id=\"test\", realm=\"127.0.0.1\", method=\"stellar\", \
             intent=\"charge\", request=\"{request_b64}\", expires=\"{}\", \
             digest=\"sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:\"",
            expires_in(300)
        ))
        .expect("challenge is a valid header");
        let state = Arc::new(BodyChallengeState {
            challenge,
            requests: std::sync::Mutex::new(Vec::new()),
        });
        let url = format!(
            "{}/resource",
            serve_test_router(
                Router::new()
                    .route("/resource", any(handle_body_challenge))
                    .with_state(state.clone()),
            )
            .await
        );
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let result = client
            .request_with_payment(
                &url,
                reqwest::Method::POST,
                axum::http::HeaderMap::new(),
                Some(body.clone()),
                &signer,
                NETWORK,
            )
            .await;

        assert!(matches!(
            result,
            Err(MppError::DigestMismatch { ref actual, .. })
                if actual == &content_digest(&body)
        ));
        assert_eq!(
            state.requests.lock().expect("captured request lock").len(),
            1,
            "a mismatched challenge must not cause a paid retry"
        );
        assert!(
            rpc.methods().is_empty(),
            "mismatch must be rejected before signing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirects_are_not_followed_for_unpaid_or_paid_requests() {
        let destination_hits = Arc::new(AtomicUsize::new(0));
        let destination_hits_for_route = destination_hits.clone();
        let destination = serve_test_router(Router::new().route(
            "/target",
            any(move || {
                let hits = destination_hits_for_route.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        ))
        .await;

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let unpaid_destination = HeaderValue::from_str(&format!("{destination}/target"))
            .expect("destination URL is a valid header");
        let unpaid_router = Router::new().route(
            "/resource",
            any(move || {
                let location = unpaid_destination.clone();
                async move {
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [(axum::http::header::LOCATION, location)],
                    )
                }
            }),
        );
        let unpaid_url = format!("{}/resource", serve_test_router(unpaid_router).await);
        let unpaid_result = client.get_with_payment(&unpaid_url, &signer, NETWORK).await;
        assert!(
            matches!(
                unpaid_result,
                Err(MppError::UnexpectedStatus { status: 307 })
            ),
            "unpaid cross-origin redirect must not be followed: {unpaid_result:?}"
        );
        assert_eq!(destination_hits.load(Ordering::SeqCst), 0);

        for header_name in ["Authorization", "Payment-Authorization"] {
            let request_b64 =
                crate::header::encode_base64url_jcs(&charge_request(true)).expect("encode request");
            let challenge = HeaderValue::from_str(&format!(
                "Payment id=\"test\", realm=\"127.0.0.1\", method=\"stellar\", \
                 intent=\"charge\", request=\"{request_b64}\", expires=\"{}\", header=\"{header_name}\"",
                expires_in(300)
            ))
            .expect("challenge is a valid header");
            let target = HeaderValue::from_str(&format!("{destination}/target"))
                .expect("destination URL is a valid header");
            let router = Router::new().route(
                "/resource",
                any(move |headers: axum::http::HeaderMap| {
                    let challenge = challenge.clone();
                    let target = target.clone();
                    async move {
                        if headers.contains_key(axum::http::header::AUTHORIZATION)
                            || headers.contains_key("payment-authorization")
                        {
                            (
                                axum::http::StatusCode::TEMPORARY_REDIRECT,
                                [(axum::http::header::LOCATION, target)],
                            )
                        } else {
                            (
                                axum::http::StatusCode::PAYMENT_REQUIRED,
                                [(axum::http::header::WWW_AUTHENTICATE, challenge)],
                            )
                        }
                    }
                }),
            );
            let url = format!("{}/resource", serve_test_router(router).await);
            let result = client.get_with_payment(&url, &signer, NETWORK).await;
            assert!(
                matches!(
                    result,
                    Err(MppError::UnexpectedStatusAfterPayment { status: 307, .. })
                ),
                "paid cross-origin redirect must not be followed for {header_name}: {result:?}"
            );
            assert_eq!(
                destination_hits.load(Ordering::SeqCst),
                0,
                "the payment credential must not reach the redirected origin for {header_name}"
            );
        }
    }

    /// The signed entry's expiry ledger, read back from the credential.
    fn signature_expiration_ledger(envelope: &TransactionEnvelope) -> u32 {
        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("expected a v1 envelope");
        };
        let stellar_xdr::OperationBody::InvokeHostFunction(op) = &v1.tx.operations[0].body else {
            panic!("expected an invokeHostFunction operation");
        };
        match &op.auth[0].credentials {
            stellar_xdr::SorobanCredentials::Address(credentials) => {
                credentials.signature_expiration_ledger
            }
            other => panic!("expected legacy address credentials, got {other:?}"),
        }
    }

    /// The challenge's remaining 300 seconds become ledgers at the close
    /// time the client measures — half of `ceil(300 s / close time)`, the
    /// client's margin — and at the spec's 5 s when `getLedgers` fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expiry_is_sized_from_the_measured_ledger_close_time() {
        let cases: [(&str, Option<u64>, u32); 3] = [
            ("slow network (10 s ledgers)", Some(10_000), 15),
            ("fast network (2.5 s ledgers)", Some(2_500), 60),
            ("getLedgers unavailable: 5 s fallback", None, 30),
        ];
        for (name, close_millis, want_offset) in cases {
            let resource = MockResource::spawn(charge_request(true), Some(expires_in(300))).await;
            let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
            if let Some(millis) = close_millis {
                rpc.set_ledger_close_millis(millis);
            }
            let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
            let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
            let signer = TestSigner::from_seed([0x44; 32]);

            client
                .get_with_payment(&resource.url, &signer, NETWORK)
                .await
                .unwrap_or_else(|e| panic!("{name}: payment flow: {e:?}"));
            let expiration =
                signature_expiration_ledger(&transaction_from(&resource.captured_credential()));
            assert_eq!(expiration, CURRENT_LEDGER + want_offset, "{name}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sponsored_flow_builds_a_placeholder_source_transaction() {
        let resource = MockResource::spawn(charge_request(true), Some(expires_in(300))).await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await
            .expect("payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.receipt, None);
        assert_eq!(resource.request_count(), 2);

        let TransactionEnvelope::Tx(v1) = transaction_from(&resource.captured_credential()) else {
            panic!("expected a v1 envelope");
        };
        assert_eq!(
            v1.tx.source_account,
            MuxedAccount::Ed25519(Uint256([0u8; 32])),
            "sponsored transactions must use the all-zeros placeholder source"
        );
        assert_eq!(v1.tx.seq_num.0, 1);
        assert_eq!(v1.tx.fee, 0);
        // The sponsored path never needs the payer's account or a simulation;
        // it only measures the ledger close time to size the expiry.
        assert_eq!(rpc.methods(), vec!["getLatestLedger", "getLedgers"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn payment_flow_decodes_payment_receipt_header() {
        let receipt = Receipt {
            method: "stellar".to_string(),
            reference: "ab".repeat(32),
            status: "success".to_string(),
            timestamp: "2026-12-20T16:00:00Z".to_string(),
            external_id: Some("order-123".to_string()),
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "payment-receipt",
            axum::http::HeaderValue::from_str(&encode_base64url_jcs(&receipt).expect("encode"))
                .expect("header value"),
        );
        let resource = MockResource::spawn_with_paid_response(
            charge_request(true),
            Some(expires_in(300)),
            axum::http::StatusCode::OK,
            headers,
            "paid\n".to_string(),
        )
        .await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await
            .expect("payment flow");

        assert_eq!(response.receipt, Some(receipt));
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_payment_receipt_retains_the_http_response() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "payment-receipt",
            axum::http::HeaderValue::from_static("not-base64"),
        );
        let resource = MockResource::spawn_with_paid_response(
            charge_request(true),
            Some(expires_in(300)),
            axum::http::StatusCode::OK,
            headers,
            "paid body".to_string(),
        )
        .await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(
                result,
                Err(MppError::InvalidReceipt { ref response, .. })
                    if response.status == 200
                        && response.body.as_deref() == Some(b"paid body")
                        && response.headers.get("payment-receipt").is_some()
            ),
            "expected InvalidReceipt with the original response, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paid_retry_500_returns_status_after_payment_and_problem_details() {
        assert_paid_retry_status_is_distinct(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "origin server failed",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paid_retry_402_returns_status_after_payment_and_problem_details() {
        assert_paid_retry_status_is_distinct(
            axum::http::StatusCode::PAYMENT_REQUIRED,
            "credential rejected",
        )
        .await;
    }

    async fn assert_paid_retry_status_is_distinct(status: axum::http::StatusCode, detail: &str) {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/problem+json"),
        );
        let problem = serde_json::json!({
            "title": "Payment failed",
            "detail": detail,
        });
        let resource = MockResource::spawn_with_paid_response(
            charge_request(true),
            Some(expires_in(300)),
            status,
            headers,
            problem.to_string(),
        )
        .await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(
                result,
                Err(MppError::UnexpectedStatusAfterPayment {
                    status: actual_status,
                    problem: Some(ref actual_problem),
                }) if actual_status == status.as_u16() && actual_problem == &problem
            ),
            "expected payment-aware status error with problem details, got {result:?}"
        );
        assert_eq!(resource.request_count(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn payment_flow_returns_signing_error_when_signer_fails() {
        let resource = MockResource::spawn(charge_request(true), Some(expires_in(300))).await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let address = TestSigner::from_seed([0x44; 32]).address();
        let signing_error = SorochargeError::SigningFailed {
            reason: "test signing failure".to_string(),
        };
        let signer = FailingSigner::new(address, signing_error.clone());

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(result, Err(MppError::Signing(ref error)) if error == &signing_error),
            "expected Signing error, got {result:?}"
        );
        assert_eq!(resource.request_count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rpc_timeout_bounds_client_calls() {
        let resource = MockResource::spawn(charge_request(true), Some(expires_in(300))).await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        rpc.set_method_delay("getLatestLedger", Duration::from_secs(2));
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5))
            .expect("client")
            .with_rpc_timeout(Duration::from_millis(25));
        let signer = TestSigner::from_seed([0x44; 32]);
        let started = std::time::Instant::now();

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(result, Err(MppError::RpcTimeout { ref method }) if method == "getLatestLedger"),
            "expected RPC timeout, got {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "RPC timeout did not bound the client call: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsponsored_flow_builds_a_real_sequence_and_time_bounds() {
        let resource = MockResource::spawn(charge_request(false), Some(expires_in(300))).await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await
            .expect("payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let TransactionEnvelope::Tx(v1) = transaction_from(&resource.captured_credential()) else {
            panic!("expected a v1 envelope");
        };

        let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(payer_key)))) =
            signer.address()
        else {
            panic!("the test signer must be an account");
        };
        assert_eq!(
            v1.tx.source_account,
            MuxedAccount::Ed25519(Uint256(payer_key))
        );
        assert_eq!(v1.tx.seq_num.0, ACCOUNT_SEQ_NUM + 1);
        // The mock simulation reports a 100-stroop resource fee; the client
        // adds its own 100-stroop buffer on top.
        assert_eq!(v1.tx.fee, 200);

        let Preconditions::Time(bounds) = &v1.tx.cond else {
            panic!("unsponsored transactions must set timeBounds");
        };
        assert!(bounds.max_time.0 > 0);

        assert_eq!(
            rpc.methods(),
            vec![
                "getLatestLedger",
                "getLedgers",
                "getLedgerEntries",
                "simulateTransaction"
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn push_mode_submits_and_presents_the_transaction_hash() {
        let resource = MockResource::spawn(charge_request(false), Some(expires_in(300))).await;
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        rpc.set_send_transaction_status("PENDING");
        rpc.set_get_transaction(crate::test_util::MockGetTransaction::Confirmed);
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let config = MppClientConfig {
            payment_mode: MppPaymentMode::Push,
            ..MppClientConfig::default()
        };
        let client = MppClient::new_with_config(&rpc_client, Duration::from_secs(5), config)
            .expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await
            .expect("push payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let credential = resource.captured_credential();
        match credential.payload {
            Payload::Hash { hash } => assert_eq!(hash, "aa".repeat(32)),
            Payload::Transaction { .. } => panic!("push flow must present a hash payload"),
        }
        assert_eq!(
            rpc.methods(),
            vec![
                "getLatestLedger",
                "getLedgers",
                "getLedgerEntries",
                "simulateTransaction",
                "sendTransaction",
                "getTransaction"
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalid_challenge_request_returns_invalid_charge_request() {
        // Create a mock resource that returns a challenge with an invalid request field
        // (base64url that doesn't decode to valid JSON)
        let invalid_request_b64 = BASE64URL.encode(b"not valid json");
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Build a challenge header with the invalid request field
        let challenge_header = crate::header::build_www_authenticate_header(
            "test-challenge",
            "127.0.0.1",
            &invalid_request_b64,
            Some(&expires_in(300)),
        )
        .expect("build_www_authenticate_header must succeed for well-typed input in this test");

        // Create a mock server that returns this specific challenge
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let challenge_header = challenge_header.clone();
                async move {
                    let credential_header = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .or_else(|| headers.get("payment-authorization"));
                    if credential_header.is_none() {
                        let mut out = axum::http::HeaderMap::new();
                        out.insert(
                            axum::http::header::WWW_AUTHENTICATE,
                            axum::http::HeaderValue::from_str(&challenge_header).unwrap(),
                        );
                        return (axum::http::StatusCode::PAYMENT_REQUIRED, out).into_response();
                    }
                    (axum::http::StatusCode::OK, "paid\n").into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::InvalidChargeRequest { ref reason }) if reason.contains("JSON decode failed")),
            "expected InvalidChargeRequest, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unexpected_status_returns_error() {
        // Test that a response with status other than 200 or 402 returns UnexpectedStatus
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Create a mock server that returns 404 Not Found
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(|| async { (axum::http::StatusCode::NOT_FOUND, "not found") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::UnexpectedStatus { status }) if status == 404),
            "expected UnexpectedStatus with status 404, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_error_status_is_returned_without_retrying() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let route_hits = hits.clone();
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(move || {
                route_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { axum::http::StatusCode::SERVICE_UNAVAILABLE }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::UnexpectedStatus { status }) if status == 503),
            "expected UnexpectedStatus with status 503, got {result:?}"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_challenge_header_returns_error() {
        // Test that a 402 response with no WWW-Authenticate header returns MissingChallenge
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Create a mock server that returns 402 without WWW-Authenticate header
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(|| async {
                (axum::http::StatusCode::PAYMENT_REQUIRED, "payment required")
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::MissingChallenge)),
            "expected MissingChallenge, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalid_challenge_missing_required_field_returns_error() {
        // Test that a challenge missing a required field (e.g., "method") returns InvalidChallenge
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Build a challenge header missing the "method" field
        let request_b64 = BASE64URL.encode(
            crate::header::encode_base64url_jcs(&crate::types::ChargeRequest {
                amount: "1000000".to_string(),
                currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string(),
                recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
                description: None,
                external_id: None,
                method_details: crate::types::MethodDetails {
                    network: "stellar:testnet".to_string(),
                    fee_payer: false,
                },
            })
            .unwrap(),
        );
        let challenge_header = format!(
            "Payment id=\"test-challenge\", realm=\"127.0.0.1\", intent=\"charge\", request=\"{request_b64}\""
        );

        // Create a mock server that returns this malformed challenge
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let challenge_header = challenge_header.clone();
                async move {
                    let credential_header = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .or_else(|| headers.get("payment-authorization"));
                    if credential_header.is_none() {
                        let mut out = axum::http::HeaderMap::new();
                        out.insert(
                            axum::http::header::WWW_AUTHENTICATE,
                            axum::http::HeaderValue::from_str(&challenge_header).unwrap(),
                        );
                        return (axum::http::StatusCode::PAYMENT_REQUIRED, out).into_response();
                    }
                    (axum::http::StatusCode::OK, "paid\n").into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::InvalidChallenge { ref reason }) if reason.contains("missing \"method\"")),
            "expected InvalidChallenge with missing method, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsupported_method_returns_error() {
        // Test that a challenge with method != "stellar" returns UnsupportedMethod
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Build a challenge header with method="example" (not "stellar")
        let request_b64 = BASE64URL.encode(
            crate::header::encode_base64url_jcs(&crate::types::ChargeRequest {
                amount: "1000000".to_string(),
                currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string(),
                recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
                description: None,
                external_id: None,
                method_details: crate::types::MethodDetails {
                    network: "stellar:testnet".to_string(),
                    fee_payer: false,
                },
            })
            .unwrap(),
        );
        let challenge_header = format!(
            "Payment id=\"test-challenge\", realm=\"127.0.0.1\", method=\"example\", intent=\"charge\", request=\"{request_b64}\""
        );

        // Create a mock server that returns this challenge
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let challenge_header = challenge_header.clone();
                async move {
                    let credential_header = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .or_else(|| headers.get("payment-authorization"));
                    if credential_header.is_none() {
                        let mut out = axum::http::HeaderMap::new();
                        out.insert(
                            axum::http::header::WWW_AUTHENTICATE,
                            axum::http::HeaderValue::from_str(&challenge_header).unwrap(),
                        );
                        return (axum::http::StatusCode::PAYMENT_REQUIRED, out).into_response();
                    }
                    (axum::http::StatusCode::OK, "paid\n").into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::UnsupportedMethod { ref method }) if method == "example"),
            "expected UnsupportedMethod with method 'example', got {result:?}"
        );
    }

    /// `MppClient::new` must report a build failure as `HttpClientBuildFailed`,
    /// not `HttpRequestFailed`. The two failures are distinct: a build failure
    /// means no request can ever be made; a request failure means one specific
    /// attempt failed. Callers that retry on `HttpRequestFailed` would loop
    /// forever if the client cannot be built.
    ///
    /// We cannot induce a real `reqwest::Client::builder().build()` failure in a
    /// test without controlling TLS backends, so we verify the happy path instead
    /// — the constructor succeeds and returns `Ok` with a valid client.
    #[test]
    fn new_succeeds_with_valid_timeout() {
        let rpc_url = "https://soroban-testnet.stellar.org";
        let rpc = stellar_rpc_client::Client::new(rpc_url).expect("rpc client");
        let result = MppClient::new(&rpc, Duration::from_secs(30));
        assert!(
            result.is_ok(),
            "MppClient::new should succeed with a valid timeout"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_request_failed_returns_error() {
        // Test that an unreachable URL returns HttpRequestFailed
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(1)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Use an unreachable URL (port 1 is typically reserved/unreachable)
        let url = "http://127.0.0.1:1/resource";
        let result = client.get_with_payment(url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::HttpRequestFailed { ref reason }) if reason.contains("request attempt")),
            "expected HttpRequestFailed, got {result:?}"
        );
    }

    /// Regression test for the retry_get backoff formula: 1u64.saturating_pow(n) is
    /// always 1, not exponential. The fix is 2u64.saturating_pow(n), giving 1s, 2s, 4s.
    ///
    /// This test verifies that retry_get exhausts all MAX_RETRY_ATTEMPTS attempts on a
    /// connection-level failure (port 1 is refused immediately) by checking that the final
    /// error message names attempt 3 — confirming the loop ran all three times. The
    /// timeout is kept short (10ms) so the test stays fast even with real backoff sleeps.
    #[tokio::test]
    async fn retry_get_exhausts_all_attempts_and_reports_final_attempt_on_connection_failure() {
        let http = reqwest::Client::builder()
            // Short timeout so each of the three connection attempts fails quickly.
            // The backoff sleeps (1s + 2s with the fixed formula) are the dominant
            // cost; the test is still bounded because the port is refused instantly.
            .timeout(std::time::Duration::from_millis(10))
            .build()
            .expect("http client");
        // Port 1 is refused immediately on most systems.
        let result = retry_get(&http, "http://127.0.0.1:1/").await;
        match result {
            Err(MppError::HttpRequestFailed { reason }) => {
                assert!(
                    reason.contains("request attempt 3"),
                    "expected final-attempt error (attempt 3), got: {reason}"
                );
            }
            other => panic!("expected HttpRequestFailed, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsupported_network_from_passphrase_returns_error() {
        // Test that an unknown network passphrase returns UnsupportedNetwork
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let resource = MockResource::spawn(charge_request(true), Some(expires_in(300))).await;

        // Use an unknown network passphrase
        let result = client
            .get_with_payment(&resource.url, &signer, "Unknown Network ; January 2025")
            .await;

        assert!(
            matches!(result, Err(MppError::UnsupportedNetwork { ref network }) if network == "Unknown Network ; January 2025"),
            "expected UnsupportedNetwork, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsupported_network_from_challenge_returns_error() {
        // Test that a challenge with an unknown network returns UnsupportedNetwork
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        // Build a challenge with an unknown network using the same helper as the crate
        let unknown_network = "stellar:bogus";
        let charge_request = crate::types::ChargeRequest {
            amount: "1000000".to_string(),
            currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
            description: None,
            external_id: None,
            method_details: crate::types::MethodDetails {
                network: unknown_network.to_string(),
                fee_payer: false,
            },
        };
        let request_b64 = crate::header::encode_base64url_jcs(&charge_request).unwrap();
        let challenge_header = crate::header::build_www_authenticate_header(
            "test-challenge",
            "127.0.0.1",
            &request_b64,
            Some(&expires_in(300)),
        )
        .expect("build_www_authenticate_header must succeed for well-typed input in this test");

        // Create a mock server that returns this challenge
        let mock_router = axum::Router::new().route(
            "/resource",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let challenge_header = challenge_header.clone();
                async move {
                    let credential_header = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .or_else(|| headers.get("payment-authorization"));
                    if credential_header.is_none() {
                        let mut out = axum::http::HeaderMap::new();
                        out.insert(
                            axum::http::header::WWW_AUTHENTICATE,
                            axum::http::HeaderValue::from_str(&challenge_header).unwrap(),
                        );
                        return (axum::http::StatusCode::PAYMENT_REQUIRED, out).into_response();
                    }
                    (axum::http::StatusCode::OK, "paid\n").into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_router).await.unwrap();
        });
        let url = format!("http://{addr}/resource");

        let result = client.get_with_payment(&url, &signer, NETWORK).await;

        assert!(
            matches!(result, Err(MppError::UnsupportedNetwork { ref network }) if network == unknown_network),
            "expected UnsupportedNetwork with network '{unknown_network}', got {result:?}"
        );
    }

    /// Issue #500: a challenge whose `amount` is "0" must be rejected as
    /// `InvalidChargeRequest` before any signing or RPC call, consistent with
    /// x402's `filter(|amount| *amount > 0)` guard.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_amount_challenge_is_rejected_as_invalid_charge_request() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let zero_charge = ChargeRequest {
            amount: "0".to_string(),
            currency: ASSET_CONTRACT.to_string(),
            recipient: RECIPIENT.to_string(),
            description: None,
            external_id: None,
            method_details: MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer: true,
            },
        };
        let resource = MockResource::spawn(zero_charge, Some(expires_in(300))).await;

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(result, Err(MppError::InvalidChargeRequest { ref reason }) if reason.contains("positive")),
            "expected InvalidChargeRequest for amount=0, got {result:?}"
        );
        // getLatestLedger and the ledger-close estimate (getLedgers, #395)
        // run before amount validation; no signing or simulation follows.
        assert_eq!(rpc.methods(), vec!["getLatestLedger", "getLedgers"]);
    }

    /// Issue #500: a challenge whose `amount` is "-1" must be rejected as
    /// `InvalidChargeRequest`, consistent with the zero case above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn negative_amount_challenge_is_rejected_as_invalid_charge_request() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let signer = TestSigner::from_seed([0x44; 32]);

        let negative_charge = ChargeRequest {
            amount: "-1".to_string(),
            currency: ASSET_CONTRACT.to_string(),
            recipient: RECIPIENT.to_string(),
            description: None,
            external_id: None,
            method_details: MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer: true,
            },
        };
        let resource = MockResource::spawn(negative_charge, Some(expires_in(300))).await;

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(result, Err(MppError::InvalidChargeRequest { ref reason }) if reason.contains("positive")),
            "expected InvalidChargeRequest for amount=-1, got {result:?}"
        );
        assert_eq!(rpc.methods(), vec!["getLatestLedger", "getLedgers"]);
    }

    // Issue #480: a challenge's realm must name the host that was requested.
    #[test]
    fn realm_names_host_accepts_bare_hosts_and_urls_for_the_requested_host() {
        let url = "https://api.example.com/resource";
        for realm in [
            "api.example.com",
            "API.example.com",
            "api.example.com:8443",
            "https://api.example.com",
            "https://api.example.com/payments",
        ] {
            assert!(realm_names_host(realm, url), "{realm} should name {url}");
        }
    }

    #[test]
    fn realm_names_host_refuses_other_hosts() {
        let url = "https://api.example.com/resource";
        for realm in [
            "pay.other.example",
            "https://pay.other.example",
            "example.com",
            "api.example.com.evil.example",
            "",
        ] {
            assert!(
                !realm_names_host(realm, url),
                "{realm:?} must not name {url}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_challenge_for_another_realm_is_refused_unless_allowed() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let signer = TestSigner::from_seed([0x44; 32]);
        let resource = MockResource::spawn_with_realm(
            charge_request(true),
            Some(expires_in(300)),
            "pay.other.example",
        )
        .await;

        let client = MppClient::new(&rpc_client, Duration::from_secs(5)).expect("client");
        let refused = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;
        assert!(
            matches!(&refused, Err(MppError::InvalidChallenge { reason }) if reason.contains("realm")),
            "a foreign realm must be refused before signing, got {refused:?}"
        );

        let client = MppClient::new(&rpc_client, Duration::from_secs(5))
            .expect("client")
            .with_allowed_realms(["pay.other.example"]);
        let paid = client
            .get_with_payment(&resource.url, &signer, NETWORK)
            .await;
        assert!(paid.is_ok(), "an allowed realm must be paid, got {paid:?}");
    }
}
