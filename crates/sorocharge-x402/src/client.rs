//! The payer side of x402: `GET` a resource, receive `402` with payment
//! terms, build and sign a charge entry via `sorocharge-signer`, and retry
//! with the signed credential attached.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use stellar_xdr::{Limits, WriteXdr};

use sorocharge_signer::{
    build_charge_entry, retry_get, sign_entry, ChargeParams, CredentialKind, LedgerCloseEstimate,
    LedgerCloseEstimator, Signer, SpendingPolicy,
};

use crate::error::X402Error;
use crate::network::caip2_for_passphrase;
use crate::tx::build_payment_transaction_envelope;
use crate::types::{
    PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo, SettlementResponse,
    StellarPayload,
};

pub const PAYMENT_REQUIRED_HEADER: &str = "PAYMENT-REQUIRED";
pub const PAYMENT_SIGNATURE_HEADER: &str = "PAYMENT-SIGNATURE";
pub const PAYMENT_RESPONSE_HEADER: &str = "PAYMENT-RESPONSE";

/// The result of a request sent through [`PaymentRequestBuilder`].
///
/// The response body is never consumed while decoding the settlement header,
/// so a malformed `PAYMENT-RESPONSE` still leaves the body readable from
/// `response`.
pub struct PaymentResponse {
    /// The resource server's final response, body unconsumed.
    pub response: reqwest::Response,
    /// Decoded `PAYMENT-RESPONSE` header:
    ///
    /// - `Ok(Some(settlement))` when the header was present and valid;
    /// - `Ok(None)` when the header was absent;
    /// - `Err(X402Error::InvalidPaymentResponse { .. })` when the header was
    ///   present but not base64-encoded `SettlementResponse` JSON.
    pub settlement: Result<Option<SettlementResponse>, X402Error>,
}

/// A payment-capable HTTP request being built. [`X402Client::request`] starts
/// one; call [`PaymentRequestBuilder::send_with_payment`] to run the x402
/// flow.
///
/// The body and headers are stored so the payment-bearing retry repeats the
/// exact same request. A streaming body is refused because it cannot be
/// replayed.
pub struct PaymentRequestBuilder<'a> {
    client: &'a X402Client,
    method: reqwest::Method,
    url: String,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
}

impl<'a> PaymentRequestBuilder<'a> {
    /// Adds one request header. The same headers are sent on both the unpaid
    /// probe and the payment-bearing retry.
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::InvalidRequestHeader`] when `name` or `value` is
    /// not a valid HTTP header name/value.
    pub fn header(mut self, name: &str, value: &str) -> Result<Self, X402Error> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
            X402Error::InvalidRequestHeader {
                reason: format!("invalid header name {name:?}: {e}"),
            }
        })?;
        let value = HeaderValue::from_str(value).map_err(|e| X402Error::InvalidRequestHeader {
            reason: format!("invalid value for header {name:?}: {e}"),
        })?;
        self.headers.insert(name, value);
        Ok(self)
    }

    /// Adds every header in `headers`, replacing earlier values for the same
    /// name.
    #[must_use]
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        for (name, value) in headers {
            if let Some(name) = name {
                self.headers.insert(name, value);
            }
        }
        self
    }

    /// Sets a buffered request body. The bytes are replayed byte-for-byte on
    /// the payment-bearing retry.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Takes the bytes of a `reqwest::Body`. A streaming body (one whose
    /// bytes cannot be buffered) is rejected with
    /// [`X402Error::StreamingBodyNotSupported`] before any request is sent.
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::StreamingBodyNotSupported`] for a streaming body.
    pub fn reqwest_body(mut self, body: reqwest::Body) -> Result<Self, X402Error> {
        match body.as_bytes() {
            Some(bytes) => {
                self.body = Some(bytes.to_vec());
                Ok(self)
            }
            None => Err(X402Error::StreamingBodyNotSupported),
        }
    }

    /// Runs the x402 flow: sends this request once, answers a `402` by
    /// building and signing a payment for `signer`, then repeats the same
    /// method, headers and body with `PAYMENT-SIGNATURE` attached.
    ///
    /// Only a plain `GET` (no custom headers or body) retries transport
    /// failures on the unpaid probe, matching [`X402Client::get_with_payment`].
    /// Every other method, including `POST`, is sent once so a non-idempotent
    /// request is never retried before payment.
    ///
    /// # Errors
    ///
    /// See [`X402Error`] for the specific failure modes. A malformed
    /// `PAYMENT-RESPONSE` header is reported inside
    /// [`PaymentResponse::settlement`] rather than as `Err` from this method,
    /// so the response body remains available.
    pub async fn send_with_payment(
        self,
        signer: &dyn Signer,
        network_passphrase: &str,
        current_ledger: u32,
    ) -> Result<PaymentResponse, X402Error> {
        let client = self.client;
        client
            .execute_payment_request(self, signer, network_passphrase, current_ledger)
            .await
    }
}

fn parse_payment_response(
    response: &reqwest::Response,
) -> Result<Option<SettlementResponse>, X402Error> {
    let Some(header_value) = response.headers().get(PAYMENT_RESPONSE_HEADER) else {
        return Ok(None);
    };
    let header_value = header_value
        .to_str()
        .map_err(|e| X402Error::InvalidPaymentResponse {
            reason: format!("header value is not visible ASCII: {e}"),
        })?;
    let settlement = decode_header_json::<SettlementResponse>(header_value)
        .map_err(|reason| X402Error::InvalidPaymentResponse { reason })?;
    Ok(Some(settlement))
}

/// How much of the paid retry's response body to keep for diagnostics when
/// it carries no decodable `PAYMENT-REQUIRED` reason. Bounded so a server
/// cannot make this client buffer an unbounded body on a path that is
/// purely about error reporting.
const MAX_CAPTURED_BODY_LEN: usize = 2048;

/// Deadline for the `getLedgers` call that measures the ledger close time
/// `maxTimeoutSeconds` is converted with. Past it, the spec's 5 s fallback
/// is used rather than holding up the payment.
const LEDGER_CLOSE_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Safety margin: the x402 client halves the spec's maxTimeoutSeconds
/// allowance, matching the MPP client's approach. If ledgers close
/// slower than the 5s default, a full-allowance expiry can fail the
/// facilitator's own ExpirationExceedsAllowance check (a failure mode
/// already observed live on testnet). The margin keeps the expiry inside
/// the bound at the cost of a shorter authorization window.
///
pub(crate) fn decode_header_json<T: serde::de::DeserializeOwned>(
    header_value: &str,
) -> Result<T, String> {
    let bytes = BASE64
        .decode(header_value.trim())
        .map_err(|e| format!("base64 decode failed: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("JSON decode failed: {e}"))
}

/// The path used for resource-URL comparison: an empty path is treated as
/// `/`, and any non-empty path is compared exactly.
/// `Some((status, location))` when `response` is a redirect, which this
/// client never follows (see "Redirects" on [`X402Client`]). A `304 Not
/// Modified` is a cache answer, not a redirect, so it is left to the caller's
/// ordinary status handling.
/// The error for a non-`200` answer to a request that carried a signed
/// payment. The credential was sent and may have settled, so this is never
/// reported as a plain HTTP failure. When the server explains itself in its
/// own `PAYMENT-REQUIRED` header, that reason is carried back; otherwise the
/// first [`MAX_CAPTURED_BODY_LEN`] characters of the body are.
async fn unexpected_status_after_payment(response: reqwest::Response) -> X402Error {
    let reason = response
        .headers()
        .get(PAYMENT_REQUIRED_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| decode_header_json::<PaymentRequired>(v).ok())
        .and_then(|p| p.error);
    let status = response.status().as_u16();
    let body = if reason.is_some() {
        None
    } else {
        response
            .text()
            .await
            .ok()
            .filter(|b| !b.is_empty())
            .map(|b| b.chars().take(MAX_CAPTURED_BODY_LEN).collect())
    };
    X402Error::UnexpectedStatusAfterPayment {
        status,
        reason,
        body,
    }
}

fn redirect_of(response: &reqwest::Response) -> Option<(u16, Option<String>)> {
    let status = response.status();
    if !status.is_redirection() || status == reqwest::StatusCode::NOT_MODIFIED {
        return None;
    }
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Some((status.as_u16(), location))
}

fn normalized_path(url: &reqwest::Url) -> &str {
    let path = url.path();
    if path.is_empty() {
        "/"
    } else {
        path
    }
}

fn encode_header_json<T: serde::Serialize>(value: &T) -> Result<String, X402Error> {
    let bytes = serde_json::to_vec(value).map_err(|e| X402Error::InvalidPaymentPayload {
        reason: e.to_string(),
    })?;
    Ok(BASE64.encode(bytes))
}

/// The x402 payer client: performs the `GET` → `402` → build/sign → retry
/// flow against a resource server speaking x402 protocol v2's `exact`
/// scheme on Stellar.
///
/// # Resource URL check
///
/// Before signing, the client compares the `402` challenge's `resource.url`
/// with the URL it actually requested. Both are parsed as absolute URLs;
/// **scheme** and **host** are compared case-insensitively and **path** is
/// compared exactly (an empty path is treated as `/`). Port, userinfo, query
/// string, and fragment are ignored. A mismatch fails with
/// [`X402Error::ResourceUrlMismatch`] before anything is signed, so a
/// compromised proxy cannot redirect payment to another resource.
///
/// # Spending policy
///
/// Every set of terms the client is about to pay, from a `402` or supplied by
/// the caller, is checked against its [`SpendingPolicy`] before anything is
/// built or signed: the asset must be allowed, the amount must not exceed
/// that asset's maximum per payment, and, if recipients are restricted, the
/// recipient must be allowed. A violation fails with
/// [`X402Error::SpendingPolicyViolation`].
///
/// **The default policy refuses every payment.** A new client signs nothing
/// until it is given a policy with [`with_spending_policy`](Self::with_spending_policy),
/// so spending without a ceiling is always a deliberate choice
/// ([`SpendingPolicy::permissive`]), never the default.
///
/// # Redirects
///
/// The client never follows redirects, for either the unpaid probe or the
/// payment-bearing request. Following one would let a server move the
/// request to another origin: the `402` paid could then come from an origin
/// the caller never named, and `reqwest` would forward the
/// `PAYMENT-SIGNATURE` header there, because it strips only its own list of
/// sensitive headers on a cross-origin redirect and that list does not
/// include this one. A redirect is reported instead, as
/// [`X402Error::RedirectRefused`] before payment or
/// [`X402Error::RedirectRefusedAfterPayment`] after it, with the `Location`
/// the server named, so a caller that trusts the new address can request it
/// directly.
pub struct X402Client {
    http: reqwest::Client,
    credential_kind: CredentialKind,
    policy: SpendingPolicy,
    /// Optional Stellar RPC client, used only by
    /// [`X402Client::get_with_payment_at_latest_ledger`] to read the
    /// current ledger. Every other call takes the ledger from the caller.
    rpc: Option<stellar_rpc_client::Client>,
    /// Measures the network's ledger close time through `rpc`, so
    /// `maxTimeoutSeconds` becomes the right number of ledgers.
    ledger_close: LedgerCloseEstimator,
}

impl X402Client {
    /// Builds a client whose every HTTP request is bounded by
    /// `request_timeout` — no unbounded waits on a resource server.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::time::Duration;
    ///
    /// let client = sorocharge_x402::X402Client::new(Duration::from_secs(30));
    /// assert!(client.is_ok());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::HttpClientBuildFailed`] if the underlying HTTP
    /// client fails to construct (e.g. a broken TLS backend).
    pub fn new(request_timeout: std::time::Duration) -> Result<Self, X402Error> {
        let http = reqwest::Client::builder()
            .timeout(request_timeout)
            // Never follow a redirect: see "Redirects" on `X402Client`.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| X402Error::HttpClientBuildFailed {
                reason: e.to_string(),
            })?;
        Ok(Self {
            http,
            // Legacy stays the default: the x402 Stellar spec permits
            // AddressV2 too, but notes that recording-mode simulation still
            // returns the legacy arm as of Protocol 28, so legacy has the
            // broadest facilitator compatibility. See `with_credential_kind`.
            credential_kind: CredentialKind::Legacy,
            // Refuse every payment until the caller chooses a policy: see
            // "Spending policy" on `X402Client`.
            policy: SpendingPolicy::deny_all(),
            rpc: None,
            ledger_close: LedgerCloseEstimator::new(),
        })
    }

    /// Gives the client a Stellar RPC endpoint, so
    /// [`X402Client::get_with_payment_at_latest_ledger`] can read the
    /// current ledger itself instead of the caller passing it in.
    #[must_use]
    pub fn with_rpc(mut self, rpc: stellar_rpc_client::Client) -> Self {
        self.rpc = Some(rpc);
        self
    }

    /// Sets the [`SpendingPolicy`] every payment is checked against before it
    /// is signed: which assets may be paid and how much of each per payment,
    /// and optionally which recipients.
    ///
    /// The default is [`SpendingPolicy::deny_all`], which refuses every
    /// payment, so a client must be given a policy before it can pay.
    ///
    /// # Example
    ///
    /// ```rust
    /// use std::time::Duration;
    /// use sorocharge_signer::parse_address;
    /// use sorocharge_x402::{SpendingPolicy, X402Client};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let token = parse_address("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")?;
    /// // Pay at most 1 unit of this 7-decimal token per request, to anyone.
    /// let client = X402Client::new(Duration::from_secs(30))?
    ///     .with_spending_policy(SpendingPolicy::deny_all().allow_asset(token, 10_000_000));
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_spending_policy(mut self, policy: SpendingPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Selects the credential kind this client signs charge entries with.
    ///
    /// The default is [`CredentialKind::Legacy`]. The x402 `exact` scheme on
    /// Stellar accepts either legacy `sorobanCredentialsAddress` or CAP-71
    /// `sorobanCredentialsAddressV2`, and allows clients to submit V2-signed
    /// entries from Protocol 28 onward:
    /// <https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_stellar.md>.
    /// `AddressV2` binds the address into the signed preimage, which is the
    /// stronger credential. Only the network you submit to must support
    /// Protocol 28 or newer.
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::ForbiddenCredentialType`] for
    /// [`CredentialKind::Delegated`], which the `exact` scheme on Stellar
    /// explicitly forbids.
    pub fn with_credential_kind(mut self, kind: CredentialKind) -> Result<Self, X402Error> {
        match kind {
            CredentialKind::Legacy | CredentialKind::AddressV2 => {
                self.credential_kind = kind;
                Ok(self)
            }
            // `CredentialKind` is #[non_exhaustive]; any other credential
            // shape (today, `Delegated`) is forbidden by the exact scheme.
            _ => Err(X402Error::ForbiddenCredentialType),
        }
    }

    /// Validates one `PaymentRequirements` entry against this client's
    /// payment policy (protocol checks, then the [`SpendingPolicy`]) and
    /// turns it into `ChargeParams` for `payer`.
    ///
    /// Used for both server-supplied terms (after an unpaid probe) and
    /// caller-supplied cached terms, so cached requirements pass exactly the
    /// same policy checks before anything is signed.
    fn params_from_requirements(
        &self,
        requirements: &PaymentRequirements,
        network_passphrase: &str,
        payer: sorocharge_signer::Address,
    ) -> Result<ChargeParams, X402Error> {
        let network = caip2_for_passphrase(network_passphrase)?;
        if requirements.scheme != "exact" || requirements.network != network {
            return Err(X402Error::NoAcceptablePaymentRequirements);
        }
        // The envelope this client builds has no usable source, sequence or
        // fee, so it is only valid when the facilitator sponsors them.
        if !requirements.extra.are_fees_sponsored {
            return Err(X402Error::UnsponsoredFeesUnsupported);
        }

        let asset_contract =
            requirements
                .asset
                .parse()
                .map_err(|_| X402Error::InvalidPaymentRequired {
                    reason: format!("invalid asset address: {}", requirements.asset),
                })?;
        // `i128::from_str` accepts a leading `-`, so a parse alone would let
        // a server's challenge ask this client to sign a negative or zero
        // transfer. Reject both here, before anything is signed.
        let amount = requirements
            .amount
            .parse::<i128>()
            .ok()
            .filter(|amount| *amount > 0)
            .ok_or_else(|| X402Error::InvalidPaymentRequired {
                reason: format!(
                    "invalid amount (must be a positive base-unit integer): {}",
                    requirements.amount
                ),
            })?;
        let recipient =
            requirements
                .pay_to
                .parse()
                .map_err(|_| X402Error::InvalidPaymentRequired {
                    reason: format!("invalid payTo address: {}", requirements.pay_to),
                })?;

        let params = ChargeParams {
            asset_contract,
            amount,
            payer,
            recipient,
            valid_until_ledger: 0, // filled in by the caller once currentLedger is known
        };
        // The payer's own ceiling, after the terms are known to be well
        // formed and before anything is built or signed.
        self.policy.check(&params)?;
        Ok(params)
    }

    /// Whether `offered` names the same resource as `requested`.
    ///
    /// Documented normalisation: both strings are parsed as absolute URLs,
    /// then **scheme** and **host** are compared case-insensitively and
    /// **path** is compared exactly (an empty path is treated as `/`).
    /// Port, userinfo, query string, and fragment are ignored. A string that
    /// does not parse as an absolute URL never matches.
    fn resource_url_matches(requested: &str, offered: &str) -> bool {
        let (Ok(requested), Ok(offered)) =
            (reqwest::Url::parse(requested), reqwest::Url::parse(offered))
        else {
            return false;
        };
        if !requested.scheme().eq_ignore_ascii_case(offered.scheme()) {
            return false;
        }
        let hosts_match = match (requested.host_str(), offered.host_str()) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        if !hosts_match {
            return false;
        }
        normalized_path(&requested) == normalized_path(&offered)
    }

    /// Fails closed when the `402` challenge's `resource.url` does not match
    /// the URL the client requested. Called before any signing, so a mismatch
    /// can never produce a credential.
    fn verify_resource_url(requested: &str, offered: &str) -> Result<(), X402Error> {
        if Self::resource_url_matches(requested, offered) {
            Ok(())
        } else {
            Err(X402Error::ResourceUrlMismatch {
                requested: requested.to_string(),
                offered: offered.to_string(),
            })
        }
    }

    /// Selects the `accepts[]` entry naming the `exact` scheme on the
    /// Stellar network identified by `network_passphrase`, and builds the
    /// `ChargeParams` it describes for `payer`.
    pub(crate) fn select_requirements_and_params(
        &self,
        payment_required: &PaymentRequired,
        network_passphrase: &str,
        payer: sorocharge_signer::Address,
    ) -> Result<(PaymentRequirements, ChargeParams), X402Error> {
        let network = caip2_for_passphrase(network_passphrase)?;
        let mut payable = payment_required
            .accepts
            .iter()
            .filter(|r| r.scheme == "exact" && r.network == network)
            .peekable();
        if payable.peek().is_none() {
            return Err(X402Error::NoAcceptablePaymentRequirements);
        }
        // The envelope this client builds has no usable source, sequence or
        // fee, so it is only valid when the facilitator sponsors them.
        // Of the sponsored entries, pick the one with the lowest amount
        // (cheapest for the payer). `min_by_key` keeps the first of equal
        // amounts, so ties follow the server's order. An amount that does not
        // parse sorts last, and params_from_requirements reports it if chosen.
        let requirements = payable
            .filter(|r| r.extra.are_fees_sponsored)
            .min_by_key(|r| r.amount.parse::<i128>().unwrap_or(i128::MAX))
            .cloned()
            .ok_or(X402Error::UnsponsoredFeesUnsupported)?;
        let params = self.params_from_requirements(&requirements, network_passphrase, payer)?;
        Ok((requirements, params))
    }

    /// Signs a credential for `requirements` and sends the payment-bearing
    /// `GET` to `url`, returning the response whatever its status. The caller
    /// decides how to interpret non-200 statuses.
    async fn send_paid(
        &self,
        url: &str,
        requirements: &PaymentRequirements,
        resource: Option<ResourceInfo>,
        signer: &dyn Signer,
        network_passphrase: &str,
        current_ledger: u32,
    ) -> Result<reqwest::Response, X402Error> {
        let mut params =
            self.params_from_requirements(requirements, network_passphrase, signer.address())?;
        // Half the allowance, in ledgers at the measured close time: see
        // `X402Client::ledger_close_estimate`.
        let ledger_timeout = self
            .ledger_close_estimate(current_ledger)
            .await
            .ledgers_within(requirements.max_timeout_seconds)
            .div_ceil(2);
        params.valid_until_ledger =
            current_ledger.saturating_add(u32::try_from(ledger_timeout).unwrap_or(u32::MAX));

        let unsigned = build_charge_entry(&params, self.credential_kind.clone())?;
        let signed = sign_entry(unsigned, signer, network_passphrase)?;
        let envelope = build_payment_transaction_envelope(&params, &signed)?;
        let transaction_xdr =
            envelope
                .to_xdr_base64(Limits::none())
                .map_err(|e| X402Error::XdrEncodingFailed {
                    reason: e.to_string(),
                })?;

        let payload = PaymentPayload {
            x402_version: 2,
            resource,
            accepted: requirements.clone(),
            payload: StellarPayload {
                transaction: transaction_xdr,
            },
            extensions: serde_json::Map::new(),
        };
        let header_value = encode_header_json(&payload)?;

        let response = self
            .http
            .get(url)
            .header(PAYMENT_SIGNATURE_HEADER, header_value)
            .send()
            .await
            .map_err(|e| X402Error::HttpRequestFailed {
                reason: e.to_string(),
            })?;
        if let Some((status, location)) = redirect_of(&response) {
            return Err(X402Error::RedirectRefusedAfterPayment { status, location });
        }
        Ok(response)
    }

    /// Performs the full x402 client flow against `url`:
    ///
    /// 1. `GET url`. A `200` is returned as-is (already paid, or free).
    /// 2. On `402`, decode `PAYMENT-REQUIRED` and verify its `resource.url`
    ///    names the URL actually requested (scheme, host, and path, compared
    ///    as documented on [`X402Client`]). A mismatch fails with
    ///    [`X402Error::ResourceUrlMismatch`] before anything is signed.
    /// 3. Pick the `exact`-on-Stellar entry matching `network_passphrase`,
    ///    and build+sign a charge entry via `sorocharge-signer` for
    ///    `signer` using the configured credential kind (default
    ///    [`CredentialKind::Legacy`], or [`CredentialKind::AddressV2`] via
    ///    [`with_credential_kind`](Self::with_credential_kind)). The spec
    ///    permits both and says recording-mode simulation still returns the
    ///    legacy arm as of Protocol 28, so legacy is the default.
    /// 4. Wrap the signed entry in a `TransactionEnvelope` and retry with
    ///    `PAYMENT-SIGNATURE` attached.
    ///
    /// `current_ledger` is the caller-supplied result of a `getLatestLedger`
    /// RPC call, used to compute the authorization entry's expiration per
    /// the spec's `currentLedger + ceil(maxTimeoutSeconds /
    /// estimatedLedgerSeconds)` formula, with half the allowance kept as a
    /// margin. The ledger close time is measured through the RPC client set
    /// with `with_rpc`, or taken as the spec's 5 s when there is none.
    /// Fetching it is left to the caller rather than done here so this
    /// method doesn't have to own an RPC client for a single read.
    ///
    /// # Errors
    ///
    /// See [`X402Error`] for the specific failure modes.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use sorocharge_signer::{parse_address, Signer};
    /// use sorocharge_x402::{SpendingPolicy, X402Client};
    ///
    /// # async fn demo(signer: &dyn Signer, current_ledger: u32) -> Result<(), Box<dyn std::error::Error>> {
    /// // Pay at most 1 unit of this 7-decimal token per request.
    /// let token = parse_address("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")?;
    /// let client = X402Client::new(std::time::Duration::from_secs(10))?
    ///     .with_spending_policy(SpendingPolicy::deny_all().allow_asset(token, 10_000_000));
    ///
    /// // `current_ledger` comes from a getLatestLedger Stellar RPC call; the
    /// // client uses it to derive the authorization entry's expiry.
    /// let response = client
    ///     .get_with_payment(
    ///         "https://api.example.com/paid-resource",
    ///         signer,
    ///         "Test SDF Network ; September 2015",
    ///         current_ledger,
    ///     )
    ///     .await?;
    /// println!("resource responded with {}", response.status());
    /// # Ok(())
    /// # }
    /// ```
    /// Starts a payment-capable request with any HTTP method. Chain
    /// [`PaymentRequestBuilder::header`], [`PaymentRequestBuilder::body`] (or
    /// [`PaymentRequestBuilder::reqwest_body`]), and finish with
    /// [`PaymentRequestBuilder::send_with_payment`].
    pub fn request(
        &self,
        method: reqwest::Method,
        url: impl Into<String>,
    ) -> PaymentRequestBuilder<'_> {
        PaymentRequestBuilder {
            client: self,
            method,
            url: url.into(),
            headers: HeaderMap::new(),
            body: None,
        }
    }

    /// The ledger close time `maxTimeoutSeconds` is converted into ledgers
    /// with: measured through the configured RPC (cached; see
    /// [`LedgerCloseEstimator`]), or the spec's 5 s when no RPC is
    /// configured or the measurement fails. The facilitator re-derives its
    /// bound from its own measurement, so the payer still keeps only half
    /// the allowance: the two are taken at different moments, and a shorter
    /// authorization is also less exposed.
    async fn ledger_close_estimate(&self, current_ledger: u32) -> LedgerCloseEstimate {
        match &self.rpc {
            Some(rpc) => {
                self.ledger_close
                    .estimate(rpc, current_ledger, LEDGER_CLOSE_RPC_TIMEOUT)
                    .await
            }
            None => LedgerCloseEstimate::FALLBACK,
        }
    }

    /// Convenience wrapper for a plain `GET` request. Use
    /// [`X402Client::request`] to send any other method/body and to receive
    /// the decoded `PAYMENT-RESPONSE` settlement header alongside the
    /// response.
    pub async fn get_with_payment(
        &self,
        url: &str,
        signer: &dyn Signer,
        network_passphrase: &str,
        current_ledger: u32,
    ) -> Result<reqwest::Response, X402Error> {
        let paid = self
            .request(reqwest::Method::GET, url)
            .send_with_payment(signer, network_passphrase, current_ledger)
            .await?;
        Ok(paid.response)
    }

    /// [`X402Client::get_with_payment`], with the current ledger read from
    /// the RPC endpoint set by [`X402Client::with_rpc`]. The entry's expiry
    /// is derived from that ledger, so a stale ledger can never be passed in
    /// by mistake.
    ///
    /// # Errors
    ///
    /// [`X402Error::RpcFailed`] if no RPC endpoint was set or
    /// `getLatestLedger` fails; nothing is requested or signed then. Any
    /// error [`X402Client::get_with_payment`] returns, otherwise.
    pub async fn get_with_payment_at_latest_ledger(
        &self,
        url: &str,
        signer: &dyn Signer,
        network_passphrase: &str,
    ) -> Result<reqwest::Response, X402Error> {
        let Some(rpc) = &self.rpc else {
            return Err(X402Error::RpcFailed {
                reason: "no RPC endpoint configured: call X402Client::with_rpc first, or pass \
                         the ledger to get_with_payment"
                    .to_string(),
            });
        };
        let current_ledger = rpc
            .get_latest_ledger()
            .await
            .map_err(|e| X402Error::RpcFailed {
                reason: format!("getLatestLedger: {e}"),
            })?
            .sequence;
        self.get_with_payment(url, signer, network_passphrase, current_ledger)
            .await
    }

    async fn execute_payment_request(
        &self,
        request: PaymentRequestBuilder<'_>,
        signer: &dyn Signer,
        network_passphrase: &str,
        current_ledger: u32,
    ) -> Result<PaymentResponse, X402Error> {
        let PaymentRequestBuilder {
            method,
            url,
            headers,
            body,
            ..
        } = request;

        // Retry transport failures only for a plain GET probe. Anything with
        // a custom method, headers or body is sent exactly once before payment,
        // so a non-idempotent request is never replayed blindly.
        let first = if method == reqwest::Method::GET && headers.is_empty() && body.is_none() {
            retry_get(&self.http, &url, |reason| X402Error::HttpRequestFailed {
                reason,
            })
            .await?
        } else {
            let mut builder = self.http.request(method.clone(), &url);
            builder = builder.headers(headers.clone());
            if let Some(bytes) = &body {
                builder = builder.body(bytes.clone());
            }
            builder
                .send()
                .await
                .map_err(|e| X402Error::HttpRequestFailed {
                    reason: e.to_string(),
                })?
        };

        if first.status() == reqwest::StatusCode::OK {
            let settlement = parse_payment_response(&first);
            return Ok(PaymentResponse {
                response: first,
                settlement,
            });
        }
        if let Some((status, location)) = redirect_of(&first) {
            // Not followed: the 402 this client pays must come from the
            // origin the caller named. Nothing has been signed yet.
            return Err(X402Error::RedirectRefused { status, location });
        }
        if first.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            // Anything other than 200 / 402 on the unpaid request — including
            // a 5xx, which `retry_get` returns as-is rather than retrying —
            // is a status this client cannot continue from. Nothing has been
            // signed yet, so this is safe for the caller to retry.
            return Err(X402Error::UnexpectedStatus {
                status: first.status().as_u16(),
            });
        }

        let header_value = first
            .headers()
            .get(PAYMENT_REQUIRED_HEADER)
            .ok_or(X402Error::MissingPaymentRequiredHeader)?
            .to_str()
            .map_err(|e| X402Error::InvalidPaymentRequired {
                reason: format!("header value is not visible ASCII: {e}"),
            })?;
        let payment_required = decode_header_json::<PaymentRequired>(header_value)
            .map_err(|reason| X402Error::InvalidPaymentRequired { reason })?;
        // This client implements x402 version 2 only (issue #473).
        if payment_required.x402_version != 2 {
            return Err(X402Error::InvalidPaymentRequired {
                reason: format!(
                    "unsupported x402Version {}: this client implements version 2 only",
                    payment_required.x402_version
                ),
            });
        }

        // Refuse to pay for a resource other than the one requested. This
        // runs before any terms are selected or anything is signed.
        Self::verify_resource_url(&url, &payment_required.resource.url)?;

        let (requirements, mut params) = self.select_requirements_and_params(
            &payment_required,
            network_passphrase,
            signer.address(),
        )?;

        // Half the allowance, in ledgers at the measured close time: see
        // `X402Client::ledger_close_estimate`.
        let ledger_timeout = self
            .ledger_close_estimate(current_ledger)
            .await
            .ledgers_within(requirements.max_timeout_seconds)
            .div_ceil(2);
        params.valid_until_ledger =
            current_ledger.saturating_add(u32::try_from(ledger_timeout).unwrap_or(u32::MAX));

        let unsigned = build_charge_entry(&params, self.credential_kind.clone())?;
        let signed = sign_entry(unsigned, signer, network_passphrase)?;
        let envelope = build_payment_transaction_envelope(&params, &signed)?;
        let transaction_xdr =
            envelope
                .to_xdr_base64(Limits::none())
                .map_err(|e| X402Error::XdrEncodingFailed {
                    reason: e.to_string(),
                })?;

        let payload = PaymentPayload {
            x402_version: 2,
            resource: Some(payment_required.resource.clone()),
            accepted: requirements,
            payload: StellarPayload {
                transaction: transaction_xdr,
            },
            extensions: serde_json::Map::new(),
        };
        let header_value = encode_header_json(&payload)?;

        let mut paid_headers = headers;
        paid_headers.insert(
            HeaderName::from_static("payment-signature"),
            HeaderValue::from_str(&header_value).map_err(|e| X402Error::InvalidPaymentPayload {
                reason: format!("encoding PAYMENT-SIGNATURE header: {e}"),
            })?,
        );
        let mut second_builder = self.http.request(method, &url);
        second_builder = second_builder.headers(paid_headers);
        if let Some(bytes) = &body {
            second_builder = second_builder.body(bytes.clone());
        }
        let second = second_builder
            .send()
            .await
            .map_err(|e| X402Error::HttpRequestFailed {
                reason: e.to_string(),
            })?;

        if let Some((status, location)) = redirect_of(&second) {
            // The credential reached only the requested origin; the redirect
            // is not followed, so it is never sent anywhere else.
            return Err(X402Error::RedirectRefusedAfterPayment { status, location });
        }
        if second.status() != reqwest::StatusCode::OK {
            // The signed credential has been sent; the server may have
            // settled it before answering non-200. Surface that distinctly,
            // and — when the server explains itself via its own
            // PAYMENT-REQUIRED header — carry that reason back too, so the
            // caller can tell an expired-or-insufficient rejection (safe to
            // retry with a fresh payment) apart from one that is pointless
            // to retry.
            return Err(unexpected_status_after_payment(second).await);
        }
        let settlement = parse_payment_response(&second);
        Ok(PaymentResponse {
            response: second,
            settlement,
        })
    }

    /// Performs the paid `GET` directly using caller-known
    /// [`PaymentRequirements`], skipping the unpaid `402` probe.
    ///
    /// The supplied requirements pass the same policy checks as terms from a
    /// `402` (`exact` scheme, matching network, sponsored fees, valid asset /
    /// `payTo` addresses, positive base-unit amount) before anything is
    /// signed. They are not trusted just because the caller cached them.
    ///
    /// If the server answers `402` anyway, its terms have changed: this
    /// method falls back to the normal [`get_with_payment`](Self::get_with_payment)
    /// flow exactly once. A `402` means the first signed credential was not
    /// accepted, so the fallback pays at most once. Any other non-`200`
    /// status is reported as [`X402Error::UnexpectedStatusAfterPayment`],
    /// because a credential has already been sent.
    ///
    /// `current_ledger` has the same meaning as in
    /// [`get_with_payment`](Self::get_with_payment).
    ///
    /// # Errors
    ///
    /// See [`X402Error`] for the specific failure modes.
    pub async fn get_with_known_requirements(
        &self,
        url: &str,
        requirements: &PaymentRequirements,
        signer: &dyn Signer,
        network_passphrase: &str,
        current_ledger: u32,
    ) -> Result<reqwest::Response, X402Error> {
        let response = self
            .send_paid(
                url,
                requirements,
                Some(ResourceInfo {
                    url: url.to_string(),
                    description: None,
                    mime_type: None,
                }),
                signer,
                network_passphrase,
                current_ledger,
            )
            .await?;

        if response.status() == reqwest::StatusCode::OK {
            return Ok(response);
        }
        if response.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
            // Requirements changed. The server did not accept the credential
            // above, so fall back to the normal probe-and-sign flow once.
            return self
                .get_with_payment(url, signer, network_passphrase, current_ledger)
                .await;
        }
        Err(unexpected_status_after_payment(response).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use stellar_xdr::{
        HostFunction, MuxedAccount, OperationBody, ReadXdr, SorobanCredentials,
        TransactionEnvelope, Uint256,
    };

    use crate::test_util::{transfer_event_xdr, MockResource, MockRpc, TestSigner};
    use crate::types::{ResourceInfo, SettlementResponse, StellarExtra, VerifyRequest};
    use crate::{Facilitator, FacilitatorConfig};
    use sorocharge_signer::{Address, PolicyViolation};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    const NETWORK: &str = "Test SDF Network ; September 2015";
    const ASSET: &str = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
    const PAY_TO: &str = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";

    /// A client that pays whatever the mock server asks. These tests exercise
    /// the protocol flow, not the spending policy, which has its own tests
    /// (`spending_policy_*`) that use real limits.
    fn permissive_client() -> X402Client {
        X402Client::new(Duration::from_secs(5))
            .expect("client")
            .with_spending_policy(SpendingPolicy::permissive())
    }

    fn payment_required(network: &str) -> PaymentRequired {
        PaymentRequired {
            x402_version: 2,
            error: None,
            resource: ResourceInfo {
                url: "http://127.0.0.1/resource".to_string(),
                description: None,
                mime_type: None,
            },
            accepts: vec![PaymentRequirements {
                scheme: "exact".to_string(),
                network: network.to_string(),
                amount: "42000000".to_string(),
                asset: ASSET.to_string(),
                pay_to: PAY_TO.to_string(),
                max_timeout_seconds: 60,
                extra: StellarExtra {
                    are_fees_sponsored: true,
                },
            }],
            extensions: serde_json::Map::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_to_sign_when_only_unsponsored_terms_are_offered() {
        let mut terms = payment_required("stellar:testnet");
        terms.accepts[0].extra.are_fees_sponsored = false;
        let resource = MockResource::spawn(terms).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;
        assert!(
            matches!(result, Err(X402Error::UnsponsoredFeesUnsupported)),
            "got {result:?}"
        );
        assert_eq!(resource.request_count(), 1, "no credential may be sent");
    }

    #[test]
    fn prefers_a_sponsored_entry_over_an_earlier_unsponsored_one() {
        let mut terms = payment_required("stellar:testnet");
        let mut unsponsored = terms.accepts[0].clone();
        unsponsored.extra.are_fees_sponsored = false;
        terms.accepts.insert(0, unsponsored);
        let payer = TestSigner::from_seed([0x55; 32]).address();

        let (selected, _) = permissive_client()
            .select_requirements_and_params(&terms, NETWORK, payer)
            .expect("the sponsored entry is payable");
        assert!(selected.extra.are_fees_sponsored);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn returns_200_and_retries_with_a_payment_signature() {
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await
            .expect("payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(resource.request_count(), 2);

        let signature = resource.captured_signature();
        let bytes = BASE64
            .decode(signature.trim())
            .expect("base64-decode the header");
        let payload: PaymentPayload = serde_json::from_slice(&bytes).expect("decode the payload");
        assert_eq!(payload.x402_version, 2);
        assert_eq!(payload.accepted.network, "stellar:testnet");
        assert_eq!(payload.accepted.amount, "42000000");

        let envelope =
            TransactionEnvelope::from_xdr_base64(&payload.payload.transaction, Limits::none())
                .expect("decode the payment envelope");
        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("expected a v1 envelope");
        };
        assert_eq!(
            v1.tx.source_account,
            MuxedAccount::Ed25519(Uint256([0u8; 32]))
        );
        let [operation] = v1.tx.operations.as_slice() else {
            panic!("expected exactly one operation");
        };
        let OperationBody::InvokeHostFunction(invoke) = &operation.body else {
            panic!("expected an invokeHostFunction operation");
        };
        assert!(matches!(
            invoke.host_function,
            HostFunction::InvokeContract(_)
        ));
        let [auth_entry] = invoke.auth.as_slice() else {
            panic!("expected exactly one authorization entry");
        };
        assert!(matches!(
            auth_entry.credentials,
            SorobanCredentials::Address(_)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_payment_required_header_that_does_not_decode() {
        async fn handler(
            axum::extract::State(value): axum::extract::State<String>,
        ) -> axum::response::Response {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                super::PAYMENT_REQUIRED_HEADER,
                axum::http::HeaderValue::from_str(&value).expect("header value"),
            );
            axum::response::IntoResponse::into_response((
                axum::http::StatusCode::PAYMENT_REQUIRED,
                headers,
            ))
        }

        async fn spawn_with_header(value: &str) -> String {
            let router = axum::Router::new()
                .route("/resource", axum::routing::get(handler))
                .with_state(value.to_string());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind an ephemeral localhost port");
            let addr = listener.local_addr().expect("read the bound address");
            tokio::spawn(async move {
                axum::serve(listener, router).await.expect("mock server");
            });
            format!("http://{addr}/resource")
        }

        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        // Not base64 at all.
        let url = spawn_with_header("!!!not-base64!!!").await;
        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;
        assert!(
            matches!(result, Err(X402Error::InvalidPaymentRequired { .. })),
            "expected InvalidPaymentRequired for a non-base64 header, got {result:?}"
        );

        // Valid base64, but not JSON.
        let not_json = BASE64.encode(b"this is not json");
        let url = spawn_with_header(&not_json).await;
        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;
        assert!(
            matches!(result, Err(X402Error::InvalidPaymentRequired { .. })),
            "expected InvalidPaymentRequired for a non-JSON header, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_when_no_accepts_entry_matches_the_scheme() {
        let mut required = payment_required("stellar:testnet");
        required.accepts[0].scheme = "upfront".to_string();
        let resource = MockResource::spawn(required).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;

        assert!(
            matches!(result, Err(X402Error::NoAcceptablePaymentRequirements)),
            "expected NoAcceptablePaymentRequirements, got {result:?}"
        );
        assert_eq!(resource.request_count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_when_no_accepts_entry_matches_the_network() {
        let resource = MockResource::spawn(payment_required("stellar:pubnet")).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;

        assert!(
            matches!(result, Err(X402Error::NoAcceptablePaymentRequirements)),
            "expected NoAcceptablePaymentRequirements, got {result:?}"
        );
        assert_eq!(resource.request_count(), 1);
    }

    /// Serves `router` on an ephemeral localhost port and returns the URL of
    /// its `/resource` route.
    async fn spawn_router(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind an ephemeral localhost port");
        let addr = listener.local_addr().expect("read the bound address");
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("mock server");
        });
        format!("http://{addr}/resource")
    }

    /// A resource that answers the unpaid request with a valid 402
    /// challenge and the payment-bearing retry with `paid_status`. When
    /// `rejection_reason` is `Some`, the paid retry also carries a
    /// `PAYMENT-REQUIRED` header whose `error` field is that reason;
    /// otherwise the paid retry carries no such header, with `paid_body` as
    /// its response body.
    async fn spawn_resource_answering_paid_retry_with(
        required: PaymentRequired,
        paid_status: axum::http::StatusCode,
        rejection_reason: Option<&str>,
        paid_body: &str,
    ) -> String {
        let encoded = BASE64.encode(serde_json::to_vec(&required).expect("serialize"));
        let rejection_header = rejection_reason.map(|reason| {
            let mut rejected = required.clone();
            rejected.error = Some(reason.to_string());
            BASE64.encode(serde_json::to_vec(&rejected).expect("serialize"))
        });
        let paid_body = paid_body.to_string();
        let handler = move |headers: axum::http::HeaderMap| {
            let encoded = encoded.clone();
            let rejection_header = rejection_header.clone();
            let paid_body = paid_body.clone();
            async move {
                if headers.contains_key(super::PAYMENT_SIGNATURE_HEADER) {
                    let mut out = axum::http::HeaderMap::new();
                    if let Some(rejection_header) = rejection_header {
                        out.insert(
                            super::PAYMENT_REQUIRED_HEADER,
                            axum::http::HeaderValue::from_str(&rejection_header)
                                .expect("header value"),
                        );
                    }
                    return axum::response::IntoResponse::into_response((
                        paid_status,
                        out,
                        paid_body,
                    ));
                }
                let mut out = axum::http::HeaderMap::new();
                out.insert(
                    super::PAYMENT_REQUIRED_HEADER,
                    axum::http::HeaderValue::from_str(&encoded).expect("header value"),
                );
                axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::PAYMENT_REQUIRED,
                    out,
                ))
            }
        };
        spawn_router(axum::Router::new().route("/resource", axum::routing::get(handler))).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unexpected_status_on_the_unpaid_request_is_unexpected_status() {
        for status in [
            axum::http::StatusCode::NOT_FOUND,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let url = spawn_router(axum::Router::new().route(
                "/resource",
                axum::routing::get(move || async move { status }),
            ))
            .await;
            let client = permissive_client();
            let signer = TestSigner::from_seed([0x55; 32]);

            let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

            assert_eq!(
                result.err(),
                Some(X402Error::UnexpectedStatus {
                    status: status.as_u16()
                }),
                "unpaid request answered {status}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_200_on_the_paid_retry_is_unexpected_status_after_payment() {
        // A 402 on the retry (credential rejected) contradicts
        // UnexpectedStatus's "neither 402 nor 200" contract, and a 5xx on the
        // retry is ambiguous about settlement; both must be distinguishable
        // from a failure before anything was signed.
        for status in [
            axum::http::StatusCode::PAYMENT_REQUIRED,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let url = spawn_resource_answering_paid_retry_with(
                payment_required("stellar:testnet"),
                status,
                None,
                "",
            )
            .await;
            let client = permissive_client();
            let signer = TestSigner::from_seed([0x55; 32]);

            let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

            assert_eq!(
                result.err(),
                Some(X402Error::UnexpectedStatusAfterPayment {
                    status: status.as_u16(),
                    reason: None,
                    body: None,
                }),
                "paid retry answered {status} with no PAYMENT-REQUIRED header and an empty body"
            );
        }
    }

    /// Issue #408: when the paid retry's `402` carries a `PAYMENT-REQUIRED`
    /// header with an `error` field, that reason must be decoded into
    /// `UnexpectedStatusAfterPayment::reason` — not thrown away in favor of
    /// a bare status code.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_402_with_an_error_reason_on_the_paid_retry_carries_the_reason() {
        let url = spawn_resource_answering_paid_retry_with(
            payment_required("stellar:testnet"),
            axum::http::StatusCode::PAYMENT_REQUIRED,
            Some("authorization entry expired"),
            "",
        )
        .await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

        assert_eq!(
            result.err(),
            Some(X402Error::UnexpectedStatusAfterPayment {
                status: axum::http::StatusCode::PAYMENT_REQUIRED.as_u16(),
                reason: Some("authorization entry expired".to_string()),
                body: None,
            }),
            "expected the server's PAYMENT-REQUIRED error reason to be carried back"
        );
    }

    /// Issue #408: a paid retry rejected with no `PAYMENT-REQUIRED` header
    /// (or an undecodable one) still has to leave the caller something to
    /// debug with, bounded in size — the response body, when present.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_402_without_an_error_reason_on_the_paid_retry_carries_the_body() {
        let url = spawn_resource_answering_paid_retry_with(
            payment_required("stellar:testnet"),
            axum::http::StatusCode::PAYMENT_REQUIRED,
            None,
            "insufficient funds",
        )
        .await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

        assert_eq!(
            result.err(),
            Some(X402Error::UnexpectedStatusAfterPayment {
                status: axum::http::StatusCode::PAYMENT_REQUIRED.as_u16(),
                reason: None,
                body: Some("insufficient funds".to_string()),
            }),
            "expected the response body to be carried back when no reason could be decoded"
        );
    }

    /// Issue #408: a `500` on the paid retry (no `PAYMENT-REQUIRED` header
    /// at all) is the plain "neither header" case covered above, but this
    /// pins it explicitly for the exact status the issue names.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_500_on_the_paid_retry_carries_its_body() {
        let url = spawn_resource_answering_paid_retry_with(
            payment_required("stellar:testnet"),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            None,
            "internal error",
        )
        .await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

        assert_eq!(
            result.err(),
            Some(X402Error::UnexpectedStatusAfterPayment {
                status: axum::http::StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                reason: None,
                body: Some("internal error".to_string()),
            }),
            "expected the 500's body to be carried back"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_402_without_a_payment_required_header_is_missing_header() {
        let url = spawn_router(axum::Router::new().route(
            "/resource",
            axum::routing::get(|| async { axum::http::StatusCode::PAYMENT_REQUIRED }),
        ))
        .await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

        assert_eq!(result.err(), Some(X402Error::MissingPaymentRequiredHeader));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_ascii_payment_required_header_is_invalid_payment_required() {
        let url = spawn_router(axum::Router::new().route(
            "/resource",
            axum::routing::get(|| async {
                let mut out = axum::http::HeaderMap::new();
                out.insert(
                    super::PAYMENT_REQUIRED_HEADER,
                    axum::http::HeaderValue::from_bytes(b"\xffnot-ascii")
                        .expect("obs-text is a legal header value"),
                );
                axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::PAYMENT_REQUIRED,
                    out,
                ))
            }),
        ))
        .await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client.get_with_payment(&url, &signer, NETWORK, 1_000).await;

        assert!(
            matches!(result, Err(X402Error::InvalidPaymentRequired { .. })),
            "expected InvalidPaymentRequired for a non-ASCII header, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_selected_terms_are_invalid_payment_required_and_nothing_is_sent() {
        type Mutator = fn(&mut PaymentRequirements);
        let cases: [(&str, Mutator); 5] = [
            ("non-address asset", |r| {
                r.asset = "not-an-address".to_string()
            }),
            ("non-address payTo", |r| {
                r.pay_to = "not-an-address".to_string()
            }),
            ("non-integer amount", |r| r.amount = "1.5".to_string()),
            ("negative amount", |r| r.amount = "-42000000".to_string()),
            ("zero amount", |r| r.amount = "0".to_string()),
        ];
        for (label, mutate) in cases {
            let mut required = payment_required("stellar:testnet");
            mutate(&mut required.accepts[0]);
            let resource = MockResource::spawn(required).await;
            let client = permissive_client();
            let signer = TestSigner::from_seed([0x55; 32]);

            let result = client
                .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
                .await;

            assert!(
                matches!(result, Err(X402Error::InvalidPaymentRequired { .. })),
                "{label}: expected InvalidPaymentRequired, got {result:?}"
            );
            assert_eq!(
                resource.request_count(),
                1,
                "{label}: no payment-bearing retry may be sent"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepts_a_402_whose_resource_url_matches_scheme_host_and_path() {
        // The mock serves on an ephemeral port, while the challenge names
        // `http://127.0.0.1/resource`: the documented normalisation ignores
        // the port and compares scheme, host, and path.
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await
            .expect("matching resource url must be accepted");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(resource.request_count(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_to_pay_when_the_402_names_a_different_path() {
        let mut terms = payment_required("stellar:testnet");
        terms.resource.url = "http://127.0.0.1/other".to_string();
        let resource = MockResource::spawn(terms).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;
        assert!(
            matches!(result, Err(X402Error::ResourceUrlMismatch { .. })),
            "expected ResourceUrlMismatch, got {result:?}"
        );
        assert_eq!(
            resource.request_count(),
            1,
            "nothing may be signed or sent after a resource mismatch"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_to_pay_when_the_402_names_a_different_host() {
        let mut terms = payment_required("stellar:testnet");
        terms.resource.url = "http://example.com/resource".to_string();
        let resource = MockResource::spawn(terms).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;
        assert!(
            matches!(result, Err(X402Error::ResourceUrlMismatch { .. })),
            "expected ResourceUrlMismatch, got {result:?}"
        );
        assert_eq!(
            resource.request_count(),
            1,
            "nothing may be signed or sent after a resource mismatch"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pays_directly_with_known_requirements_skipping_the_unpaid_probe() {
        let terms = payment_required("stellar:testnet");
        let resource = MockResource::spawn(terms.clone()).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_known_requirements(&resource.url, &terms.accepts[0], &signer, NETWORK, 1_000)
            .await
            .expect("direct payment");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resource.request_count(),
            1,
            "known requirements must skip the unpaid probe"
        );
        let bytes = BASE64
            .decode(resource.captured_signature().trim())
            .expect("decode the header");
        let payload: PaymentPayload = serde_json::from_slice(&bytes).expect("decode payload");
        assert_eq!(payload.accepted.amount, "42000000");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn known_requirements_still_pass_policy_and_never_send_when_rejected() {
        type Mutator = fn(&mut PaymentRequirements);
        type ErrorCheck = fn(&X402Error) -> bool;
        let cases: [(&str, Mutator, ErrorCheck); 5] = [
            (
                "unsponsored",
                |r| r.extra.are_fees_sponsored = false,
                |e| matches!(e, X402Error::UnsponsoredFeesUnsupported),
            ),
            (
                "negative amount",
                |r| r.amount = "-42000000".to_string(),
                |e| matches!(e, X402Error::InvalidPaymentRequired { .. }),
            ),
            (
                "non-address asset",
                |r| r.asset = "not-an-address".to_string(),
                |e| matches!(e, X402Error::InvalidPaymentRequired { .. }),
            ),
            (
                "non-address payTo",
                |r| r.pay_to = "not-an-address".to_string(),
                |e| matches!(e, X402Error::InvalidPaymentRequired { .. }),
            ),
            (
                "wrong network",
                |r| r.network = "stellar:pubnet".to_string(),
                |e| matches!(e, X402Error::NoAcceptablePaymentRequirements),
            ),
        ];
        for (label, mutate, is_expected) in cases {
            let terms = payment_required("stellar:testnet");
            let resource = MockResource::spawn(terms.clone()).await;
            let mut requirements = terms.accepts[0].clone();
            mutate(&mut requirements);
            let client = permissive_client();
            let signer = TestSigner::from_seed([0x55; 32]);

            let result = client
                .get_with_known_requirements(&resource.url, &requirements, &signer, NETWORK, 1_000)
                .await;
            match result {
                Err(e) => assert!(is_expected(&e), "{label}: wrong error variant: {e:?}"),
                Ok(_) => panic!("{label}: cached requirements violating policy must be rejected"),
            }
            assert_eq!(
                resource.request_count(),
                0,
                "{label}: nothing may be sent when policy rejects the requirements"
            );
        }
    }

    /// A mock resource whose current price is fixed: it answers `200` only
    /// when the presented credential pays the current amount, and `402` with
    /// the current `PAYMENT-REQUIRED` otherwise.
    struct StaleRequirementsState {
        encoded: String,
        current_amount: String,
        requests: AtomicU32,
        accepted: AtomicU32,
    }

    async fn stale_requirements_handler(
        axum::extract::State(state): axum::extract::State<Arc<StaleRequirementsState>>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response {
        state.requests.fetch_add(1, Ordering::SeqCst);
        let paid_current = headers
            .get(super::PAYMENT_SIGNATURE_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| BASE64.decode(value.trim()).ok())
            .and_then(|bytes| serde_json::from_slice::<PaymentPayload>(&bytes).ok())
            .is_some_and(|payload| payload.accepted.amount == state.current_amount);
        if paid_current {
            state.accepted.fetch_add(1, Ordering::SeqCst);
            return axum::response::IntoResponse::into_response(axum::http::StatusCode::OK);
        }
        let mut out = axum::http::HeaderMap::new();
        out.insert(
            super::PAYMENT_REQUIRED_HEADER,
            axum::http::HeaderValue::from_str(&state.encoded).expect("header value"),
        );
        axum::response::IntoResponse::into_response((axum::http::StatusCode::PAYMENT_REQUIRED, out))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_known_requirements_fall_back_to_the_normal_flow_once() {
        let current = payment_required("stellar:testnet");
        let mut stale = current.accepts[0].clone();
        stale.amount = "999".to_string();
        let state = Arc::new(StaleRequirementsState {
            encoded: BASE64.encode(serde_json::to_vec(&current).expect("serialize")),
            current_amount: current.accepts[0].amount.clone(),
            requests: AtomicU32::new(0),
            accepted: AtomicU32::new(0),
        });
        let router = axum::Router::new()
            .route("/resource", axum::routing::get(stale_requirements_handler))
            .with_state(state.clone());
        let url = spawn_router(router).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_known_requirements(&url, &stale, &signer, NETWORK, 1_000)
            .await
            .expect("stale requirements must fall back and pay the current price");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            state.requests.load(Ordering::SeqCst),
            3,
            "paid stale attempt (402), unpaid probe (402), paid retry (200)"
        );
        assert_eq!(
            state.accepted.load(Ordering::SeqCst),
            1,
            "exactly one credential may be accepted"
        );
    }

    #[test]
    fn rejects_delegated_credentials_for_x402() {
        let client = permissive_client();
        let result = client.with_credential_kind(CredentialKind::Delegated { signers: vec![] });
        assert!(matches!(result, Err(X402Error::ForbiddenCredentialType)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pays_with_address_v2_and_the_facilitator_accepts_and_settles_it() {
        let current_ledger = 1_000;
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let client = permissive_client()
            .with_credential_kind(CredentialKind::AddressV2)
            .expect("AddressV2 is permitted by the spec");
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK, current_ledger)
            .await
            .expect("payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let bytes = BASE64
            .decode(resource.captured_signature().trim())
            .expect("decode the header");
        let payload: PaymentPayload = serde_json::from_slice(&bytes).expect("decode payload");

        let envelope =
            TransactionEnvelope::from_xdr_base64(&payload.payload.transaction, Limits::none())
                .expect("decode envelope");
        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("expected a v1 envelope");
        };
        let [operation] = v1.tx.operations.as_slice() else {
            panic!("expected exactly one operation");
        };
        let OperationBody::InvokeHostFunction(invoke) = &operation.body else {
            panic!("expected invokeHostFunction");
        };
        let [auth_entry] = invoke.auth.as_slice() else {
            panic!("expected exactly one authorization entry");
        };
        assert!(
            matches!(auth_entry.credentials, SorobanCredentials::AddressV2(_)),
            "expected an AddressV2 credential, got {:?}",
            auth_entry.credentials
        );

        let requirements = payload.accepted.clone();
        let payer = signer.address();
        let asset_contract: Address = requirements.asset.parse().expect("asset");
        let recipient: Address = requirements.pay_to.parse().expect("recipient");
        let amount: i128 = requirements.amount.parse().expect("amount");
        let event = transfer_event_xdr(&asset_contract, &payer, &recipient, amount);
        let rpc = MockRpc::spawn(current_ledger, 7, 100, vec![event]).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("facilitator");
        let verify_request = VerifyRequest {
            x402_version: 2,
            payment_payload: payload,
            payment_requirements: requirements,
        };

        let verified = facilitator.verify(&verify_request).await.expect("verify");
        assert!(
            verified.is_valid,
            "facilitator must accept AddressV2: {verified:?}"
        );
        let settled = facilitator.settle(&verify_request).await.expect("settle");
        assert!(settled.success, "settle must succeed: {settled:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unreachable_resource_is_http_request_failed() {
        // Bind then drop a listener so the port is (almost certainly) closed.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment(&format!("http://{addr}/resource"), &signer, NETWORK, 1_000)
            .await;

        assert!(
            matches!(result, Err(X402Error::HttpRequestFailed { .. })),
            "expected HttpRequestFailed, got {result:?}"
        );
    }

    fn encoded_settlement(settlement: &SettlementResponse) -> String {
        encode_header_json(settlement).expect("encode settlement response")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parses_a_present_payment_response_header_into_settlement() {
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let settlement = SettlementResponse {
            success: true,
            error_reason: None,
            payer: Some(PAY_TO.to_string()),
            transaction: "ab".repeat(32),
            network: "stellar:testnet".to_string(),
            amount: Some("42000000".to_string()),
            detail: None,
        };
        resource.set_payment_response_header(encoded_settlement(&settlement));
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let paid = client
            .request(reqwest::Method::GET, &resource.url)
            .send_with_payment(&signer, NETWORK, 1_000)
            .await
            .expect("payment flow");

        let decoded = paid
            .settlement
            .expect("the PAYMENT-RESPONSE header must decode")
            .expect("a present header yields Some(settlement)");
        assert!(decoded.success);
        assert_eq!(decoded.transaction, settlement.transaction);
        assert_eq!(decoded.network, "stellar:testnet");
        assert_eq!(decoded.payer.as_deref(), Some(PAY_TO));
        assert_eq!(decoded.amount.as_deref(), Some("42000000"));
        assert_eq!(
            paid.response.text().await.expect("response body"),
            "paid resource body\n"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_malformed_payment_response_header_is_distinct_and_keeps_the_response_body() {
        let malformed_values = ["!!!not-base64!!!".to_string(), BASE64.encode(b"not json")];
        for value in malformed_values {
            let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
            resource.set_payment_response_header(value);
            let client = permissive_client();
            let signer = TestSigner::from_seed([0x55; 32]);

            let paid = client
                .request(reqwest::Method::GET, &resource.url)
                .send_with_payment(&signer, NETWORK, 1_000)
                .await
                .expect("a malformed settlement header must not hide the response");

            match paid.settlement {
                Err(X402Error::InvalidPaymentResponse { reason }) => {
                    assert!(!reason.is_empty(), "the decode failure must be explained");
                }
                other => panic!("expected InvalidPaymentResponse, got {other:?}"),
            }
            assert_eq!(paid.response.status(), reqwest::StatusCode::OK);
            assert_eq!(
                paid.response.text().await.expect("response body"),
                "paid resource body\n"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_with_json_body_repeats_method_headers_and_body_on_the_paid_retry() {
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);
        let body = br#"{"model":"test","prompt":"hello"}"#.to_vec();

        let paid = client
            .request(reqwest::Method::POST, &resource.url)
            .header("content-type", "application/json")
            .expect("content-type is a valid header")
            .header("x-request-id", "req-42")
            .expect("request id is a valid header")
            .body(body.clone())
            .send_with_payment(&signer, NETWORK, 1_000)
            .await
            .expect("POST payment flow");

        assert_eq!(paid.response.status(), reqwest::StatusCode::OK);
        assert!(
            matches!(paid.settlement, Ok(None)),
            "an absent PAYMENT-RESPONSE header must decode as Ok(None)"
        );
        assert_eq!(resource.request_count(), 2);
        let requests = resource.requests();
        assert_eq!(requests.len(), 2);
        for (i, request) in requests.iter().enumerate() {
            assert_eq!(request.method, reqwest::Method::POST, "request {i} method");
            assert_eq!(
                request
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("application/json"),
                "request {i} content-type"
            );
            assert_eq!(
                request
                    .headers
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok()),
                Some("req-42"),
                "request {i} custom header"
            );
            assert_eq!(request.body, body, "request {i} body");
        }
        assert!(
            requests[0].headers.get(PAYMENT_SIGNATURE_HEADER).is_none(),
            "the unpaid probe must not carry a payment signature"
        );
        assert!(
            requests[1].headers.get(PAYMENT_SIGNATURE_HEADER).is_some(),
            "the paid retry must carry a payment signature"
        );
        assert_eq!(
            paid.response.text().await.expect("response body"),
            "paid resource body\n"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn streaming_request_bodies_are_rejected_explicitly() {
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let client = permissive_client();

        let stream = futures_util::stream::iter(vec![Ok::<Vec<u8>, std::io::Error>(
            b"streamed body".to_vec(),
        )]);
        let streaming = reqwest::Body::wrap_stream(stream);
        let result = client
            .request(reqwest::Method::POST, &resource.url)
            .reqwest_body(streaming);
        assert!(
            matches!(result, Err(X402Error::StreamingBodyNotSupported)),
            "a streaming body must be rejected before any request is sent"
        );
        assert_eq!(resource.request_count(), 0);

        let buffered = reqwest::Body::from(b"buffered body".to_vec());
        assert!(
            client
                .request(reqwest::Method::POST, &resource.url)
                .reqwest_body(buffered)
                .is_ok(),
            "a buffered reqwest::Body is accepted"
        );
    }

    // ---- Spending policy (#398) -------------------------------------------

    const OTHER_ASSET: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
    const OTHER_PAYEE: &str = "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7";

    fn addr(strkey: &str) -> Address {
        sorocharge_signer::parse_address(strkey).expect("valid test strkey")
    }

    fn client_with(policy: SpendingPolicy) -> X402Client {
        X402Client::new(Duration::from_secs(5))
            .expect("client")
            .with_spending_policy(policy)
    }

    /// Runs the full flow against a fresh mock resource offering the standard
    /// terms (42000000 base units of ASSET to PAY_TO), returning the result
    /// and how many requests the resource received.
    async fn pay_standard_terms(
        client: &X402Client,
    ) -> (Result<reqwest::Response, X402Error>, u32) {
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let signer = TestSigner::from_seed([0x55; 32]);
        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;
        (result, resource.request_count())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spending_policy_default_client_refuses_every_payment() {
        let client = X402Client::new(Duration::from_secs(5)).expect("client");
        let (result, requests) = pay_standard_terms(&client).await;
        assert_eq!(
            result.err(),
            Some(X402Error::SpendingPolicyViolation(
                PolicyViolation::AssetNotAllowed {
                    asset: ASSET.to_string()
                }
            ))
        );
        assert_eq!(requests, 1, "only the unpaid probe may reach the server");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spending_policy_refuses_an_amount_over_the_assets_maximum() {
        let client = client_with(SpendingPolicy::deny_all().allow_asset(addr(ASSET), 41_999_999));
        let (result, requests) = pay_standard_terms(&client).await;
        assert_eq!(
            result.err(),
            Some(X402Error::SpendingPolicyViolation(
                PolicyViolation::AmountOverLimit {
                    asset: ASSET.to_string(),
                    amount: 42_000_000,
                    max_per_payment: 41_999_999,
                }
            ))
        );
        assert_eq!(requests, 1, "nothing may be signed or sent over the limit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spending_policy_refuses_an_unlisted_asset() {
        let client =
            client_with(SpendingPolicy::deny_all().allow_asset(addr(OTHER_ASSET), i128::MAX));
        let (result, requests) = pay_standard_terms(&client).await;
        assert_eq!(
            result.err(),
            Some(X402Error::SpendingPolicyViolation(
                PolicyViolation::AssetNotAllowed {
                    asset: ASSET.to_string()
                }
            ))
        );
        assert_eq!(requests, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spending_policy_refuses_an_unlisted_recipient() {
        let client = client_with(
            SpendingPolicy::deny_all()
                .allow_asset(addr(ASSET), i128::MAX)
                .allow_recipient(addr(OTHER_PAYEE)),
        );
        let (result, requests) = pay_standard_terms(&client).await;
        assert_eq!(
            result.err(),
            Some(X402Error::SpendingPolicyViolation(
                PolicyViolation::RecipientNotAllowed {
                    recipient: PAY_TO.to_string()
                }
            ))
        );
        assert_eq!(requests, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spending_policy_pays_terms_within_every_limit() {
        // Exactly at the maximum, to an allowed recipient: paid.
        let client = client_with(
            SpendingPolicy::deny_all()
                .allow_asset(addr(ASSET), 42_000_000)
                .allow_recipient(addr(PAY_TO)),
        );
        let (result, requests) = pay_standard_terms(&client).await;
        assert_eq!(
            result.expect("terms within the policy are paid").status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(requests, 2, "the probe and the paid retry");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spending_policy_also_guards_caller_supplied_requirements() {
        let terms = payment_required("stellar:testnet");
        let resource = MockResource::spawn(terms.clone()).await;
        let client = client_with(SpendingPolicy::deny_all().allow_asset(addr(ASSET), 1));
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_known_requirements(&resource.url, &terms.accepts[0], &signer, NETWORK, 1_000)
            .await;
        assert!(
            matches!(
                result,
                Err(X402Error::SpendingPolicyViolation(
                    PolicyViolation::AmountOverLimit { .. }
                ))
            ),
            "got {result:?}"
        );
        assert_eq!(
            resource.request_count(),
            0,
            "cached terms over the limit send nothing at all"
        );
    }

    // ---- Redirects (#399) ---------------------------------------------------

    /// A second origin: `localhost` on its own port, where the resource under
    /// test is on `127.0.0.1`. It answers like a payable resource and counts
    /// every request and every `PAYMENT-SIGNATURE` it receives, so a redirect
    /// the client followed would show up here.
    struct OtherOrigin {
        url: String,
        requests: Arc<AtomicU32>,
        signatures: Arc<AtomicU32>,
    }

    async fn spawn_other_origin() -> OtherOrigin {
        let requests = Arc::new(AtomicU32::new(0));
        let signatures = Arc::new(AtomicU32::new(0));
        let encoded = BASE64
            .encode(serde_json::to_vec(&payment_required("stellar:testnet")).expect("serialize"));
        let (seen, signed) = (requests.clone(), signatures.clone());
        let handler = move |headers: axum::http::HeaderMap| {
            let encoded = encoded.clone();
            let (seen, signed) = (seen.clone(), signed.clone());
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                if headers.contains_key(super::PAYMENT_SIGNATURE_HEADER) {
                    signed.fetch_add(1, Ordering::SeqCst);
                    return axum::response::IntoResponse::into_response(axum::http::StatusCode::OK);
                }
                let mut out = axum::http::HeaderMap::new();
                out.insert(
                    super::PAYMENT_REQUIRED_HEADER,
                    axum::http::HeaderValue::from_str(&encoded).expect("header value"),
                );
                axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::PAYMENT_REQUIRED,
                    out,
                ))
            }
        };
        let listener = tokio::net::TcpListener::bind("localhost:0")
            .await
            .expect("bind an ephemeral localhost port");
        let port = listener
            .local_addr()
            .expect("read the bound address")
            .port();
        let router = axum::Router::new().route("/resource", axum::routing::any(handler));
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("mock server");
        });
        let origin = OtherOrigin {
            url: format!("http://localhost:{port}/resource"),
            requests,
            signatures,
        };
        // Control: the other origin is reachable, so zero requests below
        // means the client never went there, not that it could not.
        let probe = reqwest::get(&origin.url)
            .await
            .expect("other origin is reachable");
        assert_eq!(probe.status(), reqwest::StatusCode::PAYMENT_REQUIRED);
        assert_eq!(origin.requests.swap(0, Ordering::SeqCst), 1);
        origin
    }

    /// A resource on `127.0.0.1` that redirects with `status` to `location`:
    /// every request when `paid_only` is false, otherwise only the
    /// payment-bearing one (the unpaid probe gets the usual `402`).
    async fn spawn_redirecting_resource(
        status: axum::http::StatusCode,
        location: String,
        paid_only: bool,
    ) -> String {
        let encoded = BASE64
            .encode(serde_json::to_vec(&payment_required("stellar:testnet")).expect("serialize"));
        let handler = move |headers: axum::http::HeaderMap| {
            let (encoded, location) = (encoded.clone(), location.clone());
            async move {
                if !paid_only || headers.contains_key(super::PAYMENT_SIGNATURE_HEADER) {
                    let mut out = axum::http::HeaderMap::new();
                    out.insert(
                        axum::http::header::LOCATION,
                        axum::http::HeaderValue::from_str(&location).expect("location"),
                    );
                    return axum::response::IntoResponse::into_response((status, out));
                }
                let mut out = axum::http::HeaderMap::new();
                out.insert(
                    super::PAYMENT_REQUIRED_HEADER,
                    axum::http::HeaderValue::from_str(&encoded).expect("header value"),
                );
                axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::PAYMENT_REQUIRED,
                    out,
                ))
            }
        };
        spawn_router(axum::Router::new().route("/resource", axum::routing::any(handler))).await
    }

    const REDIRECTS: [axum::http::StatusCode; 5] = [
        axum::http::StatusCode::MOVED_PERMANENTLY,
        axum::http::StatusCode::FOUND,
        axum::http::StatusCode::SEE_OTHER,
        axum::http::StatusCode::TEMPORARY_REDIRECT,
        axum::http::StatusCode::PERMANENT_REDIRECT,
    ];

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirected_probe_is_refused_and_the_other_origin_is_never_asked() {
        let other = spawn_other_origin().await;
        let signer = TestSigner::from_seed([0x55; 32]);
        for status in REDIRECTS {
            let url = spawn_redirecting_resource(status, other.url.clone(), false).await;
            let result = permissive_client()
                .get_with_payment(&url, &signer, NETWORK, 1_000)
                .await;
            assert_eq!(
                result.err(),
                Some(X402Error::RedirectRefused {
                    status: status.as_u16(),
                    location: Some(other.url.clone()),
                }),
                "probe answered {status}"
            );
        }
        assert_eq!(
            other.requests.load(Ordering::SeqCst),
            0,
            "no 402 from another origin"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_same_origin_redirect_is_refused_too() {
        // Redirects are disabled outright, so the documented behaviour does
        // not depend on comparing origins.
        let url = spawn_redirecting_resource(
            axum::http::StatusCode::FOUND,
            "/elsewhere".to_string(),
            false,
        )
        .await;
        let signer = TestSigner::from_seed([0x55; 32]);
        let result = permissive_client()
            .get_with_payment(&url, &signer, NETWORK, 1_000)
            .await;
        assert_eq!(
            result.err(),
            Some(X402Error::RedirectRefused {
                status: 302,
                location: Some("/elsewhere".to_string()),
            })
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirected_paid_request_never_forwards_the_credential() {
        let other = spawn_other_origin().await;
        let signer = TestSigner::from_seed([0x55; 32]);
        for status in REDIRECTS {
            let url = spawn_redirecting_resource(status, other.url.clone(), true).await;
            let result = permissive_client()
                .get_with_payment(&url, &signer, NETWORK, 1_000)
                .await;
            assert_eq!(
                result.err(),
                Some(X402Error::RedirectRefusedAfterPayment {
                    status: status.as_u16(),
                    location: Some(other.url.clone()),
                }),
                "paid request answered {status}"
            );
        }
        assert_eq!(
            other.signatures.load(Ordering::SeqCst),
            0,
            "PAYMENT-SIGNATURE must never reach the other origin"
        );
        assert_eq!(other.requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirected_known_requirements_request_never_forwards_the_credential() {
        let other = spawn_other_origin().await;
        let url = spawn_redirecting_resource(
            axum::http::StatusCode::TEMPORARY_REDIRECT,
            other.url.clone(),
            false,
        )
        .await;
        let terms = payment_required("stellar:testnet");
        let signer = TestSigner::from_seed([0x55; 32]);
        let result = permissive_client()
            .get_with_known_requirements(&url, &terms.accepts[0], &signer, NETWORK, 1_000)
            .await;
        assert_eq!(
            result.err(),
            Some(X402Error::RedirectRefusedAfterPayment {
                status: 307,
                location: Some(other.url.clone()),
            })
        );
        assert_eq!(other.signatures.load(Ordering::SeqCst), 0);
        assert_eq!(other.requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn not_modified_is_an_unexpected_status_not_a_redirect() {
        let url = spawn_router(axum::Router::new().route(
            "/resource",
            axum::routing::get(|| async { axum::http::StatusCode::NOT_MODIFIED }),
        ))
        .await;
        let signer = TestSigner::from_seed([0x55; 32]);
        let result = permissive_client()
            .get_with_payment(&url, &signer, NETWORK, 1_000)
            .await;
        assert_eq!(
            result.err(),
            Some(X402Error::UnexpectedStatus { status: 304 })
        );
    }

    #[test]
    fn redirect_errors_explain_whether_anything_was_sent() {
        let before = X402Error::RedirectRefused {
            status: 302,
            location: Some("https://elsewhere.example/".to_string()),
        }
        .to_string();
        assert!(
            before.contains("nothing was signed") && before.contains("elsewhere.example"),
            "{before}"
        );
        let after = X402Error::RedirectRefusedAfterPayment {
            status: 307,
            location: None,
        }
        .to_string();
        assert!(after.contains("may have settled"), "{after}");
    }

    /// Without an RPC endpoint the latest-ledger variant refuses before
    /// any request is made or anything is signed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn latest_ledger_payment_without_rpc_sends_nothing() {
        let resource = MockResource::spawn(payment_required("stellar:testnet")).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let result = client
            .get_with_payment_at_latest_ledger(&resource.url, &signer, NETWORK)
            .await;

        assert!(
            matches!(result, Err(X402Error::RpcFailed { .. })),
            "got {result:?}"
        );
        assert_eq!(
            resource.request_count(),
            0,
            "nothing may be requested without a ledger"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn selects_cheapest_accepts_entry_among_matching_ones() {
        // Build a PaymentRequired with two matching entries at different prices.
        // The client must pick the cheaper one (amount=1000000), not the first (amount=42000000).
        let expensive = PaymentRequirements {
            scheme: "exact".to_string(),
            network: "stellar:testnet".to_string(),
            amount: "42000000".to_string(),
            asset: ASSET.to_string(),
            pay_to: PAY_TO.to_string(),
            max_timeout_seconds: 60,
            extra: StellarExtra {
                are_fees_sponsored: true,
            },
        };
        let cheap = PaymentRequirements {
            scheme: "exact".to_string(),
            network: "stellar:testnet".to_string(),
            amount: "1000000".to_string(),
            asset: ASSET.to_string(),
            pay_to: PAY_TO.to_string(),
            max_timeout_seconds: 60,
            extra: StellarExtra {
                are_fees_sponsored: true,
            },
        };
        let required = PaymentRequired {
            x402_version: 2,
            error: None,
            resource: crate::types::ResourceInfo {
                url: "http://127.0.0.1/resource".to_string(),
                description: None,
                mime_type: None,
            },
            accepts: vec![expensive, cheap],
            extensions: serde_json::Map::new(),
        };

        let resource = MockResource::spawn(required).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await
            .expect("payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let signature = resource.captured_signature();
        let bytes = BASE64.decode(signature.trim()).expect("base64-decode");
        let payload: PaymentPayload = serde_json::from_slice(&bytes).expect("decode payload");
        assert_eq!(
            payload.accepted.amount, "1000000",
            "client must pick the cheapest matching entry"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn selects_first_when_multiple_entries_have_equal_amounts() {
        // Two entries with the same price; the first should be chosen (stable tie-break).
        let first = PaymentRequirements {
            scheme: "exact".to_string(),
            network: "stellar:testnet".to_string(),
            amount: "5000000".to_string(),
            asset: ASSET.to_string(),
            pay_to: PAY_TO.to_string(),
            max_timeout_seconds: 60,
            extra: StellarExtra {
                are_fees_sponsored: true,
            },
        };
        let second = PaymentRequirements {
            scheme: "exact".to_string(),
            network: "stellar:testnet".to_string(),
            amount: "5000000".to_string(),
            asset: ASSET.to_string(),
            pay_to: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
            max_timeout_seconds: 60,
            extra: StellarExtra {
                are_fees_sponsored: true,
            },
        };
        let required = PaymentRequired {
            x402_version: 2,
            error: None,
            resource: crate::types::ResourceInfo {
                url: "http://127.0.0.1/resource".to_string(),
                description: None,
                mime_type: None,
            },
            accepts: vec![first, second],
            extensions: serde_json::Map::new(),
        };

        let resource = MockResource::spawn(required).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);

        let response = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await
            .expect("payment flow");
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let signature = resource.captured_signature();
        let bytes = BASE64.decode(signature.trim()).expect("base64-decode");
        let payload: PaymentPayload = serde_json::from_slice(&bytes).expect("decode payload");
        assert_eq!(
            payload.accepted.pay_to, PAY_TO,
            "when amounts are equal, the first matching entry must be chosen"
        );
    }

    // Issue #473: a PaymentRequired whose x402Version is not 2 is refused
    // before anything is signed or sent.
    async fn version_result(version: u32) -> (Result<reqwest::Response, X402Error>, u32) {
        let mut terms = payment_required("stellar:testnet");
        terms.x402_version = version;
        let resource = MockResource::spawn(terms).await;
        let client = permissive_client();
        let signer = TestSigner::from_seed([0x55; 32]);
        let result = client
            .get_with_payment(&resource.url, &signer, NETWORK, 1_000)
            .await;
        (result, resource.request_count())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_payment_required_with_x402_version_1_or_3() {
        for version in [1, 3] {
            let (result, requests) = version_result(version).await;
            assert!(
                matches!(result, Err(X402Error::InvalidPaymentRequired { .. })),
                "expected InvalidPaymentRequired for version {version}, got {result:?}"
            );
            assert_eq!(
                requests, 1,
                "no paid retry may be sent for version {version}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepts_payment_required_with_x402_version_2() {
        let (result, requests) = version_result(2).await;
        assert!(result.is_ok(), "version 2 must succeed, got {result:?}");
        assert_eq!(requests, 2);
    }
}
