use core::fmt;

use serde::Serialize;
use sorocharge_signer::{Address, SorochargeError};

/// HTTP response data retained when a response cannot be interpreted as a
/// payment receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MppResponseSnapshot {
    /// HTTP status code.
    pub status: u16,
    /// Response headers received from the resource server.
    pub headers: reqwest::header::HeaderMap,
    /// Response body bytes, if they could be read.
    pub body: Option<Vec<u8>>,
    /// Why the body could not be read, if the transport failed while reading it.
    pub body_read_error: Option<String>,
}

/// Every failure `sorocharge-mpp` can produce, on either the client or
/// server side. Each variant names one specific, actionable failure — no
/// bare `String` or `anyhow::Error` at this boundary, and no catch-all.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MppError {
    /// The underlying HTTP request itself failed.
    ///
    /// Audited return sites, all in `client.rs`: `retry_get`, when every
    /// attempt of the initial `GET` fails at the transport level (`reason`
    /// names the last attempt), and the paid retry in `get_with_payment`,
    /// when that request fails to send.
    HttpRequestFailed { reason: String },
    /// The HTTP client could not be constructed (e.g. a TLS backend problem).
    ///
    /// Returned by `MppClient::new` when `reqwest::Client::builder().build()`
    /// fails. A build failure is not a failed request — the client does not
    /// exist yet — so retrying on `HttpRequestFailed` would loop forever.
    HttpClientBuildFailed { reason: String },
    /// The initial, unpaid request responded with neither `402` nor `200`.
    ///
    /// A signed credential has not yet been built or sent when this is
    /// returned. Non-200 responses after the credential is sent use
    /// [`MppError::UnexpectedStatusAfterPayment`] instead.
    UnexpectedStatus { status: u16 },
    /// The paid retry responded with something other than `200`.
    ///
    /// The credential has already been sent, so the payment may have settled
    /// even when the response is an error (including `402`). Callers must not
    /// blindly retry payment without first confirming settlement. Any JSON
    /// problem details in the response are retained in `problem`.
    UnexpectedStatusAfterPayment {
        status: u16,
        problem: Option<serde_json::Value>,
    },
    /// A successful response carried a malformed `Payment-Receipt` header.
    ///
    /// The HTTP response status, headers, and body are retained so callers
    /// can inspect the successful response despite the receipt decoding
    /// failure.
    InvalidReceipt {
        reason: String,
        response: Box<MppResponseSnapshot>,
    },
    /// The caller's request body does not match the digest required by the
    /// payment challenge.
    DigestMismatch { expected: String, actual: String },
    /// The computed Content-Digest could not be represented as an HTTP header.
    InvalidRequestDigest { reason: String },
    /// A `402` response carried no `WWW-Authenticate: Payment` challenge.
    ///
    /// Audited: the only return site is `request_with_payment` in `client.rs`,
    /// when a `402` response has no `WWW-Authenticate` header at all. That
    /// matches this description. A `WWW-Authenticate` header that is present
    /// but does not use the `Payment` scheme is reported as
    /// [`MppError::InvalidChallenge`] by the header parser, not here.
    MissingChallenge,
    /// The `WWW-Authenticate` header's `Payment` auth-params did not parse,
    /// or omitted a required parameter (`id`, `realm`, `method`, `intent`,
    /// `request`).
    ///
    /// Audited return sites:
    /// - `header::parse_payment_auth_params`: the header does not start with
    ///   the `Payment` scheme, or an auth-param has no `=`. Matches.
    /// - `request_with_payment` in `client.rs`: the header value is not valid
    ///   visible ASCII, or `id` (missing or empty), `realm`, `method`,
    ///   `intent` or `request` is missing. Matches.
    /// - `settle_credential` in `server.rs`: the credential's echoed
    ///   challenge `request` does not decode, or does not equal the
    ///   challenge the server issued. A deliberate fold-in: the echoed
    ///   challenge is the same challenge, coming back from the client, and
    ///   an unusable or altered copy is rejected the same way.
    InvalidChallenge { reason: String },
    /// The challenge named a payment method other than `"stellar"`.
    ///
    /// Audited return sites, carrying the offending method as `method`:
    /// - `request_with_payment` in `client.rs`, when the `402` challenge's
    ///   `method` auth-param is not `"stellar"`.
    /// - `settle_credential` in `server.rs`, when the credential's echoed
    ///   `challenge.method` is not `"stellar"`.
    ///
    /// Both match the documented meaning; no mismatch found.
    UnsupportedMethod { method: String },
    /// The challenge named an intent other than `"charge"` (MPP
    /// session/channel mode, which uses a different signing primitive
    /// entirely, is explicitly out of scope for this crate).
    ///
    /// Call sites span `client.rs` and `server.rs`. All sites check conformance
    /// with the MPP specification for the supported intent.
    /// Audited for issue tracker; no mismatch found.
    UnsupportedIntent { intent: String },
    /// The challenge's `request` field did not base64url-decode to valid
    /// charge-request JSON.
    ///
    /// Returned by client challenge-parsing logic when the `request` parameter
    /// fails to decode or deserialize. Audited for issue #294; no mismatch found.
    InvalidChargeRequest { reason: String },
    /// JCS serialization failed when encoding a value to base64url.
    ///
    /// Returned by `encode_base64url_jcs` in `header.rs` for any caller:
    /// charge requests, credentials, and receipts. Using `InvalidChargeRequest`
    /// for all callers was misleading when encoding credentials or receipts.
    EncodingFailed { reason: String },
    /// A push-mode credential names a transaction the RPC has not seen yet
    /// (`getTransaction` returned `NOT_FOUND`). The payment may still land:
    /// retry the same credential shortly instead of asking for a new payment
    /// (issue #462).
    TransactionNotLandedYet { transaction_hash: String },
    /// A pull-mode credential's `source` DID does not name the challenge's
    /// network and the account that signed the auth entry. `payer` is the
    /// DID that would have matched. The spec makes `source` optional, so it
    /// is only checked when present (issue #460).
    PayerSourceMismatch { source: String, payer: String },
    /// A network identifier this crate does not have a CAIP-2 mapping for.
    ///
    /// Returned by `caip2_for_passphrase` in `network.rs` when given a network
    /// passphrase other than mainnet's or testnet's. All call sites check
    /// network identifier validity against supported CAIP-2 mappings.
    /// Audited for issue #309; no mismatch found.
    UnsupportedNetwork { network: String },
    /// The challenge has already passed its `expires` timestamp.
    ///
    /// Audited across `client.rs` and `server.rs`; every call site strictly checks
    /// whether the current timestamp has passed the challenge's `expires` field.
    /// No mismatch found.
    ChallengeExpired,
    /// The simulated transaction fee (plus inclusion buffer) exceeds a
    /// configured ceiling.
    ///
    /// Returned by `MppClient` when the fee exceeds the payer's ceiling (the
    /// payer should not sign; the resource server may be buggy or malicious),
    /// and by `settle_pull_mode` in `server.rs` when a sponsored settlement's
    /// fee exceeds `MppServerConfig::max_transaction_fee_stroops`.
    FeeExceedsCeiling {
        fee_stroops: i64,
        ceiling_stroops: i64,
    },
    /// The transaction amount exceeds the payer's configured maximum.
    AmountExceedsMax { requested: i128, maximum: i128 },
    /// The transaction's asset contract is not in the payer's currency allowlist.
    CurrencyNotAllowed {
        asset: Address,
        allowed: Vec<Address>,
    },
    /// The transaction's recipient is not in the payer's recipient allowlist.
    RecipientNotAllowed {
        recipient: Address,
        allowed: Vec<Address>,
    },
    /// The `expires` field in a `WWW-Authenticate: Payment` challenge or
    /// credential could not be parsed as a valid RFC 3339 date.
    ///
    /// This variant ensures callers can distinguish a malformed `expires`
    /// from an absent one (which falls back to the default) from an explicitly
    /// expired one.
    MalformedExpires { reason: String },
    /// `sorocharge-signer` returned an error that this crate passes through
    /// unchanged, via `From<SorochargeError>` or the fallback arm in
    /// `network::caip2_for_passphrase`.
    ///
    /// Returned when:
    /// - building the charge authorization entry (`build_charge_entry`) fails
    ///   in `MppClient::request_with_payment`;
    /// - signing that entry (`sign_entry`) fails in the same method;
    /// - the [`Signer`](sorocharge_signer::Signer) fails to sign the outer
    ///   transaction hash, in `sign_transaction`. That runs for the
    ///   client's unsponsored (`feePayer: false`) transaction and for the
    ///   server's sponsored settlement transaction;
    /// - `sorocharge_signer::caip2_for_passphrase` returns any error other
    ///   than `UnsupportedNetwork`. That is a defensive fallback that cannot
    ///   currently trigger, since `UnsupportedNetwork` is the only error
    ///   that function produces.
    ///
    /// Signing and building failures are folded together because
    /// `SorochargeError` already distinguishes them; match on the inner
    /// error to tell them apart.
    Signing(SorochargeError),
    /// Building or serializing an XDR structure failed. Parsing and
    /// base64-decoding XDR is reported as [`MppError::XdrDecodingFailed`]
    /// instead.
    ///
    /// Returned when:
    /// - a transaction-building helper cannot fit a value into its
    ///   XDR-bounded container (the `transfer` symbol, its arguments, the
    ///   auth entries, the operations list, the signature bytes or the
    ///   signatures list);
    /// - the transaction hash cannot be computed while signing;
    /// - a finished transaction envelope cannot be serialized to base64 XDR,
    ///   in `MppClient::request_with_payment`.
    ///
    /// It is also returned for two conditions that are not XDR failures but
    /// have no more specific variant: a signer or payer address that is not
    /// an Ed25519 account (`sign_transaction`; `MppClient::request_with_payment`,
    /// both on the unsponsored path and in a final check that applies to
    /// every payment; and the server's own signer in sponsored
    /// settlement). These are deliberate fold-ins: such an address has no
    /// Ed25519 key to put in the transaction source or signature hint, so it
    /// cannot be encoded as a transaction.
    XdrEncodingFailed { reason: String },
    /// Base64-decoding or parsing an XDR structure failed. Building or
    /// serializing XDR is reported as [`MppError::XdrEncodingFailed`]
    /// instead.
    ///
    /// Returned when the credential's `Payload::Transaction` string is not
    /// a valid base64 `TransactionEnvelope` in pull mode, or when the
    /// client's simulation response contains malformed transaction data.
    ///
    /// The pull-mode case is untrusted input from the payer. Malformed
    /// JSON, base64url or challenge parameters are
    /// reported as [`MppError::InvalidChallenge`] or
    /// [`MppError::InvalidChargeRequest`], not this variant, and a
    /// structurally valid envelope of the wrong shape is
    /// [`MppError::UnexpectedTransactionShape`].
    XdrDecodingFailed { reason: String },
    /// Stellar RPC returned malformed XDR while processing a server-side
    /// request. This is a server failure, not an invalid payer payload.
    RpcResponseDecodingFailed { method: String, reason: String },
    /// A push-mode (`Payload::Hash`) credential's transaction hash is not a
    /// 64-character hex string encoding 32 bytes.
    ///
    /// This is the only place the crate returns this variant
    /// (`MppServer::settle_credential`, push mode, before the hash is looked
    /// up over RPC). This crate never deserializes a credential's JSON
    /// itself: the caller parses the `Credential`, and a malformed
    /// `Payload::Transaction` is reported as
    /// [`MppError::XdrDecodingFailed`] or
    /// [`MppError::UnexpectedTransactionShape`] instead.
    InvalidCredential { reason: String },
    /// The transaction does not authorize a single, bare SEP-41
    /// `transfer(from, to, amount)` call.
    ///
    /// Audited every `MppError::UnexpectedTransactionShape` return site across
    /// `sorocharge-mpp`; a crate-wide search found no sites outside
    /// `tx.rs::parse_payment_transaction`. Operation count or type, transfer
    /// function or argument shape, authorization-entry count or
    /// sub-invocations, and a mismatch between the transaction operation and
    /// authorization invocation all violate this condition. No mismatch found.
    UnexpectedTransactionShape { reason: String },
    /// An authorization entry used a credential type the spec forbids for
    /// pull mode (anything other than legacy `sorobanCredentialsAddress`).
    ///
    /// Audited for issue #302; no mismatch found. Returned by
    /// `parse_payment_transaction` in `tx.rs` and by the defensive
    /// re-check of `verify_entry`'s reported credential kind in
    /// `server.rs`'s pull-mode paths.
    /// `parse_payment_transaction` is shared with push mode, but
    /// `settle_push_mode` deliberately maps this variant to
    /// [`VerificationFailed`](Self::VerificationFailed) — a push-mode
    /// transaction has already settled on-chain, so the pull-mode signing
    /// restriction is not re-litigated there — and so callers only ever
    /// receive this variant from pull mode.
    ForbiddenCredentialType,
    /// A push-mode (`type="hash"`) credential was submitted against a
    /// challenge that specified `feePayer: true`, which the spec forbids.
    ///
    /// Audited for issue #303; no mismatch found. Returned only by
    /// `settle_push_mode` in `server.rs`, as its first check — before the
    /// replay store or RPC is consulted.
    PushModeForbidsFeePayer,
    /// In sponsored pull mode (`feePayer: true`), the server's own address
    /// appeared as the payer: either as the SEP-41 transfer's `from`
    /// argument, or as the address on the authorization entry's credential.
    /// Either would have the server pay the charge to itself out of its own
    /// balance while also sponsoring the fee.
    ///
    /// Audited for issue #304; no mismatch found. Both call sites are in
    /// `settle_pull_mode` in `server.rs`, inside the `feePayer: true`
    /// branch. A sponsored transaction whose *source account* is not the
    /// all-zeros placeholder is a different check and returns
    /// [`VerificationFailed`](Self::VerificationFailed), not this variant.
    ServerAddressConflict,
    /// A call to Stellar RPC failed.
    ///
    /// Audited the return sites in `client.rs` and `server.rs`: each wraps a
    /// failed Stellar RPC call during payment preparation or settlement. No
    /// validation or other non-RPC failure is folded into this variant.
    /// No mismatch found.
    RpcFailed { reason: String },
    /// A Stellar RPC call exceeded its configured per-call timeout.
    ///
    /// This is distinct from [`MppError::RpcFailed`], which reports an RPC
    /// call that returned an error before its deadline.
    RpcTimeout { method: String },
    /// The fee-paying account's sequence number cannot be incremented.
    SequenceNumberOverflow,
    /// The pushed transaction hash has already been consumed (replay).
    ///
    /// Returned by `settle_push_mode` in `server.rs` when the caller's replay
    /// store indicates that the submitted transaction hash was previously consumed.
    /// Audited for issue #306; no mismatch found.
    HashAlreadyConsumed,
    /// The credential's HMAC-bound challenge ID does not match the recomputed HMAC
    /// from the echoed challenge parameters. This indicates either the challenge
    /// parameters were altered or the wrong server key was used.
    ChallengeHMACMismatch,
    /// The credential's echoed challenge `id` does not match the challenge ID the
    /// server issued. See issue #428.
    ChallengeIDMismatch,
    /// The credential's echoed challenge `realm` does not match the realm the
    /// server issued. See issue #428.
    ChallengeRealmMismatch,
    /// The credential's echoed challenge `expires` does not match the expiry the
    /// server issued, or the challenge has expired. See issue #428.
    ChallengeExpiresMismatch,
    /// A verification check failed: structural or signature validation of the
    /// credential, transfer parameters (recipient, amount, asset), time bounds,
    /// or simulation effects.
    ///
    /// Call sites span `client.rs` and `server.rs`. All sites check conformance
    /// with the MPP specification or simulation outcomes. Fee ceiling exceeded
    /// in sponsored pull mode is reported as
    /// [`FeeExceedsCeiling`](Self::FeeExceedsCeiling), not this variant.
    /// Audited for issue #307.
    VerificationFailed { reason: String },
    /// Verification succeeded but the final on-chain transaction status
    /// was `"FAILED"`.
    ///
    /// A timeout or RPC error while polling a transaction whose hash is known
    /// is returned as a pending settlement instead; confirmation failure is
    /// not proof that the transaction failed. Errors before RPC returns a hash
    /// use [`MppError::SettlementUnknown`].
    SettlementFailed { reason: String },
    /// `sendTransaction` timed out or failed before RPC returned a transaction hash.
    ///
    /// The transaction may have been accepted despite the missing response.
    /// Callers must not treat this as proof of failure or blindly submit the
    /// same payment again; unlike
    /// [`crate::types::SettlementOutcome::Pending`], there is no transaction
    /// hash available for status polling.
    SettlementUnknown { reason: String },
}

impl fmt::Display for MppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpRequestFailed { reason } => write!(f, "HTTP request failed: {reason}"),
            Self::HttpClientBuildFailed { reason } => {
                write!(f, "HTTP client build failed: {reason}")
            }
            Self::UnexpectedStatus { status } => {
                write!(f, "unexpected HTTP status {status} (expected 402 or 200)")
            }
            Self::UnexpectedStatusAfterPayment { status, .. } => write!(
                f,
                "unexpected HTTP status {status} after payment; payment may have settled"
            ),
            Self::InvalidReceipt { reason, .. } => {
                write!(f, "invalid Payment-Receipt header: {reason}")
            }
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "request content digest mismatch: expected {expected}, got {actual}"
            ),
            Self::InvalidRequestDigest { reason } => {
                write!(f, "invalid request content digest: {reason}")
            }
            Self::MissingChallenge => {
                write!(
                    f,
                    "402 response carried no WWW-Authenticate: Payment challenge"
                )
            }
            Self::InvalidChallenge { reason } => write!(f, "invalid challenge: {reason}"),
            Self::UnsupportedMethod { method } => write!(f, "unsupported method: {method}"),
            Self::UnsupportedIntent { intent } => write!(f, "unsupported intent: {intent}"),
            Self::InvalidChargeRequest { reason } => {
                write!(f, "invalid charge request: {reason}")
            }
            Self::EncodingFailed { reason } => write!(f, "encoding failed: {reason}"),
            Self::TransactionNotLandedYet { transaction_hash } => write!(
                f,
                "transaction {transaction_hash} has not landed yet; retry shortly"
            ),
            Self::PayerSourceMismatch { source, payer } => write!(
                f,
                "credential source {source} does not match the payer {payer}"
            ),
            Self::UnsupportedNetwork { network } => write!(f, "unsupported network: {network}"),
            Self::ChallengeExpired => write!(f, "challenge has expired"),
            Self::FeeExceedsCeiling {
                fee_stroops,
                ceiling_stroops,
            } => {
                write!(
                    f,
                    "fee {fee_stroops} stroops exceeds ceiling {ceiling_stroops} stroops"
                )
            }
            Self::AmountExceedsMax { requested, maximum } => {
                write!(f, "amount {requested} exceeds maximum {maximum}")
            }
            Self::CurrencyNotAllowed { asset, allowed } => {
                write!(f, "currency {asset} not allowed, allowed: {:#?}", allowed)
            }
            Self::RecipientNotAllowed { recipient, allowed } => {
                write!(
                    f,
                    "recipient {recipient} not allowed, allowed: {:#?}",
                    allowed
                )
            }
            Self::MalformedExpires { reason } => write!(f, "malformed expires: {reason}"),
            Self::Signing(e) => write!(f, "signing failed: {e}"),
            Self::XdrEncodingFailed { reason } => write!(f, "XDR encoding failed: {reason}"),
            Self::XdrDecodingFailed { reason } => write!(f, "XDR decoding failed: {reason}"),
            Self::RpcResponseDecodingFailed { method, reason } => {
                write!(f, "{method} returned invalid XDR: {reason}")
            }
            Self::InvalidCredential { reason } => write!(f, "invalid credential: {reason}"),
            Self::UnexpectedTransactionShape { reason } => {
                write!(f, "unexpected transaction shape: {reason}")
            }
            Self::ForbiddenCredentialType => write!(
                f,
                "authorization entry must use credential type sorobanCredentialsAddress only"
            ),
            Self::PushModeForbidsFeePayer => write!(
                f,
                "push mode (type=\"hash\") cannot be used when feePayer is true"
            ),
            Self::ServerAddressConflict => write!(
                f,
                "server's own address appears as the payer of a sponsored transaction"
            ),
            Self::RpcFailed { reason } => write!(f, "Stellar RPC call failed: {reason}"),
            Self::RpcTimeout { method } => {
                write!(f, "Stellar RPC call {method} timed out")
            }
            Self::SequenceNumberOverflow => {
                write!(
                    f,
                    "fee-paying account sequence number cannot be incremented"
                )
            }
            Self::HashAlreadyConsumed => write!(f, "transaction hash has already been consumed"),
            Self::ChallengeHMACMismatch => write!(
                f,
                "challenge HMAC mismatch: echoed parameters do not match the bound challenge"
            ),
            Self::ChallengeIDMismatch => write!(
                f,
                "challenge ID mismatch: echoed id does not match issued challenge"
            ),
            Self::ChallengeRealmMismatch => write!(
                f,
                "challenge realm mismatch: echoed realm does not match issued challenge"
            ),
            Self::ChallengeExpiresMismatch => write!(
                f,
                "challenge expires mismatch: echoed expires does not match issued challenge"
            ),
            Self::VerificationFailed { reason } => write!(f, "verification failed: {reason}"),
            Self::SettlementFailed { reason } => write!(f, "settlement failed: {reason}"),
            Self::SettlementUnknown { reason } => {
                write!(f, "settlement status is unknown: {reason}")
            }
        }
    }
}

impl std::error::Error for MppError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProblemMapping {
    pub(crate) slug: &'static str,
    pub(crate) title: &'static str,
    pub(crate) status: u16,
    pub(crate) fresh_challenge: bool,
}

/// RFC 9457 problem details for an MPP HTTP error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProblemDetails {
    /// Canonical problem type URI from the Payment Authentication scheme.
    #[serde(rename = "type")]
    pub type_uri: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code for this occurrence.
    pub status: u16,
    /// Human-readable description of this specific error.
    pub detail: String,
}

/// HTTP response components for an MPP payment error.
///
/// The caller should serialize [`Self::problem`] as
/// `application/problem+json`. When present, `www_authenticate` is a fresh
/// `Payment` challenge that must be included in the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MppErrorResponse {
    /// HTTP status code.
    pub status: u16,
    /// Fresh `WWW-Authenticate: Payment` header value, when required.
    pub www_authenticate: Option<String>,
    /// RFC 9457 response body.
    pub problem: ProblemDetails,
}

impl MppError {
    pub(crate) fn problem_mapping(&self) -> ProblemMapping {
        let (slug, title, status, fresh_challenge) = match self {
            Self::UnsupportedMethod { .. } => (
                "method-unsupported",
                "Payment Method Unsupported",
                400,
                false,
            ),
            Self::InvalidChargeRequest { .. }
            | Self::MalformedExpires { .. }
            | Self::UnsupportedIntent { .. }
            | Self::UnsupportedNetwork { .. } => ("bad-request", "Bad Request", 400, false),
            Self::ChallengeExpired => ("payment-expired", "Payment Expired", 402, true),
            Self::InvalidChallenge { .. }
            | Self::ChallengeHMACMismatch
            | Self::ChallengeIDMismatch
            | Self::ChallengeRealmMismatch
            | Self::ChallengeExpiresMismatch => {
                ("invalid-challenge", "Invalid Payment Challenge", 402, true)
            }
            Self::InvalidCredential { .. } | Self::XdrDecodingFailed { .. } => {
                ("invalid-payload", "Invalid Payment Payload", 402, true)
            }
            Self::ForbiddenCredentialType
            | Self::PayerSourceMismatch { .. }
            | Self::HashAlreadyConsumed
            | Self::PushModeForbidsFeePayer
            | Self::ServerAddressConflict
            | Self::UnexpectedTransactionShape { .. }
            | Self::VerificationFailed { .. } => (
                "verification-failed",
                "Payment Verification Failed",
                402,
                true,
            ),
            Self::SettlementFailed { .. } => {
                ("settlement-failed", "Payment Settlement Failed", 402, true)
            }
            Self::HttpRequestFailed { .. }
            | Self::HttpClientBuildFailed { .. }
            | Self::EncodingFailed { .. }
            | Self::UnexpectedStatus { .. }
            | Self::UnexpectedStatusAfterPayment { .. }
            | Self::InvalidReceipt { .. }
            | Self::DigestMismatch { .. }
            | Self::InvalidRequestDigest { .. }
            | Self::SequenceNumberOverflow
            | Self::MissingChallenge
            | Self::FeeExceedsCeiling { .. }
            | Self::AmountExceedsMax { .. }
            | Self::CurrencyNotAllowed { .. }
            | Self::RecipientNotAllowed { .. }
            | Self::Signing(_)
            | Self::XdrEncodingFailed { .. }
            | Self::RpcResponseDecodingFailed { .. }
            | Self::RpcFailed { .. }
            | Self::RpcTimeout { .. }
            | Self::SettlementUnknown { .. }
            | Self::TransactionNotLandedYet { .. } => (
                "internal-payment-error",
                "Internal Payment Error",
                500,
                false,
            ),
        };
        ProblemMapping {
            slug,
            title,
            status,
            fresh_challenge,
        }
    }

    /// Maps this error to the Payment Authentication scheme's RFC 9457
    /// problem type. Client-only errors and unclassified server errors
    /// conservatively fall back to `internal-payment-error`.
    pub fn to_problem_details(&self) -> ProblemDetails {
        let mapping = self.problem_mapping();
        ProblemDetails {
            type_uri: format!("https://paymentauth.org/problems/{}", mapping.slug),
            title: mapping.title.to_string(),
            status: mapping.status,
            detail: self.to_string(),
        }
    }
}

impl From<SorochargeError> for MppError {
    fn from(e: SorochargeError) -> Self {
        Self::Signing(e)
    }
}

impl From<sorocharge_tx::Error> for MppError {
    fn from(error: sorocharge_tx::Error) -> Self {
        match error {
            sorocharge_tx::Error::XdrEncodingFailed { reason } => {
                Self::XdrEncodingFailed { reason }
            }
            sorocharge_tx::Error::UnexpectedTransactionShape { reason } => {
                Self::UnexpectedTransactionShape { reason }
            }
            sorocharge_tx::Error::ForbiddenCredentialType => Self::ForbiddenCredentialType,
            sorocharge_tx::Error::UnsupportedSignerAddress => Self::XdrEncodingFailed {
                reason: "signer must be an Ed25519 account".to_string(),
            },
            sorocharge_tx::Error::Signing(error) => Self::from(error),
        }
    }
}

#[cfg(test)]
mod problem_details_tests {
    use super::*;

    #[test]
    fn every_error_maps_to_a_spec_problem_type_and_status() {
        let address: Address = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
            .parse()
            .expect("valid contract address");
        let snapshot = || MppResponseSnapshot {
            status: 200,
            headers: reqwest::header::HeaderMap::new(),
            body: None,
            body_read_error: None,
        };
        let cases = [
            (
                MppError::HttpRequestFailed {
                    reason: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::UnexpectedStatus { status: 500 },
                "internal-payment-error",
                500,
            ),
            (
                MppError::UnexpectedStatusAfterPayment {
                    status: 500,
                    problem: None,
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::InvalidReceipt {
                    reason: "test".into(),
                    response: Box::new(snapshot()),
                },
                "internal-payment-error",
                500,
            ),
            (MppError::MissingChallenge, "internal-payment-error", 500),
            (
                MppError::InvalidChallenge {
                    reason: "test".into(),
                },
                "invalid-challenge",
                402,
            ),
            (
                MppError::UnsupportedMethod {
                    method: "unknown".into(),
                },
                "method-unsupported",
                400,
            ),
            (
                MppError::UnsupportedIntent {
                    intent: "unknown".into(),
                },
                "bad-request",
                400,
            ),
            (
                MppError::InvalidChargeRequest {
                    reason: "test".into(),
                },
                "bad-request",
                400,
            ),
            (
                MppError::UnsupportedNetwork {
                    network: "unknown".into(),
                },
                "bad-request",
                400,
            ),
            (MppError::ChallengeExpired, "payment-expired", 402),
            (
                MppError::FeeExceedsCeiling {
                    fee_stroops: 1,
                    ceiling_stroops: 0,
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::AmountExceedsMax {
                    requested: 2,
                    maximum: 1,
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::CurrencyNotAllowed {
                    asset: address.clone(),
                    allowed: vec![],
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::RecipientNotAllowed {
                    recipient: address.clone(),
                    allowed: vec![],
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::MalformedExpires {
                    reason: "test".into(),
                },
                "bad-request",
                400,
            ),
            (
                MppError::Signing(SorochargeError::InvalidAddress {
                    strkey: "bad".into(),
                }),
                "internal-payment-error",
                500,
            ),
            (
                MppError::XdrEncodingFailed {
                    reason: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::XdrDecodingFailed {
                    reason: "test".into(),
                },
                "invalid-payload",
                402,
            ),
            (
                MppError::RpcResponseDecodingFailed {
                    method: "simulateTransaction".into(),
                    reason: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::InvalidCredential {
                    reason: "test".into(),
                },
                "invalid-payload",
                402,
            ),
            (
                MppError::UnexpectedTransactionShape {
                    reason: "test".into(),
                },
                "verification-failed",
                402,
            ),
            (
                MppError::ForbiddenCredentialType,
                "verification-failed",
                402,
            ),
            (
                MppError::PushModeForbidsFeePayer,
                "verification-failed",
                402,
            ),
            (MppError::ServerAddressConflict, "verification-failed", 402),
            (
                MppError::PayerSourceMismatch {
                    source: "did:pkh:stellar:testnet:A".into(),
                    payer: "A".into(),
                },
                "verification-failed",
                402,
            ),
            (
                MppError::RpcFailed {
                    reason: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::RpcTimeout {
                    method: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::DigestMismatch {
                    expected: "test".into(),
                    actual: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::InvalidRequestDigest {
                    reason: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
            (
                MppError::SequenceNumberOverflow,
                "internal-payment-error",
                500,
            ),
            (MppError::HashAlreadyConsumed, "verification-failed", 402),
            (MppError::ChallengeHMACMismatch, "invalid-challenge", 402),
            (MppError::ChallengeIDMismatch, "invalid-challenge", 402),
            (MppError::ChallengeRealmMismatch, "invalid-challenge", 402),
            (MppError::ChallengeExpiresMismatch, "invalid-challenge", 402),
            (
                MppError::VerificationFailed {
                    reason: "test".into(),
                },
                "verification-failed",
                402,
            ),
            (
                MppError::SettlementFailed {
                    reason: "test".into(),
                },
                "settlement-failed",
                402,
            ),
            (
                MppError::SettlementUnknown {
                    reason: "test".into(),
                },
                "internal-payment-error",
                500,
            ),
        ];

        for (error, slug, status) in cases {
            let problem = error.to_problem_details();
            assert_eq!(
                problem.type_uri,
                format!("https://paymentauth.org/problems/{slug}"),
                "wrong problem type for {error:?}"
            );
            assert_eq!(problem.status, status, "wrong status for {error:?}");
            assert!(!problem.title.is_empty());
            assert!(!problem.detail.is_empty());
        }
    }
}
