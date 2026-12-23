use core::fmt;

use sorocharge_signer::{PolicyViolation, SorochargeError};

use crate::reason::ReasonCode;

/// Every failure `sorocharge-x402` can produce, on either the client or the
/// facilitator side. Each variant names one specific, actionable failure —
/// no bare `String` or `anyhow::Error` at this boundary, and no catch-all.
///
/// ## `Facilitator::verify` and `Facilitator::settle` never return `Err`
///
/// Every variant of this enum that originates inside `Facilitator::verify`
/// or `Facilitator::settle` (rejected payloads, RPC failures, a fee above
/// the configured ceiling, a failed submission — everything reachable from
/// `Facilitator::validate`, plus settlement-specific failures) is caught at
/// the boundary and converted into the spec-shaped wire response instead:
/// `verify` into `VerifyResponse { is_valid: false, invalid_reason, .. }`,
/// `settle` into `SettlementResponse { success: false, error_reason, .. }`.
/// An embedding server mapping only the `Ok` branch of either call to its
/// HTTP response therefore never silently turns one of these failures into
/// a `500`. In practice both methods always return `Ok`; the `Result`
/// signature is kept only so a future, genuinely unrecoverable failure
/// (one with no sensible wire-response shape) has somewhere to go without
/// a breaking signature change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum X402Error {
    /// An HTTP request to the resource server was attempted and failed at
    /// the transport level (connection, TLS, timeout) — no HTTP response
    /// was received. Returned for the initial unpaid `GET` (after its
    /// bounded retries are exhausted) and for the payment-bearing retry.
    ///
    /// A failure on the payment-bearing retry means the signed credential
    /// may already have reached the server; see
    /// [`X402Error::UnexpectedStatusAfterPayment`] for why a caller must not
    /// blindly re-sign and resend.
    HttpRequestFailed { reason: String },
    /// The HTTP client itself could not be constructed (for example, the
    /// TLS backend failed to initialise). No request was ever attempted.
    ///
    /// Distinct from [`X402Error::HttpRequestFailed`] because it is a local,
    /// non-transient configuration failure: retrying the same call will not
    /// succeed, whereas a failed request may.
    HttpClientBuildFailed { reason: String },
    /// A caller-supplied request header name or value could not be encoded
    /// as an HTTP header. Returned by `PaymentRequestBuilder::header` before
    /// any request is sent.
    InvalidRequestHeader { reason: String },
    /// A request body was supplied as a stream rather than a buffered byte
    /// slice. The x402 flow must replay the exact same body on the paid
    /// retry, so a one-shot streaming body is refused before any request is
    /// sent. Buffer the bytes first (for example with `PaymentRequestBuilder::body`).
    StreamingBodyNotSupported,
    /// The initial, unpaid request to the resource responded with neither
    /// `402` (payment required) nor `200` (already paid / free), which this
    /// client does not know how to continue from. No payment credential has
    /// been built or sent when this is returned.
    UnexpectedStatus { status: u16 },
    /// The payment-bearing retry (the request carrying `PAYMENT-SIGNATURE`)
    /// responded with something other than `200`. A `402` here means the
    /// server rejected the credential; any other status (e.g. a `5xx`) is
    /// ambiguous.
    ///
    /// Distinct from [`X402Error::UnexpectedStatus`] because a signed
    /// credential *has* been sent: the server may have settled it before
    /// failing. A caller must not blindly re-sign and resend on this error
    /// without first confirming on-chain whether the payment settled.
    ///
    /// When the retry's status was itself `402`, the server's own
    /// `PAYMENT-REQUIRED` header is decoded and carried in `reason` (its
    /// `error` field, when present) so a caller can tell an expired or
    /// insufficient payment apart from a pointless-to-retry rejection,
    /// rather than only seeing a bare status code. `body` carries the first
    /// bytes of the response body (bounded, and only when decodable as
    /// UTF-8) for diagnostics when no such header is present or it doesn't
    /// decode.
    UnexpectedStatusAfterPayment {
        status: u16,
        reason: Option<String>,
        body: Option<String>,
    },
    /// A `402` response carried no `PAYMENT-REQUIRED` header.
    MissingPaymentRequiredHeader,
    /// The server's `PAYMENT-RESPONSE` header was present on a successful
    /// response but could not be decoded as base64-encoded
    /// `SettlementResponse` JSON. Returned inside
    /// [`PaymentResponse::settlement`](crate::PaymentResponse::settlement)
    /// while the HTTP response itself (and its body) remains available.
    InvalidPaymentResponse { reason: String },
    /// The server's payment terms in the `PAYMENT-REQUIRED` header were
    /// malformed. Specifically, one of:
    ///
    /// - the header value was not visible ASCII (so it cannot be base64);
    /// - it did not base64-decode;
    /// - the decoded bytes were not valid `PaymentRequired` JSON;
    /// - the `accepts[]` entry selected for this network had an `asset` or
    ///   `payTo` that is not a valid Stellar address, or an `amount` that is
    ///   not a positive `i128` base-unit integer.
    ///
    /// The last case is a deliberate fold-in rather than its own variant:
    /// the JSON decoded, but the terms it carries are equally unusable, and
    /// the caller's only correct action is identical in every case — do not
    /// pay, the server's challenge is broken. `reason` names which check
    /// failed for diagnostics.
    InvalidPaymentRequired { reason: String },
    /// None of the server's `accepts[]` entries name the `exact` scheme on
    /// a Stellar network this client supports (`stellar:pubnet` /
    /// `stellar:testnet`, matched against the network passphrase given).
    ///
    /// Audited: the only return site is `X402Client`'s requirement selection
    /// in `client.rs`, when no `accepts[]` entry has `scheme == "exact"` and
    /// a `network` equal to the CAIP-2 identifier of the given passphrase.
    /// That matches this description exactly; no mismatch found.
    NoAcceptablePaymentRequirements,
    /// A network identifier this crate does not have a CAIP-2 mapping for.
    ///
    /// Audited return sites:
    /// - `network::caip2_for_passphrase` (reached from `client.rs` and
    ///   `facilitator.rs`), when the passphrase is neither mainnet's nor
    ///   testnet's; `network` is that passphrase. Matches this description.
    /// - The facilitator's request validation in `facilitator.rs`, when
    ///   `paymentRequirements.network` is not the CAIP-2 identifier of the
    ///   facilitator's own configured network; `network` is the requested
    ///   identifier. This is a deliberate fold-in: a well-formed identifier
    ///   such as `stellar:testnet` sent to a mainnet facilitator is reported
    ///   here too, because in both cases this facilitator cannot settle on
    ///   the requested network and the caller's correct action is the same.
    UnsupportedNetwork { network: String },
    /// A [`PaymentRequirementsBuilder`](crate::PaymentRequirementsBuilder)
    /// amount is missing, or is not a canonical positive integer string.
    InvalidAmount { amount: String },
    /// A builder's asset is missing, or is not a contract address (`C...`).
    InvalidAsset { asset: String },
    /// A builder's recipient is missing, or is not an account address (`G...`).
    InvalidPayTo { pay_to: String },
    /// A builder's scheme is not `"exact"`, the only one this crate implements.
    InvalidScheme { scheme: String },
    /// A builder's `max_timeout_seconds` is zero.
    InvalidMaxTimeoutSeconds { max_timeout_seconds: u64 },
    /// `paymentRequirements.maxTimeoutSeconds` was `0`.
    ///
    /// A zero timeout would make the derived `valid_until_ledger` equal to
    /// `currentLedger`, an authorization that is already expired by the time
    /// `verify_entry` checks it — effectively a no-op challenge that can
    /// never be satisfied, rather than a deliberately short one.
    ///
    /// Audited: the only return site is the facilitator's request
    /// validation in `facilitator.rs`, before any `valid_until_ledger` is
    /// computed from `maxTimeoutSeconds`.
    RequestedTimeoutIsZero,
    /// `paymentRequirements.maxTimeoutSeconds` exceeded this facilitator's
    /// own configured ceiling (`FacilitatorConfig::max_timeout_seconds`).
    ///
    /// The facilitator does not trust `maxTimeoutSeconds` as an unbounded
    /// input: a resource server (or anyone calling `/verify` directly) could
    /// otherwise request an authorization valid for years of ledgers, which
    /// `verify_entry`'s `ExpirationExceedsAllowance` check exists specifically
    /// to prevent.
    ///
    /// Audited: the only return site is the facilitator's request
    /// validation in `facilitator.rs`, when `maxTimeoutSeconds` exceeds the
    /// configured ceiling, before any `valid_until_ledger` is computed.
    RequestedTimeoutExceedsCeiling {
        requested_seconds: u64,
        ceiling_seconds: u64,
    },
    /// `sorocharge-signer` failed to build or sign the charge entry.
    ///
    /// Audited return sites:
    /// - `?` on `build_charge_entry` / `sign_entry` in `client.rs`, via the
    ///   `From<SorochargeError>` impl below. Matches this description.
    /// - `?` on `Signer::sign_preimage` in `tx::sign_transaction`, used by
    ///   the facilitator to sign the settlement transaction rather than a
    ///   charge entry. A deliberate fold-in: it is the same signer interface
    ///   failing, so it is reported the same way.
    /// - `network::caip2_for_passphrase`, for any `SorochargeError` from
    ///   `sorocharge_signer::caip2_for_passphrase` other than
    ///   `UnsupportedNetwork` (which maps to [`X402Error::UnsupportedNetwork`]).
    ///   That function returns no other variant today, so this arm is
    ///   unreachable in practice and only keeps the mapping total.
    Signing(SorochargeError),
    /// Building the wrapping `TransactionEnvelope` failed (a value did not
    /// fit its XDR-constrained shape).
    ///
    /// Audited return sites: every bounded-XDR conversion in `tx.rs` (the
    /// `transfer` symbol, transfer args, auth entries, operations, signature
    /// bytes and the signatures vector), the transaction hash in
    /// `tx::sign_transaction`, and the base64 XDR encoding of the payment
    /// envelope in `client.rs` — all match this description. One deliberate
    /// fold-in: `tx::sign_transaction` also returns this variant when the
    /// facilitator's signer address is not an Ed25519 account, because the
    /// envelope's `DecoratedSignature` hint cannot be built from any other
    /// address shape.
    XdrEncodingFailed { reason: String },
    /// The `PAYMENT-SIGNATURE` (or `/verify` / `/settle` request) payload's
    /// JSON did not deserialize into the expected shape.
    ///
    /// Audited return sites. No site in this crate deserializes JSON into
    /// this variant (request bodies arrive already typed), so every site is
    /// a fold-in, documented here as deliberate:
    /// - The facilitator's request validation in `facilitator.rs`, shared by
    ///   `verify` and `settle`: an `x402Version` other than `2`; a scheme
    ///   other than `exact`; `payload.accepted.network` differing from
    ///   `paymentRequirements.network`; an unparseable `asset`, `amount` or
    ///   `payTo`; a transfer that does not match `paymentRequirements`; a
    ///   `verify_entry` failure on the auth entry; a simulation error; and
    ///   simulated transfer events that do not match. Each means the payer's
    ///   payload is unusable against these requirements, the caller's action
    ///   is the same (reject it), and `reason` names the failed check.
    /// - `encode_header_json` in `client.rs`, when serializing the client's
    ///   own `PaymentPayload` to JSON fails. It is the same payload on the
    ///   encode side; in practice `serde_json` cannot fail on these types.
    InvalidPaymentPayload { reason: String },
    /// The submitted transaction's XDR failed to decode.
    ///
    /// Audited return sites, both in `facilitator.rs`: decoding the payer's
    /// base64 `TransactionEnvelope` from the payment payload, which matches
    /// this description; and, in `settle`, decoding the
    /// `SorobanTransactionData` returned by RPC simulation. The latter is a
    /// deliberate fold-in: the XDR comes from the RPC node rather than the
    /// payer, but it is the same decode failure and blocks settlement the
    /// same way.
    XdrDecodingFailed { reason: String },
    /// The transaction does not authorize a single, bare SEP-41
    /// `transfer(from, to, amount)` call — wrong operation count, wrong
    /// function, wrong argument count/types, or a smuggled sub-invocation.
    ///
    /// Returned by `parse_payment_transaction` in `tx.rs`. All call sites
    /// strictly enforce this exact shape constraint. Audited; no mismatch found.
    UnexpectedTransactionShape { reason: String },
    /// An authorization entry used a credential type the `exact` scheme on
    /// Stellar forbids (`sorobanCredentialsSourceAccount` or
    /// `sorobanCredentialsAddressWithDelegates`).
    ///
    /// Returned by `parse_payment_transaction` in `tx.rs` when an authorization
    /// entry carries either `sorobanCredentialsSourceAccount` or
    /// `sorobanCredentialsAddressWithDelegates`. Audited; matches condition exactly.
    ForbiddenCredentialType,
    /// The facilitator's own address appeared where the spec's safety
    /// checks forbid it (transaction source, operation source, `from`
    /// argument, or an authorization entry) — a sign of an attempt to trick
    /// the fee-sponsoring facilitator into an unintended transfer.
    ///
    /// Audited: all four return sites are in the facilitator's request
    /// validation in `facilitator.rs` (shared by `verify` and `settle`), one
    /// per location listed above — the operation's source account, the
    /// transaction's source account, the transfer's `from` argument, and the
    /// authorization entry's credential address. Each matches this
    /// description exactly; no mismatch found.
    FacilitatorAddressConflict,
    /// A call to Stellar RPC (simulate, send, get-transaction, get-ledger)
    /// failed.
    ///
    /// Return sites, all in `facilitator.rs`: `getLatestLedger` and
    /// `simulateTransaction` during request validation, and `getAccount`
    /// (the facilitator's sequence number) and `simulateTransaction` during
    /// `settle`. Each wraps a failed RPC call, matching this description.
    /// Note that a failed `sendTransaction` or `getTransaction` poll is not
    /// reported here: once verification has passed, `settle` reports those
    /// as [`X402Error::SettlementFailed`] instead, except a timeout, which is
    /// reported as [`X402Error::SettlementUnknown`] because the transaction
    /// may still have landed. Per this enum's top-level doc, this variant
    /// never escapes `Facilitator::verify` or `Facilitator::settle` as an
    /// `Err`: both surface it as a `false`/`error_reason` wire response.
    RpcFailed { reason: String },
    /// A Stellar RPC call exceeded the facilitator's configured per-call
    /// timeout (`FacilitatorConfig::rpc_timeout`). `method` names the RPC
    /// method whose deadline elapsed (`getLatestLedger`, `getAccount`, or
    /// `simulateTransaction`).
    ///
    /// Distinct from [`X402Error::RpcFailed`], which is an RPC call that
    /// returned an error before its deadline. A `sendTransaction` polling
    /// timeout does not mean the transaction failed and is reported as
    /// [`X402Error::SettlementUnknown`] instead.
    RpcTimeout { method: String },
    /// The settlement-time simulation-derived fee exceeded the configured
    /// safety ceiling.
    ///
    /// Return site: `settle` in `facilitator.rs`, when the settlement
    /// simulation's `min_resource_fee` plus
    /// `FacilitatorConfig::inclusion_buffer_stroops` exceeds
    /// `FacilitatorConfig::max_transaction_fee_stroops`. Per this enum's
    /// top-level doc, this never escapes `settle` as an `Err` — it is
    /// surfaced as `SettlementResponse { success: false, error_reason, .. }`.
    FeeExceedsCeiling {
        fee_stroops: i64,
        ceiling_stroops: i64,
    },
    /// Verification succeeded but on-chain settlement failed.
    ///
    /// Audited: the only return site is `settle` in `facilitator.rs`, when
    /// `sendTransaction` or polling `getTransaction` fails outright (not
    /// merely resolves to a non-`SUCCESS` status) after every verification
    /// check has passed, or when a duplicate call gives up waiting for the
    /// original. The transaction may still land: repeating `settle` with the
    /// same request looks it up without submitting again. A transaction that
    /// is submitted but ends in a status other than `SUCCESS` does not return
    /// this variant: `settle` reports that case with a `SettlementResponse`
    /// whose `success` is `false` and whose `error_reason` carries that
    /// status, per the x402 `/settle` response shape.
    SettlementFailed { reason: String },
    /// The transaction landed with `status == "SUCCESS"`, but the events in
    /// its own result meta do not show the expected SEP-41 transfer that was
    /// verified pre-submission.
    ///
    /// Simulation and execution can diverge: on-chain state can change
    /// between the pre-submission simulation and actual ledger close, or the
    /// token contract itself can be upgraded in between. `RPC` reporting
    /// `"SUCCESS"` only means the transaction's own operations did not trap
    /// — it says nothing about whether the specific balance movement the
    /// payer and facilitator agreed on is what actually happened. The
    /// transaction hash is always carried, because a resource server acting
    /// on the receipt needs to know which landed transaction is in question
    /// even though settlement must be treated as failed.
    ///
    /// Audited: the only construction site is `settle` in `facilitator.rs`,
    /// after `getTransaction` reports `"SUCCESS"`, when re-running
    /// `verify_transfer_effects` against the landed transaction's own
    /// result-meta events fails. Per this enum's top-level doc it never
    /// escapes `settle` as an `Err`: `settle` reports it as
    /// `SettlementResponse { success: false, transaction, error_reason }`.
    SettledTransferMismatch {
        transaction_hash: String,
        reason: String,
    },
    /// The transaction was submitted (or may have been submitted) but the
    /// facilitator timed out waiting for `sendTransaction` / confirmation.
    ///
    /// Unlike [`X402Error::SettlementFailed`], this does **not** mean the
    /// settlement failed: the transaction may already be in flight and can
    /// still settle on-chain. Callers must not blindly re-sign and resend;
    /// reconcile the transaction before retrying.
    ///
    /// `transaction` is the hash of the transaction that may be in flight,
    /// when one had been built; pass it to
    /// [`Facilitator::settlement_status`](crate::Facilitator::settlement_status)
    /// to find out how it ended.
    SettlementUnknown {
        reason: String,
        transaction: Option<String>,
    },
    /// `extra.areFeesSponsored` was `false`. The `exact` scheme on Stellar
    /// defines only the facilitator-sponsored flow, so there is no transaction
    /// shape either side could use without contradicting the flag.
    ///
    /// Returned by the client when every `accepts[]` entry it could otherwise
    /// pay is unsponsored (nothing has been signed), and by the facilitator's
    /// request validation when either the payment requirements or the payload's
    /// `accepted` terms are.
    UnsponsoredFeesUnsupported,
    /// The [`SettlementStore`](crate::SettlementStore) could not be read or
    /// written, or held an invalid record. Nothing is submitted without a
    /// recorded claim, so a payment not yet broadcast stays that way.
    SettlementStoreFailed { reason: String },
    /// The `resource.url` in a `402` challenge does not name the URL the
    /// client actually requested, after normalising scheme, host, and path
    /// (see `X402Client`). The client refuses to sign: paying would authorize
    /// a transfer for a resource it did not ask for.
    ResourceUrlMismatch { requested: String, offered: String },
    /// Two entries passed to [`Facilitator::with_networks`](crate::Facilitator::with_networks)
    /// resolved to the same CAIP-2 network identifier. Routing by network
    /// would be ambiguous, so the facilitator refuses to construct.
    DuplicateNetwork { network: String },
    /// [`Facilitator::with_networks`](crate::Facilitator::with_networks) was
    /// given no networks. A facilitator must serve at least one.
    NoNetworksConfigured,
    /// The terms the client was about to pay broke its
    /// [`SpendingPolicy`](sorocharge_signer::SpendingPolicy): an asset it does
    /// not allow, an amount above that asset's maximum per payment, or a
    /// recipient it does not allow. The inner [`PolicyViolation`] says which.
    ///
    /// Checked before anything is built or signed, for terms from a `402` and
    /// for caller-supplied cached terms alike, so nothing has been sent.
    /// Under the default policy every payment is refused this way until the
    /// caller allows assets with `X402Client::with_spending_policy`.
    SpendingPolicyViolation(PolicyViolation),
    /// The unpaid request was answered with a redirect (`3xx`). The client
    /// never follows redirects: a `402` served by an origin the caller did not
    /// name is a request to pay a stranger. Nothing has been signed or sent.
    ///
    /// `location` is the `Location` header, when present, so a caller that
    /// trusts the new address can request it directly.
    RedirectRefused {
        status: u16,
        location: Option<String>,
    },
    /// The payment-bearing request was answered with a redirect (`3xx`). The
    /// credential reached only the origin the caller requested; the redirect
    /// was not followed, so it was never sent anywhere else.
    ///
    /// Distinct from [`X402Error::RedirectRefused`] because a signed
    /// credential *has* been sent to that origin, which may already have
    /// settled it. As with [`X402Error::UnexpectedStatusAfterPayment`], do not
    /// re-sign and resend without first confirming on-chain whether it settled.
    /// The facilitator rejected a payment for the reason `code` names, the
    /// x402 reason code `/verify` and `/settle` report (issue #421).
    /// `reason` is the detail, kept locally and never sent on the wire.
    Rejected { code: ReasonCode, reason: String },
    RedirectRefusedAfterPayment {
        status: u16,
        location: Option<String>,
    },
}

impl fmt::Display for X402Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpRequestFailed { reason } => write!(f, "HTTP request failed: {reason}"),
            Self::HttpClientBuildFailed { reason } => {
                write!(f, "failed to build HTTP client: {reason}")
            }
            Self::InvalidRequestHeader { reason } => {
                write!(f, "invalid request header: {reason}")
            }
            Self::StreamingBodyNotSupported => write!(
                f,
                "streaming request bodies are not supported: buffer the body so it can be replayed on the paid retry"
            ),
            Self::UnexpectedStatus { status } => {
                write!(f, "unexpected HTTP status {status} (expected 402 or 200)")
            }
            Self::UnexpectedStatusAfterPayment {
                status,
                reason,
                body,
            } => {
                write!(
                    f,
                    "unexpected HTTP status {status} on the payment-bearing retry (expected 200); \
                     the credential was sent and may have settled"
                )?;
                if let Some(reason) = reason {
                    write!(f, "; server reason: {reason}")?;
                } else if let Some(body) = body {
                    write!(f, "; response body: {body}")?;
                }
                Ok(())
            }
            Self::MissingPaymentRequiredHeader => {
                write!(f, "402 response is missing the PAYMENT-REQUIRED header")
            }
            Self::InvalidPaymentResponse { reason } => {
                write!(f, "invalid PAYMENT-RESPONSE header: {reason}")
            }
            Self::InvalidPaymentRequired { reason } => {
                write!(f, "invalid PAYMENT-REQUIRED header: {reason}")
            }
            Self::NoAcceptablePaymentRequirements => write!(
                f,
                "no accepts[] entry names the exact scheme on a supported Stellar network"
            ),
            Self::InvalidAmount { amount } => {
                write!(f, "amount must be a positive integer string, got {amount:?}")
            }
            Self::InvalidAsset { asset } => {
                write!(f, "asset must be a contract address (C...), got {asset:?}")
            }
            Self::InvalidPayTo { pay_to } => {
                write!(f, "payTo must be an account address (G...), got {pay_to:?}")
            }
            Self::InvalidScheme { scheme } => {
                write!(f, "scheme must be \"exact\", got {scheme:?}")
            }
            Self::InvalidMaxTimeoutSeconds {
                max_timeout_seconds,
            } => write!(f, "maxTimeoutSeconds must be at least 1, got {max_timeout_seconds}"),
            Self::UnsupportedNetwork { network } => {
                write!(f, "unsupported network: {network}")
            }
            Self::RequestedTimeoutIsZero => {
                write!(f, "maxTimeoutSeconds is 0, which produces an instantly expired authorization window")
            }
            Self::RequestedTimeoutExceedsCeiling {
                requested_seconds,
                ceiling_seconds,
            } => write!(
                f,
                "maxTimeoutSeconds {requested_seconds} exceeds this facilitator's ceiling of {ceiling_seconds} seconds"
            ),
            Self::Signing(e) => write!(f, "signing failed: {e}"),
            Self::XdrEncodingFailed { reason } => write!(f, "XDR encoding failed: {reason}"),
            Self::InvalidPaymentPayload { reason } => {
                write!(f, "invalid payment payload: {reason}")
            }
            Self::XdrDecodingFailed { reason } => write!(f, "XDR decoding failed: {reason}"),
            Self::UnexpectedTransactionShape { reason } => {
                write!(f, "unexpected transaction shape: {reason}")
            }
            Self::ForbiddenCredentialType => write!(
                f,
                "authorization entry uses a credential type the exact scheme on Stellar forbids"
            ),
            Self::FacilitatorAddressConflict => write!(
                f,
                "facilitator's own address appears where the safety checks forbid it"
            ),
            Self::RpcFailed { reason } => write!(f, "Stellar RPC call failed: {reason}"),
            Self::RpcTimeout { method } => {
                write!(f, "Stellar RPC call {method} timed out")
            }
            Self::FeeExceedsCeiling {
                fee_stroops,
                ceiling_stroops,
            } => write!(
                f,
                "settlement fee {fee_stroops} stroops exceeds ceiling {ceiling_stroops} stroops"
            ),
            Self::SettlementFailed { reason } => write!(f, "settlement failed: {reason}"),
            Self::SettledTransferMismatch {
                transaction_hash,
                reason,
            } => write!(
                f,
                "landed transaction {transaction_hash} does not show the expected transfer: \
                 {reason}"
            ),
            Self::SettlementUnknown {
                reason,
                transaction,
            } => match transaction {
                Some(hash) => write!(
                    f,
                    "settlement outcome unknown: {reason} (transaction {hash})"
                ),
                None => write!(f, "settlement outcome unknown: {reason}"),
            },
            Self::UnsponsoredFeesUnsupported => write!(
                f,
                "extra.areFeesSponsored is false, but the exact scheme on Stellar only defines \
                 facilitator-sponsored fees"
            ),
            Self::SettlementStoreFailed { reason } => {
                write!(f, "settlement store failed: {reason}")
            }
            Self::ResourceUrlMismatch { requested, offered } => write!(
                f,
                "the 402 PAYMENT-REQUIRED resource url {offered:?} does not match the \
                 requested url {requested:?}"
            ),
            Self::DuplicateNetwork { network } => {
                write!(f, "network {network} is configured more than once")
            }
            Self::NoNetworksConfigured => {
                write!(
                    f,
                    "a facilitator must be configured with at least one network"
                )
            }
            Self::SpendingPolicyViolation(violation) => {
                write!(f, "payment refused before signing: {violation}")
            }
            Self::Rejected { code, reason } => write!(f, "payment rejected ({code}): {reason}"),
            Self::RedirectRefused { status, location } => write!(
                f,
                "the unpaid request was redirected ({status}{}); redirects are not followed, \
                 and nothing was signed",
                location_suffix(location.as_deref())
            ),
            Self::RedirectRefusedAfterPayment { status, location } => write!(
                f,
                "the payment-bearing request was redirected ({status}{}); the redirect was not \
                 followed, but the credential reached the requested origin, which may have \
                 settled it",
                location_suffix(location.as_deref())
            ),
        }
    }
}

impl X402Error {
    /// The x402 reason code a facilitator reports for this error in
    /// `invalidReason` or `errorReason` (issue #421). Errors that only a
    /// client can hit, and failures no code describes, fall back to
    /// [`ReasonCode::UnexpectedVerifyError`]; [`Facilitator::settle`]
    /// reports its own failures with [`ReasonCode::UnexpectedSettleError`]
    /// instead.
    ///
    /// [`Facilitator::settle`]: crate::Facilitator::settle
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Self::Rejected { code, .. } => *code,
            Self::UnsupportedNetwork { .. } => ReasonCode::InvalidNetwork,
            Self::InvalidScheme { .. } => ReasonCode::UnsupportedScheme,
            Self::InvalidAmount { .. } => ReasonCode::WrongAmount,
            Self::InvalidAsset { .. } => ReasonCode::WrongAsset,
            Self::InvalidPayTo { .. } => ReasonCode::WrongRecipient,
            Self::XdrDecodingFailed { .. } | Self::InvalidPaymentPayload { .. } => {
                ReasonCode::PayloadMalformed
            }
            Self::UnexpectedTransactionShape { reason } => shape_code(reason),
            Self::ForbiddenCredentialType => ReasonCode::UnsupportedCredentialType,
            Self::FacilitatorAddressConflict => ReasonCode::UnsafeTxOrOpSource,
            Self::UnsponsoredFeesUnsupported => ReasonCode::UnsupportedPaymentFlow,
            Self::FeeExceedsCeiling { .. } => ReasonCode::FeeExceedsMaximum,
            Self::RequestedTimeoutIsZero
            | Self::RequestedTimeoutExceedsCeiling { .. }
            | Self::InvalidMaxTimeoutSeconds { .. } => ReasonCode::InvalidPaymentRequirements,
            Self::Signing(error) => signer_code(error),
            Self::SettlementFailed { .. } | Self::SettledTransferMismatch { .. } => {
                ReasonCode::TransactionFailed
            }
            Self::SettlementUnknown { .. } => ReasonCode::SettlementPending,
            _ => ReasonCode::UnexpectedVerifyError,
        }
    }
}

/// The code for a [`sorocharge_tx::parse_payment_transaction`] shape check.
fn shape_code(reason: &str) -> ReasonCode {
    use sorocharge_tx::shape;
    match reason {
        shape::NOT_V1_ENVELOPE => ReasonCode::PayloadMalformed,
        shape::NOT_ONE_OPERATION | shape::NOT_INVOKE_HOST_FUNCTION | shape::NOT_INVOKE_CONTRACT => {
            ReasonCode::WrongOperation
        }
        shape::NOT_TRANSFER | shape::BAD_TRANSFER_ARGS => ReasonCode::WrongFunctionName,
        shape::NOT_ONE_AUTH_ENTRY => ReasonCode::NoAuthEntries,
        shape::HAS_SUB_INVOCATIONS => ReasonCode::HasSubinvocations,
        // The entry signs something other than the transfer it rides on,
        // so the payer has not signed this payment.
        shape::AUTH_INVOCATION_MISMATCH => ReasonCode::MissingPayerSignature,
        _ => ReasonCode::PayloadMalformed,
    }
}

/// The code for a `sorocharge-signer` error raised while checking a
/// payment's authorization entry or its simulated effects.
pub(crate) fn signer_code(error: &SorochargeError) -> ReasonCode {
    match error {
        SorochargeError::UnsupportedCredentialType => ReasonCode::UnsupportedCredentialType,
        SorochargeError::UnsignedEntry
        | SorochargeError::InvalidSignature
        | SorochargeError::NoMatchingCredentialNode
        | SorochargeError::PayerMismatch => ReasonCode::MissingPayerSignature,
        SorochargeError::EmptyDelegateSigners
        | SorochargeError::DuplicateDelegateSigner
        | SorochargeError::PayerAsDelegate
        | SorochargeError::UnsortedDelegateSigners
        | SorochargeError::NestedDelegatesUnsupported => ReasonCode::UnexpectedPendingSignatures,
        SorochargeError::ExpiredEntry { .. }
        | SorochargeError::ExpirationExceedsAllowance { .. } => {
            ReasonCode::SignatureExpirationTooFar
        }
        SorochargeError::UnexpectedInvocationShape => ReasonCode::WrongFunctionName,
        SorochargeError::AssetMismatch => ReasonCode::WrongAsset,
        SorochargeError::AmountMismatch | SorochargeError::AmountNonPositive => {
            ReasonCode::WrongAmount
        }
        SorochargeError::RecipientMismatch | SorochargeError::PayerEqualsRecipient => {
            ReasonCode::WrongRecipient
        }
        SorochargeError::SimulationEventsMalformed { .. } => ReasonCode::EventNotTransfer,
        SorochargeError::UnexpectedBalanceChange { .. } => ReasonCode::MultipleTransfers,
        SorochargeError::ExpectedTransferMissing => ReasonCode::NoTransferEvents,
        SorochargeError::InvalidAddress { .. } | SorochargeError::XdrEncodingFailed { .. } => {
            ReasonCode::PayloadMalformed
        }
        SorochargeError::SigningFailed { .. } => ReasonCode::TransactionSigningFailed,
        _ => ReasonCode::UnexpectedVerifyError,
    }
}

impl std::error::Error for X402Error {}

/// `" to <location>"` for a redirect message, or nothing when the response
/// carried no `Location` header.
fn location_suffix(location: Option<&str>) -> String {
    location.map(|l| format!(" to {l}")).unwrap_or_default()
}

impl From<PolicyViolation> for X402Error {
    fn from(violation: PolicyViolation) -> Self {
        Self::SpendingPolicyViolation(violation)
    }
}

impl From<SorochargeError> for X402Error {
    fn from(e: SorochargeError) -> Self {
        Self::Signing(e)
    }
}

impl From<sorocharge_tx::Error> for X402Error {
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
                reason: "facilitator signer must be an Ed25519 account".to_string(),
            },
            sorocharge_tx::Error::Signing(error) => Self::from(error),
        }
    }
}

#[cfg(test)]
mod reason_code_tests {
    use super::*;
    use sorocharge_tx::shape;

    fn s() -> String {
        "x".to_string()
    }

    /// Every variant's code (issue #421). Adding a variant without adding it
    /// here fails `every_variant_is_listed` below.
    fn cases() -> Vec<(X402Error, ReasonCode)> {
        use ReasonCode as C;
        use X402Error as E;
        vec![
            (
                E::HttpRequestFailed { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (
                E::HttpClientBuildFailed { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (
                E::InvalidRequestHeader { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (E::StreamingBodyNotSupported, C::UnexpectedVerifyError),
            (
                E::UnexpectedStatus { status: 500 },
                C::UnexpectedVerifyError,
            ),
            (
                E::UnexpectedStatusAfterPayment {
                    status: 500,
                    reason: None,
                    body: None,
                },
                C::UnexpectedVerifyError,
            ),
            (E::MissingPaymentRequiredHeader, C::UnexpectedVerifyError),
            (
                E::InvalidPaymentResponse { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (
                E::InvalidPaymentRequired { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (E::NoAcceptablePaymentRequirements, C::UnexpectedVerifyError),
            (E::UnsupportedNetwork { network: s() }, C::InvalidNetwork),
            (E::InvalidAmount { amount: s() }, C::WrongAmount),
            (E::InvalidAsset { asset: s() }, C::WrongAsset),
            (E::InvalidPayTo { pay_to: s() }, C::WrongRecipient),
            (E::InvalidScheme { scheme: s() }, C::UnsupportedScheme),
            (
                E::InvalidMaxTimeoutSeconds {
                    max_timeout_seconds: 0,
                },
                C::InvalidPaymentRequirements,
            ),
            (E::RequestedTimeoutIsZero, C::InvalidPaymentRequirements),
            (
                E::RequestedTimeoutExceedsCeiling {
                    requested_seconds: 2,
                    ceiling_seconds: 1,
                },
                C::InvalidPaymentRequirements,
            ),
            (E::Signing(SorochargeError::AmountMismatch), C::WrongAmount),
            (
                E::XdrEncodingFailed { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (
                E::InvalidPaymentPayload { reason: s() },
                C::PayloadMalformed,
            ),
            (E::XdrDecodingFailed { reason: s() }, C::PayloadMalformed),
            (
                E::UnexpectedTransactionShape {
                    reason: shape::NOT_TRANSFER.to_string(),
                },
                C::WrongFunctionName,
            ),
            (E::ForbiddenCredentialType, C::UnsupportedCredentialType),
            (E::FacilitatorAddressConflict, C::UnsafeTxOrOpSource),
            (E::RpcFailed { reason: s() }, C::UnexpectedVerifyError),
            (E::RpcTimeout { method: s() }, C::UnexpectedVerifyError),
            (
                E::FeeExceedsCeiling {
                    fee_stroops: 2,
                    ceiling_stroops: 1,
                },
                C::FeeExceedsMaximum,
            ),
            (E::SettlementFailed { reason: s() }, C::TransactionFailed),
            (
                E::SettledTransferMismatch {
                    transaction_hash: s(),
                    reason: s(),
                },
                C::TransactionFailed,
            ),
            (
                E::SettlementUnknown {
                    reason: s(),
                    transaction: None,
                },
                C::SettlementPending,
            ),
            (E::UnsponsoredFeesUnsupported, C::UnsupportedPaymentFlow),
            (
                E::SettlementStoreFailed { reason: s() },
                C::UnexpectedVerifyError,
            ),
            (
                E::ResourceUrlMismatch {
                    requested: s(),
                    offered: s(),
                },
                C::UnexpectedVerifyError,
            ),
            (
                E::DuplicateNetwork { network: s() },
                C::UnexpectedVerifyError,
            ),
            (E::NoNetworksConfigured, C::UnexpectedVerifyError),
            (
                E::SpendingPolicyViolation(PolicyViolation::AssetNotAllowed { asset: s() }),
                C::UnexpectedVerifyError,
            ),
            (
                E::Rejected {
                    code: C::WrongRecipient,
                    reason: s(),
                },
                C::WrongRecipient,
            ),
            (
                E::RedirectRefused {
                    status: 302,
                    location: None,
                },
                C::UnexpectedVerifyError,
            ),
            (
                E::RedirectRefusedAfterPayment {
                    status: 302,
                    location: None,
                },
                C::UnexpectedVerifyError,
            ),
        ]
    }

    #[test]
    fn each_variant_reports_its_code() {
        for (error, code) in cases() {
            assert_eq!(error.reason_code(), code, "{error:?}");
        }
    }

    #[test]
    fn every_variant_is_listed() {
        // Exhaustive on purpose: a new variant stops this compiling until
        // it gets a code above.
        for (error, _) in cases() {
            match error {
                X402Error::HttpRequestFailed { .. }
                | X402Error::HttpClientBuildFailed { .. }
                | X402Error::InvalidRequestHeader { .. }
                | X402Error::StreamingBodyNotSupported
                | X402Error::UnexpectedStatus { .. }
                | X402Error::UnexpectedStatusAfterPayment { .. }
                | X402Error::MissingPaymentRequiredHeader
                | X402Error::InvalidPaymentResponse { .. }
                | X402Error::InvalidPaymentRequired { .. }
                | X402Error::NoAcceptablePaymentRequirements
                | X402Error::UnsupportedNetwork { .. }
                | X402Error::InvalidAmount { .. }
                | X402Error::InvalidAsset { .. }
                | X402Error::InvalidPayTo { .. }
                | X402Error::InvalidScheme { .. }
                | X402Error::InvalidMaxTimeoutSeconds { .. }
                | X402Error::RequestedTimeoutIsZero
                | X402Error::RequestedTimeoutExceedsCeiling { .. }
                | X402Error::Signing(_)
                | X402Error::XdrEncodingFailed { .. }
                | X402Error::InvalidPaymentPayload { .. }
                | X402Error::XdrDecodingFailed { .. }
                | X402Error::UnexpectedTransactionShape { .. }
                | X402Error::ForbiddenCredentialType
                | X402Error::FacilitatorAddressConflict
                | X402Error::RpcFailed { .. }
                | X402Error::RpcTimeout { .. }
                | X402Error::FeeExceedsCeiling { .. }
                | X402Error::SettlementFailed { .. }
                | X402Error::SettledTransferMismatch { .. }
                | X402Error::SettlementUnknown { .. }
                | X402Error::UnsponsoredFeesUnsupported
                | X402Error::SettlementStoreFailed { .. }
                | X402Error::ResourceUrlMismatch { .. }
                | X402Error::DuplicateNetwork { .. }
                | X402Error::NoNetworksConfigured
                | X402Error::SpendingPolicyViolation(_)
                | X402Error::Rejected { .. }
                | X402Error::RedirectRefused { .. }
                | X402Error::RedirectRefusedAfterPayment { .. } => {}
            }
        }
        assert_eq!(cases().len(), 40);
    }

    #[test]
    fn each_shape_check_reports_its_code() {
        use ReasonCode as C;
        for (reason, code) in [
            (shape::NOT_V1_ENVELOPE, C::PayloadMalformed),
            (shape::NOT_ONE_OPERATION, C::WrongOperation),
            (shape::NOT_INVOKE_HOST_FUNCTION, C::WrongOperation),
            (shape::NOT_INVOKE_CONTRACT, C::WrongOperation),
            (shape::NOT_TRANSFER, C::WrongFunctionName),
            (shape::BAD_TRANSFER_ARGS, C::WrongFunctionName),
            (shape::NOT_ONE_AUTH_ENTRY, C::NoAuthEntries),
            (shape::HAS_SUB_INVOCATIONS, C::HasSubinvocations),
            (shape::AUTH_INVOCATION_MISMATCH, C::MissingPayerSignature),
        ] {
            let error = X402Error::UnexpectedTransactionShape {
                reason: reason.to_string(),
            };
            assert_eq!(error.reason_code(), code, "{reason}");
        }
    }
}
