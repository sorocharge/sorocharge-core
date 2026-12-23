//! JSON wire types for the x402 protocol v2, scoped to the Stellar `exact`
//! scheme (`specs/schemes/exact/scheme_exact_stellar.md` in
//! `x402-foundation/x402`). Field names and shapes are copied verbatim from
//! that spec, not inferred — this crate does not invent wire formats for a
//! protocol it doesn't own.
//!
//! ## Per-field length bounds
//!
//! A `402` response body is attacker-influenced input on the client side
//! (and a `/verify`/`/settle` request body is on the facilitator side), so
//! an overall response-body size cap alone is not enough: a malicious or
//! compromised resource server could spend the entire allowed body size on
//! a single field. Every string field reachable from a `PaymentRequired`
//! body therefore carries an explicit per-field maximum (the `MAX_*`
//! constants below), enforced **while deserializing**: an over-long field
//! fails decoding with an error naming the offending field and both
//! lengths — it is never silently truncated. This is a defense-in-depth
//! complement to the overall body-size cap, not a duplicate of it. The
//! base64 `StellarPayload.transaction` envelope carries its own explicit
//! bound (`MAX_TRANSACTION_LEN`) because it is decoded before any signature
//! check; `extensions` blobs are deliberately left to that overall cap.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Per-field maximum lengths, in UTF-8 bytes.
// ---------------------------------------------------------------------------
//
// Bytes, not characters, because the budget these protect is a byte
// budget: the overall response-body cap counts bytes, and so must the
// per-field bounds that complement it. Each bound is enforced on
// deserialize via the `deserialize_*` helpers below, so every path that
// parses these wire types — client `PAYMENT-REQUIRED` header parsing,
// facilitator request bodies, and anything a caller wires up — gets the
// check for free.

/// Maximum UTF-8 byte length of `ResourceInfo::url`.
///
/// Generous for real-world resource URLs — twice the classic ~2 KiB
/// practical-URL ceiling, while staying well below the 8 KiB HTTP
/// header-buffer limit most servers impose on the `PAYMENT-REQUIRED`
/// header that carries this JSON.
pub const MAX_URL_LEN: usize = 4096;

/// Maximum UTF-8 byte length of `ResourceInfo::description`.
///
/// A paragraph-plus of human-readable text; the x402 spec's own examples
/// are single short sentences.
pub const MAX_DESCRIPTION_LEN: usize = 2048;

/// Maximum UTF-8 byte length of `ResourceInfo::mime_type`.
///
/// Long enough for any registered media type plus parameters
/// (`application/vnd.api+json; charset=utf-8`), short enough to rule out
/// free text smuggled into the field.
pub const MAX_MIME_TYPE_LEN: usize = 256;

/// Maximum UTF-8 byte length of `PaymentRequired::error`.
pub const MAX_ERROR_MESSAGE_LEN: usize = 1024;

/// Maximum UTF-8 byte length of `PaymentRequirements::scheme`.
///
/// What this crate implements is `"exact"`; the bound leaves room for
/// other short scheme identifiers without admitting free text.
pub const MAX_SCHEME_LEN: usize = 32;

/// Maximum UTF-8 byte length of `PaymentRequirements::network`.
///
/// CAIP-2 identifiers (`"stellar:pubnet"`, `"stellar:testnet"`) are
/// short by construction.
pub const MAX_NETWORK_LEN: usize = 64;

/// Maximum UTF-8 byte length of `PaymentRequirements::amount`.
///
/// A decimal string of base units; an `i128` is at most 39 digits, so 64
/// leaves generous headroom for sign/formatting while ruling out a digit
/// string long enough to dominate the response budget.
pub const MAX_AMOUNT_LEN: usize = 64;

/// Maximum UTF-8 byte length of the SEP-41 strkey fields
/// `PaymentRequirements::asset` and `PaymentRequirements::pay_to`.
///
/// Canonical `C...`/`G...` strkeys are 56 base32 characters and muxed
/// `M...` addresses are only a little longer; 128 leaves headroom for
/// future strkey types without admitting free text.
pub const MAX_STRKEY_LEN: usize = 128;

/// Maximum UTF-8 byte length of the base64 `StellarPayload::transaction`
/// envelope. A single-operation SEP-41 transfer envelope is a few kilobytes;
/// 64 KiB of base64 is generous for one operation with an auth entry while
/// stopping a client from sending an unbounded blob into the XDR decoder.
/// The decoded XDR is separately checked against the same bound and a depth
/// limit in `facilitator::validate`.
pub const MAX_TRANSACTION_LEN: usize = 64 * 1024;
/// Maximum number of entries in `PaymentRequired::accepts`.
///
/// Per-field length bounds cap each `PaymentRequirements` string, but the
/// collection itself was unbounded, so a malicious or compromised resource
/// server could send a very large number of them and cause the client to
/// spend unbounded time scanning. 32 entries is generous for any realistic
/// server (which will typically offer one to a few options) while bounding
/// the scan cost on the client and facilitator sides.
pub const MAX_ACCEPTS: usize = 32;

/// Rejects `value` if it exceeds `max` bytes, naming the field and both
/// lengths in the error so the receiver can tell which field broke the
/// limit and by how much. Shared by every bounded field.
fn enforce_max<E>(value: String, field: &str, max: usize) -> Result<String, E>
where
    E: serde::de::Error,
{
    let len = value.len();
    if len > max {
        return Err(E::custom(format!(
            "field `{field}` exceeds its maximum length of {max} bytes (got {len} bytes)"
        )));
    }
    Ok(value)
}

/// Deserializes one bounded string field: decode, then apply
/// `enforce_max`. A value within the limit is returned byte-for-byte
/// unchanged — the bound rejects over-long input, it never truncates.
fn bounded_string<'de, D>(deserializer: D, field: &str, max: usize) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    enforce_max::<D::Error>(String::deserialize(deserializer)?, field, max)
}

/// `bounded_string` for an optional field: absent/`null` decode to
/// `None`; a present value obeys the same limit.
fn bounded_opt_string<'de, D>(
    deserializer: D,
    field: &str,
    max: usize,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<String>::deserialize(deserializer)? {
        Some(value) => enforce_max::<D::Error>(value, field, max).map(Some),
        None => Ok(None),
    }
}

fn deserialize_url<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "url", MAX_URL_LEN)
}

fn deserialize_description<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_opt_string(deserializer, "description", MAX_DESCRIPTION_LEN)
}

fn deserialize_mime_type<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_opt_string(deserializer, "mimeType", MAX_MIME_TYPE_LEN)
}

fn deserialize_error_message<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_opt_string(deserializer, "error", MAX_ERROR_MESSAGE_LEN)
}

fn deserialize_scheme<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "scheme", MAX_SCHEME_LEN)
}

fn deserialize_network<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "network", MAX_NETWORK_LEN)
}

fn deserialize_amount<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "amount", MAX_AMOUNT_LEN)
}

fn deserialize_asset<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "asset", MAX_STRKEY_LEN)
}

fn deserialize_pay_to<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "payTo", MAX_STRKEY_LEN)
}

fn deserialize_transaction<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_string(deserializer, "transaction", MAX_TRANSACTION_LEN)
}

fn deserialize_accepts<'de, D>(deserializer: D) -> Result<Vec<PaymentRequirements>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let vec = Vec::<PaymentRequirements>::deserialize(deserializer)?;
    if vec.len() > MAX_ACCEPTS {
        return Err(serde::de::Error::custom(format!(
            "field `accepts` has {} entries, exceeding the maximum of {}",
            vec.len(),
            MAX_ACCEPTS
        )));
    }
    Ok(vec)
}

/// The protected resource a `PaymentRequired`/`PaymentPayload` concerns.
///
/// All three string fields carry per-field maximum lengths (see the
/// `MAX_*` constants), enforced on deserialize.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    /// The protected resource's URL. Bounded by `MAX_URL_LEN` bytes.
    #[serde(deserialize_with = "deserialize_url")]
    pub url: String,
    /// Human-readable text describing what payment unlocks. Bounded by
    /// `MAX_DESCRIPTION_LEN` bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_description"
    )]
    pub description: Option<String>,
    /// The resource's media type. Bounded by `MAX_MIME_TYPE_LEN` bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_mime_type"
    )]
    pub mime_type: Option<String>,
}

/// The `extra` object the `exact` scheme on Stellar requires inside each
/// `PaymentRequirements` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StellarExtra {
    /// Whether the facilitator sponsors transaction fees. Per the spec this
    /// is "currently always true"; a non-sponsored flow does not exist yet.
    pub are_fees_sponsored: bool,
}

/// One acceptable way to pay, as carried in `PaymentRequired.accepts[]` and
/// echoed back in `PaymentPayload.accepted`.
///
/// Its string fields are bounded too: an `accepts[]` entry is attacker-
/// influenced input on both the client and facilitator sides, and no
/// single field may spend the whole response-body budget.
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::PaymentRequirements;
///
/// let json = r#"
/// {
///   "scheme": "exact",
///   "network": "stellar:testnet",
///   "amount": "10000000",
///   "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
///   "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
///   "maxTimeoutSeconds": 60,
///   "extra": {
///     "areFeesSponsored": true
///   }
/// }
/// "#;
///
/// let requirements: PaymentRequirements = serde_json::from_str(json).unwrap();
/// assert_eq!(requirements.scheme, "exact");
/// assert_eq!(requirements.network, "stellar:testnet");
/// assert_eq!(requirements.amount, "10000000");
/// assert_eq!(
///     requirements.asset,
///     "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA"
/// );
/// assert_eq!(
///     requirements.pay_to,
///     "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
/// );
/// assert_eq!(requirements.max_timeout_seconds, 60);
/// assert!(requirements.extra.are_fees_sponsored);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    /// Always `"exact"` for what this crate implements. Bounded by
    /// `MAX_SCHEME_LEN` bytes.
    #[serde(deserialize_with = "deserialize_scheme")]
    pub scheme: String,
    /// CAIP-2 identifier: `"stellar:pubnet"` or `"stellar:testnet"`.
    /// Bounded by `MAX_NETWORK_LEN` bytes.
    #[serde(deserialize_with = "deserialize_network")]
    pub network: String,
    /// Required amount, in the asset's atomic (base) units, as a decimal
    /// string. Bounded by `MAX_AMOUNT_LEN` bytes.
    #[serde(deserialize_with = "deserialize_amount")]
    pub amount: String,
    /// The SEP-41 SAC contract address (`C...`). Bounded by
    /// `MAX_STRKEY_LEN` bytes.
    #[serde(deserialize_with = "deserialize_asset")]
    pub asset: String,
    /// The recipient account address (`G...`). Bounded by
    /// `MAX_STRKEY_LEN` bytes.
    #[serde(deserialize_with = "deserialize_pay_to")]
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    pub extra: StellarExtra,
}

/// The `402 Payment Required` response body, carried base64-encoded in the
/// `PAYMENT-REQUIRED` header.
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::PaymentRequired;
///
/// let json = r#"
/// {
///   "x402Version": 2,
///   "resource": {
///     "url": "https://example.com/weather",
///     "description": "Access to protected content",
///     "mimeType": "application/json"
///   },
///   "accepts": [
///     {
///       "scheme": "exact",
///       "network": "stellar:testnet",
///       "amount": "10000000",
///       "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
///       "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
///       "maxTimeoutSeconds": 60,
///       "extra": {
///         "areFeesSponsored": true
///       }
///     }
///   ]
/// }
/// "#;
///
/// let payment_required: PaymentRequired = serde_json::from_str(json).unwrap();
/// assert_eq!(payment_required.x402_version, 2);
/// assert_eq!(payment_required.resource.url, "https://example.com/weather");
/// assert_eq!(payment_required.accepts.len(), 1);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    /// Protocol version identifier; always `2` for what this crate speaks.
    pub x402_version: u32,
    /// Human-readable failure detail from the resource server. Bounded by
    /// `MAX_ERROR_MESSAGE_LEN` bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_error_message"
    )]
    pub error: Option<String>,
    pub resource: ResourceInfo,
    #[serde(deserialize_with = "deserialize_accepts")]
    pub accepts: Vec<PaymentRequirements>,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extensions: serde_json::Map<String, serde_json::Value>,
}

/// The Stellar `exact` scheme's `payload` field: a base64-encoded XDR
/// `TransactionEnvelope` with a single `invokeHostFunction` operation and
/// signed authorization entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StellarPayload {
    /// Base64-encoded XDR `TransactionEnvelope`. Bounded by
    /// `MAX_TRANSACTION_LEN` bytes at deserialization.
    #[serde(deserialize_with = "deserialize_transaction")]
    pub transaction: String,
}

/// The credential a client sends back, carried base64-encoded in the
/// `PAYMENT-SIGNATURE` header.
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::PaymentPayload;
///
/// let json = r#"
/// {
///   "x402Version": 2,
///   "resource": {
///     "url": "https://example.com/weather",
///     "description": "Access to protected content",
///     "mimeType": "application/json"
///   },
///   "accepted": {
///     "scheme": "exact",
///     "network": "stellar:testnet",
///     "amount": "10000000",
///     "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
///     "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
///     "maxTimeoutSeconds": 60,
///     "extra": {
///       "areFeesSponsored": true
///     }
///   },
///   "payload": {
///     "transaction": "AAAAAgAAAABriIN4poutFUmHfB6FbFJu8GgXoPPTGQWREqFpPfvO1AAAAAAAAAAAAAAAAAAAAA..."
///   }
/// }
/// "#;
///
/// let payment: PaymentPayload = serde_json::from_str(json).unwrap();
/// assert_eq!(payment.x402_version, 2);
/// assert_eq!(
///     payment.resource.as_ref().unwrap().url,
///     "https://example.com/weather"
/// );
/// assert_eq!(payment.accepted.scheme, "exact");
/// assert_eq!(payment.accepted.amount, "10000000");
/// assert!(payment.payload.transaction.starts_with("AAAAAgAAAABriIN4"));
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    pub x402_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    pub accepted: PaymentRequirements,
    pub payload: StellarPayload,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extensions: serde_json::Map<String, serde_json::Value>,
}

/// The result of on-chain settlement, carried base64-encoded in the
/// `PAYMENT-RESPONSE` header, and returned as the JSON body of a
/// facilitator's `/settle`.
///
/// # Examples
///
/// Decode a successful settlement and inspect the on-chain identifiers the
/// facilitator reported:
///
/// ```rust
/// use sorocharge_x402::SettlementResponse;
///
/// let json = r#"{
///   "success": true,
///   "transaction": "3389e9f0f1a65f19736cacf544c2e825313e8447f569233bb8db39aa607c8889",
///   "network": "stellar:testnet",
///   "payer": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
///   "amount": "10000000"
/// }"#;
///
/// let settlement: SettlementResponse = serde_json::from_str(json).unwrap();
/// assert!(settlement.success);
/// assert_eq!(settlement.network, "stellar:testnet");
/// assert_eq!(
///     settlement.payer.as_deref(),
///     Some("GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO")
/// );
/// assert_eq!(settlement.amount.as_deref(), Some("10000000"));
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SettlementResponse {
    pub success: bool,
    /// The x402 reason code (see [`crate::ReasonCode`]) when `success` is
    /// false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// The transaction hash, or an empty string if none was broadcast.
    pub transaction: String,
    pub network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// The full error behind `error_reason`, for logs. Never serialized: it
    /// can carry internal detail a remote party should not see.
    #[serde(skip)]
    pub detail: Option<String>,
}

/// Where a settlement stands when its transaction hash is looked up, so a
/// caller holding a hash from [`crate::X402Error::SettlementUnknown`] can
/// reconcile it instead of guessing between "failed" and "paid".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SettlementStatus {
    /// The network has not included the transaction yet. It may still land
    /// or expire; ask again later.
    Pending { transaction: String },
    /// Included in a ledger and successful.
    Settled(SettlementResponse),
    /// Included in a ledger and failed there, or rejected.
    Failed(SettlementResponse),
}

/// The JSON body a facilitator's `/verify` returns.
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::VerifyResponse;
///
/// let json = r#"
/// {
///   "isValid": true,
///   "payer": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
/// }
/// "#;
///
/// let response: VerifyResponse = serde_json::from_str(json).unwrap();
/// assert!(response.is_valid);
/// assert!(response.invalid_reason.is_none());
/// assert_eq!(
///     response.payer.as_deref(),
///     Some("GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO")
/// );
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub is_valid: bool,
    /// The x402 reason code (see [`crate::ReasonCode`]) when `is_valid` is
    /// false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// The full error behind `invalid_reason`, for logs. Never serialized:
    /// it can carry internal detail a remote party should not see.
    #[serde(skip)]
    pub detail: Option<String>,
}

/// The JSON body a resource server sends to a facilitator's `/verify` or
/// `/settle` (identical shape for both, per spec §7.2).
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::VerifyRequest;
///
/// let json = r#"
/// {
///   "x402Version": 2,
///   "paymentPayload": {
///     "x402Version": 2,
///     "accepted": {
///       "scheme": "exact",
///       "network": "stellar:testnet",
///       "amount": "10000000",
///       "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
///       "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
///       "maxTimeoutSeconds": 60,
///       "extra": {
///         "areFeesSponsored": true
///       }
///     },
///     "payload": {
///       "transaction": "AAAAAgAAAABriIN4poutFUmHfB6FbFJu8GgXoPPTGQWREqFpPfvO1AAAAAAAAAAAAAAAAAAAAA..."
///     }
///   },
///   "paymentRequirements": {
///     "scheme": "exact",
///     "network": "stellar:testnet",
///     "amount": "10000000",
///     "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
///     "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
///     "maxTimeoutSeconds": 60,
///     "extra": {
///       "areFeesSponsored": true
///     }
///   }
/// }
/// "#;
///
/// let request: VerifyRequest = serde_json::from_str(json).unwrap();
/// assert_eq!(request.x402_version, 2);
/// assert_eq!(request.payment_payload.accepted.amount, "10000000");
/// assert_eq!(
///     request.payment_requirements.pay_to,
///     "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
/// );
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    pub x402_version: u32,
    pub payment_payload: PaymentPayload,
    pub payment_requirements: PaymentRequirements,
}

/// `/settle` takes the identical request shape as `/verify`.
pub type SettleRequest = VerifyRequest;

/// One entry in a facilitator's `/supported` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportedKind {
    pub x402_version: u32,
    pub scheme: String,
    pub network: String,
}

/// The JSON body a facilitator's `/supported` returns.
///
/// # Examples
///
/// Decode a `/supported` response and check which scheme/network pairs the
/// facilitator advertises:
///
/// ```rust
/// use sorocharge_x402::SupportedResponse;
///
/// let json = r#"{
///   "kinds": [
///     {
///       "x402Version": 2,
///       "scheme": "exact",
///       "network": "stellar:testnet"
///     }
///   ],
///   "extensions": [],
///   "signers": {
///     "stellar:*": [
///       "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
///     ]
///   }
/// }"#;
///
/// let supported: SupportedResponse = serde_json::from_str(json).unwrap();
/// assert_eq!(supported.kinds.len(), 1);
/// assert_eq!(supported.kinds[0].scheme, "exact");
/// assert_eq!(supported.kinds[0].network, "stellar:testnet");
/// assert_eq!(
///     supported.signers["stellar:*"][0],
///     "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
/// );
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportedResponse {
    pub kinds: Vec<SupportedKind>,
    pub extensions: Vec<String>,
    /// CAIP-2 pattern (e.g. `"stellar:*"`) to the facilitator's signer
    /// addresses.
    pub signers: BTreeMap<String, Vec<String>>,
}

/// A validating builder for [`PaymentRequirements`], for a resource server
/// writing the `accepts[]` entry of its `402`.
///
/// Every field that decides who is paid, in what, and how much has no
/// default: [`build`](Self::build) fails if the network, amount, asset or
/// recipient was never set, so a forgotten field cannot silently become a
/// testnet charge or a placeholder amount. Only the scheme (`"exact"`, the
/// one this crate implements), the timeout (60 seconds) and fee sponsorship
/// (on) have defaults.
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::PaymentRequirementsBuilder;
///
/// let requirements = PaymentRequirementsBuilder::new()
///     .network("stellar:testnet")
///     .amount("1000000")
///     .asset("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")
///     .pay_to("GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N")
///     .build()
///     .expect("valid requirements");
/// assert_eq!(requirements.max_timeout_seconds, 60);
///
/// // A missing recipient is an error, not a default.
/// assert!(PaymentRequirementsBuilder::new()
///     .network("stellar:testnet")
///     .amount("1000000")
///     .asset("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")
///     .build()
///     .is_err());
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct PaymentRequirementsBuilder {
    scheme: String,
    network: Option<String>,
    amount: Option<String>,
    asset: Option<String>,
    pay_to: Option<String>,
    max_timeout_seconds: u64,
    are_fees_sponsored: bool,
}

impl Default for PaymentRequirementsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PaymentRequirementsBuilder {
    /// A builder with only the non-monetary defaults set.
    pub fn new() -> Self {
        Self {
            scheme: "exact".to_string(),
            network: None,
            amount: None,
            asset: None,
            pay_to: None,
            max_timeout_seconds: 60,
            are_fees_sponsored: true,
        }
    }

    /// The payment scheme. Only `"exact"` builds.
    pub fn scheme(mut self, scheme: impl Into<String>) -> Self {
        self.scheme = scheme.into();
        self
    }

    /// The CAIP-2 network id: `"stellar:testnet"` or `"stellar:pubnet"`.
    pub fn network(mut self, network: impl Into<String>) -> Self {
        self.network = Some(network.into());
        self
    }

    /// The amount in the asset's base units, as a positive decimal string.
    pub fn amount(mut self, amount: impl Into<String>) -> Self {
        self.amount = Some(amount.into());
        self
    }

    /// The SEP-41 token contract (`C...`).
    pub fn asset(mut self, asset: impl Into<String>) -> Self {
        self.asset = Some(asset.into());
        self
    }

    /// The recipient account (`G...`).
    pub fn pay_to(mut self, pay_to: impl Into<String>) -> Self {
        self.pay_to = Some(pay_to.into());
        self
    }

    /// How long the payer's authorization may stay valid, in seconds; at
    /// least 1. A facilitator still applies its own ceiling.
    pub fn max_timeout_seconds(mut self, max_timeout_seconds: u64) -> Self {
        self.max_timeout_seconds = max_timeout_seconds;
        self
    }

    /// Whether the facilitator pays the transaction fee.
    pub fn are_fees_sponsored(mut self, are_fees_sponsored: bool) -> Self {
        self.are_fees_sponsored = are_fees_sponsored;
        self
    }

    /// Checks every field and builds the requirements.
    ///
    /// # Errors
    ///
    /// [`X402Error::InvalidScheme`], [`X402Error::UnsupportedNetwork`],
    /// [`X402Error::InvalidAmount`], [`X402Error::InvalidAsset`],
    /// [`X402Error::InvalidPayTo`] or [`X402Error::InvalidMaxTimeoutSeconds`]
    /// for the first field that is missing or does not parse.
    ///
    /// [`X402Error::InvalidScheme`]: crate::X402Error::InvalidScheme
    /// [`X402Error::UnsupportedNetwork`]: crate::X402Error::UnsupportedNetwork
    /// [`X402Error::InvalidAmount`]: crate::X402Error::InvalidAmount
    /// [`X402Error::InvalidAsset`]: crate::X402Error::InvalidAsset
    /// [`X402Error::InvalidPayTo`]: crate::X402Error::InvalidPayTo
    /// [`X402Error::InvalidMaxTimeoutSeconds`]: crate::X402Error::InvalidMaxTimeoutSeconds
    pub fn build(self) -> Result<PaymentRequirements, crate::error::X402Error> {
        use crate::error::X402Error;
        use stellar_xdr::ScAddress;

        if self.scheme != "exact" {
            return Err(X402Error::InvalidScheme {
                scheme: self.scheme,
            });
        }
        let network = self.network.unwrap_or_default();
        if network != "stellar:testnet" && network != "stellar:pubnet" {
            return Err(X402Error::UnsupportedNetwork { network });
        }
        let amount = self.amount.unwrap_or_default();
        // Canonical positive decimal only: no sign, whitespace or leading
        // zeros, so the string on the wire is exactly the amount checked.
        let canonical = !amount.is_empty()
            && amount.len() <= MAX_AMOUNT_LEN
            && amount.bytes().all(|b| b.is_ascii_digit())
            && !amount.starts_with('0');
        if !canonical || amount.parse::<i128>().map_or(true, |a| a <= 0) {
            return Err(X402Error::InvalidAmount { amount });
        }
        let asset = self.asset.unwrap_or_default();
        if !matches!(
            sorocharge_signer::parse_address(&asset),
            Ok(ScAddress::Contract(_))
        ) {
            return Err(X402Error::InvalidAsset { asset });
        }
        let pay_to = self.pay_to.unwrap_or_default();
        if !matches!(
            sorocharge_signer::parse_address(&pay_to),
            Ok(ScAddress::Account(_))
        ) {
            return Err(X402Error::InvalidPayTo { pay_to });
        }
        if self.max_timeout_seconds == 0 {
            return Err(X402Error::InvalidMaxTimeoutSeconds {
                max_timeout_seconds: self.max_timeout_seconds,
            });
        }
        Ok(PaymentRequirements {
            scheme: self.scheme,
            network,
            amount,
            asset,
            pay_to,
            max_timeout_seconds: self.max_timeout_seconds,
            extra: StellarExtra {
                are_fees_sponsored: self.are_fees_sponsored,
            },
        })
    }
}

/// A validating builder for the [`PaymentRequired`] body of a `402`.
///
/// # Examples
///
/// ```rust
/// use sorocharge_x402::{PaymentRequiredBuilder, PaymentRequirementsBuilder};
///
/// let requirements = PaymentRequirementsBuilder::new()
///     .network("stellar:testnet")
///     .amount("1000000")
///     .asset("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")
///     .pay_to("GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N")
///     .build()?;
/// let body = PaymentRequiredBuilder::new()
///     .resource_url("https://example.com/weather")
///     .add_accept(requirements)
///     .build()?;
/// assert_eq!(body.x402_version, 2);
/// # Ok::<(), sorocharge_x402::X402Error>(())
/// ```
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct PaymentRequiredBuilder {
    error: Option<String>,
    resource_url: String,
    description: Option<String>,
    mime_type: Option<String>,
    accepts: Vec<PaymentRequirements>,
    extensions: serde_json::Map<String, serde_json::Value>,
}

impl PaymentRequiredBuilder {
    /// An empty builder for an x402 version 2 body.
    pub fn new() -> Self {
        Self::default()
    }

    /// A human-readable reason, such as why an earlier payment was refused.
    pub fn error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }

    /// The URL of the protected resource. Required; a client refuses to pay
    /// when it does not match the URL it requested.
    pub fn resource_url(mut self, url: impl Into<String>) -> Self {
        self.resource_url = url.into();
        self
    }

    /// A description of the resource.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// The resource's MIME type.
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Adds one accepted way to pay, built with [`PaymentRequirementsBuilder`].
    pub fn add_accept(mut self, requirement: PaymentRequirements) -> Self {
        self.accepts.push(requirement);
        self
    }

    /// Protocol extensions, passed through as given.
    pub fn extensions(mut self, extensions: serde_json::Map<String, serde_json::Value>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Builds the body.
    ///
    /// # Errors
    ///
    /// [`X402Error::InvalidPaymentRequired`](crate::X402Error::InvalidPaymentRequired)
    /// if the resource URL is empty or no way to pay was added.
    pub fn build(self) -> Result<PaymentRequired, crate::error::X402Error> {
        use crate::error::X402Error;
        if self.resource_url.is_empty() {
            return Err(X402Error::InvalidPaymentRequired {
                reason: "resource url cannot be empty".to_string(),
            });
        }
        if self.accepts.is_empty() {
            return Err(X402Error::InvalidPaymentRequired {
                reason: "accepts cannot be empty".to_string(),
            });
        }
        Ok(PaymentRequired {
            x402_version: 2,
            error: self.error,
            resource: ResourceInfo {
                url: self.resource_url,
                description: self.description,
                mime_type: self.mime_type,
            },
            accepts: self.accepts,
            extensions: self.extensions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim from `specs/schemes/exact/scheme_exact_stellar.md`'s
    /// `PaymentRequirements` example in `x402-foundation/x402`.
    const PAYMENT_REQUIREMENTS_JSON: &str = r#"
    {
      "scheme": "exact",
      "network": "stellar:testnet",
      "amount": "10000000",
      "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
      "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
      "maxTimeoutSeconds": 60,
      "extra": {
        "areFeesSponsored": true
      }
    }
    "#;

    /// Verbatim from the same spec's "Full `PaymentPayload` object" example.
    const PAYMENT_PAYLOAD_JSON: &str = r#"
    {
      "x402Version": 2,
      "resource": {
        "url": "https://example.com/weather",
        "description": "Access to protected content",
        "mimeType": "application/json"
      },
      "accepted": {
        "scheme": "exact",
        "network": "stellar:testnet",
        "amount": "10000000",
        "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
        "payTo": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO",
        "maxTimeoutSeconds": 60,
        "extra": {
          "areFeesSponsored": true
        }
      },
      "payload": {
        "transaction": "AAAAAgAAAABriIN4poutFUmHfB6FbFJu8GgXoPPTGQWREqFpPfvO1AAAAAAAAAAAAAAAAAAAAA..."
      }
    }
    "#;

    /// Verbatim from the same spec's `SettlementResponse` example.
    const SETTLEMENT_RESPONSE_JSON: &str = r#"
    {
      "success": true,
      "transaction": "a1b2c3d4e5f6...",
      "network": "stellar:testnet",
      "payer": "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
    }
    "#;

    #[test]
    fn payment_requirements_matches_spec_example_field_for_field() {
        let parsed: PaymentRequirements = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON).unwrap();
        assert_eq!(parsed.scheme, "exact");
        assert_eq!(parsed.network, "stellar:testnet");
        assert_eq!(parsed.amount, "10000000");
        assert_eq!(
            parsed.asset,
            "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA"
        );
        assert_eq!(
            parsed.pay_to,
            "GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO"
        );
        assert_eq!(parsed.max_timeout_seconds, 60);
        assert!(parsed.extra.are_fees_sponsored);

        // Round-trip: re-serializing must reproduce the spec's exact field names.
        let value: serde_json::Value = serde_json::to_value(&parsed).unwrap();
        for key in [
            "scheme",
            "network",
            "amount",
            "asset",
            "payTo",
            "maxTimeoutSeconds",
            "extra",
        ] {
            assert!(
                value.get(key).is_some(),
                "missing field {key} after round-trip"
            );
        }
        assert!(value["extra"].get("areFeesSponsored").is_some());
    }

    #[test]
    fn payment_payload_matches_spec_example_field_for_field() {
        let parsed: PaymentPayload = serde_json::from_str(PAYMENT_PAYLOAD_JSON).unwrap();
        assert_eq!(parsed.x402_version, 2);
        assert_eq!(
            parsed.resource.as_ref().unwrap().url,
            "https://example.com/weather"
        );
        assert_eq!(parsed.accepted.scheme, "exact");
        assert!(parsed.payload.transaction.starts_with("AAAAAgAAAABriIN4"));

        let value: serde_json::Value = serde_json::to_value(&parsed).unwrap();
        for key in ["x402Version", "resource", "accepted", "payload"] {
            assert!(
                value.get(key).is_some(),
                "missing field {key} after round-trip"
            );
        }
    }

    #[test]
    fn settlement_response_matches_spec_example_field_for_field() {
        let parsed: SettlementResponse = serde_json::from_str(SETTLEMENT_RESPONSE_JSON).unwrap();
        assert!(parsed.success);
        assert_eq!(parsed.transaction, "a1b2c3d4e5f6...");
        assert_eq!(parsed.network, "stellar:testnet");
        assert_eq!(
            parsed.payer.as_deref(),
            Some("GBHEGW3KWOY2OFH767EDALFGCUTBOEVBDQMCKU4APMDLQNBW5QV3W3KO")
        );
    }

    /// Wraps `resource` (and an optional `error`) in a minimal but
    /// complete `PaymentRequired` body, reusing the spec's own `accepts[0]`
    /// example so each length test varies exactly one field.
    fn payment_required_json(resource: serde_json::Value, error: Option<String>) -> String {
        let accepts: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        serde_json::json!({
            "x402Version": 2,
            "error": error,
            "resource": resource,
            "accepts": [accepts],
            "extensions": {},
        })
        .to_string()
    }

    /// Deserializes `json` and asserts it fails with exactly the
    /// field-specific length error. The failure itself is the proof that
    /// an over-long field is rejected rather than silently truncated — a
    /// truncating implementation would have decoded successfully.
    fn assert_field_too_long(json: &str, field: &str, max: usize, actual: usize) {
        let err = serde_json::from_str::<PaymentRequired>(json)
            .expect_err("an over-long field must be rejected, not accepted or truncated");
        let msg = err.to_string();
        let expected = format!(
            "field `{field}` exceeds its maximum length of {max} bytes (got {actual} bytes)"
        );
        assert!(
            msg.contains(&expected),
            "expected error containing {expected:?}, got: {msg}"
        );
    }

    #[test]
    fn oversized_description_is_rejected_not_truncated() {
        let json = payment_required_json(
            serde_json::json!({
                "url": "https://example.com/weather",
                "description": "d".repeat(MAX_DESCRIPTION_LEN + 1),
            }),
            None,
        );
        assert_field_too_long(
            &json,
            "description",
            MAX_DESCRIPTION_LEN,
            MAX_DESCRIPTION_LEN + 1,
        );
    }

    #[test]
    fn oversized_url_is_rejected_with_specific_error() {
        let json = payment_required_json(
            serde_json::json!({ "url": "u".repeat(MAX_URL_LEN + 1) }),
            None,
        );
        assert_field_too_long(&json, "url", MAX_URL_LEN, MAX_URL_LEN + 1);
    }

    #[test]
    fn oversized_mime_type_is_rejected_with_specific_error() {
        let json = payment_required_json(
            serde_json::json!({
                "url": "https://example.com/weather",
                "mimeType": "m".repeat(MAX_MIME_TYPE_LEN + 1),
            }),
            None,
        );
        assert_field_too_long(&json, "mimeType", MAX_MIME_TYPE_LEN, MAX_MIME_TYPE_LEN + 1);
    }

    #[test]
    fn oversized_payment_required_error_is_rejected_with_specific_error() {
        let json = payment_required_json(
            serde_json::json!({ "url": "https://example.com/weather" }),
            Some("e".repeat(MAX_ERROR_MESSAGE_LEN + 1)),
        );
        assert_field_too_long(
            &json,
            "error",
            MAX_ERROR_MESSAGE_LEN,
            MAX_ERROR_MESSAGE_LEN + 1,
        );
    }

    #[test]
    fn oversized_payment_requirements_fields_are_rejected_with_specific_error() {
        let base: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        for (field, max) in [
            ("scheme", MAX_SCHEME_LEN),
            ("network", MAX_NETWORK_LEN),
            ("amount", MAX_AMOUNT_LEN),
            ("asset", MAX_STRKEY_LEN),
            ("payTo", MAX_STRKEY_LEN),
        ] {
            let mut accepts = base.clone();
            accepts[field] = "x".repeat(max + 1).into();
            let json = serde_json::json!({
                "x402Version": 2,
                "resource": { "url": "https://example.com/weather" },
                "accepts": [accepts],
                "extensions": {},
            })
            .to_string();
            assert_field_too_long(&json, field, max, max + 1);
        }
    }

    #[test]
    fn fields_exactly_at_their_maximum_length_are_accepted_verbatim() {
        let url = "u".repeat(MAX_URL_LEN);
        let description = "d".repeat(MAX_DESCRIPTION_LEN);
        let mime_type = "m".repeat(MAX_MIME_TYPE_LEN);
        let error = "e".repeat(MAX_ERROR_MESSAGE_LEN);
        let json = payment_required_json(
            serde_json::json!({
                "url": &url,
                "description": &description,
                "mimeType": &mime_type,
            }),
            Some(error.clone()),
        );

        let parsed: PaymentRequired =
            serde_json::from_str(&json).expect("at-limit values must decode");
        assert_eq!(parsed.resource.url, url);
        assert_eq!(
            parsed.resource.description.as_deref(),
            Some(description.as_str())
        );
        assert_eq!(
            parsed.resource.mime_type.as_deref(),
            Some(mime_type.as_str())
        );
        assert_eq!(parsed.error.as_deref(), Some(error.as_str()));

        // `accepts[]` entries at their bounds decode verbatim too.
        let mut accepts: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        accepts["scheme"] = "s".repeat(MAX_SCHEME_LEN).into();
        accepts["network"] = "n".repeat(MAX_NETWORK_LEN).into();
        accepts["amount"] = "1".repeat(MAX_AMOUNT_LEN).into();
        accepts["asset"] = "a".repeat(MAX_STRKEY_LEN).into();
        accepts["payTo"] = "p".repeat(MAX_STRKEY_LEN).into();
        let json = serde_json::json!({
            "x402Version": 2,
            "resource": { "url": "https://example.com/weather" },
            "accepts": [accepts],
            "extensions": {},
        })
        .to_string();
        let parsed: PaymentRequired =
            serde_json::from_str(&json).expect("at-limit values must decode");
        assert_eq!(parsed.accepts[0].scheme, "s".repeat(MAX_SCHEME_LEN));
        assert_eq!(parsed.accepts[0].network, "n".repeat(MAX_NETWORK_LEN));
        assert_eq!(parsed.accepts[0].amount, "1".repeat(MAX_AMOUNT_LEN));
        assert_eq!(parsed.accepts[0].asset, "a".repeat(MAX_STRKEY_LEN));
        assert_eq!(parsed.accepts[0].pay_to, "p".repeat(MAX_STRKEY_LEN));
    }

    #[test]
    fn accepts_at_the_limit_is_accepted() {
        let entry: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        let accepts: Vec<serde_json::Value> = (0..MAX_ACCEPTS).map(|_| entry.clone()).collect();
        let json = serde_json::json!({
            "x402Version": 2,
            "resource": { "url": "https://example.com/weather" },
            "accepts": accepts,
            "extensions": {},
        })
        .to_string();
        let parsed: PaymentRequired =
            serde_json::from_str(&json).expect("accepts at MAX_ACCEPTS must be accepted");
        assert_eq!(parsed.accepts.len(), MAX_ACCEPTS);
    }

    #[test]
    fn accepts_over_the_limit_is_rejected() {
        let entry: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        let accepts: Vec<serde_json::Value> = (0..MAX_ACCEPTS + 1).map(|_| entry.clone()).collect();
        let json = serde_json::json!({
            "x402Version": 2,
            "resource": { "url": "https://example.com/weather" },
            "accepts": accepts,
            "extensions": {},
        })
        .to_string();
        let err = serde_json::from_str::<PaymentRequired>(&json)
            .expect_err("accepts with MAX_ACCEPTS+1 entries must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("accepts") && msg.contains(&MAX_ACCEPTS.to_string()),
            "expected an error mentioning 'accepts' and the limit {MAX_ACCEPTS}, got: {msg}"
        );
    }

    #[test]
    fn length_limits_count_utf8_bytes_not_characters() {
        // "é" is two UTF-8 bytes: 1025 of them exceed MAX_DESCRIPTION_LEN in
        // bytes while sitting well within it in characters. The byte count
        // is what protects the byte budget, so the byte count wins.
        let description = "é".repeat(MAX_DESCRIPTION_LEN / 2 + 1); // 1025 chars = 2050 bytes
        let json = payment_required_json(
            serde_json::json!({
                "url": "https://example.com/weather",
                "description": &description,
            }),
            None,
        );
        assert_field_too_long(
            &json,
            "description",
            MAX_DESCRIPTION_LEN,
            MAX_DESCRIPTION_LEN + 2,
        );
    }

    /// Loads a document the pinned reference x402 package generated
    /// (`tests/golden_vectors/generate_x402.mjs`), checking which package and
    /// version produced it.
    fn reference_document(name: &str) -> serde_json::Value {
        let path = format!(
            "{}/../../tests/golden_vectors/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(path).expect("x402 golden fixture must exist");
        let mut fixture: serde_json::Value =
            serde_json::from_slice(&bytes).expect("x402 golden fixture must be valid JSON");
        assert_eq!(fixture["referencePackage"], "@x402/stellar");
        assert!(fixture["referenceVersion"].is_string());
        fixture["document"].take()
    }

    /// Deserializes a reference document into `T`, serializes it back, and
    /// requires the result to be semantically equal (same keys and values;
    /// key order is irrelevant). A renamed, dropped or wrongly optional field
    /// shows up here as a difference.
    fn assert_reference_round_trip<T>(name: &str) -> T
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let document = reference_document(name);
        let typed: T = serde_json::from_value(document.clone())
            .unwrap_or_else(|e| panic!("{name}: reference document does not deserialize: {e}"));
        let reserialized = serde_json::to_value(&typed).expect("serialize");
        assert_eq!(
            reserialized, document,
            "{name}: round trip through the Rust type changed the document"
        );
        typed
    }

    #[test]
    fn x402_payment_required_golden_vector_round_trips() {
        let value: PaymentRequired = assert_reference_round_trip("x402_payment_required.json");
        assert_eq!(value.x402_version, 2);
        assert_eq!(value.accepts.len(), 1);
        assert!(value.accepts[0].extra.are_fees_sponsored);
    }

    #[test]
    fn x402_payment_payload_golden_vector_round_trips() {
        let value: PaymentPayload = assert_reference_round_trip("x402_payment_payload.json");
        assert_eq!(value.x402_version, 2);
        assert_eq!(value.accepted.scheme, "exact");
    }

    #[test]
    fn x402_verify_request_golden_vector_round_trips() {
        let value: VerifyRequest = assert_reference_round_trip("x402_verify_request.json");
        assert_eq!(
            value.payment_payload.accepted.pay_to,
            value.payment_requirements.pay_to
        );
    }

    #[test]
    fn x402_settlement_response_golden_vector_round_trips() {
        let value: SettlementResponse =
            assert_reference_round_trip("x402_settlement_response.json");
        assert!(value.success);
    }

    #[test]
    fn x402_supported_response_golden_vector_round_trips() {
        let value: SupportedResponse = assert_reference_round_trip("x402_supported_response.json");
        assert_eq!(value.kinds.len(), 1);
    }
    #[test]
    fn oversized_transaction_envelope_is_rejected_at_deserialization() {
        let accepted: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        let transaction = "A".repeat(MAX_TRANSACTION_LEN + 1);
        let json = serde_json::json!({
            "x402Version": 2,
            "accepted": accepted,
            "payload": { "transaction": transaction },
        })
        .to_string();

        let err = serde_json::from_str::<PaymentPayload>(&json)
            .expect_err("an over-long transaction envelope must be rejected");
        let msg = err.to_string();
        let expected = format!(
            "field `transaction` exceeds its maximum length of {MAX_TRANSACTION_LEN} bytes (got {} bytes)",
            MAX_TRANSACTION_LEN + 1
        );
        assert!(
            msg.contains(&expected),
            "expected error containing {expected:?}, got: {msg}"
        );
    }

    #[test]
    fn transaction_envelope_at_its_maximum_length_is_accepted() {
        let accepted: serde_json::Value = serde_json::from_str(PAYMENT_REQUIREMENTS_JSON)
            .expect("the spec's own example must parse");
        let transaction = "A".repeat(MAX_TRANSACTION_LEN);
        let json = serde_json::json!({
            "x402Version": 2,
            "accepted": accepted,
            "payload": { "transaction": transaction },
        })
        .to_string();

        let parsed: PaymentPayload =
            serde_json::from_str(&json).expect("an at-limit transaction decodes");
        assert_eq!(parsed.payload.transaction.len(), MAX_TRANSACTION_LEN);
    }

    const BUILDER_ASSET: &str = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
    const BUILDER_PAY_TO: &str = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";

    fn complete_builder() -> PaymentRequirementsBuilder {
        PaymentRequirementsBuilder::new()
            .network("stellar:testnet")
            .amount("1000000")
            .asset(BUILDER_ASSET)
            .pay_to(BUILDER_PAY_TO)
    }

    #[test]
    fn builder_builds_complete_requirements_and_body() {
        let requirements = complete_builder().build().expect("valid requirements");
        assert_eq!(requirements.scheme, "exact");
        assert_eq!(requirements.amount, "1000000");
        assert!(requirements.extra.are_fees_sponsored);
        let body = PaymentRequiredBuilder::new()
            .resource_url("https://example.com/resource")
            .add_accept(requirements)
            .build()
            .expect("valid body");
        assert_eq!(body.x402_version, 2);
        assert_eq!(body.accepts.len(), 1);
    }

    #[test]
    fn builder_has_no_default_for_who_is_paid_in_what_or_how_much() {
        use crate::error::X402Error;
        let base = PaymentRequirementsBuilder::new();
        assert!(matches!(
            base.clone()
                .amount("1")
                .asset(BUILDER_ASSET)
                .pay_to(BUILDER_PAY_TO)
                .build(),
            Err(X402Error::UnsupportedNetwork { .. })
        ));
        assert!(matches!(
            base.clone()
                .network("stellar:testnet")
                .asset(BUILDER_ASSET)
                .pay_to(BUILDER_PAY_TO)
                .build(),
            Err(X402Error::InvalidAmount { .. })
        ));
        assert!(matches!(
            base.clone()
                .network("stellar:testnet")
                .amount("1")
                .pay_to(BUILDER_PAY_TO)
                .build(),
            Err(X402Error::InvalidAsset { .. })
        ));
        assert!(matches!(
            base.network("stellar:testnet")
                .amount("1")
                .asset(BUILDER_ASSET)
                .build(),
            Err(X402Error::InvalidPayTo { .. })
        ));
    }

    #[test]
    fn builder_rejects_each_malformed_field() {
        use crate::error::X402Error;
        for amount in [
            "0",
            "-1",
            "01",
            " 1",
            "1.5",
            "not-a-number",
            "170141183460469231731687303715884105728",
        ] {
            assert!(
                matches!(
                    complete_builder().amount(amount).build(),
                    Err(X402Error::InvalidAmount { .. })
                ),
                "amount {amount:?} was accepted"
            );
        }
        // An account is not a token contract, and a contract is not a recipient account.
        assert!(matches!(
            complete_builder().asset(BUILDER_PAY_TO).build(),
            Err(X402Error::InvalidAsset { .. })
        ));
        assert!(matches!(
            complete_builder().pay_to(BUILDER_ASSET).build(),
            Err(X402Error::InvalidPayTo { .. })
        ));
        assert!(matches!(
            complete_builder().network("stellar:futurenet").build(),
            Err(X402Error::UnsupportedNetwork { .. })
        ));
        assert!(matches!(
            complete_builder().scheme("upto").build(),
            Err(X402Error::InvalidScheme { .. })
        ));
        assert!(matches!(
            complete_builder().max_timeout_seconds(0).build(),
            Err(X402Error::InvalidMaxTimeoutSeconds { .. })
        ));
    }

    #[test]
    fn body_builder_requires_a_resource_and_a_way_to_pay() {
        use crate::error::X402Error;
        let requirements = complete_builder().build().expect("valid requirements");
        assert!(matches!(
            PaymentRequiredBuilder::new()
                .add_accept(requirements)
                .build(),
            Err(X402Error::InvalidPaymentRequired { .. })
        ));
        assert!(matches!(
            PaymentRequiredBuilder::new()
                .resource_url("https://example.com")
                .build(),
            Err(X402Error::InvalidPaymentRequired { .. })
        ));
    }
}
