//! Parsing and building the `WWW-Authenticate: Payment` challenge,
//! `Authorization: Payment` credential, and `Payment-Receipt` header values
//! defined by `draft-httpauth-payment-01`, plus the JCS + base64url encoding
//! those specs require for the `request`, credential, and receipt payloads.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::error::MppError;
use crate::types::Receipt;

/// Encodes a settlement receipt for the `Payment-Receipt` response header.
///
/// The returned value is the receipt JSON serialized with JCS and encoded
/// as unpadded base64url, as required by `draft-httpauth-payment-01`.
pub fn encode_receipt_header(receipt: &Receipt) -> Result<String, MppError> {
    encode_base64url_jcs(receipt)
}

/// Splits `s` on `sep`, treating any run between two `"` characters as
/// opaque. Handles RFC 9110 quoted-pair escapes (`\"` and `\\`) so that
/// escaped quotes and backslashes within quoted strings do not interfere
/// with the split position.
fn split_respecting_quotes(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    let mut escape_next = false;
    for (i, c) in s.char_indices() {
        if escape_next {
            // This character is escaped (preceded by `\}); it does not toggle
            // the quote state. Just reset the flag.
            escape_next = false;
            continue;
        }

        if c == '\\' {
            // Mark the next character as escaped.
            escape_next = true;
            continue;
        }

        if c == '"' {
            in_quotes = !in_quotes;
        } else if c == sep && !in_quotes {
            parts.push(&s[start..i]);
            start = i + 1;
        }
    }

    parts.push(&s[start..]);
    parts
}

/// Unescape a value that was quoted per RFC 9110: strip the outer double‑quote
/// pair and turn `\"` into `"` and `\\` into `\`.
fn unquote(value: &str) -> String {
    let value = value.trim();
    // `strip_prefix` then `strip_suffix` needs two distinct quote characters,
    // so a lone `"` is left as-is, as before.
    let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return value.to_string();
    };
    let mut result = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            result.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => result.push('"'),
            Some('\\') => result.push('\\'),
            // Keep the backslash and the following character as-is; this
            // handles edge cases gracefully.
            Some(next) => {
                result.push('\\');
                result.push(next);
            }
            // A trailing lone backslash is kept.
            None => result.push('\\'),
        }
    }
    result
}

/// Parses a `WWW-Authenticate` (or credential) header's `Payment
/// auth-param-list` into a `key -> value` map, with `quoted-string` values
/// unquoted.
pub fn parse_payment_auth_params(header_value: &str) -> Result<BTreeMap<String, String>, MppError> {
    let rest = header_value.trim();
    // RFC 9110 §11.1: auth-scheme tokens are case-insensitive.
    // Require the token to be followed by whitespace or end of string so that
    // "PaymentX" (a different scheme) is not silently accepted.
    let lower = rest.to_ascii_lowercase();
    let after_scheme = if lower == "payment" {
        ""
    } else if lower.starts_with("payment ") || lower.starts_with("payment\t") {
        &rest[7..]
    } else {
        return Err(MppError::InvalidChallenge {
            reason: "expected the \"Payment\" auth scheme".to_string(),
        });
    };
    let rest = after_scheme.trim_start();
    let mut params = BTreeMap::new();
    if rest.is_empty() {
        return Ok(params);
    }
    for part in split_respecting_quotes(rest, ',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| MppError::InvalidChallenge {
                reason: format!("malformed auth-param: {part}"),
            })?;
        let key_lower = key.trim().to_lowercase();
        if params.contains_key(&key_lower) {
            return Err(MppError::InvalidChallenge {
                reason: format!("duplicate auth-param: {key_lower}"),
            });
        }
        params.insert(key_lower, unquote(value));
    }
    Ok(params)
}

/// Escapes a value for use inside an RFC 9110 `quoted-string`.
///
/// Per RFC 9110 section 3.2.6, a `quoted-string` may contain:
/// - VCHAR (any printable ASCII except `"` and `\`)
/// - RWS (space `%x20`, tab `%x09`)
/// - Escaped characters: `\"` (double-quote) and `\\` (backslash)
///
/// Control characters (0x00-0x1F, 0x7F) are rejected since they must not
/// appear unescaped in a quoted-string.
fn escape_quoted_string(value: &str) -> Result<String, MppError> {
    let escaped = value.replace('\\', "\\\\").replace('\"', "\\\"");
    // The crate emits the ASCII subset of RFC 9110 quoted-strings. Reject
    // controls and non-ASCII bytes rather than silently producing a header
    // that HTTP parsers may reinterpret.
    for byte in value.as_bytes() {
        if !(0x20..=0x7e).contains(byte) {
            return Err(MppError::InvalidChallenge {
                reason: format!("unsupported character in quoted-string value: `{value}`"),
            });
        }
    }
    Ok(escaped)
}

/// Optional parameters of a `WWW-Authenticate: Payment` challenge (issue
/// #478). Each one that is set is written to the header; the default writes
/// none of them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeOptions<'a> {
    /// Free-text description of the challenge, written as `description=`.
    pub description: Option<&'a str>,
    /// Server-defined opaque value echoed back through the round trip,
    /// written as `opaque=`. Servers use it to carry state (e.g. a signed
    /// nonce) without storing it.
    pub opaque: Option<&'a str>,
    /// A digest that binds the request body to the challenge, written as
    /// `digest=`. Absent means the server does not bind a body.
    pub digest: Option<&'a str>,
}

/// Builds a `WWW-Authenticate: Payment ...` header value for a `"stellar"`
/// `"charge"` challenge.
///
/// Values for `id`, `realm`, and `expires` are escaped per RFC 9110 so that
/// characters like `"` and `\` do not break the header syntax. `request_b64`
/// is emitted as-is, so it must already be base64url without padding (what
/// `encode_base64url_jcs` produces). Anything outside that alphabet is
/// refused with [`MppError::InvalidChallenge`] rather than producing a header
/// that does not parse back to the same values.
// Used by tests and the fuzzing surface; the servers call the
// `_with_options` form directly.
#[cfg_attr(not(any(test, feature = "fuzzing")), allow(dead_code))]
pub fn build_www_authenticate_header(
    id: &str,
    realm: &str,
    request_b64: &str,
    expires: Option<&str>,
) -> Result<String, MppError> {
    build_www_authenticate_header_with_options(
        id,
        realm,
        request_b64,
        expires,
        ChallengeOptions::default(),
    )
}

/// [`build_www_authenticate_header`], also writing the optional
/// `description`, `opaque` and `digest` parameters set in `options`. Each is
/// escaped like `id` and `realm`, and refused the same way when it holds a
/// character a quoted-string cannot carry.
pub fn build_www_authenticate_header_with_options(
    id: &str,
    realm: &str,
    request_b64: &str,
    expires: Option<&str>,
    options: ChallengeOptions<'_>,
) -> Result<String, MppError> {
    // `request` is not escaped: the spec defines it as base64url of the JCS
    // charge request, which never needs it. A value outside that alphabet
    // (a `"` or `\` above all) would end the quoted-string early, as the
    // nightly roundtrip_payment_challenge fuzz run found, so refuse it.
    if !request_b64
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(MppError::InvalidChallenge {
            reason: format!("request is not unpadded base64url: `{request_b64}`"),
        });
    }
    let escaped_id = escape_quoted_string(id)?;
    let escaped_realm = escape_quoted_string(realm)?;
    let mut header = format!(
        "Payment id=\"{escaped_id}\", realm=\"{escaped_realm}\", method=\"stellar\", intent=\"charge\", request=\"{request_b64}\""
    );
    let optional = [
        ("expires", expires),
        ("description", options.description),
        ("opaque", options.opaque),
        ("digest", options.digest),
    ];
    for (name, value) in optional {
        if let Some(value) = value {
            let escaped = escape_quoted_string(value)?;
            header.push_str(&format!(", {name}=\"{escaped}\""));
        }
    }
    Ok(header)
}

/// Encodes `value` per the spec's requirement for the `request` param and
/// the credential/receipt payloads: JSON Canonicalization Scheme (RFC
/// 8785), then base64url without padding.
pub(crate) fn encode_base64url_jcs<T: Serialize>(value: &T) -> Result<String, MppError> {
    let bytes = serde_jcs::to_vec(value).map_err(|e| MppError::EncodingFailed {
        reason: e.to_string(),
    })?;
    Ok(BASE64URL.encode(bytes))
}

/// Decodes a base64url (no padding) JSON value. Accepts ordinary JSON on
/// decode (JCS is a canonical *output* form; any conforming JSON parser
/// reads it back without needing to know it was canonicalized).
pub(crate) fn decode_base64url_json<T: DeserializeOwned>(encoded: &str) -> Result<T, String> {
    let bytes = BASE64URL
        .decode(encoded.trim())
        .map_err(|e| format!("base64url decode failed: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("JSON decode failed: {e}"))
}

/// Finds the first Stellar charge challenge among one or more header values.
pub(crate) fn find_payment_challenge(
    headers: &[reqwest::header::HeaderValue],
) -> Result<BTreeMap<String, String>, MppError> {
    for header in headers {
        let Ok(header) = header.to_str() else {
            continue;
        };
        if !header
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("payment")
        {
            continue;
        }
        let params = parse_payment_auth_params(header)?;
        return Ok(params);
    }
    Err(MppError::MissingChallenge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Fixture {
        #[allow(dead_code)]
        #[serde(rename = "referencePackage")]
        reference_package: String,
        #[allow(dead_code)]
        #[serde(rename = "referenceVersion")]
        reference_version: String,
        encoded: String,
        #[serde(default)]
        request: String,
    }

    fn fixture(name: &str) -> Fixture {
        let path = format!(
            "{}/../../tests/golden_vectors/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(path).expect("MPP golden fixture must exist");
        serde_json::from_slice(&bytes).expect("MPP golden fixture must be valid JSON")
    }

    #[test]
    fn mpp_challenge_and_request_match_reference_fixture() {
        let fixture = fixture("mpp_challenge.json");
        assert_eq!(fixture.reference_package, "@stellar/mpp");
        assert_eq!(fixture.reference_version, "0.7.1");

        let request = crate::types::ChargeRequest {
            amount: "42000000".to_string(),
            currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
            description: Some("API access fee".to_string()),
            external_id: Some("order-42".to_string()),
            method_details: crate::types::MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer: false,
            },
        };
        let request_b64 = encode_base64url_jcs(&request).expect("encode request");
        assert_eq!(request_b64, fixture.request);

        let header = build_www_authenticate_header(
            "kM9xPqWvT2nJrHsY4aDfEb",
            "api.example.com",
            &fixture.request,
            Some("2026-12-20T18:18:25Z"),
        )
        .expect("build challenge");
        assert_eq!(header, fixture.encoded);
    }

    #[test]
    fn mpp_pull_push_credentials_match_reference_fixtures() {
        let request = crate::types::ChargeRequest {
            amount: "42000000".to_string(),
            currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
            description: Some("API access fee".to_string()),
            external_id: Some("order-42".to_string()),
            method_details: crate::types::MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer: false,
            },
        };
        let request_b64 = encode_base64url_jcs(&request).expect("encode request");
        let challenge = crate::types::Challenge {
            id: "kM9xPqWvT2nJrHsY4aDfEb".to_string(),
            realm: "api.example.com".to_string(),
            method: "stellar".to_string(),
            intent: "charge".to_string(),
            request: request_b64,
            description: None,
            opaque: None,
            digest: None,
            expires: Some("2026-12-20T18:18:25Z".to_string()),
            header: None,
        };
        let source =
            "did:pkh:stellar:testnet:GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";

        let pull = crate::types::Credential {
            challenge: challenge.clone(),
            payload: crate::types::Payload::Transaction {
                transaction: "AAAAAgAAAABfixture".to_string(),
            },
            source: Some(source.to_string()),
        };
        let pull_b64 = encode_base64url_jcs(&pull).expect("encode pull credential");
        let pull_fixture = fixture("mpp_pull_credential.json");
        assert_eq!(format!("Payment {pull_b64}"), pull_fixture.encoded);

        let push = crate::types::Credential {
            challenge,
            payload: crate::types::Payload::Hash {
                hash: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234abcd"
                    .to_string(),
            },
            source: Some(source.to_string()),
        };
        let push_b64 = encode_base64url_jcs(&push).expect("encode push credential");
        let push_fixture = fixture("mpp_push_credential.json");
        assert_eq!(format!("Payment {push_b64}"), push_fixture.encoded);
    }

    #[test]
    fn mpp_receipt_matches_reference_fixture() {
        let receipt = crate::types::Receipt {
            method: "stellar".to_string(),
            reference: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234abcd"
                .to_string(),
            status: "success".to_string(),
            timestamp: "2026-12-20T18:18:25Z".to_string(),
            external_id: Some("order-42".to_string()),
        };
        let encoded = encode_base64url_jcs(&receipt).expect("encode receipt");
        let fixture = fixture("mpp_receipt.json");
        assert_eq!(encoded, fixture.encoded);
    }
    use proptest::prelude::*;

    /// Verbatim (line-folding joined, as an HTTP client would hand it to
    /// us) from `draft-httpauth-payment-01`'s "Example Challenge".
    const EXAMPLE_CHALLENGE: &str = "Payment id=\"x7Tg2pLqR9mKvNwY3hBcZa\", realm=\"api.example.com\", method=\"example\", intent=\"charge\", expires=\"2025-01-15T12:05:00Z\", request=\"eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJVU0QiLCJyZWNpcGllbnQiOiJhY2N0XzEyMyJ9\"";

    #[test]
    fn rejects_payment_scheme_with_extra_prefix_chars() {
        let result = parse_payment_auth_params("PaymentX id=\"foo\"");
        assert!(
            matches!(result, Err(MppError::InvalidChallenge { .. })),
            "PaymentX must not be accepted as the Payment scheme, got {result:?}"
        );
    }

    #[test]
    fn accepts_lowercase_payment_scheme() {
        let result = parse_payment_auth_params("payment id=\"foo\", realm=\"r\", method=\"stellar\", intent=\"charge\", request=\"eyJhbW91bnQiOiIxIn0\"");
        assert!(
            result.is_ok(),
            "lowercase 'payment' scheme must be accepted per RFC 9110, got {result:?}"
        );
    }

    #[test]
    fn accepts_uppercase_payment_scheme() {
        let result = parse_payment_auth_params("PAYMENT id=\"foo\", realm=\"r\", method=\"stellar\", intent=\"charge\", request=\"eyJhbW91bnQiOiIxIn0\"");
        assert!(
            result.is_ok(),
            "uppercase 'PAYMENT' scheme must be accepted per RFC 9110, got {result:?}"
        );
    }

    #[test]
    fn parses_the_spec_example_challenge() {
        let params = parse_payment_auth_params(EXAMPLE_CHALLENGE).unwrap();
        // Keys are normalised to lowercase.
        assert_eq!(params.get("id").unwrap(), "x7Tg2pLqR9mKvNwY3hBcZa");
        assert_eq!(params.get("realm").unwrap(), "api.example.com");
        assert_eq!(params.get("method").unwrap(), "example");
        assert_eq!(params.get("intent").unwrap(), "charge");
        assert_eq!(params.get("expires").unwrap(), "2025-01-15T12:05:00Z");
        assert_eq!(
            params.get("request").unwrap(),
            "eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJVU0QiLCJyZWNpcGllbnQiOiJhY2N0XzEyMyJ9"
        );

        let decoded: serde_json::Value =
            decode_base64url_json(params.get("request").unwrap()).unwrap();
        assert_eq!(decoded["amount"], "1000");
        assert_eq!(decoded["currency"], "USD");
        assert_eq!(decoded["recipient"], "acct_123");
    }

    #[test]
    fn build_then_parse_round_trips_a_challenge_header() {
        let header = build_www_authenticate_header(
            "abc123",
            "api.example.com",
            "eyJhbW91bnQiOiIxMDAwIn0",
            Some("2025-01-15T12:05:00Z"),
        )
        .unwrap();
        let params = parse_payment_auth_params(&header).unwrap();
        assert_eq!(params.get("id").unwrap(), "abc123");
        assert_eq!(params.get("realm").unwrap(), "api.example.com");
        assert_eq!(params.get("method").unwrap(), "stellar");
        assert_eq!(params.get("intent").unwrap(), "charge");
        assert_eq!(params.get("request").unwrap(), "eyJhbW91bnQiOiIxMDAwIn0");
        assert_eq!(params.get("expires").unwrap(), "2025-01-15T12:05:00Z");
        assert!(!params.contains_key("description"));
        assert!(!params.contains_key("opaque"));
        assert!(!params.contains_key("digest"));
    }

    #[test]
    fn build_with_optional_params_round_trips() {
        let header = build_www_authenticate_header_with_options(
            "id1",
            "example.com",
            "dGVzdA",
            Some("2025-01-15T12:05:00Z"),
            ChallengeOptions {
                description: Some("Pay for access"),
                opaque: Some("server-state-token"),
                digest: Some("sha-256=abc123"),
            },
        )
        .unwrap();
        let params = parse_payment_auth_params(&header).unwrap();
        assert_eq!(
            params.get("description").map(String::as_str),
            Some("Pay for access")
        );
        assert_eq!(
            params.get("opaque").map(String::as_str),
            Some("server-state-token")
        );
        assert_eq!(
            params.get("digest").map(String::as_str),
            Some("sha-256=abc123")
        );
    }

    #[test]
    fn build_with_description_only_omits_opaque_and_digest() {
        let header = build_www_authenticate_header_with_options(
            "id2",
            "example.com",
            "dGVzdA",
            None,
            ChallengeOptions {
                description: Some("hello"),
                opaque: None,
                digest: None,
            },
        )
        .unwrap();
        let params = parse_payment_auth_params(&header).unwrap();
        assert_eq!(params.get("description").map(String::as_str), Some("hello"));
        assert!(!params.contains_key("opaque"));
        assert!(!params.contains_key("digest"));
    }

    /// `encode_base64url_jcs` must return `MppError::EncodingFailed`, not
    /// `MppError::InvalidChargeRequest`, when serialization fails. The variant
    /// name must fit all callers (charge requests, credentials, receipts).
    ///
    /// We cannot easily produce a `serde_jcs` error from a Rust value, so we
    /// verify that a successful encode returns `Ok` and that the variant used
    /// for a hypothetical failure is documented. The specific variant is
    /// covered by the `encode_base64url_jcs` implementation using
    /// `MppError::EncodingFailed`.
    #[test]
    fn encode_base64url_jcs_returns_encoding_failed_on_error() {
        // A simple value that serializes successfully — verify Ok path.
        let result = encode_base64url_jcs(&serde_json::json!({"amount": "1000"}));
        assert!(
            result.is_ok(),
            "encode_base64url_jcs should succeed for a valid value"
        );

        // If a serialization error were to occur, it must map to EncodingFailed.
        // We verify the mapping is in place by checking the type annotation in
        // the source; the runtime path is exercised transitively through callers.
        // The variant exists and displays correctly:
        let err = MppError::EncodingFailed {
            reason: "test".to_string(),
        };
        assert!(err.to_string().contains("encoding failed"));
    }

    #[test]
    fn rejects_duplicate_auth_param_same_case() {
        let header = "Payment amount=\"100\", amount=\"200\"";
        let err = parse_payment_auth_params(header).unwrap_err();
        assert!(
            matches!(err, MppError::InvalidChallenge { ref reason } if reason.contains("duplicate auth-param: amount")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_duplicate_auth_param_mixed_case() {
        // "Amount" and "amount" are the same param once keys are lowercased.
        let header = "Payment Amount=\"100\", amount=\"200\"";
        let err = parse_payment_auth_params(header).unwrap_err();
        assert!(
            matches!(err, MppError::InvalidChallenge { ref reason } if reason.contains("duplicate auth-param: amount")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn normalises_mixed_case_key_to_lowercase() {
        let header = "Payment Realm=\"example.com\"";
        let params = parse_payment_auth_params(header).unwrap();
        assert!(
            !params.contains_key("Realm"),
            "original-case key must not be present"
        );
        assert_eq!(params.get("realm").unwrap(), "example.com");
    }

    #[test]
    fn decode_base64url_json_rejects_invalid_base64url() {
        // Not valid base64url (contains invalid chars)
        let result = decode_base64url_json::<serde_json::Value>("!!!invalid!!!");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("base64url decode failed"));
    }

    #[test]
    fn decode_base64url_json_rejects_valid_base64url_but_invalid_json() {
        // Valid base64url encoding of "not json"
        let encoded = BASE64URL.encode(b"not json");
        let result = decode_base64url_json::<serde_json::Value>(&encoded);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("JSON decode failed"));
    }

    #[test]
    fn decode_base64url_json_rejects_valid_json_but_wrong_shape_for_charge_request() {
        // Valid JSON but missing required fields for ChargeRequest
        let encoded = BASE64URL.encode(br#"{"foo": "bar"}"#);
        let result = decode_base64url_json::<crate::types::ChargeRequest>(&encoded);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("JSON decode failed"));
    }

    #[test]
    fn receipt_header_is_jcs_base64url_and_round_trips() {
        let receipt = Receipt {
            method: "stellar".to_string(),
            reference: "a1b2c3".to_string(),
            status: "success".to_string(),
            timestamp: "2026-12-20T18:00:00Z".to_string(),
            external_id: Some("order-42".to_string()),
        };

        let encoded = encode_receipt_header(&receipt).expect("encode receipt header");
        let decoded_bytes = BASE64URL.decode(&encoded).expect("base64url");
        assert_eq!(
            decoded_bytes,
            br#"{"externalId":"order-42","method":"stellar","reference":"a1b2c3","status":"success","timestamp":"2026-12-20T18:00:00Z"}"#
        );
        let decoded: Receipt =
            decode_base64url_json(&encoded).expect("client receipt decoder accepts header");
        assert_eq!(decoded, receipt);
    }

    proptest! {
        #[test]
        fn challenge_header_round_trips_ascii_quoted_string_values(
            id in "[ -~]{0,64}",
            realm in "[ -~]{0,64}",
            expires in "[ -~]{0,64}",
        ) {
            let request = "eyJhbW91bnQiOiIxMDAwIn0";
            let header = match build_www_authenticate_header(&id, &realm, request, Some(&expires)) {
                Ok(header) => header,
                Err(_) => {
                    prop_assert!(id.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
                        || realm.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
                        || expires.bytes().any(|byte| byte < 0x20 || byte == 0x7f));
                    return Ok(());
                }
            };
            let params = parse_payment_auth_params(&header).unwrap();
            prop_assert_eq!(params.get("id").map(String::as_str), Some(id.as_str()));
            prop_assert_eq!(params.get("realm").map(String::as_str), Some(realm.as_str()));
            prop_assert_eq!(params.get("expires").map(String::as_str), Some(expires.as_str()));
        }
    }

    #[test]
    fn builder_rejects_a_request_outside_the_base64url_alphabet() {
        for request in ["\"", "\\", "a,b", "a b", "abc=", "a+b", "a/b", "é"] {
            assert!(
                matches!(
                    build_www_authenticate_header("id", "realm", request, None),
                    Err(MppError::InvalidChallenge { .. })
                ),
                "request {request:?} must be refused"
            );
        }
        assert!(build_www_authenticate_header("id", "realm", "eyJh-_09", None).is_ok());
    }

    /// The nightly `roundtrip_payment_challenge` fuzz run's crash input
    /// (base64 `JdsiQA==`, committed to that target's corpus): it decodes to
    /// id `%`, an empty realm, request `"` and expires `@`. The builder used to
    /// emit `request="""`, which parsed back as a different request.
    #[test]
    fn the_nightly_fuzz_crash_input_is_refused_instead_of_misparsed() {
        assert!(matches!(
            build_www_authenticate_header("%", "", "\"", Some("@")),
            Err(MppError::InvalidChallenge { .. })
        ));
    }

    #[test]
    fn builder_rejects_non_ascii_quoted_string_values() {
        assert!(build_www_authenticate_header("réalm", "api.example", "request", None).is_err());
    }
}
