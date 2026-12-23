#![deny(unsafe_code)]

mod client;
mod error;
mod facilitator;
mod network;
mod reason;
mod settlement;
mod tx;
mod types;

#[cfg(test)]
mod test_util;

pub use client::{
    PaymentRequestBuilder, PaymentResponse, X402Client, PAYMENT_REQUIRED_HEADER,
    PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER,
};
pub use error::X402Error;
pub use reason::ReasonCode;
// The payer-side spending policy is shared with the MPP client, so it lives in
// sorocharge-signer; re-exported so x402 callers need no direct dependency.
pub use facilitator::{Facilitator, FacilitatorConfig, NetworkConfig, DEFAULT_RPC_TIMEOUT};
pub use settlement::{
    InMemorySettlementStore, SettlementKey, SettlementRecord, SettlementState, SettlementStore,
};
pub use sorocharge_signer::{PolicyViolation, SpendingPolicy};
pub use types::{
    PaymentPayload, PaymentRequired, PaymentRequiredBuilder, PaymentRequirements,
    PaymentRequirementsBuilder, ResourceInfo, SettleRequest, SettlementResponse, SettlementStatus,
    StellarExtra, StellarPayload, SupportedKind, SupportedResponse, VerifyRequest, VerifyResponse,
    MAX_AMOUNT_LEN, MAX_DESCRIPTION_LEN, MAX_ERROR_MESSAGE_LEN, MAX_MIME_TYPE_LEN, MAX_NETWORK_LEN,
    MAX_SCHEME_LEN, MAX_STRKEY_LEN, MAX_TRANSACTION_LEN, MAX_URL_LEN,
};

/// Internal wire-format entry points exposed on a public path solely so this
/// crate's out-of-workspace `fuzz/` cargo-fuzz target can reach them.
///
/// Gated behind the `fuzzing` feature, which no normal dependent enables, so
/// the crate's default public surface is unaffected.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::facilitator::fuzz_verify_request_json;
    pub use crate::types::PaymentRequired;
    /// Re-exported so the fuzz crate can build a payer address without
    /// depending on `sorocharge-signer` itself.
    pub use sorocharge_signer::Address;

    /// Decodes a `PAYMENT-REQUIRED` header value exactly as the client does
    /// (base64, then JSON) into [`PaymentRequired`]. The payer side's first
    /// contact with a resource server's untrusted response: malformed input
    /// must return `Err`, never panic.
    pub fn decode_header_json_fuzz(header_value: &str) -> Result<PaymentRequired, String> {
        crate::client::decode_header_json::<PaymentRequired>(header_value)
    }

    /// Runs the client's `accepts[]` selection and `ChargeParams`
    /// construction over a decoded `PaymentRequired`, with a permissive
    /// spending policy so the fuzzer reaches the parsing of every field. A
    /// malformed but JSON-valid payload must return `Err`, never panic.
    pub fn select_requirements_and_params_fuzz(
        payment_required: &PaymentRequired,
        network_passphrase: &str,
        payer: Address,
    ) -> Result<(), crate::error::X402Error> {
        static CLIENT: std::sync::OnceLock<Option<crate::client::X402Client>> =
            std::sync::OnceLock::new();
        let client = CLIENT.get_or_init(|| {
            crate::client::X402Client::new(std::time::Duration::from_secs(1))
                .ok()
                .map(|c| c.with_spending_policy(sorocharge_signer::SpendingPolicy::permissive()))
        });
        let Some(client) = client else {
            return Err(crate::error::X402Error::HttpClientBuildFailed {
                reason: "fuzz client could not be built".to_string(),
            });
        };
        client
            .select_requirements_and_params(payment_required, network_passphrase, payer)
            .map(|_| ())
    }
    pub use crate::tx::{
        parse_payment_transaction, payment_transaction_xdr_limits, TransferArgs,
        PAYMENT_TRANSACTION_XDR_MAX_DEPTH, PAYMENT_TRANSACTION_XDR_MAX_LEN,
    };
}
