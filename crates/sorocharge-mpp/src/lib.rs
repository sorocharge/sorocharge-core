//! `sorocharge-mpp`: the client and server sides of MPP's
//! `draft-stellar-charge-00` `"stellar"`/`"charge"` payment method, built
//! on `sorocharge-signer`.
//!
//! MPP session/channel mode — a different signing primitive entirely (a raw
//! ed25519 signature over a `one-way-channel` contract's
//! `prepare_commitment` output, no `SorobanAuthorizationEntry` involved) —
//! is out of scope for this crate.

#![deny(unsafe_code)]

mod client;
mod error;
mod header;
mod network;
mod rpc;
mod server;
mod time;
mod tx;
mod types;

#[cfg(test)]
mod test_util;

pub use client::{MppClient, MppPaymentMode, MppResponse};
pub use error::{MppError, MppErrorResponse, MppResponseSnapshot, ProblemDetails};
pub use header::{encode_receipt_header, ChallengeOptions};
pub use server::{
    ConsumedHashStore, InMemoryConsumedHashStore, MppMultiNetworkServer, MppServer,
    MppServerConfig, MppServerNetwork,
};
pub use types::{
    Challenge, ChargeRequest, Credential, MethodDetails, Payload, PendingSettlement, Receipt,
    SettlementOutcome, SettlementStatus, MAX_DESCRIPTION_LEN, MAX_REALM_LEN, MAX_TRANSACTION_LEN,
};

/// Internal wire-format entry points exposed on a public path solely so this
/// crate's out-of-workspace `fuzz/` cargo-fuzz target can reach them.
///
/// Gated behind the `fuzzing` feature, which no normal dependent enables, so
/// the crate's default public surface is unaffected.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::header::{
        build_www_authenticate_header as build_challenge_header, parse_payment_auth_params,
    };
    pub use crate::tx::{parse_payment_transaction, TransferArgs};

    /// Decodes the client's credential as the server does: JSON bytes into a
    /// [`Credential`](crate::Credential). Malformed input is an `Err`.
    pub fn decode_credential(data: &[u8]) -> Result<crate::Credential, String> {
        serde_json::from_slice(data).map_err(|e| e.to_string())
    }

    /// Decodes the echoed base64url challenge request into a
    /// [`ChargeRequest`](crate::ChargeRequest), as the server does for
    /// `credential.challenge.request`. Malformed input is an `Err`.
    pub fn decode_charge_request(encoded: &str) -> Result<crate::ChargeRequest, String> {
        crate::header::decode_base64url_json(encoded)
    }
    /// Maximum raw XDR bytes accepted by the transaction-envelope decoder.
    pub const MAX_TRANSACTION_XDR_BYTES: usize = crate::types::MAX_TRANSACTION_XDR_BYTES;

    /// Returns the same bounded limits used for transaction settlement.
    pub fn transaction_envelope_limits() -> stellar_xdr::Limits {
        crate::types::transaction_xdr_limits()
    }
}

#[cfg(all(test, feature = "fuzzing"))]
mod fuzz_seed_tests {
    use super::fuzzing::{decode_charge_request, decode_credential};

    fn seed(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/fuzz/corpus/decode_credential_and_charge_request/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).expect("fuzz seed must exist")
    }

    #[test]
    fn seed_credentials_and_request_decode() {
        for name in ["credential_pull.json", "credential_push.json"] {
            let credential = decode_credential(&seed(name)).expect("seed credential decodes");
            let request =
                decode_charge_request(&credential.challenge.request).expect("echoed request");
            assert_eq!(request.method_details.network, "stellar:testnet");
        }
        let encoded = String::from_utf8(seed("charge_request_b64url")).expect("ascii seed");
        assert!(decode_charge_request(&encoded).is_ok());
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        assert!(decode_credential(b"").is_err());
        assert!(decode_credential(b"{\"challenge\":").is_err());
        assert!(decode_credential(&[0xff, 0xfe, 0x00]).is_err());
        assert!(decode_charge_request("").is_err());
        assert!(decode_charge_request("!!not base64url!!").is_err());
        assert!(decode_charge_request("e30").is_err());
    }
}
