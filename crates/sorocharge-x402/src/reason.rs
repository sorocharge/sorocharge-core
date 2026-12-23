//! The machine-readable reason codes a facilitator returns from `/verify`
//! (`invalidReason`) and `/settle` (`errorReason`) (issue #421).
//!
//! The strings come from three places, checked by
//! `tests/golden_vectors/check_reason_codes.mjs` in CI:
//!
//! - the x402 v2 specification's error codes (`specs/x402-specification-v2.md`
//!   §9 in the x402-foundation/x402 repository) for the codes every scheme
//!   shares, such as `invalid_payload` and `invalid_payment_requirements`;
//! - the Stellar `exact` scheme specification
//!   (`specs/schemes/exact/scheme_exact_stellar.md`), which names
//!   `invalid_exact_stellar_payload_fee_exceeds_maximum`;
//! - the reference implementation `@x402/stellar` 2.35.0 (its
//!   `exact/facilitator` scheme) and `@x402/core` 2.35.0 for the other
//!   Stellar codes. These are also the packages the golden vectors in
//!   `tests/golden_vectors` are checked against.
//!
//! Clients and resource servers branch on these codes, so they are part of
//! the wire format: never change one, only add.
//!
//! A failure with no closer code reports [`ReasonCode::UnexpectedVerifyError`]
//! from `/verify` or [`ReasonCode::UnexpectedSettleError`] from `/settle`,
//! the reference implementation's catch-alls. The human-readable detail is
//! not sent on the wire, because it can carry internal detail. It stays
//! available locally in `VerifyResponse::detail` and
//! `SettlementResponse::detail`.

use core::fmt;

use serde::{Serialize, Serializer};

/// A reason code from the x402 Stellar `exact` scheme. See the module
/// documentation for where each string comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReasonCode {
    /// `x402Version` is not 2.
    InvalidX402Version,
    /// The scheme is not `exact`.
    UnsupportedScheme,
    /// `paymentPayload.accepted.network` differs from
    /// `paymentRequirements.network`.
    NetworkMismatch,
    /// The network is not one this facilitator serves.
    InvalidNetwork,
    /// The requested flow is not supported (only the sponsored-fee flow is).
    UnsupportedPaymentFlow,
    /// The payload could not be decoded, or is not a v1 transaction envelope.
    PayloadMalformed,
    /// The payload is well formed but does not describe these requirements
    /// (spec §9 `invalid_payload`).
    InvalidPayload,
    /// The payment requirements are invalid, or ask for something this
    /// facilitator does not allow (spec §9 `invalid_payment_requirements`).
    InvalidPaymentRequirements,
    /// Not exactly one `invokeHostFunction` contract-invocation operation.
    WrongOperation,
    /// The call goes to a different asset contract than required.
    WrongAsset,
    /// The call is not `transfer(from, to, amount)`.
    WrongFunctionName,
    /// The transfer pays someone other than `payTo`.
    WrongRecipient,
    /// The transfer moves a different amount than required.
    WrongAmount,
    /// The transaction or its operation uses a facilitator account as source.
    UnsafeTxOrOpSource,
    /// The transfer is from a facilitator account.
    FacilitatorIsPayer,
    /// A facilitator account appears in the authorization entry.
    FacilitatorInAuth,
    /// The operation carries no authorization entry for the payer.
    NoAuthEntries,
    /// The authorization entry uses a credential type that is not allowed.
    UnsupportedCredentialType,
    /// The authorization entry is valid for longer than the request allows.
    SignatureExpirationTooFar,
    /// The authorization entry authorizes sub-invocations.
    HasSubinvocations,
    /// The payer's signature is missing or does not verify.
    MissingPayerSignature,
    /// The entry needs signatures other than the payer's that it does not
    /// carry.
    UnexpectedPendingSignatures,
    /// Simulating the transaction failed.
    SimulationFailed,
    /// The settlement fee would exceed the facilitator's ceiling.
    FeeExceedsMaximum,
    /// The simulation emitted no transfer event.
    NoTransferEvents,
    /// The simulation emitted more than one balance change.
    MultipleTransfers,
    /// A simulated event is not a well-formed transfer event.
    EventNotTransfer,
    /// The simulated transfer's sender is not the payer.
    EventWrongFrom,
    /// The simulated transfer's recipient is not `payTo`.
    EventWrongTo,
    /// The simulated transfer's amount is not the required amount.
    EventWrongAmount,
    /// The simulated transfer came from another asset contract.
    EventWrongAsset,
    /// Verification failed for a reason no other code covers.
    UnexpectedVerifyError,
    /// No facilitator signer could be used for the settlement transaction.
    SignerSelectionFailed,
    /// Signing the settlement transaction failed.
    TransactionSigningFailed,
    /// The network refused the settlement transaction outright.
    TransactionSubmissionFailed,
    /// The network asked for the submission to be retried later; nothing was
    /// spent.
    TransactionSubmissionRetryable,
    /// The settlement transaction was included and failed, or did not do
    /// what was verified.
    TransactionFailed,
    /// The settlement was submitted and its outcome is not known yet.
    SettlementPending,
    /// Settlement failed for a reason no other code covers.
    UnexpectedSettleError,
}

impl ReasonCode {
    /// Every code, for tests and for callers that list them.
    pub const ALL: &'static [ReasonCode] = &[
        Self::InvalidX402Version,
        Self::UnsupportedScheme,
        Self::NetworkMismatch,
        Self::InvalidNetwork,
        Self::UnsupportedPaymentFlow,
        Self::PayloadMalformed,
        Self::InvalidPayload,
        Self::InvalidPaymentRequirements,
        Self::WrongOperation,
        Self::WrongAsset,
        Self::WrongFunctionName,
        Self::WrongRecipient,
        Self::WrongAmount,
        Self::UnsafeTxOrOpSource,
        Self::FacilitatorIsPayer,
        Self::FacilitatorInAuth,
        Self::NoAuthEntries,
        Self::UnsupportedCredentialType,
        Self::SignatureExpirationTooFar,
        Self::HasSubinvocations,
        Self::MissingPayerSignature,
        Self::UnexpectedPendingSignatures,
        Self::SimulationFailed,
        Self::FeeExceedsMaximum,
        Self::NoTransferEvents,
        Self::MultipleTransfers,
        Self::EventNotTransfer,
        Self::EventWrongFrom,
        Self::EventWrongTo,
        Self::EventWrongAmount,
        Self::EventWrongAsset,
        Self::UnexpectedVerifyError,
        Self::SignerSelectionFailed,
        Self::TransactionSigningFailed,
        Self::TransactionSubmissionFailed,
        Self::TransactionSubmissionRetryable,
        Self::TransactionFailed,
        Self::SettlementPending,
        Self::UnexpectedSettleError,
    ];

    /// The code as it appears on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidX402Version => "invalid_x402_version",
            Self::UnsupportedScheme => "unsupported_scheme",
            Self::NetworkMismatch => "network_mismatch",
            Self::InvalidNetwork => "invalid_network",
            Self::UnsupportedPaymentFlow => "unsupported_payment_flow",
            Self::PayloadMalformed => "invalid_exact_stellar_payload_malformed",
            Self::InvalidPayload => "invalid_payload",
            Self::InvalidPaymentRequirements => "invalid_payment_requirements",
            Self::WrongOperation => "invalid_exact_stellar_payload_wrong_operation",
            Self::WrongAsset => "invalid_exact_stellar_payload_wrong_asset",
            Self::WrongFunctionName => "invalid_exact_stellar_payload_wrong_function_name",
            Self::WrongRecipient => "invalid_exact_stellar_payload_wrong_recipient",
            Self::WrongAmount => "invalid_exact_stellar_payload_wrong_amount",
            Self::UnsafeTxOrOpSource => "invalid_exact_stellar_payload_unsafe_tx_or_op_source",
            Self::FacilitatorIsPayer => "invalid_exact_stellar_payload_facilitator_is_payer",
            Self::FacilitatorInAuth => "invalid_exact_stellar_payload_facilitator_in_auth",
            Self::NoAuthEntries => "invalid_exact_stellar_payload_no_auth_entries",
            Self::UnsupportedCredentialType => {
                "invalid_exact_stellar_payload_unsupported_credential_type"
            }
            Self::SignatureExpirationTooFar => "invalid_exact_stellar_signature_expiration_too_far",
            Self::HasSubinvocations => "invalid_exact_stellar_payload_has_subinvocations",
            Self::MissingPayerSignature => "invalid_exact_stellar_payload_missing_payer_signature",
            Self::UnexpectedPendingSignatures => {
                "invalid_exact_stellar_payload_unexpected_pending_signatures"
            }
            Self::SimulationFailed => "invalid_exact_stellar_payload_simulation_failed",
            Self::FeeExceedsMaximum => "invalid_exact_stellar_payload_fee_exceeds_maximum",
            Self::NoTransferEvents => "invalid_exact_stellar_payload_no_transfer_events",
            Self::MultipleTransfers => "invalid_exact_stellar_payload_multiple_transfers",
            Self::EventNotTransfer => "invalid_exact_stellar_payload_event_not_transfer",
            Self::EventWrongFrom => "invalid_exact_stellar_payload_event_wrong_from",
            Self::EventWrongTo => "invalid_exact_stellar_payload_event_wrong_to",
            Self::EventWrongAmount => "invalid_exact_stellar_payload_event_wrong_amount",
            Self::EventWrongAsset => "invalid_exact_stellar_payload_event_wrong_asset",
            Self::UnexpectedVerifyError => "unexpected_verify_error",
            Self::SignerSelectionFailed => "settle_exact_stellar_signer_selection_failed",
            Self::TransactionSigningFailed => "settle_exact_stellar_transaction_signing_failed",
            Self::TransactionSubmissionFailed => {
                "settle_exact_stellar_transaction_submission_failed"
            }
            Self::TransactionSubmissionRetryable => {
                "settle_exact_stellar_transaction_submission_retryable"
            }
            Self::TransactionFailed => "settle_exact_stellar_transaction_failed",
            Self::SettlementPending => "settlement_pending",
            Self::UnexpectedSettleError => "unexpected_settle_error",
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_distinct_and_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for code in ReasonCode::ALL {
            let s = code.as_str();
            assert!(seen.insert(s), "duplicate code {s}");
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{s} is not snake_case"
            );
        }
    }

    #[test]
    fn serializes_as_its_wire_string() {
        assert_eq!(
            serde_json::to_string(&ReasonCode::WrongAmount).unwrap(),
            "\"invalid_exact_stellar_payload_wrong_amount\""
        );
    }
}
