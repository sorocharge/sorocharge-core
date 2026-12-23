//! Building and parsing the `TransactionEnvelope` that wraps a signed
//! Soroban authorization entry for the x402 `exact` scheme on Stellar. This
//! lives in `sorocharge-x402`, not `sorocharge-signer`: building the actual
//! invoked operation and transaction envelope is protocol-adapter work,
//! outside `sorocharge-signer`'s scope of "build/sign/verify one auth
//! entry."

use sorocharge_signer::{ChargeParams, SignedEntry, Signer};
use stellar_xdr::{
    AccountId, Limits, Memo, MuxedAccount, Preconditions, SequenceNumber,
    SorobanAuthorizationEntry, Transaction, TransactionEnvelope, TransactionExt,
    TransactionV1Envelope, Uint256, VecM,
};

use crate::error::X402Error;
use crate::types::MAX_TRANSACTION_LEN;

pub use sorocharge_tx::TransferArgs;

/// Maximum XDR nesting depth accepted while decoding a client-supplied payment
/// transaction envelope. A single SEP-41 transfer with one authorization entry
/// needs far less than this; the limit exists so recursive XDR cannot exhaust
/// the stack before any semantic check runs.
pub const PAYMENT_TRANSACTION_XDR_MAX_DEPTH: u32 = 32;

/// Maximum decoded XDR bytes accepted while decoding a client-supplied payment
/// transaction envelope. It matches `MAX_TRANSACTION_LEN`, the base64 bound
/// enforced at deserialization in `types.rs`.
pub const PAYMENT_TRANSACTION_XDR_MAX_LEN: usize = MAX_TRANSACTION_LEN;

#[cfg(test)]
use sorocharge_signer::Address;
#[cfg(test)]
use stellar_xdr::{ScAddress, SorobanCredentials};

/// Bounded `Limits` for decoding an untrusted base64 `TransactionEnvelope`.
/// Shared by the facilitator and the fuzz target so the two cannot diverge.
#[must_use]
pub const fn payment_transaction_xdr_limits() -> Limits {
    Limits {
        depth: PAYMENT_TRANSACTION_XDR_MAX_DEPTH,
        len: PAYMENT_TRANSACTION_XDR_MAX_LEN,
    }
}

/// The all-zeros account, used as the placeholder transaction source when
/// building the client-side payment transaction. The facilitator replaces
/// the source account, sequence number, and fee entirely at settlement (per
/// spec, it "MUST NOT use the client's fee bid"), so this placeholder only
/// has to avoid colliding with a real address — which the all-zeros account
/// never can, since it corresponds to no valid keypair.
const PLACEHOLDER_SOURCE_ACCOUNT: [u8; 32] = [0u8; 32];

fn xdr_err(reason: impl Into<String>) -> X402Error {
    X402Error::XdrEncodingFailed {
        reason: reason.into(),
    }
}

/// Builds the `TransactionEnvelope` a client sends to the resource server:
/// a single `invokeHostFunction` operation calling SEP-41 `transfer`,
/// carrying `signed_entry` as its sole authorization entry, on the
/// all-zeros placeholder source account with a zero fee and sequence
/// number — all three are meaningless here because the facilitator
/// replaces them wholesale at settlement.
pub(crate) fn build_payment_transaction_envelope(
    params: &ChargeParams,
    signed_entry: &SignedEntry,
) -> Result<TransactionEnvelope, X402Error> {
    let operation = sorocharge_tx::build_invoke_operation(params, signed_entry)?;
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(PLACEHOLDER_SOURCE_ACCOUNT)),
        fee: 0,
        seq_num: SequenceNumber(0),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![operation]
            .try_into()
            .map_err(|_| xdr_err("operations"))?,
        ext: TransactionExt::V0,
    };
    Ok(TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    }))
}

/// Parses `envelope` as exactly one `invokeHostFunction` operation
/// authorizing a bare SEP-41 `transfer(from, to, amount)` — no more, no
/// fewer operations, no sub-invocations beyond the transfer — with exactly
/// one authorization entry, using a credential type the `exact` scheme on
/// Stellar allows.
///
/// # Errors
///
/// Returns [`X402Error::UnexpectedTransactionShape`] for anything other
/// than that exact shape, and [`X402Error::ForbiddenCredentialType`] for
/// `sorobanCredentialsSourceAccount` or `sorobanCredentialsAddressWithDelegates`
/// — the spec explicitly forbids both for this scheme, even though
/// `sorocharge-signer` itself can build/verify one of them (`Delegated`)
/// for other protocols.
pub fn parse_payment_transaction(
    envelope: &TransactionEnvelope,
) -> Result<(TransferArgs, Transaction, SorobanAuthorizationEntry), X402Error> {
    sorocharge_tx::parse_payment_transaction(
        envelope,
        &[
            sorocharge_tx::AllowedCredentialKind::Legacy,
            sorocharge_tx::AllowedCredentialKind::AddressV2,
        ],
    )
    .map_err(Into::into)
}

/// Rebuilds a parsed payment transaction with `source` as the source
/// account, `fee` as the fee, and `resources` refreshed from a
/// settlement-time simulation, preserving the operations and authorization
/// entries unchanged (per spec: "preserving all operations and auth
/// entries").
///
/// `max_time_unix` bounds the transaction's validity to the facilitator's
/// own settlement timeout: a `Preconditions::Time` precondition with
/// `max_time_unix` as its upper bound (and no lower bound). Without this,
/// a settlement transaction carries `Preconditions::None` and so has no
/// upper time bound at all — if `settle` gives up on
/// `send_transaction_polling` (a timeout or a dropped RPC connection) and
/// reports failure, the transaction can still be included in a later
/// ledger with nothing to stop it, so "failed" would not actually mean
/// failed. Bounding it here means a submission that times out is *reliably*
/// a submission that will be rejected once `max_time_unix` passes, not one
/// that might land anyway.
pub(crate) fn rebuild_for_settlement(
    tx: &Transaction,
    source: AccountId,
    fee: u32,
    seq_num: SequenceNumber,
    ext: TransactionExt,
    max_time_unix: u64,
) -> Transaction {
    sorocharge_tx::rebuild_for_settlement(tx, source, fee, seq_num, ext, max_time_unix)
}

/// Signs `tx` for submission with `signer`'s key over its
/// network-identified hash, producing a fully-signed
/// `TransactionV1Envelope`. Reuses `sorocharge_signer::Signer` (an interface
/// generic over "sign this 32-byte digest") for a transaction-level
/// signature rather than a Soroban authorization-entry signature — a
/// different preimage, the same underlying ed25519 operation.
pub(crate) fn sign_transaction(
    tx: Transaction,
    signer: &dyn Signer,
    network_id: [u8; 32],
) -> Result<TransactionV1Envelope, X402Error> {
    sorocharge_tx::sign_transaction(tx, signer, network_id).map_err(Into::into)
}

/// Golden-vector tests for issues #412 and #413, diffed against fixtures
/// generated by `tests/golden_vectors/generate.mjs`. Named
/// `golden_vector_tests` (rather than nested inside the ordinary `tests`
/// module below) to match `sorocharge-signer`'s own convention, and so CI's
/// `cargo test --workspace -- golden_vector` filter picks these up.
#[cfg(test)]
mod golden_vector_tests {
    use super::*;
    use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    use serde::Deserialize;
    use sorocharge_signer::SignedEntry;
    use stellar_xdr::{Limits, PublicKey, ReadXdr, WriteXdr};

    struct TestSigner {
        signing_key: SigningKey,
        address: Address,
    }

    impl Signer for TestSigner {
        fn sign_preimage(
            &self,
            preimage: &[u8],
        ) -> Result<[u8; 64], sorocharge_signer::SorochargeError> {
            Ok(self.signing_key.sign(preimage).to_bytes())
        }

        fn address(&self) -> Address {
            self.address.clone()
        }
    }

    /// A fixture written by `tests/golden_vectors/generate.mjs`, carrying
    /// the `ChargeParams` inputs and the reference SDK's base64 XDR output
    /// to diff against.
    #[derive(Deserialize)]
    struct PaymentEnvelopeFixture {
        asset_contract: String,
        payer: String,
        recipient: String,
        amount: String,
        valid_until_ledger: u32,
        network_passphrase: String,
        payment_envelope_xdr_base64: String,
    }

    fn load_fixture_json<T: serde::de::DeserializeOwned>(name: &str) -> T {
        let path = format!(
            "{}/../../tests/golden_vectors/fixtures/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read fixture {path}: {e}"));
        serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("failed to parse fixture {path}: {e}"))
    }

    /// Issue #412: `build_payment_transaction_envelope`'s output — the
    /// all-zeros placeholder source, fee 0, seqNum 0, single
    /// `invokeHostFunction` operation carrying the signed legacy entry —
    /// must byte-for-byte match the same `TransactionEnvelope` built by
    /// `@stellar/stellar-sdk`. Golden vectors previously covered only the
    /// auth entry inside it, never the wrapping envelope itself.
    ///
    /// Reuses the already-signed legacy entry from the
    /// `legacy_transfer_signed` fixture (`sorocharge-signer`'s own golden
    /// vector) rather than re-signing here: `generate.mjs` builds both
    /// fixtures from the exact same `signedLegacyEntry` value, so decoding
    /// that fixture's bytes is equivalent to, and simpler than, duplicating
    /// `sorocharge-signer`'s nonce-pinning test machinery in this crate.
    #[test]
    fn payment_transaction_envelope_matches_reference_sdk_byte_for_byte() {
        let fixture: PaymentEnvelopeFixture =
            load_fixture_json("x402_payment_transaction_envelope");

        #[derive(Deserialize)]
        struct SignedEntryFixture {
            signed_entry_xdr_base64: String,
        }
        let signed_fixture: SignedEntryFixture = load_fixture_json("legacy_transfer_signed");

        let params = ChargeParams {
            asset_contract: fixture.asset_contract.parse().expect("asset contract"),
            amount: fixture.amount.parse().expect("amount"),
            payer: fixture.payer.parse().expect("payer"),
            recipient: fixture.recipient.parse().expect("recipient"),
            valid_until_ledger: fixture.valid_until_ledger,
        };
        assert_eq!(
            fixture.network_passphrase, "Test SDF Network ; September 2015",
            "sanity-check that both fixtures were generated for the same network"
        );

        let signed_xdr = stellar_xdr::SorobanAuthorizationEntry::from_xdr_base64(
            &signed_fixture.signed_entry_xdr_base64,
            Limits::none(),
        )
        .expect("legacy_transfer_signed fixture XDR should decode");
        let signed = SignedEntry::from_xdr(signed_xdr);

        let actual = build_payment_transaction_envelope(&params, &signed)
            .expect("build_payment_transaction_envelope should succeed");
        let actual_bytes = actual
            .to_xdr(Limits::none())
            .expect("constructed envelope should encode to XDR");

        let expected = TransactionEnvelope::from_xdr_base64(
            &fixture.payment_envelope_xdr_base64,
            Limits::none(),
        )
        .expect("fixture XDR should decode");
        let expected_bytes = expected
            .to_xdr(Limits::none())
            .expect("decoded fixture should re-encode to XDR");

        assert_eq!(
            actual_bytes, expected_bytes,
            "build_payment_transaction_envelope's output must match \
             @stellar/stellar-sdk's TransactionEnvelope byte-for-byte"
        );
    }

    /// Issue #413: `sign_transaction` hashes the
    /// `TransactionSignaturePayload` and builds the `DecoratedSignature`
    /// (hint + signature) by hand; this diffs the resulting envelope,
    /// including its `TransactionExt::V1` (Soroban data) transaction, byte
    /// for byte against the same transaction signed by
    /// `@stellar/stellar-sdk`'s `Transaction.sign`.
    #[test]
    fn sign_transaction_matches_reference_sdk_signature_byte_for_byte() {
        #[derive(Deserialize)]
        struct SettlementFixture {
            asset_contract: String,
            payer: String,
            recipient: String,
            amount: String,
            valid_until_ledger: u32,
            network_passphrase: String,
            facilitator_public_key: String,
            settlement_seq_num: String,
            settlement_fee: u32,
            signed_envelope_xdr_base64: String,
        }
        let fixture: SettlementFixture = load_fixture_json("x402_settlement_signature");

        #[derive(Deserialize)]
        struct SignedEntryFixture {
            signed_entry_xdr_base64: String,
        }
        let signed_fixture: SignedEntryFixture = load_fixture_json("legacy_transfer_signed");
        let signed_xdr = stellar_xdr::SorobanAuthorizationEntry::from_xdr_base64(
            &signed_fixture.signed_entry_xdr_base64,
            Limits::none(),
        )
        .expect("legacy_transfer_signed fixture XDR should decode");
        let signed_entry = SignedEntry::from_xdr(signed_xdr);

        let params = ChargeParams {
            asset_contract: fixture.asset_contract.parse().expect("asset contract"),
            amount: fixture.amount.parse().expect("amount"),
            payer: fixture.payer.parse().expect("payer"),
            recipient: fixture.recipient.parse().expect("recipient"),
            valid_until_ledger: fixture.valid_until_ledger,
        };

        // Build the same unsigned transaction `buildX402SettlementTx` in
        // generate.mjs constructs: the operation from
        // `build_payment_transaction_envelope`, rebuilt onto the
        // facilitator's own source account, sequence number, and fee, with
        // a fixed `SorobanTransactionData` for `TransactionExt::V1`.
        let unsigned_envelope = build_payment_transaction_envelope(&params, &signed_entry)
            .expect("build_payment_transaction_envelope should succeed");
        let TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: template_tx, ..
        }) = unsigned_envelope
        else {
            panic!("build_payment_transaction_envelope always returns a v1 envelope")
        };

        let facilitator_public_key: [u8; 32] =
            stellar_strkey::ed25519::PublicKey::from_string(&fixture.facilitator_public_key)
                .expect("facilitator public key should parse")
                .0;
        // Matches generate.mjs's `mppSorobanData`: resourceFee 100,
        // instructions 100000, diskReadBytes/writeBytes 4, empty footprint —
        // the fixed Soroban resource data `buildX402SettlementTx` sets via
        // `TransactionExt(1, mppSorobanData)`.
        let soroban_data = stellar_xdr::SorobanTransactionData {
            ext: stellar_xdr::SorobanTransactionDataExt::V0,
            resources: stellar_xdr::SorobanResources {
                footprint: stellar_xdr::LedgerFootprint {
                    read_only: VecM::default(),
                    read_write: VecM::default(),
                },
                instructions: 100_000,
                disk_read_bytes: 4,
                write_bytes: 4,
            },
            resource_fee: 100,
        };

        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(facilitator_public_key)),
            fee: fixture.settlement_fee,
            seq_num: SequenceNumber(
                fixture
                    .settlement_seq_num
                    .parse()
                    .expect("settlement seq num"),
            ),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: template_tx.operations,
            ext: TransactionExt::V1(soroban_data),
        };

        let signing_key = SigningKey::from_bytes(&[0x88u8; 32]);
        let signer = TestSigner {
            signing_key,
            address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                facilitator_public_key,
            )))),
        };
        let network_id = sorocharge_signer::network_id_hash(&fixture.network_passphrase);

        let actual = sign_transaction(tx, &signer, network_id)
            .expect("sign_transaction should succeed for an Ed25519 signer");
        let actual_bytes = TransactionEnvelope::Tx(actual)
            .to_xdr(Limits::none())
            .expect("signed envelope should encode to XDR");

        let expected = TransactionEnvelope::from_xdr_base64(
            &fixture.signed_envelope_xdr_base64,
            Limits::none(),
        )
        .expect("fixture XDR should decode");
        let expected_bytes = expected
            .to_xdr(Limits::none())
            .expect("decoded fixture should re-encode to XDR");

        assert_eq!(
            actual_bytes, expected_bytes,
            "sign_transaction's output must match @stellar/stellar-sdk's \
             Transaction.sign byte-for-byte, including the TransactionExt::V1 \
             Soroban data case"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    use sorocharge_signer::{build_charge_entry, sign_entry, CredentialKind};
    use stellar_xdr::OperationBody;

    struct TestSigner {
        signing_key: SigningKey,
        address: Address,
    }

    impl Signer for TestSigner {
        fn sign_preimage(
            &self,
            preimage: &[u8],
        ) -> Result<[u8; 64], sorocharge_signer::SorochargeError> {
            Ok(self.signing_key.sign(preimage).to_bytes())
        }

        fn address(&self) -> Address {
            self.address.clone()
        }
    }

    fn test_params() -> ChargeParams {
        ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 42_000_000,
            payer: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 999_999,
        }
    }

    #[test]
    fn build_then_parse_round_trips_the_transfer_args() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();
        let (transfer, _tx, auth_entry) = parse_payment_transaction(&envelope).unwrap();

        assert_eq!(transfer.asset_contract, params.asset_contract);
        assert_eq!(transfer.from, params.payer);
        assert_eq!(transfer.to, params.recipient);
        assert_eq!(transfer.amount, params.amount);
        assert_eq!(auth_entry.credentials, signed.as_xdr().credentials);
    }

    #[test]
    fn parse_accepts_address_v2_credentials() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::AddressV2).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();

        let (_, _, auth_entry) = parse_payment_transaction(&envelope).unwrap();
        assert!(matches!(
            auth_entry.credentials,
            SorobanCredentials::AddressV2(_)
        ));
    }

    #[test]
    fn parse_rejects_an_envelope_with_no_operations() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();

        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("build_payment_transaction_envelope always returns a v1 envelope")
        };
        // Zero operations authorizes no transfer at all, let alone a
        // single bare SEP-41 `transfer(from, to, amount)`.
        let mut tx = v1.tx;
        tx.operations = VecM::default();
        let tampered = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: v1.signatures,
        });

        let result = parse_payment_transaction(&tampered);
        assert!(matches!(
            result,
            Err(X402Error::UnexpectedTransactionShape { .. })
        ));
    }

    #[test]
    fn parse_rejects_delegated_credentials() {
        let params = test_params();
        let delegate: Address = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJ3XHA"
            .parse()
            .unwrap_or_else(|_| params.recipient.clone());
        let unsigned = build_charge_entry(
            &params,
            CredentialKind::Delegated {
                signers: vec![delegate],
            },
        )
        .unwrap();
        // Not actually signed — parse_payment_transaction rejects the
        // credential type before any signature is inspected.
        let signed = SignedEntry::from_xdr(unsigned.as_xdr().clone());

        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();
        let result = parse_payment_transaction(&envelope);

        assert!(matches!(result, Err(X402Error::ForbiddenCredentialType)));
    }

    #[test]
    fn parse_rejects_source_account_credentials() {
        let params = test_params();
        // Build a valid entry with Legacy credentials, then replace with SourceAccount
        // since CredentialKind doesn't include SourceAccount (it has no signature to build/verify)
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let mut auth_entry = unsigned.as_xdr().clone();
        auth_entry.credentials = SorobanCredentials::SourceAccount;
        let signed = SignedEntry::from_xdr(auth_entry);

        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();
        let result = parse_payment_transaction(&envelope);

        assert!(matches!(result, Err(X402Error::ForbiddenCredentialType)));
    }

    #[test]
    fn parse_rejects_sub_invocations() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();

        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!()
        };
        let mut operations: Vec<_> = v1.tx.operations.iter().cloned().collect();
        let OperationBody::InvokeHostFunction(op) = &mut operations[0].body else {
            panic!()
        };
        let mut auth: Vec<_> = op.auth.iter().cloned().collect();
        let root = auth[0].root_invocation.clone();
        auth[0].root_invocation.sub_invocations = vec![root].try_into().unwrap();
        op.auth = auth.try_into().unwrap();
        let mut tx = v1.tx;
        tx.operations = operations.try_into().unwrap();
        let tampered = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: v1.signatures,
        });

        let result = parse_payment_transaction(&tampered);
        assert!(matches!(
            result,
            Err(X402Error::UnexpectedTransactionShape { .. })
        ));
    }

    /// A `Signer` whose key fails must surface as exactly `Signing`, so a
    /// caller can tell a key failure apart from every other `X402Error`.
    #[test]
    fn sign_transaction_propagates_signer_failures_as_signing() {
        struct FailingSigner {
            address: Address,
        }

        impl Signer for FailingSigner {
            fn sign_preimage(
                &self,
                _preimage: &[u8],
            ) -> Result<[u8; 64], sorocharge_signer::SorochargeError> {
                Err(sorocharge_signer::SorochargeError::SigningFailed {
                    reason: "boom".to_string(),
                })
            }

            fn address(&self) -> Address {
                self.address.clone()
            }
        }

        let params = test_params();
        let good = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &good, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("build_payment_transaction_envelope always returns a v1 envelope")
        };

        let failing = FailingSigner {
            address: params.payer.clone(),
        };
        match sign_transaction(v1.tx, &failing, [0u8; 32]) {
            Err(X402Error::Signing(_)) => {}
            other => panic!("expected Signing, got {other:?}"),
        }
    }

    /// A signer whose address is not an Ed25519 account cannot become a
    /// transaction source, so `sign_transaction` must fail as exactly
    /// `XdrEncodingFailed` — a value that does not fit its XDR-constrained
    /// shape, not a signing or shape error.
    #[test]
    fn sign_transaction_rejects_a_non_account_signer_as_xdr_encoding_failed() {
        use stellar_xdr::ContractId;

        struct ContractSigner {
            address: Address,
        }

        impl Signer for ContractSigner {
            fn sign_preimage(
                &self,
                _preimage: &[u8],
            ) -> Result<[u8; 64], sorocharge_signer::SorochargeError> {
                Ok([0u8; 64])
            }

            fn address(&self) -> Address {
                self.address.clone()
            }
        }

        let params = test_params();
        let good = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &good, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_payment_transaction_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("build_payment_transaction_envelope always returns a v1 envelope")
        };

        let contract_signer = ContractSigner {
            address: ScAddress::Contract(ContractId(stellar_xdr::Hash([0xabu8; 32]))),
        };
        match sign_transaction(v1.tx, &contract_signer, [0u8; 32]) {
            Err(X402Error::XdrEncodingFailed { reason }) => {
                assert!(
                    reason.contains("Ed25519 account"),
                    "expected the facilitator-signer reason, got {reason:?}"
                );
            }
            other => panic!("expected XdrEncodingFailed, got {other:?}"),
        }
    }
}
