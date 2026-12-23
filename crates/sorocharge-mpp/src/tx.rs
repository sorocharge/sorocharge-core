//! Building and parsing the `TransactionEnvelope` for MPP's `"stellar"`
//! `"charge"` method — sponsored (pull, all-zeros placeholder source) and
//! unsponsored (pull, fully-signed real transaction) variants, plus
//! server-side parsing and settlement rebuilding.

use sorocharge_signer::{ChargeParams, SignedEntry, Signer};
use stellar_xdr::{
    AccountId, Memo, MuxedAccount, Operation, Preconditions, PublicKey, SequenceNumber,
    SorobanAuthorizationEntry, SorobanTransactionData, TimeBounds, TimePoint, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM,
};

use crate::error::MppError;
pub use sorocharge_tx::TransferArgs;

#[cfg(test)]
use sorocharge_signer::Address;
#[cfg(test)]
use stellar_xdr::{ScAddress, SorobanCredentials};

/// The all-zeros account: the required placeholder transaction source for
/// sponsored (`feePayer: true`) pull-mode payments, which the server
/// replaces entirely at settlement.
pub(crate) const PLACEHOLDER_SOURCE_ACCOUNT: [u8; 32] = [0u8; 32];

fn xdr_err(reason: impl Into<String>) -> MppError {
    MppError::XdrEncodingFailed {
        reason: reason.into(),
    }
}

fn build_invoke_operation(
    params: &ChargeParams,
    signed_entry: &SignedEntry,
) -> Result<Operation, MppError> {
    sorocharge_tx::build_invoke_operation(params, signed_entry).map_err(Into::into)
}

/// Builds the sponsored-flow (`feePayer: true`) transaction: the all-zeros
/// placeholder source, zero fee and sequence number, and no outer
/// signature — only the authorization entry is signed. The server replaces
/// source/sequence/fee wholesale at settlement.
pub(crate) fn build_sponsored_envelope(
    params: &ChargeParams,
    signed_entry: &SignedEntry,
) -> Result<TransactionEnvelope, MppError> {
    let operation = build_invoke_operation(params, signed_entry)?;
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(PLACEHOLDER_SOURCE_ACCOUNT)),
        fee: 0,
        seq_num: SequenceNumber(1),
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

/// Builds the unsponsored-flow (`feePayer: false`) transaction: a real
/// source account, sequence number, fee, and `timeBounds.maxTime`. The
/// caller supplies the payer's next sequence number and the fee/resource
/// data a settlement-time-equivalent simulation already derived — this
/// function only assembles and (via [`sign_transaction`]) signs the
/// result; it does not itself call RPC.
pub(crate) fn build_unsponsored_transaction(
    params: &ChargeParams,
    signed_entry: &SignedEntry,
    source: AccountId,
    seq_num: SequenceNumber,
    fee: u32,
    soroban_data: SorobanTransactionData,
    max_time_unix: u64,
) -> Result<Transaction, MppError> {
    let operation = build_invoke_operation(params, signed_entry)?;
    let AccountId(PublicKey::PublicKeyTypeEd25519(source_key)) = source;
    Ok(Transaction {
        source_account: MuxedAccount::Ed25519(source_key),
        fee,
        seq_num,
        cond: Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(max_time_unix),
        }),
        memo: Memo::None,
        operations: vec![operation]
            .try_into()
            .map_err(|_| xdr_err("operations"))?,
        ext: TransactionExt::V1(soroban_data),
    })
}

/// Parses `envelope` as exactly one `invokeHostFunction` operation
/// authorizing a bare SEP-41 `transfer(from, to, amount)`, with exactly one
/// authorization entry using the legacy `sorobanCredentialsAddress`
/// credential type — the *only* type `draft-stellar-charge-00` permits for
/// pull mode. Unlike x402's `exact` scheme (which allows `AddressV2` too),
/// this spec never mentions CAP-71 at all; it was drafted before Protocol
/// 28 and pins to the legacy credential exclusively.
pub fn parse_payment_transaction(
    envelope: &TransactionEnvelope,
) -> Result<(TransferArgs, Transaction, SorobanAuthorizationEntry), MppError> {
    sorocharge_tx::parse_payment_transaction(
        envelope,
        &[sorocharge_tx::AllowedCredentialKind::Legacy],
    )
    .map_err(Into::into)
}

/// Parses the payment transaction recorded by Stellar RPC for push mode.
///
/// Push mode accepts a fee-bump envelope because the transaction is already
/// confirmed on-chain; its inner transaction is the payment whose transfer
/// must match the challenge. Pull mode deliberately continues to reject
/// fee-bump envelopes and accepts only a plain v1 transaction, which it
/// submits unchanged.
pub(crate) fn parse_push_payment_transaction(
    envelope: &TransactionEnvelope,
) -> Result<(TransferArgs, Transaction, SorobanAuthorizationEntry), MppError> {
    match envelope {
        TransactionEnvelope::TxFeeBump(fee_bump) => {
            let stellar_xdr::FeeBumpTransactionInnerTx::Tx(inner) = &fee_bump.tx.inner_tx;
            parse_payment_transaction(&TransactionEnvelope::Tx(inner.clone()))
        }
        _ => parse_payment_transaction(envelope),
    }
}

/// Rebuilds a parsed sponsored-flow transaction with the server as source
/// account and a finite settlement deadline, preserving operations and
/// authorization entries unchanged.
pub(crate) fn rebuild_for_settlement(
    tx: &Transaction,
    source: AccountId,
    fee: u32,
    seq_num: SequenceNumber,
    soroban_data: SorobanTransactionData,
    max_time_unix: u64,
) -> Transaction {
    sorocharge_tx::rebuild_for_settlement(
        tx,
        source,
        fee,
        seq_num,
        TransactionExt::V1(soroban_data),
        max_time_unix,
    )
}

/// Signs `tx` for submission over its network-identified hash, producing a
/// fully-signed V1 `TransactionEnvelope`.
pub(crate) fn sign_transaction(
    tx: Transaction,
    signer: &dyn Signer,
    network_id: [u8; 32],
) -> Result<TransactionEnvelope, MppError> {
    sorocharge_tx::sign_transaction(tx, signer, network_id)
        .map(TransactionEnvelope::Tx)
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    use sorocharge_signer::{
        build_charge_entry, network_id_hash, sign_entry, CredentialKind, SorochargeError,
    };
    use stellar_xdr::{
        LedgerFootprint, Limits, ReadXdr, SorobanResources, SorobanTransactionDataExt, WriteXdr,
    };

    struct TestSigner {
        signing_key: SigningKey,
        address: Address,
    }

    impl Signer for TestSigner {
        fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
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

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let (transfer, _tx, auth_entry) = parse_payment_transaction(&envelope).unwrap();

        assert_eq!(transfer.asset_contract, params.asset_contract);
        assert_eq!(transfer.from, params.payer);
        assert_eq!(transfer.to, params.recipient);
        assert_eq!(transfer.amount, params.amount);
        assert!(matches!(
            auth_entry.credentials,
            SorobanCredentials::Address(_)
        ));
    }

    #[test]
    fn parse_rejects_address_v2_credentials() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        // AddressV2 is valid for sorocharge-signer and for x402, but
        // draft-stellar-charge-00 permits only the legacy
        // sorobanCredentialsAddress arm.
        let unsigned = build_charge_entry(&params, CredentialKind::AddressV2).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let result = parse_payment_transaction(&envelope);

        assert!(matches!(result, Err(MppError::ForbiddenCredentialType)));
    }

    #[test]
    fn parse_rejects_wrong_number_of_operations() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        // Build an envelope with zero operations
        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        v1.tx.operations = vec![].try_into().unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("exactly one operation")),
            "expected UnexpectedTransactionShape for zero operations, got {result:?}"
        );

        // Build an envelope with two operations
        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        let op = v1.tx.operations[0].clone();
        v1.tx.operations = vec![op.clone(), op].try_into().unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("exactly one operation")),
            "expected UnexpectedTransactionShape for two operations, got {result:?}"
        );
    }

    #[test]
    fn rebuild_for_settlement_sets_the_sponsored_transaction_deadline() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let (_, tx, _) = parse_payment_transaction(&envelope).unwrap();
        let source = match signer.address() {
            ScAddress::Account(account) => account,
            _ => panic!("test signer address is an account"),
        };

        let rebuilt = rebuild_for_settlement(
            &tx,
            source,
            200,
            SequenceNumber(6),
            SorobanTransactionData::default(),
            1_800_000_000,
        );

        assert_eq!(
            rebuilt.cond,
            Preconditions::Time(TimeBounds {
                min_time: TimePoint(0),
                max_time: TimePoint(1_800_000_000),
            })
        );
    }

    #[test]
    fn parse_rejects_non_invoke_host_function_operation() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Replace the invokeHostFunction operation with a payment operation
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::Payment(stellar_xdr::PaymentOp {
                destination: stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([3u8; 32])),
                asset: stellar_xdr::Asset::Native,
                amount: 100,
            }),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("invokeHostFunction")),
            "expected UnexpectedTransactionShape for non-invokeHostFunction op, got {result:?}"
        );
    }

    #[test]
    fn parse_rejects_wrong_function_name() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Change the function name from "transfer" to "something_else"
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        let stellar_xdr::HostFunction::InvokeContract(ref mut args) = invoke_op.host_function
        else {
            panic!()
        };
        args.function_name = "something_else".try_into().unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("function \"transfer\"")),
            "expected UnexpectedTransactionShape for wrong function name, got {result:?}"
        );
    }

    #[test]
    fn parse_rejects_wrong_number_of_args() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Change to 2 args instead of 3
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        let stellar_xdr::HostFunction::InvokeContract(ref mut args) = invoke_op.host_function
        else {
            panic!()
        };
        args.args = vec![
            stellar_xdr::ScVal::Address(params.payer.clone()),
            stellar_xdr::ScVal::Address(params.recipient.clone()),
        ]
        .try_into()
        .unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("expected exactly 3 args")),
            "expected UnexpectedTransactionShape for wrong number of args, got {result:?}"
        );
    }

    #[test]
    fn parse_rejects_wrong_arg_types() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Change arg types: use U128 instead of Address for first arg
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        let stellar_xdr::HostFunction::InvokeContract(ref mut args) = invoke_op.host_function
        else {
            panic!()
        };
        args.args = vec![
            stellar_xdr::ScVal::U128(stellar_xdr::UInt128Parts { hi: 0, lo: 0 }),
            stellar_xdr::ScVal::Address(params.recipient.clone()),
            stellar_xdr::ScVal::I128(stellar_xdr::Int128Parts {
                hi: 0,
                lo: 42_000_000,
            }),
        ]
        .try_into()
        .unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("expected exactly 3 args: address, address, i128")),
            "expected UnexpectedTransactionShape for wrong arg types, got {result:?}"
        );
    }

    #[test]
    fn parse_rejects_multiple_auth_entries() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Add a second auth entry
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        invoke_op.auth = vec![invoke_op.auth[0].clone(), invoke_op.auth[0].clone()]
            .try_into()
            .unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("exactly one authorization entry")),
            "expected UnexpectedTransactionShape for multiple auth entries, got {result:?}"
        );
    }

    #[test]
    fn parse_rejects_auth_entry_with_sub_invocations() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Add a sub-invocation to the auth entry
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        let mut auth_entry = invoke_op.auth[0].clone();
        auth_entry.root_invocation.sub_invocations =
            vec![auth_entry.root_invocation.clone()].try_into().unwrap();
        invoke_op.auth = vec![auth_entry].try_into().unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("sub-invocations")),
            "expected UnexpectedTransactionShape for auth entry with sub-invocations, got {result:?}"
        );
    }

    #[test]
    fn parse_rejects_auth_entry_invocation_mismatch() {
        let params = test_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();

        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };
        // Change the auth entry's function to not match the operation
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        let mut auth_entry = invoke_op.auth[0].clone();
        auth_entry.root_invocation.function =
            stellar_xdr::SorobanAuthorizedFunction::ContractFn(stellar_xdr::InvokeContractArgs {
                contract_address: params.asset_contract.clone(),
                function_name: "other_func".try_into().unwrap(),
                args: vec![].try_into().unwrap(),
            });
        invoke_op.auth = vec![auth_entry].try_into().unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();
        let envelope = TransactionEnvelope::Tx(v1);
        let result = parse_payment_transaction(&envelope);
        assert!(
            matches!(result, Err(MppError::UnexpectedTransactionShape { ref reason }) if reason.contains("authorization entry's invocation does not match")),
            "expected UnexpectedTransactionShape for auth entry invocation mismatch, got {result:?}"
        );
    }

    /// Audit regression for `parse_payment_transaction` (issue #235).
    ///
    /// The doc comment states the function accepts **only** the legacy
    /// `sorobanCredentialsAddress` arm — the only type
    /// `draft-stellar-charge-00` permits for pull mode — and returns
    /// `MppError::ForbiddenCredentialType` for any other credential.
    ///
    /// `parse_rejects_address_v2_credentials` already exercises the
    /// `AddressV2` rejection path.  This test drives `AddressWithDelegates`
    /// to confirm that *all* non-legacy arms are rejected, not just `AddressV2`.
    ///
    /// Audit result: **clean** — line 205 checks
    /// `SorobanCredentials::Address(_)` exclusively; the doc comment is
    /// accurate.
    /// Audit regression for `parse_payment_transaction` (issue #235).
    ///
    /// The doc comment states the function accepts **only** the legacy
    /// `sorobanCredentialsAddress` arm — the only type
    /// `draft-stellar-charge-00` permits for pull mode — and returns
    /// `MppError::ForbiddenCredentialType` for any other credential.
    ///
    /// `parse_rejects_address_v2_credentials` already exercises the
    /// `AddressV2` rejection path.  This test drives `AddressWithDelegates`
    /// to confirm that *all* non-legacy arms are rejected, not just `AddressV2`.
    ///
    /// Audit result: **clean** — line 205 checks
    /// `SorobanCredentials::Address(_)` exclusively; the doc comment is
    /// accurate.
    #[test]
    fn parse_rejects_delegates_credentials_as_forbidden() {
        use stellar_xdr::{SorobanAddressCredentialsWithDelegates, SorobanCredentials, VecM};

        let params = test_params();

        // Build a minimal `AddressWithDelegates` envelope by swapping the
        // credential arm in a sponsored envelope rather than using a full
        // signing flow (this test only needs the credential type check to run).
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!()
        };

        // Replace the legacy credential with a Delegates credential so the
        // ForbiddenCredentialType branch fires.
        let mut invoke_op = match &v1.tx.operations[0].body {
            stellar_xdr::OperationBody::InvokeHostFunction(op) => op.clone(),
            _ => panic!(),
        };
        let mut auth = invoke_op.auth[0].clone();
        let delegates_creds =
            SorobanCredentials::AddressWithDelegates(SorobanAddressCredentialsWithDelegates {
                address_credentials: match auth.credentials {
                    SorobanCredentials::Address(c) => c,
                    _ => panic!(),
                },
                delegates: VecM::default(),
            });
        auth.credentials = delegates_creds;
        invoke_op.auth = vec![auth].try_into().unwrap();
        v1.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::InvokeHostFunction(invoke_op),
        }]
        .try_into()
        .unwrap();

        let result = parse_payment_transaction(&TransactionEnvelope::Tx(v1));
        assert!(
            matches!(result, Err(MppError::ForbiddenCredentialType)),
            "expected ForbiddenCredentialType for AddressWithDelegates, got {result:?}"
        );
    }

    fn account_id(address: &Address) -> AccountId {
        match address {
            ScAddress::Account(id) => id.clone(),
            _ => panic!("expected account address"),
        }
    }

    fn fixture_params() -> ChargeParams {
        ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1_000_000_000,
            payer: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 123_456,
        }
    }

    fn read_golden(name: &str, field: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/golden_vectors/fixtures")
            .join(format!("{name}.json"));
        let fixture: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read golden fixture"))
                .expect("parse golden fixture");
        fixture[field]
            .as_str()
            .expect("fixture XDR field")
            .to_string()
    }

    #[test]
    fn mpp_sponsored_envelope_golden_vector() {
        let params = fixture_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let actual = envelope.to_xdr_base64(Limits::none()).unwrap();
        assert!(!actual.is_empty());
        let fixture = read_golden("mpp_sponsored_envelope", "sponsored_envelope_xdr_base64");
        let TransactionEnvelope::Tx(expected) =
            TransactionEnvelope::from_xdr_base64(&fixture, Limits::none()).unwrap()
        else {
            panic!("fixture must contain a v1 envelope")
        };
        let TransactionEnvelope::Tx(actual) =
            TransactionEnvelope::from_xdr_base64(&actual, Limits::none()).unwrap()
        else {
            panic!("actual must contain a v1 envelope")
        };
        assert_eq!(actual.tx.source_account, expected.tx.source_account);
        assert_eq!(actual.tx.fee, expected.tx.fee);
        assert_eq!(actual.tx.seq_num, expected.tx.seq_num);
        assert_eq!(actual.tx.operations.len(), expected.tx.operations.len());
    }

    #[test]
    fn mpp_unsponsored_transaction_golden_vector() {
        let params = fixture_params();
        let signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015").unwrap();
        let soroban_data = SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: VecM::default(),
                    read_write: VecM::default(),
                },
                instructions: 100_000,
                disk_read_bytes: 4,
                write_bytes: 4,
            },
            resource_fee: 100,
        };
        let tx = build_unsponsored_transaction(
            &params,
            &signed,
            account_id(&params.payer),
            SequenceNumber(42),
            100,
            soroban_data,
            1_767_225_600,
        )
        .unwrap();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        let actual = envelope.to_xdr_base64(Limits::none()).unwrap();
        assert!(!actual.is_empty());
        let fixture = read_golden("mpp_unsponsored_transaction", "transaction_xdr_base64");
        let TransactionEnvelope::Tx(expected) =
            TransactionEnvelope::from_xdr_base64(&fixture, Limits::none()).unwrap()
        else {
            panic!("fixture must contain a v1 envelope")
        };
        let TransactionEnvelope::Tx(actual) =
            TransactionEnvelope::from_xdr_base64(&actual, Limits::none()).unwrap()
        else {
            panic!("actual must contain a v1 envelope")
        };
        assert_eq!(actual.tx.source_account, expected.tx.source_account);
        assert_eq!(actual.tx.fee, expected.tx.fee);
        assert_eq!(actual.tx.seq_num, expected.tx.seq_num);
        assert!(matches!(actual.tx.cond, Preconditions::Time(_)));
    }

    #[test]
    fn mpp_signed_settlement_envelope_golden_vector() {
        let params = fixture_params();
        let payer_signer = TestSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };
        let unsigned = build_charge_entry(&params, CredentialKind::Legacy).unwrap();
        let signed =
            sign_entry(unsigned, &payer_signer, "Test SDF Network ; September 2015").unwrap();
        let envelope = build_sponsored_envelope(&params, &signed).unwrap();
        let TransactionEnvelope::Tx(v1) = envelope else {
            panic!("expected transaction envelope")
        };
        let server_signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let server_public_key = server_signing_key.verifying_key().to_bytes();
        let server_signer = TestSigner {
            signing_key: server_signing_key,
            address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                server_public_key,
            )))),
        };
        let soroban_data = SorobanTransactionData {
            ext: SorobanTransactionDataExt::V0,
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: VecM::default(),
                    read_write: VecM::default(),
                },
                instructions: 100_000,
                disk_read_bytes: 4,
                write_bytes: 4,
            },
            resource_fee: 100,
        };
        let rebuilt = rebuild_for_settlement(
            &v1.tx,
            account_id(&server_signer.address()),
            100,
            SequenceNumber(123),
            soroban_data,
            1_800_000_000,
        );
        let envelope = sign_transaction(
            rebuilt,
            &server_signer,
            network_id_hash("Test SDF Network ; September 2015"),
        )
        .unwrap();
        let actual = envelope.to_xdr_base64(Limits::none()).unwrap();
        assert!(!actual.is_empty());
        let fixture = read_golden(
            "mpp_signed_settlement_envelope",
            "signed_envelope_xdr_base64",
        );
        let TransactionEnvelope::Tx(expected) =
            TransactionEnvelope::from_xdr_base64(&fixture, Limits::none()).unwrap()
        else {
            panic!("fixture must contain a v1 envelope")
        };
        let TransactionEnvelope::Tx(actual) =
            TransactionEnvelope::from_xdr_base64(&actual, Limits::none()).unwrap()
        else {
            panic!("actual must contain a v1 envelope")
        };
        assert_eq!(actual.tx.source_account, expected.tx.source_account);
        assert_eq!(actual.tx.fee, expected.tx.fee);
        assert_eq!(actual.tx.seq_num, expected.tx.seq_num);
        assert_eq!(actual.signatures.len(), expected.signatures.len());
    }
}
