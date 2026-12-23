#![deny(unsafe_code)]

use core::fmt;

use sorocharge_signer::{Address, ChargeParams, SignedEntry, Signer, SorochargeError};
use stellar_xdr::{
    AccountId, DecoratedSignature, HostFunction, Int128Parts, InvokeContractArgs,
    InvokeHostFunctionOp, Memo, MuxedAccount, Operation, OperationBody, Preconditions, PublicKey,
    ScAddress, ScSymbol, ScVal, SequenceNumber, Signature, SignatureHint,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanCredentials, TimeBounds,
    TimePoint, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
    VecM,
};

/// A supported credential shape that a protocol adapter may allow in a payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedCredentialKind {
    /// Legacy Soroban address credentials.
    Legacy,
    /// CAP-71 address-v2 credentials.
    AddressV2,
    /// CAP-71 delegated credentials.
    Delegated,
}

/// A SEP-41 transfer extracted from a parsed transaction envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferArgs {
    /// The token contract invoked by the transfer.
    pub asset_contract: Address,
    /// The address from which the token is transferred.
    pub from: Address,
    /// The recipient of the token transfer.
    pub to: Address,
    /// The transfer amount in base units.
    pub amount: i128,
}

/// Failure while constructing, signing, or parsing a payment transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An XDR structure could not be constructed or encoded.
    XdrEncodingFailed { reason: String },
    /// The transaction does not contain exactly one permitted SEP-41 transfer.
    UnexpectedTransactionShape { reason: String },
    /// The transaction's authorization credential is disallowed by its adapter.
    ForbiddenCredentialType,
    /// The transaction signer is not an Ed25519 account.
    UnsupportedSignerAddress,
    /// The shared transaction signer failed.
    Signing(SorochargeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XdrEncodingFailed { reason } => write!(f, "XDR encoding failed: {reason}"),
            Self::UnexpectedTransactionShape { reason } => {
                write!(f, "unexpected payment transaction shape: {reason}")
            }
            Self::ForbiddenCredentialType => {
                write!(
                    f,
                    "authorization credential type is forbidden by this protocol"
                )
            }
            Self::UnsupportedSignerAddress => {
                write!(f, "transaction signer must be an Ed25519 account")
            }
            Self::Signing(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signing(error) => Some(error),
            _ => None,
        }
    }
}

fn xdr_err(reason: impl Into<String>) -> Error {
    Error::XdrEncodingFailed {
        reason: reason.into(),
    }
}

/// The reasons [`Error::UnexpectedTransactionShape`] carries, one per check
/// in [`parse_payment_transaction`], so a caller can tell which check failed
/// (for example to report a protocol reason code) without parsing text.
pub mod shape {
    /// The envelope is not a v1 (`ENVELOPE_TYPE_TX`) transaction.
    pub const NOT_V1_ENVELOPE: &str = "expected a v1 (ENVELOPE_TYPE_TX) transaction envelope";
    /// The transaction does not have exactly one operation.
    pub const NOT_ONE_OPERATION: &str = "expected exactly one operation";
    /// The operation is not `invokeHostFunction`.
    pub const NOT_INVOKE_HOST_FUNCTION: &str = "expected an invokeHostFunction operation";
    /// The host function is not a contract invocation.
    pub const NOT_INVOKE_CONTRACT: &str = "expected hostFunctionTypeInvokeContract";
    /// The invoked function is not `transfer`.
    pub const NOT_TRANSFER: &str = "expected function \"transfer\"";
    /// `transfer` is not called with (address, address, i128).
    pub const BAD_TRANSFER_ARGS: &str = "expected exactly 3 args: address, address, i128";
    /// The operation does not carry exactly one authorization entry.
    pub const NOT_ONE_AUTH_ENTRY: &str = "expected exactly one authorization entry";
    /// The authorization entry authorizes sub-invocations.
    pub const HAS_SUB_INVOCATIONS: &str = "authorization entry must not contain sub-invocations";
    /// The authorization entry authorizes a different call than the operation makes.
    pub const AUTH_INVOCATION_MISMATCH: &str =
        "authorization entry's invocation does not match the operation's call";
}

fn unexpected_shape(reason: &str) -> Error {
    Error::UnexpectedTransactionShape {
        reason: reason.to_string(),
    }
}

fn transfer_symbol() -> Result<ScSymbol, Error> {
    "transfer"
        .try_into()
        .map(ScSymbol)
        .map_err(|_| xdr_err("\"transfer\" symbol"))
}

/// Builds the shared host function for `transfer(from, to, amount)`.
///
/// Protocol-specific transaction shells and authorization policies remain in
/// their adapters; this function guarantees both use identical SEP-41 XDR.
fn build_transfer_host_function(params: &ChargeParams) -> Result<HostFunction, Error> {
    let amount_parts = Int128Parts {
        hi: (params.amount >> 64) as i64,
        lo: (params.amount & (u64::MAX as i128)) as u64,
    };
    let args: VecM<ScVal> = vec![
        ScVal::Address(params.payer.clone()),
        ScVal::Address(params.recipient.clone()),
        ScVal::I128(amount_parts),
    ]
    .try_into()
    .map_err(|_| xdr_err("transfer args"))?;
    Ok(HostFunction::InvokeContract(InvokeContractArgs {
        contract_address: params.asset_contract.clone(),
        function_name: transfer_symbol()?,
        args,
    }))
}

/// Builds the shared `invokeHostFunction` operation for a signed SEP-41
/// authorization entry.
pub fn build_invoke_operation(
    params: &ChargeParams,
    signed_entry: &SignedEntry,
) -> Result<Operation, Error> {
    let host_function = build_transfer_host_function(params)?;
    let auth: VecM<SorobanAuthorizationEntry> = vec![signed_entry.as_xdr().clone()]
        .try_into()
        .map_err(|_| xdr_err("auth entries"))?;
    Ok(Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function,
            auth,
        }),
    })
}

/// Parses an envelope containing exactly one SEP-41 transfer and applies the
/// caller's explicit credential-kind allowlist.
pub fn parse_payment_transaction(
    envelope: &TransactionEnvelope,
    allowed_credentials: &[AllowedCredentialKind],
) -> Result<(TransferArgs, Transaction, SorobanAuthorizationEntry), Error> {
    let TransactionEnvelope::Tx(TransactionV1Envelope { tx, .. }) = envelope else {
        return Err(unexpected_shape(shape::NOT_V1_ENVELOPE));
    };
    let [operation] = tx.operations.as_slice() else {
        return Err(unexpected_shape(shape::NOT_ONE_OPERATION));
    };
    let OperationBody::InvokeHostFunction(invoke_op) = &operation.body else {
        return Err(unexpected_shape(shape::NOT_INVOKE_HOST_FUNCTION));
    };
    let HostFunction::InvokeContract(invoke_args) = &invoke_op.host_function else {
        return Err(unexpected_shape(shape::NOT_INVOKE_CONTRACT));
    };
    if invoke_args.function_name != transfer_symbol()? {
        return Err(unexpected_shape(shape::NOT_TRANSFER));
    }
    let [ScVal::Address(from), ScVal::Address(to), ScVal::I128(amount_parts)] =
        invoke_args.args.as_slice()
    else {
        return Err(unexpected_shape(shape::BAD_TRANSFER_ARGS));
    };
    let amount = (i128::from(amount_parts.hi) << 64) | i128::from(amount_parts.lo);

    let [auth_entry] = invoke_op.auth.as_slice() else {
        return Err(unexpected_shape(shape::NOT_ONE_AUTH_ENTRY));
    };
    if !auth_entry.root_invocation.sub_invocations.is_empty() {
        return Err(unexpected_shape(shape::HAS_SUB_INVOCATIONS));
    }
    let expected_function = SorobanAuthorizedFunction::ContractFn(invoke_args.clone());
    if auth_entry.root_invocation.function != expected_function {
        return Err(unexpected_shape(shape::AUTH_INVOCATION_MISMATCH));
    }
    let credential_kind = match &auth_entry.credentials {
        SorobanCredentials::Address(_) => AllowedCredentialKind::Legacy,
        SorobanCredentials::AddressV2(_) => AllowedCredentialKind::AddressV2,
        SorobanCredentials::AddressWithDelegates(_) => AllowedCredentialKind::Delegated,
        SorobanCredentials::SourceAccount => return Err(Error::ForbiddenCredentialType),
    };
    if !allowed_credentials.contains(&credential_kind) {
        return Err(Error::ForbiddenCredentialType);
    }

    Ok((
        TransferArgs {
            asset_contract: invoke_args.contract_address.clone(),
            from: from.clone(),
            to: to.clone(),
            amount,
        },
        tx.clone(),
        auth_entry.clone(),
    ))
}

/// Rebuilds a settlement transaction with a fresh source, fee, sequence,
/// precondition deadline, and resource extension while preserving operations.
pub fn rebuild_for_settlement(
    tx: &Transaction,
    source: AccountId,
    fee: u32,
    seq_num: SequenceNumber,
    ext: TransactionExt,
    max_time_unix: u64,
) -> Transaction {
    let AccountId(public_key) = source;
    Transaction {
        source_account: MuxedAccount::Ed25519(match public_key {
            PublicKey::PublicKeyTypeEd25519(key) => key,
        }),
        fee,
        seq_num,
        cond: Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(max_time_unix),
        }),
        memo: Memo::None,
        operations: tx.operations.clone(),
        ext,
    }
}

/// Signs a transaction over its network-specific transaction hash, producing
/// a V1 envelope body (wrap it in `TransactionEnvelope::Tx` to submit).
pub fn sign_transaction(
    tx: Transaction,
    signer: &dyn Signer,
    network_id: [u8; 32],
) -> Result<TransactionV1Envelope, Error> {
    let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(public_key)))) =
        signer.address()
    else {
        return Err(Error::UnsupportedSignerAddress);
    };
    let hash = tx
        .hash(network_id)
        .map_err(|e| xdr_err(format!("transaction hash: {e}")))?;
    let raw_signature = signer.sign_preimage(&hash).map_err(Error::Signing)?;
    let hint_bytes = public_key
        .get(28..32)
        .ok_or_else(|| xdr_err("signature hint"))?;
    let hint = SignatureHint(
        hint_bytes
            .try_into()
            .map_err(|_| xdr_err("signature hint"))?,
    );
    let decorated = DecoratedSignature {
        hint,
        signature: Signature(
            raw_signature
                .to_vec()
                .try_into()
                .map_err(|_| xdr_err("signature bytes"))?,
        ),
    };
    Ok(TransactionV1Envelope {
        tx,
        signatures: vec![decorated]
            .try_into()
            .map_err(|_| xdr_err("signatures"))?,
    })
}
