use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use stellar_xdr::{
    AccountId, PublicKey, ScAddress, ScVal, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, Uint256,
};

use crate::entry::{Address, ChargeParams, CredentialKind};
use crate::error::SorochargeError;
use crate::sign::{
    credential_preimage_fields, reject_nested_delegates, signing_payload, SignedEntry,
};

/// What [`verify_entry`] proved about a signed entry when it returned `Ok`.
///
/// Returned so a caller that needs the entry's payer, nonce, expiry ledger,
/// or credential shape (for example, to record replay state or report the
/// verified payer) can use the values verification actually checked instead
/// of re-decoding the same XDR and risking a second parse that disagrees with
/// the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCharge {
    /// The authorizing address (the credential's address), which also
    /// matched the charge's expected payer and the invocation's `from`.
    pub payer: Address,
    /// The credential's anti-replay nonce, as bound into the signed
    /// preimage.
    pub nonce: i64,
    /// The ledger at which the entry's signature expires, as bound into the
    /// signed preimage.
    pub signature_expiration_ledger: u32,
    /// Which CAP-71 credential shape the entry carries. For `Delegated`,
    /// `signers` lists the delegate addresses in the entry's credential.
    pub credential_kind: CredentialKind,
}

struct TransferArgs {
    asset_contract: Address,
    from: Address,
    to: Address,
    amount: i128,
}

/// Pulls the `(contract, from, to, amount)` a SEP-41 `transfer` invocation
/// authorizes out of `invocation`, rejecting anything else: sub-invocations
/// (which could authorize side effects beyond the stated transfer), a
/// different function, or a different argument shape.
fn extract_transfer_args(
    invocation: &SorobanAuthorizedInvocation,
) -> Result<TransferArgs, SorochargeError> {
    if !invocation.sub_invocations.is_empty() {
        return Err(SorochargeError::UnexpectedInvocationShape);
    }
    let SorobanAuthorizedFunction::ContractFn(invoke) = &invocation.function else {
        return Err(SorochargeError::UnexpectedInvocationShape);
    };
    // Compared as raw bytes rather than by building an `ScSymbol` from the
    // literal: that conversion is fallible, and its only possible failure
    // would be a bug in this crate, not a property of the entry, so it must
    // not be reported as `UnexpectedInvocationShape`. Comparing bytes keeps
    // every return of that variant tied to the entry's actual shape.
    if invoke.function_name.0.as_slice() != b"transfer" {
        return Err(SorochargeError::UnexpectedInvocationShape);
    }
    let [ScVal::Address(from), ScVal::Address(to), ScVal::I128(amount_parts)] =
        invoke.args.as_slice()
    else {
        return Err(SorochargeError::UnexpectedInvocationShape);
    };
    let amount = (i128::from(amount_parts.hi) << 64) | i128::from(amount_parts.lo);

    Ok(TransferArgs {
        asset_contract: invoke.contract_address.clone(),
        from: from.clone(),
        to: to.clone(),
        amount,
    })
}

/// The address a `SorobanAuthorizationEntry`'s credential authorizes for,
/// alongside every node whose signature could satisfy it: just itself for
/// `Address`/`AddressV2`, or itself plus each delegate for
/// `AddressWithDelegates`.
fn authorizing_address_and_signable_nodes(
    credentials: &SorobanCredentials,
) -> Result<(Address, Vec<(Address, ScVal)>), SorochargeError> {
    reject_nested_delegates(credentials)?;
    match credentials {
        SorobanCredentials::Address(c) => Ok((
            c.address.clone(),
            vec![(c.address.clone(), c.signature.clone())],
        )),
        SorobanCredentials::AddressV2(c) => Ok((
            c.address.clone(),
            vec![(c.address.clone(), c.signature.clone())],
        )),
        SorobanCredentials::AddressWithDelegates(c) => {
            let mut nodes = vec![(
                c.address_credentials.address.clone(),
                c.address_credentials.signature.clone(),
            )];
            nodes.extend(
                c.delegates
                    .iter()
                    .map(|d| (d.address.clone(), d.signature.clone())),
            );
            Ok((c.address_credentials.address.clone(), nodes))
        }
        SorobanCredentials::SourceAccount => Err(SorochargeError::UnsupportedCredentialType),
    }
}

/// Extracts a raw `(public_key, signature)` byte pair from the standard
/// Stellar account signature shape (`ScVal::Vec([ScVal::Map({public_key,
/// signature})])`), or `None` for anything else — the unsigned placeholder
/// (`ScVal::Vec([])` or `ScVal::Void`), a custom `signatureScVal` shape this
/// library doesn't interpret, or malformed data. `None` just means "this
/// node contributes no verifiable signature," not a hard error: a
/// `Delegated` entry with several nodes should still succeed if any other
/// node is validly signed.
fn extract_account_signature(scval: &ScVal) -> Option<([u8; 32], [u8; 64])> {
    let ScVal::Vec(Some(vec)) = scval else {
        return None;
    };
    let [ScVal::Map(Some(map))] = vec.0.as_slice() else {
        return None;
    };
    let mut public_key: Option<[u8; 32]> = None;
    let mut signature: Option<[u8; 64]> = None;
    for entry in map.0.iter() {
        let ScVal::Symbol(key) = &entry.key else {
            continue;
        };
        let ScVal::Bytes(val) = &entry.val else {
            continue;
        };
        let bytes: &[u8] = &val.0;
        if key.0.to_utf8_string_lossy() == "public_key" {
            public_key = bytes.try_into().ok();
        } else if key.0.to_utf8_string_lossy() == "signature" {
            signature = bytes.try_into().ok();
        }
    }
    Some((public_key?, signature?))
}

/// Checks `scval` carries a genuine ed25519 signature over `payload` **made
/// by `address`'s own key** — not just a genuine signature by *some* key.
/// The embedded `public_key` field in the signature SCVal is caller-supplied
/// data, not a verified fact; skipping the comparison against `address`'s
/// actual `AccountId` would let anyone attach a valid signature from an
/// unrelated keypair while the entry still claims `address` as the
/// authorizing account.
fn is_valid_ed25519_signature(address: &Address, payload: &[u8; 32], scval: &ScVal) -> bool {
    let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(account_key)))) =
        address
    else {
        return false;
    };
    let Some((public_key_bytes, signature_bytes)) = extract_account_signature(scval) else {
        return false;
    };
    if public_key_bytes != *account_key {
        return false;
    }
    let Ok(verifying_key) = VerifyingKey::from_bytes(&public_key_bytes) else {
        return false;
    };
    verifying_key
        .verify(payload, &Signature::from_bytes(&signature_bytes))
        .is_ok()
}

/// Verifies a signed charge entry against the charge it's expected to
/// authorize, failing closed on the first mismatch, checked in this order:
///
/// 1. [`SorochargeError::AmountNonPositive`] — `expected.amount` is zero or
///    negative, which is never a valid charge regardless of the entry.
/// 2. [`SorochargeError::ExpiredEntry`] — `valid_until_ledger` has passed
///    `current_ledger`.
/// 3. [`SorochargeError::ExpirationExceedsAllowance`] — the entry's own
///    `signature_expiration_ledger` is later than `expected.valid_until_ledger`.
///    Checking only "not yet expired" (the previous check) bounds how late
///    is too late; it never bounded how *long-lived* an authorization the
///    caller is willing to accept. Without this, a payer could attach an
///    authorization valid for far longer than the payee asked for, and
///    verify_entry would pass it as long as it hadn't expired yet — found
///    reviewing a downstream binding that needed to read this field and
///    found nothing enforced it.
/// 4. [`SorochargeError::UnexpectedInvocationShape`] — the entry doesn't
///    authorize a single, bare SEP-41 `transfer(from, to, amount)` call.
/// 5. [`SorochargeError::AssetMismatch`] — the asset contract differs.
/// 6. [`SorochargeError::PayerMismatch`] — the authorizing address (the
///    credential's address, which must also be the invocation's `from`)
///    differs from `expected.payer`. This check is not in the CLAUDE.md
///    section 5 checklist verbatim (which lists only asset/amount/recipient
///    alongside expiry and signature), but omitting it would let any signed
///    entry pass as long as its invocation happened to name the right
///    asset/amount/recipient, regardless of whose key actually signed it —
///    added per this project's brief to resolve spec ambiguity toward the
///    more conservative reading.
/// 7. [`SorochargeError::AmountNonPositive`] — the entry's own transfer
///    amount is zero or negative (the `i128` value embedded in the signed
///    invocation). `expected.amount` has already been proved positive by
///    step 1; this step catches a non-positive amount on the entry side,
///    reported distinctly so it doesn't surface as
///    [`SorochargeError::AmountMismatch`].
/// 8. [`SorochargeError::AmountMismatch`] — the amount differs.
/// 9. [`SorochargeError::RecipientMismatch`] — the recipient differs.
/// 10. [`SorochargeError::InvalidSignature`] — no signable node (the
///     top-level address, or, for `Delegated`, any delegate) carries a valid
///     ed25519 signature over the reconstructed `HashIdPreimage`. A
///     `Delegated` entry's account-contract-specific signing *policy*
///     (how many delegates must sign, or which) is unknowable here — this
///     only proves at least one attached signature is genuine.
///
/// # Errors
///
/// Returns [`SorochargeError::UnsupportedCredentialType`] for
/// `SOROBAN_CREDENTIALS_SOURCE_ACCOUNT`, which this library never signs and
/// so never expects to verify either.
/// Returns [`SorochargeError::NestedDelegatesUnsupported`] for nested CAP-71
/// delegate nodes, which are not interpreted by this version of the library.
///
/// On success returns the [`VerifiedCharge`] fields that were checked — the
/// payer, nonce, expiry ledger, and credential kind — so callers never need
/// to re-read them from the entry.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sorocharge_signer::{
///     build_charge_entry, parse_address, sign_entry, verify_entry, ChargeParams, CredentialKind,
///     Ed25519Signer, Signer,
/// };
///
/// let signer = Ed25519Signer::from_seed([0x11; 32]);
/// let params = ChargeParams {
///     asset_contract: parse_address("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")?,
///     amount: 1_500_000,
///     payer: signer.address(),
///     recipient: parse_address("GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N")?,
///     valid_until_ledger: 100_000,
/// };
///
/// let unsigned = build_charge_entry(&params, CredentialKind::AddressV2)?;
/// let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015")?;
/// verify_entry(
///     &signed,
///     &params,
///     99_999,
///     "Test SDF Network ; September 2015",
/// )?;
/// # Ok(())
/// # }
/// ```
pub fn verify_entry(
    entry: &SignedEntry,
    expected: &ChargeParams,
    current_ledger: u32,
    network_passphrase: &str,
) -> Result<VerifiedCharge, SorochargeError> {
    // A non-positive `expected.amount` is never a valid charge, independent
    // of the entry being verified. Rejecting it first fails closed before any
    // attacker-supplied XDR is decoded or compared.
    if expected.amount <= 0 {
        return Err(SorochargeError::AmountNonPositive);
    }

    let xdr_entry = entry.as_xdr();
    let (authorizing_address, signable_nodes) =
        authorizing_address_and_signable_nodes(&xdr_entry.credentials)?;

    let (nonce, signature_expiration_ledger, _) =
        credential_preimage_fields(&xdr_entry.credentials)?;
    if signature_expiration_ledger <= current_ledger {
        return Err(SorochargeError::ExpiredEntry {
            valid_until_ledger: signature_expiration_ledger,
            current_ledger,
        });
    }
    if signature_expiration_ledger > expected.valid_until_ledger {
        return Err(SorochargeError::ExpirationExceedsAllowance {
            signature_expiration_ledger,
            allowed_until_ledger: expected.valid_until_ledger,
        });
    }

    let transfer = extract_transfer_args(&xdr_entry.root_invocation)?;
    if expected.payer == expected.recipient || transfer.from == transfer.to {
        return Err(SorochargeError::PayerEqualsRecipient);
    }
    if expected.asset_contract != transfer.asset_contract {
        return Err(SorochargeError::AssetMismatch);
    }
    if authorizing_address != expected.payer || transfer.from != expected.payer {
        return Err(SorochargeError::PayerMismatch);
    }
    // A non-positive transfer amount is semantically invalid for a SEP-41
    // transfer, so it is reported distinctly — and before the equality check
    // below, which would otherwise mask it with AmountMismatch. Only
    // `transfer.amount` is checked here: `expected.amount` was already proven
    // positive at the top of this function, so re-checking it is dead.
    if transfer.amount <= 0 {
        return Err(SorochargeError::AmountNonPositive);
    }
    if transfer.amount != expected.amount {
        return Err(SorochargeError::AmountMismatch);
    }
    if transfer.to != expected.recipient {
        return Err(SorochargeError::RecipientMismatch);
    }

    let payload = signing_payload(
        &xdr_entry.credentials,
        &xdr_entry.root_invocation,
        network_passphrase,
    )?;
    let has_valid_signature = signable_nodes
        .iter()
        .any(|(address, signature)| is_valid_ed25519_signature(address, &payload, signature));
    if !has_valid_signature {
        return Err(SorochargeError::InvalidSignature);
    }

    let credential_kind = match &xdr_entry.credentials {
        SorobanCredentials::Address(_) => CredentialKind::Legacy,
        SorobanCredentials::AddressV2(_) => CredentialKind::AddressV2,
        SorobanCredentials::AddressWithDelegates(credentials) => CredentialKind::Delegated {
            signers: credentials
                .delegates
                .iter()
                .map(|delegate| delegate.address.clone())
                .collect(),
        },
        // Already rejected by `authorizing_address_and_signable_nodes` above.
        SorobanCredentials::SourceAccount => {
            return Err(SorochargeError::UnsupportedCredentialType)
        }
    };

    Ok(VerifiedCharge {
        payer: authorizing_address,
        nonce,
        signature_expiration_ledger,
        credential_kind,
    })
}

/// Verifies a Delegated entry's signatures against the account's actual
/// threshold policy.
///
/// This function checks that the number of valid signatures attached to
/// the Delegated credential meets or exceeds the provided threshold,
/// and that each signature is cryptographically valid for its claimed
/// signer's key. This is more stringent than `verify_entry`, which only
/// proves that at least one signature is cryptographically valid.
///
/// # Errors
///
/// Returns [`SorochargeError::InvalidSignature`] if the total valid
/// signature weight is below the threshold. Nodes whose key or signature
/// cannot be verified are silently skipped rather than immediately
/// rejected — only the aggregate weight decides.
///
/// Returns [`SorochargeError::ExpiredEntry`] or
/// [`SorochargeError::ExpirationExceedsAllowance`] for an entry that has
/// already expired or that outlives `expected.valid_until_ledger` — the
/// same expiry bounds `verify_entry` enforces, checked before any
/// signature work.
///
/// Returns [`SorochargeError::NestedDelegatesUnsupported`] when a delegate
/// node contains nested delegates.
///
/// # Note
///
/// This function is explicitly unreachable via the x402 and MPP protocol
/// adapters today: x402 forbids `AddressWithDelegates` outright, and MPP
/// only accepts legacy `Address` credentials for pull mode. However, any
/// direct caller of `sorocharge-signer` using `Delegated` credentials is
/// exposed to this gap, and this function provides the missing verification.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sorocharge_signer::{
///     build_charge_entry, parse_address, sign_entry, verify_delegated_threshold, ChargeParams,
///     CredentialKind, Ed25519Signer, Signer,
/// };
///
/// // The delegate must be a different key from the payer (seed 0x11): using
/// // the payer as its own delegate is rejected by build_charge_entry (#468).
/// let delegate = Ed25519Signer::from_seed([0x22; 32]);
/// let params = ChargeParams {
///     asset_contract: parse_address("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")?,
///     amount: 1_000,
///     payer: parse_address("GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7")?,
///     recipient: parse_address("GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N")?,
///     valid_until_ledger: 100_000,
/// };
///
/// // A single delegate with threshold=1: one valid signature satisfies the policy.
/// let unsigned = build_charge_entry(
///     &params,
///     CredentialKind::Delegated {
///         signers: vec![delegate.address()],
///     },
/// )?;
/// let network = "Test SDF Network ; September 2015";
/// let signed = sign_entry(unsigned, &delegate, network)?;
///
/// let weights = vec![(delegate.address(), 1u32)];
/// verify_delegated_threshold(&signed, &params, 99_999, network, &weights, 1)?;
/// # Ok(())
/// # }
/// ```
pub fn verify_delegated_threshold(
    entry: &SignedEntry,
    expected: &ChargeParams,
    current_ledger: u32,
    network_passphrase: &str,
    signers_with_weights: &[(Address, u32)],
    threshold: u32,
) -> Result<(), SorochargeError> {
    let xdr_entry = entry.as_xdr();
    let (_, signable_nodes) = authorizing_address_and_signable_nodes(&xdr_entry.credentials)?;

    let (_, signature_expiration_ledger, _) = credential_preimage_fields(&xdr_entry.credentials)?;
    if signature_expiration_ledger <= current_ledger {
        return Err(SorochargeError::ExpiredEntry {
            valid_until_ledger: signature_expiration_ledger,
            current_ledger,
        });
    }
    if signature_expiration_ledger > expected.valid_until_ledger {
        return Err(SorochargeError::ExpirationExceedsAllowance {
            signature_expiration_ledger,
            allowed_until_ledger: expected.valid_until_ledger,
        });
    }

    let payload = signing_payload(
        &xdr_entry.credentials,
        &xdr_entry.root_invocation,
        network_passphrase,
    )?;

    // Count each delegate's weight at most once. `SignedEntry::from_xdr`
    // performs no validation (only `try_from_xdr` rejects duplicate
    // delegates), so a maliciously crafted entry constructed through the
    // unchecked path could list the same delegate address more than once in
    // `signable_nodes` (the duplicate-signer check in
    // `build_delegated_credentials` only applies to entries this library
    // itself built) — without deduplicating here, one genuine signature could
    // be counted twice and inflate the total past `threshold`. The sum
    // saturates (`saturating_add`) so it cannot overflow `u32::MAX`.
    let mut counted: std::collections::HashSet<Address> = std::collections::HashSet::new();
    let mut valid_weight: u32 = 0;
    for (address, signature) in &signable_nodes {
        if !counted.insert(address.clone()) {
            continue;
        }
        let Some((pk_bytes, sig_bytes)) = extract_account_signature(signature) else {
            continue;
        };
        let Some((_, weight)) = signers_with_weights
            .iter()
            .find(|(addr, _)| addr == address)
        else {
            continue;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            continue;
        };
        if verifying_key
            .verify(&payload, &Signature::from_bytes(&sig_bytes))
            .is_ok()
        {
            valid_weight = valid_weight.saturating_add(*weight);
        }
    }

    if valid_weight < threshold {
        return Err(SorochargeError::InvalidSignature);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::build_account_signature_scval;
    use serde::Deserialize;
    use stellar_xdr::{Limits, ReadXdr, SorobanAuthorizationEntry};

    /// A fixture signed by the pinned `@stellar/stellar-sdk`'s own
    /// `authorizeEntry`, reused here to prove `verify_entry` accepts real
    /// reference-SDK output, not just entries this library produced itself.
    #[derive(Deserialize)]
    struct SignedFixture {
        asset_contract: String,
        payer: String,
        recipient: String,
        amount: String,
        valid_until_ledger: u32,
        nonce: String,
        network_passphrase: String,
        #[serde(default)]
        delegate_signers: Vec<String>,
        signed_entry_xdr_base64: String,
    }

    fn load_signed_fixture(name: &str) -> SignedFixture {
        let path = format!(
            "{}/../../tests/golden_vectors/fixtures/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read fixture {path}: {e}"));
        serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("failed to parse fixture {path}: {e}"))
    }

    struct Fixture {
        signed: SignedEntry,
        expected: ChargeParams,
        nonce: i64,
        network_passphrase: String,
        valid_until_ledger: u32,
    }

    fn load(name: &str) -> Fixture {
        let fixture = load_signed_fixture(name);
        let xdr_entry = SorobanAuthorizationEntry::from_xdr_base64(
            &fixture.signed_entry_xdr_base64,
            Limits::none(),
        )
        .expect("fixture XDR should decode");
        Fixture {
            signed: SignedEntry(xdr_entry),
            expected: ChargeParams {
                asset_contract: fixture.asset_contract.parse().unwrap(),
                amount: fixture.amount.parse().unwrap(),
                payer: fixture.payer.parse().unwrap(),
                recipient: fixture.recipient.parse().unwrap(),
                valid_until_ledger: fixture.valid_until_ledger,
            },
            nonce: fixture.nonce.parse().unwrap(),
            network_passphrase: fixture.network_passphrase,
            valid_until_ledger: fixture.valid_until_ledger,
        }
    }

    #[test]
    fn accepts_a_valid_entry_signed_by_the_reference_sdk() {
        let f = load("legacy_transfer_signed");
        let verified = verify_entry(
            &f.signed,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        )
        .expect("valid reference-SDK entry must verify");
        assert_eq!(verified.payer, f.expected.payer);
        assert_eq!(verified.nonce, f.nonce);
        assert_eq!(verified.signature_expiration_ledger, f.valid_until_ledger);
        assert_eq!(verified.credential_kind, CredentialKind::Legacy);
    }

    /// The same acceptance proof for CAP-71 V2 credentials: `verify_entry`
    /// claims to verify `sorobanCredentialsAddressV2` entries, and this
    /// fixture is signed by the pinned `@stellar/stellar-sdk`'s own
    /// `authorizeEntry`, not by this library — so it cannot pass merely by
    /// agreeing with our own producer.
    #[test]
    fn accepts_an_address_v2_entry_signed_by_the_reference_sdk() {
        let f = load("address_v2_transfer_signed");
        assert!(matches!(
            f.signed.as_xdr().credentials,
            SorobanCredentials::AddressV2(_)
        ));
        let verified = verify_entry(
            &f.signed,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        )
        .expect("valid AddressV2 reference-SDK entry must verify");
        assert_eq!(verified.payer, f.expected.payer);
        assert_eq!(verified.nonce, f.nonce);
        assert_eq!(verified.signature_expiration_ledger, f.valid_until_ledger);
        assert_eq!(verified.credential_kind, CredentialKind::AddressV2);
    }

    /// The Delegated counterpart to `accepts_a_valid_entry_signed_by_the_reference_sdk`:
    /// `delegated_transfer_signed.json` carries a genuine signature on *both*
    /// delegate nodes, produced by the pinned SDK's `authorizeEntry` with
    /// `forAddress` targeting each node in turn. This exercises the most
    /// structurally complex credential kind against real reference output,
    /// not just an entry this library signed for itself.
    #[test]
    fn accepts_a_delegated_entry_signed_by_the_reference_sdk() {
        let fixture = load_signed_fixture("delegated_transfer_signed");
        let xdr_entry = SorobanAuthorizationEntry::from_xdr_base64(
            &fixture.signed_entry_xdr_base64,
            Limits::none(),
        )
        .expect("fixture XDR should decode");

        let SorobanCredentials::AddressWithDelegates(credentials) = &xdr_entry.credentials else {
            panic!("delegated fixture should carry AddressWithDelegates credentials");
        };
        assert_eq!(
            credentials.delegates.len(),
            2,
            "fixture should carry exactly the two delegate signers it was generated with"
        );

        let payload = signing_payload(
            &xdr_entry.credentials,
            &xdr_entry.root_invocation,
            &fixture.network_passphrase,
        )
        .expect("fixture payload should reconstruct");
        for delegate in credentials.delegates.iter() {
            assert!(
                is_valid_ed25519_signature(&delegate.address, &payload, &delegate.signature),
                "every delegate node in this fixture should carry a genuine reference-SDK signature"
            );
        }

        let expected = ChargeParams {
            asset_contract: fixture.asset_contract.parse().unwrap(),
            amount: fixture.amount.parse().unwrap(),
            payer: fixture.payer.parse().unwrap(),
            recipient: fixture.recipient.parse().unwrap(),
            valid_until_ledger: fixture.valid_until_ledger,
        };
        let verified = verify_entry(
            &SignedEntry(xdr_entry),
            &expected,
            fixture.valid_until_ledger - 1,
            &fixture.network_passphrase,
        )
        .expect("valid delegated reference-SDK entry must verify");
        assert_eq!(verified.payer, expected.payer);
        assert_eq!(verified.nonce, fixture.nonce.parse::<i64>().unwrap());
        assert_eq!(
            verified.signature_expiration_ledger,
            fixture.valid_until_ledger
        );
        let CredentialKind::Delegated { signers } = &verified.credential_kind else {
            panic!("delegated fixture must report Delegated credential kind");
        };
        let expected_signers: Vec<Address> = fixture
            .delegate_signers
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(signers.len(), expected_signers.len());
        for signer in &expected_signers {
            assert!(signers.contains(signer));
        }
    }

    #[test]
    fn rejects_an_expired_entry() {
        let f = load("legacy_transfer_signed");
        let result = verify_entry(
            &f.signed,
            &f.expected,
            f.valid_until_ledger,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::ExpiredEntry {
                valid_until_ledger: f.valid_until_ledger,
                current_ledger: f.valid_until_ledger,
            })
        );
    }

    /// `current_ledger` is a `u32`, and `0` is its smallest representable
    /// value. A ledger of 0 precedes every real expiry ledger, so the entry
    /// is still live and verification must reach the signature check rather
    /// than treating the boundary itself as suspicious. This also pins that
    /// the expiry comparison does not compute a "previous ledger" that would
    /// underflow at 0.
    #[test]
    fn accepts_an_entry_at_the_lowest_possible_current_ledger() {
        let f = load("legacy_transfer_signed");
        assert!(
            f.valid_until_ledger > 0,
            "fixture must expire after ledger 0 for this boundary to be meaningful"
        );
        let verified = verify_entry(&f.signed, &f.expected, 0, &f.network_passphrase)
            .expect("entry is live at current_ledger 0");
        assert_eq!(verified.payer, f.expected.payer);
    }

    /// `u32::MAX` is past every representable expiration ledger, so the entry
    /// is expired. Reporting [`SorochargeError::ExpiredEntry`] here also pins
    /// that the check does not add to `current_ledger` (which would overflow
    /// and panic in debug builds) before comparing it.
    #[test]
    fn rejects_an_entry_at_the_highest_possible_current_ledger() {
        let f = load("legacy_transfer_signed");
        let result = verify_entry(&f.signed, &f.expected, u32::MAX, &f.network_passphrase);
        assert_eq!(
            result,
            Err(SorochargeError::ExpiredEntry {
                valid_until_ledger: f.valid_until_ledger,
                current_ledger: u32::MAX,
            })
        );
    }

    #[test]
    fn rejects_an_entry_valid_longer_than_the_caller_allows() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected;
        expected.valid_until_ledger = f.valid_until_ledger - 1;
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 2,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::ExpirationExceedsAllowance {
                signature_expiration_ledger: f.valid_until_ledger,
                allowed_until_ledger: f.valid_until_ledger - 1,
            })
        );
    }

    #[test]
    fn rejects_wrong_asset_contract() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected;
        expected.asset_contract =
            ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([0x99; 32])));
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::AssetMismatch));
    }

    #[test]
    fn rejects_wrong_payer() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected;
        // Neither the fixture's payer nor its recipient: a payer equal to the
        // recipient is refused as PayerEqualsRecipient first (issue #466).
        expected.payer = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI"
            .parse()
            .unwrap();
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::PayerMismatch));
    }

    #[test]
    fn rejects_wrong_amount() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected;
        expected.amount += 1;
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::AmountMismatch));
    }

    #[test]
    fn rejects_non_positive_amount() {
        let f = load("legacy_transfer_signed");
        // Test with amount = 0
        let mut expected_zero = f.expected.clone();
        expected_zero.amount = 0;
        let result = verify_entry(
            &f.signed,
            &expected_zero,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::AmountNonPositive),
            "verify_entry should reject amount == 0"
        );
        // Test with negative amount
        let mut expected_neg = f.expected.clone();
        expected_neg.amount = -1;
        let result = verify_entry(
            &f.signed,
            &expected_neg,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::AmountNonPositive),
            "verify_entry should reject amount < 0"
        );
    }

    /// Pins step 7 of the doc-comment check order: `AmountNonPositive` is
    /// returned for a non-positive amount in the *entry's own invocation*,
    /// distinct from step 1 which checks `expected.amount`. Step 1 already
    /// guards `expected.amount`, so only the entry-side branch is reachable
    /// here — we verify it fires before `AmountMismatch` by passing a valid
    /// (positive) `expected.amount` and an entry whose invocation encodes a
    /// non-positive transfer amount.
    ///
    /// Because `build_charge_entry` rejects non-positive amounts, we
    /// construct the entry manually using `build_charge_entry_with_nonce`
    /// on a positive amount, then patch the invocation's amount argument
    /// in the XDR. This matches the tamper pattern used elsewhere in this
    /// test module.
    #[test]
    fn rejects_non_positive_amount_in_entry_invocation() {
        use crate::entry::{build_charge_entry_with_nonce, CredentialKind};
        use crate::sign::{sign_entry, Signer as SorochargeSigner};
        use ed25519_dalek::{Signer as DalekSigner, SigningKey};
        use stellar_xdr::{Int128Parts, SorobanAuthorizationEntry};

        struct LocalSigner(SigningKey);
        impl SorochargeSigner for LocalSigner {
            fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
                Ok(self.0.sign(preimage).to_bytes())
            }
            fn address(&self) -> crate::entry::Address {
                ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    self.0.verifying_key().to_bytes(),
                ))))
            }
        }

        let signer = LocalSigner(SigningKey::from_bytes(&[0x33; 32]));
        let params = ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1_000,
            payer: signer.address(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 100_000,
        };
        const NETWORK: &str = "Test SDF Network ; September 2015";
        let unsigned = build_charge_entry_with_nonce(&params, CredentialKind::Legacy, 0).unwrap();
        let signed = sign_entry(unsigned, &signer, NETWORK).unwrap();

        // Patch the invocation's amount argument to 0 (non-positive).
        let mut xdr_entry = signed.as_xdr().clone();
        let SorobanAuthorizedFunction::ContractFn(ref mut invoke) =
            xdr_entry.root_invocation.function
        else {
            panic!("expected ContractFn");
        };
        let mut args = invoke.args.to_vec();
        args[2] = ScVal::I128(Int128Parts { hi: 0, lo: 0 });
        invoke.args = args.try_into().unwrap();
        let tampered = crate::sign::SignedEntry::from_xdr(SorobanAuthorizationEntry {
            credentials: xdr_entry.credentials,
            root_invocation: xdr_entry.root_invocation,
        });

        let result = verify_entry(&tampered, &params, 99_999, NETWORK);
        assert_eq!(
            result,
            Err(SorochargeError::AmountNonPositive),
            "step 7: a non-positive amount in the entry's invocation must return AmountNonPositive"
        );
    }

    #[test]
    fn rejects_payer_equals_recipient() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected.clone();
        expected.recipient = expected.payer.clone();
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::PayerEqualsRecipient));
    }

    #[test]
    fn rejects_wrong_recipient() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected;
        expected.recipient = ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256([0x77; 32])),
        ));
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::RecipientMismatch));
    }

    /// Locks the documented check order: expiry is checked before the
    /// asset, amount, recipient, and signature, so an entry that is both
    /// expired *and* wrong on any of those must report `ExpiredEntry`. A
    /// refactor that moved the expiry check below the amount comparison
    /// would start returning `AmountMismatch` here and fail this test.
    #[test]
    fn reports_expiry_before_a_wrong_amount() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected.clone();
        expected.amount += 1;
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::ExpiredEntry {
                valid_until_ledger: f.valid_until_ledger,
                current_ledger: f.valid_until_ledger,
            }),
            "expiry must be reported before the amount mismatch"
        );
    }

    /// Locks the asset check ahead of the payer, amount, and recipient
    /// checks: an entry whose asset, payer, amount, and recipient are all
    /// wrong must report `AssetMismatch` first. Reordering asset after any
    /// of those would fail this test.
    #[test]
    fn reports_asset_before_payer_amount_and_recipient() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected.clone();
        expected.asset_contract =
            ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([0x99; 32])));
        expected.payer = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0x11; 32],
        ))));
        expected.amount += 1;
        expected.recipient = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
            Uint256([0x77; 32]),
        )));
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::AssetMismatch),
            "the asset check must run before payer, amount, and recipient"
        );
    }

    /// Locks the amount check ahead of the recipient and signature checks:
    /// an entry with a wrong amount *and* a wrong recipient must report
    /// `AmountMismatch`, not `RecipientMismatch`.
    #[test]
    fn reports_amount_before_recipient() {
        let f = load("legacy_transfer_signed");
        let mut expected = f.expected.clone();
        expected.amount += 1;
        expected.recipient = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
            Uint256([0x77; 32]),
        )));
        let result = verify_entry(
            &f.signed,
            &expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(
            result,
            Err(SorochargeError::AmountMismatch),
            "the amount check must run before the recipient check"
        );
    }

    #[test]
    fn rejects_a_tampered_signature() {
        let f = load("legacy_transfer_signed");
        let xdr_entry = f.signed.as_xdr().clone();
        let SorobanCredentials::Address(mut creds) = xdr_entry.credentials.clone() else {
            panic!("expected legacy Address credentials in this fixture");
        };
        let (public_key, mut signature) = extract_account_signature(&creds.signature)
            .expect("fixture signature should already be well-formed");
        signature[0] ^= 0xFF;
        creds.signature = build_account_signature_scval(public_key, signature).unwrap();
        let tampered = SignedEntry(SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(creds),
            root_invocation: xdr_entry.root_invocation,
        });

        let result = verify_entry(
            &tampered,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::InvalidSignature));
    }

    #[test]
    fn rejects_a_genuine_signature_from_a_key_other_than_the_claimed_account() {
        use ed25519_dalek::{Signer as DalekSigner, SigningKey};

        let f = load("legacy_transfer_signed");
        let xdr_entry = f.signed.as_xdr().clone();
        let SorobanCredentials::Address(mut creds) = xdr_entry.credentials.clone() else {
            panic!("expected legacy Address credentials in this fixture");
        };

        // Key B signs the exact same payload the fixture's real signature
        // (by key A, the claimed payer) covers — a cryptographically
        // genuine signature, just not one made by the account this entry
        // claims to be authorized by.
        let payload = signing_payload(
            &xdr_entry.credentials,
            &xdr_entry.root_invocation,
            &f.network_passphrase,
        )
        .expect("fixture payload should reconstruct");
        let other_signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let other_signature = other_signing_key.sign(&payload).to_bytes();
        creds.signature = build_account_signature_scval(
            other_signing_key.verifying_key().to_bytes(),
            other_signature,
        )
        .unwrap();

        let forged = SignedEntry(SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(creds),
            root_invocation: xdr_entry.root_invocation,
        });

        let result = verify_entry(
            &forged,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::InvalidSignature));
    }

    #[test]
    fn rejects_an_invocation_that_is_not_a_bare_transfer() {
        let f = load("legacy_transfer_signed");
        let xdr_entry = f.signed.as_xdr().clone();
        let mut root_invocation = xdr_entry.root_invocation.clone();
        // Smuggle in a sub-invocation alongside the transfer.
        root_invocation.sub_invocations = vec![root_invocation.clone()].try_into().unwrap();
        let tampered = SignedEntry(SorobanAuthorizationEntry {
            credentials: xdr_entry.credentials,
            root_invocation,
        });

        let result = verify_entry(
            &tampered,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::UnexpectedInvocationShape));
    }

    /// Re-wraps the legacy fixture with `mutate` applied to its root
    /// invocation's contract call, then runs `verify_entry` on it. Expiry
    /// is left valid, so the shape check is the first thing that can fail.
    fn verify_with_mutated_contract_fn(
        mutate: impl FnOnce(&mut stellar_xdr::InvokeContractArgs),
    ) -> Result<(), SorochargeError> {
        let f = load("legacy_transfer_signed");
        let xdr_entry = f.signed.as_xdr().clone();
        let mut root_invocation = xdr_entry.root_invocation.clone();
        let SorobanAuthorizedFunction::ContractFn(invoke) = &mut root_invocation.function else {
            panic!("fixture root invocation should be a contract call");
        };
        mutate(invoke);
        let tampered = SignedEntry(SorobanAuthorizationEntry {
            credentials: xdr_entry.credentials,
            root_invocation,
        });
        verify_entry(
            &tampered,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        )
        .map(|_| ())
    }

    #[test]
    fn rejects_a_function_other_than_transfer() {
        let result = verify_with_mutated_contract_fn(|invoke| {
            invoke.function_name = stellar_xdr::ScSymbol("approve".try_into().unwrap());
        });
        assert_eq!(result, Err(SorochargeError::UnexpectedInvocationShape));
    }

    #[test]
    fn rejects_a_function_name_that_only_prefixes_transfer() {
        let result = verify_with_mutated_contract_fn(|invoke| {
            invoke.function_name = stellar_xdr::ScSymbol("transfer_from".try_into().unwrap());
        });
        assert_eq!(result, Err(SorochargeError::UnexpectedInvocationShape));
    }

    #[test]
    fn rejects_transfer_with_the_wrong_argument_count() {
        let result = verify_with_mutated_contract_fn(|invoke| {
            let mut args = invoke.args.to_vec();
            args.pop();
            invoke.args = args.try_into().unwrap();
        });
        assert_eq!(result, Err(SorochargeError::UnexpectedInvocationShape));
    }

    #[test]
    fn rejects_transfer_with_a_wrongly_typed_amount_argument() {
        let result = verify_with_mutated_contract_fn(|invoke| {
            let mut args = invoke.args.to_vec();
            args[2] = ScVal::U64(1);
            invoke.args = args.try_into().unwrap();
        });
        assert_eq!(result, Err(SorochargeError::UnexpectedInvocationShape));
    }

    #[test]
    fn rejects_a_root_invocation_that_is_not_a_contract_call() {
        let f = load("legacy_transfer_signed");
        let xdr_entry = f.signed.as_xdr().clone();
        let mut root_invocation = xdr_entry.root_invocation.clone();
        root_invocation.function =
            SorobanAuthorizedFunction::CreateContractHostFn(stellar_xdr::CreateContractArgs {
                contract_id_preimage: stellar_xdr::ContractIdPreimage::Asset(
                    stellar_xdr::Asset::Native,
                ),
                executable: stellar_xdr::ContractExecutable::StellarAsset,
            });
        let tampered = SignedEntry(SorobanAuthorizationEntry {
            credentials: xdr_entry.credentials,
            root_invocation,
        });
        let result = verify_entry(
            &tampered,
            &f.expected,
            f.valid_until_ledger - 1,
            &f.network_passphrase,
        );
        assert_eq!(result, Err(SorochargeError::UnexpectedInvocationShape));
    }

    mod delegated_threshold {
        use super::*;
        use crate::entry::{build_charge_entry_with_nonce, CredentialKind, UnsignedEntry};
        use crate::sign::sign_entry;
        use crate::{Ed25519Signer, Signer};

        fn delegate(seed: u8) -> ([u8; 32], Address) {
            let seed_bytes = [seed; 32];
            let address = Ed25519Signer::from_seed(seed_bytes).address();
            (seed_bytes, address)
        }

        fn charge_params(payer: Address, valid_until_ledger: u32) -> ChargeParams {
            ChargeParams {
                asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                    .parse()
                    .unwrap(),
                amount: 1_000,
                payer,
                recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                    .parse()
                    .unwrap(),
                valid_until_ledger,
            }
        }

        /// Builds a Delegated entry over `all_delegates`, signed by only the
        /// delegates at `signing_indices` — one `sign_entry` call per
        /// signer, each folding its signature onto the previous result, the
        /// same way a real multi-signer flow accumulates signatures.
        fn build_signed_delegated(
            all_delegates: &[([u8; 32], Address)],
            signing_indices: &[usize],
            entry_valid_until_ledger: u32,
            expected_valid_until_ledger: u32,
            network_passphrase: &str,
        ) -> (SignedEntry, ChargeParams) {
            let signers: Vec<Address> = all_delegates.iter().map(|(_, a)| a.clone()).collect();
            let payer: Address = "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap();
            let params = charge_params(payer, expected_valid_until_ledger);
            let mut entry_params = params.clone();
            entry_params.valid_until_ledger = entry_valid_until_ledger;

            let unsigned = build_charge_entry_with_nonce(
                &entry_params,
                CredentialKind::Delegated { signers },
                42,
            )
            .expect("build_charge_entry_with_nonce should succeed for Delegated credentials");

            let mut xdr_entry = unsigned.as_xdr().clone();
            for &i in signing_indices {
                let (seed, _address) = all_delegates[i].clone();
                let local_signer = Ed25519Signer::from_seed(seed);
                let signed =
                    sign_entry(UnsignedEntry(xdr_entry), &local_signer, network_passphrase)
                        .expect("sign_entry should succeed for a matching delegate address");
                xdr_entry = signed.as_xdr().clone();
            }
            (SignedEntry::from_xdr(xdr_entry), params)
        }

        const NETWORK: &str = "Test SDF Network ; September 2015";

        #[test]
        fn accepts_an_entry_meeting_the_threshold() {
            let delegates = [delegate(0x01), delegate(0x02), delegate(0x03)];
            let (signed, params) =
                build_signed_delegated(&delegates, &[0, 1], 1_000, 1_000, NETWORK);
            let weights: Vec<(Address, u32)> =
                delegates.iter().map(|(_, a)| (a.clone(), 1)).collect();

            let result = verify_delegated_threshold(&signed, &params, 500, NETWORK, &weights, 2);
            assert_eq!(result, Ok(()));
        }

        #[test]
        fn rejects_when_signed_weight_is_below_the_threshold() {
            let delegates = [delegate(0x01), delegate(0x02), delegate(0x03)];
            // Only one of three delegates signs; threshold needs two.
            let (signed, params) = build_signed_delegated(&delegates, &[0], 1_000, 1_000, NETWORK);
            let weights: Vec<(Address, u32)> =
                delegates.iter().map(|(_, a)| (a.clone(), 1)).collect();

            let result = verify_delegated_threshold(&signed, &params, 500, NETWORK, &weights, 2);
            assert_eq!(result, Err(SorochargeError::InvalidSignature));
        }

        /// Pins the documented fold-in on `InvalidSignature`: every attached
        /// signature here is genuine, but one signer is absent from the
        /// weight list, so the weight that counts falls short of the
        /// threshold — reported as `InvalidSignature`, not a distinct variant.
        #[test]
        fn rejects_genuine_signatures_whose_counted_weight_is_below_the_threshold() {
            let delegates = [delegate(0x01), delegate(0x02)];
            let (signed, params) =
                build_signed_delegated(&delegates, &[0, 1], 1_000, 1_000, NETWORK);
            assert_eq!(
                verify_entry(&signed, &params, 500, NETWORK)
                    .expect("both signatures are genuine on their own")
                    .payer,
                params.payer
            );
            let weights: Vec<(Address, u32)> = vec![(delegates[0].1.clone(), 1)];

            let result = verify_delegated_threshold(&signed, &params, 500, NETWORK, &weights, 2);
            assert_eq!(result, Err(SorochargeError::InvalidSignature));
        }

        #[test]
        fn rejects_an_expired_entry() {
            let delegates = [delegate(0x01), delegate(0x02)];
            let (signed, params) =
                build_signed_delegated(&delegates, &[0, 1], 1_000, 1_000, NETWORK);
            let weights: Vec<(Address, u32)> =
                delegates.iter().map(|(_, a)| (a.clone(), 1)).collect();

            // current_ledger == the entry's own expiration ledger: already expired.
            let result = verify_delegated_threshold(&signed, &params, 1_000, NETWORK, &weights, 2);
            assert_eq!(
                result,
                Err(SorochargeError::ExpiredEntry {
                    valid_until_ledger: 1_000,
                    current_ledger: 1_000,
                })
            );
        }

        #[test]
        fn rejects_an_entry_valid_longer_than_the_caller_allows() {
            let delegates = [delegate(0x01), delegate(0x02)];
            // The entry itself is valid until 1_000, but the caller only
            // allows up to 900.
            let (signed, params) = build_signed_delegated(&delegates, &[0, 1], 1_000, 900, NETWORK);
            let weights: Vec<(Address, u32)> =
                delegates.iter().map(|(_, a)| (a.clone(), 1)).collect();

            let result = verify_delegated_threshold(&signed, &params, 500, NETWORK, &weights, 2);
            assert_eq!(
                result,
                Err(SorochargeError::ExpirationExceedsAllowance {
                    signature_expiration_ledger: 1_000,
                    allowed_until_ledger: 900,
                })
            );
        }

        /// A node whose signature bytes fail Ed25519 verification is silently
        /// skipped — its weight is not added — rather than causing the
        /// function to return [`SorochargeError::InvalidSignature`]
        /// immediately. This pins the "skip invalid, aggregate remaining"
        /// semantics so a future refactor that changes `continue` to an
        /// early return would be caught here.
        #[test]
        fn node_with_invalid_signature_bytes_is_silently_skipped() {
            let delegates = [delegate(0x01), delegate(0x02)];
            // Only delegate(0x01) signs; delegate(0x02)'s node stays void.
            let (signed, params) = build_signed_delegated(&delegates, &[0], 1_000, 1_000, NETWORK);

            // Replace delegate(0x02)'s void signature with a structurally-
            // valid scval whose 64-byte signature field is garbage — the
            // public key is a valid curve point (from the already-signed
            // node) so VerifyingKey::from_bytes succeeds, but verify() will
            // reject the random signature bytes.
            let SorobanCredentials::AddressWithDelegates(mut creds) =
                signed.as_xdr().credentials.clone()
            else {
                panic!("expected AddressWithDelegates credentials");
            };

            let signed_node_scval = creds
                .delegates
                .iter()
                .find(|d| d.signature != ScVal::Void)
                .map(|d| d.signature.clone())
                .expect("one node should have been signed");
            let (good_public_key, _) = extract_account_signature(&signed_node_scval)
                .expect("signed node should carry an extractable key");

            let mut delegate_vec: Vec<_> = creds.delegates.iter().cloned().collect();
            for node in &mut delegate_vec {
                if node.signature == ScVal::Void {
                    // Valid key so from_bytes succeeds, but [0xAA; 64] is not
                    // a valid ed25519 signature over any payload.
                    node.signature =
                        build_account_signature_scval(good_public_key, [0xAAu8; 64]).unwrap();
                    break;
                }
            }
            creds.delegates = delegate_vec.try_into().unwrap();
            let tampered = SignedEntry::from_xdr(SorobanAuthorizationEntry {
                credentials: SorobanCredentials::AddressWithDelegates(creds),
                root_invocation: signed.as_xdr().root_invocation.clone(),
            });

            let weights: Vec<(Address, u32)> =
                delegates.iter().map(|(_, a)| (a.clone(), 1)).collect();

            // threshold=1; delegate(0x01) signed correctly so total weight = 1 ≥ threshold.
            // The tampered node must be silently skipped, not cause an error.
            let result = verify_delegated_threshold(&tampered, &params, 500, NETWORK, &weights, 1);
            assert_eq!(
                result,
                Ok(()),
                "a node with an invalid ed25519 signature must be silently skipped, \
                 not cause an immediate InvalidSignature return"
            );
        }

        #[test]
        fn does_not_double_count_a_duplicated_delegate_node() {
            // Two delegates, weight 1 each, threshold 2 — a single signer's
            // weight must never be enough on its own.
            let delegates = [delegate(0x01), delegate(0x02)];
            let (signed, params) = build_signed_delegated(&delegates, &[0], 1_000, 1_000, NETWORK);
            let weights: Vec<(Address, u32)> =
                delegates.iter().map(|(_, a)| (a.clone(), 1)).collect();

            // Simulate a malformed/malicious entry — `SignedEntry::from_xdr`
            // performs no validation — where the single signing delegate's
            // node is listed twice in `delegates`, the way
            // `build_delegated_credentials`'s own duplicate check would
            // reject if this library had built the entry itself.
            let SorobanCredentials::AddressWithDelegates(mut creds) =
                signed.as_xdr().credentials.clone()
            else {
                panic!("expected AddressWithDelegates credentials");
            };
            let duplicate = creds.delegates.first().unwrap().clone();
            let mut delegate_vec: Vec<_> = creds.delegates.iter().cloned().collect();
            delegate_vec.push(duplicate);
            creds.delegates = delegate_vec.try_into().unwrap();
            let tampered = SignedEntry::from_xdr(SorobanAuthorizationEntry {
                credentials: SorobanCredentials::AddressWithDelegates(creds),
                root_invocation: signed.as_xdr().root_invocation.clone(),
            });

            let result = verify_delegated_threshold(&tampered, &params, 500, NETWORK, &weights, 2);
            assert_eq!(
                result,
                Err(SorochargeError::InvalidSignature),
                "one real signature listed twice must not be counted as two signers' worth of weight"
            );
        }

        #[test]
        fn weight_sum_overflow_saturates_without_panic() {
            let delegates = [delegate(0x01)];
            let (signed, params) = build_signed_delegated(&delegates, &[0], 1_000, 1_000, NETWORK);
            let weights: Vec<(Address, u32)> = vec![(delegates[0].1.clone(), u32::MAX)];

            let result =
                verify_delegated_threshold(&signed, &params, 500, NETWORK, &weights, u32::MAX);
            assert_eq!(result, Ok(()));
        }
    }
}

/// Property tests for the build → sign → verify round trip across every
/// credential kind. Each generated case is signed with a real key and then
/// checked twice: unmodified, it must verify; with a single expected field
/// mutated (asset, amount, recipient, or expiry), it must fail with that
/// field's own error variant. This catches one of the three credential-kind
/// matches drifting from the other two.
#[cfg(test)]
mod property_tests {
    use super::*;
    use crate::entry::{build_charge_entry_with_nonce, CredentialKind};
    use crate::sign::sign_entry;
    use crate::{Ed25519Signer, Signer};
    use proptest::prelude::*;
    use stellar_xdr::{ContractId, Hash};

    const NETWORK: &str = "Test SDF Network ; September 2015";

    #[derive(Debug, Clone)]
    struct Case {
        params: ChargeParams,
        credential: CredentialKind,
        nonce: i64,
        signer_seed: [u8; 32],
    }

    fn any_seed() -> impl Strategy<Value = [u8; 32]> {
        proptest::array::uniform32(any::<u8>())
    }

    fn account_address(seed: [u8; 32]) -> Address {
        Ed25519Signer::from_seed(seed).address()
    }

    fn contract_address(seed: [u8; 32]) -> Address {
        ScAddress::Contract(ContractId(Hash(seed)))
    }

    fn any_nonce() -> impl Strategy<Value = i64> {
        prop_oneof![
            Just(i64::MIN),
            Just(-1),
            Just(0),
            Just(1),
            Just(i64::MAX),
            any::<i64>(),
        ]
    }

    fn any_ledger() -> impl Strategy<Value = u32> {
        prop_oneof![Just(1u32), Just(u32::MAX), 1u32..=u32::MAX]
    }

    fn any_positive_amount() -> impl Strategy<Value = i128> {
        prop_oneof![
            Just(1i128),
            Just(i128::MAX),
            Just(i128::from(u64::MAX)),
            any::<u128>().prop_map(|raw| {
                let value = (raw % (i128::MAX as u128)) as i128;
                if value == 0 {
                    1
                } else {
                    value
                }
            }),
        ]
    }

    fn any_case() -> impl Strategy<Value = Case> {
        (
            any_seed(),
            any_seed(),
            any_seed(),
            any_seed(),
            any_nonce(),
            any_ledger(),
            any_positive_amount(),
            0u8..3u8,
        )
            .prop_map(
                |(
                    payer_seed,
                    asset_seed,
                    recipient_seed,
                    delegate_seed,
                    nonce,
                    valid_until_ledger,
                    amount,
                    kind,
                )| {
                    let payer = account_address(payer_seed);
                    let delegate = account_address(delegate_seed);
                    let (credential, signer_seed) = match kind {
                        0 => (CredentialKind::Legacy, payer_seed),
                        1 => (CredentialKind::AddressV2, payer_seed),
                        _ => (
                            CredentialKind::Delegated {
                                signers: vec![delegate],
                            },
                            delegate_seed,
                        ),
                    };
                    Case {
                        params: ChargeParams {
                            asset_contract: contract_address(asset_seed),
                            amount,
                            payer,
                            recipient: account_address(recipient_seed),
                            valid_until_ledger,
                        },
                        credential,
                        nonce,
                        signer_seed,
                    }
                },
            )
    }

    fn build_and_sign(case: &Case) -> SignedEntry {
        let unsigned =
            build_charge_entry_with_nonce(&case.params, case.credential.clone(), case.nonce)
                .expect("generated parameters should build an entry");
        let signer = Ed25519Signer::from_seed(case.signer_seed);
        sign_entry(unsigned, &signer, NETWORK).expect("generated signer should match a node")
    }

    fn flip_contract(address: &Address) -> Address {
        let ScAddress::Contract(ContractId(Hash(mut bytes))) = address.clone() else {
            panic!("asset contract should be a contract address");
        };
        bytes[0] ^= 0xff;
        ScAddress::Contract(ContractId(Hash(bytes)))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn built_and_signed_entries_verify_for_every_credential_kind(case in any_case()) {
            let signed = build_and_sign(&case);
            let current_ledger = case.params.valid_until_ledger - 1;
            prop_assert!(verify_entry(&signed, &case.params, current_ledger, NETWORK).is_ok());
        }

        #[test]
        fn single_field_mutations_fail_with_matching_error(case in any_case()) {
            let signed = build_and_sign(&case);
            let current_ledger = case.params.valid_until_ledger - 1;

            let mut wrong_asset = case.params.clone();
            wrong_asset.asset_contract = flip_contract(&wrong_asset.asset_contract);
            prop_assert_eq!(
                verify_entry(&signed, &wrong_asset, current_ledger, NETWORK),
                Err(SorochargeError::AssetMismatch)
            );

            let mut wrong_amount = case.params.clone();
            wrong_amount.amount = if wrong_amount.amount == i128::MAX {
                wrong_amount.amount - 1
            } else {
                wrong_amount.amount + 1
            };
            prop_assert_eq!(
                verify_entry(&signed, &wrong_amount, current_ledger, NETWORK),
                Err(SorochargeError::AmountMismatch)
            );

            let mut wrong_recipient = case.params.clone();
            wrong_recipient.recipient = contract_address([0x5Au8; 32]);
            prop_assert_eq!(
                verify_entry(&signed, &wrong_recipient, current_ledger, NETWORK),
                Err(SorochargeError::RecipientMismatch)
            );

            let mut tighter_expiry = case.params.clone();
            tighter_expiry.valid_until_ledger = case.params.valid_until_ledger - 1;
            prop_assert_eq!(
                verify_entry(&signed, &tighter_expiry, current_ledger, NETWORK),
                Err(SorochargeError::ExpirationExceedsAllowance {
                    signature_expiration_ledger: case.params.valid_until_ledger,
                    allowed_until_ledger: case.params.valid_until_ledger - 1,
                })
            );

            prop_assert_eq!(
                verify_entry(
                    &signed,
                    &case.params,
                    case.params.valid_until_ledger,
                    NETWORK,
                ),
                Err(SorochargeError::ExpiredEntry {
                    valid_until_ledger: case.params.valid_until_ledger,
                    current_ledger: case.params.valid_until_ledger,
                })
            );
        }
    }
}
