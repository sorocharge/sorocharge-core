use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use sha2::{Digest, Sha256};
use stellar_xdr::{
    AccountId, Hash, Limits, PublicKey, ScAddress, ScBytes, ScMap, ScMapEntry, ScSymbol, ScVal,
    ScVec, SorobanAddressCredentialsWithDelegates, SorobanAuthorizationEntry, SorobanCredentials,
    SorobanDelegateSignature, Uint256, VecM, WriteXdr,
};

use stellar_xdr::SorobanAuthorizedInvocation;

use crate::entry::{Address, UnsignedEntry};
use crate::error::SorochargeError;

/// A source of ed25519 signatures, plus the address it signs for.
///
/// Implementations wrap a signing key already in memory (or a remote
/// signing callback); this library does not manage keys.
///
/// # Timing side-channels
///
/// Implementations **must** compute the signature in constant time with
/// respect to the secret key: no secret-dependent branches, table lookups,
/// or variable-latency scalar multiplication. `preimage` itself is public —
/// it is a hash of the authorization entry, which the payer and payee both
/// see — but the ed25519 scalar multiplication inside the signer is not,
/// and a key-dependent timing signal there can leak the key across many
/// signatures. This is the same requirement `ed25519-dalek`'s own
/// `SigningKey::sign` is written to satisfy, so a signer that simply
/// delegates to it inherits the guarantee. This library cannot enforce the
/// property for a custom `Signer` — an HSM-backed or remotely-hosted
/// signer is only as constant-time as the implementation behind it — and
/// deliberately does not try to paper over that with artificial delays.
/// Constant-time behaviour is the implementing application's
/// responsibility, and should be documented (or verified) for any signer
/// that does not delegate to a vetted constant-time Ed25519
/// implementation.
///
/// # Examples
///
/// [`Ed25519Signer`] is this crate's in-memory implementation. This
/// deterministic key is for the example only; applications should supply
/// their own key source.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sorocharge_signer::{Ed25519Signer, Signer};
///
/// let signer = Ed25519Signer::from_seed([0x11; 32]);
/// let signature = signer.sign_preimage(&[0x42; 32])?;
/// assert_eq!(signature.len(), 64);
/// # Ok(())
/// # }
/// ```
pub trait Signer: Send + Sync {
    /// Signs `preimage` — the 32-byte sha256 digest of the entry's
    /// `HashIdPreimage` — and returns the raw 64-byte ed25519 signature.
    fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError>;
    /// The Ed25519 account address (`G...`) this signer signs for. Used to
    /// build the standard `{public_key, signature}` credential signature
    /// and to find which credential node (top-level address, or a
    /// delegate) this signature belongs to.
    fn address(&self) -> Address;
}

/// An in-memory ed25519 [`Signer`] backed by an `ed25519-dalek` key.
///
/// This is the convenience implementation for callers that already hold a
/// Stellar key in memory — a `SigningKey` or an `S...` secret seed. It derives
/// the matching `G...` account address once at construction and signs
/// through `ed25519-dalek`'s constant-time implementation, so callers do not
/// each have to hand-roll the same key-to-address derivation.
///
/// This crate still does not manage or store keys: the key stays in memory in
/// the caller's process for as long as the `Ed25519Signer` lives.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sorocharge_signer::{Ed25519Signer, Signer};
///
/// // From a raw 32-byte ed25519 seed.
/// let signer = Ed25519Signer::from_seed([0x11; 32]);
/// assert!(signer.address().to_string().starts_with('G'));
///
/// // Or from a Stellar `S...` secret seed. This one is the seed above.
/// let from_seed = Ed25519Signer::from_secret_seed(
///     "SAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDBNT",
/// )?;
/// assert_eq!(from_seed.address(), signer.address());
/// # Ok(())
/// # }
/// ```
pub struct Ed25519Signer {
    signing_key: SigningKey,
    address: Address,
}

impl Ed25519Signer {
    /// Wraps an already-constructed `SigningKey`, deriving its `G...`
    /// account address.
    #[must_use]
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let public_key = signing_key.verifying_key().to_bytes();
        let address = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            public_key,
        ))));
        Self {
            signing_key,
            address,
        }
    }

    /// Builds a signer from a raw 32-byte ed25519 seed.
    ///
    /// Deterministic, so tests and golden-vector checks can pin a key
    /// without storing a secret: the seed *is* the secret.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_signing_key(SigningKey::from_bytes(&seed))
    }

    /// Builds a signer from a Stellar `S...` secret seed.
    ///
    /// # Errors
    ///
    /// Returns [`SorochargeError::InvalidSecretSeed`] if `secret_seed` is not
    /// a decodable `S...` seed. The error carries no key material.
    pub fn from_secret_seed(secret_seed: &str) -> Result<Self, SorochargeError> {
        let stellar_strkey::ed25519::PrivateKey(raw_seed) =
            stellar_strkey::ed25519::PrivateKey::from_string(secret_seed)
                .map_err(|_| SorochargeError::InvalidSecretSeed)?;
        Ok(Self::from_seed(raw_seed))
    }
}

/// Prints only the public address, never the secret key. A derived `Debug`
/// would print the raw signing key bytes.
impl core::fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("address", &self.address.to_string())
            .finish_non_exhaustive()
    }
}

impl Signer for Ed25519Signer {
    fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
        Ok(self.signing_key.sign(preimage).to_bytes())
    }

    fn address(&self) -> Address {
        self.address.clone()
    }
}

/// A `SorobanAuthorizationEntry` that carries a valid signature on the node
/// matching its signer's address, ready to serialize to XDR and submit.
///
/// # Examples
///
/// Build and sign a transfer authorization, then inspect its XDR entry:
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sorocharge_signer::{
///     build_charge_entry, parse_address, sign_entry, ChargeParams, CredentialKind, Ed25519Signer,
///     Signer,
/// };
///
/// let signer = Ed25519Signer::from_seed([0x11; 32]);
/// let params = ChargeParams {
///     asset_contract: parse_address("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")?,
///     amount: 1_500,
///     payer: signer.address(),
///     recipient: parse_address("GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N")?,
///     valid_until_ledger: 1_000,
/// };
/// let unsigned = build_charge_entry(&params, CredentialKind::AddressV2)?;
/// let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015")?;
/// let xdr_entry = signed.as_xdr();
/// assert!(matches!(
///     &xdr_entry.credentials,
///     stellar_xdr::SorobanCredentials::AddressV2(_)
/// ));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntry(pub(crate) SorobanAuthorizationEntry);

impl serde::Serialize for SignedEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use stellar_xdr::WriteXdr as _;
        let b64 = self
            .0
            .to_xdr_base64(Limits::none())
            .map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&b64)
    }
}

impl<'de> serde::Deserialize<'de> for SignedEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use stellar_xdr::ReadXdr as _;
        let b64 = String::deserialize(deserializer)?;
        let entry = SorobanAuthorizationEntry::from_xdr_base64(&b64, Limits::none())
            .map_err(serde::de::Error::custom)?;
        Ok(Self(entry))
    }
}

impl SignedEntry {
    /// The wrapped `SorobanAuthorizationEntry`, ready to attach to an
    /// `InvokeHostFunction` operation.
    #[must_use]
    pub fn as_xdr(&self) -> &SorobanAuthorizationEntry {
        &self.0
    }

    /// Wraps an entry that already carries a signature without validating
    /// its structure.
    ///
    /// This performs no validation: it does not reject `SourceAccount`
    /// credentials, out-of-order or duplicate delegates, or an entry with no
    /// signature on any node, let alone check that a signature is valid.
    /// **Prefer [`SignedEntry::try_from_xdr`] for any entry decoded from the
    /// wire** — especially a client-supplied one — because that constructor
    /// rejects structurally impossible entries with a specific error. Keep
    /// this unchecked form only where the structural invariants are already
    /// known or are deliberately the thing under test: an entry built or
    /// signed in this process, or a test constructing a malformed entry to
    /// prove a downstream check rejects it.
    #[must_use]
    pub fn from_xdr(entry: SorobanAuthorizationEntry) -> Self {
        Self(entry)
    }

    /// Wraps an entry decoded from the wire, rejecting structurally
    /// impossible entries before `verify_entry` ever sees them.
    ///
    /// An entry claiming to be signed must be able to be so: this constructor
    /// checks all of the following structural invariants and fails with a
    /// distinct error for each.
    ///
    /// - Nested CAP-71 delegates are rejected with
    ///   [`SorochargeError::NestedDelegatesUnsupported`]: this library does not
    ///   interpret them.
    /// - `SourceAccount` credentials are rejected with
    ///   [`SorochargeError::UnsupportedCredentialType`]: this library never
    ///   signs or verifies them.
    /// - The same delegate address listed more than once (at the top level or
    ///   in a nested list) is rejected with
    ///   [`SorochargeError::DuplicateDelegateSigner`].
    /// - Delegate signers out of ascending XDR-encoded address order are
    ///   rejected with [`SorochargeError::UnsortedDelegateSigners`], matching
    ///   CAP-71-01's ordering rule.
    /// - An entry where no signable node carries a signature is rejected with
    ///   [`SorochargeError::UnsignedEntry`]. A placeholder (`ScVal::Void`, an
    ///   empty `ScVal::Vec`, or `ScVal::Vec(None)`) does not count as a
    ///   signature; `verify_entry` still decides whether any attached
    ///   signature is cryptographically valid.
    ///
    /// # Errors
    ///
    /// Returns one of the five variants above for the corresponding
    /// structural problem, or [`SorochargeError::XdrEncodingFailed`] if a
    /// delegate address cannot be encoded for the ordering check.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sorocharge_signer::{
    ///     build_charge_entry, parse_address, sign_entry, ChargeParams, CredentialKind,
    ///     Ed25519Signer, SignedEntry, SorochargeError, Signer,
    /// };
    ///
    /// let signer = Ed25519Signer::from_seed([0x11; 32]);
    /// let params = ChargeParams {
    ///     asset_contract: parse_address("CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH")?,
    ///     amount: 1_500,
    ///     payer: signer.address(),
    ///     recipient: parse_address("GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N")?,
    ///     valid_until_ledger: 1_000,
    /// };
    ///
    /// // An unsigned entry is structurally impossible as a `SignedEntry`.
    /// let unsigned = build_charge_entry(&params, CredentialKind::Legacy)?;
    /// let err = SignedEntry::try_from_xdr(unsigned.as_xdr().clone()).unwrap_err();
    /// assert_eq!(err, SorochargeError::UnsignedEntry);
    ///
    /// // After signing, the same check succeeds.
    /// let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015")?;
    /// let wrapped = SignedEntry::try_from_xdr(signed.as_xdr().clone())?;
    /// assert_eq!(wrapped, signed);
    /// # Ok(())
    /// # }
    /// ```
    pub fn try_from_xdr(entry: SorobanAuthorizationEntry) -> Result<Self, SorochargeError> {
        // This crate does not interpret nested CAP-71 delegates, so an entry
        // using them is refused outright rather than read as a flat list.
        reject_nested_delegates(&entry.credentials)?;
        match &entry.credentials {
            SorobanCredentials::SourceAccount => {
                return Err(SorochargeError::UnsupportedCredentialType)
            }
            SorobanCredentials::Address(credentials) => {
                if !Self::node_carries_signature(&credentials.signature) {
                    return Err(SorochargeError::UnsignedEntry);
                }
            }
            SorobanCredentials::AddressV2(credentials) => {
                if !Self::node_carries_signature(&credentials.signature) {
                    return Err(SorochargeError::UnsignedEntry);
                }
            }
            SorobanCredentials::AddressWithDelegates(credentials) => {
                let mut any_signature =
                    Self::node_carries_signature(&credentials.address_credentials.signature);
                if Self::delegates_carry_signature(credentials.delegates.as_slice())? {
                    any_signature = true;
                }
                if !any_signature {
                    return Err(SorochargeError::UnsignedEntry);
                }
            }
        }
        Ok(Self(entry))
    }

    /// Whether `signature` is anything other than the unsigned placeholder this
    /// library's builders leave behind (`ScVal::Void` for delegates, an empty
    /// `ScVal::Vec` for the top-level address node).
    fn node_carries_signature(signature: &ScVal) -> bool {
        match signature {
            ScVal::Void => false,
            ScVal::Vec(None) => false,
            ScVal::Vec(Some(vec)) => !vec.0.is_empty(),
            _ => true,
        }
    }

    /// Validates a delegate list's ordering and uniqueness (recursing into nested
    /// delegate lists), and reports whether any node in it carries a signature.
    fn delegates_carry_signature(
        delegates: &[SorobanDelegateSignature],
    ) -> Result<bool, SorochargeError> {
        let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(delegates.len());
        for delegate in delegates {
            let bytes = delegate.address.to_xdr(Limits::none()).map_err(|e| {
                SorochargeError::XdrEncodingFailed {
                    reason: format!("failed to encode delegate address: {e}"),
                }
            })?;
            encoded.push(bytes);
        }

        let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
        for bytes in &encoded {
            if !seen.insert(bytes.as_slice()) {
                return Err(SorochargeError::DuplicateDelegateSigner);
            }
        }
        if encoded
            .windows(2)
            .any(|pair| matches!(pair, [first, second] if first >= second))
        {
            return Err(SorochargeError::UnsortedDelegateSigners);
        }

        let mut any_signature = false;
        for delegate in delegates {
            if Self::node_carries_signature(&delegate.signature) {
                any_signature = true;
            }
            if Self::delegates_carry_signature(delegate.nested_delegates.as_slice())? {
                any_signature = true;
            }
        }
        Ok(any_signature)
    }

    /// The ledger number this entry's signature expires at, read back off the
    /// entry itself.
    ///
    /// The expiry is what the network checks when it consumes the entry, so a
    /// payer-side caller — showing "this authorization expires around ledger
    /// N", or deciding whether an entry is still worth sending — needs to read
    /// it from the signed entry rather than remember the parameters it was
    /// built from. Same value as [`crate::UnsignedEntry::signature_expiration_ledger`]
    /// on the entry that was signed.
    ///
    /// # Errors
    ///
    /// [`SorochargeError::UnsupportedCredentialType`] if the entry carries
    /// `SourceAccount` credentials, which authenticate by transaction signature
    /// and so have no expiration ledger to report. Entries built and signed by
    /// this crate never do.
    pub fn signature_expiration_ledger(&self) -> Result<u32, SorochargeError> {
        entry_expiration_ledger(&self.0)
    }
}

/// The expiry ledger of whichever credential variant `entry` carries — one
/// implementation shared by [`UnsignedEntry`](crate::UnsignedEntry) and
/// [`SignedEntry`], so the two can never disagree about what an entry's expiry
/// is.
pub(crate) fn entry_expiration_ledger(
    entry: &SorobanAuthorizationEntry,
) -> Result<u32, SorochargeError> {
    credential_preimage_fields(&entry.credentials).map(|(_, ledger, _)| ledger)
}

/// The 32-byte SHA-256 of a network passphrase — Stellar's `network_id`,
/// the value binding every signed transaction and authorization entry to
/// exactly one network.
///
/// Exported so the protocol crates' settlement paths derive the same value
/// this crate bakes into each signing payload, rather than each carrying
/// its own copy of the identical five lines (a drift risk this project's
/// "one audited signing engine, not two" brief exists to prevent).
///
/// # Examples
///
/// ```
/// use sorocharge_signer::network_id_hash;
///
/// fn hex(bytes: &[u8]) -> String {
///     bytes.iter().map(|b| format!("{b:02x}")).collect()
/// }
///
/// // The well-known Stellar testnet and pubnet network IDs.
/// let testnet = network_id_hash("Test SDF Network ; September 2015");
/// assert_eq!(
///     hex(&testnet),
///     "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472",
/// );
/// let pubnet = network_id_hash("Public Global Stellar Network ; September 2015");
/// assert_eq!(
///     hex(&pubnet),
///     "7ac33997544e3175d266bd022439b22cdb16508c01163f26e5cb2a3e1045a979",
/// );
///
/// // The hash is over the exact passphrase bytes: any difference, even
/// // trailing whitespace, yields a different network.
/// assert_ne!(network_id_hash("Test SDF Network ; September 2015 "), testnet);
/// ```
#[must_use]
pub fn network_id_hash(network_passphrase: &str) -> [u8; 32] {
    Sha256::digest(network_passphrase.as_bytes()).into()
}

fn compute_network_id(network_passphrase: &str) -> Hash {
    Hash(network_id_hash(network_passphrase))
}

/// The `(nonce, signature_expiration_ledger, address-bound-to)` fields a
/// `HashIdPreimage` needs, read from whichever `SorobanCredentials` variant
/// `credentials` is. `address_bound_to` is `None` for `Legacy` (whose
/// preimage does not bind an address) and `Some` for `AddressV2` and
/// `AddressWithDelegates` (CAP-71's address-bound preimage).
pub(crate) fn credential_preimage_fields(
    credentials: &SorobanCredentials,
) -> Result<(i64, u32, Option<Address>), SorochargeError> {
    match credentials {
        SorobanCredentials::Address(c) => Ok((c.nonce, c.signature_expiration_ledger, None)),
        SorobanCredentials::AddressV2(c) => Ok((
            c.nonce,
            c.signature_expiration_ledger,
            Some(c.address.clone()),
        )),
        SorobanCredentials::AddressWithDelegates(c) => Ok((
            c.address_credentials.nonce,
            c.address_credentials.signature_expiration_ledger,
            Some(c.address_credentials.address.clone()),
        )),
        SorobanCredentials::SourceAccount => Err(SorochargeError::UnsupportedCredentialType),
    }
}

/// An `io::Write` adapter that feeds bytes into a `sha2::Sha256` hasher.
/// Used by [`signing_payload`] to XDR-encode the `HashIdPreimage` directly
/// into the hasher without allocating an intermediate `Vec<u8>`.
struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The sha256 digest of the entry's `HashIdPreimage` — the payload every
/// credential's signature (top-level or delegate) is computed over. Shared
/// by `sign_entry` (which signs it) and `verify_entry` (which checks
/// signatures against it), so the two can never reconstruct it differently.
///
/// The preimage fields are written directly into a `sha2::Sha256` hasher via
/// `WriteXdr` on a `Limited<Sha256Writer>`, field by field, so `root_invocation`
/// is never cloned. On a typical charge entry the invocation subtree is a single
/// node, but a deeply-nested tree would otherwise clone every node on each call.
pub(crate) fn signing_payload(
    credentials: &SorobanCredentials,
    root_invocation: &SorobanAuthorizedInvocation,
    network_passphrase: &str,
) -> Result<[u8; 32], SorochargeError> {
    use stellar_xdr::{EnvelopeType, Limited};

    let (nonce, signature_expiration_ledger, address_bound_to) =
        credential_preimage_fields(credentials)?;
    let network_id = compute_network_id(network_passphrase);

    let mut w = Limited::new(Sha256Writer(Sha256::new()), Limits::none());

    let xdr_err = |e| SorochargeError::XdrEncodingFailed {
        reason: format!("failed to encode HashIdPreimage: {e}"),
    };

    // Write each field of HashIdPreimage directly into the hasher, avoiding a
    // clone of root_invocation. The XDR format is: EnvelopeType discriminant
    // (u32) followed by the struct fields in declaration order.
    match address_bound_to {
        None => {
            EnvelopeType::SorobanAuthorization
                .write_xdr(&mut w)
                .map_err(xdr_err)?;
            network_id.write_xdr(&mut w).map_err(xdr_err)?;
            nonce.write_xdr(&mut w).map_err(xdr_err)?;
            signature_expiration_ledger
                .write_xdr(&mut w)
                .map_err(xdr_err)?;
            root_invocation.write_xdr(&mut w).map_err(xdr_err)?;
        }
        Some(address) => {
            EnvelopeType::SorobanAuthorizationWithAddress
                .write_xdr(&mut w)
                .map_err(xdr_err)?;
            network_id.write_xdr(&mut w).map_err(xdr_err)?;
            nonce.write_xdr(&mut w).map_err(xdr_err)?;
            signature_expiration_ledger
                .write_xdr(&mut w)
                .map_err(xdr_err)?;
            address.write_xdr(&mut w).map_err(xdr_err)?;
            root_invocation.write_xdr(&mut w).map_err(xdr_err)?;
        }
    }

    Ok(w.inner.0.finalize().into())
}

/// Builds the standard Stellar account signature: a one-element vector
/// holding a `{public_key, signature}` map, as `__check_auth` for a plain
/// `G...` account expects. `signer`'s address must be an `Ed25519` account,
/// not a contract — a contract address has no key to attach here.
pub(crate) fn build_account_signature_scval(
    public_key: [u8; 32],
    signature: [u8; 64],
) -> Result<ScVal, SorochargeError> {
    let xdr_encoding_failed = |reason: &str| SorochargeError::XdrEncodingFailed {
        reason: reason.to_string(),
    };

    let public_key_entry = ScMapEntry {
        key: ScVal::Symbol(ScSymbol(
            "public_key"
                .try_into()
                .map_err(|_| xdr_encoding_failed("\"public_key\" symbol"))?,
        )),
        val: ScVal::Bytes(ScBytes(
            public_key
                .to_vec()
                .try_into()
                .map_err(|_| xdr_encoding_failed("public key bytes"))?,
        )),
    };
    let signature_entry = ScMapEntry {
        key: ScVal::Symbol(ScSymbol(
            "signature"
                .try_into()
                .map_err(|_| xdr_encoding_failed("\"signature\" symbol"))?,
        )),
        val: ScVal::Bytes(ScBytes(
            signature
                .to_vec()
                .try_into()
                .map_err(|_| xdr_encoding_failed("signature bytes"))?,
        )),
    };

    // Canonical SCMap order: entries sorted by key, and "public_key" < "signature".
    let map: VecM<ScMapEntry> = vec![public_key_entry, signature_entry]
        .try_into()
        .map_err(|_| xdr_encoding_failed("signature map"))?;
    let vec: VecM<ScVal> = vec![ScVal::Map(Some(ScMap(map)))]
        .try_into()
        .map_err(|_| xdr_encoding_failed("signature vector"))?;
    Ok(ScVal::Vec(Some(ScVec(vec))))
}

/// Writes `signature_scval` onto whichever node of `credentials` (top-level
/// address, or one delegate) has address `target`, leaving every other node
/// untouched.
///
/// A `Delegated` entry with more than one required signer needs one
/// `sign_entry` call per signer; each call targets exactly the node whose
/// address matches that signer, mirroring the reference SDK's `forAddress`
/// targeting. Accumulating multiple delegates' signatures across separate
/// calls is not supported by this function alone (its input/output types
/// are both single-shot), and is intentionally left for a caller-level
/// merge step rather than guessed at here.
fn sign_matching_node(
    credentials: SorobanCredentials,
    target: &Address,
    signature_scval: ScVal,
) -> Result<SorobanCredentials, SorochargeError> {
    match credentials {
        SorobanCredentials::Address(mut c) if &c.address == target => {
            c.signature = signature_scval;
            Ok(SorobanCredentials::Address(c))
        }
        SorobanCredentials::AddressV2(mut c) if &c.address == target => {
            c.signature = signature_scval;
            Ok(SorobanCredentials::AddressV2(c))
        }
        SorobanCredentials::AddressWithDelegates(c) => {
            sign_with_delegates(c, target, signature_scval)
                .map(SorobanCredentials::AddressWithDelegates)
        }
        SorobanCredentials::Address(_) | SorobanCredentials::AddressV2(_) => {
            Err(SorochargeError::NoMatchingCredentialNode)
        }
        // A source-account credential has no address node to match, so this
        // is an unsupported shape, not a signer/node mismatch.
        SorobanCredentials::SourceAccount => Err(SorochargeError::UnsupportedCredentialType),
    }
}

pub(crate) fn reject_nested_delegates(
    credentials: &SorobanCredentials,
) -> Result<(), SorochargeError> {
    let has_nested_delegates = match credentials {
        SorobanCredentials::AddressWithDelegates(credentials) => credentials
            .delegates
            .iter()
            .any(|delegate| !delegate.nested_delegates.is_empty()),
        _ => false,
    };
    if has_nested_delegates {
        return Err(SorochargeError::NestedDelegatesUnsupported);
    }
    Ok(())
}

fn sign_with_delegates(
    mut credentials: SorobanAddressCredentialsWithDelegates,
    target: &Address,
    signature_scval: ScVal,
) -> Result<SorobanAddressCredentialsWithDelegates, SorochargeError> {
    if &credentials.address_credentials.address == target {
        credentials.address_credentials.signature = signature_scval;
        return Ok(credentials);
    }

    let mut matched = false;
    let signed_delegates: Vec<_> = credentials
        .delegates
        .into_iter()
        .map(|mut delegate| {
            if !matched && &delegate.address == target {
                delegate.signature = signature_scval.clone();
                matched = true;
            }
            delegate
        })
        .collect();

    if !matched {
        return Err(SorochargeError::NoMatchingCredentialNode);
    }

    credentials.delegates =
        signed_delegates
            .try_into()
            .map_err(|_| SorochargeError::XdrEncodingFailed {
                reason: "delegate list exceeds XDR limit".to_string(),
            })?;
    Ok(credentials)
}

/// Signs an unsigned charge entry, producing a [`SignedEntry`] ready to
/// submit.
///
/// The signature is written to whichever credential node — the top-level
/// address, or (for `Delegated`) one delegate — has an address matching
/// `signer.address()`. The signing payload is the sha256 of the entry's
/// `HashIdPreimage`, reconstructed for the entry's actual credential type:
/// the legacy, non-address-bound preimage for `Legacy`, and the CAP-71
/// address-bound preimage for `AddressV2` and `Delegated`.
///
/// `network_passphrase` is hashed into the preimage's `network_id`: the
/// signing payload is network-bound, so signing for the wrong network
/// produces a signature the intended network's host will reject (and,
/// worse, one that could be replayed if the wrong passphrase were reused
/// across networks) — this is why it is a required argument here rather
/// than assumed.
///
/// # Errors
///
/// Returns [`SorochargeError::UnsupportedSignerAddress`] if `signer`'s
/// address is not an Ed25519 account, [`SorochargeError::UnsupportedCredentialType`]
/// if `entry` carries `SourceAccount` credentials,
/// [`SorochargeError::NestedDelegatesUnsupported`] if a delegated credential
/// contains nested delegates,
/// [`SorochargeError::NoMatchingCredentialNode`] if `signer`'s address
/// matches no signable node in `entry`, and whatever error `signer` itself
/// returns from [`Signer::sign_preimage`] (conventionally
/// [`SorochargeError::SigningFailed`]), unchanged.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sorocharge_signer::{
///     build_charge_entry, parse_address, sign_entry, ChargeParams, CredentialKind, Ed25519Signer,
///     Signer,
/// };
/// use stellar_xdr::SorobanCredentials;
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
/// assert!(matches!(
///     &signed.as_xdr().credentials,
///     SorobanCredentials::AddressV2(_)
/// ));
/// # Ok(())
/// # }
/// ```
pub fn sign_entry(
    entry: UnsignedEntry,
    signer: &dyn Signer,
    network_passphrase: &str,
) -> Result<SignedEntry, SorochargeError> {
    reject_nested_delegates(&entry.0.credentials)?;
    let SorobanAuthorizationEntry {
        credentials,
        root_invocation,
    } = entry.0;

    let target = signer.address();
    let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(public_key)))) =
        target.clone()
    else {
        return Err(SorochargeError::UnsupportedSignerAddress {
            address: target.to_string(),
        });
    };

    let payload = signing_payload(&credentials, &root_invocation, network_passphrase)?;
    let raw_signature = signer.sign_preimage(&payload)?;
    let signature_scval = build_account_signature_scval(public_key, raw_signature)?;

    let signed_credentials = sign_matching_node(credentials, &target, signature_scval)?;

    Ok(SignedEntry(SorobanAuthorizationEntry {
        credentials: signed_credentials,
        root_invocation,
    }))
}

#[cfg(test)]
mod golden_vector_tests {
    use super::*;
    use crate::entry::{build_charge_entry_with_nonce, ChargeParams, CredentialKind};
    use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    use serde::Deserialize;
    use stellar_xdr::ReadXdr;

    /// Diffs `sign_entry`'s XDR output — including the signature it
    /// produces — against a fixture signed by the pinned
    /// `@stellar/stellar-sdk`'s own `authorizeEntry`.
    #[derive(Deserialize)]
    struct SignedFixture {
        asset_contract: String,
        payer: String,
        recipient: String,
        amount: String,
        valid_until_ledger: u32,
        nonce: String,
        network_passphrase: String,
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

    #[test]
    fn legacy_sign_entry_matches_reference_sdk_byte_for_byte() {
        let fixture = load_signed_fixture("legacy_transfer_signed");

        let params = ChargeParams {
            asset_contract: fixture.asset_contract.parse::<ScAddress>().unwrap(),
            amount: fixture.amount.parse().unwrap(),
            payer: fixture.payer.parse::<ScAddress>().unwrap(),
            recipient: fixture.recipient.parse::<ScAddress>().unwrap(),
            valid_until_ledger: fixture.valid_until_ledger,
        };
        let nonce: i64 = fixture.nonce.parse().unwrap();

        let unsigned = build_charge_entry_with_nonce(&params, CredentialKind::Legacy, nonce)
            .expect("build_charge_entry_with_nonce should succeed for legacy credentials");

        // The same 32-byte seed generate.mjs passes to Keypair.fromRawEd25519Seed
        // for the payer, so both sides sign with the identical key. Built
        // through the public `S...` secret-seed constructor, so this golden
        // vector also proves `Ed25519Signer`'s signature matches the SDK.
        let signer = Ed25519Signer::from_secret_seed(
            "SAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDBNT",
        )
        .expect("fixture payer secret seed should decode");
        assert_eq!(signer.address(), params.payer);

        let signed = sign_entry(unsigned, &signer, &fixture.network_passphrase)
            .expect("sign_entry should succeed against a matching signer address");

        let expected = SorobanAuthorizationEntry::from_xdr_base64(
            &fixture.signed_entry_xdr_base64,
            Limits::none(),
        )
        .expect("fixture XDR should decode");

        let actual_bytes = signed
            .as_xdr()
            .to_xdr(Limits::none())
            .expect("signed entry should encode to XDR");
        let expected_bytes = expected
            .to_xdr(Limits::none())
            .expect("decoded fixture should re-encode to XDR");

        assert_eq!(
            actual_bytes, expected_bytes,
            "sorocharge-signer's signed entry XDR (including the ed25519 signature) must be byte-identical to @stellar/stellar-sdk 17.2.0's authorizeEntry output"
        );
    }

    #[test]
    fn sign_entry_rejects_signer_for_a_different_address() {
        let params = ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1,
            payer: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 1,
        };
        let unsigned = build_charge_entry_with_nonce(&params, CredentialKind::Legacy, 1).unwrap();

        // A signer for an address other than the payer's.
        let signer = Ed25519Signer::from_seed([0x99u8; 32]);

        let result = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015");

        assert_eq!(
            result.unwrap_err(),
            SorochargeError::NoMatchingCredentialNode
        );
    }

    fn audit_params() -> ChargeParams {
        ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1,
            payer: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 1,
        }
    }

    /// A signer whose `address()` is a contract has no Ed25519 key to attach,
    /// which is a distinct failure from the `Signer` itself erroring — it must
    /// not be folded into `SigningFailed`.
    #[test]
    fn sign_entry_rejects_contract_signer_address_as_unsupported_signer_address() {
        let params = audit_params();
        let unsigned =
            build_charge_entry_with_nonce(&params, CredentialKind::AddressV2, 1).unwrap();
        let contract = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
        struct ContractAddressSigner(Address);
        impl Signer for ContractAddressSigner {
            fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
                Ok(SigningKey::from_bytes(&[0x11u8; 32])
                    .sign(preimage)
                    .to_bytes())
            }
            fn address(&self) -> Address {
                self.0.clone()
            }
        }
        let signer = ContractAddressSigner(contract.parse().unwrap());

        let result = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015");

        assert_eq!(
            result.unwrap_err(),
            SorochargeError::UnsupportedSignerAddress {
                address: contract.to_string(),
            }
        );
    }

    /// `SigningFailed` is the `Signer`'s own error; `sign_entry` must
    /// propagate it unchanged rather than rewrap or replace it.
    #[test]
    fn sign_entry_propagates_signer_failure_unchanged() {
        struct FailingSigner(Address);
        impl Signer for FailingSigner {
            fn sign_preimage(&self, _: &[u8]) -> Result<[u8; 64], SorochargeError> {
                Err(SorochargeError::SigningFailed {
                    reason: "hsm offline".to_string(),
                })
            }
            fn address(&self) -> Address {
                self.0.clone()
            }
        }

        let params = audit_params();
        let unsigned = build_charge_entry_with_nonce(&params, CredentialKind::Legacy, 1).unwrap();
        let result = sign_entry(
            unsigned,
            &FailingSigner(params.payer.clone()),
            "Test SDF Network ; September 2015",
        );

        assert_eq!(
            result.unwrap_err(),
            SorochargeError::SigningFailed {
                reason: "hsm offline".to_string(),
            }
        );
    }

    /// A delegated entry signed by an address that is neither the top-level
    /// address nor any delegate is a genuine node mismatch.
    #[test]
    fn sign_entry_rejects_non_delegate_signer_on_delegated_entry() {
        let params = audit_params();
        let delegate: Address = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
            .parse()
            .unwrap();
        let unsigned = build_charge_entry_with_nonce(
            &params,
            CredentialKind::Delegated {
                signers: vec![delegate],
            },
            1,
        )
        .unwrap();
        let signer = Ed25519Signer::from_seed([0x77u8; 32]);

        let result = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015");

        assert_eq!(
            result.unwrap_err(),
            SorochargeError::NoMatchingCredentialNode
        );
    }

    /// A contract (`C...`) payer under `AddressV2` has no Ed25519 key to
    /// attach, so `sign_entry` must report it as `UnsupportedSignerAddress`.
    #[test]
    fn sign_entry_rejects_contract_payer_as_unsupported_signer_address() {
        #[derive(Deserialize)]
        struct ContractPayerFixture {
            asset_contract: String,
            payer: String,
            recipient: String,
            amount: String,
            valid_until_ledger: u32,
        }
        let path = format!(
            "{}/../../tests/golden_vectors/fixtures/address_v2_contract_payer.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read fixture {path}: {e}"));
        let fixture: ContractPayerFixture = serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("failed to parse fixture {path}: {e}"));
        let params = ChargeParams {
            asset_contract: fixture.asset_contract.parse::<ScAddress>().unwrap(),
            amount: fixture.amount.parse().unwrap(),
            payer: fixture.payer.parse::<ScAddress>().unwrap(),
            recipient: fixture.recipient.parse::<ScAddress>().unwrap(),
            valid_until_ledger: fixture.valid_until_ledger,
        };
        assert!(matches!(params.payer, ScAddress::Contract(_)));
        let unsigned = build_charge_entry_with_nonce(&params, CredentialKind::AddressV2, 1)
            .expect("contract-payer entry should build");
        struct ContractPayerSigner {
            signing_key: SigningKey,
            address: Address,
        }

        impl Signer for ContractPayerSigner {
            fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
                Ok(self.signing_key.sign(preimage).to_bytes())
            }

            fn address(&self) -> Address {
                self.address.clone()
            }
        }

        let signer = ContractPayerSigner {
            signing_key: SigningKey::from_bytes(&[0x11u8; 32]),
            address: params.payer.clone(),
        };

        let result = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015");

        assert_eq!(
            result.unwrap_err(),
            SorochargeError::UnsupportedSignerAddress {
                address: fixture.payer,
            }
        );
    }

    /// `SourceAccount` credentials have no address node at all, so
    /// `sign_matching_node` must report them as an unsupported credential
    /// shape, not as `NoMatchingCredentialNode`.
    #[test]
    fn sign_matching_node_reports_source_account_as_unsupported_credential_type() {
        let target: Address = "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
            .parse()
            .unwrap();

        let result = sign_matching_node(SorobanCredentials::SourceAccount, &target, ScVal::Void);

        assert_eq!(
            result.unwrap_err(),
            SorochargeError::UnsupportedCredentialType
        );
    }
}

/// Regression tests for `SignedEntry::from_xdr`: the doc comment's claim
/// that the constructor performs no validation — specifically, that it does
/// not check whether the entry carries a non-placeholder signature.
///
/// Audit result (issue #219): **clean** — `from_xdr` is a bare `Self(entry)`
/// newtype wrap; the doc comment's "no validation" claim is accurate. These
/// tests exist so a future addition of validation cannot silently contradict
/// the documented contract.
#[cfg(test)]
mod from_xdr_audit_tests {
    use super::*;
    use crate::entry::{
        build_charge_entry, build_charge_entry_with_nonce, ChargeParams, CredentialKind,
        UnsignedEntry,
    };
    use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    use stellar_xdr::{AccountId, PublicKey, ScAddress, SorobanDelegateSignature, Uint256, VecM};

    struct LocalSigner(SigningKey);

    impl Signer for LocalSigner {
        fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
            Ok(self.0.sign(preimage).to_bytes())
        }

        fn address(&self) -> Address {
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                self.0.verifying_key().to_bytes(),
            ))))
        }
    }

    fn test_params() -> ChargeParams {
        ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1_000_000,
            payer: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 500,
        }
    }

    #[test]
    fn from_xdr_accepts_unsigned_placeholder_entry_without_validation() {
        // `build_charge_entry` produces an entry whose `signature` field is
        // the empty-vec placeholder; it carries no actual ed25519 bytes.
        // `from_xdr` must accept it without error — the doc comment says it
        // "performs no validation … let alone a valid one".
        let unsigned = build_charge_entry(&test_params(), CredentialKind::Legacy)
            .expect("build unsigned entry");
        let xdr = unsigned.as_xdr().clone();

        // This is the line under audit: if it panics or returns an error,
        // the doc comment's "no validation" claim would be false.
        let wrapped = SignedEntry::from_xdr(xdr);
        let _ = wrapped.as_xdr();
    }

    #[test]
    fn from_xdr_round_trips_the_entry_bytes() {
        // `from_xdr` must preserve the entry exactly — no mutation on wrap.
        let unsigned = build_charge_entry(&test_params(), CredentialKind::AddressV2)
            .expect("build unsigned entry");
        let original = unsigned.as_xdr().clone();
        let original_bytes = original
            .to_xdr(stellar_xdr::Limits::none())
            .expect("encode original");

        let wrapped = SignedEntry::from_xdr(original);
        let round_trip_bytes = wrapped
            .as_xdr()
            .to_xdr(stellar_xdr::Limits::none())
            .expect("encode wrapped");

        assert_eq!(
            original_bytes, round_trip_bytes,
            "from_xdr must not mutate the entry"
        );
    }

    #[test]
    fn nested_delegates_are_rejected_by_all_signer_entry_points() {
        let signer = LocalSigner(SigningKey::from_bytes(&[0x44; 32]));
        let params = ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1_000,
            payer: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7"
                .parse()
                .unwrap(),
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 500,
        };
        let unsigned = build_charge_entry_with_nonce(
            &params,
            CredentialKind::Delegated {
                signers: vec![signer.address()],
            },
            42,
        )
        .expect("delegated entry should build");
        let signed = sign_entry(unsigned, &signer, "Test SDF Network ; September 2015")
            .expect("flat delegated entry should sign");
        let mut xdr_entry = signed.as_xdr().clone();
        let stellar_xdr::SorobanCredentials::AddressWithDelegates(mut credentials) =
            xdr_entry.credentials
        else {
            panic!("expected delegated credentials");
        };
        let mut delegates: Vec<_> = credentials.delegates.iter().cloned().collect();
        let delegate = delegates.first_mut().expect("one delegate was built");
        delegate.nested_delegates = vec![SorobanDelegateSignature {
            address: signer.address(),
            signature: ScVal::Void,
            nested_delegates: VecM::default(),
        }]
        .try_into()
        .expect("one nested delegate fits in XDR");
        credentials.delegates = delegates
            .try_into()
            .expect("the existing delegate list fits in XDR");
        xdr_entry.credentials = stellar_xdr::SorobanCredentials::AddressWithDelegates(credentials);

        assert!(matches!(
            SignedEntry::try_from_xdr(xdr_entry.clone()),
            Err(SorochargeError::NestedDelegatesUnsupported)
        ));
        assert_eq!(
            sign_entry(
                UnsignedEntry(xdr_entry.clone()),
                &signer,
                "Test SDF Network ; September 2015"
            ),
            Err(SorochargeError::NestedDelegatesUnsupported)
        );

        let unvalidated = SignedEntry::from_xdr(xdr_entry);
        assert!(matches!(
            crate::verify_entry(
                &unvalidated,
                &params,
                10,
                "Test SDF Network ; September 2015"
            ),
            Err(SorochargeError::NestedDelegatesUnsupported)
        ));
        assert!(matches!(
            crate::verify_delegated_threshold(
                &unvalidated,
                &params,
                10,
                "Test SDF Network ; September 2015",
                &[(signer.address(), 1)],
                1
            ),
            Err(SorochargeError::NestedDelegatesUnsupported)
        ));
    }
}

#[cfg(test)]
mod try_from_xdr_tests {
    use super::*;
    use crate::entry::{build_charge_entry_with_nonce, ChargeParams, CredentialKind};

    const NETWORK: &str = "Test SDF Network ; September 2015";

    fn params(payer: Address) -> ChargeParams {
        ChargeParams {
            asset_contract: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
                .parse()
                .unwrap(),
            amount: 1_000_000,
            payer,
            recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
                .parse()
                .unwrap(),
            valid_until_ledger: 500,
        }
    }

    fn signed_with(signer: &Ed25519Signer, kind: CredentialKind) -> SorobanAuthorizationEntry {
        let params = params(signer.address());
        let unsigned = build_charge_entry_with_nonce(&params, kind, 7).unwrap();
        sign_entry(unsigned, signer, NETWORK)
            .expect("sign_entry should succeed")
            .as_xdr()
            .clone()
    }

    /// Builds a signed delegated entry whose top-level address is a separate
    /// payer and whose delegate nodes are `delegates`, signed by `signer`
    /// (which must be one of them).
    fn delegated_signed(
        delegates: &[Ed25519Signer],
        signer: &Ed25519Signer,
    ) -> SorobanAuthorizationEntry {
        // Not 0x22: that key is the recipient in params(), and a payer that
        // is also the recipient is refused (issue #466).
        let payer = Ed25519Signer::from_seed([0x55u8; 32]).address();
        let signers = delegates
            .iter()
            .map(|delegate| delegate.address())
            .collect();
        let unsigned =
            build_charge_entry_with_nonce(&params(payer), CredentialKind::Delegated { signers }, 7)
                .unwrap();
        sign_entry(unsigned, signer, NETWORK)
            .expect("sign_entry should succeed for a delegate")
            .as_xdr()
            .clone()
    }

    #[test]
    fn accepts_valid_signed_entries_for_every_credential_kind() {
        let payer = Ed25519Signer::from_seed([0x11u8; 32]);
        assert!(SignedEntry::try_from_xdr(signed_with(&payer, CredentialKind::Legacy)).is_ok());
        assert!(SignedEntry::try_from_xdr(signed_with(&payer, CredentialKind::AddressV2)).is_ok());

        let delegate = Ed25519Signer::from_seed([0x33u8; 32]);
        let delegated = delegated_signed(std::slice::from_ref(&delegate), &delegate);
        assert!(SignedEntry::try_from_xdr(delegated).is_ok());
    }

    #[test]
    fn rejects_source_account_credentials() {
        let payer = Ed25519Signer::from_seed([0x11u8; 32]);
        let mut entry = signed_with(&payer, CredentialKind::Legacy);
        entry.credentials = SorobanCredentials::SourceAccount;

        assert_eq!(
            SignedEntry::try_from_xdr(entry).unwrap_err(),
            SorochargeError::UnsupportedCredentialType
        );
    }

    #[test]
    fn rejects_unsigned_legacy_and_address_v2_entries() {
        let payer = Ed25519Signer::from_seed([0x11u8; 32]);
        for kind in [CredentialKind::Legacy, CredentialKind::AddressV2] {
            let unsigned = build_charge_entry_with_nonce(&params(payer.address()), kind, 7)
                .expect("build unsigned entry");
            assert_eq!(
                SignedEntry::try_from_xdr(unsigned.as_xdr().clone()).unwrap_err(),
                SorochargeError::UnsignedEntry
            );
        }
    }

    #[test]
    fn rejects_unsigned_delegated_entry() {
        let delegate = Ed25519Signer::from_seed([0x33u8; 32]);
        let payer = Ed25519Signer::from_seed([0x55u8; 32]).address();
        let unsigned = build_charge_entry_with_nonce(
            &params(payer),
            CredentialKind::Delegated {
                signers: vec![delegate.address()],
            },
            7,
        )
        .expect("build unsigned delegated entry");

        assert_eq!(
            SignedEntry::try_from_xdr(unsigned.as_xdr().clone()).unwrap_err(),
            SorochargeError::UnsignedEntry
        );
    }

    #[test]
    fn rejects_duplicate_delegate_signers() {
        let first = Ed25519Signer::from_seed([0x33u8; 32]);
        let second = Ed25519Signer::from_seed([0x44u8; 32]);
        let signed = delegated_signed(&[Ed25519Signer::from_seed([0x33u8; 32]), second], &first);
        let SorobanCredentials::AddressWithDelegates(mut credentials) = signed.credentials.clone()
        else {
            panic!("expected AddressWithDelegates credentials");
        };
        let duplicate = credentials
            .delegates
            .first()
            .expect("signed delegated entry has delegates")
            .clone();
        credentials.delegates = vec![duplicate.clone(), duplicate]
            .try_into()
            .expect("two delegates fit");
        let entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::AddressWithDelegates(credentials),
            root_invocation: signed.root_invocation,
        };

        assert_eq!(
            SignedEntry::try_from_xdr(entry).unwrap_err(),
            SorochargeError::DuplicateDelegateSigner
        );
    }

    #[test]
    fn rejects_unsorted_delegate_signers() {
        let first = Ed25519Signer::from_seed([0x33u8; 32]);
        let second = Ed25519Signer::from_seed([0x44u8; 32]);
        let signed = delegated_signed(&[Ed25519Signer::from_seed([0x33u8; 32]), second], &first);
        let SorobanCredentials::AddressWithDelegates(mut credentials) = signed.credentials.clone()
        else {
            panic!("expected AddressWithDelegates credentials");
        };
        let mut reversed: Vec<SorobanDelegateSignature> =
            credentials.delegates.iter().cloned().collect();
        reversed.reverse();
        credentials.delegates = reversed.try_into().expect("two delegates fit");
        let entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::AddressWithDelegates(credentials),
            root_invocation: signed.root_invocation,
        };

        assert_eq!(
            SignedEntry::try_from_xdr(entry).unwrap_err(),
            SorochargeError::UnsortedDelegateSigners
        );
    }
}

#[cfg(test)]
mod ed25519_signer_tests {
    use super::*;

    #[test]
    fn from_secret_seed_derives_the_same_address_as_the_raw_seed() {
        let from_seed = Ed25519Signer::from_secret_seed(
            "SAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDBNT",
        )
        .expect("valid S... seed");
        let from_bytes = Ed25519Signer::from_seed([0x11u8; 32]);
        assert_eq!(from_seed.address(), from_bytes.address());
        assert_eq!(
            from_seed.sign_preimage(&[0x42; 32]).unwrap(),
            from_bytes.sign_preimage(&[0x42; 32]).unwrap()
        );
    }

    #[test]
    fn from_secret_seed_rejects_a_bad_strkey_without_echoing_it() {
        let result = Ed25519Signer::from_secret_seed("not-a-secret-seed");
        assert!(matches!(result, Err(SorochargeError::InvalidSecretSeed)));
        let error = result.unwrap_err().to_string();
        assert!(!error.contains("not-a-secret-seed"));
    }

    #[test]
    fn debug_output_never_prints_key_material() {
        let signer = Ed25519Signer::from_seed([0x11u8; 32]);
        let debug = format!("{signer:?}");
        assert_eq!(
            debug,
            format!("Ed25519Signer {{ address: \"{}\", .. }}", signer.address()),
            "Debug must show the public address and nothing else"
        );
    }
}

#[cfg(test)]
mod network_id_tests {
    use super::network_id_hash;

    /// Locks the exported `network_id_hash` to Stellar's well-known network
    /// IDs, so the protocol crates' settlement paths are provably hashing a
    /// passphrase to the same value this crate already bakes into every
    /// signing payload.
    #[test]
    fn matches_the_well_known_stellar_network_ids() {
        assert_eq!(
            network_id_hash("Test SDF Network ; September 2015"),
            [
                0xce, 0xe0, 0x30, 0x2d, 0x59, 0x84, 0x4d, 0x32, 0xbd, 0xca, 0x91, 0x5c, 0x82, 0x03,
                0xdd, 0x44, 0xb3, 0x3f, 0xbb, 0x7e, 0xdc, 0x19, 0x05, 0x1e, 0xa3, 0x7a, 0xbe, 0xdf,
                0x28, 0xec, 0xd4, 0x72,
            ]
        );
        assert_eq!(
            network_id_hash("Public Global Stellar Network ; September 2015"),
            [
                0x7a, 0xc3, 0x39, 0x97, 0x54, 0x4e, 0x31, 0x75, 0xd2, 0x66, 0xbd, 0x02, 0x24, 0x39,
                0xb2, 0x2c, 0xdb, 0x16, 0x50, 0x8c, 0x01, 0x16, 0x3f, 0x26, 0xe5, 0xcb, 0x2a, 0x3e,
                0x10, 0x45, 0xa9, 0x79,
            ]
        );
    }
}

#[cfg(test)]
mod payload_golden_vector_tests {
    use super::*;
    use serde::Deserialize;
    use stellar_xdr::ReadXdr;

    #[derive(Deserialize)]
    struct PayloadCasesFixture {
        seed: String,
        case_count: usize,
        cases: Vec<PayloadCase>,
    }

    #[derive(Deserialize)]
    struct PayloadCase {
        case_index: usize,
        credential_kind: String,
        network_passphrase: String,
        unsigned_entry_xdr_base64: String,
        signing_payload_sha256: String,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Recomputes `signing_payload` for every case in the seeded batch and
    /// diffs it against the reference SDK's preimage hash. Covers the numeric
    /// edges a handful of fixed vectors can miss (negative/extreme nonces and
    /// ledgers, both i128 extremes) across all three credential kinds and
    /// several network passphrases.
    #[test]
    fn randomized_signing_payloads_match_reference_sdk() {
        let path = format!(
            "{}/../../tests/golden_vectors/fixtures/signing_payload_cases.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read fixture {path}: {e}"));
        let fixture: PayloadCasesFixture = serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("failed to parse fixture {path}: {e}"));

        assert_eq!(
            fixture.seed, "0x5eedc0de",
            "fixture seed is fixed for reproducibility"
        );
        assert_eq!(fixture.cases.len(), fixture.case_count);
        assert!(
            fixture.cases.len() >= 300,
            "fixture should contain several hundred random cases, got {}",
            fixture.cases.len()
        );

        for case in &fixture.cases {
            let entry = SorobanAuthorizationEntry::from_xdr_base64(
                &case.unsigned_entry_xdr_base64,
                Limits::none(),
            )
            .unwrap_or_else(|e| panic!("case {}: fixture XDR should decode: {e}", case.case_index));

            match case.credential_kind.as_str() {
                "legacy" => assert!(matches!(entry.credentials, SorobanCredentials::Address(_))),
                "address_v2" => {
                    assert!(matches!(
                        entry.credentials,
                        SorobanCredentials::AddressV2(_)
                    ))
                }
                "delegated" => assert!(matches!(
                    entry.credentials,
                    SorobanCredentials::AddressWithDelegates(_)
                )),
                other => panic!("case {}: unknown credential_kind {other}", case.case_index),
            }

            let payload = signing_payload(
                &entry.credentials,
                &entry.root_invocation,
                &case.network_passphrase,
            )
            .unwrap_or_else(|e| panic!("case {}: signing_payload failed: {e}", case.case_index));
            assert_eq!(
                hex(&payload),
                case.signing_payload_sha256,
                "case {} ({}) on network {:?} diverged from @stellar/stellar-sdk's preimage hash",
                case.case_index,
                case.credential_kind,
                case.network_passphrase
            );
        }
    }
}
