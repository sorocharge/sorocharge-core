//! The facilitator side of x402: `/verify`, `/settle`, and `/supported`.
//!
//! These are plain async functions operating on already-deserialized
//! request/response types, not an HTTP server — wiring them to the actual
//! `/verify`, `/settle`, `/supported` HTTP paths is left to whatever web
//! framework the embedding application already uses. This mirrors
//! `sorocharge-signer`'s own non-goal ("not a general-purpose Soroban
//! contract client" / "not a CLI"): this crate translates wire formats, it
//! does not also ship a server.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use sorocharge_signer::{
    network_id_hash, verify_entry, verify_transfer_effects, Address, ChargeParams,
    LedgerCloseEstimator, SignedEntry, Signer,
};
use stellar_xdr::{
    AccountId, Hash, Limits, PublicKey, ReadXdr, ScAddress, SequenceNumber, SorobanCredentials,
    TransactionEnvelope, TransactionExt, Uint256, WriteXdr,
};
use tokio::sync::{Mutex, MutexGuard};

use crate::error::{signer_code, X402Error};
use crate::network::caip2_for_passphrase;
use crate::reason::ReasonCode;
use crate::settlement::{
    ClaimGuard, InMemorySettlementStore, SettlementKey, SettlementRecord, SettlementState,
    SettlementStore,
};
use crate::tx::{
    parse_payment_transaction, payment_transaction_xdr_limits, rebuild_for_settlement,
    sign_transaction, TransferArgs,
};
use crate::types::{
    SettleRequest, SettlementResponse, SettlementStatus, SupportedKind, SupportedResponse,
    VerifyRequest, VerifyResponse,
};

/// The default safety ceiling on a settlement's simulation-derived fee, per
/// the spec's suggested default.
const DEFAULT_MAX_TRANSACTION_FEE_STROOPS: i64 = 50_000;
/// The spec's required minimum inclusion buffer added to the simulated
/// resource fee.
pub const MIN_INCLUSION_BUFFER_STROOPS: i64 = 100;
/// How long a duplicate `settle` waits for the call that owns the payment.
const DUPLICATE_WAIT: Duration = Duration::from_secs(60);
/// How often a waiting duplicate re-checks the outcome.
const DUPLICATE_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Slack added to a settlement record's retention, over the entry's lifetime.
const RETENTION_MARGIN_SECONDS: u64 = 3_600;

/// Default per-call deadline applied to every Stellar RPC request the
/// facilitator makes: 30 seconds. Chosen to match the MPP server's default
/// RPC timeout while staying far below a resource server's request budget.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Default ceiling on how long a settlement transaction stays valid, and
/// how long `settle` waits for it to confirm before giving up. Matches
/// `stellar-rpc-client`'s own default RPC timeout, so a submission that
/// `settle` reports as failed due to a timeout is also, by the time that
/// report is made, no longer includable on-chain (see
/// `rebuild_for_settlement`'s `max_time_unix` bound in `tx.rs`).
const DEFAULT_SETTLE_TIMEOUT_SECONDS: u64 = 30;

/// A conservative default ceiling on `paymentRequirements.maxTimeoutSeconds`.
/// One hour of authorization validity is already generous for a payment
/// flow that is supposed to complete in the time it takes to retry one
/// HTTP request; it exists so a resource server (or anyone calling
/// `/verify`/`/settle` directly) cannot hand this facilitator an
/// authorization that stays signable for years of ledgers by sending a
/// `maxTimeoutSeconds` near `u64::MAX`.
const DEFAULT_MAX_TIMEOUT_SECONDS_CEILING: u64 = 3_600;

/// Facilitator configuration: the fee-safety ceiling, inclusion buffer, and
/// authorization-lifetime ceiling the spec makes operator-configurable
/// circuit breakers rather than protocol constants, plus the per-call
/// timeout that bounds every Stellar RPC request and the settlement
/// validity window.
///
/// # Examples
///
/// ```rust
/// use std::time::Duration;
/// use sorocharge_x402::FacilitatorConfig;
///
/// // `#[non_exhaustive]`: start from the defaults and change what you need.
/// let mut config = FacilitatorConfig::default();
/// config.max_transaction_fee_stroops = 100_000;
/// config.inclusion_buffer_stroops = 200;
/// config.rpc_timeout = Duration::from_secs(30);
/// config.settle_timeout_seconds = 60;
///
/// assert_eq!(config.max_transaction_fee_stroops, 100_000);
/// assert_eq!(config.inclusion_buffer_stroops, 200);
/// assert_eq!(config.rpc_timeout, Duration::from_secs(30));
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FacilitatorConfig {
    pub max_transaction_fee_stroops: i64,
    pub inclusion_buffer_stroops: i64,
    /// Per-call deadline for every Stellar RPC request (`getLatestLedger`,
    /// `getAccount`, `simulateTransaction`), and the total submission /
    /// confirmation window for `sendTransaction`. Defaults to 30 seconds
    /// ([`DEFAULT_RPC_TIMEOUT`]).
    pub rpc_timeout: Duration,
    /// The ceiling this facilitator enforces on
    /// `paymentRequirements.maxTimeoutSeconds`, independent of whatever the
    /// requesting resource server asks for. A request above this ceiling
    /// is rejected as [`crate::error::X402Error::RequestedTimeoutExceedsCeiling`];
    /// a request of exactly `0` is rejected as
    /// [`crate::error::X402Error::RequestedTimeoutIsZero`] regardless of this
    /// value, since a zero timeout can never produce a usable authorization.
    pub max_timeout_seconds: u64,
    /// How long a settlement transaction stays valid on-chain, and how long
    /// `settle` waits for `sendTransaction`/`getTransaction` to confirm it
    /// before giving up. Used both as the submitted transaction's
    /// `Preconditions::Time` upper bound and as the explicit poll timeout,
    /// so the two stay tied together: `settle` never reports failure while
    /// the transaction could still land, and never reports a false success
    /// window past the timeout it actually waited.
    pub settle_timeout_seconds: u64,
}

impl Default for FacilitatorConfig {
    fn default() -> Self {
        Self {
            max_transaction_fee_stroops: DEFAULT_MAX_TRANSACTION_FEE_STROOPS,
            inclusion_buffer_stroops: MIN_INCLUSION_BUFFER_STROOPS,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            max_timeout_seconds: DEFAULT_MAX_TIMEOUT_SECONDS_CEILING,
            settle_timeout_seconds: DEFAULT_SETTLE_TIMEOUT_SECONDS,
        }
    }
}

fn credential_address_and_nonce(credentials: &SorobanCredentials) -> Option<(&Address, i64)> {
    match credentials {
        SorobanCredentials::Address(c) => Some((&c.address, c.nonce)),
        SorobanCredentials::AddressV2(c) => Some((&c.address, c.nonce)),
        SorobanCredentials::SourceAccount | SorobanCredentials::AddressWithDelegates(_) => None,
    }
}

/// Whether RPC answered `sendTransaction` with status `ERROR`: the network
/// refused the transaction, so it cannot land and no fee was charged. Any
/// other error leaves open that it was accepted.
fn is_definite_rejection(error: &stellar_rpc_client::Error) -> bool {
    match error {
        // The client reports transport and JSON-RPC failures through the same
        // variant, marked by this prefix.
        stellar_rpc_client::Error::TransactionSubmissionFailed(reason) => {
            !reason.starts_with("No status yet")
        }
        stellar_rpc_client::Error::MissingError => true,
        _ => false,
    }
}

fn is_bad_sequence(error: &stellar_rpc_client::Error) -> bool {
    is_definite_rejection(error) && error.to_string().to_ascii_lowercase().contains("txbadseq")
}

/// One fee-paying account and its next sequence number.
///
/// The lock is held from choosing a sequence number until the transaction is
/// confirmed. stellar-core queues at most one pending transaction per source
/// account, so overlapping submissions from one account would be turned away
/// even with distinct sequence numbers; concurrency comes from more lanes.
struct Lane<'a> {
    signer: &'a dyn Signer,
    /// `None` means unknown: read it from the ledger before the next use.
    next_sequence: Mutex<Option<i64>>,
}

impl<'a> Lane<'a> {
    fn new(signer: &'a dyn Signer) -> Self {
        Self {
            signer,
            next_sequence: Mutex::new(None),
        }
    }
}

/// A payment that passed the checks needing no chain state.
struct DecodedPayment {
    envelope: TransactionEnvelope,
    transfer: TransferArgs,
    tx: stellar_xdr::Transaction,
    auth_entry: stellar_xdr::SorobanAuthorizationEntry,
}

impl DecodedPayment {
    fn settlement_key(&self) -> Result<SettlementKey, X402Error> {
        credential_address_and_nonce(&self.auth_entry.credentials)
            .map(|(payer, nonce)| SettlementKey {
                payer: payer.to_string(),
                nonce,
            })
            .ok_or(X402Error::ForbiddenCredentialType)
    }

    /// Binds a recorded outcome to the exact signed entry and terms, so that
    /// reusing a settled nonce under other terms cannot claim its success.
    fn fingerprint(&self, request: &SettleRequest) -> Result<String, X402Error> {
        let entry =
            self.auth_entry
                .to_xdr(Limits::none())
                .map_err(|e| X402Error::XdrEncodingFailed {
                    reason: e.to_string(),
                })?;
        let requirements = serde_json::to_vec(&request.payment_requirements).map_err(|e| {
            X402Error::InvalidPaymentPayload {
                reason: e.to_string(),
            }
        })?;
        let mut hasher = Sha256::new();
        // The entry is self-delimiting XDR, so concatenation is unambiguous.
        hasher.update(&entry);
        hasher.update(&requirements);
        Ok(Hash(hasher.finalize().into()).to_string())
    }
}

/// Whether [`Facilitator::validate_decoded`] simulates the client's envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Simulate {
    Yes,
    No,
}

/// Applies `X402Error`'s rule for `settle`: a failure is reported as a
/// spec-shaped `SettlementResponse { success: false, .. }`, never as `Err`.
///
/// Two variants stay `Err`, because `success: false` would be a false
/// statement about them: [`X402Error::SettlementUnknown`] (the transaction
/// was or may have been submitted and its outcome is not known) and
/// [`X402Error::SettlementStoreFailed`] (the record that prevents a double
/// submission could not be written or read).
/// A rejection that reports `code` on the wire and keeps `reason` locally.
fn reject(code: ReasonCode, reason: impl Into<String>) -> X402Error {
    X402Error::Rejected {
        code,
        reason: reason.into(),
    }
}

/// A `sorocharge-signer` error from checking the entry or its effects, as a
/// rejection with the matching reason code.
fn signer_rejection(error: sorocharge_signer::SorochargeError) -> X402Error {
    reject(signer_code(&error), error.to_string())
}

fn settle_outcome(
    network: &str,
    params: &ChargeParams,
    outcome: Result<SettlementResponse, X402Error>,
) -> Result<SettlementResponse, X402Error> {
    match outcome {
        Ok(response) => Ok(response),
        Err(
            e @ (X402Error::SettlementUnknown { .. } | X402Error::SettlementStoreFailed { .. }),
        ) => Err(e),
        Err(e) => Ok(SettlementResponse {
            amount: Some(params.amount.to_string()),
            ..failure(network, Some(params.payer.to_string()), String::new(), &e)
        }),
    }
}

/// A failed settlement for `error`: its reason code on the wire, its full
/// text kept locally in `detail` (issue #421).
fn failure(
    network: &str,
    payer: Option<String>,
    transaction: String,
    error: &X402Error,
) -> SettlementResponse {
    failure_with(
        network,
        payer,
        transaction,
        settle_code(error),
        error.to_string(),
    )
}

/// A failed settlement with an explicit code and detail.
fn failure_with(
    network: &str,
    payer: Option<String>,
    transaction: String,
    code: ReasonCode,
    detail: String,
) -> SettlementResponse {
    SettlementResponse {
        success: false,
        error_reason: Some(code.as_str().to_string()),
        payer,
        transaction,
        network: network.to_string(),
        amount: None,
        detail: Some(detail),
    }
}

/// `error`'s reason code as `/settle` reports it: a verification failure
/// keeps its own code, and anything without one is an unexpected settle
/// error rather than a verify error.
fn settle_code(error: &X402Error) -> ReasonCode {
    match error.reason_code() {
        ReasonCode::UnexpectedVerifyError => ReasonCode::UnexpectedSettleError,
        code => code,
    }
}

/// One network a [`Facilitator`] serves: its RPC endpoint, the passphrase
/// that identifies it, and the fee-paying account for that network.
///
/// Pass several to [`Facilitator::with_networks`] to serve more than one
/// network from one facilitator. `verify` and `settle` route each request by
/// `paymentRequirements.network`.
pub struct NetworkConfig<'a> {
    /// The Stellar network passphrase (pubnet or testnet).
    pub network_passphrase: String,
    /// RPC client for this network.
    pub rpc: &'a stellar_rpc_client::Client,
    /// Fee-paying account on this network.
    pub signer: &'a dyn Signer,
}

/// One configured network's mutable settlement state.
struct NetworkState<'a> {
    rpc: &'a stellar_rpc_client::Client,
    network_passphrase: String,
    /// The CAIP-2 identifier of `network_passphrase`.
    network: &'static str,
    /// Never empty: the first lane is the facilitator's own account.
    lanes: Vec<Lane<'a>>,
    next_lane: AtomicUsize,
    /// Measures this network's ledger close time, which
    /// `maxTimeoutSeconds` is converted into ledgers with.
    ledger_close: LedgerCloseEstimator,
}

impl<'a> NetworkState<'a> {
    /// Locks an idle fee-paying account, or queues for one if all are busy.
    async fn acquire_lane(&self) -> (&Lane<'a>, MutexGuard<'_, Option<i64>>) {
        let start = self.next_lane.fetch_add(1, Ordering::Relaxed) % self.lanes.len();
        let (before, from_start) = self.lanes.split_at(start);
        for lane in from_start.iter().chain(before) {
            if let Ok(guard) = lane.next_sequence.try_lock() {
                return (lane, guard);
            }
        }
        // Justified exception to the indexing_slicing deny (#397): `start` is
        // reduced modulo `self.lanes.len()` above, so it is in bounds whenever
        // there is a lane, and a network always has at least one: it is
        // created with one (`vec![Lane::new(..)]` in `Facilitator::new`) and
        // lanes are only ever added. Returning an Option instead would give
        // every caller a case that cannot happen and no useful way to handle it.
        #[allow(clippy::indexing_slicing)]
        let lane = &self.lanes[start];
        (lane, lane.next_sequence.lock().await)
    }

    async fn ledger_next_sequence(
        &self,
        signer: &dyn Signer,
        rpc_timeout: Duration,
    ) -> Result<i64, X402Error> {
        let account = match tokio::time::timeout(
            rpc_timeout,
            self.rpc.get_account(&signer.address().to_string()),
        )
        .await
        {
            Ok(Ok(account)) => account,
            Ok(Err(error)) => {
                return Err(X402Error::RpcFailed {
                    reason: error.to_string(),
                });
            }
            Err(_) => {
                return Err(X402Error::RpcTimeout {
                    method: "getAccount".to_string(),
                });
            }
        };
        account
            .seq_num
            .0
            .checked_add(1)
            .ok_or_else(|| X402Error::RpcFailed {
                reason: "facilitator account's sequence number is exhausted".to_string(),
            })
    }
}

/// The x402 facilitator: verifies and settles `exact`-scheme payments on
/// Stellar, sponsoring transaction fees from its own account.
///
/// Build one and share it between requests. It remembers which payments it
/// has settled and which sequence numbers it has used; an instance created
/// per request has no memory of either.
///
/// A facilitator can serve several networks at once with
/// [`with_networks`](Self::with_networks); each request is routed by its
/// `paymentRequirements.network`. [`new`](Self::new) is the convenience
/// constructor for a single network.
pub struct Facilitator<'a> {
    /// Never empty; each configured network appears once.
    networks: Vec<NetworkState<'a>>,
    store: Arc<dyn SettlementStore>,
    config: FacilitatorConfig,
}

impl<'a> Facilitator<'a> {
    /// `signer` is the facilitator's own fee-paying key: the account that
    /// becomes every settled transaction's source account.
    ///
    /// This is the convenience constructor for a single network; use
    /// [`with_networks`](Self::with_networks) to serve several.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use sorocharge_signer::{Address, Signer, SorochargeError};
    /// use sorocharge_x402::{Facilitator, FacilitatorConfig};
    ///
    /// struct FeePayer {
    ///     address: Address,
    /// }
    ///
    /// impl Signer for FeePayer {
    ///     fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
    ///         todo!("ed25519-sign the sha256 preimage with this fee-paying key")
    ///     }
    ///
    ///     fn address(&self) -> Address {
    ///         self.address.clone()
    ///     }
    /// }
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let rpc: stellar_rpc_client::Client = todo!("a Stellar RPC client pointed at your endpoint");
    /// # let signer = FeePayer {
    /// #     address: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7".parse()?,
    /// # };
    /// let facilitator = Facilitator::new(
    ///     &rpc,
    ///     &signer,
    ///     "Test SDF Network ; September 2015".to_string(),
    ///     FacilitatorConfig::default(),
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::UnsupportedNetwork`] if `network_passphrase` is
    /// neither pubnet's nor testnet's.
    pub fn new(
        rpc: &'a stellar_rpc_client::Client,
        signer: &'a dyn Signer,
        network_passphrase: String,
        config: FacilitatorConfig,
    ) -> Result<Self, X402Error> {
        Self::with_networks(
            [NetworkConfig {
                network_passphrase,
                rpc,
                signer,
            }],
            config,
        )
    }

    /// Builds a facilitator serving several `(network, RPC, signer)` entries.
    ///
    /// `verify` and `settle` route each request by
    /// `paymentRequirements.network` and reject any network not configured
    /// here. [`supported`](Self::supported) lists every configured network.
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::UnsupportedNetwork`] if any passphrase is neither
    /// pubnet's nor testnet's, [`X402Error::DuplicateNetwork`] if two entries
    /// map to the same network, and [`X402Error::NoNetworksConfigured`] if
    /// `networks` is empty.
    pub fn with_networks(
        networks: impl IntoIterator<Item = NetworkConfig<'a>>,
        config: FacilitatorConfig,
    ) -> Result<Self, X402Error> {
        let mut states: Vec<NetworkState<'a>> = Vec::new();
        for entry in networks {
            let network = caip2_for_passphrase(&entry.network_passphrase)?;
            if states.iter().any(|state| state.network == network) {
                return Err(X402Error::DuplicateNetwork {
                    network: network.to_string(),
                });
            }
            states.push(NetworkState {
                rpc: entry.rpc,
                network_passphrase: entry.network_passphrase,
                network,
                lanes: vec![Lane::new(entry.signer)],
                next_lane: AtomicUsize::new(0),
                ledger_close: LedgerCloseEstimator::new(),
            });
        }
        if states.is_empty() {
            return Err(X402Error::NoNetworksConfigured);
        }
        Ok(Self {
            networks: states,
            store: Arc::new(InMemorySettlementStore::default()),
            config,
        })
    }

    /// Adds fee-paying accounts to settle from in parallel. Each must be a
    /// funded account that nothing else submits from.
    ///
    /// Stellar accepts one pending transaction per source account, so one
    /// account settles about one payment per ledger and further calls queue.
    /// Every channel account adds one more concurrent settlement. An account
    /// already in use by this facilitator is ignored. When several networks
    /// are configured, each signer is added to every network's lanes.
    #[must_use]
    pub fn with_channel_accounts(
        mut self,
        signers: impl IntoIterator<Item = &'a dyn Signer>,
    ) -> Self {
        let signers: Vec<&'a dyn Signer> = signers.into_iter().collect();
        for network in &mut self.networks {
            for signer in &signers {
                let address = signer.address();
                if !network
                    .lanes
                    .iter()
                    .any(|lane| lane.signer.address() == address)
                {
                    network.lanes.push(Lane::new(*signer));
                }
            }
        }
        self
    }

    /// Replaces the default [`InMemorySettlementStore`], for example with one
    /// shared between processes.
    #[must_use]
    pub fn with_settlement_store(mut self, store: Arc<dyn SettlementStore>) -> Self {
        self.store = store;
        self
    }

    /// Looks up the configured network for `network`, or fails as
    /// [`X402Error::UnsupportedNetwork`].
    fn network_for(&self, network: &str) -> Result<&NetworkState<'a>, X402Error> {
        self.networks
            .iter()
            .find(|state| state.network == network)
            .ok_or_else(|| X402Error::UnsupportedNetwork {
                network: network.to_string(),
            })
    }

    /// Runs one Stellar RPC call under the configured per-call timeout.
    /// A timeout is reported as [`X402Error::RpcTimeout`], distinct from an
    /// RPC error that returned before the deadline; both stay distinct from
    /// `SettlementFailed`.
    async fn bounded_rpc<F, T, E>(&self, method: &str, call: F) -> Result<T, X402Error>
    where
        F: Future<Output = Result<T, E>>,
        E: std::fmt::Display,
    {
        match tokio::time::timeout(self.config.rpc_timeout, call).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(X402Error::RpcFailed {
                reason: error.to_string(),
            }),
            Err(_) => Err(X402Error::RpcTimeout {
                method: method.to_string(),
            }),
        }
    }

    /// The checks that need no chain state: protocol fields, sponsorship,
    /// transaction shape, and the facilitator-safety rules. Returns the
    /// network state selected by `paymentRequirements.network`.
    fn decode(
        &self,
        request: &VerifyRequest,
    ) -> Result<(&NetworkState<'a>, DecodedPayment), X402Error> {
        if request.x402_version != 2 {
            return Err(reject(
                ReasonCode::InvalidX402Version,
                format!("unsupported x402Version {}", request.x402_version),
            ));
        }
        if request.payment_payload.accepted.scheme != "exact"
            || request.payment_requirements.scheme != "exact"
        {
            return Err(reject(
                ReasonCode::UnsupportedScheme,
                "expected scheme \"exact\"",
            ));
        }
        if request.payment_payload.accepted.network != request.payment_requirements.network {
            return Err(reject(
                ReasonCode::NetworkMismatch,
                "payload.accepted.network does not match paymentRequirements.network",
            ));
        }
        // The payload must echo the deal it accepted (issue #474): a client
        // that signed for other terms than the server is settling has not
        // agreed to them, even when the transfer itself matches.
        let accepted = &request.payment_payload.accepted;
        let required = &request.payment_requirements;
        for (field, matches, code) in [
            (
                "amount",
                accepted.amount == required.amount,
                ReasonCode::WrongAmount,
            ),
            (
                "asset",
                accepted.asset == required.asset,
                ReasonCode::WrongAsset,
            ),
            (
                "payTo",
                accepted.pay_to == required.pay_to,
                ReasonCode::WrongRecipient,
            ),
            // The reference implementation has no code for this; the client
            // signed for a different validity window, so its payload does
            // not describe this deal.
            (
                "maxTimeoutSeconds",
                accepted.max_timeout_seconds == required.max_timeout_seconds,
                ReasonCode::PayloadMalformed,
            ),
        ] {
            if !matches {
                return Err(reject(
                    code,
                    format!("payload.accepted.{field} does not match paymentRequirements.{field}"),
                ));
            }
        }
        let network = self.network_for(&request.payment_requirements.network)?;
        // The spec defines only the sponsored flow. Settling anything else
        // would pay a fee that one side was told is not sponsored.
        if !request.payment_requirements.extra.are_fees_sponsored
            || !request.payment_payload.accepted.extra.are_fees_sponsored
        {
            return Err(X402Error::UnsponsoredFeesUnsupported);
        }

        let envelope = TransactionEnvelope::from_xdr_base64(
            &request.payment_payload.payload.transaction,
            payment_transaction_xdr_limits(),
        )
        .map_err(|e| X402Error::XdrDecodingFailed {
            reason: e.to_string(),
        })?;
        let (transfer, tx, auth_entry) = parse_payment_transaction(&envelope)?;

        let op_source = tx
            .operations
            .first()
            .and_then(|op| op.source_account.as_ref());
        let credential = credential_address_and_nonce(&auth_entry.credentials);
        for lane in &network.lanes {
            let own = lane.signer.address();
            let conflict = if op_source.is_some_and(|source| tx_source_matches(source, &own))
                || tx_source_matches(&tx.source_account, &own)
            {
                Some(ReasonCode::UnsafeTxOrOpSource)
            } else if transfer.from == own {
                Some(ReasonCode::FacilitatorIsPayer)
            } else if credential.is_some_and(|(address, _)| *address == own) {
                Some(ReasonCode::FacilitatorInAuth)
            } else {
                None
            };
            if let Some(code) = conflict {
                return Err(reject(
                    code,
                    X402Error::FacilitatorAddressConflict.to_string(),
                ));
            }
        }

        Ok((
            network,
            DecodedPayment {
                envelope,
                transfer,
                tx,
                auth_entry,
            },
        ))
    }

    /// Runs the pure, offline part of verification ([`Self::decode`]) on a
    /// request and discards the decoded payment. Exposed under the `fuzzing`
    /// feature so the fuzz target can exercise it without an RPC connection.
    #[cfg(feature = "fuzzing")]
    pub(crate) fn decode_offline(&self, request: &VerifyRequest) -> Result<(), X402Error> {
        self.decode(request).map(|_| ())
    }
    /// Fully validates a payment, without touching chain state beyond a
    /// read-only simulation. A passing return already carries a verified
    /// signature.
    async fn validate(&self, request: &VerifyRequest) -> Result<ChargeParams, X402Error> {
        let (network, payment) = self.decode(request)?;
        self.validate_decoded(request, network, &payment, Simulate::Yes)
            .await
    }

    /// Validates a decoded payment. With [`Simulate::No`] it skips the
    /// read-only simulation of the client's envelope: `settle` re-simulates
    /// the rebuilt transaction and checks its transfer effects before
    /// submitting, so a first simulation there is a redundant round trip
    /// (issue #475).
    async fn validate_decoded(
        &self,
        request: &VerifyRequest,
        network: &NetworkState<'a>,
        payment: &DecodedPayment,
        simulate: Simulate,
    ) -> Result<ChargeParams, X402Error> {
        let DecodedPayment {
            envelope,
            transfer,
            auth_entry,
            ..
        } = payment;
        let requirements = &request.payment_requirements;

        if requirements.max_timeout_seconds == 0 {
            return Err(X402Error::RequestedTimeoutIsZero);
        }
        if requirements.max_timeout_seconds > self.config.max_timeout_seconds {
            return Err(X402Error::RequestedTimeoutExceedsCeiling {
                requested_seconds: requirements.max_timeout_seconds,
                ceiling_seconds: self.config.max_timeout_seconds,
            });
        }

        let asset_contract = requirements.asset.parse().map_err(|_| {
            reject(
                ReasonCode::WrongAsset,
                format!("invalid asset address: {}", requirements.asset),
            )
        })?;
        let amount = requirements.amount.parse().map_err(|_| {
            reject(
                ReasonCode::WrongAmount,
                format!("invalid amount: {}", requirements.amount),
            )
        })?;
        let recipient = requirements.pay_to.parse().map_err(|_| {
            reject(
                ReasonCode::WrongRecipient,
                format!("invalid payTo address: {}", requirements.pay_to),
            )
        })?;

        for (field, matches, code) in [
            (
                "asset",
                transfer.asset_contract == asset_contract,
                ReasonCode::WrongAsset,
            ),
            (
                "recipient",
                transfer.to == recipient,
                ReasonCode::WrongRecipient,
            ),
            ("amount", transfer.amount == amount, ReasonCode::WrongAmount),
        ] {
            if !matches {
                return Err(reject(
                    code,
                    format!("transaction's transfer {field} does not match paymentRequirements"),
                ));
            }
        }

        let current_ledger = self
            .bounded_rpc("getLatestLedger", network.rpc.get_latest_ledger())
            .await?
            .sequence;

        // The spec: "the auth entry expiration ledger MUST NOT exceed
        // currentLedger + ceil(maxTimeoutSeconds / estimatedLedgerSeconds)."
        // This is also what verify_entry's ExpirationExceedsAllowance check
        // enforces against expected.valid_until_ledger, so it has to be the
        // real cap, not a placeholder. estimatedLedgerSeconds is measured
        // from the network's recent ledgers (the spec's 5 s only when that
        // fails), so the cap follows a slow or fast network.
        let max_timeout_ledgers = network
            .ledger_close
            .estimate(network.rpc, current_ledger, self.config.rpc_timeout)
            .await
            .ledgers_within(requirements.max_timeout_seconds);
        let valid_until_ledger =
            // max_timeout_ledgers is max_timeout_seconds in ledgers at the
            // measured close time (at least 2 s each). The result fits in u32
            // because even very large timeout values (e.g. 2^31-1 seconds / 2
            // ≈ 1e9) still
            // produce a value that fits, but we defensively cap at u32::MAX
            // rather than error out, since the downstream verify_entry check
            // against valid_until_ledger will still catch any genuine overflow.
            current_ledger.saturating_add(u32::try_from(max_timeout_ledgers).unwrap_or(u32::MAX));

        let params = ChargeParams {
            asset_contract,
            amount,
            payer: transfer.from.clone(),
            recipient,
            valid_until_ledger,
        };
        // try_from_xdr refuses malformed wire entries (unsorted or duplicate
        // delegates, no signature at all) before verification (issue #382).
        let signed_entry =
            SignedEntry::try_from_xdr(auth_entry.clone()).map_err(signer_rejection)?;
        verify_entry(
            &signed_entry,
            &params,
            current_ledger,
            &network.network_passphrase,
        )
        .map_err(signer_rejection)?;

        if simulate == Simulate::No {
            return Ok(params);
        }
        let simulation = self
            .bounded_rpc(
                "simulateTransaction",
                network.rpc.simulate_transaction_envelope(envelope, None),
            )
            .await?;
        if let Some(error) = simulation.error {
            return Err(reject(
                ReasonCode::SimulationFailed,
                format!("simulation failed: {error}"),
            ));
        }
        verify_transfer_effects(
            &simulation.events,
            &params.asset_contract,
            &params.payer,
            &params.recipient,
            params.amount,
        )
        .map_err(signer_rejection)?;

        Ok(params)
    }

    /// `POST /verify`: read-only validation, per spec §7.1.
    ///
    /// # Examples
    ///
    /// This example sends an unsupported protocol version, which the
    /// facilitator rejects before making any RPC request.
    ///
    /// ```
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    /// use sorocharge_signer::{Address, SorochargeError, Signer};
    /// use sorocharge_x402::{Facilitator, FacilitatorConfig, VerifyRequest};
    /// use stellar_xdr::{AccountId, PublicKey, ScAddress, Uint256};
    ///
    /// struct FeePayer(SigningKey);
    ///
    /// impl Signer for FeePayer {
    ///     fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
    ///         Ok(self.0.sign(preimage).to_bytes())
    ///     }
    ///
    ///     fn address(&self) -> Address {
    ///         ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
    ///             self.0.verifying_key().to_bytes(),
    ///         ))))
    ///     }
    /// }
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let signer = FeePayer(SigningKey::from_bytes(&[0x22; 32]));
    /// let facilitator = Facilitator::new(
    ///     &rpc,
    ///     &signer,
    ///     "Test SDF Network ; September 2015".to_string(),
    ///     FacilitatorConfig::default(),
    /// )?;
    /// let request: VerifyRequest = serde_json::from_str(
    ///     r#"{
    ///       "x402Version": 0,
    ///       "paymentPayload": {
    ///         "x402Version": 2,
    ///         "accepted": {
    ///           "scheme": "exact",
    ///           "network": "stellar:testnet",
    ///           "amount": "1500000",
    ///           "asset": "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH",
    ///           "payTo": "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N",
    ///           "maxTimeoutSeconds": 60,
    ///           "extra": { "areFeesSponsored": true }
    ///         },
    ///         "payload": { "transaction": "" }
    ///       },
    ///       "paymentRequirements": {
    ///         "scheme": "exact",
    ///         "network": "stellar:testnet",
    ///         "amount": "1500000",
    ///         "asset": "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH",
    ///         "payTo": "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N",
    ///         "maxTimeoutSeconds": 60,
    ///         "extra": { "areFeesSponsored": true }
    ///       }
    ///     }"#,
    /// )?;
    ///
    /// let response = facilitator.verify(&request).await?;
    /// assert!(!response.is_valid);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn verify(&self, request: &VerifyRequest) -> Result<VerifyResponse, X402Error> {
        match self.validate(request).await {
            Ok(params) => Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                payer: Some(params.payer.to_string()),
                detail: None,
            }),
            Err(e) => Ok(VerifyResponse {
                is_valid: false,
                invalid_reason: Some(e.reason_code().as_str().to_string()),
                payer: None,
                detail: Some(e.to_string()),
            }),
        }
    }

    /// `POST /settle`: performs full verification independently (per spec:
    /// "`/settle` MUST NOT assume prior verification"), then rebuilds the
    /// transaction with the facilitator as source account, re-simulates to
    /// derive a fresh fee and resource footprint, signs, submits, and polls
    /// for confirmation.
    ///
    /// Safe to repeat: a payment is submitted at most once. A repeat of a
    /// settled payment returns the original outcome, and a concurrent
    /// duplicate waits for the call already settling it. This means a
    /// `success` can describe a payment that was settled earlier, so a
    /// resource server that must serve each payment only once has to track
    /// the returned `transaction` hash itself.
    ///
    /// # Errors
    ///
    /// Returns [`X402Error::SettlementFailed`] if submission failed or its
    /// outcome could not be confirmed; repeating the call with the same
    /// request looks the outcome up again. See [`X402Error`] for the others.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sorocharge_signer::{Address, Signer, SorochargeError};
    /// use sorocharge_x402::{Facilitator, FacilitatorConfig, SettleRequest, StellarExtra, PaymentPayload, PaymentRequirements, StellarPayload};
    ///
    /// struct FeePayer {
    ///     address: Address,
    /// }
    ///
    /// impl Signer for FeePayer {
    ///     fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
    ///         Ok([0u8; 64])
    ///     }
    ///
    ///     fn address(&self) -> Address {
    ///         self.address.clone()
    ///     }
    /// }
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")?;
    ///     let signer = FeePayer {
    ///         address: "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7".parse()?,
    ///     };
    ///     let facilitator = Facilitator::new(
    ///         &rpc,
    ///         &signer,
    ///         "Test SDF Network ; September 2015".to_string(),
    ///         FacilitatorConfig::default(),
    ///     )?;
    ///
    ///     let requirements = PaymentRequirements {
    ///         scheme: "exact".to_string(),
    ///         network: "stellar:testnet".to_string(),
    ///         amount: "42000000".to_string(),
    ///         asset: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string(),
    ///         pay_to: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N".to_string(),
    ///         max_timeout_seconds: 60,
    ///         extra: StellarExtra { are_fees_sponsored: true },
    ///     };
    ///     let request = SettleRequest {
    ///         x402_version: 2,
    ///         payment_payload: PaymentPayload {
    ///             x402_version: 2,
    ///             resource: None,
    ///             accepted: requirements.clone(),
    ///             payload: StellarPayload { transaction: "AAAAAgAAAAA=".to_string() },
    ///             extensions: serde_json::Map::new(),
    ///         },
    ///         payment_requirements: requirements,
    ///     };
    ///
    ///     let _response = facilitator.settle(&request).await;
    ///     Ok(())
    /// }
    /// ```
    pub async fn settle(&self, request: &SettleRequest) -> Result<SettlementResponse, X402Error> {
        let network = request.payment_requirements.network.as_str();
        let (network_state, payment) = match self.decode(request) {
            Ok(decoded) => decoded,
            Err(e) => return Ok(failure(network, None, String::new(), &e)),
        };
        let key = payment.settlement_key()?;
        let fingerprint = payment.fingerprint(request)?;
        let deadline = Instant::now() + DUPLICATE_WAIT;

        loop {
            // Looked up before validating: once a payment has landed its nonce
            // is spent, so simulating a legitimate repeat would fail.
            if let Some(record) = self.store.get(&key)? {
                match self
                    .existing_outcome(request, network_state, &key, &fingerprint, record)
                    .await?
                {
                    Some(outcome) => return Ok(outcome),
                    None if Instant::now() >= deadline => {
                        return Err(X402Error::SettlementFailed {
                            reason: "this payment is already being settled and its outcome is \
                                     not known yet"
                                .to_string(),
                        });
                    }
                    None => tokio::time::sleep(DUPLICATE_POLL_INTERVAL).await,
                }
                continue;
            }

            let params = match self
                .validate_decoded(request, network_state, &payment, Simulate::No)
                .await
            {
                Ok(params) => params,
                // A duplicate may have landed since the lookup above;
                // report its outcome instead of this error.
                Err(_) if self.store.get(&key)?.is_some() => continue,
                Err(e) => return Ok(failure(network, None, String::new(), &e)),
            };

            // Claimed only now that the signature is verified, so a forged
            // entry cannot block someone else's nonce.
            let retain_for = Duration::from_secs(
                request
                    .payment_requirements
                    .max_timeout_seconds
                    .saturating_mul(2)
                    .saturating_add(RETENTION_MARGIN_SECONDS),
            );
            if self.store.claim(&key, &fingerprint, retain_for)?.is_none() {
                let outcome = self
                    .submit_claimed(network, network_state, &key, &payment, &params)
                    .await;
                return settle_outcome(network, &params, outcome);
            }
        }
    }

    /// The outcome of a payment that is already recorded, or `None` while it
    /// is still undecided. Never submits anything.
    async fn existing_outcome(
        &self,
        request: &SettleRequest,
        network_state: &NetworkState<'a>,
        key: &SettlementKey,
        fingerprint: &str,
        record: SettlementRecord,
    ) -> Result<Option<SettlementResponse>, X402Error> {
        let requirements = &request.payment_requirements;
        if record.fingerprint != fingerprint {
            return Ok(Some(failure_with(
                &requirements.network,
                None,
                String::new(),
                ReasonCode::UnexpectedSettleError,
                "authorization nonce was already used by a different payment".to_string(),
            )));
        }
        let transaction = match record.state {
            SettlementState::Settled(response) => return Ok(Some(response)),
            SettlementState::InFlight => return Ok(None),
            SettlementState::Submitted { transaction } => transaction,
        };

        // The submitting call may have been cancelled or timed out, so look
        // the transaction up rather than relying on it to finish.
        let hash: Hash = transaction
            .parse()
            .map_err(|_| X402Error::SettlementStoreFailed {
                reason: format!("recorded transaction hash is invalid: {transaction}"),
            })?;
        let response = match tokio::time::timeout(
            self.config.rpc_timeout,
            network_state.rpc.get_transaction(&hash),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(e)) => {
                return Err(X402Error::SettlementFailed {
                    reason: e.to_string(),
                });
            }
            Err(_) => {
                return Err(X402Error::SettlementUnknown {
                    reason: format!(
                        "getTransaction timed out after {:?}; the transaction may have been \
                         submitted and can still settle on-chain",
                        self.config.rpc_timeout
                    ),
                    transaction: Some(transaction),
                });
            }
        };
        let outcome = match response.status.as_str() {
            "SUCCESS" => SettlementResponse {
                detail: None,
                success: true,
                error_reason: None,
                payer: Some(key.payer.clone()),
                transaction,
                network: requirements.network.clone(),
                amount: Some(requirements.amount.clone()),
            },
            "FAILED" => failure_with(
                &requirements.network,
                Some(key.payer.clone()),
                transaction,
                ReasonCode::TransactionFailed,
                "the transaction was included and failed".to_string(),
            ),
            _ => return Ok(None),
        };
        // The outcome is final either way; if recording it fails, the next
        // repeat simply looks it up again.
        let _ = self
            .store
            .update(key, SettlementState::Settled(outcome.clone()));
        Ok(Some(outcome))
    }

    /// Submits a payment this call has claimed.
    async fn submit_claimed(
        &self,
        network: &str,
        network_state: &NetworkState<'a>,
        key: &SettlementKey,
        payment: &DecodedPayment,
        params: &ChargeParams,
    ) -> Result<SettlementResponse, X402Error> {
        let mut claim = ClaimGuard::new(self.store.as_ref(), key);
        let payer = Some(params.payer.to_string());

        let (lane, mut next_sequence) = network_state.acquire_lane().await;
        let ScAddress::Account(source) = lane.signer.address() else {
            return Ok(failure_with(
                network,
                None,
                String::new(),
                ReasonCode::SignerSelectionFailed,
                "facilitator signer must be an Ed25519 account".to_string(),
            ));
        };
        let mut sequence = match *next_sequence {
            Some(sequence) => sequence,
            None => {
                network_state
                    .ledger_next_sequence(lane.signer, self.config.rpc_timeout)
                    .await?
            }
        };
        *next_sequence = Some(sequence);

        // The same upper time bound is used for the transaction submitted
        // on-chain and for how long this call waits on confirmation below,
        // so a submission that times out is reliably one that can no
        // longer land later (see `rebuild_for_settlement`'s doc in `tx.rs`).
        let max_time_unix = unix_time_now().saturating_add(self.config.settle_timeout_seconds);

        // Refresh Soroban resource data and fee from a settle-time
        // simulation of the tx as the facilitator will actually submit it
        // (same operations/auth, facilitator source/sequence).
        let sim_envelope = TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
            tx: rebuild_for_settlement(
                &payment.tx,
                source.clone(),
                0,
                SequenceNumber(sequence),
                TransactionExt::V0,
                max_time_unix,
            ),
            signatures: Default::default(),
        });
        let simulation = self
            .bounded_rpc(
                "simulateTransaction",
                network_state
                    .rpc
                    .simulate_transaction_envelope(&sim_envelope, None),
            )
            .await?;
        if let Some(error) = simulation.error {
            return Ok(failure_with(
                network,
                payer,
                String::new(),
                ReasonCode::SimulationFailed,
                format!("settlement simulation failed: {error}"),
            ));
        }
        if let Err(e) = verify_transfer_effects(
            &simulation.events,
            &params.asset_contract,
            &params.payer,
            &params.recipient,
            params.amount,
        ) {
            return Ok(failure_with(
                network,
                payer,
                String::new(),
                signer_code(&e),
                format!("settlement effects rejected: {e}"),
            ));
        }

        // A resource fee beyond i64::MAX saturates, and so always fails the
        // ceiling check rather than wrapping to a small fee.
        let fee = i64::try_from(simulation.min_resource_fee)
            .unwrap_or(i64::MAX)
            .saturating_add(self.config.inclusion_buffer_stroops);
        if fee > self.config.max_transaction_fee_stroops {
            return Err(X402Error::FeeExceedsCeiling {
                fee_stroops: fee,
                ceiling_stroops: self.config.max_transaction_fee_stroops,
            });
        }
        let soroban_data = stellar_xdr::SorobanTransactionData::from_xdr_base64(
            &simulation.transaction_data,
            Limits::none(),
        )
        .map_err(|e| X402Error::XdrDecodingFailed {
            reason: e.to_string(),
        })?;

        let network_id = network_id_hash(&network_state.network_passphrase);
        let mut resynced = false;
        let hash = loop {
            let final_tx = rebuild_for_settlement(
                &payment.tx,
                source.clone(),
                // Only reachable above u32::MAX if the operator set a ceiling
                // that high; the network fee field cannot hold more.
                u32::try_from(fee).unwrap_or(u32::MAX),
                SequenceNumber(sequence),
                TransactionExt::V1(soroban_data.clone()),
                max_time_unix,
            );
            let hash =
                Hash(
                    final_tx
                        .hash(network_id)
                        .map_err(|e| X402Error::XdrEncodingFailed {
                            reason: format!("transaction hash: {e}"),
                        })?,
                );
            let envelope =
                TransactionEnvelope::Tx(sign_transaction(final_tx, lane.signer, network_id)?);

            // Recorded before sending: if this call dies after the network
            // accepts the transaction, a repeat finds the hash and does not
            // submit again.
            self.store.update(
                key,
                SettlementState::Submitted {
                    transaction: hash.to_string(),
                },
            )?;
            claim.armed = false;
            // Unknown until confirmed, so any early exit forces a resync.
            *next_sequence = None;

            let error = match tokio::time::timeout(
                self.config.rpc_timeout,
                network_state.rpc.send_transaction(&envelope),
            )
            .await
            {
                Ok(Ok(_)) => break hash,
                Ok(Err(error)) => error,
                Err(_) => {
                    return Err(X402Error::SettlementUnknown {
                        reason: format!(
                            "sendTransaction timed out after {:?}; the transaction may have been \
                             submitted and can still settle on-chain",
                            self.config.rpc_timeout
                        ),
                        transaction: Some(hash.to_string()),
                    });
                }
            };
            if is_definite_rejection(&error) {
                claim.armed = true;
                if is_bad_sequence(&error) && !resynced {
                    resynced = true;
                    self.store.update(key, SettlementState::InFlight)?;
                    sequence = network_state
                        .ledger_next_sequence(lane.signer, self.config.rpc_timeout)
                        .await?;
                    continue;
                }
            }
            return Err(reject(
                ReasonCode::TransactionSubmissionFailed,
                format!("settlement failed: {error}"),
            ));
        };

        // Wait exactly as long as the transaction can still be included (its
        // `max_time_unix` bound above), so a timeout here means it can no
        // longer land.
        let settle_timeout = Duration::from_secs(self.config.settle_timeout_seconds);
        let outcome = match tokio::time::timeout(
            settle_timeout,
            network_state
                .rpc
                .get_transaction_polling(&hash, Some(settle_timeout)),
        )
        .await
        {
            // `SUCCESS` only means the operations did not trap. The receipt
            // rests on what the landed transaction's own result meta shows,
            // because state (or the token contract) can change between the
            // settlement simulation and ledger close (issue #415).
            Ok(Ok(response)) => match landed_transfer_events(&response).and_then(|events| {
                verify_transfer_effects(
                    &events,
                    &params.asset_contract,
                    &params.payer,
                    &params.recipient,
                    params.amount,
                )
                .map_err(|e| X402Error::SettledTransferMismatch {
                    transaction_hash: hash.to_string(),
                    reason: e.to_string(),
                })
            }) {
                Ok(()) => SettlementResponse {
                    detail: None,
                    success: true,
                    error_reason: None,
                    payer,
                    transaction: hash.to_string(),
                    network: network.to_string(),
                    amount: Some(params.amount.to_string()),
                },
                Err(e) => failure(network, payer, hash.to_string(), &e),
            },
            // While polling, this variant means the transaction was included
            // in a ledger and failed there.
            Ok(Err(stellar_rpc_client::Error::TransactionSubmissionFailed(_))) => failure_with(
                network,
                payer,
                hash.to_string(),
                ReasonCode::TransactionFailed,
                "the transaction was included and failed".to_string(),
            ),
            Ok(Err(e)) => {
                return Err(X402Error::SettlementFailed {
                    reason: format!("transaction {hash} is unconfirmed: {e}"),
                });
            }
            Err(_) => {
                return Err(X402Error::SettlementUnknown {
                    reason: format!(
                        "polling transaction {hash} timed out after {settle_timeout:?}; it was \
                         submitted, and its validity window has now closed"
                    ),
                    transaction: Some(hash.to_string()),
                });
            }
        };
        // Included in a ledger, successfully or not: the sequence is spent.
        *next_sequence = sequence.checked_add(1);
        // The payment is final on-chain; if recording that fails, a repeat
        // still finds the submitted hash and looks it up.
        let _ = self
            .store
            .update(key, SettlementState::Settled(outcome.clone()));
        Ok(outcome)
    }

    /// Looks up how a settlement ended from its transaction `hash` (the one
    /// carried by [`X402Error::SettlementUnknown`]), without submitting
    /// anything.
    ///
    /// A `settle` call that times out after broadcasting may still land, so
    /// "failed" would be wrong and a retry could double-charge the payer. The
    /// caller keeps the hash and asks here until the answer is final: `Pending`
    /// means the network has not included the transaction yet, `Settled` that
    /// it succeeded, `Failed` that it was included and failed.
    ///
    /// # Errors
    ///
    /// [`X402Error::UnsupportedNetwork`] for a network this facilitator does
    /// not serve, [`X402Error::InvalidPaymentPayload`] for a malformed hash,
    /// and [`X402Error::RpcFailed`] / [`X402Error::RpcTimeout`] when the
    /// lookup itself fails (the settlement's own state is then still unknown).
    pub async fn settlement_status(
        &self,
        network: &str,
        transaction_hash: &str,
    ) -> Result<SettlementStatus, X402Error> {
        let network_state = self.network_for(network)?;
        let hash: Hash =
            transaction_hash
                .parse()
                .map_err(|_| X402Error::InvalidPaymentPayload {
                    reason: format!("invalid transaction hash {transaction_hash:?}"),
                })?;
        let response = self
            .bounded_rpc("getTransaction", network_state.rpc.get_transaction(&hash))
            .await?;
        Ok(match response.status.as_str() {
            "SUCCESS" => SettlementStatus::Settled(SettlementResponse {
                detail: None,
                success: true,
                error_reason: None,
                payer: None,
                transaction: hash.to_string(),
                network: network.to_string(),
                amount: None,
            }),
            "NOT_FOUND" => SettlementStatus::Pending {
                transaction: hash.to_string(),
            },
            other => SettlementStatus::Failed(failure_with(
                network,
                None,
                hash.to_string(),
                ReasonCode::TransactionFailed,
                format!("transaction status {other}"),
            )),
        })
    }

    /// `GET /supported`: advertises `exact` on every Stellar network this
    /// facilitator instance was configured for, and the address of every
    /// account it settles from.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use sorocharge_x402::{Facilitator, FacilitatorConfig};
    /// use sorocharge_signer::{Address, Signer, SorochargeError};
    /// use stellar_rpc_client::Client as RpcClient;
    /// use stellar_xdr::{BytesM, Signature};
    ///
    /// struct DummySigner;
    /// impl Signer for DummySigner {
    ///     fn address(&self) -> Address {
    ///         "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
    ///             .parse()
    ///             .unwrap()
    ///     }
    ///     fn sign_preimage(&self, _: &[u8]) -> std::result::Result<[u8; 64], SorochargeError> {
    ///         Ok([0u8; 64])
    ///     }
    /// }
    ///
    /// let rpc = RpcClient::new("https://soroban-testnet.stellar.org").unwrap();
    /// let signer = DummySigner;
    /// let facilitator = Facilitator::new(
    ///     &rpc,
    ///     &signer,
    ///     "Test SDF Network ; September 2015".to_string(),
    ///     FacilitatorConfig::default(),
    /// ).unwrap();
    ///
    /// let supported = facilitator.supported();
    /// assert_eq!(supported.kinds.len(), 1);
    /// assert_eq!(supported.kinds[0].scheme, "exact");
    /// assert_eq!(supported.kinds[0].network, "stellar:testnet");
    /// ```
    #[must_use]
    pub fn supported(&self) -> SupportedResponse {
        let mut addresses: Vec<String> = Vec::new();
        let mut kinds: Vec<SupportedKind> = Vec::with_capacity(self.networks.len());
        for network in &self.networks {
            kinds.push(SupportedKind {
                x402_version: 2,
                scheme: "exact".to_string(),
                network: network.network.to_string(),
            });
            for lane in &network.lanes {
                let address = lane.signer.address().to_string();
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        let mut signers = BTreeMap::new();
        signers.insert("stellar:*".to_string(), addresses);
        SupportedResponse {
            kinds,
            extensions: vec![],
            signers,
        }
    }
}

/// The current Unix time, in seconds, used as the base for a settlement
/// transaction's `Preconditions::Time` upper bound. Clamps to `0` on a
/// clock reading before the epoch (not reachable on any real system clock,
/// but `SystemTime` makes no such guarantee) rather than panicking.
fn unix_time_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Re-encodes the diagnostic events a landed `GetTransactionResponse`
/// decoded from its own result meta back to base64 XDR, so they go through
/// [`verify_transfer_effects`] exactly as the simulation's events do.
fn landed_transfer_events(
    response: &stellar_rpc_client::GetTransactionResponse,
) -> Result<Vec<String>, X402Error> {
    response
        .events
        .diagnostic_events
        .iter()
        .map(|event| {
            event
                .to_xdr_base64(Limits::none())
                .map_err(|e| X402Error::XdrEncodingFailed {
                    reason: format!("landed diagnostic event: {e}"),
                })
        })
        .collect()
}

fn tx_source_matches(source: &stellar_xdr::MuxedAccount, address: &Address) -> bool {
    let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(address_bytes)))) =
        address
    else {
        return false;
    };
    match source {
        stellar_xdr::MuxedAccount::Ed25519(Uint256(bytes)) => bytes == address_bytes,
        stellar_xdr::MuxedAccount::MuxedEd25519(m) => &m.ed25519.0 == address_bytes,
    }
}

/// Entry point for the `verify_request_json` fuzz target.
///
/// Deserializes `data` as the `/verify` and `/settle` JSON body and, when it
/// parses, runs the facilitator's offline checks on it: protocol fields,
/// sponsorship, network routing, envelope decoding and the
/// facilitator-address safety rules. The RPC-dependent half of
/// `Facilitator::validate` (simulation, ledger lookups) is never reached, and
/// the RPC client points at a closed local port, so the target stays offline.
///
/// Returns `true` if the bytes were a well-formed request that passed the
/// offline checks. Malformed input must come back as an error, never a panic.
#[cfg(feature = "fuzzing")]
pub fn fuzz_verify_request_json(data: &[u8]) -> bool {
    use std::sync::OnceLock;

    struct OfflineSigner;

    impl Signer for OfflineSigner {
        fn sign_preimage(
            &self,
            _preimage: &[u8],
        ) -> Result<[u8; 64], sorocharge_signer::SorochargeError> {
            Ok([0u8; 64])
        }

        fn address(&self) -> Address {
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                [0xFA; 32],
            ))))
        }
    }

    static RPC: OnceLock<stellar_rpc_client::Client> = OnceLock::new();
    static SIGNER: OfflineSigner = OfflineSigner;

    let Ok(request) = serde_json::from_slice::<VerifyRequest>(data) else {
        return false;
    };
    if RPC.get().is_none() {
        let Ok(client) = stellar_rpc_client::Client::new("http://127.0.0.1:1") else {
            return false;
        };
        let _ = RPC.set(client);
    }
    let Some(rpc) = RPC.get() else {
        return false;
    };
    let Ok(facilitator) = Facilitator::new(
        rpc,
        &SIGNER,
        "Test SDF Network ; September 2015".to_string(),
        FacilitatorConfig::default(),
    ) else {
        return false;
    };
    facilitator.decode_offline(&request).is_ok()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{transfer_event_xdr, MockRpc, TestSigner};
    use crate::tx::{
        build_payment_transaction_envelope, PAYMENT_TRANSACTION_XDR_MAX_DEPTH,
        PAYMENT_TRANSACTION_XDR_MAX_LEN,
    };
    use crate::types::{
        PaymentPayload, PaymentRequirements, StellarExtra, StellarPayload, VerifyRequest,
    };
    use sorocharge_signer::{build_charge_entry, sign_entry, ChargeParams, CredentialKind};
    use stellar_xdr::{
        HostFunction, MuxedAccount, MuxedAccountMed25519, OperationBody, ReadXdr, ScVal, ScVec,
        TransactionV1Envelope, WriteXdr,
    };

    const NETWORK: &str = "Test SDF Network ; September 2015";
    const CAIP2: &str = "stellar:testnet";
    const CURRENT_LEDGER: u32 = 1_000;
    const ACCOUNT_SEQ_NUM: i64 = 7;
    const ASSET: &str = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
    const RECIPIENT: &str = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";
    const AMOUNT: i128 = 42_000_000;

    fn requirements() -> PaymentRequirements {
        PaymentRequirements {
            scheme: "exact".to_string(),
            network: CAIP2.to_string(),
            amount: AMOUNT.to_string(),
            asset: ASSET.to_string(),
            pay_to: RECIPIENT.to_string(),
            max_timeout_seconds: 60,
            extra: StellarExtra {
                are_fees_sponsored: true,
            },
        }
    }

    fn charge_params(payer: &Address) -> ChargeParams {
        ChargeParams {
            asset_contract: ASSET.parse().expect("asset contract"),
            amount: AMOUNT,
            payer: payer.clone(),
            recipient: RECIPIENT.parse().expect("recipient"),
            // Within `currentLedger + ceil(60 / 5)`, so `verify_entry`'s
            // expiry and allowance checks both pass.
            valid_until_ledger: CURRENT_LEDGER + 10,
        }
    }

    /// Builds a `/verify`- or `/settle`-shaped request whose payment payload
    /// carries a real signed envelope for `params`.
    fn request_for(params: &ChargeParams, signer: &TestSigner) -> VerifyRequest {
        let unsigned = build_charge_entry(params, CredentialKind::Legacy).expect("build entry");
        let signed = sign_entry(unsigned, signer, NETWORK).expect("sign entry");
        let envelope =
            build_payment_transaction_envelope(params, &signed).expect("payment envelope");
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");
        let requirements = requirements();
        VerifyRequest {
            x402_version: 2,
            payment_payload: PaymentPayload {
                x402_version: 2,
                resource: None,
                accepted: requirements.clone(),
                payload: StellarPayload { transaction },
                extensions: serde_json::Map::new(),
            },
            payment_requirements: requirements,
        }
    }

    /// Like [`request_for`], but signed for `passphrase` and naming `caip2`
    /// in its payment requirements — used to exercise multi-network routing.
    fn request_on_network(
        params: &ChargeParams,
        signer: &TestSigner,
        passphrase: &str,
        caip2: &str,
    ) -> VerifyRequest {
        let unsigned = build_charge_entry(params, CredentialKind::Legacy).expect("build entry");
        let signed = sign_entry(unsigned, signer, passphrase).expect("sign entry");
        let envelope =
            build_payment_transaction_envelope(params, &signed).expect("payment envelope");
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");
        let mut requirements = requirements();
        requirements.network = caip2.to_string();
        VerifyRequest {
            x402_version: 2,
            payment_payload: PaymentPayload {
                x402_version: 2,
                resource: None,
                accepted: requirements.clone(),
                payload: StellarPayload { transaction },
                extensions: serde_json::Map::new(),
            },
            payment_requirements: requirements,
        }
    }

    /// The simulation events the facilitator's `verify_transfer_effects` check
    /// expects: exactly one transfer matching `params`.
    fn events_for(params: &ChargeParams) -> Vec<String> {
        vec![transfer_event_xdr(
            &params.asset_contract,
            &params.payer,
            &params.recipient,
            params.amount,
        )]
    }

    /// The fuzz entry point accepts a real signed request and survives
    /// malformed, truncated and wrongly shaped JSON without panicking.
    #[cfg(feature = "fuzzing")]
    #[test]
    fn fuzz_entry_point_accepts_valid_requests_and_rejects_malformed_ones() {
        let payer = TestSigner::from_seed([0x11; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);
        let json = serde_json::to_vec(&request).expect("serialize request");
        assert!(crate::fuzzing::fuzz_verify_request_json(&json));

        assert!(!crate::fuzzing::fuzz_verify_request_json(b""));
        assert!(!crate::fuzzing::fuzz_verify_request_json(b"{"));
        assert!(!crate::fuzzing::fuzz_verify_request_json(b"[]"));
        assert!(!crate::fuzzing::fuzz_verify_request_json(
            &json[..json.len() / 2]
        ));

        let mut wrong_version = request.clone();
        wrong_version.x402_version = 1;
        let json = serde_json::to_vec(&wrong_version).expect("serialize request");
        assert!(!crate::fuzzing::fuzz_verify_request_json(&json));
    }
    /// A payment naming a CAIP-2 network identifier with no mapping on this
    /// facilitator must fail as `UnsupportedNetwork`, carrying the offending
    /// identifier back — not as a generic payload or signature error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_network_identifier_with_no_caip2_mapping() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        // Keep the payload and the requirements consistent with each other so
        // the failure is the unknown CAIP-2 identifier itself, not a
        // payload/requirements mismatch.
        request.payment_requirements.network = "stellar:bogus".to_string();
        request.payment_payload.accepted.network = "stellar:bogus".to_string();

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        match facilitator.validate(&request).await {
            Err(X402Error::UnsupportedNetwork { network }) => {
                assert_eq!(network, "stellar:bogus");
            }
            other => panic!("expected UnsupportedNetwork, got {other:?}"),
        }
        assert!(
            rpc.methods().is_empty(),
            "an unknown network must fail before any RPC call"
        );
    }

    /// A verify request whose payload does not have the expected shape (here:
    /// a non-`exact` scheme) must fail as exactly `InvalidPaymentPayload`,
    /// carrying the reason back — not as any other `X402Error` variant.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_malformed_payload_as_invalid_payment_payload() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        request.payment_payload.accepted.scheme = "upfront".to_string();

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        match facilitator.validate(&request).await {
            Err(X402Error::Rejected {
                code: ReasonCode::UnsupportedScheme,
                reason,
            }) => {
                assert!(
                    reason.contains("exact"),
                    "expected the scheme-shape reason, got {reason:?}"
                );
            }
            other => panic!("expected an unsupported_scheme rejection, got {other:?}"),
        }
        assert!(
            rpc.methods().is_empty(),
            "a malformed payload must fail before any RPC call"
        );
    }

    /// The facilitator must refuse any payment whose transfer `from` is its
    /// own fee-sponsoring address — the trick that would make it move its own
    /// funds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_transfer_from_the_facilitators_own_address() {
        // Not the [0x22; 32] key: that one is PAY_TO, and a charge whose
        // payer is also its recipient is refused earlier (issue #466).
        let facilitator_signer = TestSigner::from_seed([0x77; 32]);
        let params = charge_params(&facilitator_signer.address());
        let request = request_for(&params, &facilitator_signer);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let result = facilitator.validate(&request).await;
        assert!(
            matches!(
                result,
                Err(X402Error::Rejected {
                    code: ReasonCode::FacilitatorIsPayer,
                    ..
                })
            ),
            "expected a facilitator_is_payer rejection, got {result:?}"
        );
    }

    /// `maxTimeoutSeconds == 0` must be rejected as exactly
    /// `RequestedTimeoutIsZero`, before any RPC call — a zero timeout would
    /// derive a `valid_until_ledger` equal to `currentLedger`, an
    /// authorization that `verify_entry` would reject as already expired.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_zero_max_timeout_seconds() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        request.payment_requirements.max_timeout_seconds = 0;
        request.payment_payload.accepted.max_timeout_seconds =
            request.payment_requirements.max_timeout_seconds;

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let result = facilitator.validate(&request).await;
        assert!(
            matches!(result, Err(X402Error::RequestedTimeoutIsZero)),
            "expected RequestedTimeoutIsZero, got {result:?}"
        );
        assert!(
            rpc.methods().is_empty(),
            "a zero timeout must fail before any RPC call"
        );
    }

    /// A `maxTimeoutSeconds` above this facilitator's configured ceiling
    /// must be rejected as exactly `RequestedTimeoutExceedsCeiling`, naming
    /// both the requested value and the ceiling — the facilitator must not
    /// trust an unbounded value from the requesting resource server.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_max_timeout_seconds_above_the_ceiling() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        let config = FacilitatorConfig::default();
        request.payment_requirements.max_timeout_seconds = config.max_timeout_seconds + 1;
        request.payment_payload.accepted.max_timeout_seconds =
            request.payment_requirements.max_timeout_seconds;

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            config.clone(),
        )
        .expect("supported network");

        let result = facilitator.validate(&request).await;
        match result {
            Err(X402Error::RequestedTimeoutExceedsCeiling {
                requested_seconds,
                ceiling_seconds,
            }) => {
                assert_eq!(requested_seconds, config.max_timeout_seconds + 1);
                assert_eq!(ceiling_seconds, config.max_timeout_seconds);
            }
            other => panic!("expected RequestedTimeoutExceedsCeiling, got {other:?}"),
        }
        assert!(
            rpc.methods().is_empty(),
            "a timeout above the ceiling must fail before any RPC call"
        );
    }

    /// A `maxTimeoutSeconds` exactly at the ceiling must be accepted — the
    /// ceiling is inclusive, not an exclusive bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepts_a_max_timeout_seconds_exactly_at_the_ceiling() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        let config = FacilitatorConfig::default();
        request.payment_requirements.max_timeout_seconds = config.max_timeout_seconds;
        request.payment_payload.accepted.max_timeout_seconds =
            request.payment_requirements.max_timeout_seconds;

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            config,
        )
        .expect("supported network");

        let result = facilitator.validate(&request).await;
        assert!(
            result.is_ok(),
            "a timeout exactly at the ceiling must be accepted, got {result:?}"
        );
    }

    /// A settle-time simulation whose fee (plus inclusion buffer) exceeds the
    /// configured ceiling must be refused, not submitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_a_simulated_fee_above_the_configured_ceiling() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);

        // 60_000 + the default 100-stroop inclusion buffer > the default
        // 50_000 ceiling.
        let rpc =
            MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 60_000, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        // Per `X402Error`'s documented rule, `settle` never returns `Err`
        // for this: it surfaces as `Ok(SettlementResponse { success: false, .. })`
        // carrying the `FeeExceedsCeiling` reason text.
        let response = facilitator
            .settle(&request)
            .await
            .expect("settle never errs");
        assert!(!response.success, "a fee above the ceiling must not settle");
        assert_eq!(
            response.error_reason.as_deref(),
            Some("invalid_exact_stellar_payload_fee_exceeds_maximum")
        );
        let reason = response
            .detail
            .expect("a failed settlement must keep its detail");
        assert!(
            reason.contains("60100") && reason.contains("50000"),
            "expected the fee and ceiling in the reason, got {reason:?}"
        );
        assert_eq!(
            response.payer.as_deref(),
            Some(params.payer.to_string().as_str()),
            "the payer resolved during validation must still be reported"
        );
    }

    /// A Stellar RPC call failing during validation must surface as exactly
    /// `RpcFailed`, carrying the underlying reason — not as a payload error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn maps_a_failing_rpc_call_to_rpc_failed() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.fail_method("getLatestLedger");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        match facilitator.validate(&request).await {
            Err(X402Error::RpcFailed { reason }) => {
                assert!(
                    reason.contains("forced getLatestLedger failure"),
                    "expected the RPC error to be carried back, got {reason:?}"
                );
            }
            other => panic!("expected RpcFailed, got {other:?}"),
        }
    }

    /// Verification succeeding but submission failing on the RPC must surface
    /// as an `Ok(SettlementResponse { success: false, .. })` carrying the
    /// `SettlementFailed` reason text — per `X402Error`'s documented
    /// Err-vs-Ok(false) rule, not as a bare `Err`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn maps_a_failing_submission_to_a_failed_settlement_response() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.fail_method("sendTransaction");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let response = facilitator
            .settle(&request)
            .await
            .expect("settle never errs");
        assert!(!response.success, "a failed submission must not settle");
        assert_eq!(
            response.error_reason.as_deref(),
            Some("settle_exact_stellar_transaction_submission_failed")
        );
        let reason = response
            .detail
            .expect("a failed settlement must keep its detail");
        assert!(
            reason.contains("forced sendTransaction failure"),
            "expected the submission error to be carried back, got {reason:?}"
        );
        assert_eq!(
            response.payer.as_deref(),
            Some(params.payer.to_string().as_str()),
            "the payer resolved during validation must still be reported"
        );
        assert!(
            rpc.methods().contains(&"simulateTransaction".to_string()),
            "verification must have succeeded before submission failed"
        );
    }

    /// Settlement must rebuild the transaction around the facilitator's own
    /// account, sequence number, and simulation-derived fee — never the
    /// client's all-zeros placeholder values.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settle_rebuilds_with_the_facilitators_account_sequence_and_fee() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let response = facilitator
            .settle(&request)
            .await
            .expect("settle should succeed");
        assert!(response.success, "settle should succeed: {response:?}");

        assert_eq!(
            rpc.methods(),
            vec![
                "getLatestLedger".to_string(),
                "getLedgers".to_string(),
                "getLedgerEntries".to_string(),
                "simulateTransaction".to_string(),
                "sendTransaction".to_string(),
                "getTransaction".to_string(),
            ],
            "settlement must resolve the latest ledger, measure the ledger close time \
             (#395), read the facilitator account, simulate the rebuilt transaction once \
             (#475), submit, and poll"
        );

        let submitted = rpc.submitted_transactions();
        assert_eq!(
            submitted.len(),
            1,
            "exactly one transaction should be submitted"
        );
        let envelope = TransactionEnvelope::from_xdr_base64(&submitted[0], Limits::none())
            .expect("decode the submitted envelope");
        let TransactionEnvelope::Tx(TransactionV1Envelope { tx, .. }) = envelope else {
            panic!("expected a v1 envelope");
        };

        let ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            facilitator_key,
        )))) = facilitator_signer.address()
        else {
            panic!("facilitator signer must be an ed25519 account");
        };
        assert_eq!(
            tx.source_account,
            MuxedAccount::Ed25519(Uint256(facilitator_key)),
            "the submitted transaction must be sourced from the facilitator's account"
        );
        assert_ne!(
            tx.source_account,
            MuxedAccount::Ed25519(Uint256([0u8; 32])),
            "the client's all-zeros placeholder source must not survive settlement"
        );
        assert_eq!(
            tx.seq_num,
            SequenceNumber(ACCOUNT_SEQ_NUM + 1),
            "the sequence number must come from the facilitator's account, not the placeholder zero"
        );
        assert_eq!(
            tx.fee, 200,
            "the fee must be the simulation's 100 stroops plus the 100-stroop inclusion buffer, not the placeholder zero"
        );
        assert!(
            matches!(tx.ext, TransactionExt::V1(_)),
            "the rebuilt transaction must carry the simulation's Soroban resource data"
        );
        match &tx.cond {
            stellar_xdr::Preconditions::Time(bounds) => {
                assert_eq!(
                    bounds.min_time.0, 0,
                    "no lower time bound is needed for a settlement transaction"
                );
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock after epoch")
                    .as_secs();
                assert!(
                    bounds.max_time.0 > now
                        && bounds.max_time.0
                            <= now + FacilitatorConfig::default().settle_timeout_seconds + 5,
                    "the settlement transaction's maxTime must be bounded by the configured \
                     settle timeout, not unset or unboundedly far in the future: got {}, now is {now}",
                    bounds.max_time.0
                );
            }
            other => panic!(
                "a settlement transaction must carry Preconditions::Time, not {other:?} \
                 — Preconditions::None would let a 'failed' settle still land later with no \
                 upper time bound"
            ),
        }
        assert_eq!(tx.operations.len(), 1, "the operation must be preserved");
    }

    /// Issue #149: `Facilitator::supported()` is a pure function — it reads
    /// the facilitator's own configured network passphrase and signer
    /// address, and does no RPC. It must return, for a given
    /// `FacilitatorConfig`:
    ///
    ///   * exactly one `SupportedKind` row, with `x402Version = 2`,
    ///     `scheme = "exact"`, and `network` equal to the CAIP-2 string
    ///     for the configured passphrase;
    ///   * a `signers` map with a single `"stellar:*"` key whose only
    ///     entry is the facilitator's own G-address;
    ///   * an empty `extensions` list.
    ///
    /// Any drift here is a wire-format break, so the assertions pin every
    /// field by name rather than smoke-testing the length.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supported_reports_the_configured_scheme_network_and_signer() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let expected_address = facilitator_signer.address().to_string();

        // Any RPC the facilitator is wired to is irrelevant here — the
        // `supported()` path reads nothing from it. Point at a known-good
        // URL so the client builds, and record no expectation on it.
        let rpc_client = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")
            .expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let response = facilitator.supported();

        assert_eq!(
            response.kinds.len(),
            1,
            "supported() must report exactly one kind"
        );
        let kind = &response.kinds[0];
        assert_eq!(kind.x402_version, 2);
        assert_eq!(kind.scheme, "exact");
        assert_eq!(
            kind.network, CAIP2,
            "the kind's network must come from the configured passphrase"
        );
        assert!(
            response.extensions.is_empty(),
            "no extensions are advertised"
        );
        assert_eq!(
            response.signers.len(),
            1,
            "signers must have exactly one CAIP-2 pattern"
        );
        let stellar = response
            .signers
            .get("stellar:*")
            .expect("supported() must advertise under the stellar:* pattern");
        assert_eq!(
            stellar,
            &vec![expected_address.clone()],
            "the only signer must be the facilitator's own address"
        );
    }

    /// Issue #149: a facilitator built on the public network passphrase
    /// must return `stellar:pubnet` (not `stellar:testnet`) in its
    /// `supported()` response. This pins the network passphrase →
    /// CAIP-2 mapping through the public API rather than through the
    /// unit-tested `caip2_for_passphrase` helper alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supported_reports_the_public_network_for_the_public_passphrase() {
        const PUBNET: &str = "Public Global Stellar Network ; September 2015";
        let facilitator_signer = TestSigner::from_seed([0x44; 32]);
        let rpc_client = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")
            .expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            PUBNET.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let response = facilitator.supported();

        assert_eq!(response.kinds[0].network, "stellar:pubnet");
    }

    /// Issue #159: `FacilitatorConfig::default()` encodes the spec's own
    /// documented defaults — the 50,000-stroop fee ceiling and the
    /// 100-stroop minimum inclusion buffer. The named module constants
    /// are convenient but a future edit to either one without updating
    /// the other would go unnoticed: this test asserts the exact
    /// numeric values the spec cites, not the names that currently
    /// resolve to them, so a silent drift fails here.
    #[test]
    fn facilitator_config_default_matches_the_specs_documented_values() {
        let config = FacilitatorConfig::default();
        assert_eq!(
            config.max_transaction_fee_stroops, 50_000,
            "the spec documents a 50,000-stroop default fee ceiling"
        );
        assert_eq!(
            config.inclusion_buffer_stroops, 100,
            "the spec documents a 100-stroop minimum inclusion buffer"
        );
        assert_eq!(
            config.rpc_timeout,
            std::time::Duration::from_secs(30),
            "every RPC call defaults to a 30-second per-call timeout"
        );
    }

    /// Issue #159: the public `MIN_INCLUSION_BUFFER_STROOPS` constant is
    /// what a caller who builds their own `FacilitatorConfig` compares
    /// against to stay at or above the spec's floor. A silent change
    /// to it would quietly lower that floor, so pin its value here too.
    #[test]
    fn min_inclusion_buffer_constant_matches_the_specs_documented_floor() {
        assert_eq!(
            MIN_INCLUSION_BUFFER_STROOPS, 100,
            "the spec's minimum inclusion buffer is 100 stroops"
        );
    }

    fn submitted_sequences(rpc: &MockRpc) -> Vec<i64> {
        rpc.submitted_transactions()
            .iter()
            .map(|xdr| {
                let envelope = TransactionEnvelope::from_xdr_base64(xdr, Limits::none())
                    .expect("decode the submitted envelope");
                let TransactionEnvelope::Tx(v1) = envelope else {
                    panic!("expected a v1 envelope");
                };
                v1.tx.seq_num.0
            })
            .collect()
    }

    /// Everything a settlement test needs; `facilitator()` borrows from it.
    struct Fixture {
        rpc: MockRpc,
        rpc_client: stellar_rpc_client::Client,
        signer: TestSigner,
        payer: TestSigner,
        params: ChargeParams,
    }

    impl Fixture {
        async fn new() -> Self {
            let payer = TestSigner::from_seed([0x33; 32]);
            let params = charge_params(&payer.address());
            let rpc =
                MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
            Self {
                rpc_client: stellar_rpc_client::Client::new(&rpc.url).expect("rpc client"),
                rpc,
                signer: TestSigner::from_seed([0x22; 32]),
                payer,
                params,
            }
        }

        /// A new payment, with its own random nonce.
        fn request(&self) -> SettleRequest {
            request_for(&self.params, &self.payer)
        }

        fn facilitator(&self) -> Facilitator<'_> {
            Facilitator::new(
                &self.rpc_client,
                &self.signer,
                NETWORK.to_string(),
                FacilitatorConfig::default(),
            )
            .expect("supported network")
        }
    }

    /// Issue #401: an unknown network must fail construction, never fall back.
    #[test]
    fn construction_rejects_an_unknown_passphrase() {
        let rpc_client = stellar_rpc_client::Client::new("http://127.0.0.1:1").expect("rpc client");
        let signer = TestSigner::from_seed([0x22; 32]);
        let result = Facilitator::new(
            &rpc_client,
            &signer,
            "Some Private Network".to_string(),
            FacilitatorConfig::default(),
        );
        assert!(matches!(
            result.err(),
            Some(X402Error::UnsupportedNetwork { network }) if network == "Some Private Network"
        ));
    }

    /// Issue #400: neither side of the request may say fees are unsponsored.
    #[tokio::test]
    async fn rejects_unsponsored_terms_before_any_rpc_call() {
        let fx = Fixture::new().await;
        let facilitator = fx.facilitator();
        for (required, accepted) in [(false, false), (false, true), (true, false)] {
            let mut request = fx.request();
            request.payment_requirements.extra.are_fees_sponsored = required;
            request.payment_payload.accepted.extra.are_fees_sponsored = accepted;
            assert!(!facilitator.verify(&request).await.expect("verify").is_valid);
            let settled = facilitator.settle(&request).await.expect("settle");
            assert!(!settled.success);
            assert_eq!(
                settled.error_reason.as_deref(),
                Some("unsupported_payment_flow")
            );
            assert!(settled.detail.unwrap().contains("areFeesSponsored"));
        }
        assert!(fx.rpc.methods().is_empty());
        assert!(
            facilitator
                .verify(&fx.request())
                .await
                .expect("verify")
                .is_valid
        );
    }

    /// Issue #402: a retry after settlement returns the original outcome.
    #[tokio::test]
    async fn repeated_settles_submit_once_and_return_the_original_outcome() {
        let fx = Fixture::new().await;
        let facilitator = fx.facilitator();
        let request = fx.request();
        let first = facilitator.settle(&request).await.expect("settle");
        assert!(first.success);
        // Once settled the nonce is spent, so a repeat must not depend on
        // simulation succeeding.
        fx.rpc.fail_method("simulateTransaction");
        for _ in 0..4 {
            let repeat = facilitator.settle(&request).await.expect("settle");
            assert!(repeat.success);
            assert_eq!(repeat.transaction, first.transaction);
        }
        assert_eq!(fx.rpc.submitted_transactions().len(), 1);
    }

    /// Issue #402: concurrent duplicates share the in-flight result.
    #[tokio::test]
    async fn concurrent_duplicate_settles_submit_once() {
        let fx = Fixture::new().await;
        let facilitator = fx.facilitator();
        let request = fx.request();
        let (a, b, c, d) = tokio::join!(
            facilitator.settle(&request),
            facilitator.settle(&request),
            facilitator.settle(&request),
            facilitator.settle(&request),
        );
        let hashes: Vec<_> = [a, b, c, d]
            .into_iter()
            .map(|r| {
                let r = r.expect("settle");
                assert!(r.success);
                r.transaction
            })
            .collect();
        assert!(hashes.iter().all(|h| *h == hashes[0]));
        assert_eq!(fx.rpc.submitted_transactions().len(), 1);
    }

    /// A settled nonce must not vouch for a request with other terms.
    #[tokio::test]
    async fn a_settled_nonce_does_not_cover_different_requirements() {
        let fx = Fixture::new().await;
        let facilitator = fx.facilitator();
        let mut request = fx.request();
        assert!(facilitator.settle(&request).await.expect("settle").success);
        request.payment_requirements.amount = (AMOUNT * 100).to_string();
        request.payment_payload.accepted.amount = request.payment_requirements.amount.clone();
        let forged = facilitator.settle(&request).await.expect("settle");
        assert!(!forged.success);
        assert_eq!(
            forged.error_reason.as_deref(),
            Some("unexpected_settle_error")
        );
        assert!(forged.detail.unwrap().contains("different payment"));
    }

    /// An on-chain failure costs a fee too, so it must not be resubmitted.
    #[tokio::test]
    async fn an_on_chain_failure_is_recorded_and_not_resubmitted() {
        let fx = Fixture::new().await;
        fx.rpc.set_transaction_status("FAILED");
        let facilitator = fx.facilitator();
        let request = fx.request();
        for _ in 0..2 {
            let response = facilitator.settle(&request).await.expect("settle");
            assert!(!response.success);
            assert_eq!(
                response.error_reason.as_deref(),
                Some("settle_exact_stellar_transaction_failed")
            );
            assert!(!response.transaction.is_empty());
        }
        assert_eq!(fx.rpc.submitted_transactions().len(), 1);
    }

    /// If the caller goes away after broadcast, a retry must pick up the
    /// submitted transaction rather than pay for a second one.
    #[tokio::test]
    async fn a_retry_after_cancellation_resolves_the_submitted_transaction() {
        let fx = Fixture::new().await;
        fx.rpc.set_transaction_status("NOT_FOUND");
        let facilitator = fx.facilitator();
        let request = fx.request();
        tokio::select! {
            r = facilitator.settle(&request) => panic!("must still be polling, got {r:?}"),
            () = async {
                while !fx.rpc.methods().iter().any(|m| m == "getTransaction") {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        fx.rpc.set_transaction_status("SUCCESS");
        assert!(facilitator.settle(&request).await.expect("settle").success);
        assert_eq!(fx.rpc.submitted_transactions().len(), 1);
    }

    /// A refusal before broadcast leaves the payment free to be retried.
    #[tokio::test]
    async fn a_settle_that_never_submitted_can_be_retried() {
        let fx = Fixture::new().await;
        let mut facilitator = fx.facilitator();
        let request = fx.request();
        facilitator.config.max_transaction_fee_stroops = 1;
        let refused = facilitator.settle(&request).await.expect("settle");
        assert!(!refused.success, "a fee above the ceiling must not settle");
        facilitator.config.max_transaction_fee_stroops = 50_000;
        assert!(facilitator.settle(&request).await.expect("settle").success);
    }

    /// Issue #403: the mock ledger never advances its sequence number, so
    /// distinct values can only come from the local counter.
    #[tokio::test]
    async fn concurrent_settles_use_distinct_sequence_numbers() {
        let fx = Fixture::new().await;
        let facilitator = fx.facilitator();
        let requests: [_; 4] = std::array::from_fn(|_| fx.request());
        let (a, b, c, d) = tokio::join!(
            facilitator.settle(&requests[0]),
            facilitator.settle(&requests[1]),
            facilitator.settle(&requests[2]),
            facilitator.settle(&requests[3]),
        );
        for response in [a, b, c, d] {
            assert!(response.expect("settle").success);
        }
        let mut sequences = submitted_sequences(&fx.rpc);
        sequences.sort_unstable();
        let first = ACCOUNT_SEQ_NUM + 1;
        assert_eq!(sequences, (first..first + 4).collect::<Vec<_>>());
    }

    /// Issue #403: a counter that is wrong, here because the account was used
    /// elsewhere, is replaced by the ledger's value and the settle succeeds.
    #[tokio::test]
    async fn a_bad_sequence_error_resyncs_from_the_ledger() {
        let fx = Fixture::new().await;
        let facilitator = fx.facilitator();
        for step in 0..3 {
            if step == 1 {
                fx.rpc.set_account_seq_num(100);
                fx.rpc.reject_sequence(1);
            }
            let response = facilitator.settle(&fx.request()).await.expect("settle");
            assert!(response.success);
        }
        assert_eq!(submitted_sequences(&fx.rpc), vec![8, 9, 101, 102]);
    }

    /// Issue #403: channel accounts settle side by side and are covered by
    /// the same safety checks and `/supported` listing as the main account.
    #[tokio::test]
    async fn channel_accounts_settle_in_parallel() {
        let fx = Fixture::new().await;
        let channel = TestSigner::from_seed([0x44; 32]);
        let facilitator = fx
            .facilitator()
            .with_channel_accounts([&channel as &dyn Signer, &fx.signer]);
        assert_eq!(facilitator.supported().signers["stellar:*"].len(), 2);

        let (held, _guard) = facilitator.networks[0].acquire_lane().await;
        let response = facilitator.settle(&fx.request()).await.expect("settle");
        assert!(response.success, "a busy account must not block the other");
        let submitted = TransactionEnvelope::from_xdr_base64(
            &fx.rpc.submitted_transactions()[0],
            Limits::none(),
        )
        .expect("decode");
        let TransactionEnvelope::Tx(v1) = submitted else {
            panic!("expected a v1 envelope");
        };
        assert!(!tx_source_matches(
            &v1.tx.source_account,
            &held.signer.address()
        ));

        let from_channel = request_for(&charge_params(&channel.address()), &channel);
        assert!(matches!(
            facilitator.validate(&from_channel).await,
            Err(X402Error::Rejected {
                code: ReasonCode::FacilitatorIsPayer,
                ..
            })
        ));
    }

    const PUBNET: &str = "Public Global Stellar Network ; September 2015";

    /// One facilitator serves testnet and pubnet: verify and settle route by
    /// `paymentRequirements.network`, each network uses only its own RPC, and
    /// `supported()` lists both networks and both signer addresses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn routes_verify_and_settle_by_network_and_lists_every_network() {
        let testnet_signer = TestSigner::from_seed([0x22; 32]);
        let pubnet_signer = TestSigner::from_seed([0x66; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let events = events_for(&params);
        let testnet_rpc =
            MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events.clone()).await;
        let pubnet_rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events).await;
        let testnet_client = stellar_rpc_client::Client::new(&testnet_rpc.url).expect("rpc");
        let pubnet_client = stellar_rpc_client::Client::new(&pubnet_rpc.url).expect("rpc");
        let facilitator = Facilitator::with_networks(
            [
                NetworkConfig {
                    network_passphrase: NETWORK.to_string(),
                    rpc: &testnet_client,
                    signer: &testnet_signer,
                },
                NetworkConfig {
                    network_passphrase: PUBNET.to_string(),
                    rpc: &pubnet_client,
                    signer: &pubnet_signer,
                },
            ],
            FacilitatorConfig::default(),
        )
        .expect("multi-network facilitator");

        let supported = facilitator.supported();
        let networks: Vec<&str> = supported
            .kinds
            .iter()
            .map(|kind| kind.network.as_str())
            .collect();
        assert_eq!(networks, vec![CAIP2, "stellar:pubnet"]);
        assert_eq!(
            supported.signers["stellar:*"].len(),
            2,
            "both configured signers must be advertised"
        );

        let testnet_request = request_on_network(&params, &payer, NETWORK, CAIP2);
        let pubnet_request = request_on_network(&params, &payer, PUBNET, "stellar:pubnet");

        let verified = facilitator.verify(&testnet_request).await.expect("verify");
        assert!(verified.is_valid, "testnet verify: {verified:?}");
        assert!(
            !testnet_rpc.methods().is_empty(),
            "testnet request must use the testnet RPC"
        );
        assert!(
            pubnet_rpc.methods().is_empty(),
            "testnet request must not touch the pubnet RPC"
        );

        let verified = facilitator.verify(&pubnet_request).await.expect("verify");
        assert!(verified.is_valid, "pubnet verify: {verified:?}");
        assert!(
            pubnet_rpc
                .methods()
                .iter()
                .any(|method| method == "getLatestLedger"),
            "pubnet request must use the pubnet RPC"
        );

        let settled = facilitator
            .settle(&testnet_request)
            .await
            .expect("testnet settle");
        assert!(settled.success, "testnet settle: {settled:?}");
        assert_eq!(settled.network, CAIP2);
        assert_eq!(testnet_rpc.submitted_transactions().len(), 1);
        assert_eq!(pubnet_rpc.submitted_transactions().len(), 0);

        let settled = facilitator
            .settle(&pubnet_request)
            .await
            .expect("pubnet settle");
        assert!(settled.success, "pubnet settle: {settled:?}");
        assert_eq!(settled.network, "stellar:pubnet");
        assert_eq!(pubnet_rpc.submitted_transactions().len(), 1);
        assert_eq!(testnet_rpc.submitted_transactions().len(), 1);
    }

    /// A network neither configured nor known is rejected by verify and
    /// settle, and neither configured RPC is contacted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_an_unconfigured_network_without_touching_any_rpc() {
        let testnet_signer = TestSigner::from_seed([0x22; 32]);
        let pubnet_signer = TestSigner::from_seed([0x66; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let events = events_for(&params);
        let testnet_rpc =
            MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events.clone()).await;
        let pubnet_rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events).await;
        let testnet_client = stellar_rpc_client::Client::new(&testnet_rpc.url).expect("rpc");
        let pubnet_client = stellar_rpc_client::Client::new(&pubnet_rpc.url).expect("rpc");
        let facilitator = Facilitator::with_networks(
            [
                NetworkConfig {
                    network_passphrase: NETWORK.to_string(),
                    rpc: &testnet_client,
                    signer: &testnet_signer,
                },
                NetworkConfig {
                    network_passphrase: PUBNET.to_string(),
                    rpc: &pubnet_client,
                    signer: &pubnet_signer,
                },
            ],
            FacilitatorConfig::default(),
        )
        .expect("multi-network facilitator");

        let mut request = request_on_network(&params, &payer, NETWORK, CAIP2);
        request.payment_requirements.network = "stellar:bogus".to_string();
        request.payment_payload.accepted.network = "stellar:bogus".to_string();

        match facilitator.validate(&request).await {
            Err(X402Error::UnsupportedNetwork { network }) => {
                assert_eq!(network, "stellar:bogus");
            }
            other => panic!("expected UnsupportedNetwork, got {other:?}"),
        }

        let verified = facilitator.verify(&request).await.expect("verify");
        assert!(!verified.is_valid);
        assert_eq!(verified.invalid_reason.as_deref(), Some("invalid_network"));
        assert!(
            verified
                .detail
                .as_deref()
                .is_some_and(|reason| reason.contains("stellar:bogus")),
            "verify must keep the unsupported network in its detail: {verified:?}"
        );

        let settled = facilitator.settle(&request).await.expect("settle");
        assert!(!settled.success);
        assert_eq!(settled.error_reason.as_deref(), Some("invalid_network"));
        assert!(
            settled
                .detail
                .as_deref()
                .is_some_and(|reason| reason.contains("stellar:bogus")),
            "settle must keep the unsupported network in its detail: {settled:?}"
        );

        assert!(testnet_rpc.methods().is_empty());
        assert!(pubnet_rpc.methods().is_empty());
    }

    #[test]
    fn construction_rejects_duplicate_networks_and_an_empty_set() {
        let rpc = stellar_rpc_client::Client::new("http://127.0.0.1:1").expect("rpc client");
        let signer = TestSigner::from_seed([0x22; 32]);

        let duplicate = Facilitator::with_networks(
            [
                NetworkConfig {
                    network_passphrase: NETWORK.to_string(),
                    rpc: &rpc,
                    signer: &signer,
                },
                NetworkConfig {
                    network_passphrase: NETWORK.to_string(),
                    rpc: &rpc,
                    signer: &signer,
                },
            ],
            FacilitatorConfig::default(),
        );
        assert!(matches!(
            duplicate.err(),
            Some(X402Error::DuplicateNetwork { network }) if network == CAIP2
        ));

        let empty = Facilitator::with_networks([], FacilitatorConfig::default());
        assert!(matches!(empty.err(), Some(X402Error::NoNetworksConfigured)));
    }

    fn deeply_nested_scval(depth: usize) -> ScVal {
        let mut value = ScVal::U32(0);
        for _ in 0..depth {
            value = ScVal::Vec(Some(ScVec(
                vec![value].try_into().expect("nested vec fits"),
            )));
        }
        value
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_deeply_nested_payment_envelope_with_bounded_xdr_limits() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);

        let envelope = TransactionEnvelope::from_xdr_base64(
            &request.payment_payload.payload.transaction,
            Limits::none(),
        )
        .expect("decode valid envelope");
        let TransactionEnvelope::Tx(mut v1) = envelope else {
            panic!("expected a v1 envelope");
        };
        let mut operations = v1.tx.operations.to_vec();
        {
            let operation = operations.first_mut().expect("exactly one operation");
            let OperationBody::InvokeHostFunction(invoke) = &mut operation.body else {
                panic!("expected invokeHostFunction");
            };
            let HostFunction::InvokeContract(call) = &mut invoke.host_function else {
                panic!("expected invokeContract");
            };
            let mut args = call.args.to_vec();
            args[2] = deeply_nested_scval(
                usize::try_from(PAYMENT_TRANSACTION_XDR_MAX_DEPTH).expect("depth fits usize") + 1,
            );
            call.args = args.try_into().expect("args fit VecM");
        }
        v1.tx.operations = operations.try_into().expect("operations fit VecM");
        request.payment_payload.payload.transaction = TransactionEnvelope::Tx(v1)
            .to_xdr_base64(Limits::none())
            .expect("encode deeply nested envelope");

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        match facilitator.validate(&request).await {
            Err(X402Error::XdrDecodingFailed { reason }) => {
                assert!(
                    !reason.is_empty(),
                    "the decode limit reason must be reported"
                );
            }
            other => panic!("expected XdrDecodingFailed for a deep envelope, got {other:?}"),
        }
        assert!(
            rpc.methods().is_empty(),
            "a depth-limited envelope must fail before any RPC call"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_oversized_payment_envelope_with_bounded_xdr_limits() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        // Programmatic construction bypasses the JSON deserialization bound,
        // so this exercises the decoder's own length limit as defense in depth.
        request.payment_payload.payload.transaction =
            "A".repeat(PAYMENT_TRANSACTION_XDR_MAX_LEN + 1024);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        match facilitator.validate(&request).await {
            Err(X402Error::XdrDecodingFailed { reason }) => {
                assert!(
                    !reason.is_empty(),
                    "the decode limit reason must be reported"
                );
            }
            other => panic!("expected XdrDecodingFailed for an oversized envelope, got {other:?}"),
        }
        assert!(
            rpc.methods().is_empty(),
            "an oversized envelope must fail before any RPC call"
        );
    }

    fn short_rpc_timeout_config() -> FacilitatorConfig {
        FacilitatorConfig {
            rpc_timeout: Duration::from_millis(50),
            ..FacilitatorConfig::default()
        }
    }

    async fn bounded_call<F, T>(future: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        tokio::time::timeout(Duration::from_secs(2), future)
            .await
            .expect("the RPC call must return within its configured timeout")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rpc_timeouts_bound_every_facilitator_rpc_call() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);

        // 1. validate -> getLatestLedger
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.hang_method("getLatestLedger");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            short_rpc_timeout_config(),
        )
        .expect("supported network");
        let result = bounded_call(facilitator.validate(&request)).await;
        assert!(
            matches!(result, Err(X402Error::RpcTimeout { ref method }) if method == "getLatestLedger"),
            "expected RpcTimeout for getLatestLedger, got {result:?}"
        );

        // 2. validate -> simulateTransaction
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.hang_method("simulateTransaction");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            short_rpc_timeout_config(),
        )
        .expect("supported network");
        let result = bounded_call(facilitator.validate(&request)).await;
        assert!(
            matches!(result, Err(X402Error::RpcTimeout { ref method }) if method == "simulateTransaction"),
            "expected RpcTimeout for validate simulateTransaction, got {result:?}"
        );

        // 3. settle -> getAccount (implemented by the RPC client over
        // getLedgerEntries)
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.hang_method("getLedgerEntries");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            short_rpc_timeout_config(),
        )
        .expect("supported network");
        let result = bounded_call(facilitator.settle(&request)).await;
        // `settle` reports the timeout as a failed settlement, not as `Err`.
        assert!(
            matches!(&result, Ok(response) if !response.success
                && response.error_reason.as_deref() == Some("unexpected_settle_error")
                && response.detail.as_deref()
                    == Some("Stellar RPC call getAccount timed out")),
            "expected RpcTimeout for getAccount, got {result:?}"
        );

        // 4. settle -> simulateTransaction (settle simulates only the rebuilt
        //    transaction, issue #475)
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.hang_method("simulateTransaction");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            short_rpc_timeout_config(),
        )
        .expect("supported network");
        let result = bounded_call(facilitator.settle(&request)).await;
        // `settle` reports the timeout as a failed settlement, not as `Err`.
        assert!(
            matches!(&result, Ok(response) if !response.success
                && response.error_reason.as_deref() == Some("unexpected_settle_error")
                && response.detail.as_deref()
                    == Some("Stellar RPC call simulateTransaction timed out")),
            "expected RpcTimeout for settle simulateTransaction, got {result:?}"
        );

        // 5. settle -> sendTransaction / polling
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.hang_method("sendTransaction");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            short_rpc_timeout_config(),
        )
        .expect("supported network");
        let result = bounded_call(facilitator.settle(&request)).await;
        match result {
            Err(X402Error::SettlementUnknown {
                reason,
                transaction,
            }) => {
                assert!(
                    reason.contains("may have been submitted"),
                    "the pending-settlement wording must be carried, got {reason:?}"
                );
                assert!(
                    transaction.is_some_and(|hash| hash.len() == 64),
                    "a timed-out send must carry the hash it may have broadcast"
                );
            }
            other => panic!("expected SettlementUnknown for sendTransaction, got {other:?}"),
        }
    }

    /// Issue #415: a landed transaction reporting `"SUCCESS"` whose own
    /// result-meta events show a different transfer than the one verified
    /// before submission is a failed settlement, not a blind success, and
    /// the receipt still names the landed transaction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settle_rejects_a_landed_transaction_whose_events_dont_match() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let other_recipient = TestSigner::from_seed([0x44; 32]).address();
        rpc.set_landed_events(vec![transfer_event_xdr(
            &params.asset_contract,
            &params.payer,
            &other_recipient,
            params.amount,
        )]);
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");

        let response = facilitator
            .settle(&request)
            .await
            .expect("settle never errs");
        assert!(
            !response.success,
            "a mismatched landed transfer must not settle"
        );
        assert!(
            !response.transaction.is_empty(),
            "a mismatch must still carry the landed transaction's hash"
        );
        assert!(
            response
                .detail
                .as_deref()
                .is_some_and(|r| r.contains("does not show the expected transfer")),
            "got {:?}",
            response.detail
        );
        assert_eq!(
            response.error_reason.as_deref(),
            Some("settle_exact_stellar_transaction_failed")
        );
        assert_eq!(
            rpc.submitted_transactions().len(),
            1,
            "the transaction must still have been submitted before the landed check ran"
        );
    }

    // ── Issue #502 — tx_source_matches ───────────────────────────────────

    fn account_address(key_bytes: [u8; 32]) -> Address {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            key_bytes,
        ))))
    }

    #[test]
    fn tx_source_matches_plain_ed25519_matching_address() {
        let key = [0x11u8; 32];
        let address = account_address(key);
        let source = MuxedAccount::Ed25519(Uint256(key));
        assert!(
            tx_source_matches(&source, &address),
            "a plain Ed25519 source whose bytes equal the address must match"
        );
    }

    #[test]
    fn tx_source_matches_muxed_ed25519_matching_underlying_address() {
        let key = [0x22u8; 32];
        let address = account_address(key);
        let source = MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
            id: 999,
            ed25519: Uint256(key),
        });
        assert!(
            tx_source_matches(&source, &address),
            "a muxed Ed25519 source must match if the underlying ed25519 key equals the address, regardless of mux id"
        );
    }

    #[test]
    fn tx_source_matches_returns_false_for_different_key() {
        let key_a = [0x33u8; 32];
        let key_b = [0x44u8; 32];
        let address = account_address(key_a);
        let source = MuxedAccount::Ed25519(Uint256(key_b));
        assert!(
            !tx_source_matches(&source, &address),
            "a source whose key differs from the address must not match"
        );
    }

    #[test]
    fn tx_source_matches_returns_false_for_contract_address() {
        use stellar_xdr::{ContractId, Hash as XdrHash};
        let contract = ScAddress::Contract(ContractId(XdrHash([0xABu8; 32])));
        let source = MuxedAccount::Ed25519(Uint256([0xABu8; 32]));
        assert!(
            !tx_source_matches(&source, &contract),
            "a contract ScAddress must never match — only account addresses are valid payers"
        );
    }

    // Issue #474: the payload must echo the deal terms of paymentRequirements.
    async fn validate_with_mutated_accepted(mutate: impl Fn(&mut VerifyRequest)) -> X402Error {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let mut request = request_for(&params, &payer);
        mutate(&mut request);

        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");
        let err = facilitator
            .validate(&request)
            .await
            .expect_err("a mismatched accepted field must be rejected");
        assert!(
            rpc.methods().is_empty(),
            "a mismatched accepted field must fail before any RPC call"
        );
        err
    }

    fn assert_names_field(err: X402Error, field: &str) {
        match err {
            X402Error::Rejected { reason, .. } => assert!(
                reason.contains(&format!("payload.accepted.{field} ")),
                "error should name {field}, got: {reason}"
            ),
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validate_rejects_mismatched_accepted_amount() {
        let err = validate_with_mutated_accepted(|r| {
            r.payment_payload.accepted.amount = "9999999".to_string();
        })
        .await;
        assert_names_field(err, "amount");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validate_rejects_mismatched_accepted_asset() {
        let err = validate_with_mutated_accepted(|r| {
            r.payment_payload.accepted.asset =
                "CBQHNAXSI55GX43VMVNEFJEGJY654XUAAIEV65JYEIYYE3UXQF74ZE5R".to_string();
        })
        .await;
        assert_names_field(err, "asset");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validate_rejects_mismatched_accepted_pay_to() {
        let err = validate_with_mutated_accepted(|r| {
            r.payment_payload.accepted.pay_to =
                "GDIEVMRSOQV3JKZ2CNUL2RQV4TTNAISKW4NAC25PQUQKGMWJO6DTOAE7".to_string();
        })
        .await;
        assert_names_field(err, "payTo");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validate_rejects_mismatched_accepted_max_timeout_seconds() {
        let err = validate_with_mutated_accepted(|r| {
            r.payment_payload.accepted.max_timeout_seconds = 9999;
        })
        .await;
        assert_names_field(err, "maxTimeoutSeconds");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settlement_status_reports_confirmed_failed_and_pending() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let hash = "abababababababababababababababababababababababababababababababab";

        for (status, expect) in [
            ("SUCCESS", "settled"),
            ("FAILED", "failed"),
            ("NOT_FOUND", "pending"),
        ] {
            let rpc =
                MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
            rpc.set_transaction_status(status);
            let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
            let facilitator = Facilitator::new(
                &rpc_client,
                &facilitator_signer,
                NETWORK.to_string(),
                FacilitatorConfig::default(),
            )
            .expect("supported network");
            let result = facilitator
                .settlement_status("stellar:testnet", hash)
                .await
                .expect("status lookup");
            match (expect, result) {
                ("settled", SettlementStatus::Settled(r)) => {
                    assert!(r.success);
                    assert_eq!(r.transaction, hash);
                }
                ("failed", SettlementStatus::Failed(r)) => {
                    assert!(!r.success);
                    assert_eq!(r.transaction, hash);
                    assert_eq!(
                        r.error_reason.as_deref(),
                        Some("settle_exact_stellar_transaction_failed")
                    );
                }
                ("pending", SettlementStatus::Pending { transaction }) => {
                    assert_eq!(transaction, hash);
                }
                (expected, other) => panic!("expected {expected}, got {other:?}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settlement_status_rejects_unknown_network_and_malformed_hash() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            FacilitatorConfig::default(),
        )
        .expect("supported network");
        let unknown = facilitator
            .settlement_status("stellar:pubnet", &"ab".repeat(32))
            .await;
        assert!(matches!(unknown, Err(X402Error::UnsupportedNetwork { .. })));
        let malformed = facilitator
            .settlement_status("stellar:testnet", "not-a-hash")
            .await;
        assert!(matches!(
            malformed,
            Err(X402Error::InvalidPaymentPayload { .. })
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settle_polling_timeout_is_pending_with_the_transaction_hash() {
        let facilitator_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address());
        let request = request_for(&params, &payer);
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM, 100, events_for(&params)).await;
        rpc.hang_method("getTransaction");
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let facilitator = Facilitator::new(
            &rpc_client,
            &facilitator_signer,
            NETWORK.to_string(),
            // Polling is bounded by the settlement window, not rpc_timeout.
            FacilitatorConfig {
                settle_timeout_seconds: 1,
                ..short_rpc_timeout_config()
            },
        )
        .expect("supported network");
        let result = bounded_call(facilitator.settle(&request)).await;
        match result {
            Err(X402Error::SettlementUnknown { transaction, .. }) => {
                assert!(transaction.is_some_and(|hash| hash.len() == 64));
            }
            other => panic!("expected SettlementUnknown carrying a hash, got {other:?}"),
        }
    }
}
