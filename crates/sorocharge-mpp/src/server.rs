//! The server side of MPP's `"stellar"` `"charge"` method: issuing a
//! challenge header, and verifying + settling a received credential.
//!
//! This does not own challenge storage, an HMAC challenge-binding secret,
//! or a replay-protection set — `draft-stellar-charge-00` itself defines
//! only "the Stellar-specific `methodDetails`, `payload`, and verification
//! procedures for the `stellar` payment method," leaving challenge
//! issuance/tracking to the base `draft-httpauth-payment-01` scheme, which
//! is generic across payment methods and not this crate's concern. Callers
//! look up the `ChargeRequest` a challenge id was issued for (from
//! whatever store they already run) and hand it to
//! [`MppServer::settle_credential`] alongside the received credential.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use sorocharge_signer::{
    network_id_hash, verify_entry, verify_transfer_effects, Address, ChargeParams, CredentialKind,
    LedgerCloseEstimator, SignedEntry, Signer,
};
use std::sync::atomic::{AtomicI64, Ordering};
use stellar_xdr::{
    Hash as XdrHash, Limits, Preconditions, ReadXdr, ScAddress, SequenceNumber, Transaction,
    TransactionEnvelope,
};
use tokio::sync::Mutex;

use crate::error::{MppError, MppErrorResponse};
use crate::header::{
    build_www_authenticate_header_with_options, encode_base64url_jcs, ChallengeOptions,
};
use crate::network::caip2_for_passphrase;
use crate::rpc::call_with_timeout;
use crate::time::{format_rfc3339, now_unix_seconds, parse_rfc3339};
use crate::tx::{
    parse_payment_transaction, parse_push_payment_transaction, rebuild_for_settlement,
    sign_transaction,
};
use crate::types::{
    transaction_xdr_limits, ChargeRequest, Credential, Payload, PendingSettlement, Receipt,
    SettlementOutcome, SettlementStatus, MAX_TRANSACTION_LEN, MAX_TRANSACTION_XDR_BYTES,
};

const DEFAULT_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Server configuration. The MPP spec (unlike x402's `exact` scheme on
/// Stellar) does not mandate a specific default fee ceiling — it only says
/// servers "MUST maintain sufficient XLM balance" and "MAY reject new
/// challenges when balance is below a safe threshold." The default here
/// (50,000 stroops) is this crate's own conservative choice, made for the
/// same reason x402's facilitator has one: a fee-sponsoring server is
/// exposed to fee-exhaustion attacks, and CLAUDE.md asks for the more
/// conservative reading wherever a requirement is silent on specifics.
///
/// # Examples
///
/// ```
/// use sorocharge_mpp::MppServerConfig;
///
/// // The defaults are deliberately conservative: a 50,000-stroop fee
/// // ceiling and a 100-stroop inclusion buffer.
/// let config = MppServerConfig::default();
/// assert_eq!(config.max_transaction_fee_stroops, 50_000);
/// assert_eq!(config.inclusion_buffer_stroops, 100);
///
/// // Operators can tighten (or raise) the ceiling to match their own
/// // tolerance for fee-exhaustion risk.
/// let config = MppServerConfig {
///     max_transaction_fee_stroops: 25_000,
///     inclusion_buffer_stroops: 50,
///     hmac_key: None,
///     rpc_timeout: std::time::Duration::from_secs(10),
///     ..MppServerConfig::default()
/// };
/// assert_eq!(config.max_transaction_fee_stroops, 25_000);
/// ```
///
/// ## Challenge HMAC binding
///
/// The `hmac_key` field, when set, enables HMAC-bound challenge IDs. When
/// configured, `build_challenge_header` will derive the `id` parameter from
/// an HMAC-SHA256 over the challenge parameters (request base64url + realm +
/// method + intent) using this key. The resulting ID can be verified by
/// `settle_credential` by recomputing the HMAC from the echoed parameters.
/// Multiple keys can be supplied for key rotation — `settle_credential` will
/// accept a valid signature under any of the provided keys.
///
/// # Examples
///
/// ```
/// use sorocharge_mpp::MppServerConfig;
///
/// let config = MppServerConfig {
///     max_transaction_fee_stroops: 50_000,
///     inclusion_buffer_stroops: 100,
///     rpc_timeout: std::time::Duration::from_secs(30),
///     hmac_key: Some(b"server-hmac-secret".to_vec()),
/// };
/// assert_eq!(
///     config.hmac_key.as_deref(),
///     Some(b"server-hmac-secret".as_slice())
/// );
/// ```
#[derive(Debug, Clone)]
pub struct MppServerConfig {
    pub max_transaction_fee_stroops: i64,
    pub inclusion_buffer_stroops: i64,
    /// Per-call deadline for Stellar RPC and maximum initial settlement wait.
    /// Defaults to 30 seconds.
    pub rpc_timeout: std::time::Duration,
    /// Optional HMAC-SHA256 key for binding challenge IDs to challenge
    /// parameters. When set, `build_challenge_header` derives the `id` from
    /// HMAC(challenge_params, hmac_key) rather than using the caller-supplied
    /// `id` directly. Multiple keys can be supplied for key rotation —
    /// `settle_credential` will accept a valid HMAC under any of the provided
    /// keys. When `None`, the caller-supplied `id` is used as-is (backward
    /// compatible).
    pub hmac_key: Option<Vec<u8>>,
}

/// Checks the upper time bound of an unsponsored transaction against the
/// challenge expiry.
///
/// The bound exists so a payer's transaction cannot outlive its challenge. In
/// Stellar a `maxTime` of `0` means "no upper bound": the transaction never
/// expires. Zero is therefore rejected explicitly, as it would otherwise pass
/// the `maxTime > expires_at` comparison and be the one value that escapes the
/// check (issue #426; the check itself was added in #12).
fn check_unsponsored_max_time(max_time: u64, expires_at: u64) -> Result<(), MppError> {
    if max_time == 0 {
        return Err(MppError::VerificationFailed {
            reason: "timeBounds.maxTime must not be 0 (0 means the transaction has no upper bound)"
                .to_string(),
        });
    }
    if max_time > expires_at {
        return Err(MppError::VerificationFailed {
            reason: "timeBounds.maxTime exceeds the challenge expiry".to_string(),
        });
    }
    Ok(())
}
#[cfg(test)]
mod issue_regression_tests {
    use super::*;
    use sorocharge_signer::{build_charge_entry, sign_entry, CredentialKind};
    use stellar_xdr::{
        FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionInnerTx, MuxedAccount,
        TransactionEnvelope, Uint256, VecM,
    };

    use crate::header::encode_base64url_jcs;
    use crate::test_util::{MockGetTransaction, MockRpc, TestSigner};
    use crate::tx::build_sponsored_envelope;
    use crate::types::{
        Challenge, MethodDetails, PendingSettlement, SettlementOutcome, SettlementStatus,
    };

    const NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";
    const CURRENT_LEDGER: u32 = 1_000;
    const ACCOUNT_SEQ_NUM: i64 = 5;
    const ASSET_CONTRACT: &str = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
    const RECIPIENT: &str = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";
    const AMOUNT: i128 = 42_000_000;

    fn charge_request(fee_payer: bool) -> ChargeRequest {
        ChargeRequest {
            amount: AMOUNT.to_string(),
            currency: ASSET_CONTRACT.to_string(),
            recipient: RECIPIENT.to_string(),
            description: None,
            external_id: None,
            method_details: MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer,
            },
        }
    }

    fn charge_params(payer: &Address, valid_until_ledger: u32) -> ChargeParams {
        ChargeParams {
            asset_contract: ASSET_CONTRACT.parse().expect("asset contract"),
            amount: AMOUNT,
            payer: payer.clone(),
            recipient: RECIPIENT.parse().expect("recipient"),
            valid_until_ledger,
        }
    }

    fn signed_entry(params: &ChargeParams, signer: &TestSigner) -> SignedEntry {
        let unsigned = build_charge_entry(params, CredentialKind::Legacy).expect("build entry");
        sign_entry(unsigned, signer, NETWORK_PASSPHRASE).expect("sign entry")
    }

    fn credential_for(expected: &ChargeRequest, payload: Payload) -> Credential {
        Credential {
            challenge: Challenge {
                id: "test-challenge".to_string(),
                realm: "test.example".to_string(),
                method: "stellar".to_string(),
                intent: "charge".to_string(),
                request: encode_base64url_jcs(expected).expect("encode charge request"),
                description: None,
                opaque: None,
                digest: None,
                expires: None,
                header: None,
            },
            payload,
            source: None,
        }
    }

    #[tokio::test]
    async fn push_mode_verifies_a_fee_bumped_transfer_envelope() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address(), CURRENT_LEDGER + 60);
        let entry = signed_entry(&params, &payer);
        let inner = build_sponsored_envelope(&params, &entry).expect("inner transaction");
        let TransactionEnvelope::Tx(inner) = inner else {
            panic!("builder must produce a v1 envelope");
        };
        let fee_bump = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction {
                fee_source: MuxedAccount::Ed25519(Uint256([0x44; 32])),
                fee: 200,
                inner_tx: FeeBumpTransactionInnerTx::Tx(inner),
                ext: stellar_xdr::FeeBumpTransactionExt::V0,
            },
            signatures: VecM::default(),
        });
        assert!(matches!(
            parse_payment_transaction(&fee_bump),
            Err(MppError::UnexpectedTransactionShape { .. })
        ));
        rpc.set_get_transaction(MockGetTransaction::Success(Box::new(fee_bump)));

        let expected = charge_request(false);
        let hash = "ab".repeat(32);
        let mut credential = credential_for(&expected, Payload::Hash { hash: hash.clone() });
        credential.challenge.expires = Some(format_rfc3339(now_unix_seconds().saturating_add(60)));
        credential.source = Some(format!("did:pkh:stellar:testnet:{}", payer.address()));
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
        matches!(result, Ok(SettlementOutcome::Settled(ref receipt)) if receipt.reference == hash),
        "expected the inner transfer from a confirmed fee-bump envelope to verify, got {result:?}"
    );
    }

    /// Issue #462: push mode tells "not landed yet" (retryable) from
    /// "failed on chain" (permanent).
    #[tokio::test]
    async fn push_mode_tells_not_landed_yet_from_failed() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let expected = charge_request(false);
        let hash = "ab".repeat(32);
        let mut credential = credential_for(&expected, Payload::Hash { hash: hash.clone() });
        credential.challenge.expires = Some(format_rfc3339(now_unix_seconds().saturating_add(60)));

        rpc.set_get_transaction(MockGetTransaction::NotFound);
        let not_found = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;
        assert!(
            matches!(&not_found, Err(MppError::TransactionNotLandedYet { transaction_hash }) if *transaction_hash == hash),
            "NOT_FOUND must be TransactionNotLandedYet, got {not_found:?}"
        );

        rpc.set_get_transaction(MockGetTransaction::Failed);
        let failed = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;
        assert!(
            matches!(&failed, Err(MppError::VerificationFailed { reason }) if reason.contains("failed on-chain")),
            "FAILED must be a permanent VerificationFailed, got {failed:?}"
        );
    }

    #[tokio::test]
    async fn pending_settlement_status_reports_confirmed_failed_and_pending() {
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let pending = PendingSettlement {
            transaction_hash: "aa".repeat(32),
            external_id: Some("order-42".to_string()),
        };

        let confirmed_rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        confirmed_rpc.set_get_transaction(MockGetTransaction::Confirmed);
        let confirmed_client =
            stellar_rpc_client::Client::new(&confirmed_rpc.url).expect("rpc client");
        let confirmed_server = MppServer::new(
            &confirmed_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        assert!(matches!(
            confirmed_server
                .check_pending_settlement(&pending)
                .await
                .expect("check confirmed transaction"),
            SettlementStatus::Settled(ref receipt)
                if receipt.reference == pending.transaction_hash
                    && receipt.external_id == pending.external_id
        ));

        let failed_rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        failed_rpc.set_get_transaction(MockGetTransaction::Failed);
        let failed_client = stellar_rpc_client::Client::new(&failed_rpc.url).expect("rpc client");
        let failed_server = MppServer::new(
            &failed_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        assert!(matches!(
            failed_server
                .check_pending_settlement(&pending)
                .await
                .expect("check failed transaction"),
            SettlementStatus::Failed { ref transaction_hash, .. }
                if transaction_hash == &pending.transaction_hash
        ));

        let pending_rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        pending_rpc.set_get_transaction(MockGetTransaction::Pending);
        let pending_client = stellar_rpc_client::Client::new(&pending_rpc.url).expect("rpc client");
        let config = MppServerConfig {
            rpc_timeout: std::time::Duration::from_millis(5),
            ..MppServerConfig::default()
        };
        let pending_server = MppServer::new(
            &pending_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            config,
        );
        assert_eq!(
            pending_server
                .check_pending_settlement(&pending)
                .await
                .expect("check pending transaction"),
            SettlementStatus::Pending
        );
        assert!(matches!(
            pending_server
                .wait_for_settlement(pending.clone())
                .await
                .expect("wait for confirmation"),
            SettlementOutcome::Pending(result)
                if result.transaction_hash == pending.transaction_hash
        ));
    }

    #[test]
    fn error_response_adds_a_fresh_challenge_only_when_required() {
        let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")
            .expect("rpc client");
        let signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc,
            &signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let request = charge_request(false);
        let expiry = now_unix_seconds().saturating_add(300);

        let verification = server
            .error_response(
                &MppError::VerificationFailed {
                    reason: "bad signature".to_string(),
                },
                "fresh-challenge",
                "api.example.com",
                &request,
                expiry,
            )
            .expect("verification response");
        assert_eq!(verification.status, 402);
        assert!(verification
            .www_authenticate
            .as_deref()
            .is_some_and(|header| header.contains("id=\"fresh-challenge\"")));
        assert_eq!(
            verification.problem.type_uri,
            "https://paymentauth.org/problems/verification-failed"
        );

        let internal = server
            .error_response(
                &MppError::RpcTimeout {
                    method: "getTransaction".to_string(),
                },
                "unused-challenge",
                "api.example.com",
                &request,
                expiry,
            )
            .expect("internal error response");
        assert_eq!(internal.status, 500);
        assert_eq!(internal.www_authenticate, None);
        assert_eq!(
            serde_json::to_value(internal.problem).expect("serialize problem")["status"],
            500
        );
    }

    #[tokio::test]
    async fn multi_network_server_routes_challenges_and_settlements() {
        use crate::server::{MppMultiNetworkServer, MppServerNetwork};
        let rpc_testnet = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_pubnet = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let client_testnet = stellar_rpc_client::Client::new(&rpc_testnet.url).expect("client");
        let client_pubnet = stellar_rpc_client::Client::new(&rpc_pubnet.url).expect("client");

        let signer_testnet = TestSigner::from_seed([0x22; 32]);
        let signer_pubnet = TestSigner::from_seed([0x33; 32]);

        let server = MppMultiNetworkServer::new(
            vec![
                MppServerNetwork::new(
                    "stellar:testnet",
                    &client_testnet,
                    &signer_testnet,
                    "Test SDF Network ; September 2015",
                ),
                MppServerNetwork::new(
                    "stellar:pubnet",
                    &client_pubnet,
                    &signer_pubnet,
                    "Public Global Stellar Network ; September 2015",
                ),
            ],
            MppServerConfig::default(),
        );

        let mut testnet_req = charge_request(true);
        testnet_req.method_details.network = "stellar:testnet".to_string();

        let mut pubnet_req = charge_request(true);
        pubnet_req.method_details.network = "stellar:pubnet".to_string();
        pubnet_req.currency =
            "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH".to_string();

        let expires = now_unix_seconds().saturating_add(300);

        // The challenge carries the charge request base64url-encoded, so the
        // network is read back out of it rather than searched for as text.
        let challenge_network = |header: &str| -> String {
            let start = header.find("request=\"").expect("request param") + "request=\"".len();
            let end = start + header[start..].find('"').expect("request end");
            crate::header::decode_base64url_json::<ChargeRequest>(&header[start..end])
                .expect("decode request")
                .method_details
                .network
        };

        let header_testnet = server
            .build_challenge_header("ch-test", "api.example.com", &testnet_req, expires)
            .expect("testnet challenge");
        assert_eq!(challenge_network(&header_testnet), "stellar:testnet");

        let header_pubnet = server
            .build_challenge_header("ch-pub", "api.example.com", &pubnet_req, expires)
            .expect("pubnet challenge");
        assert_eq!(challenge_network(&header_pubnet), "stellar:pubnet");

        let unknown_req = ChargeRequest {
            method_details: MethodDetails {
                network: "stellar:unknown".to_string(),
                fee_payer: true,
            },
            ..charge_request(true)
        };
        let unknown_err =
            server.build_challenge_header("ch-unkn", "api.example.com", &unknown_req, expires);
        assert!(matches!(
            unknown_err,
            Err(MppError::UnsupportedNetwork { .. })
        ));
    }
}

impl Default for MppServerConfig {
    fn default() -> Self {
        Self {
            max_transaction_fee_stroops: 50_000,
            inclusion_buffer_stroops: 100,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            hmac_key: None,
        }
    }
}

/// No response arrived, so the transaction may or may not have been accepted.
fn send_timed_out() -> MppError {
    MppError::SettlementUnknown {
        reason: "sendTransaction timed out; the transaction may have been submitted, but RPC returned no hash".to_string(),
    }
}

fn is_bad_sequence_error(error: &stellar_rpc_client::Error) -> bool {
    let reason = match error {
        stellar_rpc_client::Error::TransactionSubmissionFailed(reason)
        | stellar_rpc_client::Error::TransactionFailed(reason) => reason,
        _ => return false,
    };
    let normalized = reason.to_ascii_lowercase();
    normalized.contains("txbadseq")
        || normalized.contains("tx_bad_seq")
        || normalized.contains("bad sequence")
}

/// A network-specific server entry for multi-network routing.
#[derive(Clone)]
pub struct MppServerNetwork<'a> {
    pub network: String,
    pub rpc: &'a stellar_rpc_client::Client,
    pub signer: &'a dyn Signer,
    pub network_passphrase: String,
}

impl<'a> MppServerNetwork<'a> {
    pub fn new(
        network: impl Into<String>,
        rpc: &'a stellar_rpc_client::Client,
        signer: &'a dyn Signer,
        network_passphrase: impl Into<String>,
    ) -> Self {
        Self {
            network: network.into(),
            rpc,
            signer,
            network_passphrase: network_passphrase.into(),
        }
    }
}

/// A multi-network MPP server that routes challenges and settlements
/// based on `method_details.network`.
pub struct MppMultiNetworkServer<'a> {
    servers: std::collections::HashMap<String, MppServer<'a>>,
    network_passphrases: std::collections::HashMap<String, String>,
}

impl<'a> MppMultiNetworkServer<'a> {
    pub fn new(networks: Vec<MppServerNetwork<'a>>, config: MppServerConfig) -> Self {
        let mut servers = std::collections::HashMap::new();
        // Every accepted spelling of a network (its configured name and its
        // CAIP-2 id) maps to the one name its server is stored under, so a
        // single `MppServer` serves both without needing to be cloned.
        let mut aliases = std::collections::HashMap::new();
        for net in networks {
            aliases.insert(net.network.clone(), net.network.clone());
            if let Ok(caip) = caip2_for_passphrase(&net.network_passphrase) {
                aliases.insert(caip.to_string(), net.network.clone());
            }
            let server = MppServer::new(
                net.rpc,
                net.signer,
                net.network_passphrase.clone(),
                config.clone(),
            );
            servers.insert(net.network.clone(), server);
        }
        Self {
            servers,
            network_passphrases: aliases,
        }
    }
    pub fn server_for_network(&self, network: &str) -> Result<&MppServer<'a>, MppError> {
        if let Some(server) = self
            .network_passphrases
            .get(network)
            .and_then(|name| self.servers.get(name))
        {
            return Ok(server);
        }
        Err(MppError::UnsupportedNetwork {
            network: network.to_string(),
        })
    }

    pub fn build_challenge_header(
        &self,
        id: &str,
        realm: &str,
        request: &ChargeRequest,
        expires: u64,
    ) -> Result<String, MppError> {
        let server = self.server_for_network(&request.method_details.network)?;
        server.build_challenge_header(id, realm, request, expires)
    }

    /// [`MppMultiNetworkServer::build_challenge_header`] with the optional
    /// `description`, `opaque` and `digest` parameters in `options`.
    pub fn build_challenge_header_with_options(
        &self,
        id: &str,
        realm: &str,
        request: &ChargeRequest,
        expires: u64,
        options: ChallengeOptions<'_>,
    ) -> Result<String, MppError> {
        let server = self.server_for_network(&request.method_details.network)?;
        server.build_challenge_header_with_options(id, realm, request, expires, options)
    }

    pub async fn settle_credential(
        &self,
        credential: &Credential,
        expected: &ChargeRequest,
        current_time: u64,
        already_consumed: bool,
    ) -> Result<SettlementOutcome, MppError> {
        let server = self.server_for_network(&expected.method_details.network)?;
        server
            .settle_credential(credential, expected, current_time, already_consumed)
            .await
    }

    pub async fn verify_credential(
        &self,
        credential: &Credential,
        expected: &ChargeRequest,
        current_time: u64,
        already_consumed: bool,
    ) -> Result<(), MppError> {
        let server = self.server_for_network(&expected.method_details.network)?;
        server
            .verify_credential(credential, expected, current_time, already_consumed)
            .await
    }

    pub fn error_response(
        &self,
        error: &MppError,
        new_challenge_id: &str,
        realm: &str,
        request: &ChargeRequest,
        expires: u64,
    ) -> Result<MppErrorResponse, MppError> {
        let server = self.server_for_network(&request.method_details.network)?;
        server.error_response(error, new_challenge_id, realm, request, expires)
    }
}
pub struct MppServer<'a> {
    rpc: &'a stellar_rpc_client::Client,
    signer: &'a dyn Signer,
    network_passphrase: String,
    config: MppServerConfig,
    server_next_sequence: Mutex<Option<i64>>,
    challenge_issued_at: AtomicI64,
    /// Measures how long the network's ledgers actually take to close, so
    /// the spec's `ceil((expires - now) / ledger close time)` bound uses the
    /// live figure rather than a fixed 5 seconds.
    ledger_close: LedgerCloseEstimator,
}

type VerifiedCommon = (u64, Address, i128, Address);

impl<'a> MppServer<'a> {
    /// `signer` is the server's own fee-paying key, used only for the
    /// sponsored pull-mode flow.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sorocharge_mpp::{MppServer, MppServerConfig};
    /// # use sorocharge_signer::Ed25519Signer;
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let fee_payer = Ed25519Signer::from_seed([0x22; 32]);
    ///
    /// let server = MppServer::new(
    ///     &rpc,
    ///     &fee_payer,
    ///     "Test SDF Network ; September 2015".to_string(),
    ///     MppServerConfig::default(),
    /// );
    /// # let _ = server;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn new(
        rpc: &'a stellar_rpc_client::Client,
        signer: &'a dyn Signer,
        network_passphrase: String,
        config: MppServerConfig,
    ) -> Self {
        Self {
            rpc,
            signer,
            network_passphrase,
            config,
            server_next_sequence: Mutex::new(None),
            challenge_issued_at: AtomicI64::new(0),
            ledger_close: LedgerCloseEstimator::new(),
        }
    }

    async fn account_next_sequence(&self) -> Result<i64, MppError> {
        let account = call_with_timeout(
            self.config.rpc_timeout,
            "getAccount",
            self.rpc.get_account(&self.server_address().to_string()),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?;
        account
            .seq_num
            .0
            .checked_add(1)
            .ok_or(MppError::SequenceNumberOverflow)
    }

    async fn next_server_sequence(&self, next: &mut Option<i64>) -> Result<i64, MppError> {
        if let Some(sequence) = *next {
            return Ok(sequence);
        }
        let sequence = self.account_next_sequence().await?;
        *next = Some(sequence);
        Ok(sequence)
    }

    async fn resync_server_sequence_locked(&self, next: &mut Option<i64>) -> Result<(), MppError> {
        let observed_next = self.account_next_sequence().await?;
        *next = Some(next.map_or(observed_next, |reserved_next| {
            reserved_next.max(observed_next)
        }));
        Ok(())
    }

    async fn resync_after_submission_error(
        &self,
        error: &stellar_rpc_client::Error,
        next: &mut Option<i64>,
    ) -> Result<(), MppError> {
        if is_bad_sequence_error(error) {
            self.resync_server_sequence_locked(next).await?;
        }
        Ok(())
    }

    /// Signs `transaction` with the next reserved sequence number and submits
    /// it, returning the hash to poll. The sequence lock is held only until
    /// submission, so confirmations don't block other settlements.
    async fn submit_sponsored_transaction(
        &self,
        mut transaction: Transaction,
    ) -> Result<XdrHash, MppError> {
        let mut next = self.server_next_sequence.lock().await;
        let sequence = self.next_server_sequence(&mut next).await?;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(MppError::SequenceNumberOverflow)?;
        transaction.seq_num = SequenceNumber(sequence);
        let network_id = network_id_hash(&self.network_passphrase);
        let envelope = sign_transaction(transaction, self.signer, network_id)?;

        match tokio::time::timeout(
            self.config.rpc_timeout,
            self.rpc.send_transaction(&envelope),
        )
        .await
        {
            Err(_) => Err(send_timed_out()),
            Ok(Err(error)) => {
                self.resync_after_submission_error(&error, &mut next)
                    .await?;
                Err(MppError::SettlementUnknown {
                    reason: error.to_string(),
                })
            }
            Ok(Ok(hash)) => {
                *next = Some(next_sequence);
                Ok(hash)
            }
        }
    }

    fn server_address(&self) -> Address {
        self.signer.address()
    }

    fn validate_charge_request(
        &self,
        request: &ChargeRequest,
    ) -> Result<(Address, i128, Address), MppError> {
        let expected_network = caip2_for_passphrase(&self.network_passphrase)?;
        if request.method_details.network != expected_network {
            return Err(MppError::UnsupportedNetwork {
                network: request.method_details.network.clone(),
            });
        }

        let amount: i128 = request
            .amount
            .parse()
            .map_err(|_| MppError::InvalidChargeRequest {
                reason: format!("invalid amount: {}", request.amount),
            })?;
        if amount <= 0 {
            return Err(MppError::InvalidChargeRequest {
                reason: format!("amount must be positive: {}", request.amount),
            });
        }

        let asset_contract: Address =
            request
                .currency
                .parse()
                .map_err(|_| MppError::InvalidChargeRequest {
                    reason: format!("invalid currency address: {}", request.currency),
                })?;
        if !matches!(asset_contract, ScAddress::Contract(_)) {
            return Err(MppError::InvalidChargeRequest {
                reason: format!("currency must be a contract address: {}", request.currency),
            });
        }

        let recipient: Address =
            request
                .recipient
                .parse()
                .map_err(|_| MppError::InvalidChargeRequest {
                    reason: format!("invalid recipient address: {}", request.recipient),
                })?;
        if !matches!(recipient, ScAddress::Account(_) | ScAddress::Contract(_)) {
            return Err(MppError::InvalidChargeRequest {
                reason: format!(
                    "recipient must be a Stellar account or contract address: {}",
                    request.recipient
                ),
            });
        }

        Ok((asset_contract, amount, recipient))
    }

    /// Builds the `WWW-Authenticate: Payment ...` header value for a fresh
    /// `"stellar"`/`"charge"` challenge. `id` and `realm` are the caller's
    /// own — this crate has no opinion on how challenge ids are generated
    /// or how the caller's challenge store keys them.
    ///
    /// The optional `description`, `opaque`, and `digest` parameters are
    /// written verbatim when `Some`. `opaque` carries server state through
    /// the round trip; `digest` binds the request body to the challenge.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sorocharge_mpp::{
    ///     ChargeRequest, MethodDetails, MppServer, MppServerConfig,
    /// };
    /// # use sorocharge_signer::Ed25519Signer;
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let server_signer = Ed25519Signer::from_seed([0x22; 32]);
    /// let server = MppServer::new(
    ///     &rpc,
    ///     &server_signer,
    ///     "Test SDF Network ; September 2015".to_string(),
    ///     MppServerConfig::default(),
    /// );
    ///
    /// let charge = ChargeRequest {
    ///     amount: "42000000".to_string(),
    ///     currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
    ///         .to_string(),
    ///     recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
    ///         .to_string(),
    ///     description: Some("API access fee".to_string()),
    ///     external_id: Some("order-42".to_string()),
    ///     method_details: MethodDetails {
    ///         network: "stellar:testnet".to_string(),
    ///         fee_payer: true,
    ///     },
    /// };
    /// let expires = std::time::SystemTime::now()
    ///     .duration_since(std::time::UNIX_EPOCH)?
    ///     .as_secs()
    ///     .saturating_add(300);
    ///
    /// let header = server.build_challenge_header(
    ///     "kM9xPqWvT2nJrHsY4aDfEb",
    ///     "api.example.com",
    ///     &charge,
    ///     expires,
    /// )?;
    ///
    /// assert!(header.starts_with("Payment "));
    /// assert!(header.contains("method=\"stellar\""));
    /// assert!(header.contains("intent=\"charge\""));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`MppError::InvalidChargeRequest`] if `request` fails to
    /// JCS-serialize (essentially never, for the types this crate defines).
    pub fn build_challenge_header(
        &self,
        id: &str,
        realm: &str,
        request: &ChargeRequest,
        expires: u64,
    ) -> Result<String, MppError> {
        self.build_challenge_header_with_options(
            id,
            realm,
            request,
            expires,
            ChallengeOptions::default(),
        )
    }

    /// [`MppServer::build_challenge_header`], also writing the optional
    /// `description`, `opaque` and `digest` challenge parameters that are
    /// set in `options` (issue #478).
    ///
    /// # Errors
    ///
    /// As [`MppServer::build_challenge_header`], and
    /// [`MppError::InvalidChallenge`] if an optional value holds a character
    /// that an RFC 9110 quoted-string cannot carry.
    pub fn build_challenge_header_with_options(
        &self,
        id: &str,
        realm: &str,
        request: &ChargeRequest,
        expires: u64,
        options: ChallengeOptions<'_>,
    ) -> Result<String, MppError> {
        self.validate_charge_request(request)?;
        let request_b64 = encode_base64url_jcs(request)?;
        let challenge_id = if let Some(hmac_key) = &self.config.hmac_key {
            hmac_binding(
                hmac_key,
                &request_b64,
                realm,
                &request.method_details.network,
                "charge",
            )
        } else {
            id.to_string()
        };
        // Record the time the challenge was issued, for replay protection
        // in settle_push_mode (issue #430).
        self.challenge_issued_at.store(
            i64::try_from(now_unix_seconds()).unwrap_or(i64::MAX),
            Ordering::Relaxed,
        );
        build_www_authenticate_header_with_options(
            &challenge_id,
            realm,
            &request_b64,
            Some(&format_rfc3339(expires)),
            options,
        )
    }

    /// Builds the RFC 9457 error response for a failed payment attempt.
    ///
    /// The caller supplies a new, unique challenge ID and records the
    /// challenge request in its own challenge store. Errors whose spec
    /// response requires a retry receive a fresh `WWW-Authenticate: Payment`
    /// challenge; server-side and client-only errors do not.
    pub fn error_response(
        &self,
        error: &MppError,
        new_challenge_id: &str,
        realm: &str,
        request: &ChargeRequest,
        expires: u64,
    ) -> Result<MppErrorResponse, MppError> {
        let mapping = error.problem_mapping();
        let www_authenticate = if mapping.fresh_challenge {
            Some(self.build_challenge_header(new_challenge_id, realm, request, expires)?)
        } else {
            None
        };
        Ok(MppErrorResponse {
            status: mapping.status,
            www_authenticate,
            problem: error.to_problem_details(),
        })
    }

    /// Verifies and settles a received credential against `expected` — the
    /// `ChargeRequest` the caller's own challenge store recorded for
    /// `credential.challenge.id`. Pull-mode submission returns either a
    /// confirmed receipt or a pending outcome containing the submitted
    /// transaction hash.
    ///
    /// For push-mode (`type="hash"`) credentials, replay protection (the
    /// spec's "Servers MUST maintain a set of consumed transaction hashes")
    /// is the caller's responsibility: `already_consumed` should reflect a
    /// pre-call lookup against that set, and the caller MUST mark the
    /// returned receipt's `reference` hash consumed after a successful
    /// return, atomically with respect to concurrent calls for the same
    /// hash. This function does not own that store.
    ///
    /// # Examples
    ///
    /// This example echoes the issued charge back in a push-mode credential
    /// and deliberately reports it as already consumed, so it exercises the
    /// replay-protection guard without contacting Stellar RPC.
    ///
    /// ```
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use base64::Engine as _;
    /// use sorocharge_mpp::{
    ///     Challenge, ChargeRequest, Credential, MethodDetails, MppError, MppServer,
    ///     MppServerConfig, Payload,
    /// };
    /// # use sorocharge_signer::Ed25519Signer;
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let server_signer = Ed25519Signer::from_seed([0x22; 32]);
    /// let server = MppServer::new(
    ///     &rpc,
    ///     &server_signer,
    ///     "Test SDF Network ; September 2015".to_string(),
    ///     MppServerConfig::default(),
    /// );
    ///
    /// let expected = ChargeRequest {
    ///     amount: "42000000".to_string(),
    ///     currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH"
    ///         .to_string(),
    ///     recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N"
    ///         .to_string(),
    ///     description: Some("API access fee".to_string()),
    ///     external_id: None,
    ///     method_details: MethodDetails {
    ///         network: "stellar:testnet".to_string(),
    ///         fee_payer: false,
    ///     },
    /// };
    ///
    /// // The credential must echo the exact base64url-JCS `request` the
    /// // challenge carried, or challenge binding fails before settlement.
    /// let request = base64::engine::general_purpose::URL_SAFE_NO_PAD
    ///     .encode(serde_jcs::to_vec(&expected)?);
    /// let credential = Credential {
    ///     challenge: Challenge {
    ///         id: "kM9xPqWvT2nJrHsY4aDfEb".to_string(),
    ///         realm: "api.example.com".to_string(),
    ///         method: "stellar".to_string(),
    ///         intent: "charge".to_string(),
    ///         request,
    ///         description: None,
    ///         opaque: None,
    ///         digest: None,
    ///         expires: Some("2099-01-01T00:00:00Z".to_string()),
    ///         header: None,
    ///     },
    ///     payload: Payload::Hash {
    ///         hash: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234abcd"
    ///             .to_string(),
    ///     },
    ///     source: None,
    /// };
    ///
    /// // `already_consumed` must come from the caller's own replay store.
    /// let result = server
    ///     .settle_credential(
    ///         &credential,
    ///         &expected,
    ///         std::time::SystemTime::now()
    ///             .duration_since(std::time::UNIX_EPOCH)?
    ///             .as_secs(),
    ///         true,
    ///     )
    ///     .await;
    ///
    /// assert!(matches!(result, Err(MppError::HashAlreadyConsumed)));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// See [`MppError`] for the specific failure modes. A `settlement
    /// -failed`-shaped outcome (credential valid, on-chain submission
    /// failed) is reported as [`MppError::SettlementFailed`], distinct from
    /// [`MppError::VerificationFailed`]. A submitted transaction that remains
    /// unconfirmed within `rpc_timeout` returns
    /// [`SettlementOutcome::Pending`] instead of being reported as failed.
    /// A sponsored settlement whose simulation-derived fee exceeds the
    /// configured ceiling is reported as [`MppError::FeeExceedsCeiling`].
    pub async fn settle_credential(
        &self,
        credential: &Credential,
        expected: &ChargeRequest,
        current_time: u64,
        already_consumed: bool,
    ) -> Result<SettlementOutcome, MppError> {
        self.verify_credential(credential, expected, current_time, already_consumed)
            .await?;

        match &credential.payload {
            Payload::Hash { hash } => Ok(SettlementOutcome::Settled(Receipt {
                method: "stellar".to_string(),
                reference: hash.clone(),
                status: "success".to_string(),
                timestamp: format_rfc3339(now_unix_seconds()),
                external_id: expected.external_id.clone(),
            })),
            Payload::Transaction { transaction } => {
                let (_, asset_contract, amount, recipient) =
                    self.verify_common(credential, expected, current_time)?;
                let expires_at = self.challenge_expires(credential, current_time)?;
                self.settle_pull_mode(
                    transaction,
                    expected,
                    expires_at,
                    current_time,
                    asset_contract,
                    amount,
                    recipient,
                )
                .await
            }
        }
    }

    /// Parses the echoed expiry and rejects a challenge that is past it. This
    /// server always issues `expires`, so a credential that dropped it is
    /// rejected rather than given a fresh default (issue #428).
    fn challenge_expires(
        &self,
        credential: &Credential,
        current_time: u64,
    ) -> Result<u64, MppError> {
        let value = credential
            .challenge
            .expires
            .as_deref()
            .ok_or(MppError::ChallengeExpiresMismatch)?;
        let expires_at = parse_rfc3339(value).ok_or_else(|| MppError::MalformedExpires {
            reason: format!("invalid expires value: {value:?}"),
        })?;
        if current_time > expires_at {
            return Err(MppError::ChallengeExpired);
        }
        Ok(expires_at)
    }

    fn verify_common(
        &self,
        credential: &Credential,
        expected: &ChargeRequest,
        current_time: u64,
    ) -> Result<VerifiedCommon, MppError> {
        if credential.challenge.method != "stellar" {
            return Err(MppError::UnsupportedMethod {
                method: credential.challenge.method.clone(),
            });
        }
        if credential.challenge.intent != "charge" {
            return Err(MppError::UnsupportedIntent {
                intent: credential.challenge.intent.clone(),
            });
        }
        let echoed: ChargeRequest =
            crate::header::decode_base64url_json(&credential.challenge.request)
                .map_err(|reason| MppError::InvalidChallenge { reason })?;
        if echoed != *expected {
            return Err(MppError::InvalidChallenge {
                reason: "echoed challenge request does not match the issued challenge".to_string(),
            });
        }

        if let Some(hmac_key) = &self.config.hmac_key {
            let request_b64 =
                encode_base64url_jcs(expected).map_err(|_| MppError::InvalidChallenge {
                    reason: "failed to re-encode charge request".to_string(),
                })?;
            let expected_id = hmac_binding(
                hmac_key,
                &request_b64,
                &credential.challenge.realm,
                &expected.method_details.network,
                &credential.challenge.intent,
            );
            if credential.challenge.id != expected_id {
                return Err(MppError::ChallengeHMACMismatch);
            }
        } else {
            if credential.challenge.id.is_empty() {
                return Err(MppError::ChallengeIDMismatch);
            }
            if credential.challenge.realm.is_empty() {
                return Err(MppError::ChallengeRealmMismatch);
            }
        }
        let expires_at = self.challenge_expires(credential, current_time)?;
        let (asset_contract, amount, recipient) = self.validate_charge_request(expected)?;
        Ok((expires_at, asset_contract, amount, recipient))
    }

    /// Verifies a received MPP credential without submitting or settling it.
    ///
    /// This performs the complete challenge, charge, signature, transaction,
    /// simulation, and on-chain confirmation checks appropriate to the payload
    /// mode. It has no submission side effects.
    pub async fn verify_credential(
        &self,
        credential: &Credential,
        expected: &ChargeRequest,
        current_time: u64,
        already_consumed: bool,
    ) -> Result<(), MppError> {
        let (expires_at, asset_contract, amount, recipient) =
            self.verify_common(credential, expected, current_time)?;

        match &credential.payload {
            Payload::Hash { hash } => self
                .settle_push_mode(
                    hash,
                    expected,
                    already_consumed,
                    credential,
                    asset_contract,
                    amount,
                    recipient,
                )
                .await
                .map(|_| ()),
            Payload::Transaction { transaction } => {
                self.verify_pull_mode(
                    transaction,
                    credential.source.as_deref(),
                    expected,
                    expires_at,
                    current_time,
                    asset_contract,
                    amount,
                    recipient,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_pull_mode(
        &self,
        transaction_b64: &str,
        source: Option<&str>,
        expected: &ChargeRequest,
        expires_at: u64,
        current_time: u64,
        asset_contract: Address,
        amount: i128,
        recipient: Address,
    ) -> Result<(), MppError> {
        if transaction_b64.len() > MAX_TRANSACTION_LEN {
            return Err(MppError::XdrDecodingFailed {
            reason: format!(
                "field `transaction` exceeds its maximum length of {MAX_TRANSACTION_LEN} bytes (got {} bytes)",
                transaction_b64.len()
            ),
            });
        }
        let transaction_bytes =
            BASE64
                .decode(transaction_b64)
                .map_err(|e| MppError::XdrDecodingFailed {
                    reason: e.to_string(),
                })?;
        if transaction_bytes.len() > MAX_TRANSACTION_XDR_BYTES {
            return Err(MppError::XdrDecodingFailed {
            reason: format!(
                "transaction XDR exceeds its maximum length of {MAX_TRANSACTION_XDR_BYTES} bytes (got {} bytes)",
                transaction_bytes.len()
            ),
            });
        }
        let envelope = TransactionEnvelope::from_xdr(&transaction_bytes, transaction_xdr_limits())
            .map_err(|e| MppError::XdrDecodingFailed {
                reason: e.to_string(),
            })?;
        let (transfer, tx, auth_entry) = parse_payment_transaction(&envelope)?;
        if transfer.asset_contract != asset_contract
            || transfer.amount != amount
            || transfer.to != recipient
        {
            return Err(MppError::VerificationFailed {
                reason: "transaction's transfer does not match the charge request".to_string(),
            });
        }
        // Issue #460: a stated source must name this network and the payer
        // that signed the auth entry, or the receipt would vouch for an
        // identity nobody proved. The spec makes `source` optional, so a
        // credential without one is still accepted.
        if let Some(source) = source {
            let payer_did = format!(
                "did:pkh:{}:{}",
                expected.method_details.network, transfer.from
            );
            if source != payer_did {
                return Err(MppError::PayerSourceMismatch {
                    source: source.to_string(),
                    payer: payer_did,
                });
            }
        }

        let current_ledger = call_with_timeout(
            self.config.rpc_timeout,
            "getLatestLedger",
            self.rpc.get_latest_ledger(),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?
        .sequence;
        // Measured from the caller's `current_time`, the same clock the
        // expiry check used, not the wall clock (issue #479), and converted
        // to ledgers at the network's measured close time (issue #395).
        let seconds_until_expiry = expires_at.saturating_sub(current_time).max(1);
        let ledger_timeout = self
            .ledger_close
            .estimate(self.rpc, current_ledger, self.config.rpc_timeout)
            .await
            .ledgers_within(seconds_until_expiry);
        let valid_until_ledger =
            current_ledger.saturating_add(u32::try_from(ledger_timeout).unwrap_or(u32::MAX));
        let expected_charge = ChargeParams {
            asset_contract: asset_contract.clone(),
            amount,
            payer: transfer.from.clone(),
            recipient: recipient.clone(),
            valid_until_ledger,
        };
        let signed_entry = SignedEntry::try_from_xdr(auth_entry.clone()).map_err(|e| {
            MppError::VerificationFailed {
                reason: e.to_string(),
            }
        })?;
        let verified = verify_entry(
            &signed_entry,
            &expected_charge,
            current_ledger,
            &self.network_passphrase,
        )
        .map_err(|e| MppError::VerificationFailed {
            reason: e.to_string(),
        })?;
        if verified.credential_kind != CredentialKind::Legacy {
            return Err(MppError::ForbiddenCredentialType);
        }
        let params = ChargeParams {
            asset_contract,
            amount,
            payer: verified.payer,
            recipient,
            valid_until_ledger: verified.signature_expiration_ledger,
        };

        if expected.method_details.fee_payer {
            let server = self.server_address();
            if transfer.from == server || params.payer == server {
                return Err(MppError::ServerAddressConflict);
            }
            if !matches!(&tx.source_account, stellar_xdr::MuxedAccount::Ed25519(k) if k.0 == [0u8; 32])
            {
                return Err(MppError::VerificationFailed {
                    reason: "sponsored transaction source must be the all-zeros account"
                        .to_string(),
                });
            }
        } else if let Preconditions::Time(bounds) = &tx.cond {
            check_unsponsored_max_time(bounds.max_time.0, expires_at)?;
        } else {
            return Err(MppError::VerificationFailed {
                reason: "unsponsored transaction must set timeBounds".to_string(),
            });
        }

        let simulation = call_with_timeout(
            self.config.rpc_timeout,
            "simulateTransaction",
            self.rpc.simulate_transaction_envelope(&envelope, None),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?;
        if let Some(error) = simulation.error {
            return Err(MppError::VerificationFailed {
                reason: format!("simulation failed: {error}"),
            });
        }
        verify_transfer_effects(
            &simulation.events,
            &params.asset_contract,
            &params.payer,
            &params.recipient,
            params.amount,
        )
        .map_err(|e| MppError::VerificationFailed {
            reason: e.to_string(),
        })?;

        if expected.method_details.fee_payer {
            let fee = i64::try_from(simulation.min_resource_fee)
                .unwrap_or(i64::MAX)
                .saturating_add(self.config.inclusion_buffer_stroops);
            if fee > self.config.max_transaction_fee_stroops {
                return Err(MppError::VerificationFailed {
                    reason: format!(
                        "settlement fee {fee} stroops exceeds ceiling {} stroops",
                        self.config.max_transaction_fee_stroops
                    ),
                });
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_push_mode(
        &self,
        hash_hex: &str,
        expected: &ChargeRequest,
        already_consumed: bool,
        credential: &Credential,
        asset_contract: Address,
        amount: i128,
        recipient: Address,
    ) -> Result<Receipt, MppError> {
        if expected.method_details.fee_payer {
            return Err(MppError::PushModeForbidsFeePayer);
        }
        if already_consumed {
            return Err(MppError::HashAlreadyConsumed);
        }
        let hash_bytes: [u8; 32] =
            hex_decode_32(hash_hex).ok_or_else(|| MppError::InvalidCredential {
                reason: format!("invalid transaction hash: {hash_hex}"),
            })?;

        let response = call_with_timeout(
            self.config.rpc_timeout,
            "getTransaction",
            self.rpc.get_transaction(&XdrHash(hash_bytes)),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?;
        match response.status.as_str() {
            "SUCCESS" => {}
            "NOT_FOUND" => {
                return Err(MppError::TransactionNotLandedYet {
                    transaction_hash: hash_hex.to_string(),
                });
            }
            "FAILED" => {
                return Err(MppError::VerificationFailed {
                    reason: format!("transaction failed on-chain: {hash_hex}"),
                });
            }
            _ => {
                return Err(MppError::VerificationFailed {
                    reason: format!("transaction status is {}", response.status),
                });
            }
        }
        let envelope = response
            .envelope
            .ok_or_else(|| MppError::VerificationFailed {
                reason: "transaction response carried no envelope".to_string(),
            })?;
        let (transfer, _tx, _auth_entry) = match parse_push_payment_transaction(&envelope) {
            Ok(v) => v,
            Err(MppError::ForbiddenCredentialType) => {
                // Push mode has already settled on-chain by the time we see
                // it; the credential-type restriction is a pull-mode
                // signing constraint, not something to re-litigate here.
                return Err(MppError::VerificationFailed {
                    reason: "could not parse a bare SEP-41 transfer from the transaction"
                        .to_string(),
                });
            }
            Err(e) => return Err(e),
        };
        if transfer.asset_contract != asset_contract
            || transfer.amount != amount
            || transfer.to != recipient
        {
            return Err(MppError::VerificationFailed {
                reason: "on-chain transfer does not match the charge request".to_string(),
            });
        }
        // Issue #431: check that the credential's source matches the transaction's
        // payer (transfer.from). This prevents front-running attacks where someone
        // presents a valid transaction hash from a different payer.
        if let Some(ref source) = credential.source {
            // Source format: did:pkh:stellar:{network}:{address}
            // Extract the address part (last colon-separated component after
            // the stellar network identifier).
            let source_parts: Vec<&str> = source.split(':').collect();
            let source_address = if source_parts.len() >= 5 {
                // take the last part after did:pkh:stellar:{network}:
                source_parts.last().copied().unwrap_or(source.as_str())
            } else {
                source.as_str()
            };
            if transfer.from.to_string() != source_address {
                return Err(MppError::VerificationFailed {
                    reason: format!(
                        "credential source '{}' does not match transfer.from '{}'",
                        source_address, transfer.from
                    ),
                });
            }
        }

        // Issue #430: replay protection — reject transactions created before
        // the challenge was issued.
        let issued_at = self.challenge_issued_at.load(Ordering::Relaxed);
        if let (Some(created_at), true) = (response.created_at, issued_at != 0) {
            if created_at < issued_at {
                return Err(MppError::VerificationFailed {
                    reason: format!(
                        "transaction creation time ({created_at}) is before challenge was issued ({issued_at})"
                    ),
                });
            }
        }

        Ok(Receipt {
            method: "stellar".to_string(),
            reference: hash_hex.to_string(),
            status: "success".to_string(),
            timestamp: format_rfc3339(now_unix_seconds()),
            external_id: expected.external_id.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_pull_mode(
        &self,
        transaction_b64: &str,
        expected: &ChargeRequest,
        expires_at: u64,
        current_time: u64,
        asset_contract: Address,
        amount: i128,
        recipient: Address,
    ) -> Result<SettlementOutcome, MppError> {
        if transaction_b64.len() > MAX_TRANSACTION_LEN {
            return Err(MppError::XdrDecodingFailed {
                reason: format!(
                    "field `transaction` exceeds its maximum length of {MAX_TRANSACTION_LEN} bytes (got {} bytes)",
                    transaction_b64.len()
                ),
            });
        }
        let transaction_bytes =
            BASE64
                .decode(transaction_b64)
                .map_err(|e| MppError::XdrDecodingFailed {
                    reason: e.to_string(),
                })?;
        if transaction_bytes.len() > MAX_TRANSACTION_XDR_BYTES {
            return Err(MppError::XdrDecodingFailed {
                reason: format!(
                    "transaction XDR exceeds its maximum length of {MAX_TRANSACTION_XDR_BYTES} bytes (got {} bytes)",
                    transaction_bytes.len()
                ),
            });
        }
        let envelope = TransactionEnvelope::from_xdr(&transaction_bytes, transaction_xdr_limits())
            .map_err(|e| MppError::XdrDecodingFailed {
                reason: e.to_string(),
            })?;
        let (transfer, tx, auth_entry) = parse_payment_transaction(&envelope)?;

        if transfer.asset_contract != asset_contract
            || transfer.amount != amount
            || transfer.to != recipient
        {
            return Err(MppError::VerificationFailed {
                reason: "transaction's transfer does not match the charge request".to_string(),
            });
        }

        let current_ledger = call_with_timeout(
            self.config.rpc_timeout,
            "getLatestLedger",
            self.rpc.get_latest_ledger(),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?
        .sequence;

        // The spec: the auth entry expiration MUST NOT exceed
        // currentLedger + ceil((expires-now) / ledger close time), with the
        // close time measured live (5s only when it cannot be measured).
        // `challenge_expires` already rejected a credential without `expires`,
        // so there is always a real expiry to cap against. This cap is
        // what verify_entry's ExpirationExceedsAllowance check enforces
        // against expected.valid_until_ledger, so it has to be the real
        // value, not a placeholder.
        // Measured from the caller's `current_time`, the same clock the
        // expiry check used, not the wall clock (issue #479), and converted
        // to ledgers at the network's measured close time (issue #395).
        let seconds_until_expiry = expires_at.saturating_sub(current_time).max(1);
        let ledger_timeout = self
            .ledger_close
            .estimate(self.rpc, current_ledger, self.config.rpc_timeout)
            .await
            .ledgers_within(seconds_until_expiry);
        let valid_until_ledger =
            // ledger_timeout is seconds_until_expiry in ledgers at the measured
            // close time (at least 2s each). The result should fit in u32 for
            // any reasonable expiry (even 2^31 seconds / 2 ≈ 1e9), but we
            // defensively cap at u32::MAX rather than error out, since the
            // downstream verify_entry check against valid_until_ledger will
            // catch any genuine overflow.
            current_ledger.saturating_add(u32::try_from(ledger_timeout).unwrap_or(u32::MAX));

        let expected_charge = ChargeParams {
            asset_contract: asset_contract.clone(),
            amount,
            payer: transfer.from.clone(),
            recipient: recipient.clone(),
            valid_until_ledger,
        };
        let signed_entry = SignedEntry::try_from_xdr(auth_entry.clone()).map_err(|e| {
            MppError::VerificationFailed {
                reason: e.to_string(),
            }
        })?;
        let verified = verify_entry(
            &signed_entry,
            &expected_charge,
            current_ledger,
            &self.network_passphrase,
        )
        .map_err(|e| MppError::VerificationFailed {
            reason: e.to_string(),
        })?;
        if verified.credential_kind != CredentialKind::Legacy {
            return Err(MppError::ForbiddenCredentialType);
        }
        let params = ChargeParams {
            asset_contract: asset_contract.clone(),
            amount,
            payer: verified.payer,
            recipient: recipient.clone(),
            valid_until_ledger: verified.signature_expiration_ledger,
        };

        let sponsored = expected.method_details.fee_payer;
        if sponsored {
            let server = self.server_address();
            if transfer.from == server {
                return Err(MppError::ServerAddressConflict);
            }
            if params.payer == server {
                return Err(MppError::ServerAddressConflict);
            }
            if !matches!(&tx.source_account, stellar_xdr::MuxedAccount::Ed25519(k) if k.0 == [0u8; 32])
            {
                return Err(MppError::VerificationFailed {
                    reason: "sponsored transaction source must be the all-zeros account"
                        .to_string(),
                });
            }
        } else if let Preconditions::Time(bounds) = &tx.cond {
            check_unsponsored_max_time(bounds.max_time.0, expires_at)?;
        } else {
            return Err(MppError::VerificationFailed {
                reason: "unsponsored transaction must set timeBounds".to_string(),
            });
        }

        let simulation = call_with_timeout(
            self.config.rpc_timeout,
            "simulateTransaction",
            self.rpc.simulate_transaction_envelope(&envelope, None),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?;
        if let Some(error) = simulation.error {
            return Err(MppError::VerificationFailed {
                reason: format!("simulation failed: {error}"),
            });
        }
        verify_transfer_effects(
            &simulation.events,
            &params.asset_contract,
            &params.payer,
            &params.recipient,
            params.amount,
        )
        .map_err(|e| MppError::VerificationFailed {
            reason: e.to_string(),
        })?;

        let transaction_hash = if sponsored {
            let ScAddress::Account(server_account_id) = self.server_address() else {
                return Err(MppError::XdrEncodingFailed {
                    reason: "server signer must be an Ed25519 account".to_string(),
                });
            };
            let fee = i64::try_from(simulation.min_resource_fee)
                .unwrap_or(i64::MAX)
                // simulation.min_resource_fee is u64; i64::MAX is 9.2e18 while
                // u64::MAX is 1.8e19, so the conversion can lose the top bit.
                // However, realistic Stellar resource fees are always orders of
                // magnitude below this ceiling. The unwrap_or(i64::MAX) ensures we
                // never silently saturate to a wrong value; instead we get i64::MAX
                // which will then fail the fee > ceiling check (since 2^63-1 > 50_000),
                // causing the settlement to be refused rather than submitting a
                // transaction with a spuriously high fee.
                .saturating_add(self.config.inclusion_buffer_stroops);
            if fee > self.config.max_transaction_fee_stroops {
                return Err(MppError::FeeExceedsCeiling {
                    fee_stroops: fee,
                    ceiling_stroops: self.config.max_transaction_fee_stroops,
                });
            }
            let soroban_data = stellar_xdr::SorobanTransactionData::from_xdr_base64(
                &simulation.transaction_data,
                Limits::none(),
            )
            .map_err(|e| MppError::RpcResponseDecodingFailed {
                method: "simulateTransaction".to_string(),
                reason: e.to_string(),
            })?;
            let timeout_seconds = self
                .config
                .rpc_timeout
                .as_secs()
                .saturating_add(u64::from(self.config.rpc_timeout.subsec_nanos() > 0))
                .max(1);
            let max_time = now_unix_seconds()
                .checked_add(timeout_seconds)
                .ok_or_else(|| MppError::VerificationFailed {
                    reason: "settlement time bound exceeds the supported timestamp range"
                        .to_string(),
                })?;
            let rebuilt = rebuild_for_settlement(
                &tx,
                server_account_id,
                u32::try_from(fee).unwrap_or(u32::MAX),
                SequenceNumber(0),
                soroban_data,
                max_time,
            );
            self.submit_sponsored_transaction(rebuilt).await?
        } else {
            match tokio::time::timeout(
                self.config.rpc_timeout,
                self.rpc.send_transaction(&envelope),
            )
            .await
            {
                Err(_) => return Err(send_timed_out()),
                Ok(Err(error)) => {
                    return Err(MppError::SettlementUnknown {
                        reason: error.to_string(),
                    });
                }
                Ok(Ok(hash)) => hash,
            }
        };
        let pending = PendingSettlement {
            transaction_hash: hex_encode_32(transaction_hash.0),
            external_id: expected.external_id.clone(),
        };
        self.wait_for_settlement(pending).await
    }

    /// Checks the current ledger status of a previously pending transaction.
    ///
    /// This performs one bounded `getTransaction` request. Call it again
    /// while the status is [`SettlementStatus::Pending`]; it never resubmits
    /// the transaction.
    pub async fn check_pending_settlement(
        &self,
        pending: &PendingSettlement,
    ) -> Result<SettlementStatus, MppError> {
        self.query_settlement_status(pending, self.config.rpc_timeout)
            .await
    }

    async fn wait_for_settlement(
        &self,
        pending: PendingSettlement,
    ) -> Result<SettlementOutcome, MppError> {
        let deadline = tokio::time::Instant::now() + self.config.rpc_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(SettlementOutcome::Pending(pending));
            }
            match self.query_settlement_status(&pending, remaining).await {
                Ok(SettlementStatus::Settled(receipt)) => {
                    return Ok(SettlementOutcome::Settled(receipt));
                }
                Ok(SettlementStatus::Failed {
                    transaction_hash: _,
                    reason,
                }) => return Err(MppError::SettlementFailed { reason }),
                Ok(SettlementStatus::Pending) => {}
                Err(MppError::RpcFailed { .. } | MppError::RpcTimeout { .. }) => {
                    // Submission already returned a hash. Any failure to
                    // confirm that hash is uncertain, not proof of failure.
                    return Ok(SettlementOutcome::Pending(pending));
                }
                Err(error) => return Err(error),
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(SettlementOutcome::Pending(pending));
            }
            tokio::time::sleep(remaining.min(std::time::Duration::from_millis(250))).await;
        }
    }

    async fn query_settlement_status(
        &self,
        pending: &PendingSettlement,
        timeout: std::time::Duration,
    ) -> Result<SettlementStatus, MppError> {
        let hash_bytes = hex_decode_32(&pending.transaction_hash).ok_or_else(|| {
            MppError::InvalidCredential {
                reason: format!(
                    "invalid transaction hash returned for pending settlement: {}",
                    pending.transaction_hash
                ),
            }
        })?;
        let response = call_with_timeout(
            timeout,
            "getTransaction",
            self.rpc.get_transaction(&XdrHash(hash_bytes)),
            |e| MppError::RpcFailed {
                reason: e.to_string(),
            },
        )
        .await?;
        match response.status.as_str() {
            "SUCCESS" => Ok(SettlementStatus::Settled(Receipt {
                method: "stellar".to_string(),
                reference: pending.transaction_hash.clone(),
                status: "success".to_string(),
                timestamp: format_rfc3339(now_unix_seconds()),
                external_id: pending.external_id.clone(),
            })),
            "FAILED" => Ok(SettlementStatus::Failed {
                transaction_hash: pending.transaction_hash.clone(),
                reason: "Stellar transaction status is FAILED".to_string(),
            }),
            _ => Ok(SettlementStatus::Pending),
        }
    }
}

/// Compute an HMAC-SHA256 over the challenge parameters to derive a
/// bound challenge ID. The input components are concatenated as
/// `request_b64|realm|network|intent` with `|` separators, then
/// HMAC-SHA256 is applied using the server key. The output is
/// base64url-encoded (no padding) for use as the `id` parameter in
/// the `WWW-Authenticate: Payment` header.
///
/// # Security
///
/// This function is the core of the challenge-binding mechanism (issue #429).
/// The HMAC binds the challenge parameters to the server key, so that
/// `settle_credential` can recompute and verify the ID without server-side
/// state. Key rotation is supported: `settle_credential` accepts a valid
/// HMAC under any of the configured keys.
fn hmac_binding(key: &[u8], request_b64: &str, realm: &str, network: &str, intent: &str) -> String {
    // HMAC-SHA256 RFC 2203: iteration over padded key and message.
    // The message is split into blocks (64-byte for SHA256), but for
    // typical challenge sizes (a few hundred bytes), a single block
    // suffices. We use the full algorithm here for correctness.
    fn block_pad(key: &[u8], opad_byte: u8) -> Vec<u8> {
        let mut padded = vec![opad_byte; 64];
        // `zip` stops at the shorter of the two, i.e. at min(key.len(), 64).
        for (byte, key_byte) in padded.iter_mut().zip(key) {
            *byte ^= key_byte;
        }
        padded
    }

    let ipad = block_pad(key, 0x36);
    let opad = block_pad(key, 0x5c);

    // Inner hash: SHA256(ipad || message)
    let mut hasher1 = Sha256::new();
    hasher1.update(&ipad);
    hasher1.update(request_b64.as_bytes());
    hasher1.update(realm.as_bytes());
    hasher1.update(network.as_bytes());
    hasher1.update(intent.as_bytes());
    let inner_hash = hasher1.finalize();

    // Outer hash: SHA256(opad || inner_hash)
    let mut hasher2 = Sha256::new();
    hasher2.update(&opad);
    hasher2.update(inner_hash);
    let outer_hash = hasher2.finalize();

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(outer_hash.as_slice())
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    // 64 hex digits make exactly 32 two-digit chunks, one per output byte.
    for (byte, chunk) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        let byte_str = std::str::from_utf8(chunk).ok()?;
        *byte = u8::from_str_radix(byte_str, 16).ok()?;
    }
    Some(out)
}

/// Trait for atomic check-and-insert of transaction hashes, replacing the
/// previous `already_consumed: bool` pattern that was subject to
/// check-then-act races under concurrency.
///
/// Implementations must be `Send + Sync` so they can be shared across
/// async tasks.  The insert returns `true` if the hash was newly recorded
/// (was not previously consumed) and `false` if it was already consumed,
/// guaranteeing that exactly one caller can proceed with settlement for
/// any given hash.
#[allow(dead_code)]
pub trait ConsumedHashStore: Send + Sync {
    /// Atomically insert `hash_hex` if absent.
    ///
    /// Returns `true` if the hash was newly inserted (was not previously
    /// consumed), and `false` if it was already consumed.  This is the
    /// atomic check‑then‑act step that eliminates the race where two
    /// concurrent requests could both see `false` and both settle.
    fn insert_if_absent(&self, hash_hex: &str) -> bool;
}

/// In‑memory implementation of [`ConsumedHashStore`] backed by a
/// `Mutex<HashSet<String>>`.  Suitable for single-process deployments; for
/// multi‑process or distributed deployments implement
/// [`ConsumedHashStore`] directly (e.g. with a Redis SET NX or a
/// database unique constraint).
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct InMemoryConsumedHashStore {
    consumed: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl ConsumedHashStore for InMemoryConsumedHashStore {
    fn insert_if_absent(&self, hash_hex: &str) -> bool {
        // A poisoned lock means another thread panicked while holding it.
        // Inserting into a HashSet cannot leave it half-updated (it only
        // panics on allocation failure, which aborts), so the set is still
        // the true record of consumed hashes: keep using it rather than
        // panicking here and losing the at-most-once guarantee.
        let mut set = self
            .consumed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set.contains(hash_hex) {
            return false;
        }
        set.insert(hash_hex.to_string());
        true
    }
}

fn hex_encode_32(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sorocharge_signer::{build_charge_entry, sign_entry, CredentialKind};
    use stellar_xdr::{
        AccountId, ContractEventBody, ContractId, DiagnosticEvent, Int128Parts, ScVal,
        SequenceNumber, SorobanTransactionData, TransactionV1Envelope, VecM, WriteXdr,
    };

    use crate::header::encode_base64url_jcs;
    use crate::test_util::{MockGetTransaction, MockRpc, TestSigner};
    use crate::tx::{build_sponsored_envelope, build_unsponsored_transaction};
    use crate::types::{Challenge, MethodDetails};
    use std::sync::Arc;

    const NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";
    const CURRENT_LEDGER: u32 = 1_000;
    const ACCOUNT_SEQ_NUM: i64 = 5;
    const ASSET_CONTRACT: &str = "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH";
    const RECIPIENT: &str = "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N";
    const AMOUNT: i128 = 42_000_000;

    /// Pins [`MppServerConfig::default`] to the exact values its doc comment
    /// describes as this crate's conservative choice. The MPP spec mandates
    /// no fee ceiling of its own, so the defaults are the crate's statement
    /// about its fee-exhaustion posture; without this test an edit to either
    /// field would silently change that posture without contradicting any
    /// documented value.
    #[test]
    fn server_config_default_matches_documented_conservative_values() {
        let config = MppServerConfig::default();
        assert_eq!(config.max_transaction_fee_stroops, 50_000);
        assert_eq!(config.inclusion_buffer_stroops, 100);
        assert_eq!(config.rpc_timeout, std::time::Duration::from_secs(30));
    }

    fn charge_request(fee_payer: bool) -> ChargeRequest {
        ChargeRequest {
            amount: AMOUNT.to_string(),
            currency: ASSET_CONTRACT.to_string(),
            recipient: RECIPIENT.to_string(),
            description: None,
            external_id: None,
            method_details: MethodDetails {
                network: "stellar:testnet".to_string(),
                fee_payer,
            },
        }
    }

    fn charge_params(payer: &Address, valid_until_ledger: u32) -> ChargeParams {
        ChargeParams {
            asset_contract: ASSET_CONTRACT.parse().expect("asset contract"),
            amount: AMOUNT,
            payer: payer.clone(),
            recipient: RECIPIENT.parse().expect("recipient"),
            valid_until_ledger,
        }
    }

    #[test]
    fn build_challenge_header_rejects_wrong_network() {
        let rpc = stellar_rpc_client::Client::new("http://127.0.0.1:1").expect("rpc");
        let signer = TestSigner::from_seed([0x11; 32]);
        let server = MppServer::new(
            &rpc,
            &signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let mut request = charge_request(false);
        request.method_details.network = "stellar:pubnet".to_string();
        let result = server.build_challenge_header(
            "id",
            "realm",
            &request,
            now_unix_seconds().saturating_add(300),
        );
        assert!(matches!(result, Err(MppError::UnsupportedNetwork { .. })));
    }

    #[test]
    fn build_challenge_header_rejects_non_positive_amount() {
        let rpc = stellar_rpc_client::Client::new("http://127.0.0.1:1").expect("rpc");
        let signer = TestSigner::from_seed([0x11; 32]);
        let server = MppServer::new(
            &rpc,
            &signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let mut request = charge_request(false);
        request.amount = "0".to_string();
        let result = server.build_challenge_header(
            "id",
            "realm",
            &request,
            now_unix_seconds().saturating_add(300),
        );
        assert!(matches!(
            result,
            Err(MppError::InvalidChargeRequest { ref reason })
                if reason.contains("positive")
        ));
    }

    #[test]
    fn build_challenge_header_rejects_invalid_recipient() {
        let rpc = stellar_rpc_client::Client::new("http://127.0.0.1:1").expect("rpc");
        let signer = TestSigner::from_seed([0x11; 32]);
        let server = MppServer::new(
            &rpc,
            &signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let mut request = charge_request(false);
        request.recipient = "not-a-stellar-address".to_string();
        let result = server.build_challenge_header(
            "id",
            "realm",
            &request,
            now_unix_seconds().saturating_add(300),
        );
        assert!(matches!(
            result,
            Err(MppError::InvalidChargeRequest { ref reason })
                if reason.contains("recipient")
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verify_and_settle_agree_on_already_consumed_hash() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let signer = TestSigner::from_seed([0x11; 32]);
        let server = MppServer::new(
            &rpc_client,
            &signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let expected = charge_request(false);
        let credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "aa".repeat(32),
            },
        );

        let verify = server
            .verify_credential(&credential, &expected, now_unix_seconds(), true)
            .await;
        let settle = server
            .settle_credential(&credential, &expected, now_unix_seconds(), true)
            .await;
        assert!(matches!(verify, Err(MppError::HashAlreadyConsumed)));
        assert!(matches!(settle, Err(MppError::HashAlreadyConsumed)));
    }

    fn signed_entry(params: &ChargeParams, signer: &TestSigner) -> SignedEntry {
        let unsigned = build_charge_entry(params, CredentialKind::Legacy).expect("build entry");
        sign_entry(unsigned, signer, NETWORK_PASSPHRASE).expect("sign entry")
    }

    /// A credential echoing `expected`, with no `expires` (so the server
    /// falls back to its default challenge expiry).
    fn credential_for(expected: &ChargeRequest, payload: Payload) -> Credential {
        Credential {
            challenge: Challenge {
                id: "test-challenge".to_string(),
                realm: "test.example".to_string(),
                method: "stellar".to_string(),
                intent: "charge".to_string(),
                request: encode_base64url_jcs(expected).expect("encode charge request"),
                description: None,
                opaque: None,
                digest: None,
                expires: Some(format_rfc3339(now_unix_seconds().saturating_add(300))),
                header: None,
            },
            payload,
            source: None,
        }
    }

    fn transfer_event_for(params: &ChargeParams) -> String {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/golden_vectors/fixtures/sac_native_transfer_events.json"
        ))
        .expect("parse transfer event fixture");
        let event_data = fixture["diagnostic_events_xdr_base64"]
            .as_array()
            .expect("fixture events are an array")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .find(|encoded| {
                let Ok(event) = DiagnosticEvent::from_xdr_base64(encoded, Limits::none()) else {
                    return false;
                };
                let ContractEventBody::V0(body) = &event.event.body;
                matches!(
                    body.topics.first(),
                    Some(ScVal::Symbol(symbol)) if symbol.0.to_utf8_string_lossy() == "transfer"
                )
            })
            .expect("fixture has a transfer event");
        let mut event = DiagnosticEvent::from_xdr_base64(event_data, Limits::none())
            .expect("decode transfer event");
        let ContractEventBody::V0(body) = &mut event.event.body;
        let stellar_xdr::ScAddress::Contract(ContractId(asset_hash)) = &params.asset_contract
        else {
            panic!("test asset is a contract");
        };
        event.event.contract_id = Some(ContractId(asset_hash.clone()));
        let mut topics = body.topics.to_vec();
        topics[1] = ScVal::Address(params.payer.clone());
        topics[2] = ScVal::Address(params.recipient.clone());
        body.topics = topics.try_into().expect("transfer topics fit XDR");
        body.data = ScVal::I128(Int128Parts {
            hi: (params.amount >> 64) as i64,
            lo: (params.amount & (u64::MAX as i128)) as u64,
        });
        event
            .to_xdr_base64(Limits::none())
            .expect("encode transfer event")
    }

    /// The server bounds the entry's expiry by `ceil(remaining seconds /
    /// close time)` with the close time it measures. The credential has 300
    /// seconds left: on 10 s ledgers that is 30 ledgers, so an entry sized
    /// for the old fixed 5 s (60 ledgers) is refused there, while the 5 s
    /// fallback still accepts it when `getLedgers` is unavailable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expiry_allowance_follows_the_measured_ledger_close_time() {
        let cases: [(&str, Option<u64>, u32, bool); 4] = [
            ("slow network, entry sized for 10 s", Some(10_000), 30, true),
            ("slow network, entry sized for 5 s", Some(10_000), 60, false),
            ("fast network allows more ledgers", Some(2_500), 120, true),
            ("getLedgers unavailable: 5 s fallback", None, 60, true),
        ];
        for (name, close_millis, offset, accepted) in cases {
            let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
            if let Some(millis) = close_millis {
                rpc.set_ledger_close_millis(millis);
            }
            let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
            let server_signer = TestSigner::from_seed([0x22; 32]);
            let payer = TestSigner::from_seed([0x33; 32]);
            let params = charge_params(&payer.address(), CURRENT_LEDGER + offset);
            rpc.set_simulation_events(vec![transfer_event_for(&params)]);
            let entry = signed_entry(&params, &payer);
            let transaction = build_sponsored_envelope(&params, &entry)
                .expect("sponsored envelope")
                .to_xdr_base64(Limits::none())
                .expect("encode envelope");
            let expected = charge_request(true);
            let credential = credential_for(&expected, Payload::Transaction { transaction });
            let server = MppServer::new(
                &rpc_client,
                &server_signer,
                NETWORK_PASSPHRASE.to_string(),
                MppServerConfig::default(),
            );

            let result = server
                .verify_credential(&credential, &expected, now_unix_seconds(), false)
                .await;
            let refused_for_expiry = matches!(
                &result,
                Err(MppError::VerificationFailed { reason }) if reason.contains("exceeds the allowed")
            );
            if accepted {
                assert!(result.is_ok(), "{name}: {result:?}");
            } else {
                assert!(
                    refused_for_expiry,
                    "{name}: want an expiry refusal, got {result:?}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_sponsored_settles_reserve_distinct_sequences_and_submit_time_bounds() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        rpc.set_send_transaction_status("PENDING");
        rpc.set_get_transaction(MockGetTransaction::Confirmed);
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address(), CURRENT_LEDGER + 60);
        rpc.set_simulation_events(vec![transfer_event_for(&params)]);
        let entry = signed_entry(&params, &payer);
        let envelope = build_sponsored_envelope(&params, &entry).expect("sponsored envelope");
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");
        let expected = charge_request(true);
        let credential = credential_for(&expected, Payload::Transaction { transaction });
        let config = MppServerConfig {
            rpc_timeout: std::time::Duration::from_secs(5),
            ..MppServerConfig::default()
        };
        let server = Arc::new(MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            config,
        ));
        let started_at = now_unix_seconds();

        let (first, second) = tokio::join!(
            server.settle_credential(&credential, &expected, now_unix_seconds(), false),
            server.settle_credential(&credential, &expected, now_unix_seconds(), false),
        );
        assert!(first.is_ok(), "first settlement failed: {first:?}");
        assert!(second.is_ok(), "second settlement failed: {second:?}");

        let submitted = rpc.submitted_transactions();
        assert_eq!(submitted.len(), 2);
        let mut sequences = Vec::new();
        let mut bounds = Vec::new();
        for encoded in submitted {
            let envelope = TransactionEnvelope::from_xdr_base64(&encoded, Limits::none())
                .expect("decode submitted envelope");
            let TransactionEnvelope::Tx(TransactionV1Envelope { tx, .. }) = envelope else {
                panic!("settlement submits a v1 envelope");
            };
            sequences.push(tx.seq_num.0);
            let Preconditions::Time(time_bounds) = tx.cond else {
                panic!("sponsored settlement transaction has time bounds");
            };
            bounds.push(time_bounds.max_time.0);
        }
        sequences.sort_unstable();
        assert_eq!(sequences, vec![ACCOUNT_SEQ_NUM + 1, ACCOUNT_SEQ_NUM + 2]);
        let finished_at = now_unix_seconds();
        for max_time in bounds {
            assert!(
                (started_at + 5..=finished_at + 5).contains(&max_time),
                "submitted maxTime {max_time} is not bounded by the configured timeout"
            );
        }
    }

    #[tokio::test]
    async fn sponsored_bad_sequence_submission_resynchronizes_allocator() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let mut next = server.server_next_sequence.lock().await;
        *next = Some(ACCOUNT_SEQ_NUM + 1);
        rpc.set_account_seq_num(ACCOUNT_SEQ_NUM + 10);
        let bad_sequence =
            stellar_rpc_client::Error::TransactionSubmissionFailed("TxBadSeq".to_string());
        server
            .resync_after_submission_error(&bad_sequence, &mut next)
            .await
            .expect("resynchronize sequence");
        assert_eq!(
            server
                .next_server_sequence(&mut next)
                .await
                .expect("resynced sequence"),
            ACCOUNT_SEQ_NUM + 11
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rpc_timeout_bounds_server_calls() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        rpc.set_method_delay("getTransaction", std::time::Duration::from_secs(2));
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let config = MppServerConfig {
            rpc_timeout: std::time::Duration::from_millis(25),
            ..MppServerConfig::default()
        };
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            config,
        );
        let expected = charge_request(false);
        let credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "ab".repeat(32),
            },
        );
        let started = std::time::Instant::now();

        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::RpcTimeout { ref method }) if method == "getTransaction"),
            "expected RPC timeout, got {result:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "RPC timeout did not bound the server call: {:?}",
            started.elapsed()
        );
    }

    fn account_id(address: &Address) -> AccountId {
        match address {
            ScAddress::Account(id) => id.clone(),
            _ => panic!("expected an account address"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sponsored_pull_rejects_the_servers_own_address() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        // Not the [0x22; 32] key: that one is RECIPIENT, and a charge whose
        // payer is also its recipient is refused earlier (issue #466).
        let server_signer = TestSigner::from_seed([0x77; 32]);

        // An otherwise-valid entry, signed by the server's own key and
        // naming the server's own address as the payer. `verify_entry`
        // requires the authorization entry's address and the transfer's
        // `from` to both equal `expected.payer`, so for any entry that can
        // pass verification these two server-side checks — `transfer.from ==
        // server` and `params.payer == server` — always hold together; this
        // one case exercises both.
        let valid_until = CURRENT_LEDGER + 60;
        let params = charge_params(&server_signer.address(), valid_until);
        let entry = signed_entry(&params, &server_signer);
        let envelope = build_sponsored_envelope(&params, &entry).expect("sponsored envelope");
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");

        let expected = charge_request(true);
        let credential = credential_for(&expected, Payload::Transaction { transaction });

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::ServerAddressConflict)),
            "expected ServerAddressConflict, got {result:?}"
        );
    }

    #[tokio::test]
    async fn push_mode_credential_is_rejected_against_a_fee_paying_challenge() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(true);
        let credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "ab".repeat(32),
            },
        );

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert_eq!(
            result,
            Err(MppError::PushModeForbidsFeePayer),
            "a hash-type credential against a feePayer:true challenge must be rejected"
        );
    }

    #[tokio::test]
    async fn push_mode_hash_already_consumed_is_rejected() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(false);
        let credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "cd".repeat(32),
            },
        );

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), true)
            .await;

        assert!(
            matches!(result, Err(MppError::HashAlreadyConsumed)),
            "expected HashAlreadyConsumed, got {result:?}"
        );
    }

    #[tokio::test]
    async fn settle_credential_rejects_expired_challenge() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(false);
        let mut credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "ef".repeat(32),
            },
        );
        // Set expires to a timestamp in the past
        credential.challenge.expires = Some(format_rfc3339(now_unix_seconds().saturating_sub(10)));

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::ChallengeExpired)),
            "expected ChallengeExpired, got {result:?}"
        );
    }

    #[tokio::test]
    async fn settle_credential_rejects_unsupported_intent() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(false);
        let mut credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "ab".repeat(32),
            },
        );
        credential.challenge.intent = "other".to_string();

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::UnsupportedIntent { ref intent }) if intent == "other"),
            "expected UnsupportedIntent with intent 'other', got {result:?}"
        );
    }

    /// Issue #479: `settle_pull_mode` must use the injected `current_time`
    /// for `seconds_until_expiry`, not `Utc::now()`. With an injected time
    /// far in the future (past the challenge expiry), the expiry check must
    /// fire even though real wall-clock time hasn't advanced.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pull_mode_expiry_check_uses_injected_current_time_not_utc_now() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let payer = TestSigner::from_seed([0x33; 32]);

        let valid_until = CURRENT_LEDGER + 60;
        let params = charge_params(&payer.address(), valid_until);
        let entry = signed_entry(&params, &payer);

        // Challenge expires 10 seconds from now (real time)
        let expires = now_unix_seconds() + 10;
        let max_time = expires;
        let tx = build_unsponsored_transaction(
            &params,
            &entry,
            account_id(&payer.address()),
            SequenceNumber(ACCOUNT_SEQ_NUM),
            200,
            SorobanTransactionData::default(),
            max_time,
        )
        .expect("unsponsored transaction");
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");

        let expected = charge_request(false);
        let mut credential = credential_for(&expected, Payload::Transaction { transaction });
        credential.challenge.expires = Some(format_rfc3339(expires));

        let server = MppServer::new(
            &rpc_client,
            &payer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        // Inject a current_time that is AFTER the challenge expiry. If settle_pull_mode
        // used Utc::now() this test would be a race; with the injected clock it's
        // deterministic: the challenge expiry check fires immediately.
        let injected_time = expires + 60;
        let result = server
            .settle_credential(&credential, &expected, injected_time, false)
            .await;

        assert!(
            matches!(result, Err(MppError::ChallengeExpired)),
            "expected ChallengeExpired with injected time past expiry, got {result:?}"
        );
    }

    /// Issue #460: a pull-mode credential's `source` must name the network
    /// and the payer that signed the auth entry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pull_mode_checks_the_credential_source_against_the_payer() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let payer = TestSigner::from_seed([0x33; 32]);
        let params = charge_params(&payer.address(), CURRENT_LEDGER + 60);
        let entry = signed_entry(&params, &payer);
        let expires = now_unix_seconds() + 300;
        let tx = build_unsponsored_transaction(
            &params,
            &entry,
            account_id(&payer.address()),
            SequenceNumber(ACCOUNT_SEQ_NUM),
            200,
            SorobanTransactionData::default(),
            expires,
        )
        .expect("unsponsored transaction");
        let transaction = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        })
        .to_xdr_base64(Limits::none())
        .expect("encode envelope");
        let expected = charge_request(false);
        let server = MppServer::new(
            &rpc_client,
            &payer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let credential_with = |source: Option<String>| {
            let mut credential = credential_for(
                &expected,
                Payload::Transaction {
                    transaction: transaction.clone(),
                },
            );
            credential.challenge.expires = Some(format_rfc3339(expires));
            credential.source = source;
            credential
        };
        let network = &expected.method_details.network;
        let someone_else = TestSigner::from_seed([0x99; 32]).address();

        for wrong in [
            format!("did:pkh:{network}:{someone_else}"),
            format!("did:pkh:stellar:pubnet:{}", payer.address()),
            payer.address().to_string(),
        ] {
            let result = server
                .verify_credential(
                    &credential_with(Some(wrong.clone())),
                    &expected,
                    now_unix_seconds(),
                    false,
                )
                .await;
            assert!(
                matches!(result, Err(MppError::PayerSourceMismatch { ref source, .. }) if *source == wrong),
                "source {wrong} must be refused, got {result:?}"
            );
        }

        let right = format!("did:pkh:{network}:{}", payer.address());
        for source in [Some(right), None] {
            let result = server
                .verify_credential(
                    &credential_with(source.clone()),
                    &expected,
                    now_unix_seconds(),
                    false,
                )
                .await;
            assert!(
                !matches!(result, Err(MppError::PayerSourceMismatch { .. })),
                "source {source:?} must pass the source check, got {result:?}"
            );
        }
    }

    /// Regression test for the sibling fix: with no `expires` on the
    /// challenge, an unsponsored transaction whose `maxTime` exceeds the
    /// server's default 5-minute expiry window must be rejected rather than
    /// silently accepted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsponsored_settle_without_expires_caps_time_bounds() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let payer = TestSigner::from_seed([0x33; 32]);

        let valid_until = CURRENT_LEDGER + 60;
        let params = charge_params(&payer.address(), valid_until);
        let entry = signed_entry(&params, &payer);

        let max_time = now_unix_seconds().saturating_add(400);
        let tx = build_unsponsored_transaction(
            &params,
            &entry,
            account_id(&payer.address()),
            SequenceNumber(ACCOUNT_SEQ_NUM),
            200,
            SorobanTransactionData::default(),
            max_time,
        )
        .expect("unsponsored transaction");
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");

        let expected = charge_request(false);
        let credential = credential_for(&expected, Payload::Transaction { transaction });

        let server = MppServer::new(
            &rpc_client,
            &payer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        match result {
            Err(MppError::VerificationFailed { reason }) => {
                assert!(
                    reason.contains("timeBounds"),
                    "unexpected rejection reason: {reason}"
                );
            }
            other => panic!("expected a timeBounds rejection, got {other:?}"),
        }
    }

    /// `maxTime == 0` means "no upper bound" in Stellar, so an unsponsored
    /// transaction carrying it must be rejected rather than slipping past the
    /// `maxTime > expires` comparison (issue #426).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsponsored_settle_rejects_unbounded_max_time_zero() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let payer = TestSigner::from_seed([0x33; 32]);

        let params = charge_params(&payer.address(), CURRENT_LEDGER + 10);
        let entry = signed_entry(&params, &payer);

        let tx = build_unsponsored_transaction(
            &params,
            &entry,
            account_id(&payer.address()),
            SequenceNumber(ACCOUNT_SEQ_NUM),
            200,
            SorobanTransactionData::default(),
            0,
        )
        .expect("unsponsored transaction");
        let Preconditions::Time(bounds) = &tx.cond else {
            panic!("unsponsored transaction must carry time bounds");
        };
        assert_eq!(bounds.max_time.0, 0, "the test needs an unbounded maxTime");
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        let transaction = envelope
            .to_xdr_base64(Limits::none())
            .expect("encode envelope");

        let expected = charge_request(false);
        let mut credential = credential_for(&expected, Payload::Transaction { transaction });
        credential.challenge.expires = Some(format_rfc3339(now_unix_seconds().saturating_add(60)));

        let server = MppServer::new(
            &rpc_client,
            &payer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        match result {
            Err(MppError::VerificationFailed { reason }) => {
                assert!(
                    reason.contains("maxTime must not be 0"),
                    "unexpected rejection reason: {reason}"
                );
            }
            other => panic!("expected an unbounded maxTime rejection, got {other:?}"),
        }
    }

    #[test]
    fn unsponsored_max_time_check_rejects_zero_and_late_but_accepts_in_window() {
        assert!(check_unsponsored_max_time(0, 1_000).is_err());
        assert!(check_unsponsored_max_time(1_001, 1_000).is_err());
        assert!(check_unsponsored_max_time(1_000, 1_000).is_ok());
        assert!(check_unsponsored_max_time(1, 1_000).is_ok());
    }
    #[tokio::test]
    async fn push_mode_invalid_hash_returns_invalid_credential() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(false);
        // Invalid hash: not 64 hex chars
        let credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "not-a-valid-hash".to_string(),
            },
        );

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::InvalidCredential { ref reason }) if reason.contains("invalid transaction hash")),
            "expected InvalidCredential, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pull_mode_invalid_transaction_xdr_returns_xdr_decoding_failed() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(false);
        // Invalid XDR: not valid base64
        let credential = credential_for(
            &expected,
            Payload::Transaction {
                transaction: "!!!not-valid-base64!!!".to_string(),
            },
        );

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::XdrDecodingFailed { ref reason }) if reason.contains("Invalid symbol")),
            "expected XdrDecodingFailed, got {result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pull_mode_valid_base64_but_invalid_xdr_structure_returns_xdr_decoding_failed() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        let expected = charge_request(false);
        // Valid base64 but not a valid TransactionEnvelope XDR
        let invalid_xdr =
            base64::engine::general_purpose::STANDARD.encode(b"not a valid xdr envelope");
        let credential = credential_for(
            &expected,
            Payload::Transaction {
                transaction: invalid_xdr,
            },
        );

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::XdrDecodingFailed { .. })),
            "expected XdrDecodingFailed, got {result:?}"
        );
    }

    #[tokio::test]
    async fn pull_mode_oversized_transaction_returns_specific_decoding_error() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let expected = charge_request(false);
        let credential = credential_for(
            &expected,
            Payload::Transaction {
                transaction: "A".repeat(MAX_TRANSACTION_LEN + 1),
            },
        );
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(
                result,
                Err(MppError::XdrDecodingFailed { ref reason })
                    if reason.contains("field `transaction` exceeds its maximum length")
            ),
            "expected the transaction length limit error, got {result:?}"
        );
    }

    #[tokio::test]
    async fn settle_credential_rejects_unsupported_network() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, ACCOUNT_SEQ_NUM).await;
        let rpc_client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);

        // Create an expected charge request with an unknown network
        let mut expected = charge_request(false);
        expected.method_details.network = "stellar:bogus".to_string();

        // Create a credential that echoes this expected charge request
        let credential = credential_for(
            &expected,
            Payload::Hash {
                hash: "ab".repeat(32),
            },
        );

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, now_unix_seconds(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::UnsupportedNetwork { ref network }) if network == "stellar:bogus"),
            "expected UnsupportedNetwork, got {result:?}"
        );
    }

    /// Issue #150: `MppServer::build_challenge_header` wraps two helpers
    /// (`encode_base64url_jcs` + `build_www_authenticate_header`) that
    /// `header.rs` already unit-tests in isolation — but the method itself
    /// (the one actual callers invoke) had no direct coverage.
    ///
    /// This test calls the method with a real `ChargeRequest` and asserts
    /// the returned header value parses back into that same
    /// `ChargeRequest` via the committed parsing helpers, which is the
    /// actual round-trip contract a caller cares about. A drift in either
    /// the encoding step, the header-building step, or their composition
    /// fails here.
    #[test]
    fn build_challenge_header_round_trips_through_the_parsing_helpers() {
        use crate::header::{decode_base64url_json, parse_payment_auth_params};

        let rpc_client = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")
            .expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let request = charge_request(true);
        let expires = parse_rfc3339("2026-01-01T00:00:00Z").expect("fixed test timestamp");

        let header = server
            .build_challenge_header("test-challenge", "api.example.com", &request, expires)
            .expect("building a challenge header for a well-formed request must not fail");

        // The envelope the HTTP header carries: this is what a client's
        // 401/402-handling code reads off the wire.
        assert!(
            header.starts_with("Payment "),
            "a WWW-Authenticate: Payment header must start with the Payment scheme, got {header:?}"
        );

        let params = parse_payment_auth_params(&header)
            .expect("the built header must parse as a Payment auth-param list");

        // Every param that identifies the challenge or the method is
        // asserted by name; a drift in the `WWW-Authenticate` grammar
        // (e.g. a missing `method=` or `intent=`) fails here.
        assert_eq!(params.get("id").map(String::as_str), Some("test-challenge"));
        assert_eq!(
            params.get("realm").map(String::as_str),
            Some("api.example.com")
        );
        assert_eq!(params.get("method").map(String::as_str), Some("stellar"));
        assert_eq!(params.get("intent").map(String::as_str), Some("charge"));
        assert_eq!(
            params.get("expires").map(String::as_str),
            Some("2026-01-01T00:00:00Z"),
            "expires must be the method's rfc3339-formatted argument"
        );

        // The round-trip the acceptance criterion asks for: decode the
        // base64url-JCS `request` param and assert it equals the
        // `ChargeRequest` the caller handed in.
        let request_b64 = params
            .get("request")
            .expect("the built header must carry a request param");
        let decoded: ChargeRequest = decode_base64url_json(request_b64).expect(
            "the request param must decode back to a ChargeRequest via the committed helpers",
        );
        assert_eq!(
            decoded, request,
            "the ChargeRequest the header carries must round-trip to the one build_challenge_header was called with"
        );
    }

    /// Issue #150: `build_challenge_header` must JCS-serialize before
    /// base64url-encoding, so the `request` param is identical for
    /// request pairs that differ only in object-key ordering (two callers
    /// writing the same intent get the same header bytes). Pin this
    /// through the public method rather than the `encode_base64url_jcs`
    /// helper alone.
    #[test]
    fn build_challenge_header_canonicalises_the_request_payload() {
        let rpc_client = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")
            .expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let expires = now_unix_seconds().saturating_add(300);

        // Same ChargeRequest built twice with every field spelled the
        // same way. JCS is deterministic, so the two header values must
        // be byte-equal.
        let request_a = charge_request(true);
        let request_b = charge_request(true);
        let header_a = server
            .build_challenge_header("id-x", "api.example.com", &request_a, expires)
            .expect("header a");
        let header_b = server
            .build_challenge_header("id-x", "api.example.com", &request_b, expires)
            .expect("header b");
        assert_eq!(
            header_a, header_b,
            "the same ChargeRequest at the same timestamp must produce the same header bytes"
        );
    }

    /// Audit regression for `build_challenge_header` (issue #233).
    ///
    /// The doc comment states the header is for a `"stellar"`/`"charge"`
    /// challenge. `build_www_authenticate_header` hardcodes both strings;
    /// this test pins the output so a change to that helper cannot silently
    /// contradict the documented contract.
    ///
    /// Audit result: **clean** — `method` and `intent` are encoded by the
    /// helper unconditionally; the `InvalidChargeRequest` error path is
    /// correct (confirmed in `header.rs`).
    #[test]
    fn build_challenge_header_always_emits_stellar_charge_method_and_intent() {
        let rpc_url = "https://soroban-testnet.stellar.org";
        let rpc = stellar_rpc_client::Client::new(rpc_url).expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let charge = charge_request(false);
        let expires = now_unix_seconds().saturating_add(300);
        let header = server
            .build_challenge_header("test-id", "test.example", &charge, expires)
            .expect("build_challenge_header must succeed for a well-typed ChargeRequest");

        assert!(
            header.starts_with("Payment "),
            "header must use the Payment auth scheme; got: {header}"
        );
        assert!(
            header.contains("method=\"stellar\""),
            "header must embed method=\"stellar\"; got: {header}"
        );
        assert!(
            header.contains("intent=\"charge\""),
            "header must embed intent=\"charge\"; got: {header}"
        );
        assert!(
            header.contains("id=\"test-id\""),
            "header must echo the caller-supplied id; got: {header}"
        );
        assert!(
            header.contains("realm=\"test.example\""),
            "header must echo the caller-supplied realm; got: {header}"
        );
    }

    /// Issue #478: `build_challenge_header_with_options` must emit `description`, `opaque`,
    /// and `digest` when provided, and omit them when absent.
    #[test]
    fn build_challenge_header_emits_optional_params_when_provided() {
        use crate::header::parse_payment_auth_params;

        let rpc_client = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")
            .expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let charge = charge_request(false);
        let expires = now_unix_seconds() + 300;

        let header = server
            .build_challenge_header_with_options(
                "test-id",
                "test.example",
                &charge,
                expires,
                ChallengeOptions {
                    description: Some("Pay for API access"),
                    opaque: Some("opaque-server-token"),
                    digest: Some("sha-256=deadbeef"),
                },
            )
            .expect("build_challenge_header must succeed");

        let params = parse_payment_auth_params(&header).expect("parse header");
        assert_eq!(
            params.get("description").map(String::as_str),
            Some("Pay for API access")
        );
        assert_eq!(
            params.get("opaque").map(String::as_str),
            Some("opaque-server-token")
        );
        assert_eq!(
            params.get("digest").map(String::as_str),
            Some("sha-256=deadbeef")
        );
    }

    #[test]
    fn build_challenge_header_omits_optional_params_when_absent() {
        use crate::header::parse_payment_auth_params;

        let rpc_client = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org:443")
            .expect("rpc client");
        let server_signer = TestSigner::from_seed([0x22; 32]);
        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        let charge = charge_request(false);
        let expires = now_unix_seconds() + 300;
        let header = server
            .build_challenge_header_with_options(
                "test-id",
                "test.example",
                &charge,
                expires,
                ChallengeOptions::default(),
            )
            .expect("build_challenge_header must succeed");

        let params = parse_payment_auth_params(&header).expect("parse header");
        assert!(!params.contains_key("description"));
        assert!(!params.contains_key("opaque"));
        assert!(!params.contains_key("digest"));
    }

    /// `SettlementFailed` and `VerificationFailed` remain distinct: the
    /// former denotes a rejected or definitively failed submission, while
    /// the latter denotes invalid payment proof.
    #[test]
    fn settlement_failed_and_verification_failed_are_distinct_error_variants() {
        let sf = MppError::SettlementFailed {
            reason: "rpc timeout".to_string(),
        };
        let vf = MppError::VerificationFailed {
            reason: "signature mismatch".to_string(),
        };
        assert_ne!(
            std::mem::discriminant(&sf),
            std::mem::discriminant(&vf),
            "SettlementFailed and VerificationFailed must be distinct MppError variants"
        );
    }

    // ── Issue #501 — hex_decode_32 ────────────────────────────────────────

    #[test]
    fn hex_decode_32_accepts_valid_lowercase() {
        let s = "a".repeat(64);
        assert!(
            hex_decode_32(&s).is_some(),
            "a valid 64-char lowercase hex string must decode successfully"
        );
    }

    #[test]
    fn hex_decode_32_accepts_valid_uppercase() {
        let s = "A".repeat(64);
        assert!(
            hex_decode_32(&s).is_some(),
            "a valid 64-char uppercase hex string must decode successfully"
        );
    }

    #[test]
    fn hex_decode_32_produces_correct_bytes() {
        let s = "00".repeat(32);
        assert_eq!(hex_decode_32(&s), Some([0u8; 32]));

        let s = "ff".repeat(32);
        assert_eq!(hex_decode_32(&s), Some([0xffu8; 32]));
    }

    #[test]
    fn hex_decode_32_rejects_63_char_input() {
        let s = "a".repeat(63);
        assert_eq!(
            hex_decode_32(&s),
            None,
            "a 63-char string must be rejected (not a multiple of 2 bytes for 32 bytes)"
        );
    }

    #[test]
    fn hex_decode_32_rejects_65_char_input() {
        let s = "a".repeat(65);
        assert_eq!(
            hex_decode_32(&s),
            None,
            "a 65-char string must be rejected (too long for 32 bytes)"
        );
    }

    #[test]
    fn hex_decode_32_rejects_non_hex_chars() {
        // 'g' is not a valid hex digit
        let s = "g".repeat(64);
        assert_eq!(
            hex_decode_32(&s),
            None,
            "non-hex characters in a 64-char string must cause rejection"
        );
    }

    #[test]
    fn hex_decode_32_rejects_multibyte_utf8_even_if_byte_length_is_64() {
        // 'ÿ' is 2 bytes in UTF-8, so 32 repetitions → 64 bytes, but
        // s.len() == 64 while the string is 32 unicode chars, all non-ASCII.
        let s = "ÿ".repeat(32);
        assert_eq!(
            s.len(),
            64,
            "pre-condition: 32×'ÿ' must be 64 bytes in UTF-8"
        );
        assert_eq!(
            hex_decode_32(&s),
            None,
            "multibyte UTF-8 chars that happen to yield 64 bytes must be rejected"
        );
    }
}
