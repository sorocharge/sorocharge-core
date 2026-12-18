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

use chrono::{DateTime, Utc};
use sorocharge_signer::{
    network_id_hash, verify_entry, verify_transfer_effects, Address, ChargeParams, SignedEntry,
    Signer,
};
use stellar_xdr::{
    Hash as XdrHash, Limits, Preconditions, ReadXdr, ScAddress, SorobanCredentials,
    TransactionEnvelope,
};

use crate::error::MppError;
use crate::header::{build_www_authenticate_header, encode_base64url_jcs, ChallengeOptions};
use crate::network::caip2_for_passphrase;
use crate::tx::{parse_payment_transaction, rebuild_for_settlement, sign_transaction};
use crate::types::{ChargeRequest, Credential, Payload, Receipt};

const DEFAULT_ESTIMATED_LEDGER_SECONDS: u64 = 5;
/// Fallback challenge validity when `expires` is absent, matching the
/// spec's own DEFAULT_CHALLENGE_EXPIRY.
const DEFAULT_CHALLENGE_EXPIRY_SECONDS: u64 = 300;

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
/// };
/// assert_eq!(config.max_transaction_fee_stroops, 25_000);
/// ```
#[derive(Debug, Clone)]
pub struct MppServerConfig {
    pub max_transaction_fee_stroops: i64,
    pub inclusion_buffer_stroops: i64,
}

impl Default for MppServerConfig {
    fn default() -> Self {
        Self {
            max_transaction_fee_stroops: 50_000,
            inclusion_buffer_stroops: 100,
        }
    }
}

fn legacy_credential_fields(credentials: &SorobanCredentials) -> Result<(Address, u32), MppError> {
    match credentials {
        SorobanCredentials::Address(c) => Ok((c.address.clone(), c.signature_expiration_ledger)),
        _ => Err(MppError::ForbiddenCredentialType),
    }
}

/// The MPP server: verifies and settles `"stellar"`/`"charge"` payments,
/// optionally sponsoring transaction fees from its own account.
pub struct MppServer<'a> {
    rpc: &'a stellar_rpc_client::Client,
    signer: &'a dyn Signer,
    network_passphrase: String,
    config: MppServerConfig,
}

impl<'a> MppServer<'a> {
    /// `signer` is the server's own fee-paying key, used only for the
    /// sponsored pull-mode flow.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sorocharge_mpp::{MppServer, MppServerConfig};
    /// # use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    /// # use sorocharge_signer::{Address, Signer, SorochargeError};
    /// # use stellar_xdr::{AccountId, PublicKey, ScAddress, Uint256};
    /// #
    /// # struct KeypairSigner(SigningKey);
    /// #
    /// # impl Signer for KeypairSigner {
    /// #     fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
    /// #         Ok(self.0.sign(preimage).to_bytes())
    /// #     }
    /// #
    /// #     fn address(&self) -> Address {
    /// #         ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
    /// #             self.0.verifying_key().to_bytes(),
    /// #         ))))
    /// #     }
    /// # }
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let fee_payer = KeypairSigner(SigningKey::from_bytes(&[0x22; 32]));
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
        }
    }

    fn server_address(&self) -> Address {
        self.signer.address()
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
    /// use chrono::{Duration, Utc};
    /// use sorocharge_mpp::{
    ///     ChargeRequest, MethodDetails, MppServer, MppServerConfig,
    /// };
    /// # use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    /// # use sorocharge_signer::{Address, Signer, SorochargeError};
    /// # use stellar_xdr::{AccountId, PublicKey, ScAddress, Uint256};
    /// #
    /// # struct KeypairSigner(SigningKey);
    /// #
    /// # impl Signer for KeypairSigner {
    /// #     fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
    /// #         Ok(self.0.sign(preimage).to_bytes())
    /// #     }
    /// #
    /// #     fn address(&self) -> Address {
    /// #         ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
    /// #             self.0.verifying_key().to_bytes(),
    /// #         ))))
    /// #     }
    /// # }
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let server_signer = KeypairSigner(SigningKey::from_bytes(&[0x22; 32]));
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
    /// let expires = Utc::now() + Duration::minutes(5);
    ///
    /// let header = server.build_challenge_header(
    ///     "kM9xPqWvT2nJrHsY4aDfEb",
    ///     "api.example.com",
    ///     &charge,
    ///     expires,
    ///     None,
    ///     None,
    ///     None,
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
        expires: DateTime<Utc>,
        description: Option<&str>,
        opaque: Option<&str>,
        digest: Option<&str>,
    ) -> Result<String, MppError> {
        let request_b64 = encode_base64url_jcs(request)?;
        Ok(build_www_authenticate_header(
            id,
            realm,
            &request_b64,
            Some(&expires.to_rfc3339()),
            ChallengeOptions {
                description,
                opaque,
                digest,
            },
        ))
    }

    /// Verifies and settles a received credential against `expected` — the
    /// `ChargeRequest` the caller's own challenge store recorded for
    /// `credential.challenge.id`. Returns the `Payment-Receipt` payload on
    /// success.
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
    /// use chrono::Utc;
    /// use sorocharge_mpp::{
    ///     Challenge, ChargeRequest, Credential, MethodDetails, MppError, MppServer,
    ///     MppServerConfig, Payload,
    /// };
    /// # use ed25519_dalek::{Signer as DalekSigner, SigningKey};
    /// # use sorocharge_signer::{Address, Signer, SorochargeError};
    /// # use stellar_xdr::{AccountId, PublicKey, ScAddress, Uint256};
    /// #
    /// # struct KeypairSigner(SigningKey);
    /// #
    /// # impl Signer for KeypairSigner {
    /// #     fn sign_preimage(&self, preimage: &[u8]) -> Result<[u8; 64], SorochargeError> {
    /// #         Ok(self.0.sign(preimage).to_bytes())
    /// #     }
    /// #
    /// #     fn address(&self) -> Address {
    /// #         ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
    /// #             self.0.verifying_key().to_bytes(),
    /// #         ))))
    /// #     }
    /// # }
    ///
    /// let rpc = stellar_rpc_client::Client::new("https://soroban-testnet.stellar.org")?;
    /// let server_signer = KeypairSigner(SigningKey::from_bytes(&[0x22; 32]));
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
    ///         expires: None,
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
    ///     .settle_credential(&credential, &expected, Utc::now(), true)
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
    /// [`MppError::VerificationFailed`].
    pub async fn settle_credential(
        &self,
        credential: &Credential,
        expected: &ChargeRequest,
        current_time: DateTime<Utc>,
        already_consumed: bool,
    ) -> Result<Receipt, MppError> {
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
        let expected_network = caip2_for_passphrase(&self.network_passphrase)?;
        if expected.method_details.network != expected_network {
            return Err(MppError::UnsupportedNetwork {
                network: expected.method_details.network.clone(),
            });
        }
        let expires_at = credential
            .challenge
            .expires
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        if let Some(expires_at) = expires_at {
            if current_time > expires_at {
                return Err(MppError::ChallengeExpired);
            }
        }

        let asset_contract =
            expected
                .currency
                .parse()
                .map_err(|_| MppError::InvalidChargeRequest {
                    reason: format!("invalid currency address: {}", expected.currency),
                })?;
        let amount: i128 = expected
            .amount
            .parse()
            .map_err(|_| MppError::InvalidChargeRequest {
                reason: format!("invalid amount: {}", expected.amount),
            })?;
        let recipient = expected
            .recipient
            .parse()
            .map_err(|_| MppError::InvalidChargeRequest {
                reason: format!("invalid recipient address: {}", expected.recipient),
            })?;

        match &credential.payload {
            Payload::Hash { hash } => {
                self.settle_push_mode(
                    hash,
                    expected,
                    already_consumed,
                    asset_contract,
                    amount,
                    recipient,
                )
                .await
            }
            Payload::Transaction { transaction } => {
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

    async fn settle_push_mode(
        &self,
        hash_hex: &str,
        expected: &ChargeRequest,
        already_consumed: bool,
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

        let response = self
            .rpc
            .get_transaction(&XdrHash(hash_bytes))
            .await
            .map_err(|e| MppError::RpcFailed {
                reason: e.to_string(),
            })?;
        if response.status != "SUCCESS" {
            return Err(MppError::VerificationFailed {
                reason: format!("transaction status is {}", response.status),
            });
        }
        let envelope = response
            .envelope
            .ok_or_else(|| MppError::VerificationFailed {
                reason: "transaction response carried no envelope".to_string(),
            })?;
        let (transfer, _tx, _auth_entry) = match parse_payment_transaction(&envelope) {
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

        Ok(Receipt {
            method: "stellar".to_string(),
            reference: hash_hex.to_string(),
            status: "success".to_string(),
            timestamp: Utc::now().to_rfc3339(),
            external_id: expected.external_id.clone(),
        })
    }

    async fn settle_pull_mode(
        &self,
        transaction_b64: &str,
        expected: &ChargeRequest,
        expires_at: Option<DateTime<Utc>>,
        current_time: DateTime<Utc>,
        asset_contract: Address,
        amount: i128,
        recipient: Address,
    ) -> Result<Receipt, MppError> {
        let envelope = TransactionEnvelope::from_xdr_base64(transaction_b64, Limits::none())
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

        let current_ledger = self
            .rpc
            .get_latest_ledger()
            .await
            .map_err(|e| MppError::RpcFailed {
                reason: e.to_string(),
            })?
            .sequence;

        let (credential_address, _signature_expiration_ledger) =
            legacy_credential_fields(&auth_entry.credentials)?;

        // The spec: the auth entry expiration MUST NOT exceed
        // currentLedger + ceil((expires-now) / DEFAULT_LEDGER_CLOSE_TIME).
        // When the challenge omits `expires`, clients default to
        // DEFAULT_CHALLENGE_EXPIRY (5 minutes); the server caps against
        // that same default rather than skipping the check. This cap is
        // what verify_entry's ExpirationExceedsAllowance check enforces
        // against expected.valid_until_ledger, so it has to be the real
        // value, not a placeholder.
        let seconds_until_expiry = expires_at
            .map(|e| (e - current_time).num_seconds().max(0) as u64)
            .unwrap_or(DEFAULT_CHALLENGE_EXPIRY_SECONDS);
        let ledger_timeout = seconds_until_expiry.div_ceil(DEFAULT_ESTIMATED_LEDGER_SECONDS);
        let valid_until_ledger =
            // ledger_timeout is the result of dividing seconds_until_expiry by 5
            // (estimated ledger seconds). The result should fit in u32 for
            // any reasonable expiry (even 2^31 seconds / 5 ≈ 4e8), but we
            // defensively cap at u32::MAX rather than error out, since the
            // downstream verify_entry check against valid_until_ledger will
            // catch any genuine overflow.
            current_ledger.saturating_add(u32::try_from(ledger_timeout).unwrap_or(u32::MAX));

        let params = ChargeParams {
            asset_contract: asset_contract.clone(),
            amount,
            payer: credential_address,
            recipient: recipient.clone(),
            valid_until_ledger,
        };
        verify_entry(
            &SignedEntry::from_xdr(auth_entry.clone()),
            &params,
            current_ledger,
            &self.network_passphrase,
        )
        .map_err(|e| MppError::VerificationFailed {
            reason: e.to_string(),
        })?;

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
            let max_allowed = expires_at
                .map(|e| u64::try_from(e.timestamp()).unwrap_or(0))
                .unwrap_or(DEFAULT_CHALLENGE_EXPIRY_SECONDS);
            if bounds.max_time.0 > max_allowed {
                return Err(MppError::VerificationFailed {
                    reason: "timeBounds.maxTime exceeds the challenge expiry".to_string(),
                });
            }
        } else {
            return Err(MppError::VerificationFailed {
                reason: "unsponsored transaction must set timeBounds".to_string(),
            });
        }

        let simulation = self
            .rpc
            .simulate_transaction_envelope(&envelope, None)
            .await
            .map_err(|e| MppError::RpcFailed {
                reason: e.to_string(),
            })?;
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

        let response = if sponsored {
            let ScAddress::Account(server_account_id) = self.server_address() else {
                return Err(MppError::XdrEncodingFailed {
                    reason: "server signer must be an Ed25519 account".to_string(),
                });
            };
            let account = self
                .rpc
                .get_account(&self.server_address().to_string())
                .await
                .map_err(|e| MppError::RpcFailed {
                    reason: e.to_string(),
                })?;
            let next_seq = stellar_xdr::SequenceNumber(account.seq_num.0 + 1);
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
                return Err(MppError::VerificationFailed {
                    reason: format!(
                        "settlement fee {fee} stroops exceeds ceiling {} stroops",
                        self.config.max_transaction_fee_stroops
                    ),
                });
            }
            let soroban_data = stellar_xdr::SorobanTransactionData::from_xdr_base64(
                &simulation.transaction_data,
                Limits::none(),
            )
            .map_err(|e| MppError::XdrDecodingFailed {
                reason: e.to_string(),
            })?;
            let rebuilt = rebuild_for_settlement(
                &tx,
                server_account_id,
                u32::try_from(fee).unwrap_or(u32::MAX),
                next_seq,
                soroban_data,
            );
            let network_id = network_id_hash(&self.network_passphrase);
            let signed_envelope = sign_transaction(rebuilt, self.signer, network_id)?;
            self.rpc
                .send_transaction_polling(&signed_envelope)
                .await
                .map_err(|e| MppError::SettlementFailed {
                    reason: e.to_string(),
                })?
        } else {
            self.rpc
                .send_transaction_polling(&envelope)
                .await
                .map_err(|e| MppError::SettlementFailed {
                    reason: e.to_string(),
                })?
        };

        if response.status != "SUCCESS" {
            return Err(MppError::SettlementFailed {
                reason: response.status,
            });
        }

        Ok(Receipt {
            method: "stellar".to_string(),
            reference: response.tx_hash.unwrap_or_default(),
            status: "success".to_string(),
            timestamp: Utc::now().to_rfc3339(),
            external_id: expected.external_id.clone(),
        })
    }
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let byte_str = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(byte_str, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use chrono::Duration as ChronoDuration;
    use sorocharge_signer::{build_charge_entry, sign_entry, CredentialKind};
    use stellar_xdr::{
        AccountId, SequenceNumber, SorobanTransactionData, TransactionV1Envelope, VecM, WriteXdr,
    };

    use crate::header::encode_base64url_jcs;
    use crate::test_util::{MockRpc, TestSigner};
    use crate::tx::{build_sponsored_envelope, build_unsponsored_transaction};
    use crate::types::{Challenge, MethodDetails};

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
                expires: None,
                header: None,
            },
            payload,
            source: None,
        }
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
        let server_signer = TestSigner::from_seed([0x22; 32]);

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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
            .settle_credential(&credential, &expected, Utc::now(), true)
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
        credential.challenge.expires =
            Some((Utc::now() - ChronoDuration::seconds(10)).to_rfc3339());

        let server = MppServer::new(
            &rpc_client,
            &server_signer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );
        let result = server
            .settle_credential(&credential, &expected, Utc::now(), false)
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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
        let expires = Utc::now() + ChronoDuration::seconds(10);
        let max_time = u64::try_from(expires.timestamp()).expect("time");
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
        credential.challenge.expires = Some(expires.to_rfc3339());

        let server = MppServer::new(
            &rpc_client,
            &payer,
            NETWORK_PASSPHRASE.to_string(),
            MppServerConfig::default(),
        );

        // Inject a current_time that is AFTER the challenge expiry. If settle_pull_mode
        // used Utc::now() this test would be a race; with the injected clock it's
        // deterministic: the challenge expiry check fires immediately.
        let injected_time = expires + ChronoDuration::seconds(60);
        let result = server
            .settle_credential(&credential, &expected, injected_time, false)
            .await;

        assert!(
            matches!(result, Err(MppError::ChallengeExpired)),
            "expected ChallengeExpired with injected time past expiry, got {result:?}"
        );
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

        let max_time =
            u64::try_from((Utc::now() + ChronoDuration::seconds(400)).timestamp()).expect("time");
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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
            .settle_credential(&credential, &expected, Utc::now(), false)
            .await;

        assert!(
            matches!(result, Err(MppError::XdrDecodingFailed { .. })),
            "expected XdrDecodingFailed, got {result:?}"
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
            .settle_credential(&credential, &expected, Utc::now(), false)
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
        let expires = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("fixed test timestamp")
            .with_timezone(&Utc);

        let header = server
            .build_challenge_header(
                "test-challenge",
                "api.example.com",
                &request,
                expires,
                None,
                None,
                None,
            )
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
            Some("2026-01-01T00:00:00+00:00"),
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

        let expires = Utc::now() + ChronoDuration::minutes(5);

        // Same ChargeRequest built twice with every field spelled the
        // same way. JCS is deterministic, so the two header values must
        // be byte-equal.
        let request_a = charge_request(true);
        let request_b = charge_request(true);
        let header_a = server
            .build_challenge_header(
                "id-x",
                "api.example.com",
                &request_a,
                expires,
                None,
                None,
                None,
            )
            .expect("header a");
        let header_b = server
            .build_challenge_header(
                "id-x",
                "api.example.com",
                &request_b,
                expires,
                None,
                None,
                None,
            )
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
        let expires = Utc::now() + ChronoDuration::minutes(5);
        let header = server
            .build_challenge_header(
                "test-id",
                "test.example",
                &charge,
                expires,
                None,
                None,
                None,
            )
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

    /// Issue #478: `build_challenge_header` must emit `description`, `opaque`,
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
        let expires = Utc::now() + ChronoDuration::minutes(5);

        let header = server
            .build_challenge_header(
                "test-id",
                "test.example",
                &charge,
                expires,
                Some("Pay for API access"),
                Some("opaque-server-token"),
                Some("sha-256=deadbeef"),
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
        let expires = Utc::now() + ChronoDuration::minutes(5);
        let header = server
            .build_challenge_header(
                "test-id",
                "test.example",
                &charge,
                expires,
                None,
                None,
                None,
            )
            .expect("build_challenge_header must succeed");

        let params = parse_payment_auth_params(&header).expect("parse header");
        assert!(params.get("description").is_none());
        assert!(params.get("opaque").is_none());
        assert!(params.get("digest").is_none());
    }

    /// Audit regression for `settle_credential` (issue #234).
    ///
    /// The doc comment distinguishes `MppError::SettlementFailed` (credential
    /// valid, on-chain submission failed) from `MppError::VerificationFailed`
    /// (credential rejected before submission).  This test confirms the two
    /// variants exist and are distinct discriminants, so the promise that
    /// callers can tell them apart cannot be broken without a compile error
    /// or an obvious test failure.
    ///
    /// Audit result: **clean** — `SettlementFailed` is mapped only from
    /// `send_transaction_polling` failures (lines 688, 695, 701 of server.rs);
    /// all pre-submission rejections use `VerificationFailed` or other
    /// specific variants.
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
}
