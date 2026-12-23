use crate::SorochargeError;

#[cfg(feature = "http")]
use std::time::Duration;

const PUBNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// Maximum number of attempts for [`retry_get`] before giving up.
#[cfg(feature = "http")]
const MAX_RETRY_ATTEMPTS: u32 = 3;

/// Attempts and backoff for [`retry_get_with_config`] (issue #465).
///
/// The default is exactly what [`retry_get`] does: 3 attempts, `1s` then
/// `2s` between them, no jitter.
#[cfg(feature = "http")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryConfig {
    /// Attempts in all, the first included. `0` is treated as `1`.
    pub max_attempts: u32,
    /// The wait after the first failed attempt; it doubles after each
    /// further one.
    pub base_delay: Duration,
    /// The longest a single wait may be.
    pub max_delay: Duration,
    /// When true, each wait is drawn at random from zero up to the computed
    /// delay ("full jitter"), so many clients that failed together do not
    /// all retry at the same moment.
    pub jitter: bool,
}

#[cfg(feature = "http")]
impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: MAX_RETRY_ATTEMPTS,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            jitter: false,
        }
    }
}

/// The wait after failed attempt `attempt` (counting from 1) under `config`.
#[cfg(feature = "http")]
fn backoff_for(config: &RetryConfig, attempt: u32) -> Duration {
    let doublings = attempt.saturating_sub(1).min(31);
    let delay = config
        .base_delay
        .saturating_mul(1u32 << doublings)
        .min(config.max_delay);
    if !config.jitter || delay.is_zero() {
        return delay;
    }
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        // No entropy: wait half the delay rather than none.
        return delay / 2;
    }
    let nanos = u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX);
    Duration::from_nanos(u64::from_le_bytes(buf) % nanos.max(1))
}

/// Maps a Stellar network passphrase to its CAIP-2 identifier.
///
/// Exists so the x402 and MPP adapters share one mapping instead of each
/// keeping a copy that could drift. Any passphrase other than mainnet's or
/// testnet's fails closed rather than guessing a network.
///
/// # Errors
///
/// Returns [`SorochargeError::UnsupportedNetwork`] for any other passphrase.
///
/// # Examples
///
/// ```
/// use sorocharge_signer::{caip2_for_passphrase, SorochargeError};
///
/// assert_eq!(
///     caip2_for_passphrase("Test SDF Network ; September 2015"),
///     Ok("stellar:testnet"),
/// );
/// assert_eq!(
///     caip2_for_passphrase("Public Global Stellar Network ; September 2015"),
///     Ok("stellar:pubnet"),
/// );
///
/// // Anything else fails closed — including a CAIP-2 id passed where a
/// // passphrase was expected — and the error carries the input verbatim.
/// assert_eq!(
///     caip2_for_passphrase("stellar:testnet"),
///     Err(SorochargeError::UnsupportedNetwork {
///         network: "stellar:testnet".to_string(),
///     }),
/// );
/// ```
pub fn caip2_for_passphrase(network_passphrase: &str) -> Result<&'static str, SorochargeError> {
    match network_passphrase {
        PUBNET_PASSPHRASE => Ok("stellar:pubnet"),
        TESTNET_PASSPHRASE => Ok("stellar:testnet"),
        other => Err(SorochargeError::UnsupportedNetwork {
            network: other.to_string(),
        }),
    }
}

/// Retries an HTTP GET request with bounded backoff for transient failures.
///
/// This is the single home of the retry/backoff logic shared by the
/// `sorocharge-x402` and `sorocharge-mpp` clients. Each client supplies its
/// own `map_error` closure so the error type stays crate-specific; the
/// retry/backoff semantics themselves live here and cannot drift between the
/// two adapters.
///
/// - Retries up to `MAX_RETRY_ATTEMPTS` times.
/// - Only connection-level failures (the `Err` arm of `send()`) are retried.
///   Protocol-level responses (`200`, `402`, `5xx`, …) are returned to the
///   caller immediately — they are deliberate server responses, not transient
///   failures.
/// - Between retries, waits with exponential backoff. The sleep happens only
///   after a failed attempt that is *not* the last, so with
///   `MAX_RETRY_ATTEMPTS` = 3 it runs only after attempts 1 and 2: the
///   delays are `1s` then `2s`, totalling `3s` of backoff. (There is no `4s`
///   sleep — attempt 3 fails without one.)
/// - Every attempt respects the HTTP client's `request_timeout`, so the
///   worst-case total wall-clock time is `timeout * 3 + 3s`: three request
///   timeouts plus the `1s` and `2s` inter-attempt sleeps.
/// - On success, returns the successful response immediately.
/// - On final failure, returns the last error, produced by `map_error`.
///
/// # Parameters
///
/// - `http` — the (already timeout-configured) `reqwest::Client`.
/// - `url` — the URL to GET, cloned per attempt.
/// - `map_error` — converts a failure reason string into the caller's error
///   type.
#[cfg(feature = "http")]
pub async fn retry_get<F, E>(
    http: &reqwest::Client,
    url: impl reqwest::IntoUrl + Clone,
    map_error: F,
) -> Result<reqwest::Response, E>
where
    F: Fn(String) -> E,
{
    retry_get_with_config(http, url, RetryConfig::default(), map_error).await
}

/// [`retry_get`] with the attempts and backoff set by `config` (issue #465):
/// the wait after failed attempt `n` is `base_delay * 2^(n-1)`, capped at
/// `max_delay`, and drawn at random below that when `config.jitter` is set.
/// As in `retry_get`, only connection-level failures are retried and the
/// last attempt never waits.
///
/// # Parameters
///
/// - `http` — the (already timeout-configured) `reqwest::Client`.
/// - `url` — the URL to GET, cloned per attempt.
/// - `config` — attempts and backoff.
/// - `map_error` — converts a failure reason string into the caller's error
///   type.
#[cfg(feature = "http")]
pub async fn retry_get_with_config<F, E>(
    http: &reqwest::Client,
    url: impl reqwest::IntoUrl + Clone,
    config: RetryConfig,
    map_error: F,
) -> Result<reqwest::Response, E>
where
    F: Fn(String) -> E,
{
    let max_attempts = config.max_attempts.max(1);
    let mut attempt = 0u32;
    let mut last_error = map_error("exhausted retries".to_string());
    while attempt < max_attempts {
        attempt += 1;
        match http.get(url.clone()).send().await {
            Ok(resp) => {
                // Protocol-level responses (200, 402, 5xx, …) are deliberate
                // server answers, not transient failures: return them as-is.
                return Ok(resp);
            }
            Err(e) => {
                last_error = map_error(format!("request attempt {attempt} failed: {e}"));
                if attempt < max_attempts {
                    tokio::time::sleep(backoff_for(&config, attempt)).await;
                }
            }
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_passphrases_to_caip2() {
        assert_eq!(
            caip2_for_passphrase(PUBNET_PASSPHRASE),
            Ok("stellar:pubnet")
        );
        assert_eq!(
            caip2_for_passphrase(TESTNET_PASSPHRASE),
            Ok("stellar:testnet")
        );
    }

    /// `UnsupportedNetwork` is the only failure here, and it carries the
    /// rejected passphrase verbatim — including a CAIP-2 id mistakenly
    /// passed where a passphrase was expected.
    #[test]
    fn unknown_passphrase_is_unsupported_network_carrying_it_verbatim() {
        for bad in [
            "stellar:testnet",
            "",
            "Test SDF Future Network ; October 2022",
        ] {
            assert_eq!(
                caip2_for_passphrase(bad),
                Err(SorochargeError::UnsupportedNetwork {
                    network: bad.to_string(),
                })
            );
        }
    }

    #[cfg(all(test, feature = "http"))]
    mod retry_get_tests {
        use super::*;

        /// A connection-refused address: nothing is listening, so every
        /// attempt fails at the transport level immediately. This exercises
        /// the retry-exhaustion path without needing an HTTP server.
        async fn refused_client() -> (reqwest::Client, String) {
            // Bind then drop so the port is (almost certainly) closed.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind ephemeral port");
            let addr = listener.local_addr().expect("read bound address");
            drop(listener);
            let url = format!("http://{addr}/");
            let http = reqwest::Client::builder()
                .timeout(Duration::from_millis(10))
                .build()
                .expect("http client");
            (http, url)
        }

        #[tokio::test]
        async fn connection_refusal_exhausts_all_attempts_and_reports_final_attempt() {
            let (http, url) = refused_client().await;
            let result = retry_get(&http, url, |reason| TestError { reason }).await;
            assert!(
                matches!(result, Err(TestError { ref reason }) if reason.contains("request attempt 3")),
                "expected all {MAX_RETRY_ATTEMPTS} attempts to be reported, got {result:?}"
            );
        }

        /// With tokio's clock paused, the only time `retry_get` spends is its
        /// own backoff plus each attempt's bounded request timeout.
        /// `start_paused` auto-advances the clock across every timer, so the
        /// backoff sleeps — 1s after attempt 1 and 2s after attempt 2, never
        /// after the final attempt — contribute exactly 3s, and the three
        /// 10ms request timeouts contribute at most a further 30ms. The
        /// assertion brackets the total in `[3s, 4s)`: the lower bound proves
        /// both inter-attempt sleeps ran, and the upper bound proves there is
        /// no third (4s) sleep — the exact "1s, 2s, no 4s" correction this
        /// change documents. (A spurious 4s sleep would push the total past
        /// 4s; the per-attempt timeout can never make up that gap.)
        #[tokio::test(start_paused = true)]
        async fn retry_respects_custom_config_and_jitter_bounds() {
            let (http, url) = refused_client().await;
            let config = RetryConfig {
                max_attempts: 3,
                base_delay: Duration::from_millis(200),
                max_delay: Duration::from_secs(2),
                jitter: true,
            };
            let start = tokio::time::Instant::now();
            let result =
                retry_get_with_config(&http, url, config, |reason| TestError { reason }).await;
            let elapsed = start.elapsed();
            assert!(
                matches!(result, Err(TestError { ref reason }) if reason.contains("request attempt 3")),
                "expected 3 attempts, got {result:?}"
            );
            // Jittered waits stay below 200ms and 400ms; the three bounded
            // request timeouts add at most 30ms.
            assert!(
                elapsed < Duration::from_millis(630),
                "jittered backoff exceeded its bounds: {elapsed:?}"
            );
        }

        #[test]
        fn backoff_doubles_and_is_capped() {
            let config = RetryConfig {
                max_attempts: 10,
                base_delay: Duration::from_millis(100),
                max_delay: Duration::from_millis(500),
                jitter: false,
            };
            let delays: Vec<_> = (1..=5).map(|n| backoff_for(&config, n)).collect();
            assert_eq!(
                delays,
                [100, 200, 400, 500, 500]
                    .map(Duration::from_millis)
                    .to_vec()
            );
            assert_eq!(
                backoff_for(&RetryConfig::default(), 1),
                Duration::from_secs(1)
            );
            assert_eq!(
                backoff_for(&RetryConfig::default(), 2),
                Duration::from_secs(2)
            );
        }

        #[tokio::test(start_paused = true)]
        async fn backoff_sleeps_total_three_seconds() {
            let (http, url) = refused_client().await;
            let start = tokio::time::Instant::now();
            let result = retry_get(&http, url, |reason| TestError { reason }).await;
            assert!(
                result.is_err(),
                "connection refused should exhaust all retries, got {result:?}"
            );
            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_secs(3) && elapsed < Duration::from_secs(4),
                "backoff should total 1s + 2s = 3s (plus only the bounded per-attempt \
                 timeouts, well under 1s) and must not include a third 4s sleep; got {elapsed:?}"
            );
        }

        #[derive(Debug, PartialEq, Eq)]
        struct TestError {
            reason: String,
        }
    }
}
