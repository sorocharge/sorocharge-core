//! Converting a wall-clock allowance into a ledger count from the network's
//! measured ledger close time, rather than assuming 5 seconds.
//!
//! Both the x402 `exact` scheme and MPP `draft-stellar-charge-00` bound an
//! authorization entry's expiry by `currentLedger + ceil(seconds /
//! estimatedLedgerSeconds)`. The payer computes that bound when it signs, and
//! the server re-derives it from its own clock and the live ledger when it
//! verifies. With a fixed 5-second estimate the two drift apart whenever
//! ledgers close slower than 5 seconds: the server's remaining seconds run
//! down faster than the ledger count advances, so a payer that used its full
//! allowance fails the server's `ExpirationExceedsAllowance` check. That
//! failure was observed live (see `docs/WAVE2_BACKLOG.md`), and it is why the
//! clients halve their allowance. Measuring the real average keeps both sides
//! in step.
//!
//! [`LedgerCloseEstimate`] is the pure part (always compiled, wasm-safe).
//! [`LedgerCloseEstimator`], behind the `rpc` feature, measures it from a
//! Stellar RPC and caches the result.

/// The fallback ledger close time, in milliseconds: the spec's own default
/// `estimatedLedgerSeconds` of 5, used whenever a live measurement is not
/// available.
pub const DEFAULT_LEDGER_CLOSE_MILLIS: u64 = 5_000;

/// The shortest close time a measurement is allowed to report: 2 seconds.
///
/// A shorter estimate turns the same number of seconds into more ledgers,
/// i.e. a longer-lived authorization, so the floor bounds how far a bad or
/// degenerate sample (two ledgers reported in the same second, a clock
/// glitch) can stretch an expiry. It sits below every close time Stellar has
/// targeted, so a genuine measurement is never clamped by it.
pub const MIN_LEDGER_CLOSE_MILLIS: u64 = 2_000;

/// The longest close time a measurement is allowed to report: 30 seconds.
///
/// A longer estimate turns seconds into fewer ledgers, i.e. a shorter
/// authorization. The ceiling stops a stalled network from shrinking every
/// window to a ledger or two while still covering any slowdown Stellar has
/// actually seen.
pub const MAX_LEDGER_CLOSE_MILLIS: u64 = 30_000;

/// How many ledgers back the average is measured over: about eight to ten
/// minutes of a healthy network. Long enough that one slow ledger does not
/// swing the estimate, short enough to follow a sustained slowdown.
pub const LEDGER_CLOSE_SAMPLE_LEDGERS: u32 = 100;

/// Where a [`LedgerCloseEstimate`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerCloseSource {
    /// Averaged over this many ledgers' close times.
    Measured {
        /// The number of ledger intervals the average spans.
        ledgers: u32,
    },
    /// No measurement was available; [`DEFAULT_LEDGER_CLOSE_MILLIS`] is used.
    Fallback,
}

/// An estimate of the network's average ledger close time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerCloseEstimate {
    millis: u64,
    source: LedgerCloseSource,
}

impl LedgerCloseEstimate {
    /// The spec's 5-second default, for when nothing better is known.
    pub const FALLBACK: Self = Self {
        millis: DEFAULT_LEDGER_CLOSE_MILLIS,
        source: LedgerCloseSource::Fallback,
    };

    /// Averages the close time between two observed ledgers, each given as
    /// `(sequence, close time in Unix seconds)`, and clamps the result into
    /// [`MIN_LEDGER_CLOSE_MILLIS`]..=[`MAX_LEDGER_CLOSE_MILLIS`].
    ///
    /// Returns `None` when the observations cannot be averaged: the newer
    /// ledger is not after the older one, or its close time is earlier.
    /// Callers fall back to [`LedgerCloseEstimate::FALLBACK`] rather than
    /// guess.
    pub fn from_observations(older: (u32, i64), newer: (u32, i64)) -> Option<Self> {
        let ledgers = newer.0.checked_sub(older.0).filter(|&n| n > 0)?;
        let seconds = u64::try_from(newer.1.checked_sub(older.1)?).ok()?;
        let millis = seconds.saturating_mul(1_000) / u64::from(ledgers);
        Some(Self {
            millis: millis.clamp(MIN_LEDGER_CLOSE_MILLIS, MAX_LEDGER_CLOSE_MILLIS),
            source: LedgerCloseSource::Measured { ledgers },
        })
    }

    /// The estimated close time of one ledger, in milliseconds.
    pub fn millis(self) -> u64 {
        self.millis
    }

    /// Where the estimate came from.
    pub fn source(self) -> LedgerCloseSource {
        self.source
    }

    /// Whether this is the 5-second fallback rather than a measurement.
    pub fn is_fallback(self) -> bool {
        self.source == LedgerCloseSource::Fallback
    }

    /// How many ledgers `seconds` spans at this close time, rounded up: the
    /// `ceil(seconds / estimatedLedgerSeconds)` both specs bound an
    /// authorization's expiry with. With the fallback this is exactly the
    /// old `seconds.div_ceil(5)`.
    pub fn ledgers_within(self, seconds: u64) -> u64 {
        seconds.saturating_mul(1_000).div_ceil(self.millis)
    }
}

impl Default for LedgerCloseEstimate {
    fn default() -> Self {
        Self::FALLBACK
    }
}

#[cfg(feature = "rpc")]
pub use self::rpc::{estimate_ledger_close, LedgerCloseEstimator};

#[cfg(feature = "rpc")]
mod rpc {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use stellar_rpc_client::LedgerStart;

    use super::{LedgerCloseEstimate, DEFAULT_LEDGER_CLOSE_MILLIS, LEDGER_CLOSE_SAMPLE_LEDGERS};

    /// Measures the average ledger close time over the last
    /// [`LEDGER_CLOSE_SAMPLE_LEDGERS`] ledgers with one `getLedgers` call,
    /// bounded by `timeout`.
    ///
    /// It never fails: if the RPC errors, times out, returns something that
    /// cannot be averaged, or the chain is too young to sample, it logs a
    /// warning (through the `log` facade) and returns
    /// [`LedgerCloseEstimate::FALLBACK`], so a payment is never blocked on
    /// this estimate alone.
    ///
    /// `latest_ledger` is the sequence the caller already fetched with
    /// `getLatestLedger`; it only chooses where the sample starts, and the
    /// average runs to the latest ledger the `getLedgers` response reports.
    pub async fn estimate_ledger_close(
        rpc: &stellar_rpc_client::Client,
        latest_ledger: u32,
        timeout: Duration,
    ) -> LedgerCloseEstimate {
        match measure(rpc, latest_ledger, timeout).await {
            Ok(estimate) => estimate,
            Err(reason) => {
                log::warn!(
                    "sorocharge: could not measure the ledger close time ({reason}); \
                     using the {DEFAULT_LEDGER_CLOSE_MILLIS} ms default"
                );
                LedgerCloseEstimate::FALLBACK
            }
        }
    }

    async fn measure(
        rpc: &stellar_rpc_client::Client,
        latest_ledger: u32,
        timeout: Duration,
    ) -> Result<LedgerCloseEstimate, String> {
        let start = latest_ledger
            .saturating_sub(LEDGER_CLOSE_SAMPLE_LEDGERS)
            .max(1);
        if start >= latest_ledger {
            return Err(format!("ledger {latest_ledger} is too early to sample"));
        }
        let response = tokio::time::timeout(
            timeout,
            rpc.get_ledgers(LedgerStart::Ledger(start), Some(1), None),
        )
        .await
        .map_err(|_| format!("getLedgers did not answer within {timeout:?}"))?
        .map_err(|e| format!("getLedgers failed: {e}"))?;
        let first = response
            .ledgers
            .first()
            .ok_or_else(|| "getLedgers returned no ledgers".to_string())?;
        let first_close: i64 = first
            .ledger_close_time
            .parse()
            .map_err(|_| format!("unreadable ledgerCloseTime {:?}", first.ledger_close_time))?;
        LedgerCloseEstimate::from_observations(
            (first.sequence, first_close),
            (response.latest_ledger, response.latest_ledger_close_time),
        )
        .ok_or_else(|| {
            format!(
                "ledger {} closed at {first_close} and ledger {} at {} cannot be averaged",
                first.sequence, response.latest_ledger, response.latest_ledger_close_time
            )
        })
    }

    /// Measures the ledger close time and keeps the result for a while.
    ///
    /// `getLedgers` returns each ledger's full metadata, which is large on a
    /// busy network, so a client or server holds one estimator and pays for
    /// a measurement at most once per [`ttl`](Self::with_ttl) instead of on
    /// every payment. A fallback is cached too, so an RPC that does not
    /// serve `getLedgers` costs one warning per interval, not one per
    /// request.
    #[derive(Debug)]
    pub struct LedgerCloseEstimator {
        ttl: Duration,
        cached: Mutex<Option<(Instant, LedgerCloseEstimate)>>,
    }

    impl LedgerCloseEstimator {
        /// How long an estimate is reused by default: ten minutes, about
        /// the span one measurement covers.
        pub const DEFAULT_TTL: Duration = Duration::from_secs(600);

        /// An estimator that keeps each estimate for
        /// [`DEFAULT_TTL`](Self::DEFAULT_TTL).
        pub fn new() -> Self {
            Self::with_ttl(Self::DEFAULT_TTL)
        }

        /// An estimator that keeps each estimate for `ttl`. A zero `ttl`
        /// measures on every call.
        pub fn with_ttl(ttl: Duration) -> Self {
            Self {
                ttl,
                cached: Mutex::new(None),
            }
        }

        /// The cached estimate if it is fresh, otherwise a new measurement
        /// (see [`estimate_ledger_close`]). Never fails.
        pub async fn estimate(
            &self,
            rpc: &stellar_rpc_client::Client,
            latest_ledger: u32,
            timeout: Duration,
        ) -> LedgerCloseEstimate {
            if let Some(fresh) = self.fresh() {
                return fresh;
            }
            let estimate = estimate_ledger_close(rpc, latest_ledger, timeout).await;
            if let Ok(mut cached) = self.cached.lock() {
                *cached = Some((Instant::now(), estimate));
            }
            estimate
        }

        fn fresh(&self) -> Option<LedgerCloseEstimate> {
            let cached = self.cached.lock().ok()?;
            let (at, estimate) = (*cached)?;
            (at.elapsed() < self.ttl).then_some(estimate)
        }
    }

    impl Default for LedgerCloseEstimator {
        fn default() -> Self {
            Self::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn averages_and_clamps_observed_close_times() {
        type Observation = (u32, i64);
        let cases: [(&str, Observation, Observation, Option<u64>); 8] = [
            ("on target", (1_000, 0), (1_100, 500), Some(5_000)),
            // The live failure the fixed 5s could not follow.
            ("slow network", (1_000, 0), (1_100, 620), Some(6_200)),
            ("fast network", (1_000, 0), (1_100, 250), Some(2_500)),
            (
                "faster than the floor",
                (1_000, 0),
                (1_100, 100),
                Some(2_000),
            ),
            (
                "same-second timestamps",
                (1_000, 50),
                (1_100, 50),
                Some(2_000),
            ),
            ("stalled network", (1_000, 0), (1_100, 9_000), Some(30_000)),
            (
                "newer ledger is not after the older",
                (1_100, 0),
                (1_100, 500),
                None,
            ),
            ("close time runs backwards", (1_000, 500), (1_100, 0), None),
        ];
        for (name, older, newer, want) in cases {
            let got = LedgerCloseEstimate::from_observations(older, newer).map(|e| e.millis());
            assert_eq!(got, want, "{name}");
        }
        let measured = LedgerCloseEstimate::from_observations((1_000, 0), (1_100, 620)).unwrap();
        assert_eq!(
            measured.source(),
            LedgerCloseSource::Measured { ledgers: 100 }
        );
        assert!(!measured.is_fallback());
    }

    #[test]
    fn ledgers_within_rounds_up_like_the_spec() {
        // The fallback reproduces the old `seconds.div_ceil(5)` exactly, so
        // nothing changes where no measurement is available.
        for seconds in [0, 1, 4, 5, 6, 59, 60, 300, 3_600] {
            assert_eq!(
                LedgerCloseEstimate::FALLBACK.ledgers_within(seconds),
                seconds.div_ceil(5),
                "{seconds}s"
            );
        }
        let slow = LedgerCloseEstimate::from_observations((0, 0), (100, 620)).unwrap();
        // 300 s at 6.2 s per ledger is 48.39 ledgers: 49, where the fixed
        // estimate claimed 60 — the gap that failed the server's check.
        assert_eq!(slow.ledgers_within(300), 49);
        let fast = LedgerCloseEstimate::from_observations((0, 0), (100, 250)).unwrap();
        assert_eq!(fast.ledgers_within(300), 120);
        assert_eq!(slow.ledgers_within(u64::MAX), u64::MAX.div_ceil(6_200));
    }
}
