use std::future::Future;
use std::time::Duration;

use crate::error::MppError;

pub(crate) async fn call_with_timeout<T, E>(
    timeout: Duration,
    method: &'static str,
    call: impl Future<Output = Result<T, E>>,
    map_error: impl FnOnce(E) -> MppError,
) -> Result<T, MppError> {
    tokio::time::timeout(timeout, call)
        .await
        .map_err(|_| MppError::RpcTimeout {
            method: method.to_string(),
        })?
        .map_err(map_error)
}

/// The shared ledger close-time helper (`sorocharge_signer::ledger_time`)
/// exercised against this crate's mock Stellar RPC: the signer crate has no
/// RPC server of its own to test against.
#[cfg(test)]
mod ledger_close_tests {
    use std::time::Duration;

    use sorocharge_signer::{LedgerCloseEstimate, LedgerCloseEstimator, LedgerCloseSource};

    use crate::test_util::MockRpc;

    const CURRENT_LEDGER: u32 = 5_000;

    fn count(rpc: &MockRpc, method: &str) -> usize {
        rpc.methods()
            .iter()
            .filter(|m| m.as_str() == method)
            .count()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn measures_the_average_over_the_sample_window() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, 1).await;
        rpc.set_ledger_close_millis(6_200);
        let client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");

        let estimate = LedgerCloseEstimator::new()
            .estimate(&client, CURRENT_LEDGER, Duration::from_secs(5))
            .await;
        assert_eq!(estimate.millis(), 6_200);
        assert_eq!(
            estimate.source(),
            LedgerCloseSource::Measured { ledgers: 100 }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reuses_a_measurement_until_its_ttl_expires() {
        let rpc = MockRpc::spawn(CURRENT_LEDGER, 1).await;
        rpc.set_ledger_close_millis(6_200);
        let client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");

        let cached = LedgerCloseEstimator::new();
        for _ in 0..3 {
            cached
                .estimate(&client, CURRENT_LEDGER, Duration::from_secs(5))
                .await;
        }
        assert_eq!(count(&rpc, "getLedgers"), 1, "a fresh estimate is reused");

        let uncached = LedgerCloseEstimator::with_ttl(Duration::ZERO);
        for _ in 0..2 {
            uncached
                .estimate(&client, CURRENT_LEDGER, Duration::from_secs(5))
                .await;
        }
        assert_eq!(
            count(&rpc, "getLedgers"),
            3,
            "a zero TTL measures every time"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn falls_back_to_five_seconds_when_getledgers_fails_or_stalls() {
        // Unimplemented getLedgers: the RPC answers with an error.
        let rpc = MockRpc::spawn(CURRENT_LEDGER, 1).await;
        let client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let estimate = LedgerCloseEstimator::new()
            .estimate(&client, CURRENT_LEDGER, Duration::from_secs(5))
            .await;
        assert_eq!(estimate, LedgerCloseEstimate::FALLBACK);

        // A getLedgers slower than the caller's deadline.
        let rpc = MockRpc::spawn(CURRENT_LEDGER, 1).await;
        rpc.set_ledger_close_millis(6_200);
        rpc.set_method_delay("getLedgers", Duration::from_millis(500));
        let client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let estimate = LedgerCloseEstimator::new()
            .estimate(&client, CURRENT_LEDGER, Duration::from_millis(50))
            .await;
        assert_eq!(estimate, LedgerCloseEstimate::FALLBACK);

        // A chain too young to sample never calls the RPC at all.
        let rpc = MockRpc::spawn(1, 1).await;
        let client = stellar_rpc_client::Client::new(&rpc.url).expect("rpc client");
        let estimate = LedgerCloseEstimator::new()
            .estimate(&client, 1, Duration::from_secs(5))
            .await;
        assert_eq!(estimate, LedgerCloseEstimate::FALLBACK);
        assert_eq!(count(&rpc, "getLedgers"), 0);
    }
}
