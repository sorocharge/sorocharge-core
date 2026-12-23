//! Pays for an MPP `"stellar"`/`"charge"`-protected resource on Stellar
//! testnet.
//!
//! Requires:
//!   SOROCHARGE_TESTNET_SECRET_KEY - a funded testnet account's `S...` secret seed
//!   SOROCHARGE_MPP_RESOURCE_URL   - the MPP-protected resource URL to pay for
//!   SOROCHARGE_TESTNET_RPC_URL    - (optional) defaults to https://soroban-testnet.stellar.org
//!
//! Run with:
//!   cargo run --example sign_mpp_charge -p sorocharge-mpp
//!
//! This performs a real network call against whatever resource server is
//! named by SOROCHARGE_MPP_RESOURCE_URL — see examples/verify_and_settle.rs
//! in sorocharge-x402 for a fully self-contained example that needs no
//! counterparty server (this crate's server side follows the identical
//! pattern: build_challenge_header then settle_credential).

// An example exits on any failure, so unwrap/expect/panic are the clearest
// way to say so here. The workspace denies these lints in library code only
// (see [workspace.lints.clippy] in Cargo.toml, #397), and allows them in
// examples explicitly, here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing
)]

use std::env;
use std::time::Duration;

use sorocharge_mpp::MppClient;
use sorocharge_signer::{Ed25519Signer, Signer};

#[tokio::main]
async fn main() {
    let secret_seed = env::var("SOROCHARGE_TESTNET_SECRET_KEY")
        .expect("set SOROCHARGE_TESTNET_SECRET_KEY to a funded testnet account's S... secret seed");
    let resource_url = env::var("SOROCHARGE_MPP_RESOURCE_URL")
        .expect("set SOROCHARGE_MPP_RESOURCE_URL to the MPP-protected resource to pay for");
    let rpc_url = env::var("SOROCHARGE_TESTNET_RPC_URL")
        .unwrap_or_else(|_| "https://soroban-testnet.stellar.org".to_string());
    let network_passphrase = "Test SDF Network ; September 2015";

    let signer = Ed25519Signer::from_secret_seed(&secret_seed)
        .expect("SOROCHARGE_TESTNET_SECRET_KEY must be a valid S... secret seed");
    let rpc = stellar_rpc_client::Client::new(&rpc_url).expect("invalid RPC URL");
    let client =
        MppClient::new(&rpc, Duration::from_secs(30)).expect("failed to build HTTP client");

    println!("Paying for {resource_url} as {} ...", signer.address());
    let response = client
        .get_with_payment(&resource_url, &signer, network_passphrase)
        .await
        .expect("MPP payment flow failed");

    let status = response.status();
    println!("Resource server responded with status {status}");
    let body = response.text().await.expect("failed to read response body");
    println!("{body}");
    // A non-success status means the payment was not accepted and settled;
    // exiting non-zero lets a script (or the quickstart smoke test) tell.
    if !status.is_success() {
        eprintln!("payment was not accepted: the resource server answered {status}");
        std::process::exit(1);
    }
}
