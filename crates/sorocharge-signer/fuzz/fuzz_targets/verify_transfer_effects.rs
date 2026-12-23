#![no_main]

//! Fuzz target for [`sorocharge_signer::verify_transfer_effects`].
//!
//! `verify_transfer_effects` is the last safety check before a facilitator or
//! MPP server pays to submit: it decodes base64 `DiagnosticEvent` XDR from an
//! RPC simulation response and walks each event's topics and data. That input
//! comes from the network and is not controlled by this library, so arbitrary
//! event strings and addresses must come back as a typed `SorochargeError`,
//! never a panic or a hang.
//!
//! Input handling:
//!
//! - If the bytes parse as one of the committed `sac_*_events.json` fixtures
//!   (copied verbatim into `fuzz/corpus/verify_transfer_effects/`), the
//!   fixture's own addresses, amount and event vector are passed through.
//! - Otherwise the bytes are arbitrary input: three addresses, an `i128`
//!   amount and a newline-separated event-string vector are derived directly
//!   from the bytes.

use libfuzzer_sys::fuzz_target;
use serde::Deserialize;
use sorocharge_signer::{parse_address, verify_transfer_effects, Address};
use stellar_xdr::{AccountId, ContractId, Hash, PublicKey, ScAddress, Uint256};

/// Shape of `tests/golden_vectors/fixtures/sac_*_events.json`.
#[derive(Deserialize)]
struct FixtureEvents {
    asset_contract: String,
    payer: String,
    recipient: String,
    amount: String,
    diagnostic_events_xdr_base64: Vec<String>,
}

fn fill32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(bytes) {
        *dst = *src;
    }
    out
}

fn fill16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (dst, src) in out.iter_mut().zip(bytes) {
        *dst = *src;
    }
    out
}

fn arbitrary_address(bytes: &[u8], contract: bool) -> Address {
    let key = fill32(bytes);
    if contract {
        ScAddress::Contract(ContractId(Hash(key)))
    } else {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))))
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(fixture) = serde_json::from_slice::<FixtureEvents>(data) {
        let Ok(asset) = parse_address(&fixture.asset_contract) else {
            return;
        };
        let Ok(payer) = parse_address(&fixture.payer) else {
            return;
        };
        let Ok(recipient) = parse_address(&fixture.recipient) else {
            return;
        };
        let Ok(amount) = fixture.amount.parse::<i128>() else {
            return;
        };
        let _ = std::hint::black_box(verify_transfer_effects(
            &fixture.diagnostic_events_xdr_base64,
            &asset,
            &payer,
            &recipient,
            amount,
        ));
        return;
    }

    // Arbitrary bytes: derive three addresses (both account and contract
    // shapes), an amount, and an arbitrary vector of event strings.
    let tail = |offset: usize| data.get(offset..).unwrap_or(&[]);
    let asset_contract = matches!(data.first(), Some(byte) if *byte & 1 == 1);
    let payer_is_contract = matches!(data.get(1), Some(byte) if *byte & 1 == 1);
    let recipient_is_contract = matches!(data.get(2), Some(byte) if *byte & 1 == 1);
    let asset = arbitrary_address(tail(0), asset_contract);
    let payer = arbitrary_address(tail(32), payer_is_contract);
    let recipient = arbitrary_address(tail(64), recipient_is_contract);
    let amount = i128::from_le_bytes(fill16(tail(96)));
    let events: Vec<String> = tail(112)
        .split(|byte| *byte == b'\n')
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();

    let _ = std::hint::black_box(verify_transfer_effects(
        &events,
        &asset,
        &payer,
        &recipient,
        amount,
    ));
});
