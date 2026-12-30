use std::time::SystemTime;

use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use fedimint_core::Amount;
use fedimint_core::module::serde_json;
use fedimint_eventlog::{Event, PersistedLogEntry};
use fedimint_lnv2_common::contracts::{OutgoingContract, PaymentImage};

use super::{OutgoingPaymentStarted, OutgoingPaymentSucceeded, compute_lnv2_stats};

fn outgoing_payment_started(
    contract_msats: u64,
    min_contract_msats: u64,
    invoice_msats: u64,
) -> OutgoingPaymentStarted {
    let secp = Secp256k1::new();
    let pk = SecretKey::from_slice(&[1; 32])
        .expect("non-zero secret key")
        .public_key(&secp);

    OutgoingPaymentStarted {
        operation_start: SystemTime::UNIX_EPOCH,
        outgoing_contract: OutgoingContract {
            payment_image: PaymentImage::Hash(sha256::Hash::all_zeros()),
            amount: Amount::from_msats(contract_msats),
            expiration: 0,
            claim_pk: pk,
            refund_pk: pk,
            ephemeral_pk: pk,
        },
        min_contract_amount: Amount::from_msats(min_contract_msats),
        invoice_amount: Amount::from_msats(invoice_msats),
        max_delay: 10,
    }
}

fn lnv2_log_entry<E: Event>(id: u64, ts_usecs: u64, event: &E) -> PersistedLogEntry {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "kind": E::KIND,
        "module": E::MODULE.map(|kind| serde_json::json!({ "kind": kind, "id": 0 })),
        "ts_usecs": ts_usecs,
        "payload": serde_json::to_value(event).expect("event serializes"),
    }))
    .expect("valid persisted log entry")
}

#[test]
fn outgoing_fee_uses_outgoing_contract_amount_above_minimum() {
    assert_eq!(
        outgoing_payment_started(1_050, 1_010, 1_000).fee(),
        Some(Amount::from_msats(50))
    );
    assert_eq!(
        outgoing_payment_started(1_000, 1_000, 1_000).fee(),
        Some(Amount::ZERO)
    );
    assert_eq!(outgoing_payment_started(990, 1_010, 1_000).fee(), None);
}

#[test]
fn compute_lnv2_stats_computes_outgoing_fee_from_contract_amount() {
    let start = outgoing_payment_started(1_050, 1_010, 1_000);
    let succeeded = OutgoingPaymentSucceeded {
        payment_image: start.outgoing_contract.payment_image.clone(),
        target_federation: None,
    };

    let entries = [
        lnv2_log_entry(0, 1_000_000, &start),
        lnv2_log_entry(1, 1_250_000, &succeeded),
    ];

    let (outgoing, incoming) = compute_lnv2_stats(&entries);
    assert_eq!(outgoing.fees, vec![Amount::from_msats(50)]);
    assert_eq!(outgoing.latencies_usecs, vec![250_000]);
    assert!(outgoing.latencies_failure.is_empty());
    assert!(incoming.fees.is_empty());
}
