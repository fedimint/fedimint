use std::time::SystemTime;

use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use fedimint_core::Amount;
use fedimint_lnv2_common::contracts::{OutgoingContract, PaymentImage};

use super::OutgoingPaymentStarted;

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
