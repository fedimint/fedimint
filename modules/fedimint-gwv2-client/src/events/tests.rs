use bitcoin::hashes::{Hash as _, sha256};
use fedimint_core::Amount;
use fedimint_core::secp256k1::{PublicKey, SECP256K1, SecretKey};
use fedimint_lnv2_common::contracts::{OutgoingContract, PaymentImage};

use super::OutgoingPaymentStarted;

fn outgoing_payment_started(
    contract_msats: u64,
    min_contract_msats: u64,
    invoice_msats: u64,
) -> OutgoingPaymentStarted {
    let key: PublicKey = SecretKey::from_slice(&[1; 32])
        .expect("a repeated non-zero byte is a valid secret key")
        .public_key(SECP256K1);

    OutgoingPaymentStarted {
        operation_start: std::time::UNIX_EPOCH,
        outgoing_contract: OutgoingContract {
            payment_image: PaymentImage::Hash(sha256::Hash::all_zeros()),
            amount: Amount::from_msats(contract_msats),
            expiration: 0,
            claim_pk: key,
            refund_pk: key,
            ephemeral_pk: key,
        },
        min_contract_amount: Amount::from_msats(min_contract_msats),
        invoice_amount: Amount::from_msats(invoice_msats),
        max_delay: 0,
    }
}

#[test]
fn outgoing_fee_uses_outgoing_contract_amount() {
    // The contract amount (1_000) covers both min_contract_amount (980) and the
    // routing fee budget, so the fee is taken from the contract amount, not
    // min_contract_amount (which would give 80).
    assert_eq!(
        outgoing_payment_started(1_000, 980, 900).fee(),
        Some(Amount::from_msats(100))
    );
    assert_eq!(
        outgoing_payment_started(1_000, 1_000, 1_000).fee(),
        Some(Amount::ZERO)
    );
    assert_eq!(outgoing_payment_started(900, 900, 1_000).fee(), None);
}
