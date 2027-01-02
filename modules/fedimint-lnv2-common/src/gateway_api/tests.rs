use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use fedimint_core::Amount;
use lightning_invoice::{Bolt11Invoice, Currency, InvoiceBuilder, PaymentSecret, RoutingFees};

use super::{ParsePaymentFeeError, PaymentFee, RoutingInfo};

/// A lower `base` must not let an over-limit `parts_per_million` through,
/// which is what the lexicographic ordering used to allow.
#[test]
fn is_within_enforces_both_components() {
    // base under the limit, ppm over it, on the send side.
    let over_ppm = PaymentFee {
        base: Amount::from_sats(0),
        parts_per_million: 1_000_000,
    };
    assert!(!over_ppm.is_within(&PaymentFee::SEND_FEE_LIMIT));

    let over_ppm = PaymentFee {
        base: Amount::from_sats(0),
        parts_per_million: 5_000_000,
    };
    assert!(!over_ppm.is_within(&PaymentFee::SEND_FEE_LIMIT));

    // Same on the receive side, which has the lower cap of the two.
    let over_ppm = PaymentFee {
        base: Amount::from_sats(0),
        parts_per_million: 500_000,
    };
    assert!(!over_ppm.is_within(&PaymentFee::RECEIVE_FEE_LIMIT));

    // The reverse case, which the ordering already rejected.
    let over_base = PaymentFee {
        base: Amount::from_sats(101),
        parts_per_million: 0,
    };
    assert!(!over_base.is_within(&PaymentFee::SEND_FEE_LIMIT));

    // Exactly at the limit is accepted.
    assert!(PaymentFee::SEND_FEE_LIMIT.is_within(&PaymentFee::SEND_FEE_LIMIT));

    // Strictly within on both components is accepted.
    let ok = PaymentFee {
        base: Amount::from_sats(50),
        parts_per_million: 10_000,
    };
    assert!(ok.is_within(&PaymentFee::SEND_FEE_LIMIT));
}

/// Adding two operator-supplied fees must not panic on overflow, in either
/// component.
#[test]
fn checked_add_reports_overflow_instead_of_panicking() {
    let max_base = PaymentFee {
        base: Amount::from_msats(u64::MAX),
        parts_per_million: 0,
    };
    let one_msat = PaymentFee {
        base: Amount::from_msats(1),
        parts_per_million: 0,
    };
    assert!(max_base.checked_add(one_msat).is_none());

    let max_ppm = PaymentFee {
        base: Amount::ZERO,
        parts_per_million: u64::MAX,
    };
    let one_ppm = PaymentFee {
        base: Amount::ZERO,
        parts_per_million: 1,
    };
    assert!(max_ppm.checked_add(one_ppm).is_none());

    assert_eq!(
        PaymentFee::TRANSACTION_FEE_DEFAULT
            .checked_add(PaymentFee::TRANSACTION_FEE_DEFAULT)
            .expect("Two default fees fit"),
        PaymentFee {
            base: Amount::from_sats(4),
            parts_per_million: 6_000,
        }
    );
}

/// A fee that outgrew the `u32`s of `RoutingFees` must surface as an error
/// rather than a panic: the conversion runs on every lightning payment and
/// on federation registration at startup, so a panic here boot-loops the
/// gateway.
#[test]
fn routing_fees_conversion_rejects_out_of_range_fees() {
    let over_base = PaymentFee {
        base: Amount::from_msats(u64::from(u32::MAX) + 1),
        parts_per_million: 0,
    };
    assert!(RoutingFees::try_from(over_base).is_err());

    let over_ppm = PaymentFee {
        base: Amount::ZERO,
        parts_per_million: u64::from(u32::MAX) + 1,
    };
    assert!(RoutingFees::try_from(over_ppm).is_err());

    let fees = RoutingFees::try_from(PaymentFee::SEND_FEE_LIMIT)
        .expect("The send fee limit is within range");
    assert_eq!(fees.base_msat, 100_000);
    assert_eq!(fees.proportional_millionths, 15_000);
}

/// Any fee that `set_fees` accepts is small enough for the fee arithmetic
/// to stay exact, and an out-of-range fee left in an old database must
/// saturate instead of panicking.
#[test]
fn absolute_fee_saturates_instead_of_panicking() {
    let huge = PaymentFee {
        base: Amount::from_msats(u64::MAX),
        parts_per_million: u64::MAX,
    };
    assert_eq!(huge.fee(u64::MAX), Amount::from_msats(u64::MAX));

    assert_eq!(
        PaymentFee::TRANSACTION_FEE_DEFAULT.fee(1_000_000),
        Amount::from_msats(2_000 + 3_000)
    );
}

/// A fee string that is not a `<base>,<ppm>` pair is one condition, not
/// three, and the operator who typed it needs to see which half of the
/// pair the parser could not read.
#[test]
fn parsing_a_fee_names_the_half_that_failed() {
    assert!(matches!(
        "1000".parse::<PaymentFee>(),
        Err(ParsePaymentFeeError::Format)
    ));
    assert!(matches!(
        "".parse::<PaymentFee>(),
        Err(ParsePaymentFeeError::Format)
    ));
    assert!(matches!(
        "1,2,3".parse::<PaymentFee>(),
        Err(ParsePaymentFeeError::Format)
    ));
    assert!(matches!(
        "banana,3000".parse::<PaymentFee>(),
        Err(ParsePaymentFeeError::Base(_))
    ));
    assert!(matches!(
        "2000,banana".parse::<PaymentFee>(),
        Err(ParsePaymentFeeError::PartsPerMillion(_))
    ));
}

/// The `Display`/`FromStr` pair is what clap uses for the gateway's
/// `--default-routing-fees` flag and its default value, so it has to round
/// trip.
#[test]
fn a_fee_round_trips_through_its_text_form() {
    let fee = PaymentFee::TRANSACTION_FEE_DEFAULT;

    assert_eq!(
        fee.to_string()
            .parse::<PaymentFee>()
            .expect("The rendered form parses back"),
        fee
    );
}

fn invoice_signed_by(secret_key: &SecretKey) -> Bolt11Invoice {
    InvoiceBuilder::new(Currency::Regtest)
        .description(String::new())
        .payment_hash(sha256::Hash::hash(&[0; 32]))
        .duration_since_epoch(fedimint_core::time::duration_since_epoch())
        .min_final_cltv_expiry_delta(0)
        .payment_secret(PaymentSecret([0; 32]))
        .amount_milli_satoshis(1000)
        .build_signed(|m| Secp256k1::new().sign_ecdsa_recoverable(m, secret_key))
        .expect("A well-formed invoice builds")
}

fn routing_info(
    lightning_public_key: PublicKey,
    max_receivable: Option<Amount>,
    max_sendable: Option<Amount>,
) -> RoutingInfo {
    RoutingInfo {
        lightning_public_key,
        lightning_alias: None,
        module_public_key: lightning_public_key,
        send_fee_minimum: PaymentFee::TRANSACTION_FEE_DEFAULT,
        send_fee_default: PaymentFee::TRANSACTION_FEE_DEFAULT,
        expiration_delta_minimum: 144,
        expiration_delta_default: 500,
        receive_fee: PaymentFee::TRANSACTION_FEE_DEFAULT,
        receive_enabled: true,
        max_receivable,
        max_sendable,
    }
}

/// Gateways that predate the capacity fields must still parse, and read as
/// "unknown" rather than "no capacity".
#[test]
fn routing_info_without_capacity_fields_deserializes_as_unknown() {
    let key = SecretKey::new(&mut rand::thread_rng()).public_key(&Secp256k1::new());
    let mut json = serde_json::to_value(routing_info(key, None, None)).expect("Serializes");

    let object = json.as_object_mut().expect("A struct serializes as a map");
    assert!(
        !object.contains_key("max_receivable") && !object.contains_key("max_sendable"),
        "unknown capacity is omitted so older clients see an unchanged response"
    );
    object.remove("receive_enabled");

    let info: RoutingInfo = serde_json::from_value(json).expect("An old response parses");

    assert_eq!(info.max_receivable, None);
    assert_eq!(info.max_sendable, None);
    assert!(!info.exceeds_receive_capacity(Amount::from_sats(u64::from(u32::MAX))));
}

#[test]
fn routing_info_capacity_round_trips() {
    let key = SecretKey::new(&mut rand::thread_rng()).public_key(&Secp256k1::new());
    let info = routing_info(key, Some(Amount::from_sats(5)), Some(Amount::from_sats(7)));

    let parsed: RoutingInfo =
        serde_json::from_value(serde_json::to_value(&info).expect("Serializes"))
            .expect("Parses back");

    assert_eq!(parsed, info);
}

#[test]
fn receive_capacity_is_inclusive_and_unknown_is_unlimited() {
    let key = SecretKey::new(&mut rand::thread_rng()).public_key(&Secp256k1::new());
    let info = routing_info(key, Some(Amount::from_sats(1000)), None);

    assert!(!info.exceeds_receive_capacity(Amount::from_sats(1000)));
    assert!(info.exceeds_receive_capacity(Amount::from_msats(1_000_001)));
    assert!(!routing_info(key, None, None).exceeds_receive_capacity(Amount::from_sats(u64::MAX / 2000)));
}

/// A payment to an invoice the gateway itself issued is a direct swap that
/// never uses a channel, so the outbound capacity must not limit it.
#[test]
fn send_capacity_does_not_limit_a_direct_swap() {
    let gateway_secret = SecretKey::new(&mut rand::thread_rng());
    let gateway_key = gateway_secret.public_key(&Secp256k1::new());
    let other_secret = SecretKey::new(&mut rand::thread_rng());

    let info = routing_info(gateway_key, None, Some(Amount::ZERO));
    let amount = Amount::from_sats(1);

    assert!(!info.exceeds_send_capacity(&invoice_signed_by(&gateway_secret), amount));
    assert!(info.exceeds_send_capacity(&invoice_signed_by(&other_secret), amount));
    assert!(
        !routing_info(gateway_key, None, None)
            .exceeds_send_capacity(&invoice_signed_by(&other_secret), amount)
    );
}
