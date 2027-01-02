use std::collections::HashMap;
use std::sync::Arc;

use bitcoin::hashes::Hash as _;
use bitcoin::{BlockHash, Txid};
use fedimint_core::util::SafeUrl;
use ldk_node::NodeError;
use ldk_node::payment::{
    ConfirmationStatus, PaymentDetails, PaymentDirection, PaymentKind, PaymentStatus,
};
use lightning::ln::channelmanager::PaymentId;
use lockable::LockPool;
use tokio::sync::{RwLock, oneshot};

use super::{
    GatewayLdkClient, InboundRegistrationRefusal, LdkClientInitError, MnemonicSource,
    PendingPaymentWakeup, channel_push_amount_msats, check_inbound_registration, drop_listed_sends,
    get_esplora_url, htlc_completion_error, payment_timestamp_secs,
};
use crate::LightningRpcError;

#[test]
fn channel_push_amount_conversions_preserve_ldk_values() {
    assert_eq!(channel_push_amount_msats(0).unwrap(), None);
    assert_eq!(channel_push_amount_msats(1).unwrap(), Some(1000));
    let max_sats = u64::MAX / 1000;
    assert_eq!(
        channel_push_amount_msats(max_sats).unwrap(),
        Some(max_sats * 1000)
    );
}

#[test]
fn channel_push_amount_conversions_reject_ldk_overflow() {
    for sats in [u64::MAX / 1000 + 1, u64::MAX] {
        assert!(matches!(
            channel_push_amount_msats(sats),
            Err(LightningRpcError::FailedToOpenChannel { .. })
        ));
    }
}

/// The gateway retries `FailedToCompleteHtlc` forever and records only
/// `HtlcCompletionRejected`, so an `ldk-node` error that cannot change on
/// retry must map to the latter or the completion state machine never ends.
#[test]
fn completion_errors_are_permanent_unless_persistence_failed() {
    for err in [
        NodeError::InvalidPaymentHash,
        NodeError::InvalidPaymentPreimage,
        NodeError::InvalidAmount,
    ] {
        assert!(
            matches!(
                htlc_completion_error(&err, "ph"),
                LightningRpcError::HtlcCompletionRejected { .. }
            ),
            "{err} must be permanent"
        );
    }

    assert!(matches!(
        htlc_completion_error(&NodeError::PersistenceFailed, "ph"),
        LightningRpcError::FailedToCompleteHtlc { .. }
    ));
}

#[test]
fn verify_ldk_esplora_url() {
    let url = SafeUrl::parse("https://mempool.space/api/").expect("Cannot parse URL");
    let esplora_url = get_esplora_url(url).expect("Could not get esplora URL");
    // URLs without ports are allowed to have trailing slashes
    assert!(esplora_url.ends_with("/"));

    let url = SafeUrl::parse("https://mutinynet.com/api/").expect("Cannot parse URL");
    let esplora_url = get_esplora_url(url).expect("Could not get esplora URL");
    // URLs without ports are allowed to have trailing slashes
    assert!(esplora_url.ends_with("/"));

    let url = SafeUrl::parse("http://127.0.0.1:3003/").expect("Cannot parse URL");
    let esplora_url = get_esplora_url(url).expect("Could not get esplora URL");
    // URLs with ports are NOT allowed to have trailing slashes
    assert!(!esplora_url.ends_with("/"));
}

#[test]
fn an_esplora_url_without_a_host_is_rejected() {
    let url = SafeUrl::parse("unix:/run/esplora.sock").expect("Cannot parse URL");

    assert!(matches!(
        get_esplora_url(url),
        Err(LdkClientInitError::MissingEsploraHost)
    ));
}

/// The data directory is checked before LDK builds anything, so a path LDK
/// cannot use is refused without touching the disk or the network.
#[cfg(unix)]
#[test]
fn a_non_utf8_data_dir_is_rejected_before_the_node_is_built() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use bitcoin::Network;
    use fedimint_bip39::Mnemonic;
    use fedimint_gateway_common::ChainSource;

    let runtime = Arc::new(tokio::runtime::Runtime::new().expect("A tokio runtime can be built"));
    let result = GatewayLdkClient::new(
        Path::new(OsStr::from_bytes(b"\xff")),
        ChainSource::Esplora {
            server_url: SafeUrl::parse("http://127.0.0.1:3002").expect("Cannot parse URL"),
        },
        Network::Regtest,
        0,
        String::new(),
        Mnemonic::from_entropy(&[0; 16]).expect("16 bytes of entropy form a mnemonic"),
        MnemonicSource::Generated,
        runtime,
    );

    assert!(matches!(result, Err(LdkClientInitError::InvalidDataDir)));
}

#[tokio::test]
async fn wake_pending_payment_reports_waiter_state() {
    let pending_payments = Arc::new(RwLock::new(HashMap::new()));
    let payment_id = PaymentId([1; 32]);

    // No waiter registered yet.
    assert_eq!(
        GatewayLdkClient::wake_pending_payment(&pending_payments, payment_id).await,
        PendingPaymentWakeup::NoWaiter
    );

    // A registered waiter is woken and removed from the map.
    let (sender, receiver) = oneshot::channel();
    pending_payments.write().await.insert(payment_id, sender);
    assert_eq!(
        GatewayLdkClient::wake_pending_payment(&pending_payments, payment_id).await,
        PendingPaymentWakeup::Woken
    );
    assert!(receiver.await.is_ok());
    assert!(pending_payments.read().await.is_empty());

    // A waiter whose receiver was dropped is reported as such and removed.
    let (sender, receiver) = oneshot::channel();
    drop(receiver);
    pending_payments.write().await.insert(payment_id, sender);
    assert_eq!(
        GatewayLdkClient::wake_pending_payment(&pending_payments, payment_id).await,
        PendingPaymentWakeup::ReceiverDropped
    );
    assert!(pending_payments.read().await.is_empty());
}

#[test]
fn inbound_registration_refuses_hashes_we_pay_outbound() {
    // A held `pay()` lock means a payment is in flight, whatever the store
    // says about the hash.
    for existing_direction in [
        None,
        Some(PaymentDirection::Inbound),
        Some(PaymentDirection::Outbound),
    ] {
        assert_eq!(
            check_inbound_registration(false, existing_direction),
            Err(InboundRegistrationRefusal::OutboundInFlight)
        );
    }

    // Any outbound record, pending or terminal, is refused so a restarted
    // `pay()` can still read the payment's result from it.
    assert_eq!(
        check_inbound_registration(true, Some(PaymentDirection::Outbound)),
        Err(InboundRegistrationRefusal::OutboundRecorded)
    );

    // A fresh hash is fine, as is a duplicate inbound registration, which the
    // gateway's own reservation screens before reaching the node.
    assert_eq!(check_inbound_registration(true, None), Ok(()));
    assert_eq!(
        check_inbound_registration(true, Some(PaymentDirection::Inbound)),
        Ok(())
    );
}

#[tokio::test]
async fn registration_try_lock_is_refused_while_pay_holds_the_hash_lock() {
    // `pay()` takes the per-hash lock with `async_lock` and holds it until the
    // payment is terminal; `create_invoice` must see that as busy.
    let pool = LockPool::new();
    let payment_id = PaymentId([2; 32]);
    let other_payment_id = PaymentId([3; 32]);

    let pay_guard = pool.async_lock(payment_id).await;
    assert!(pool.try_lock(payment_id).is_none());
    // Other hashes are unaffected.
    assert!(pool.try_lock(other_payment_id).is_some());

    drop(pay_guard);
    assert!(pool.try_lock(payment_id).is_some());
}

#[test]
fn confirmed_onchain_payments_are_dated_by_their_block() {
    const BLOCK_TIME: u64 = 1_700_000_000;
    const LAST_UPDATE: u64 = 1_800_000_000;
    let payment = |status| PaymentDetails {
        id: PaymentId([1; 32]),
        kind: PaymentKind::Onchain {
            txid: Txid::all_zeros(),
            status,
        },
        amount_msat: Some(1_000),
        fee_paid_msat: None,
        direction: PaymentDirection::Outbound,
        status: PaymentStatus::Succeeded,
        latest_update_timestamp: LAST_UPDATE,
    };

    let confirmed = payment(ConfirmationStatus::Confirmed {
        block_hash: BlockHash::all_zeros(),
        height: 100,
        timestamp: BLOCK_TIME,
    });
    assert_eq!(payment_timestamp_secs(&confirmed), BLOCK_TIME);

    let unconfirmed = payment(ConfirmationStatus::Unconfirmed);
    assert_eq!(payment_timestamp_secs(&unconfirmed), LAST_UPDATE);
}

#[test]
fn remembered_sends_are_dropped_once_ldk_lists_them() {
    let send = |byte| fedimint_gateway_common::PaymentDetails {
        payment_hash: None,
        preimage: None,
        payment_kind: fedimint_gateway_common::PaymentKind::Onchain,
        amount: fedimint_core::Amount::from_sats(1_000),
        direction: fedimint_gateway_common::PaymentDirection::Outbound,
        status: fedimint_gateway_common::PaymentStatus::Pending,
        timestamp_secs: 0,
        txid: Some(Txid::from_byte_array([byte; 32])),
    };
    let mut unlisted_sends = vec![send(1), send(2), send(3)];

    drop_listed_sends(
        &mut unlisted_sends,
        [
            Txid::from_byte_array([2; 32]),
            Txid::from_byte_array([9; 32]),
        ],
    );

    assert_eq!(
        unlisted_sends
            .iter()
            .map(|send| send.txid.expect("has txid"))
            .collect::<Vec<_>>(),
        vec![
            Txid::from_byte_array([1; 32]),
            Txid::from_byte_array([3; 32])
        ]
    );
}
