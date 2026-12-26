mod atomicity;
mod claim_requests;
mod mock;

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use assert_matches::assert_matches;
use async_stream::stream;
use bitcoin::hashes::sha256;
use fedimint_client::db::CachedApiVersionSetKey;
use fedimint_client::error::GlobalRpcError;
use fedimint_client::secret::{PlainRootSecretStrategy, RootSecretStrategy};
use fedimint_client::sm::executor::InactiveStateKeyDb;
use fedimint_client::transaction::{
    ClientInput, ClientInputBundle, ClientOutput, ClientOutputBundle, TransactionBuilder,
};
use fedimint_client::{Client, ClientHandleArc, RootSecret};
use fedimint_client_module::error::{ClientModuleError, ModuleLookupError, OperationLookupError};
use fedimint_client_module::module::ClientModule;
use fedimint_client_module::sm::InactiveStateMeta;
use fedimint_client_module::sm::executor::InactiveStateKey;
use fedimint_client_module::transaction::{
    TRANSACTION_SUBMISSION_MODULE_INSTANCE, TxSubmissionStates, TxSubmissionStatesSM,
};
use fedimint_core::base32::{FEDIMINT_PREFIX, decode_prefixed};
use fedimint_core::core::{Account, IntoDynInstance, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::Encodable as _;
use fedimint_core::module::{AmountUnit, Amounts};
use fedimint_core::secp256k1::rand::rngs::OsRng;
use fedimint_core::secp256k1::{Keypair, PublicKey, SECP256K1, Scalar, SecretKey};
use fedimint_core::task::sleep_in_test;
use fedimint_core::time::duration_since_epoch;
use fedimint_core::util::{NextOrPending as _, SafeUrl, backoff_util, retry};
use fedimint_core::{Amount, BitcoinHash, OutPoint, TransactionId, msats, sats, secp256k1};
use fedimint_dummy_client::{DummyClientInit, DummyClientModule};
use fedimint_dummy_server::DummyInit;
use fedimint_eventlog::{
    Event, EventLogEntry, EventLogId, EventLogIdPrefixAll, UnorderedEventLogIdPrefixAll,
};
use fedimint_lnurl::parse_lnurl;
use fedimint_lnv2_client::db::IncomingContractStreamIndexKey;
use fedimint_lnv2_client::events::{
    ReceivePaymentEvent, SendPaymentEvent, SendPaymentStatus, SendPaymentUpdateEvent,
};
use fedimint_lnv2_client::htlc::HtlcError;
use fedimint_lnv2_client::{
    FinalReceiveOperationState, FinalSendOperationState, GenerateLnurlError, InvoiceSendStatus,
    LightningClientInit, LightningClientModule, LightningOperationMeta, LnurlReceiveOperationMeta,
    ReceiveError, ReceiveOperationState, ReceiveSMCommon, ReceiveSMState, ReceiveStateMachine,
    ReceiveWithTermsError, ReclaimReceiveError, RecoveredReceiveOperationMeta, SelectGatewayError,
    SendOperationState, SendPaymentError, SendWithTermsError, SpendableAmountError,
};
use fedimint_lnv2_common::config::LightningClientConfig;
use fedimint_lnv2_common::contracts::{
    IncomingContract, OutgoingContract, PaymentImage, fee_from_expiration,
};
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_lnv2_common::lnurl::LnurlRequest;
use fedimint_lnv2_common::{
    Bolt11InvoiceDescription, KIND, LightningInput, LightningInputV0, LightningOutput,
    LightningOutputV0, OutgoingWitness, tweak,
};
use fedimint_lnv2_server::LightningInit;
use fedimint_logging::LOG_TEST;
use fedimint_testing::federation::FederationTest;
use fedimint_testing::fixtures::Fixtures;
use futures::StreamExt;
use serde_json::Value;
use tokio::sync::Semaphore;
use tpe::AggregatePublicKey;
use tracing::warn;

use crate::claim_requests::{ClaimRequests, client_with_claim_requests};
use crate::mock::{MOCK_INVOICE_PREIMAGE, MockGatewayConnection};

#[derive(Debug, PartialEq, Eq)]
enum LnEvent {
    Send(SendPaymentEvent),
    SendUpdate(SendPaymentUpdateEvent),
    Receive(ReceivePaymentEvent),
}

fn ln_event_stream(client: &ClientHandleArc) -> impl futures::Stream<Item = LnEvent> {
    let client = client.clone();
    let mut log_rx = client.log_event_added_rx();
    let mut next_id = EventLogId::LOG_START;

    stream! {
        loop {
            let events = client.get_event_log(Some(next_id), 100).await;

            for entry in events {
                next_id = entry.id().saturating_add(1);

                if let Some(event) = try_parse_ln_event(entry.as_raw()) {
                    yield event;
                }
            }

            let _ = log_rx.changed().await;
        }
    }
}

fn try_parse_ln_event(entry: &EventLogEntry) -> Option<LnEvent> {
    if entry.module_kind() != Some(&KIND) {
        return None;
    }

    if entry.kind == SendPaymentEvent::KIND {
        return entry.to_event().map(LnEvent::Send);
    }

    if entry.kind == SendPaymentUpdateEvent::KIND {
        return entry.to_event().map(LnEvent::SendUpdate);
    }

    if entry.kind == ReceivePaymentEvent::KIND {
        return entry.to_event().map(LnEvent::Receive);
    }

    None
}

fn lightning_client_init(gateway_conn: MockGatewayConnection) -> LightningClientInit {
    LightningClientInit {
        gateway_conn: Some(Arc::new(gateway_conn)),
        custom_meta_fn: Arc::new(|| {
            serde_json::json!({
                "timestamp": chrono::Utc::now().timestamp(),
            })
        }),
    }
}

fn fixtures() -> Fixtures {
    fixtures_with_gateway(MockGatewayConnection::default())
}

fn fixtures_with_gateway(gateway_conn: MockGatewayConnection) -> Fixtures {
    let fixtures = Fixtures::new_primary(DummyClientInit, DummyInit);

    fixtures.with_module(lightning_client_init(gateway_conn), LightningInit)
}

#[tokio::test(flavor = "multi_thread")]
async fn can_pay_external_invoice_exactly_once() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // Give client initial balance
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let gateway_api = mock::gateway();
    let invoice = mock::payable_invoice();

    let mut events = pin!(ln_event_stream(&client));

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .get_invoice_send_status(&invoice)
            .await?,
        InvoiceSendStatus::NotAttempted,
    );

    let operation_id = client
        .get_first_module::<LightningClientModule>()?
        .send(
            Account::Primary,
            invoice.clone(),
            Some(gateway_api.clone()),
            Value::Null,
        )
        .await?;

    let Some(LnEvent::Send(send)) = events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, operation_id);

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .send(
                Account::Primary,
                invoice.clone(),
                Some(gateway_api.clone()),
                Value::Null
            )
            .await,
        Err(SendPaymentError::DuplicatePaymentAttempt(operation_id)),
    );

    let mut sub = client
        .get_first_module::<LightningClientModule>()?
        .subscribe_send_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, SendOperationState::Funding);
    assert_eq!(sub.ok().await?, SendOperationState::Funded);
    assert_eq!(
        sub.ok().await?,
        SendOperationState::Success(MOCK_INVOICE_PREIMAGE)
    );

    let Some(LnEvent::SendUpdate(update)) = events.next().await else {
        panic!("Expected SendUpdate event");
    };
    assert_eq!(update.operation_id, operation_id);
    assert_eq!(
        update.status,
        SendPaymentStatus::Success(MOCK_INVOICE_PREIMAGE)
    );

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .send(
                Account::Primary,
                invoice.clone(),
                Some(gateway_api),
                Value::Null
            )
            .await,
        Err(SendPaymentError::DuplicatePaymentAttempt(operation_id)),
    );

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .get_invoice_send_status(&invoice)
            .await?,
        InvoiceSendStatus::Succeeded(operation_id),
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn send_with_terms_funds_the_contract_at_the_checked_terms() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let lightning = client.get_first_module::<LightningClientModule>()?;
    let gateway = mock::gateway();
    let invoice = mock::payable_invoice();
    let amount = invoice
        .amount_milli_satoshis()
        .expect("Invoice has an amount");

    // The terms a caller would show the user before asking for approval.
    let routing_info = lightning
        .routing_info(&gateway)
        .await?
        .expect("Mock gateway supports the federation");
    let (send_fee, expiration_delta) = routing_info.send_parameters(&invoice);

    let operation_id = lightning
        .send_with_terms(
            Account::Primary,
            invoice.clone(),
            gateway,
            send_fee,
            expiration_delta,
            Value::Null,
        )
        .await?;

    // The funded contract carries exactly the approved fee.
    let meta = client
        .operation_log()
        .get_operation(operation_id)
        .await
        .expect("Operation exists")
        .meta::<LightningOperationMeta>();
    let LightningOperationMeta::Send(meta) = meta else {
        panic!("Expected a send operation");
    };
    assert_eq!(meta.contract.amount, send_fee.add_to(amount));

    let mut sub = lightning
        .subscribe_send_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, SendOperationState::Funding);
    assert_eq!(sub.ok().await?, SendOperationState::Funded);
    assert_eq!(
        sub.ok().await?,
        SendOperationState::Success(MOCK_INVOICE_PREIMAGE)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn send_with_terms_refuses_when_the_gateway_terms_changed() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let lightning = client.get_first_module::<LightningClientModule>()?;
    let gateway = mock::gateway();
    let invoice = mock::payable_invoice();

    let routing_info = lightning
        .routing_info(&gateway)
        .await?
        .expect("Mock gateway supports the federation");
    let (send_fee, expiration_delta) = routing_info.send_parameters(&invoice);

    // The caller checked a fee the gateway no longer offers.
    let stale_fee = PaymentFee {
        base: Amount::from_sats(1),
        parts_per_million: 1,
    };
    assert_ne!(stale_fee, send_fee);

    assert_eq!(
        lightning
            .send_with_terms(
                Account::Primary,
                invoice.clone(),
                gateway.clone(),
                stale_fee,
                expiration_delta,
                Value::Null,
            )
            .await,
        Err(SendWithTermsError::TermsChanged {
            send_fee,
            expiration_delta,
        }),
    );

    // The caller checked an expiration delta the gateway no longer offers.
    assert_eq!(
        lightning
            .send_with_terms(
                Account::Primary,
                invoice.clone(),
                gateway,
                send_fee,
                expiration_delta + 1,
                Value::Null,
            )
            .await,
        Err(SendWithTermsError::TermsChanged {
            send_fee,
            expiration_delta,
        }),
    );

    // Nothing was funded.
    assert_eq!(
        lightning.get_invoice_send_status(&invoice).await?,
        InvoiceSendStatus::NotAttempted,
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn refund_failed_payment() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // Give client initial balance
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let mut events = pin!(ln_event_stream(&client));

    let invoice = mock::unpayable_invoice();

    let operation_id = client
        .get_first_module::<LightningClientModule>()?
        .send(
            Account::Primary,
            invoice.clone(),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?;

    let Some(LnEvent::Send(send)) = events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, operation_id);

    let mut sub = client
        .get_first_module::<LightningClientModule>()?
        .subscribe_send_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, SendOperationState::Funding);
    assert_eq!(sub.ok().await?, SendOperationState::Funded);
    assert_eq!(sub.ok().await?, SendOperationState::Refunding);
    assert_eq!(sub.ok().await?, SendOperationState::Refunded);

    let Some(LnEvent::SendUpdate(update)) = events.next().await else {
        panic!("Expected SendUpdate event");
    };
    assert_eq!(update.operation_id, operation_id);
    assert_eq!(update.status, SendPaymentStatus::Refunded);

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .get_invoice_send_status(&invoice)
            .await?,
        InvoiceSendStatus::Failed(operation_id),
    );

    Ok(())
}

/// Waiting for the operation to have no active states follows a payment the
/// gateway fails through its refund, without the caller naming the refund's
/// outputs: once it returns, the outcome is settled and the refunded amount is
/// back in the balance.
#[tokio::test(flavor = "multi_thread")]
async fn awaiting_no_active_states_follows_a_refund_to_its_end() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let operation_id = client
        .get_first_module::<LightningClientModule>()?
        .send(
            Account::Primary,
            mock::unpayable_invoice(),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?;

    client.await_no_active_states(operation_id).await;

    assert!(!client.has_active_states(operation_id).await);

    // Checked before the outcome is read, which would itself wait for the
    // refund. The invoice asks for 1000 sats, so a balance within that of the
    // starting one means the refund has been credited: all that is missing
    // are the federation's fees.
    assert!(client.get_balance_for_btc(Account::Primary).await? > sats(9_000));

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .await_final_send_operation_state(operation_id)
            .await?,
        FinalSendOperationState::Refunded,
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn unilateral_refund_of_outgoing_contracts() -> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        warn!(
            target: LOG_TEST,
            "Skipping test as mining so many blocks is too slow in real bitcoind setup"
        );
        return Ok(());
    }

    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // Give client initial balance
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let mut events = pin!(ln_event_stream(&client));

    let invoice = mock::crash_invoice();

    let operation_id = client
        .get_first_module::<LightningClientModule>()?
        .send(
            Account::Primary,
            invoice.clone(),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?;

    let Some(LnEvent::Send(send)) = events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, operation_id);

    let mut sub = client
        .get_first_module::<LightningClientModule>()?
        .subscribe_send_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, SendOperationState::Funding);
    assert_eq!(sub.ok().await?, SendOperationState::Funded);

    fixtures.bitcoin().mine_blocks(1440 + 12).await;

    assert_eq!(sub.ok().await?, SendOperationState::Refunding);
    assert_eq!(sub.ok().await?, SendOperationState::Refunded);

    let Some(LnEvent::SendUpdate(update)) = events.next().await else {
        panic!("Expected SendUpdate event");
    };
    assert_eq!(update.operation_id, operation_id);
    assert_eq!(update.status, SendPaymentStatus::Refunded);

    // Verify that fees were paid, which is always the case for LNv2
    let operation_fees = client
        .get_operation_fees(operation_id)
        .await
        .expect("Operation exists")
        .expect("Fee data is present for new operations");
    assert_eq!(operation_fees.get_bitcoin().msats, 2000);
    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .get_invoice_send_status(&invoice)
            .await?,
        InvoiceSendStatus::Failed(operation_id),
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn claiming_outgoing_contract_triggers_success() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // Give client initial balance
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let mut events = pin!(ln_event_stream(&client));

    let operation_id = client
        .get_first_module::<LightningClientModule>()?
        .send(
            Account::Primary,
            mock::crash_invoice(),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?;

    let Some(LnEvent::Send(send)) = events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, operation_id);

    let mut sub = client
        .get_first_module::<LightningClientModule>()?
        .subscribe_send_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, SendOperationState::Funding);
    assert_eq!(sub.ok().await?, SendOperationState::Funded);

    let operation = client
        .operation_log()
        .get_operation(operation_id)
        .await
        .ok_or(anyhow::anyhow!("Operation not found"))?;

    let (contract, txid) = match operation.meta::<LightningOperationMeta>() {
        LightningOperationMeta::Send(meta) => (meta.contract, meta.change_outpoint_range.txid),
        _ => panic!("Operation Meta is not a Send variant"),
    };

    let client_input = ClientInput::<LightningInput> {
        input: LightningInput::V0(LightningInputV0::Outgoing(
            OutPoint { txid, out_idx: 0 },
            OutgoingWitness::Claim(MOCK_INVOICE_PREIMAGE),
        )),
        amounts: Amounts::new_bitcoin(contract.amount),
        keys: vec![mock::gateway_keypair()],
    };

    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .unwrap();

    client
        .finalize_and_submit_transaction(
            OperationId::new_random(),
            "Claiming Outgoing Contract",
            |_| (),
            TransactionBuilder::new(Account::Primary).with_inputs(
                ClientInputBundle::new_no_sm(vec![client_input]).into_dyn(lnv2_module_id),
            ),
        )
        .await
        .expect("Failed to claim outgoing contract");

    assert_eq!(
        sub.ok().await?,
        SendOperationState::Success(MOCK_INVOICE_PREIMAGE)
    );

    let Some(LnEvent::SendUpdate(update)) = events.next().await else {
        panic!("Expected SendUpdate event");
    };
    assert_eq!(update.operation_id, operation_id);
    assert_eq!(
        update.status,
        SendPaymentStatus::Success(MOCK_INVOICE_PREIMAGE)
    );

    Ok(())
}

/// A gateway that has turned receives off for the federation says so in its
/// routing info. The client refuses to request an invoice from it, while it
/// can still send through it.
#[tokio::test(flavor = "multi_thread")]
async fn receive_refuses_a_gateway_with_receives_turned_off() -> anyhow::Result<()> {
    let fixtures = fixtures_with_gateway(MockGatewayConnection::with_receive_disabled());
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;

    assert_eq!(
        lightning
            .receive(
                Account::Primary,
                Amount::from_sats(1000),
                60,
                Bolt11InvoiceDescription::Direct(String::new()),
                Some(mock::gateway()),
                Value::Null,
            )
            .await
            .err(),
        Some(ReceiveError::ReceiveDisabled)
    );

    let receive_fee = lightning
        .routing_info(&mock::gateway())
        .await?
        .expect("The mock gateway serves the federation")
        .receive_fee;

    assert_eq!(
        lightning
            .receive_with_terms(
                Account::Primary,
                Amount::from_sats(1000),
                60,
                Bolt11InvoiceDescription::Direct(String::new()),
                mock::gateway(),
                receive_fee,
                Value::Null,
            )
            .await
            .err(),
        Some(ReceiveWithTermsError::Receive(
            ReceiveError::ReceiveDisabled
        ))
    );

    // Sending is unaffected by the receive policy.
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let operation_id = lightning
        .send(
            Account::Primary,
            mock::payable_invoice(),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?;

    let mut sub = lightning
        .subscribe_send_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, SendOperationState::Funding);
    assert_eq!(sub.ok().await?, SendOperationState::Funded);
    assert_eq!(
        sub.ok().await?,
        SendOperationState::Success(MOCK_INVOICE_PREIMAGE)
    );

    Ok(())
}

/// A dropped gateway request is retried, so one blip does not fail a
/// receive. The invoice request is retried with a new contract, because the
/// gateway registers each payment hash only once.
#[tokio::test(flavor = "multi_thread")]
async fn receive_retries_failed_gateway_requests() -> anyhow::Result<()> {
    let gateway_conn = MockGatewayConnection::failing_first_requests();
    let fixtures = fixtures_with_gateway(gateway_conn.clone());
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;

    let (invoice, _) = lightning
        .receive(
            Account::Primary,
            Amount::from_sats(1000),
            60,
            Bolt11InvoiceDescription::Direct(String::new()),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?;

    let payment_hashes = gateway_conn.invoice_payment_hashes();
    assert_eq!(payment_hashes.len(), 2);
    assert_ne!(payment_hashes[0], payment_hashes[1]);
    assert_eq!(invoice.payment_hash(), &payment_hashes[1]);

    Ok(())
}

/// Wait until the federation has committed its first block count votes.
///
/// A freshly started federation reports a consensus block count of zero until
/// the votes of its first consensus sessions are committed, while the backing
/// chain may already be at a positive height - over one hundred blocks for
/// the pre-mined regtest chain in CI. A contract created against the stale
/// zero count would be expired the moment the votes land. Mining one block
/// ensures even a pristine mock chain reaches a nonzero height for the votes
/// to reflect.
async fn await_block_count_consensus(
    fixtures: &Fixtures,
    client: &ClientHandleArc,
) -> anyhow::Result<()> {
    fixtures.bitcoin().mine_blocks(1).await;

    loop {
        match client
            .get_first_module::<LightningClientModule>()?
            .consensus_block_count()
            .await
        {
            Ok(..) => return Ok(()),
            Err(HtlcError::NoBlockCountConsensus) => {
                sleep_in_test(
                    "block count votes to be committed",
                    Duration::from_millis(200),
                )
                .await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_htlc_claim() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let funder = fed.new_client().await;
    let claimer = fed.new_client().await;

    funder
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    await_block_count_consensus(&fixtures, &funder).await?;

    let preimage = [42_u8; 32];
    let payment_image = PaymentImage::Hash(preimage.consensus_hash());
    let claim_keypair = Keypair::new(SECP256K1, &mut OsRng);

    let funder_lnv2 = funder.get_first_module::<LightningClientModule>()?;
    let claimer_lnv2 = claimer.get_first_module::<LightningClientModule>()?;

    // An expiration delta that overflows the block count is rejected before
    // anything is submitted.
    assert_eq!(
        funder_lnv2
            .create_htlc(
                Account::Primary,
                sats(1_000),
                payment_image.clone(),
                claim_keypair.public_key(),
                u64::MAX,
                Value::Null,
            )
            .await,
        Err(HtlcError::InvalidExpirationDelta)
    );

    let (operation_id, outpoint, contract) = funder_lnv2
        .create_htlc(
            Account::Primary,
            sats(1_000),
            payment_image,
            claim_keypair.public_key(),
            100,
            Value::Null,
        )
        .await?;

    funder_lnv2
        .await_htlc_operation_settled(operation_id)
        .await?;

    let remaining_blocks = claimer_lnv2.await_htlc_funded(outpoint, &contract).await?;

    assert!(remaining_blocks > 0);

    // An incorrect preimage is rejected before anything is submitted.
    assert_eq!(
        claimer_lnv2
            .claim_htlc(
                Account::Primary,
                outpoint,
                contract.clone(),
                claim_keypair,
                [21; 32],
                Value::Null
            )
            .await,
        Err(HtlcError::InvalidPreimage)
    );

    let claim_operation_id = claimer_lnv2
        .claim_htlc(
            Account::Primary,
            outpoint,
            contract.clone(),
            claim_keypair,
            preimage,
            Value::Null,
        )
        .await?;

    claimer_lnv2
        .await_htlc_operation_settled(claim_operation_id)
        .await?;

    assert!(claimer.get_balance_for_btc(Account::Primary).await? > Amount::ZERO);

    // Retrying the claim after the contract is resolved yields the recorded
    // operation.
    assert_eq!(
        claimer_lnv2
            .claim_htlc(
                Account::Primary,
                outpoint,
                contract.clone(),
                claim_keypair,
                preimage,
                Value::Null,
            )
            .await,
        Ok(claim_operation_id)
    );

    // The funder learns the preimage from the federation.
    assert_eq!(
        funder_lnv2
            .await_htlc_resolution(outpoint, &contract)
            .await?,
        Some(preimage)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_htlc_refund() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let funder = fed.new_client().await;

    funder
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    await_block_count_consensus(&fixtures, &funder).await?;

    let preimage = [42_u8; 32];
    let claim_keypair = Keypair::new(SECP256K1, &mut OsRng);

    let funder_lnv2 = funder.get_first_module::<LightningClientModule>()?;

    let (operation_id, outpoint, contract) = funder_lnv2
        .create_htlc(
            Account::Primary,
            sats(1_000),
            PaymentImage::Hash(preimage.consensus_hash()),
            claim_keypair.public_key(),
            20,
            Value::Null,
        )
        .await?;

    funder_lnv2
        .await_htlc_operation_settled(operation_id)
        .await?;

    // The contract cannot be refunded before its expiration.
    assert!(matches!(
        funder_lnv2
            .refund_htlc(outpoint, contract.clone(), Value::Null)
            .await,
        Err(HtlcError::NotExpired(..))
    ));

    fixtures.bitcoin().mine_blocks(30).await;

    // The funder is notified that the contract expired unclaimed...
    assert_eq!(
        funder_lnv2
            .await_htlc_resolution(outpoint, &contract)
            .await?,
        None
    );

    // A refund with a contract other than the funded one is rejected against
    // the federation's view of the outpoint before any operation is recorded,
    // so it does not block the refund with the correct contract below.
    assert_eq!(
        funder_lnv2
            .refund_htlc(
                outpoint,
                OutgoingContract {
                    amount: contract.amount + msats(1),
                    ..contract.clone()
                },
                Value::Null
            )
            .await,
        Err(HtlcError::ContractMismatch)
    );

    // ...and can refund it once the consensus block count catches up.
    let refund_operation_id = loop {
        match funder_lnv2
            .refund_htlc(outpoint, contract.clone(), Value::Null)
            .await
        {
            Ok(operation_id) => break operation_id,
            Err(HtlcError::NotExpired(..)) => {
                sleep_in_test(
                    "consensus block count catches up",
                    Duration::from_millis(100),
                )
                .await;
            }
            Err(error) => return Err(error.into()),
        }
    };

    funder_lnv2
        .await_htlc_operation_settled(refund_operation_id)
        .await?;

    // Retrying the refund after the contract is resolved yields the recorded
    // operation.
    assert_eq!(
        funder_lnv2
            .refund_htlc(outpoint, contract.clone(), Value::Null)
            .await,
        Ok(refund_operation_id)
    );

    // A retry with a contract other than the recorded one is rejected.
    assert_eq!(
        funder_lnv2
            .refund_htlc(
                outpoint,
                OutgoingContract {
                    amount: contract.amount + msats(1),
                    ..contract.clone()
                },
                Value::Null
            )
            .await,
        Err(HtlcError::ContractMismatch)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_htlc_cancel() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let funder = fed.new_client().await;
    let claimer = fed.new_client().await;

    funder
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    await_block_count_consensus(&fixtures, &funder).await?;

    let preimage = [42_u8; 32];
    let claim_keypair = Keypair::new(SECP256K1, &mut OsRng);

    let funder_lnv2 = funder.get_first_module::<LightningClientModule>()?;
    let claimer_lnv2 = claimer.get_first_module::<LightningClientModule>()?;

    let (operation_id, outpoint, contract) = funder_lnv2
        .create_htlc(
            Account::Primary,
            sats(1_000),
            PaymentImage::Hash(preimage.consensus_hash()),
            claim_keypair.public_key(),
            1_000,
            Value::Null,
        )
        .await?;

    funder_lnv2
        .await_htlc_operation_settled(operation_id)
        .await?;

    let balance_before_cancel = funder.get_balance_for_btc(Account::Primary).await?;

    // A cancellation with a contract other than the funded one, even one the
    // claiming side has signed off on, is rejected against the federation's
    // view of the outpoint before any operation is recorded, so it does not
    // block the cancellation with the correct contract below.
    let other_contract = OutgoingContract {
        amount: contract.amount + msats(1),
        ..contract.clone()
    };

    assert_eq!(
        funder_lnv2
            .cancel_htlc(
                outpoint,
                other_contract.clone(),
                LightningClientModule::create_htlc_forfeit_signature(
                    &other_contract,
                    &claim_keypair
                )?,
                Value::Null
            )
            .await,
        Err(HtlcError::ContractMismatch)
    );

    // The claiming side fails the HTLC cooperatively with a forfeit signature.
    let forfeit_signature =
        LightningClientModule::create_htlc_forfeit_signature(&contract, &claim_keypair)?;

    let cancel_operation_id = funder_lnv2
        .cancel_htlc(outpoint, contract.clone(), forfeit_signature, Value::Null)
        .await?;

    funder_lnv2
        .await_htlc_operation_settled(cancel_operation_id)
        .await?;

    assert!(funder.get_balance_for_btc(Account::Primary).await? > balance_before_cancel);

    // Retrying the cancellation after the contract is resolved yields the
    // recorded operation.
    assert_eq!(
        funder_lnv2
            .cancel_htlc(outpoint, contract.clone(), forfeit_signature, Value::Null)
            .await,
        Ok(cancel_operation_id)
    );

    // The contract cannot be claimed anymore.
    assert_eq!(
        claimer_lnv2
            .claim_htlc(
                Account::Primary,
                outpoint,
                contract,
                claim_keypair,
                preimage,
                Value::Null
            )
            .await,
        Err(HtlcError::ContractNotFound)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_operation_expires() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    let op = client
        .get_first_module::<LightningClientModule>()?
        .receive(
            Account::Primary,
            Amount::from_sats(1000),
            5, // receive operation expires in 5 seconds
            Bolt11InvoiceDescription::Direct(String::new()),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?
        .1;

    let mut sub = client
        .get_first_module::<LightningClientModule>()?
        .subscribe_receive_operation_state_updates(op)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, ReceiveOperationState::Pending);
    assert_eq!(sub.ok().await?, ReceiveOperationState::Expired);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_with_terms_creates_the_contract_at_the_checked_fee() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    let lightning = client.get_first_module::<LightningClientModule>()?;
    let gateway = mock::gateway();
    let amount = Amount::from_sats(1000);

    let receive_fee = lightning
        .routing_info(&gateway)
        .await?
        .expect("Mock gateway supports the federation")
        .receive_fee;

    let (invoice, operation_id) = lightning
        .receive_with_terms(
            Account::Primary,
            amount,
            60,
            Bolt11InvoiceDescription::Direct(String::new()),
            gateway,
            receive_fee,
            Value::Null,
        )
        .await?;

    assert_eq!(invoice.amount_milli_satoshis(), Some(amount.msats));

    let meta = client
        .operation_log()
        .get_operation(operation_id)
        .await
        .expect("Operation exists")
        .meta::<LightningOperationMeta>();
    let LightningOperationMeta::Receive(meta) = meta else {
        panic!("Expected a receive operation");
    };
    // The created contract carries exactly the approved fee.
    assert_eq!(
        meta.contract.commitment.amount,
        receive_fee.subtract_from(amount.msats)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_with_terms_refuses_when_the_gateway_fee_changed() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    let lightning = client.get_first_module::<LightningClientModule>()?;
    let gateway = mock::gateway();

    let receive_fee = lightning
        .routing_info(&gateway)
        .await?
        .expect("Mock gateway supports the federation")
        .receive_fee;

    let stale_fee = PaymentFee {
        base: Amount::from_sats(1),
        parts_per_million: 1,
    };
    assert_ne!(stale_fee, receive_fee);

    assert_eq!(
        lightning
            .receive_with_terms(
                Account::Primary,
                Amount::from_sats(1000),
                60,
                Bolt11InvoiceDescription::Direct(String::new()),
                gateway,
                stale_fee,
                Value::Null,
            )
            .await,
        Err(ReceiveWithTermsError::TermsChanged { receive_fee }),
    );

    // Nothing was created.
    assert!(
        client
            .operation_log()
            .paginate_operations_rev(10, None)
            .await
            .is_empty()
    );

    Ok(())
}

/// Builds an incoming contract addressed to `recipient_pk`, the way a sender
/// does: the claim key is derived from the recipient's published static key and
/// a fresh ephemeral key, so anyone who knows that static key can address one.
fn incoming_contract_for(
    recipient_pk: PublicKey,
    aggregate_pk: AggregatePublicKey,
    amount: Amount,
) -> IncomingContract {
    let (ephemeral_tweak, ephemeral_pk) = tweak::generate(recipient_pk);

    let encryption_seed = ephemeral_tweak
        .consensus_hash::<sha256::Hash>()
        .to_byte_array();

    let preimage = encryption_seed
        .consensus_hash::<sha256::Hash>()
        .to_byte_array();

    let claim_pk = recipient_pk
        .mul_tweak(
            secp256k1::SECP256K1,
            &Scalar::from_be_bytes(ephemeral_tweak).expect("Within curve order"),
        )
        .expect("Tweak is valid");

    IncomingContract::new(
        aggregate_pk,
        encryption_seed,
        preimage,
        PaymentImage::Hash(preimage.consensus_hash()),
        amount,
        duration_since_epoch().as_secs().saturating_add(3600),
        claim_pk,
        mock::gateway_keypair().public_key(),
        ephemeral_pk,
    )
}

/// A contract worth less than the fee to claim it must be left alone rather
/// than driven into a claim that cannot be funded.
///
/// Anyone can address an incoming contract to a published lnurl key, and
/// consensus funds one of any amount, so the amount is entirely the sender's
/// choice. The client used to start a claim for it regardless; with nothing in
/// the wallet to cover the shortfall the claim panicked inside the state
/// machine executor, and since nothing commits it panicked again on every
/// restart — a wallet bricked for the price of a few sats.
///
/// The victim here holds no balance at all, which is the state a fresh wallet
/// publishing an address is in.
#[tokio::test(flavor = "multi_thread")]
async fn unsolicited_dust_contract_does_not_wedge_the_client() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let victim = fed.new_client().await;
    let attacker = fed.new_client().await;

    attacker
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    // Everything the attacker needs is in what the victim publishes.
    let lnurl = victim
        .get_first_module::<LightningClientModule>()?
        .generate_lnurl(
            Account::Primary,
            SafeUrl::parse("https://recurring.xyz/").expect("Valid Url"),
            Some(mock::gateway()),
        )
        .await?;
    let url = parse_lnurl(&lnurl).expect("Generated lnurl decodes");
    let payload = url.rsplit("pay/").next().expect("Url carries a payload");
    let request = decode_prefixed::<LnurlRequest>(FEDIMINT_PREFIX, payload)?;

    let dust = incoming_contract_for(request.recipient_pk, request.aggregate_pk, msats(1));
    fund_incoming_contract(&attacker, dust.clone()).await?;

    // A second, claimable contract behind the dust one. Waiting for its operation
    // proves the victim processed past the dust rather than dying on it: the
    // lnurl task handles the stream in order.
    let claimable = incoming_contract_for(
        request.recipient_pk,
        request.aggregate_pk,
        Amount::from_sats(100),
    );
    fund_incoming_contract(&attacker, claimable.clone()).await?;

    let claimable_operation = OperationId::from_encodable(&claimable);
    retry(
        "waiting for the claimable contract to be picked up",
        backoff_util::aggressive_backoff(),
        || async {
            victim
                .operation_log()
                .get_operation(claimable_operation)
                .await
                .context("Claimable contract was not picked up")
        },
    )
    .await?;

    // The dust never became an operation at all.
    assert!(
        victim
            .operation_log()
            .get_operation(OperationId::from_encodable(&dust))
            .await
            .is_none(),
        "Dust contract should have been ignored"
    );

    // And the client is still running: it claimed the contract that was worth it.
    assert_eq!(
        victim
            .get_first_module::<LightningClientModule>()?
            .await_final_receive_operation_state(claimable_operation)
            .await?,
        FinalReceiveOperationState::Claimed
    );

    Ok(())
}

/// Funds an incoming contract like a gateway would, waits for the funding
/// transaction to be accepted and returns the contract's funding outpoint.
async fn fund_incoming_contract(
    client: &ClientHandleArc,
    contract: IncomingContract,
) -> anyhow::Result<OutPoint> {
    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    let funding_operation_id = OperationId::new_random();

    let funding_range = client
        .finalize_and_submit_transaction(
            funding_operation_id,
            "Funding Incoming Contract",
            |_| (),
            TransactionBuilder::new(Account::Primary).with_outputs(
                ClientOutputBundle::new_no_sm(vec![ClientOutput {
                    output: LightningOutput::V0(LightningOutputV0::Incoming(contract.clone())),
                    amounts: Amounts::new_bitcoin(contract.commitment.amount),
                }])
                .into_dyn(lnv2_module_id),
            ),
        )
        .await?;

    client
        .transaction_updates(funding_operation_id)
        .await
        .await_tx_accepted(funding_range.txid())
        .await
        .map_err(|e| anyhow::anyhow!("Funding transaction was rejected: {e}"))?;

    // The lightning output is the first output of the funding transaction;
    // the primary module's change outputs follow it.
    Ok(OutPoint {
        txid: funding_range.txid(),
        out_idx: 0,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn funded_receive_is_claimed() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // Give the client an initial balance to fund the incoming contract with.
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let mut events = pin!(ln_event_stream(&client));

    let operation_id = client
        .get_first_module::<LightningClientModule>()?
        .receive(
            Account::Primary,
            Amount::from_sats(1000),
            3600,
            Bolt11InvoiceDescription::Direct(String::new()),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?
        .1;

    let mut sub = client
        .get_first_module::<LightningClientModule>()?
        .subscribe_receive_operation_state_updates(operation_id)
        .await?
        .into_stream();

    assert_eq!(sub.ok().await?, ReceiveOperationState::Pending);

    let operation = client
        .operation_log()
        .get_operation(operation_id)
        .await
        .ok_or(anyhow::anyhow!("Operation not found"))?;

    let contract = match operation.meta::<LightningOperationMeta>() {
        LightningOperationMeta::Receive(meta) => meta.contract,
        _ => panic!("Operation meta is not a receive variant"),
    };

    fund_incoming_contract(&client, contract).await?;

    assert_eq!(sub.ok().await?, ReceiveOperationState::Claiming);
    assert_eq!(sub.ok().await?, ReceiveOperationState::Claimed);

    let Some(LnEvent::Receive(receive)) = events.next().await else {
        panic!("Expected Receive event");
    };
    assert_eq!(receive.operation_id, operation_id);

    Ok(())
}

fn root_secret(bytes: &[u8; 64]) -> RootSecret {
    RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(bytes))
}

/// Creates a direct receive on a client derived from `root_secret`, then
/// shuts the client down, simulating a database lost before the payment was
/// claimed. Returns the incoming contract and the contract-derived operation
/// id a rediscovering client will record it under.
async fn receive_and_lose_db(
    fed: &FederationTest,
    root_secret: RootSecret,
) -> anyhow::Result<(IncomingContract, OperationId)> {
    let original = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret)
        .await;

    let operation_id = original
        .get_first_module::<LightningClientModule>()?
        .receive(
            Account::Primary,
            Amount::from_sats(1000),
            3600,
            Bolt11InvoiceDescription::Direct(String::new()),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?
        .1;

    let operation = original
        .operation_log()
        .get_operation(operation_id)
        .await
        .ok_or(anyhow::anyhow!("Operation not found"))?;

    let contract = match operation.meta::<LightningOperationMeta>() {
        LightningOperationMeta::Receive(meta) => meta.contract,
        _ => panic!("Operation meta is not a receive variant"),
    };

    Arc::into_inner(original)
        .expect("The test holds the only handle")
        .shutdown()
        .await;

    Ok((contract, operation_id))
}

/// Waits until the recovered receive credits the client's balance and
/// asserts the operation was recorded with a recovered receive meta.
async fn await_recovered_receive(
    client: &ClientHandleArc,
    operation_id: OperationId,
) -> anyhow::Result<RecoveredReceiveOperationMeta> {
    let mut balance = Amount::ZERO;

    for _ in 0..300 {
        balance = client.get_balance_for_btc(Account::Primary).await?;

        if balance != Amount::ZERO {
            break;
        }

        sleep_in_test(
            "Waiting for the contract scan to claim the recovered receive",
            Duration::from_millis(200),
        )
        .await;
    }

    // The claim credits the contract amount minus the lnv2 input fee.
    assert!(
        balance >= Amount::from_msats(900_000),
        "Expected the recovered contract to be claimed, balance is {balance}"
    );

    // The rediscovered operation is recorded under the contract-derived
    // operation id with a recovered receive meta.
    let recovered_operation = client
        .operation_log()
        .get_operation(operation_id)
        .await
        .ok_or(anyhow::anyhow!("Recovered operation not found"))?;

    let recovered_meta = match recovered_operation.meta::<LightningOperationMeta>() {
        LightningOperationMeta::RecoveredReceive(meta) => meta,
        meta => panic!("Operation meta is not a recovered receive variant: {meta:?}"),
    };

    // The invoice was lost with the original database, so the receive event
    // reports the contract amount with a zero gateway fee rather than
    // decoding the contract expiration as a fee.
    let mut events = pin!(ln_event_stream(client));

    let Some(LnEvent::Receive(receive)) = events.next().await else {
        panic!("Expected Receive event");
    };

    assert_eq!(receive.operation_id, operation_id);
    assert_eq!(receive.fee, Amount::ZERO);
    assert_eq!(receive.amount, recovered_meta.contract.commitment.amount);

    Ok(recovered_meta)
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_recovers_direct_receive_after_restore_from_seed() -> anyhow::Result<()> {
    const RESTORE_SK: [u8; 64] = [0x21; 64];

    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;

    // The original client creates an invoice, then loses its database before
    // the payment arrives.
    let (contract, operation_id) = receive_and_lose_db(&fed, root_secret(&RESTORE_SK)).await?;

    // A gateway funds the contract while the original client is gone.
    let funder = fed.new_client().await;

    funder
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    fund_incoming_contract(&funder, contract.clone()).await?;

    // The restored client has the seed but a fresh database. The incoming
    // contract scan rediscovers the funded contract via the static module
    // key and claims it without any local operation history.
    let restored = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RESTORE_SK))
        .await;

    let recovered_meta = await_recovered_receive(&restored, operation_id).await?;

    // The automatic scan attaches the client's configured custom metadata,
    // exactly like the lnurl branch of the same loop.
    assert!(
        recovered_meta.custom_meta.get("timestamp").is_some(),
        "Expected the configured custom meta, got {:?}",
        recovered_meta.custom_meta
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rescan_recovers_direct_receive_missed_by_earlier_scan() -> anyhow::Result<()> {
    const RESTORE_SK: [u8; 64] = [0x22; 64];

    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;

    let (contract, operation_id) = receive_and_lose_db(&fed, root_secret(&RESTORE_SK)).await?;

    let funder = fed.new_client().await;

    funder
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    fund_incoming_contract(&funder, contract.clone()).await?;

    // Simulate a database restored from seed by a client from before direct
    // receives were recovered by the scan: its persisted cursor has already
    // advanced past the funded contract, so the tail scan alone never
    // revisits it and only a manual rescan can rediscover it.
    let lnv2_module_id = funder
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    let db: Database = MemDatabase::new().into();

    {
        let (module_db, _) = db.with_prefix_module_id(lnv2_module_id);

        let mut dbtx = module_db.begin_transaction().await;

        // The module's own scan cursor, under the client's module instance
        // prefix: already at the stream tip of one funded contract.
        dbtx.insert_entry(&IncomingContractStreamIndexKey, &1).await;

        dbtx.commit_tx().await;
    }

    let restored = fed.join_client_with_db(db, root_secret(&RESTORE_SK)).await;

    // The tail scan starts at the cursor, which is already past the funded
    // contract, so it never records the recovery on its own.
    assert!(
        restored
            .operation_log()
            .get_operation(operation_id)
            .await
            .is_none(),
        "The tail scan must not recover a contract behind the persisted cursor"
    );

    let operation_ids = restored
        .get_first_module::<LightningClientModule>()?
        .rescan_incoming_contracts(Value::Null)
        .await?;

    assert!(
        operation_ids.contains(&operation_id),
        "Expected the rescan to record the recovery of the funded contract, got {operation_ids:?}"
    );

    let recovered_meta = await_recovered_receive(&restored, operation_id).await?;

    // A manual rescan uses the metadata passed by its caller.
    assert_eq!(recovered_meta.custom_meta, Value::Null);

    Ok(())
}

/// Reads the incoming contract scan cursor out of a client's database.
///
/// The cursor is the module's own `IncomingContractStreamIndexKey`, read under
/// the client's module instance prefix the way
/// `rescan_recovers_direct_receive_missed_by_earlier_scan` writes it. `None`
/// means the scan has never committed a cursor, i.e. it never got past its
/// first batch.
async fn scan_cursor(client: &Client) -> Option<u64> {
    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    let (module_db, _) = client.db().with_prefix_module_id(lnv2_module_id);

    module_db
        .begin_transaction_nc()
        .await
        .get_value(&IncomingContractStreamIndexKey)
        .await
}

/// A batch of nothing but dust must not hold the scan cursor.
///
/// Skipping a contract the claim fee would swallow is the point of the dust
/// check, but pricing one through a fee quote asks the primary module to
/// balance a claim the contract cannot fund, which fails outright on a wallet
/// with no balance to top the shortfall up from. Reading that failure as
/// "cannot price this yet" holds the cursor, and the cursor only ever moves
/// forward: the scan re-fetches the same batch every ten seconds forever, and
/// once 128 dust contracts fill a batch no later contract is ever seen again —
/// a wallet bricked for the price of a few sats, by a different route.
///
/// `unsolicited_dust_contract_does_not_wedge_the_client` cannot see this: it
/// funds a claimable contract in the same batch, which the victim claims
/// whether or not the cursor ever moved.
#[tokio::test(flavor = "multi_thread")]
async fn dust_alone_does_not_hold_the_scan_cursor() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let victim = fed.new_client().await;
    let attacker = fed.new_client().await;

    attacker
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    // Everything the attacker needs is in what the victim publishes.
    let lnurl = victim
        .get_first_module::<LightningClientModule>()?
        .generate_lnurl(
            Account::Primary,
            SafeUrl::parse("https://recurring.xyz/").expect("Valid Url"),
            Some(mock::gateway()),
        )
        .await?;
    let url = parse_lnurl(&lnurl).expect("Generated lnurl decodes");
    let payload = url.rsplit("pay/").next().expect("Url carries a payload");
    let request = decode_prefixed::<LnurlRequest>(FEDIMINT_PREFIX, payload)?;

    // The stream holds nothing but the dust, and the victim holds no balance
    // at all — the state a fresh wallet publishing an address is in, and the
    // one in which no quote for the claim can be taken.
    let dust = incoming_contract_for(request.recipient_pk, request.aggregate_pk, msats(1));
    fund_incoming_contract(&attacker, dust.clone()).await?;

    let cursor = retry(
        "waiting for the scan cursor to advance past the dust contract",
        backoff_util::aggressive_backoff(),
        || async {
            scan_cursor(&victim)
                .await
                .context("The scan cursor never advanced past the dust contract")
        },
    )
    .await;

    assert!(
        matches!(cursor, Ok(1)),
        "The scan cursor must advance past the only dust contract in the stream, got {cursor:?}"
    );

    // Advancing past the dust is skipping it, not claiming it.
    assert!(
        victim
            .operation_log()
            .get_operation(OperationId::from_encodable(&dust))
            .await
            .is_none(),
        "Dust contract should have been ignored"
    );

    Ok(())
}

/// A claim that genuinely cannot be priced must hold the scan cursor, and the
/// contract must still be recovered once pricing works again.
///
/// This is the case the dust check must not swallow. The contract is worth
/// claiming; the client is simply in no position to price it, because a fee
/// quote is balanced by the primary module and no primary module is in the
/// registry. That is the real shape of a restore from seed: a module whose
/// recovery is still running stays out of the module registry until the client
/// is reopened with that recovery complete (the `initialize_module` branch in
/// `fedimint-client/src/client/builder.rs`). Advancing the cursor there would
/// abandon the contract, since the scan only ever moves forward.
///
/// The registry is emptied of everything but the lightning module to reach
/// that state, which is what
/// `scan_recovers_direct_receive_after_restore_from_seed` cannot do: it joins
/// with the fixture's registry, primary module included.
#[tokio::test(flavor = "multi_thread")]
async fn scan_holds_the_cursor_until_the_claim_can_be_priced() -> anyhow::Result<()> {
    const RESTORE_SK: [u8; 64] = [0x23; 64];
    const FILLER_SK: [u8; 64] = [0x24; 64];

    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;

    // `receive_and_lose_db` asks for a thousand satoshis, three orders of
    // magnitude clear of the one the lightning input fee costs, so the verdict
    // genuinely depends on the quote rather than being settled by the local
    // dust check ahead of it. Were that amount ever dropped into dust range,
    // the cursor assertion below is what fails: the dust check would skip the
    // contract and let the cursor advance.
    let (contract, operation_id) = receive_and_lose_db(&fed, root_secret(&RESTORE_SK)).await?;

    let funder = fed.new_client().await;

    funder
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    // Consume stream index zero, then claim the contract so the stream is
    // sparse. This lets the rescan below start before the persisted cursor and
    // still reach the target exactly at that cursor, proving the unpriceable
    // recovery path ran without moving the cursor past the target first.
    let (filler, filler_operation_id) = receive_and_lose_db(&fed, root_secret(&FILLER_SK)).await?;

    fund_incoming_contract(&funder, filler).await?;

    let filler_recipient = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&FILLER_SK))
        .await;

    await_recovered_receive(&filler_recipient, filler_operation_id).await?;

    fund_incoming_contract(&funder, contract.clone()).await?;

    let db: Database = MemDatabase::new().into();

    {
        let lnv2_module_id = funder
            .get_first_instance(&LightningClientModule::kind())
            .expect("lnv2 module is registered");
        let (module_db, _) = db.with_prefix_module_id(lnv2_module_id);
        let mut dbtx = module_db.begin_transaction().await;

        // The module's own scan cursor: index zero was claimed above, and the
        // target is at index one.
        dbtx.insert_entry(&IncomingContractStreamIndexKey, &1).await;

        dbtx.commit_tx().await;
    }

    // A client that runs the lightning module and nothing else, because
    // nothing else is in its registry. Its scan runs, and every fee quote it
    // takes fails for want of a primary module to balance against.
    let tail_scan_iterations = Arc::new(Semaphore::new(0));
    let unpriceable = {
        let mut builder = Client::builder().await;
        let mut lightning = lightning_client_init(MockGatewayConnection::default());
        let tail_scan_iterations = Arc::clone(&tail_scan_iterations);
        lightning.custom_meta_fn = Arc::new(move || {
            tail_scan_iterations.add_permits(1);
            Value::Null
        });
        builder.with_module(lightning);

        builder
            .preview_with_existing_config(funder.endpoints().clone(), funder.config().await, None)
            .await
            .join(db.clone(), root_secret(&RESTORE_SK))
            .await?
    };

    // The sparse rescan begins at index zero and reaches the target at index
    // one. The failed quote returns before `receive_incoming_contract` can
    // attempt to record the recovery, so the resulting rescan error proves the
    // direct-recovery verdict was attempted and could not be priced.
    unpriceable
        .get_first_module::<LightningClientModule>()?
        .rescan_incoming_contracts(Value::Null)
        .await
        .expect_err("The rescan must report an unpriceable recovery");

    // The metadata hook runs at the start of each tail iteration. Its second
    // call follows the first attempt at index one and any cursor commit. The
    // manual rescan uses the metadata passed by its caller.
    tokio::time::timeout(
        Duration::from_secs(30),
        tail_scan_iterations.acquire_many(2),
    )
    .await
    .context("Tail scan did not finish its first iteration at index one")??
    .forget();

    assert_eq!(
        scan_cursor(&unpriceable).await,
        Some(1),
        "The scan must not advance past a contract whose claim it could not price"
    );

    unpriceable.shutdown().await;

    // Joining with a registry short of the primary module also cached an API
    // version set short of it, and a cached set is reused on the next open —
    // which would drop the module from the reopened client too. That is an
    // artifact of how this test takes the module away, not of the state it
    // stands in for: a restore from seed negotiates against its whole
    // registry both times, and the module is missing only for as long as its
    // recovery runs. Dropping the cache lets the reopen negotiate afresh.
    let mut dbtx = db.begin_transaction().await;

    dbtx.remove_entry(&CachedApiVersionSetKey).await;

    dbtx.commit_tx().await;

    // Reopening the same database with a primary module present is the other
    // half of a restore from seed: the recovery is complete, the module is
    // back in the registry, and the scan resumes from the cursor it held.
    let restored = fed.open_client_with_db(db, root_secret(&RESTORE_SK)).await;

    await_recovered_receive(&restored, operation_id).await?;

    Ok(())
}

/// Crafts a claimable incoming contract with keys known to the test instead
/// of keys derived from a client's seed, so no live state machine races the
/// test for the claim.
fn craft_incoming_contract(
    tpe_agg_pk: tpe::AggregatePublicKey,
) -> (IncomingContract, Keypair, tpe::AggregateDecryptionKey) {
    let claim_keypair = SecretKey::new(&mut OsRng).keypair(SECP256K1);
    let encryption_seed = [42; 32];
    let preimage = encryption_seed
        .consensus_hash::<sha256::Hash>()
        .to_byte_array();

    let contract = IncomingContract::new(
        tpe_agg_pk,
        encryption_seed,
        preimage,
        PaymentImage::Hash(preimage.consensus_hash()),
        Amount::from_sats(1000),
        u64::MAX,
        claim_keypair.public_key(),
        claim_keypair.public_key(),
        claim_keypair.public_key(),
    );

    let agg_decryption_key = tpe::derive_agg_dk(&tpe_agg_pk, &encryption_seed);

    (contract, claim_keypair, agg_decryption_key)
}

async fn lnv2_tpe_agg_pk(client: &ClientHandleArc) -> anyhow::Result<tpe::AggregatePublicKey> {
    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    Ok(client
        .config()
        .await
        .modules
        .get(&lnv2_module_id)
        .expect("lnv2 module config exists")
        .cast::<LightningClientConfig>()?
        .tpe_agg_pk)
}

/// Records a rejected claim transaction and parks a legacy claiming record
/// referencing it under `operation_id`, exactly as the executor archived it
/// for clients from before the claim transaction was watched for rejection:
/// as a row in the inactive states table, which is not reachable via public
/// state machine APIs since the state is terminal.
async fn park_legacy_claim(
    client: &ClientHandleArc,
    operation_id: OperationId,
    contract: &IncomingContract,
    claim_keypair: Keypair,
    agg_decryption_key: tpe::AggregateDecryptionKey,
    operation_meta: LightningOperationMeta,
) -> anyhow::Result<()> {
    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    // Record a rejected claim transaction under the operation id by claiming
    // an outpoint that holds no contract.
    let rejected_range = client
        .finalize_and_submit_transaction(
            operation_id,
            KIND.as_str(),
            move |_| operation_meta.clone(),
            TransactionBuilder::new(Account::Primary).with_inputs(
                ClientInputBundle::new_no_sm(vec![ClientInput::<LightningInput> {
                    input: LightningInput::V0(LightningInputV0::Incoming(
                        OutPoint {
                            txid: TransactionId::from_byte_array([21; 32]),
                            out_idx: 0,
                        },
                        agg_decryption_key,
                    )),
                    amounts: Amounts::new_bitcoin(contract.commitment.amount),
                    keys: vec![claim_keypair],
                }])
                .into_dyn(lnv2_module_id),
            ),
        )
        .await?;

    anyhow::ensure!(
        client
            .transaction_updates(operation_id)
            .await
            .await_tx_accepted(rejected_range.txid())
            .await
            .is_err(),
        "The claim of a non-existent contract should be rejected"
    );

    park_legacy_record(
        client,
        operation_id,
        contract,
        claim_keypair,
        agg_decryption_key,
        rejected_range.txid(),
    )
    .await
}

/// Writes a legacy claiming record referencing `claim_txid` under
/// `operation_id` into the inactive states table, exactly as the executor
/// archived it for clients from before the claim transaction was watched for
/// rejection. The table is not reachable via public state machine APIs since
/// the state is terminal.
async fn park_legacy_record(
    client: &ClientHandleArc,
    operation_id: OperationId,
    contract: &IncomingContract,
    claim_keypair: Keypair,
    agg_decryption_key: tpe::AggregateDecryptionKey,
    claim_txid: TransactionId,
) -> anyhow::Result<()> {
    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    let parked_receive_sm = ReceiveStateMachine {
        common: ReceiveSMCommon {
            operation_id,
            contract: contract.clone(),
            claim_keypair,
            agg_decryption_key,
        },
        state: ReceiveSMState::ClaimingLegacy(vec![OutPoint {
            txid: claim_txid,
            out_idx: 0,
        }]),
    };

    let parked_state =
        fedimint_lnv2_client::LightningClientStateMachines::Receive(parked_receive_sm)
            .into_dyn(lnv2_module_id);

    let parked_state_meta = InactiveStateMeta {
        created_at: fedimint_core::time::now(),
        exited_at: fedimint_core::time::now(),
    };

    let mut dbtx = client.db().begin_transaction().await;

    dbtx.insert_entry(
        &InactiveStateKeyDb(InactiveStateKey::from_state(parked_state)),
        &parked_state_meta,
    )
    .await;

    dbtx.commit_tx().await;

    Ok(())
}

/// Reads ordered and staged receive events from one database snapshot.
async fn logged_receive_events(client: &ClientHandleArc) -> Vec<ReceivePaymentEvent> {
    let mut dbtx = client.db().begin_transaction_nc().await;

    let mut events = dbtx
        .find_by_prefix(&EventLogIdPrefixAll)
        .await
        .map(|(_, event)| event)
        .collect::<Vec<_>>()
        .await;

    events.extend(
        dbtx.find_by_prefix(&UnorderedEventLogIdPrefixAll)
            .await
            .map(|(_, event)| event.inner)
            .collect::<Vec<_>>()
            .await,
    );

    events
        .iter()
        .filter_map(|entry| match try_parse_ln_event(entry) {
            Some(LnEvent::Receive(event)) => Some(event),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn reclaim_receive_recovers_parked_claim() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let (client, claim_requests) = client_with_claim_requests(&fed.new_client().await).await?;

    // Give the client an initial balance to fund the incoming contract with.
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let (contract, claim_keypair, agg_decryption_key) =
        craft_incoming_contract(lnv2_tpe_agg_pk(&client).await?);

    fund_incoming_contract(&client, contract.clone()).await?;

    let original_operation_id = OperationId::new_random();

    park_legacy_claim(
        &client,
        original_operation_id,
        &contract,
        claim_keypair,
        agg_decryption_key,
        LightningOperationMeta::LnurlReceive(LnurlReceiveOperationMeta {
            contract: contract.clone(),
            custom_meta: Value::Null,
        }),
    )
    .await?;

    // Before the upgrade, parking the claim also wrote its receipt.
    let fee = Amount::from_msats(fee_from_expiration(contract.commitment.expiration_or_fee));
    let legacy_event = ReceivePaymentEvent {
        operation_id: original_operation_id,
        amount: contract.commitment.amount + fee,
        fee,
        account: Account::Primary,
    };
    let module_id = client
        .get_first_instance(&KIND)
        .expect("lnv2 module is registered");
    client
        .log_event(Some(module_id), legacy_event.clone())
        .await;

    let lightning = client.get_first_module::<LightningClientModule>()?;
    claim_requests.send_replace(ClaimRequests::RejectSubmission);
    let failed_reclaim = lightning.reclaim_receive(original_operation_id).await?;

    assert_eq!(
        lightning
            .await_final_receive_operation_state(failed_reclaim)
            .await?,
        FinalReceiveOperationState::Failure
    );

    claim_requests.send_replace(ClaimRequests::HoldAcceptance);
    let retry = lightning.reclaim_receive(failed_reclaim).await?;
    let mut sub = lightning
        .subscribe_receive_operation_state_updates(retry)
        .await?
        .into_stream();
    assert_eq!(sub.ok().await?, ReceiveOperationState::Pending);
    assert_eq!(sub.ok().await?, ReceiveOperationState::Claiming);

    // Overrun the receiver while acceptance is still blocked, then poll the
    // same subscription before releasing acceptance. Replaying Pending or
    // Claiming would produce a ready item here.
    let unrelated_update = TxSubmissionStatesSM {
        operation_id: OperationId::new_random(),
        state: TxSubmissionStates::Accepted(TransactionId::from_byte_array([42; 32])),
    }
    .into_dyn(TRANSACTION_SUBMISSION_MODULE_INSTANCE);
    for _ in 0..32_768 {
        client
            .executor()
            .notifier()
            .notify(unrelated_update.clone());
    }
    assert!(futures::poll!(tokio::task::unconstrained(sub.next())).is_pending());

    claim_requests.send_replace(ClaimRequests::Forward);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), sub.next()).await?,
        Some(ReceiveOperationState::Claimed)
    );
    assert_eq!(sub.next().await, None);
    assert_eq!(logged_receive_events(&client).await, vec![legacy_event]);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn reclaim_receive_fails_when_contract_already_claimed() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // Give the client an initial balance to fund the incoming contract with.
    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let lnv2_module_id = client
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module is registered");

    let (contract, claim_keypair, agg_decryption_key) =
        craft_incoming_contract(lnv2_tpe_agg_pk(&client).await?);

    let funding_outpoint = fund_incoming_contract(&client, contract.clone()).await?;

    // Claim the contract directly, as another client derived from the same
    // seed would have, leaving nothing behind to reclaim. The operation is
    // recorded like an lnv2 receive so the accepted-claim guard below can be
    // exercised against it.
    let claim_operation_id = OperationId::new_random();

    let claim_meta_contract = contract.clone();

    let claim_range = client
        .finalize_and_submit_transaction(
            claim_operation_id,
            KIND.as_str(),
            move |_| {
                LightningOperationMeta::LnurlReceive(LnurlReceiveOperationMeta {
                    contract: claim_meta_contract.clone(),
                    custom_meta: Value::Null,
                })
            },
            TransactionBuilder::new(Account::Primary).with_inputs(
                ClientInputBundle::new_no_sm(vec![ClientInput::<LightningInput> {
                    input: LightningInput::V0(LightningInputV0::Incoming(
                        funding_outpoint,
                        agg_decryption_key,
                    )),
                    amounts: Amounts::new_bitcoin(contract.commitment.amount),
                    keys: vec![claim_keypair],
                }])
                .into_dyn(lnv2_module_id),
            ),
        )
        .await?;

    client
        .transaction_updates(claim_operation_id)
        .await
        .await_tx_accepted(claim_range.txid())
        .await
        .map_err(|e| anyhow::anyhow!("Claim of the funded contract was rejected: {e}"))?;

    let original_operation_id = OperationId::new_random();

    park_legacy_claim(
        &client,
        original_operation_id,
        &contract,
        claim_keypair,
        agg_decryption_key,
        LightningOperationMeta::LnurlReceive(LnurlReceiveOperationMeta {
            contract: contract.clone(),
            custom_meta: Value::Null,
        }),
    )
    .await?;

    // The reclaim rebuilds a fresh claim, which the federation rejects since
    // the contract is already spent. A rejected claim is not retried, so the
    // operation fails terminally.
    let reclaim_operation_id = client
        .get_first_module::<LightningClientModule>()?
        .reclaim_receive(original_operation_id)
        .await?;

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .await_final_receive_operation_state(reclaim_operation_id)
            .await?,
        FinalReceiveOperationState::Failure
    );

    assert!(
        !logged_receive_events(&client)
            .await
            .iter()
            .any(|event| event.operation_id == reclaim_operation_id),
        "A rejected claim must not log a received payment"
    );

    // The failed reclaim itself parked in the new-style `Failed` state and
    // can be reclaimed again, which fails the same way since the contract
    // remains spent.
    let second_reclaim_operation_id = client
        .get_first_module::<LightningClientModule>()?
        .reclaim_receive(reclaim_operation_id)
        .await?;

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .await_final_receive_operation_state(second_reclaim_operation_id)
            .await?,
        FinalReceiveOperationState::Failure
    );

    // A legacy record whose recorded claim transaction was accepted must be
    // refused: reclaiming it would double count a settled receive.
    park_legacy_record(
        &client,
        claim_operation_id,
        &contract,
        claim_keypair,
        agg_decryption_key,
        claim_range.txid(),
    )
    .await?;

    let accepted_reclaim_error = client
        .get_first_module::<LightningClientModule>()?
        .reclaim_receive(claim_operation_id)
        .await
        .expect_err("Reclaiming an accepted legacy claim should be refused");

    assert_matches!(accepted_reclaim_error, ReclaimReceiveError::ClaimAccepted);

    // An older client could lose the acceptance response for this settled
    // claim and archive an RPC error instead of its actual outcome. A
    // rejection of another transaction does not resolve that uncertainty.
    let submission_key = |state| {
        InactiveStateKeyDb(InactiveStateKey::from_state(
            TxSubmissionStatesSM {
                operation_id: claim_operation_id,
                state,
            }
            .into_dyn(TRANSACTION_SUBMISSION_MODULE_INSTANCE),
        ))
    };
    let mut dbtx = client.db().begin_transaction().await;
    let submission_meta = dbtx
        .remove_entry(&submission_key(TxSubmissionStates::Accepted(
            claim_range.txid(),
        )))
        .await
        .expect("Accepted claim submission was archived");
    dbtx.insert_new_entry(
        &submission_key(TxSubmissionStates::NonRetryableError(
            "RPC error awaiting acceptance".to_owned(),
        )),
        &submission_meta,
    )
    .await;
    dbtx.insert_new_entry(
        &submission_key(TxSubmissionStates::Rejected(
            TransactionId::from_byte_array([43; 32]),
            "Unrelated submission rejected".to_owned(),
        )),
        &submission_meta,
    )
    .await;
    dbtx.commit_tx().await;

    assert_matches!(
        client
            .get_first_module::<LightningClientModule>()?
            .reclaim_receive(claim_operation_id)
            .await,
        Err(ReclaimReceiveError::ClaimUndecided)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
/// The test fixture's primary module is the dummy module, which holds a single
/// balance. Every entry point that binds money to an account has to refuse
/// the others up front, before a gateway or a payer is involved.
async fn primary_only_mint_rejects_other_accounts() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;

    assert_eq!(
        lightning
            .send(
                Account::Secondary,
                mock::payable_invoice(),
                Some(mock::gateway()),
                Value::Null,
            )
            .await,
        Err(SendPaymentError::AccountNotSupported),
    );

    assert_eq!(
        lightning
            .receive(
                Account::Secondary,
                Amount::from_sats(1_000),
                3600,
                Bolt11InvoiceDescription::Direct(String::new()),
                Some(mock::gateway()),
                Value::Null,
            )
            .await
            .map(|(invoice, _)| invoice),
        Err(ReceiveError::AccountNotSupported),
    );

    assert_eq!(
        lightning
            .generate_lnurl(
                Account::Secondary,
                SafeUrl::parse("https://recurring.xyz/").expect("Valid Url"),
                Some(mock::gateway()),
            )
            .await,
        Err(GenerateLnurlError::AccountNotSupported),
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_wrong_network_invoice() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .send(
                Account::Primary,
                mock::signet_bolt_11_invoice(),
                Some(mock::gateway()),
                Value::Null
            )
            .await
            .expect_err("send did not fail due to incorrect Currency"),
        SendPaymentError::WrongCurrency {
            invoice_currency: lightning_invoice::Currency::Signet,
            federation_currency: lightning_invoice::Currency::Regtest
        }
    );

    Ok(())
}

/// A balance too low to fund the outgoing contract is reported as a typed
/// shortfall carrying both amounts, so a caller can tell it apart from any
/// other funding failure without reading a message.
#[tokio::test(flavor = "multi_thread")]
async fn send_without_enough_funds_reports_the_shortfall() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    // The mock invoice asks for 1000 sats, so this is short of it even
    // before the gateway's fee.
    let balance = sats(500);

    client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(balance, AmountUnit::BITCOIN)
        .await;

    let invoice = mock::payable_invoice();

    let error = client
        .get_first_module::<LightningClientModule>()?
        .send(
            Account::Primary,
            invoice.clone(),
            Some(mock::gateway()),
            Value::Null,
        )
        .await
        .expect_err("a send the balance cannot fund did not fail");

    assert_matches!(
        error,
        SendPaymentError::InsufficientFunds(shortfall) => {
            assert_eq!(shortfall.total_amount, balance);
            assert!(shortfall.requested_amount > sats(1_000));
        }
    );

    // Nothing was funded, so the invoice can still be paid once the balance
    // allows it.
    assert_eq!(
        client
            .get_first_module::<LightningClientModule>()?
            .get_invoice_send_status(&invoice)
            .await?,
        InvoiceSendStatus::NotAttempted,
    );

    Ok(())
}

/// Following an operation that was never started reports the shared
/// operation-lookup error, so a caller can tell "I have never seen that id"
/// apart from a genuine lightning failure without reading a message.
#[tokio::test(flavor = "multi_thread")]
async fn following_an_unknown_operation_reports_not_found() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;

    assert_matches!(
        lightning
            .await_final_send_operation_state(OperationId::new_random())
            .await,
        Err(OperationLookupError::NotFound(_))
    );

    assert_matches!(
        lightning
            .subscribe_receive_operation_state_updates(OperationId::new_random())
            .await,
        Err(OperationLookupError::NotFound(_))
    );

    Ok(())
}

/// Working out what the wallet could spend over lightning fails for two very
/// different reasons, and the caller needs to tell them apart: there is no
/// gateway to quote a fee schedule against, or there is one and the balance
/// still cannot cover the smallest payable amount plus fees.
#[tokio::test(flavor = "multi_thread")]
async fn spendable_amount_names_the_reason_it_has_no_answer() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;

    // No gateway is registered with this federation, so there is nothing to
    // select and no fee schedule to compute against.
    assert_matches!(
        lightning
            .spendable_amount(Account::Primary, sats(1000), None)
            .await,
        Err(SpendableAmountError::SelectGateway(
            SelectGatewayError::NoGatewaysAvailable
        ))
    );

    // Naming the mock gateway gets past selection, and an empty wallet then
    // cannot cover even one millisatoshi plus its fees.
    assert_matches!(
        lightning
            .spendable_amount(Account::Primary, Amount::ZERO, Some(mock::gateway()))
            .await,
        Err(SpendableAmountError::BalanceTooLow {
            balance: Amount::ZERO
        })
    );

    Ok(())
}

/// The LNv2 module is not a primary module and keeps no backup, so it leaves
/// those operations to the module traits' default bodies, which refuse them
/// with a typed error instead of panicking.
#[tokio::test(flavor = "multi_thread")]
async fn default_module_operations_are_unsupported() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;
    let mut dbtx = lightning.db.begin_transaction_nc().await;

    assert_matches!(
        ClientModule::create_final_inputs_and_outputs(
            &*lightning,
            &mut dbtx,
            OperationId::new_random(),
            AmountUnit::BITCOIN,
            Amount::ZERO,
            sats(1),
            Account::Primary,
        )
        .await,
        Err(ClientModuleError::Unsupported {
            kind,
            operation: "create_final_inputs_and_outputs",
        }) if kind == KIND
    );
    assert_matches!(
        ClientModule::await_primary_module_output(
            &*lightning,
            OperationId::new_random(),
            OutPoint {
                txid: TransactionId::all_zeros(),
                out_idx: 0,
            },
        )
        .await,
        Err(ClientModuleError::Unsupported {
            kind,
            operation: "await_primary_module_output",
        }) if kind == KIND
    );
    assert_matches!(
        ClientModule::backup(&*lightning).await,
        Err(ClientModuleError::Unsupported {
            kind,
            operation: "backup",
        }) if kind == KIND
    );
    assert_matches!(
        ClientModule::leave(&*lightning, &mut dbtx).await,
        Err(ClientModuleError::Unsupported {
            kind,
            operation: "leave",
        }) if kind == KIND
    );

    Ok(())
}

/// A module without its own JSON command handlers refuses commands and RPC
/// requests with a typed error: the LNv2 module serves no RPC requests, and the
/// dummy module has no commands.
#[tokio::test(flavor = "multi_thread")]
async fn json_handlers_without_an_implementation_are_unsupported() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let lightning = client.get_first_module::<LightningClientModule>()?;
    let dummy = client.get_first_module::<DummyClientModule>()?;

    assert_matches!(
        ClientModule::handle_rpc(&*lightning, "no_such_method".to_owned(), Value::Null)
            .await
            .next()
            .await,
        Some(Err(ClientModuleError::Unsupported {
            kind,
            operation: "handle_rpc",
        })) if kind == KIND
    );
    assert_matches!(
        ClientModule::handle_cli_command(&*dummy, &[]).await,
        Err(ClientModuleError::Unsupported {
            kind,
            operation: "handle_cli_command",
        }) if kind == DummyClientModule::kind()
    );

    Ok(())
}

/// The client's own JSON request handler names a method it does not have.
#[tokio::test(flavor = "multi_thread")]
async fn global_rpc_rejects_an_unknown_method() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    assert_matches!(
        client
            .handle_global_rpc("no_such_method".to_owned(), Value::Null)
            .next()
            .await,
        Some(Err(GlobalRpcError::UnknownMethod { method })) if method == "no_such_method"
    );

    Ok(())
}

/// Looking a primary module up by type finds one only among the unit's
/// primary modules, and names the kind it looked for when there is none.
#[tokio::test(flavor = "multi_thread")]
async fn primary_module_for_unit_is_looked_up_by_type() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    assert!(
        client
            .get_primary_module_for_unit::<DummyClientModule>(AmountUnit::BITCOIN)
            .is_ok()
    );
    assert_matches!(
        client.get_primary_module_for_unit::<LightningClientModule>(AmountUnit::BITCOIN),
        Err(ModuleLookupError::NoPrimaryModuleOfKind { kind, unit })
            if kind == KIND && unit == AmountUnit::BITCOIN
    );

    Ok(())
}

mod db;
