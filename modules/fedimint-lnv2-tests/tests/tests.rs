mod atomicity;
mod faulty_db;
mod mock;

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use assert_matches::assert_matches;
use async_stream::stream;
use bitcoin::hashes::{Hash as _, sha256};
use fedimint_client::error::GlobalRpcError;
use fedimint_client::secret::{PlainRootSecretStrategy, RootSecretStrategy as _};
use fedimint_client::transaction::{
    ClientInput, ClientInputBundle, ClientOutput, ClientOutputBundle, TransactionBuilder,
};
use fedimint_client::{ClientHandleArc, RootSecret};
use fedimint_client_module::error::{ClientModuleError, ModuleLookupError, OperationLookupError};
use fedimint_client_module::module::ClientModule;
use fedimint_core::base32::{FEDIMINT_PREFIX, decode_prefixed};
use fedimint_core::core::{Account, IntoDynInstance, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::encoding::Encodable as _;
use fedimint_core::module::{AmountUnit, Amounts};
use fedimint_core::secp256k1::rand::rngs::OsRng;
use fedimint_core::secp256k1::{Keypair, PublicKey, SECP256K1, Scalar};
use fedimint_core::task::sleep_in_test;
use fedimint_core::time::duration_since_epoch;
use fedimint_core::util::{NextOrPending as _, SafeUrl, backoff_util, retry};
use fedimint_core::{Amount, OutPoint, TransactionId, msats, sats, secp256k1};
use fedimint_dummy_client::{DummyClientInit, DummyClientModule};
use fedimint_dummy_server::DummyInit;
use fedimint_eventlog::{Event, EventLogEntry, EventLogId};
use fedimint_lnurl::parse_lnurl;
use fedimint_lnv2_client::events::{
    ReceivePaymentEvent, SendPaymentEvent, SendPaymentStatus, SendPaymentUpdateEvent,
};
use fedimint_lnv2_client::htlc::HtlcError;
use fedimint_lnv2_client::{
    FinalReceiveOperationState, FinalSendOperationState, GenerateLnurlError, InvoiceSendStatus,
    LightningClientInit, LightningClientModule, LightningOperationMeta, ReceiveError,
    ReceiveOperationState, ReceiveWithTermsError, SelectGatewayError, SendOperationState,
    SendPaymentError, SendWithTermsError, SpendableAmountError,
};
use fedimint_lnv2_common::contracts::{
    IncomingContract, OutgoingContract, PaymentImage, fee_encoded_expiration,
};
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_lnv2_common::lnurl::LnurlRequest;
use fedimint_lnv2_common::{
    Bolt11InvoiceDescription, KIND, LightningInput, LightningInputV0, LightningOutput,
    LightningOutputV0, OutgoingWitness, tweak,
};
use fedimint_lnv2_server::LightningInit;
use fedimint_logging::LOG_TEST;
use fedimint_testing::fixtures::Fixtures;
use futures::StreamExt;
use serde_json::Value;
use tpe::AggregatePublicKey;
use tracing::warn;

use crate::faulty_db::FaultyDatabase;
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

fn fixtures() -> Fixtures {
    fixtures_with_gateway(MockGatewayConnection::default())
}

fn fixtures_with_gateway(gateway_conn: MockGatewayConnection) -> Fixtures {
    let fixtures = Fixtures::new_primary(DummyClientInit, DummyInit);

    fixtures.with_module(
        LightningClientInit {
            gateway_conn: Some(Arc::new(gateway_conn)),
            custom_meta_fn: Arc::new(|| {
                serde_json::json!({
                    "timestamp": chrono::Utc::now().timestamp(),
                })
            }),
        },
        LightningInit,
    )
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
    expiration: u64,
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
        expiration,
        claim_pk,
        mock::gateway_keypair().public_key(),
        ephemeral_pk,
    )
}

/// What anyone can read from the lnurl `client` publishes.
async fn published_lnurl_request(client: &ClientHandleArc) -> anyhow::Result<LnurlRequest> {
    let lnurl = client
        .get_first_module::<LightningClientModule>()?
        .generate_lnurl(
            Account::Primary,
            SafeUrl::parse("https://recurring.xyz/").expect("Valid Url"),
            Some(mock::gateway()),
        )
        .await?;
    let url = parse_lnurl(&lnurl).expect("Generated lnurl decodes");
    let payload = url.rsplit("pay/").next().expect("Url carries a payload");

    Ok(decode_prefixed(FEDIMINT_PREFIX, payload)?)
}

fn in_one_hour() -> u64 {
    duration_since_epoch().as_secs().saturating_add(3600)
}

/// Funds `contract` straight from `funder`'s balance. No gateway is involved:
/// consensus funds an incoming contract of any amount, so this is what an
/// attacker with a little ecash can do to anyone whose static key they know.
async fn fund_incoming_contract(
    funder: &ClientHandleArc,
    contract: &IncomingContract,
) -> anyhow::Result<()> {
    let lnv2_module_id = funder
        .get_first_instance(&LightningClientModule::kind())
        .expect("lnv2 module not found");

    funder
        .finalize_and_submit_transaction(
            OperationId::new_random(),
            "Funding an incoming contract",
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

    Ok(())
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
    let request = published_lnurl_request(&victim).await?;

    let dust = incoming_contract_for(
        request.recipient_pk,
        request.aggregate_pk,
        msats(1),
        in_one_hour(),
    );
    fund_incoming_contract(&attacker, &dust).await?;

    // A second, claimable contract behind the dust one. Waiting for its operation
    // proves the victim processed past the dust rather than dying on it: the
    // lnurl task handles the stream in order.
    let claimable = incoming_contract_for(
        request.recipient_pk,
        request.aggregate_pk,
        Amount::from_sats(100),
        in_one_hour(),
    );
    fund_incoming_contract(&attacker, &claimable).await?;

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

/// More receives than the client lets long-poll the guardians at once.
const MANY_RECEIVES: usize = 15;

async fn open_receive(
    client: &ClientHandleArc,
    expiry_secs: u32,
) -> anyhow::Result<(OperationId, IncomingContract)> {
    let operation = client
        .get_first_module::<LightningClientModule>()?
        .receive(
            Account::Primary,
            Amount::from_sats(1000),
            expiry_secs,
            Bolt11InvoiceDescription::Direct(String::new()),
            Some(mock::gateway()),
            Value::Null,
        )
        .await?
        .1;

    let meta = client
        .operation_log()
        .get_operation(operation)
        .await
        .context("Receive has no operation")?
        .meta::<LightningOperationMeta>();

    let LightningOperationMeta::Receive(meta) = meta else {
        anyhow::bail!("Not a receive operation");
    };

    Ok((operation, meta.contract))
}

/// A receive must complete however many other invoices are still unpaid: only
/// some of them long-poll the guardians, the others learn of their payment from
/// the stream of funded contracts.
#[tokio::test(flavor = "multi_thread")]
async fn receives_complete_while_many_others_are_unpaid() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let payer = fed.new_client().await;

    payer
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(100_000), AmountUnit::BITCOIN)
        .await;

    let mut receives = Vec::new();
    for _ in 0..MANY_RECEIVES {
        receives.push(open_receive(&client, 3600).await?);
    }

    // The first ones stay unpaid and keep the long-polls
    for (operation, contract) in receives.iter().rev().take(MANY_RECEIVES - 10) {
        fund_incoming_contract(&payer, contract).await?;

        let state = fedimint_core::runtime::timeout(
            Duration::from_secs(30),
            client
                .get_first_module::<LightningClientModule>()?
                .await_final_receive_operation_state(*operation),
        )
        .await
        .context("Paid receive did not complete")??;

        assert_eq!(state, FinalReceiveOperationState::Claimed);
    }

    Ok(())
}

/// An expired receive is reported as such without waiting for the receives that
/// are still open.
#[tokio::test(flavor = "multi_thread")]
async fn receive_expires_while_many_others_are_unpaid() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;

    for _ in 0..MANY_RECEIVES {
        open_receive(&client, 3600).await?;
    }

    let (operation, _) = open_receive(&client, 5).await?;

    let state = fedimint_core::runtime::timeout(
        Duration::from_secs(180),
        client
            .get_first_module::<LightningClientModule>()?
            .await_final_receive_operation_state(operation),
    )
    .await
    .context("Expired receive was not reported")??;

    assert_eq!(state, FinalReceiveOperationState::Expired);

    Ok(())
}

/// Pays 100 sats to the lnurl of `client` and waits until it claimed them.
async fn assert_lnurl_payment_arrives(
    payer: &ClientHandleArc,
    client: &ClientHandleArc,
) -> anyhow::Result<()> {
    let request = published_lnurl_request(client).await?;
    let contract = incoming_contract_for(
        request.recipient_pk,
        request.aggregate_pk,
        sats(100),
        in_one_hour(),
    );
    fund_incoming_contract(payer, &contract).await?;

    assert_claims_untracked(client, &contract).await
}

/// Waits until `client` claimed a funded contract it had no operation for.
async fn assert_claims_untracked(
    client: &ClientHandleArc,
    contract: &IncomingContract,
) -> anyhow::Result<()> {
    let operation = OperationId::from_encodable(contract);
    let state = fedimint_core::runtime::timeout(Duration::from_secs(30), async {
        while !client.operation_exists(operation).await {
            fedimint_core::runtime::sleep(Duration::from_millis(100)).await;
        }

        client
            .get_first_module::<LightningClientModule>()?
            .await_final_receive_operation_state(operation)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("Payment did not arrive")??;

    assert_eq!(state, FinalReceiveOperationState::Claimed);

    Ok(())
}

/// The client reads the stream of funded contracts in the background. It must
/// not act on a contract while the rest of the client is still being set up.
#[tokio::test(flavor = "multi_thread")]
async fn funded_contracts_wait_for_a_slow_client_setup() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let payer = fed.new_client().await;

    payer
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    // Somebody else's contract is already in the stream, too small for its owner
    // to claim it
    let request = published_lnurl_request(&payer).await?;
    let contract = incoming_contract_for(
        request.recipient_pk,
        request.aggregate_pk,
        msats(1),
        in_one_hour(),
    );
    fund_incoming_contract(&payer, &contract).await?;

    let db = FaultyDatabase::default();
    db.faults().delay_client_setup();
    let client = fed.join_client_with_db(db.into(), root_secret()).await;

    assert_lnurl_payment_arrives(&payer, &client).await
}

/// A receive the database failed to record is started again, and does not hold
/// up the payments behind it.
#[tokio::test(flavor = "multi_thread")]
async fn lnurl_receive_survives_a_failed_commit() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let payer = fed.new_client().await;

    payer
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let db = FaultyDatabase::default();
    let faults = db.faults();
    let client = fed.join_client_with_db(db.into(), root_secret()).await;

    faults.fail_next_operation_start();
    assert_lnurl_payment_arrives(&payer, &client).await?;
    assert!(faults.operation_start_failed(), "No commit failed");

    assert_lnurl_payment_arrives(&payer, &client).await
}

/// A wallet restored from its secret claims the invoices it created before,
/// whether they are paid before or after it is restored.
#[tokio::test(flavor = "multi_thread")]
async fn restored_client_claims_invoices_created_before() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let payer = fed.new_client().await;

    payer
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let lost = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret())
        .await;
    let paid_before = open_receive(&lost, 3600).await?.1;
    let paid_after = open_receive(&lost, 3600).await?.1;
    drop(lost);

    fund_incoming_contract(&payer, &paid_before).await?;

    let restored = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret())
        .await;
    let mut events = pin!(ln_event_stream(&restored));

    assert_claims_untracked(&restored, &paid_before).await?;

    fund_incoming_contract(&payer, &paid_after).await?;
    assert_claims_untracked(&restored, &paid_after).await?;

    // The restored wallet cannot know what the gateway charged
    for contract in [paid_before, paid_after] {
        assert_eq!(
            events.next().await,
            Some(LnEvent::Receive(ReceivePaymentEvent {
                operation_id: OperationId::from_encodable(&contract),
                amount: contract.commitment.amount,
                fee: Amount::ZERO,
                account: Account::Primary,
            }))
        );
    }

    Ok(())
}

/// The gateway fee of an lnurl receive is taken from the contract's expiration,
/// but only if it can be one: whoever funds the contract chooses it.
#[tokio::test(flavor = "multi_thread")]
async fn lnurl_receive_reports_only_plausible_gateway_fees() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let client = fed.new_client().await;
    let payer = fed.new_client().await;

    payer
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let request = published_lnurl_request(&client).await?;
    let mut events = pin!(ln_event_stream(&client));

    for (expiration, fee) in [
        (fee_encoded_expiration(2_500), msats(2_500)),
        (fee_encoded_expiration(100_000_000), Amount::ZERO),
        (in_one_hour(), Amount::ZERO),
    ] {
        let contract = incoming_contract_for(
            request.recipient_pk,
            request.aggregate_pk,
            sats(100),
            expiration,
        );
        fund_incoming_contract(&payer, &contract).await?;
        assert_claims_untracked(&client, &contract).await?;

        assert_eq!(
            events.next().await,
            Some(LnEvent::Receive(ReceivePaymentEvent {
                operation_id: OperationId::from_encodable(&contract),
                amount: sats(100) + fee,
                fee,
                account: Account::Primary,
            }))
        );
    }

    Ok(())
}

fn root_secret() -> RootSecret {
    RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(&[42; 64]))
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
