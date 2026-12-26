use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::ensure;
use assert_matches::assert_matches;
use async_stream::stream;
use fedimint_client::error::{OperationLookupError, TransactionSubmitError};
use fedimint_client::module::module::OutPointRange;
use fedimint_client::secret::{PlainRootSecretStrategy, RootSecretStrategy};
use fedimint_client::transaction::{
    ClientInput, ClientInputBundle, ClientOutput, ClientOutputBundle, ClientOutputSM,
    NeverClientStateMachine, TransactionBuilder,
};
use fedimint_client::{ClientHandleArc, ModuleRecoveryCompleted, RootSecret};
use fedimint_core::Amount;
use fedimint_core::base32::{self, FEDIMINT_PREFIX};
use fedimint_core::config::FederationId;
use fedimint_core::core::{Account, IntoDynInstance as _, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, DatabaseTransaction, IDatabaseTransactionOpsCore as _};
use fedimint_core::module::{AmountUnit, Amounts};
use fedimint_core::secp256k1::{Keypair, SECP256K1};
use fedimint_cursed_redb::MemAndRedb;
use fedimint_dummy_client::output_sm::{
    DummyOutputSMCommon, DummyOutputSMState, DummyOutputStateMachine,
};
use fedimint_dummy_client::{DummyClientInit, DummyClientModule, DummyStateMachine};
use fedimint_dummy_common::{DummyInput, DummyOutput};
use fedimint_dummy_server::DummyInit;
use fedimint_eventlog::{Event, EventLogEntry, EventLogId};
use fedimint_mintv2_client::{
    ECash, FinalReceiveOperationState, MintClientInit, MintClientModule, MintOperationMeta,
    ReceiveECashError, ReceivePaymentEvent, ReceivePaymentStatus, ReceivePaymentUpdateEvent,
    SendECashError, SendPaymentEvent, SpendableNote,
};
use fedimint_mintv2_common::{Denomination, KIND};
use fedimint_mintv2_server::MintInit;
use fedimint_rocksdb::RocksDb;
use fedimint_testing::federation::FederationTest;
use fedimint_testing::fixtures::Fixtures;
use futures::StreamExt;
use serde_json::Value;

mod receive_atomicity;

#[derive(Debug, PartialEq, Eq)]
enum MintEvent {
    Send(SendPaymentEvent),
    Receive(ReceivePaymentEvent),
    ReceiveUpdate(ReceivePaymentUpdateEvent),
}

fn mint_event_stream(client: &ClientHandleArc) -> impl futures::Stream<Item = MintEvent> {
    let client = client.clone();
    let mut log_rx = client.log_event_added_rx();
    let mut next_id = EventLogId::LOG_START;

    stream! {
        loop {
            let events = client.get_event_log(Some(next_id), 100).await;

            for entry in events {
                next_id = entry.id().saturating_add(1);

                if let Some(event) = try_parse_mint_event(entry.as_raw()) {
                    yield event;
                }
            }

            let _ = log_rx.changed().await;
        }
    }
}

fn try_parse_mint_event(entry: &EventLogEntry) -> Option<MintEvent> {
    if entry.module_kind() != Some(&KIND) {
        return None;
    }

    if entry.kind == SendPaymentEvent::KIND {
        return entry.to_event().map(MintEvent::Send);
    }

    if entry.kind == ReceivePaymentUpdateEvent::KIND {
        return entry.to_event().map(MintEvent::ReceiveUpdate);
    }

    if entry.kind == ReceivePaymentEvent::KIND {
        return entry.to_event().map(MintEvent::Receive);
    }

    None
}

const SEND_SK: [u8; 64] = [0x42; 64];
const RECEIVE_SK: [u8; 64] = [0x69; 64];

fn root_secret(bytes: &[u8; 64]) -> RootSecret {
    RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(bytes))
}

async fn issue_ecash(client: &ClientHandleArc, amount: Amount) -> anyhow::Result<()> {
    let dummy_module = client.get_first_module::<DummyClientModule>()?;
    let dummy_input = dummy_module.create_input(amount);
    let operation_id = OperationId::new_random();

    let outpoint_range = client
        .finalize_and_submit_transaction(
            operation_id,
            "Issue e-cash via dummy module",
            |_| (),
            TransactionBuilder::new(Account::Primary).with_inputs(dummy_input),
        )
        .await?;

    client
        .await_primary_bitcoin_module_outputs(operation_id, outpoint_range.into_iter().collect())
        .await?;

    Ok(())
}

fn fixtures() -> Fixtures {
    let fixtures = Fixtures::new_primary(MintClientInit, MintInit);

    fixtures.with_module(DummyClientInit, DummyInit)
}

#[tokio::test(flavor = "multi_thread")]
async fn send_and_receive() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    let client_send = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    let client_receive = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;

    issue_ecash(&client_send, Amount::from_sats(11_000)).await?;

    let mut send_events = pin!(mint_event_stream(&client_send));
    let mut receive_events = pin!(mint_event_stream(&client_receive));

    for i in 0..10 {
        tracing::info!("Sending ecash payment {i} of 10");

        // Exercise both with and without the optional invite code.
        let include_invite = i % 2 == 0;

        let (operation_id, ecash) = client_send
            .get_first_module::<MintClientModule>()?
            .send(
                Account::Primary,
                Amount::from_sats(1_000),
                Value::Null,
                include_invite,
            )
            .await?;

        let Some(MintEvent::Send(send)) = send_events.next().await else {
            panic!("Expected Send event");
        };
        assert_eq!(send.operation_id, operation_id);

        let ecash = base32::encode_prefixed(FEDIMINT_PREFIX, &ecash);

        let ecash: ECash = base32::decode_prefixed(FEDIMINT_PREFIX, &ecash).unwrap();

        // When requested, the sender embeds the federation invite code so a
        // recipient can join the issuing federation directly from the received
        // ecash. Otherwise no invite is present.
        assert_eq!(
            ecash
                .federation_invite()
                .map(|invite| invite.federation_id()),
            include_invite.then(|| client_send.federation_id()),
        );

        // The sender attaches the unit its mint is configured with; the test
        // federation's mint is denominated in Bitcoin.
        assert_eq!(ecash.unit(), AmountUnit::BITCOIN);

        let operation_id = client_receive
            .get_first_module::<MintClientModule>()?
            .receive(Account::Primary, ecash, Value::Null)
            .await?;

        let state = client_receive
            .get_first_module::<MintClientModule>()?
            .await_final_receive_operation_state(operation_id)
            .await?;

        assert_eq!(state, FinalReceiveOperationState::Success);

        let Some(MintEvent::Receive(receive)) = receive_events.next().await else {
            panic!("Expected Receive event");
        };
        assert_eq!(receive.operation_id, operation_id);

        let Some(MintEvent::ReceiveUpdate(update)) = receive_events.next().await else {
            panic!("Expected ReceiveUpdate event");
        };
        assert_eq!(update.operation_id, receive.operation_id);
        assert_eq!(update.status, ReceivePaymentStatus::Success);

        test_client_recovery(&fed, &client_send, root_secret(&SEND_SK)).await?;
        test_client_recovery(&fed, &client_receive, root_secret(&RECEIVE_SK)).await?;
    }

    ensure!(client_receive.get_balance_for_btc(Account::Primary).await? >= Amount::from_sats(9900));

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn awaiting_an_unknown_receive_operation_reports_not_found() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let operation_id = OperationId::new_random();

    assert_matches!(
        client
            .get_first_module::<MintClientModule>()?
            .await_final_receive_operation_state(operation_id)
            .await,
        Err(OperationLookupError::NotFound(_))
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_fee_quote_matches_actual_fee() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    let client_send = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;
    let client_receive = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;

    issue_ecash(&client_send, Amount::from_sats(11_000)).await?;

    // Receive several times so the receiver's note inventory — and therefore the
    // rebalance-driven fee — differs between iterations (first into an empty
    // wallet, then into a progressively more populated one).
    for i in 0..5 {
        let (_operation_id, ecash) = client_send
            .get_first_module::<MintClientModule>()?
            .send(
                Account::Primary,
                Amount::from_sats(1_000),
                Value::Null,
                false,
            )
            .await?;
        let ecash: ECash = base32::decode_prefixed(
            FEDIMINT_PREFIX,
            &base32::encode_prefixed(FEDIMINT_PREFIX, &ecash),
        )
        .unwrap();

        let mint = client_receive.get_first_module::<MintClientModule>()?;
        let ecash_value = ecash.amount();

        let quote = mint.receive_fee_quote(Account::Primary, &ecash).await?;
        let before = client_receive.get_balance_for_btc(Account::Primary).await?;

        let operation_id = mint.receive(Account::Primary, ecash, Value::Null).await?;
        let state = mint
            .await_final_receive_operation_state(operation_id)
            .await?;
        ensure!(state == FinalReceiveOperationState::Success);

        // The receive state machine reports `Success` once the tx is accepted,
        // but the reissued (change) notes are credited by the output state
        // machines. Wait for those before reading the settled balance.
        let MintOperationMeta::Receive {
            change_outpoint_range,
            ..
        } = client_receive
            .operation_log()
            .get_operation(operation_id)
            .await
            .expect("operation exists")
            .meta::<MintOperationMeta>()
        else {
            panic!("expected a receive operation");
        };
        client_receive
            .await_primary_bitcoin_module_outputs(
                operation_id,
                change_outpoint_range.into_iter().collect(),
            )
            .await?;

        let after = client_receive.get_balance_for_btc(Account::Primary).await?;
        let actual_fee = ecash_value - (after - before);

        ensure!(
            quote.total() == Amounts::new_bitcoin(actual_fee),
            "iteration {i}: quoted fee {quote:?} != actual fee {actual_fee:?}"
        );
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn send_fee_quote_matches_actual_fee() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    let client = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    issue_ecash(&client, Amount::from_sats(11_000)).await?;

    // Send several times so the wallet's note inventory — and therefore whether a
    // self-reissue (and its fee) is needed to reach the requested denomination —
    // differs between iterations.
    for i in 0..5 {
        let mint = client.get_first_module::<MintClientModule>()?;

        // Settle any pending change from the previous iteration so the quote and
        // the send observe the same inventory.
        client.wait_for_all_active_state_machines().await;

        let quote = mint
            .send_fee_quote(Account::Primary, Amount::from_sats(1_000))
            .await?;
        let before = client.get_balance_for_btc(Account::Primary).await?;

        let (_operation_id, ecash) = mint
            .send(
                Account::Primary,
                Amount::from_sats(1_000),
                Value::Null,
                false,
            )
            .await?;
        let sent_value = ecash.amount();

        // A send may trigger an internal reissue whose change notes are credited
        // by output state machines; wait for them before reading the balance.
        client.wait_for_all_active_state_machines().await;
        let after = client.get_balance_for_btc(Account::Primary).await?;

        // Value conservation: the wallet loses exactly the sent value plus the fee.
        let actual_fee = before - after - sent_value;

        ensure!(
            quote.total() == Amounts::new_bitcoin(actual_fee),
            "iteration {i}: quoted fee {quote:?} != actual fee {actual_fee:?}"
        );
    }

    Ok(())
}

/// Wait for and return the `amount` from the mintv2 module's
/// `ModuleRecoveryCompleted` event in `client`'s event log.
///
/// `ModuleRecoveryCompleted` is a core event (its module tag is unset), so
/// unlike `mint_event_stream` it's matched by event kind and by the mintv2
/// `kind` carried in the payload (recovery runs for the dummy module too).
///
/// Blocks until the event has been ordered into the log; it is emitted as
/// recovery finishes, so this returns shortly after `wait_for_all_recoveries`.
async fn mintv2_recovery_completed_amount(client: &ClientHandleArc) -> Option<Amount> {
    let mut log_rx = client.log_event_added_rx();
    let mut next_id = EventLogId::LOG_START;

    loop {
        for entry in client.get_event_log(Some(next_id), 100).await {
            next_id = entry.id().saturating_add(1);

            if entry.as_raw().kind != ModuleRecoveryCompleted::KIND {
                continue;
            }

            let event: ModuleRecoveryCompleted = entry
                .as_raw()
                .to_event()
                .expect("recovery-completed payload must decode");

            if event.kind.as_ref() == Some(&KIND) {
                return event.amount;
            }
        }

        log_rx
            .changed()
            .await
            .expect("event log notifier stays alive while the client is running");
    }
}

async fn test_client_recovery(
    fed: &FederationTest,
    client: &ClientHandleArc,
    root_secret: RootSecret,
) -> anyhow::Result<()> {
    // Wait for state machines to complete
    client.wait_for_all_active_state_machines().await;

    let expected_balance = client.get_balance_for_btc(Account::Primary).await?;

    assert_ne!(expected_balance, Amount::ZERO);

    let recovering_client = fed
        .recover_client_with_db(MemDatabase::new().into(), root_secret.clone())
        .await;

    // Neither module is held back by the recovery: the dummy module implements
    // none, and the mint fixed the extent of its own before it was initialized.
    // So both are usable while the recovery is still running, rather than only
    // once it has finished and the client has been reopened.
    ensure!(
        recovering_client.all_modules_usable(),
        "A module was held back by the recovery"
    );
    recovering_client.get_first_module::<DummyClientModule>()?;
    recovering_client.get_first_module::<MintClientModule>()?;

    recovering_client.wait_for_all_recoveries().await?;

    // The mintv2 module's recovery-completed event reports the total value of
    // the notes it reconstructed, which equals the pre-recovery balance.
    let event_amount = mintv2_recovery_completed_amount(&recovering_client).await;
    ensure!(
        event_amount == Some(expected_balance),
        "recovery-completed event amount mismatch: expected {expected_balance}, got {event_amount:?}"
    );

    // The recovered notes are signed and land in the very client that ran the
    // recovery, without it having to be reopened first.
    recovering_client.wait_for_all_active_state_machines().await;

    let recovered_balance = recovering_client
        .get_balance_for_btc(Account::Primary)
        .await?;

    ensure!(
        recovered_balance == expected_balance,
        "Recovery balance mismatch: expected {expected_balance}, got {recovered_balance}"
    );

    // Reopening must neither restart the recovery nor duplicate what it
    // recovered.
    let reopened_client = fed
        .open_client_with_db(recovering_client.db().clone(), root_secret)
        .await;

    reopened_client.wait_for_all_active_state_machines().await;

    let reopened_balance = reopened_client
        .get_balance_for_btc(Account::Primary)
        .await?;

    ensure!(
        reopened_balance == expected_balance,
        "Balance changed on reopen: expected {expected_balance}, got {reopened_balance}"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn double_spend_is_rejected() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    let (client_send, client_receive) = fed.two_clients().await;

    issue_ecash(&client_send, Amount::from_sats(10_000)).await?;

    let mut send_events = pin!(mint_event_stream(&client_send));
    let mut receive_events = pin!(mint_event_stream(&client_receive));

    let (send_operation_id, ecash) = client_send
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_sats(1_000),
            Value::Null,
            false,
        )
        .await?;

    let Some(MintEvent::Send(send)) = send_events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, send_operation_id);

    let operation_id = client_send
        .get_first_module::<MintClientModule>()?
        .receive(Account::Primary, ecash.clone(), Value::Null)
        .await?;

    let state = client_send
        .get_first_module::<MintClientModule>()?
        .await_final_receive_operation_state(operation_id)
        .await?;

    assert_eq!(state, FinalReceiveOperationState::Success);

    let Some(MintEvent::Receive(receive)) = send_events.next().await else {
        panic!("Expected Receive event");
    };
    assert_eq!(receive.operation_id, operation_id);

    let Some(MintEvent::ReceiveUpdate(update)) = send_events.next().await else {
        panic!("Expected ReceiveUpdate event");
    };
    assert_eq!(update.operation_id, receive.operation_id);
    assert_eq!(update.status, ReceivePaymentStatus::Success);

    let operation_id = client_receive
        .get_first_module::<MintClientModule>()?
        .receive(Account::Primary, ecash, Value::Null)
        .await?;

    let state = client_receive
        .get_first_module::<MintClientModule>()?
        .await_final_receive_operation_state(operation_id)
        .await?;

    assert_eq!(state, FinalReceiveOperationState::Rejected);

    let Some(MintEvent::Receive(receive)) = receive_events.next().await else {
        panic!("Expected Receive event");
    };
    assert_eq!(receive.operation_id, operation_id);

    let Some(MintEvent::ReceiveUpdate(update)) = receive_events.next().await else {
        panic!("Expected ReceiveUpdate event");
    };
    assert_eq!(update.operation_id, receive.operation_id);
    assert_eq!(update.status, ReceivePaymentStatus::Rejected);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_rejects_invalid_signatures_before_starting_an_operation() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    let client = fed.new_client().await;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    let mut events = pin!(mint_event_stream(&client));

    let (operation_id, ecash) = client
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_sats(1_000),
            Value::Null,
            false,
        )
        .await?;

    let Some(MintEvent::Send(send)) = events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, operation_id);

    let notes = ecash.notes();
    assert!(notes.len() > 1, "exercise mixed valid and invalid notes");
    let mut all_invalid = notes.clone();
    for note in &mut all_invalid {
        note.signature = tbs::Signature(bls12_381::G1Affine::generator());
    }
    let mut invalid_batches = vec![all_invalid];
    // Check every position so a valid first note cannot hide an invalid later one.
    for index in 0..notes.len() {
        let mut mixed = notes.clone();
        mixed[index].signature = tbs::Signature(bls12_381::G1Affine::generator());
        invalid_batches.push(mixed);
    }
    // Even a real signature is invalid if it authenticates a different nonce.
    let mut wrong_nonce = notes.clone();
    wrong_nonce[0].keypair = Keypair::from_seckey_slice(SECP256K1, &[1u8; 32])?;
    invalid_batches.push(wrong_nonce);

    let balance_before = client.get_balance_for_btc(Account::Primary).await?;
    for invalid_notes in invalid_batches {
        let invalid_ecash = ECash::new(ecash.mint().unwrap(), invalid_notes);
        let operation_id = OperationId::from_encodable(&invalid_ecash);
        assert_matches!(
            client
                .get_first_module::<MintClientModule>()?
                .receive(Account::Primary, invalid_ecash, Value::Null)
                .await,
            Err(ReceiveECashError::InvalidSignature)
        );
        assert!(
            client
                .operation_log()
                .get_operation(operation_id)
                .await
                .is_none()
        );
        assert_eq!(
            client.get_balance_for_btc(Account::Primary).await?,
            balance_before
        );
    }

    let valid_ecash = ECash::new(ecash.mint().unwrap(), ecash.notes());

    let operation_id = client
        .get_first_module::<MintClientModule>()?
        .receive(Account::Primary, valid_ecash, Value::Null)
        .await?;

    let state = client
        .get_first_module::<MintClientModule>()?
        .await_final_receive_operation_state(operation_id)
        .await?;

    assert_eq!(state, FinalReceiveOperationState::Success);

    // Invalid batches emitted no receive events; the next event is for valid ecash.
    let Some(MintEvent::Receive(receive)) = events.next().await else {
        panic!("Expected Receive event");
    };
    assert_eq!(receive.operation_id, operation_id);

    let Some(MintEvent::ReceiveUpdate(update)) = events.next().await else {
        panic!("Expected ReceiveUpdate event");
    };
    assert_eq!(update.operation_id, receive.operation_id);
    assert_eq!(update.status, ReceivePaymentStatus::Success);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_rejects_ecash_from_another_federation() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    let (_operation_id, ecash) = client
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_sats(1_000),
            Value::Null,
            false,
        )
        .await?;

    // Re-wrap the same notes under a federation id that is not ours. `receive`
    // checks the mint id before submitting anything to consensus.
    let foreign_ecash = ECash::new(FederationId::dummy(), ecash.notes());

    assert_matches!(
        client
            .get_first_module::<MintClientModule>()?
            .receive(Account::Primary, foreign_ecash, Value::Null)
            .await,
        Err(ReceiveECashError::WrongFederation)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receiving_the_same_ecash_twice_is_rejected() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    let (_operation_id, ecash) = client
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_sats(1_000),
            Value::Null,
            false,
        )
        .await?;

    let operation_id = client
        .get_first_module::<MintClientModule>()?
        .receive(Account::Primary, ecash.clone(), Value::Null)
        .await?;

    assert_eq!(
        client
            .get_first_module::<MintClientModule>()?
            .await_final_receive_operation_state(operation_id)
            .await?,
        FinalReceiveOperationState::Success,
    );

    // The operation id is derived from the ecash itself, so a second receive of
    // the identical notes finds the existing operation and refuses rather than
    // submitting a duplicate transaction.
    assert_matches!(
        client
            .get_first_module::<MintClientModule>()?
            .receive(Account::Primary, ecash, Value::Null)
            .await,
        Err(ReceiveECashError::AlreadyReceived)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_rejects_notes_below_the_base_fee() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    // `Denomination(0)` is one msat, far below the hundred-msat base fee, so
    // reissuing it could never pay for itself. The signature is never checked
    // because the denomination guard runs first.
    let dust_note = SpendableNote {
        denomination: Denomination(0),
        keypair: Keypair::from_seckey_slice(SECP256K1, &[1u8; 32])?,
        signature: tbs::Signature(bls12_381::G1Affine::generator()),
    };

    let dust_ecash = ECash::new(client.federation_id(), vec![dust_note]);

    assert_matches!(
        client
            .get_first_module::<MintClientModule>()?
            .receive(Account::Primary, dust_ecash, Value::Null)
            .await,
        Err(ReceiveECashError::UneconomicalDenomination)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_rejects_notes_of_unissued_denominations() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    // The federation issues denominations 0 through 41. 42 is the first it
    // does not issue, and 64 is the first whose amount overflows a u64.
    for denomination in [Denomination(42), Denomination(64), Denomination(u8::MAX)] {
        let note = SpendableNote {
            denomination,
            keypair: Keypair::from_seckey_slice(SECP256K1, &[1u8; 32])?,
            signature: tbs::Signature(bls12_381::G1Affine::generator()),
        };

        let ecash = ECash::new(client.federation_id(), vec![note]);

        assert_matches!(
            client
                .get_first_module::<MintClientModule>()?
                .receive(Account::Primary, ecash, Value::Null)
                .await,
            Err(ReceiveECashError::InvalidDenomination)
        );
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn send_without_funds_reports_insufficient_balance() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    // Deliberately no `issue_ecash` call: the wallet is empty.
    let client = fed.new_client().await;

    assert_matches!(
        client
            .get_first_module::<MintClientModule>()?
            .send(
                Account::Primary,
                Amount::from_sats(1_000),
                Value::Null,
                false
            )
            .await
            .map(|(_operation_id, ecash)| ecash.amount()),
        Err(SendECashError::InsufficientBalance)
    );

    Ok(())
}

/// Fills the wallet with surplus notes, for tests that need them.
async fn issue_surplus_notes(client: &ClientHandleArc, n: usize) -> anyhow::Result<()> {
    let dummy_module = client.get_first_module::<DummyClientModule>()?;
    let mut operations = Vec::new();
    let mut dbtx = client.db().begin_transaction().await;

    for _ in 0..n {
        let operation_id = OperationId::new_random();
        let outpoint_range = client
            .finalize_and_submit_transaction_dbtx(
                &mut dbtx.to_ref_nc(),
                operation_id,
                "Issue e-cash via dummy module",
                |_| (),
                TransactionBuilder::new(Account::Primary)
                    .with_inputs(dummy_module.create_input(Amount::from_sats(3_000))),
            )
            .await?;
        operations.push((operation_id, outpoint_range));
    }

    dbtx.commit_tx().await;

    for (operation_id, outpoint_range) in operations {
        client
            .await_primary_bitcoin_module_outputs(
                operation_id,
                outpoint_range.into_iter().collect(),
            )
            .await?;
    }

    Ok(())
}

async fn note_count(client: &ClientHandleArc) -> anyhow::Result<u64> {
    Ok(client
        .get_first_module::<MintClientModule>()?
        .get_count_by_denomination(Account::Primary)
        .await
        .into_values()
        .sum())
}

/// Every transaction consolidates some of the surplus notes.
#[tokio::test(flavor = "multi_thread")]
async fn surplus_notes_are_consolidated_over_several_transactions() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    issue_surplus_notes(&client, 12).await?;
    let mut notes = note_count(&client).await?;

    for _ in 0..3 {
        let balance = client.get_balance_for_btc(Account::Primary).await?;
        issue_ecash(&client, Amount::from_sats(7_000)).await?;

        assert!(
            client.get_balance_for_btc(Account::Primary).await?
                > balance + Amount::from_sats(6_900)
        );
        let notes_after = note_count(&client).await?;
        assert!(notes_after < notes, "{notes_after} >= {notes}");
        notes = notes_after;
    }

    Ok(())
}

async fn all_entries(dbtx: &mut DatabaseTransaction<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    dbtx.raw_find_by_prefix(&[])
        .await
        .expect("Reading works")
        .collect()
        .await
}

/// A transaction that fails leaves the database transaction it was built in as
/// it was, whatever it failed at and also if the caller goes on and commits.
async fn failed_transaction_leaves_the_database_unchanged(db: Database) -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let root_secret =
        RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(&[0x42; 64]));
    let client = fed.join_client_with_db(db, root_secret).await;
    issue_surplus_notes(&client, 7).await?;

    failed_transactions_change_nothing(&client).await?;

    // The notes can be spent.
    client
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_sats(5_000),
            Value::Null,
            false,
        )
        .await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_transaction_leaves_the_memory_database_unchanged() -> anyhow::Result<()> {
    failed_transaction_leaves_the_database_unchanged(MemDatabase::new().into()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_transaction_leaves_rocksdb_unchanged() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = RocksDb::build(dir.path().join("db")).open().await?;

    failed_transaction_leaves_the_database_unchanged(Database::new(db, Default::default())).await
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_transaction_leaves_redb_unchanged() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = MemAndRedb::new(dir.path().join("db")).await?;

    failed_transaction_leaves_the_database_unchanged(Database::new(db, Default::default())).await
}

async fn failed_transactions_change_nothing(client: &ClientHandleArc) -> anyhow::Result<()> {
    let dummy = client.get_first_module::<DummyClientModule>()?;
    let other_unit = AmountUnit::new_custom(1);
    let output = |amount: Amount, unit: AmountUnit| {
        ClientOutputBundle::<_, NeverClientStateMachine>::new_no_sm(vec![ClientOutput {
            output: DummyOutput { amount, unit },
            amounts: Amounts::new_custom(unit, amount),
        }])
        .into_dyn(dummy.id)
    };
    let from_wallet = output(Amount::from_sats(500), AmountUnit::BITCOIN);
    let expect_failure = async |builder, is_expected: fn(&TransactionSubmitError) -> bool| {
        let balance = client.get_balance_for_btc(Account::Primary).await?;
        let paying_operation = OperationId::new_random();
        let failing_operation = OperationId::new_random();
        let mut dbtx = client.db().begin_transaction().await;

        // An earlier transaction in the same database transaction stays.
        client
            .finalize_and_submit_transaction_dbtx(
                &mut dbtx.to_ref_nc(),
                paying_operation,
                "Paying the dummy module",
                |_| (),
                TransactionBuilder::new(Account::Primary).with_outputs(from_wallet.clone()),
            )
            .await?;

        let before = all_entries(&mut dbtx.to_ref_nc()).await;
        let error = client
            .finalize_and_submit_transaction_dbtx(
                &mut dbtx.to_ref_nc(),
                failing_operation,
                "Failing",
                |_| (),
                builder,
            )
            .await
            .expect_err("The transaction fails");
        ensure!(is_expected(&error), "Unexpected error: {error:?}");
        ensure!(all_entries(&mut dbtx.to_ref_nc()).await == before);

        dbtx.commit_tx().await;
        client.await_no_active_states(paying_operation).await;
        ensure!(!client.has_active_states(failing_operation).await);
        ensure!(!client.operation_exists(failing_operation).await);
        let spent = balance - client.get_balance_for_btc(Account::Primary).await?;
        ensure!(
            (Amount::from_sats(500)..Amount::from_sats(520)).contains(&spent),
            "Spent {spent}"
        );
        anyhow::Ok(())
    };

    // The wallet holds too little.
    expect_failure(
        TransactionBuilder::new(Account::Primary)
            .with_outputs(output(Amount::from_sats(1_000_000), AmountUnit::BITCOIN)),
        TransactionSubmitError::is_insufficient_funds,
    )
    .await?;

    // The notes are taken, then another unit has no funds.
    expect_failure(
        TransactionBuilder::new(Account::Primary)
            .with_outputs(from_wallet.clone())
            .with_outputs(output(Amount::from_sats(1), other_unit)),
        TransactionSubmitError::is_insufficient_funds,
    )
    .await?;

    // The notes are taken, then another module fails.
    let keypair = Keypair::from_seckey_slice(SECP256K1, &[1u8; 32])?;
    let other_input =
        ClientInputBundle::<_, NeverClientStateMachine>::new_no_sm(vec![ClientInput {
            input: DummyInput {
                amount: Amount::from_sats(1),
                unit: other_unit,
                pub_key: keypair.public_key(),
            },
            amounts: Amounts::new_custom(other_unit, Amount::from_sats(1)),
            keys: vec![keypair],
        }])
        .into_dyn(dummy.id);
    dummy.fail_next_receives(1);
    expect_failure(
        TransactionBuilder::new(Account::Primary)
            .with_outputs(from_wallet.clone())
            .with_inputs(other_input),
        |error| matches!(error, TransactionSubmitError::PrimaryModule(_)),
    )
    .await?;
    assert_eq!(dummy.failures_left(), 0);

    // The transaction is balanced, but too large.
    let mut too_large = TransactionBuilder::new(Account::Primary);
    for _ in 0..1_000 {
        too_large = too_large.with_inputs(dummy.create_input(Amount::from_sats(1)));
    }
    expect_failure(too_large, |error| {
        matches!(error, TransactionSubmitError::TransactionTooLarge { .. })
    })
    .await?;

    // Some of its state machines are written, then one is refused, because it
    // starts in a final state.
    let amount = Amount::from_sats(500);
    let final_state_machine = ClientOutputBundle::new(
        vec![ClientOutput {
            output: DummyOutput {
                amount,
                unit: AmountUnit::BITCOIN,
            },
            amounts: Amounts::new_bitcoin(amount),
        }],
        vec![ClientOutputSM {
            state_machines: Arc::new(move |range: OutPointRange| {
                vec![DummyStateMachine::Output(DummyOutputStateMachine {
                    common: DummyOutputSMCommon {
                        operation_id: OperationId([1; 32]),
                        out_point: range.into_iter().next().expect("One output"),
                        amount,
                        unit: AmountUnit::BITCOIN,
                    },
                    state: DummyOutputSMState::Rejected,
                })]
            }),
        }],
    )
    .into_dyn(dummy.id);
    expect_failure(
        TransactionBuilder::new(Account::Primary).with_outputs(final_state_machine),
        |error| matches!(error, TransactionSubmitError::StateMachines(_)),
    )
    .await?;

    Ok(())
}

mod db;

/// Receives `ecash` into `account` and waits until the reissued notes have
/// been credited, so the balance read afterwards is the settled one.
async fn receive_settled(
    client: &ClientHandleArc,
    account: Account,
    ecash: ECash,
) -> anyhow::Result<OperationId> {
    let mint = client.get_first_module::<MintClientModule>()?;

    let operation_id = mint.receive(account, ecash, Value::Null).await?;

    let state = mint
        .await_final_receive_operation_state(operation_id)
        .await?;

    ensure!(state == FinalReceiveOperationState::Success);

    let MintOperationMeta::Receive {
        change_outpoint_range,
        ..
    } = client
        .operation_log()
        .get_operation(operation_id)
        .await
        .expect("operation exists")
        .meta::<MintOperationMeta>()
    else {
        panic!("expected a receive operation");
    };

    client
        .await_primary_bitcoin_module_outputs(
            operation_id,
            change_outpoint_range.into_iter().collect(),
        )
        .await?;

    Ok(operation_id)
}

#[tokio::test(flavor = "multi_thread")]
/// Every account is a balance of its own. Funding one leaves the others and
/// their balance streams untouched, `send_max` empties exactly the one it is
/// given, and a recovery puts each account's notes back where they were.
async fn accounts_hold_separate_balances() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;

    let client = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;
    let mint = client.get_first_module::<MintClientModule>()?;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    let mut events = pin!(mint_event_stream(&client));

    // Funds cross accounts the same way they cross wallets: a send out of one
    // account and a receive into the other.
    let (send_operation_id, ecash) = mint
        .send(
            Account::Primary,
            Amount::from_sats(3_000),
            Value::Null,
            false,
        )
        .await?;

    let Some(MintEvent::Send(send)) = events.next().await else {
        panic!("Expected Send event");
    };
    assert_eq!(send.operation_id, send_operation_id);
    assert_eq!(send.account, Account::Primary);

    let primary_before = client.get_balance_for_btc(Account::Primary).await?;

    let mut primary_balances = client
        .subscribe_balance_changes(AmountUnit::BITCOIN, Account::Primary)
        .await;
    let mut secondary_balances = client
        .subscribe_balance_changes(AmountUnit::BITCOIN, Account::Secondary)
        .await;

    assert_eq!(primary_balances.next().await, Some(primary_before));
    assert_eq!(secondary_balances.next().await, Some(Amount::ZERO));

    let fee = mint
        .receive_fee_quote(Account::Secondary, &ecash)
        .await?
        .total()
        .get_bitcoin();
    let expected_secondary = ecash.amount() - fee;

    let receive_operation_id = receive_settled(&client, Account::Secondary, ecash).await?;

    let Some(MintEvent::Receive(receive)) = events.next().await else {
        panic!("Expected Receive event");
    };
    assert_eq!(receive.operation_id, receive_operation_id);
    assert_eq!(receive.account, Account::Secondary);

    // The notes landed in secondary and nowhere else.
    assert_eq!(
        client.get_balance_for_btc(Account::Secondary).await?,
        expected_secondary
    );
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        primary_before
    );
    for account in Account::ALL.into_iter().skip(2) {
        assert_eq!(client.get_balance_for_btc(account).await?, Amount::ZERO);
    }

    // Secondary's stream reports the credit, while primary's stays quiet: a
    // subscription is per account, not per wallet.
    fedimint_core::runtime::timeout(Duration::from_secs(30), async {
        while secondary_balances
            .next()
            .await
            .expect("Balance stream never ends")
            < expected_secondary
        {}
    })
    .await?;

    assert!(
        fedimint_core::runtime::timeout(Duration::from_secs(2), primary_balances.next())
            .await
            .is_err(),
        "primary's balance stream must not report a change to secondary"
    );

    // `send_max` hands out everything the account holds, and only that.
    let (_, ecash) = mint
        .send_max(Account::Secondary, Value::Null, false)
        .await
        .expect("secondary holds funds");

    assert_eq!(ecash.amount(), expected_secondary);
    assert_eq!(
        client.get_balance_for_btc(Account::Secondary).await?,
        Amount::ZERO
    );
    assert!(
        mint.send_max(Account::Secondary, Value::Null, false)
            .await
            .is_none(),
        "an emptied account has nothing left to send"
    );

    let fee = mint
        .receive_fee_quote(Account::Primary, &ecash)
        .await?
        .total()
        .get_bitcoin();

    receive_settled(&client, Account::Primary, ecash).await?;

    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        primary_before + expected_secondary - fee
    );

    // Fund secondary again, and the last account for the first time, so the
    // recovery has three accounts to tell apart, one of them at the far end
    // of the derivation.
    for (account, amount) in [
        (Account::Secondary, Amount::from_sats(2_000)),
        (Account::Quinary, Amount::from_sats(1_000)),
    ] {
        let (_, ecash) = mint
            .send(Account::Primary, amount, Value::Null, false)
            .await?;

        receive_settled(&client, account, ecash).await?;
    }

    client.wait_for_all_active_state_machines().await;

    let mut balances = BTreeMap::new();

    for account in Account::ALL {
        balances.insert(account, client.get_balance_for_btc(account).await?);
    }

    for account in [Account::Primary, Account::Secondary, Account::Quinary] {
        assert_ne!(balances[&account], Amount::ZERO);
    }
    for account in [Account::Tertiary, Account::Quaternary] {
        assert_eq!(balances[&account], Amount::ZERO);
    }

    // One seed restores every account; the notes come back in the account
    // they were in, not pooled into primary.
    let recovering_client = fed
        .recover_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    recovering_client.wait_for_all_recoveries().await?;

    assert_eq!(
        mintv2_recovery_completed_amount(&recovering_client).await,
        Some(balances.values().copied().sum())
    );

    recovering_client.wait_for_all_active_state_machines().await;

    for account in Account::ALL {
        assert_eq!(
            recovering_client.get_balance_for_btc(account).await?,
            balances[&account],
            "{account} was not restored to its balance"
        );
    }

    // Reopening must neither restart the recovery nor credit any account
    // twice.
    let reopened_client = fed
        .open_client_with_db(recovering_client.db().clone(), root_secret(&SEND_SK))
        .await;

    reopened_client.wait_for_all_active_state_machines().await;

    for account in Account::ALL {
        assert_eq!(
            reopened_client.get_balance_for_btc(account).await?,
            balances[&account],
            "{account} changed on reopen"
        );
    }

    Ok(())
}
