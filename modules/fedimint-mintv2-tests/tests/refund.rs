use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use fedimint_client::module::module::ClientModule as _;
use fedimint_client::secret::{PlainRootSecretStrategy, RootSecretStrategy};
use fedimint_client::transaction::{TransactionBuilder, TxSubmissionStates, TxSubmissionStatesSM};
use fedimint_client::{ClientHandleArc, RootSecret};
use fedimint_core::Amount;
use fedimint_core::base32::{self, FEDIMINT_PREFIX};
use fedimint_core::core::{Account, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_dummy_client::{DummyClientInit, DummyClientModule};
use fedimint_dummy_server::DummyInit;
use fedimint_mintv2_client::{
    ECash, FinalReceiveOperationState, MintClientInit, MintClientModule, ReceiveECashError,
    RecoveredAmount,
};
use fedimint_mintv2_server::MintInit;
use fedimint_testing::fixtures::Fixtures;

async fn settle(client: &ClientHandleArc, operation_id: OperationId) {
    tokio::time::timeout(
        Duration::from_secs(60),
        client.await_no_active_states(operation_id),
    )
    .await
    .expect("Refund recovery must settle without an unbounded retry loop");
}

fn recovered_amount(state: FinalReceiveOperationState) -> RecoveredAmount {
    match state {
        FinalReceiveOperationState::Rejected {
            recovered: Some(recovered),
        } => recovered,
        state => panic!("The receive must report what it recovered: {state:?}"),
    }
}

async fn transaction_count(client: &ClientHandleArc, operation_id: OperationId) -> usize {
    let (active, inactive) = client.executor().get_operation_states(operation_id).await;
    assert!(active.is_empty());
    inactive
        .into_iter()
        .filter_map(|(state, _)| {
            let state = state.as_any().downcast_ref::<TxSubmissionStatesSM>()?;
            match &state.state {
                TxSubmissionStates::Accepted(txid) | TxSubmissionStates::Rejected(txid, _) => {
                    Some(*txid)
                }
                _ => None,
            }
        })
        .collect::<HashSet<_>>()
        .len()
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_spent_and_live_notes_recover_without_unbounded_refunds() -> anyhow::Result<()> {
    refund_recovery(Account::Primary, false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_note_recovery_stays_in_the_funded_secondary_account() -> anyhow::Result<()> {
    refund_recovery(Account::Secondary, true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_does_not_consume_notes_that_cannot_refund_individually() -> anyhow::Result<()> {
    let fixtures =
        Fixtures::new_primary(MintClientInit, MintInit).with_module(DummyClientInit, DummyInit);
    let fed = fixtures.new_fed_degraded().await;
    let sender = fed.new_client().await;
    let spender = fed.new_client().await;
    let receiver = fed.new_client().await;
    let account = Account::Primary;

    fund(&sender, account).await?;
    let sender_mint = sender.get_first_module::<MintClientModule>()?;
    let mut notes = Vec::new();
    for _ in 0..3 {
        let (_, ecash) = sender_mint
            .send(
                account,
                Amount::from_msats(512),
                serde_json::Value::Null,
                false,
            )
            .await?;
        let issued = ecash.notes();
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0].amount(), Amount::from_msats(512));
        notes.extend(issued);
    }

    // Spend one small note first. Fund this wallet so it can issue change
    // even though the note alone is too small to pay for a fresh note.
    fund(&spender, account).await?;
    let spender_mint = spender.get_first_module::<MintClientModule>()?;
    let spend = spender_mint
        .receive(
            account,
            ECash::new(sender.federation_id(), vec![notes[0].clone()]),
            serde_json::Value::Null,
        )
        .await?;
    assert_eq!(
        spender_mint
            .await_final_receive_operation_state(spend)
            .await?,
        FinalReceiveOperationState::Success
    );
    settle(&spender, spend).await;

    let receiver_mint = receiver.get_first_module::<MintClientModule>()?;
    let mixed = receiver_mint
        .receive(
            account,
            ECash::new(sender.federation_id(), notes.clone()),
            serde_json::Value::Null,
        )
        .await?;
    assert_eq!(
        receiver_mint
            .await_final_receive_operation_state(mixed)
            .await?,
        FinalReceiveOperationState::Rejected {
            recovered: Some(RecoveredAmount::ZERO)
        }
    );
    settle(&receiver, mixed).await;
    assert_eq!(receiver.get_balance_for_btc(account).await?, Amount::ZERO);

    // The pair of live notes can still be spent together to issue real change.
    let live = receiver_mint
        .receive(
            account,
            ECash::new(sender.federation_id(), notes[1..].to_vec()),
            serde_json::Value::Null,
        )
        .await?;
    assert_eq!(
        receiver_mint
            .await_final_receive_operation_state(live)
            .await?,
        FinalReceiveOperationState::Success
    );
    settle(&receiver, live).await;
    assert_eq!(
        receiver.get_balance_for_btc(account).await?,
        Amount::from_msats(512)
    );
    // Only the original receive and the aggregate refund are submitted.
    assert_eq!(transaction_count(&receiver, mixed).await, 2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn recovered_amount_is_known_after_a_restart() -> anyhow::Result<()> {
    let fixtures =
        Fixtures::new_primary(MintClientInit, MintInit).with_module(DummyClientInit, DummyInit);
    let fed = fixtures.new_fed_degraded().await;
    let sender = fed.new_client().await;
    let spender = fed.new_client().await;
    let secret =
        || RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(&[0x42; 64]));
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), secret())
        .await;

    fund(&sender, Account::Primary).await?;
    let (_, ecash) = sender
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_msats((1 << 18) + (1 << 17)),
            serde_json::Value::Null,
            false,
        )
        .await?;
    let notes = ecash.notes();
    let live_amount = notes
        .iter()
        .skip(1)
        .map(|note| note.amount())
        .sum::<Amount>();
    let spend = spender
        .get_first_module::<MintClientModule>()?
        .receive(
            Account::Primary,
            ECash::new(sender.federation_id(), vec![notes[0].clone()]),
            serde_json::Value::Null,
        )
        .await?;
    settle(&spender, spend).await;

    let receive = receiver
        .get_first_module::<MintClientModule>()?
        .receive(Account::Primary, ecash, serde_json::Value::Null)
        .await?;

    // Stop the client while the notes are being refunded
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let (active, _) = receiver.executor().get_operation_states(receive).await;
            if active
                .iter()
                .any(|(state, _)| format!("{state:?}").contains("Recovering("))
            {
                break;
            }
            fedimint_core::runtime::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("The receive must wait for its recovery");
    let db = receiver.db().clone();
    Arc::into_inner(receiver)
        .expect("There is no other reference to the client")
        .shutdown()
        .await;

    let receiver = fed.open_client_with_db(db, secret()).await;
    let amount = recovered_amount(
        receiver
            .get_first_module::<MintClientModule>()?
            .await_final_receive_operation_state(receive)
            .await?,
    );
    assert_eq!(amount.face_value, live_amount);
    // The result is final, so the notes are in the wallet by now.
    assert_eq!(
        amount.net_amount,
        Some(receiver.get_balance_for_btc(Account::Primary).await?)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receiver_learns_that_the_sender_took_the_live_notes_back_first() -> anyhow::Result<()> {
    let fixtures =
        Fixtures::new_primary(MintClientInit, MintInit).with_module(DummyClientInit, DummyInit);
    let fed = fixtures.new_fed_degraded().await;
    let sender = fed.new_client().await;
    let spender = fed.new_client().await;
    let receiver = fed.new_client().await;

    fund(&sender, Account::Primary).await?;
    let sender_mint = sender.get_first_module::<MintClientModule>()?;
    let (_, ecash) = sender_mint
        .send(
            Account::Primary,
            Amount::from_msats((1 << 18) + (1 << 17)),
            serde_json::Value::Null,
            false,
        )
        .await?;
    let notes = ecash.notes();
    let live_amount = notes
        .iter()
        .skip(1)
        .map(|note| note.amount())
        .sum::<Amount>();
    let spend = spender
        .get_first_module::<MintClientModule>()?
        .receive(
            Account::Primary,
            ECash::new(sender.federation_id(), vec![notes[0].clone()]),
            serde_json::Value::Null,
        )
        .await?;
    settle(&spender, spend).await;

    let cancel = sender_mint
        .receive(Account::Primary, ecash.clone(), serde_json::Value::Null)
        .await?;
    let amount = recovered_amount(
        sender_mint
            .await_final_receive_operation_state(cancel)
            .await?,
    );
    assert_eq!(amount.face_value, live_amount);
    settle(&sender, cancel).await;

    // The command line reports a known zero, and does not start over
    let receiver_mint = receiver.get_first_module::<MintClientModule>()?;
    let args = [
        "receive".into(),
        base32::encode_prefixed(FEDIMINT_PREFIX, &ecash).into(),
    ];
    assert_eq!(
        receiver_mint.handle_cli_command(&args).await?,
        serde_json::json!({"Rejected": {"recovered": {"face_value": 0, "net_amount": 0}}})
    );
    receiver.wait_for_all_active_state_machines().await;
    assert_eq!(
        receiver.get_balance_for_btc(Account::Primary).await?,
        Amount::ZERO
    );
    assert!(matches!(
        receiver_mint
            .receive(Account::Primary, ecash, serde_json::Value::Null)
            .await,
        Err(ReceiveECashError::AlreadyReceived)
    ));
    Ok(())
}

async fn fund(client: &ClientHandleArc, account: Account) -> anyhow::Result<()> {
    let funding = OperationId::new_random();
    let dummy = client.get_first_module::<DummyClientModule>()?;
    let range = client
        .finalize_and_submit_transaction(
            funding,
            "fund mintv2 refund regression",
            |_| (),
            TransactionBuilder::new(account)
                .with_inputs(dummy.create_input(Amount::from_msats(1_000_000))),
        )
        .await?;
    client
        .await_primary_bitcoin_module_outputs(funding, range.into_iter().collect())
        .await?;
    settle(client, funding).await;
    Ok(())
}

async fn refund_recovery(account: Account, existing_inventory: bool) -> anyhow::Result<()> {
    let fixtures =
        Fixtures::new_primary(MintClientInit, MintInit).with_module(DummyClientInit, DummyInit);
    let fed = fixtures.new_fed_degraded().await;
    let sender = fed.new_client().await;
    let spender = fed.new_client().await;
    let receiver = fed.new_client().await;
    let invalid_receiver = fed.new_client().await;

    fund(&sender, Account::Primary).await?;
    if existing_inventory {
        fund(&receiver, account).await?;
    }
    let initial_balance = receiver.get_balance_for_btc(account).await?;
    assert_eq!(initial_balance > Amount::ZERO, existing_inventory);

    let (_, ecash) = sender
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_msats((1 << 18) + (1 << 17)),
            serde_json::Value::Null,
            false,
        )
        .await?;
    let notes = ecash.notes();
    assert!(notes.len() > 1);
    let spent = ECash::new(ecash.mint().unwrap(), vec![notes[0].clone()]);
    let live_amount = notes
        .iter()
        .skip(1)
        .map(|note| note.amount())
        .sum::<Amount>();
    let spender_mint = spender.get_first_module::<MintClientModule>()?;
    let spend = spender_mint
        .receive(Account::Primary, spent.clone(), serde_json::Value::Null)
        .await?;
    assert_eq!(
        spender_mint
            .await_final_receive_operation_state(spend)
            .await?,
        FinalReceiveOperationState::Success
    );
    settle(&spender, spend).await;

    // The original receive and aggregate refund both contain a spent nonce.
    // Recovery must split the failed bundle and settle the remaining live notes.
    let receiver_mint = receiver.get_first_module::<MintClientModule>()?;
    let receive = receiver_mint
        .receive(account, ecash.clone(), serde_json::Value::Null)
        .await?;
    let amount = recovered_amount(
        receiver_mint
            .await_final_receive_operation_state(receive)
            .await?,
    );
    assert_eq!(amount.face_value, live_amount);
    settle(&receiver, receive).await;
    let recovered = receiver.get_balance_for_btc(account).await?;
    assert!(recovered > initial_balance);
    assert!(recovered <= initial_balance + live_amount);
    for other in Account::ALL.into_iter().filter(|other| *other != account) {
        assert_eq!(receiver.get_balance_for_btc(other).await?, Amount::ZERO);
    }
    // With inventory, normal primary-module rebalancing can add funding inputs
    // with their own recovery transactions. The empty-wallet case isolates the
    // exact bound for the external notes.
    if existing_inventory {
        // The balance also pays for the refund of the wallet's own notes, which
        // is not part of the net amount.
        let net_amount = amount.net_amount.expect("The fees are small");
        assert!(recovered - initial_balance <= net_amount);
        assert!(net_amount <= live_amount);
    } else {
        assert_eq!(amount.net_amount, Some(recovered));
        assert_eq!(transaction_count(&receiver, receive).await, 2 + notes.len());
    }

    // The sender tries to take the same e-cash back afterwards. It has to learn
    // that nothing of it is left, or both sides would count the live notes.
    let sender_balance = sender.get_balance_for_btc(Account::Primary).await?;
    let sender_mint = sender.get_first_module::<MintClientModule>()?;
    let cancel = sender_mint
        .receive(Account::Primary, ecash, serde_json::Value::Null)
        .await?;
    assert_eq!(
        sender_mint
            .await_final_receive_operation_state(cancel)
            .await?,
        FinalReceiveOperationState::Rejected {
            recovered: Some(RecoveredAmount::ZERO)
        }
    );
    settle(&sender, cancel).await;
    assert!(sender.get_balance_for_btc(Account::Primary).await? <= sender_balance);

    // An already-spent singleton must stop after one refund rejection. In
    // particular it cannot continuously create fresh random issuance outputs.
    let receive = invalid_receiver
        .get_first_module::<MintClientModule>()?
        .receive(account, spent, serde_json::Value::Null)
        .await?;
    settle(&invalid_receiver, receive).await;
    assert_eq!(
        invalid_receiver.get_balance_for_btc(account).await?,
        Amount::ZERO
    );
    assert_eq!(transaction_count(&invalid_receiver, receive).await, 2);
    Ok(())
}
