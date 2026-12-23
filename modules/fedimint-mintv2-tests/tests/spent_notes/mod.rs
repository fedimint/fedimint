use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Context as _;
use assert_matches::assert_matches;
use fedimint_client::ClientHandleArc;
use fedimint_core::Amount;
use fedimint_core::core::Account;
use fedimint_core::db::IDatabaseTransactionOpsCoreTyped;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::module::AmountUnit;
use fedimint_core::runtime::timeout;
use fedimint_eventlog::Event;
use fedimint_mintv2_client::client_db::{RecoveryStateKey, SpentNotesCursorKey};
use fedimint_mintv2_client::{
    ECash, FinalReceiveOperationState, MintClientModule, RemoveSpentNotesError, SpentNotes,
    SpentNotesRemovedEvent,
};
use fedimint_testing::federation::FederationTest;
use futures::StreamExt;
use serde_json::Value;

use super::{RECEIVE_SK, SEND_SK, fixtures, issue_ecash, receive_settled, root_secret};

/// A client that sent e-cash nobody has claimed yet, restored from its seed.
async fn restored_with_unclaimed_ecash(
    fed: &FederationTest,
) -> anyhow::Result<(ClientHandleArc, ECash)> {
    let client = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    let (_, ecash) = client
        .get_first_module::<MintClientModule>()?
        .send(
            Account::Primary,
            Amount::from_sats(3_000),
            Value::Null,
            false,
        )
        .await?;

    client.wait_for_all_active_state_machines().await;

    let balance = client.get_balance_for_btc(Account::Primary).await?;

    let restored = restore(fed).await?;

    restored.wait_for_all_active_state_machines().await;

    // The unclaimed e-cash is back in the balance
    assert_eq!(
        restored.get_balance_for_btc(Account::Primary).await?,
        balance + ecash.amount()
    );

    Ok((restored, ecash))
}

async fn restore(fed: &FederationTest) -> anyhow::Result<ClientHandleArc> {
    let restored = fed
        .recover_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    restored.wait_for_all_recoveries().await?;

    Ok(restored)
}

/// Hand out the whole balance and return how its receipt ended.
async fn send_everything(
    sender: &ClientHandleArc,
    receiver: &ClientHandleArc,
) -> anyhow::Result<FinalReceiveOperationState> {
    let (_, ecash) = sender
        .get_first_module::<MintClientModule>()?
        .send_max(Account::Primary, Value::Null, false)
        .await
        .context("The sender holds notes")?;

    let mint = receiver.get_first_module::<MintClientModule>()?;
    let operation_id = mint.receive(Account::Primary, ecash, Value::Null).await?;

    Ok(mint
        .await_final_receive_operation_state(operation_id)
        .await?)
}

async fn remove_spent_notes(client: &ClientHandleArc) -> anyhow::Result<SpentNotes> {
    Ok(client
        .get_first_module::<MintClientModule>()?
        .remove_spent_notes()
        .await?)
}

/// What is reported if notes were removed from primary and nowhere else.
fn removed_from_primary(amount: Amount) -> SpentNotes {
    SpentNotes {
        removed: BTreeMap::from([(Account::Primary, amount)]),
        still_issuing: Amount::ZERO,
    }
}

/// The first removal in the event log, which is written after the notes are
/// gone.
async fn removal_event(client: &ClientHandleArc) -> SpentNotesRemovedEvent {
    let mut log_rx = client.log_event_added_rx();

    loop {
        let event = client
            .get_event_log(None, 1_000)
            .await
            .into_iter()
            .find(|entry| entry.as_raw().kind == SpentNotesRemovedEvent::KIND)
            .and_then(|entry| entry.as_raw().to_event());

        if let Some(event) = event {
            return event;
        }

        log_rx.changed().await.expect("The client is running");
    }
}

async fn cursor(client: &ClientHandleArc) -> anyhow::Result<Option<u64>> {
    let mint = client.get_first_module::<MintClientModule>()?;
    let mut dbtx = mint.db.begin_transaction_nc().await;

    Ok(dbtx.get_value(&SpentNotesCursorKey).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn restored_client_counts_and_sends_notes_claimed_since() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;
    let (restored, ecash) = restored_with_unclaimed_ecash(&fed).await?;
    let balance = restored.get_balance_for_btc(Account::Primary).await?;

    receive_settled(&receiver, Account::Primary, ecash).await?;

    // Without a scan the client cannot know
    assert_eq!(
        restored.get_balance_for_btc(Account::Primary).await?,
        balance
    );
    assert_eq!(
        send_everything(&restored, &receiver).await?,
        FinalReceiveOperationState::Rejected
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_spent_notes_restores_the_exact_balance() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;
    let (restored, ecash) = restored_with_unclaimed_ecash(&fed).await?;
    let balance = restored.get_balance_for_btc(Account::Primary).await?;
    let amount = ecash.amount();

    // Nothing is spent yet, so the unclaimed e-cash stays
    assert_eq!(remove_spent_notes(&restored).await?, SpentNotes::default());
    assert_eq!(
        restored.get_balance_for_btc(Account::Primary).await?,
        balance
    );

    let start = cursor(&restored).await?;

    receive_settled(&receiver, Account::Primary, ecash).await?;

    let mut balance_changes = restored
        .subscribe_balance_changes(AmountUnit::BITCOIN, Account::Primary)
        .await;

    assert_eq!(balance_changes.next().await, Some(balance));

    assert_eq!(
        remove_spent_notes(&restored).await?,
        removed_from_primary(amount)
    );
    assert_eq!(
        restored.get_balance_for_btc(Account::Primary).await?,
        balance - amount
    );
    assert_eq!(
        timeout(Duration::from_secs(30), balance_changes.next()).await?,
        Some(balance - amount)
    );

    assert_eq!(
        timeout(Duration::from_secs(30), removal_event(&restored)).await?,
        SpentNotesRemovedEvent {
            account: Account::Primary,
            amount,
        }
    );

    // There is nothing left to scan or remove
    let end = cursor(&restored).await?;

    assert!(start < end);
    assert_eq!(remove_spent_notes(&restored).await?, SpentNotes::default());
    assert_eq!(cursor(&restored).await?, end);

    assert_eq!(
        send_everything(&restored, &receiver).await?,
        FinalReceiveOperationState::Success
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn every_run_finds_the_notes_spent_since_the_last() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;
    let (restored, ecash) = restored_with_unclaimed_ecash(&fed).await?;
    let notes = ecash.notes();

    assert!(1 < notes.len(), "The notes are claimed one after the other");

    for note in notes {
        let amount = note.amount();
        let balance = restored.get_balance_for_btc(Account::Primary).await?;

        receive_settled(
            &receiver,
            Account::Primary,
            ECash::new(fed.id(), vec![note]),
        )
        .await?;

        assert_eq!(
            remove_spent_notes(&restored).await?,
            removed_from_primary(amount)
        );
        assert_eq!(
            restored.get_balance_for_btc(Account::Primary).await?,
            balance - amount
        );
    }

    Ok(())
}

/// The recovery hands its notes to a state machine that adds them to the
/// wallet later. A spend found before that must not be forgotten.
#[tokio::test(flavor = "multi_thread")]
async fn spends_of_notes_still_being_recovered_are_found_later() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;
    let (_, ecash) = restored_with_unclaimed_ecash(&fed).await?;
    let amount = ecash.amount();

    let restored = fed
        .recover_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    // The recovery only looks at spends up to the time it was started
    receive_settled(&receiver, Account::Primary, ecash).await?;

    restored.wait_for_all_recoveries().await?;

    let first = remove_spent_notes(&restored).await?;

    // Nothing the scan matched may show in where the next one starts
    if first.still_issuing != Amount::ZERO {
        assert_eq!(cursor(&restored).await?, None);
    }

    restored.wait_for_all_active_state_machines().await;

    let second = remove_spent_notes(&restored).await?;

    // Which of the two finds the notes depends on how fast they were added
    let removed = [&first, &second]
        .into_iter()
        .flat_map(|spent_notes| spent_notes.removed.values().copied())
        .sum::<Amount>();

    assert_eq!(removed, amount);
    assert_eq!(second.still_issuing, Amount::ZERO);
    assert_eq!(remove_spent_notes(&restored).await?, SpentNotes::default());
    assert_eq!(
        send_everything(&restored, &receiver).await?,
        FinalReceiveOperationState::Success
    );

    Ok(())
}

/// Two clients with the same seed hold the same notes. The one that was not
/// recovered has no index to start from and scans the whole history.
#[tokio::test(flavor = "multi_thread")]
async fn notes_spent_by_a_client_with_the_same_seed_are_removed() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;
    let client = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    let balance = client.get_balance_for_btc(Account::Primary).await?;
    let restored = restore(&fed).await?;

    restored.wait_for_all_active_state_machines().await;

    assert_eq!(
        send_everything(&restored, &receiver).await?,
        FinalReceiveOperationState::Success
    );
    assert_eq!(cursor(&client).await?, None);
    assert_eq!(
        remove_spent_notes(&client).await?,
        removed_from_primary(balance)
    );
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        Amount::ZERO
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn spent_notes_are_removed_from_the_account_that_holds_them() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let receiver = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&RECEIVE_SK))
        .await;
    let client = fed
        .join_client_with_db(MemDatabase::new().into(), root_secret(&SEND_SK))
        .await;
    let mint = client.get_first_module::<MintClientModule>()?;

    issue_ecash(&client, Amount::from_sats(10_000)).await?;

    for account in [Account::Secondary, Account::Quinary] {
        let (_, ecash) = mint
            .send(
                Account::Primary,
                Amount::from_sats(2_000),
                Value::Null,
                false,
            )
            .await?;

        receive_settled(&client, account, ecash).await?;
    }

    let mut unclaimed = BTreeMap::new();

    for (account, amount) in [
        (Account::Primary, Amount::from_sats(100)),
        (Account::Secondary, Amount::from_sats(200)),
        (Account::Quinary, Amount::from_sats(300)),
    ] {
        let (_, ecash) = mint.send(account, amount, Value::Null, false).await?;

        unclaimed.insert(account, ecash);
    }

    client.wait_for_all_active_state_machines().await;

    let restored = restore(&fed).await?;

    restored.wait_for_all_active_state_machines().await;

    // Quinary's e-cash stays unclaimed
    let kept = unclaimed.remove(&Account::Quinary).expect("Just inserted");
    let removed = unclaimed
        .iter()
        .map(|(account, ecash)| (*account, ecash.amount()))
        .collect();

    for ecash in unclaimed.into_values() {
        receive_settled(&receiver, Account::Primary, ecash).await?;
    }

    assert_eq!(
        remove_spent_notes(&restored).await?,
        SpentNotes {
            removed,
            still_issuing: Amount::ZERO,
        }
    );

    for account in Account::ALL {
        let mut expected = client.get_balance_for_btc(account).await?;

        if account == Account::Quinary {
            expected += kept.amount();
        }

        assert_eq!(restored.get_balance_for_btc(account).await?, expected);
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_spent_notes_waits_for_the_recovery() -> anyhow::Result<()> {
    let fed = fixtures().new_fed_not_degraded().await;
    let (restored, _) = restored_with_unclaimed_ecash(&fed).await?;
    let mint = restored.get_first_module::<MintClientModule>()?;

    let mut dbtx = mint.db.begin_transaction().await;
    let mut state = dbtx
        .get_value(&RecoveryStateKey)
        .await
        .context("The client was recovered")?;

    state.next_index -= 1;

    dbtx.insert_entry(&RecoveryStateKey, &state).await;
    dbtx.commit_tx().await;

    assert_matches!(
        mint.remove_spent_notes().await,
        Err(RemoveSpentNotesError::RecoveryInProgress)
    );

    Ok(())
}

#[test]
fn removing_spent_notes_fails_offline() -> anyhow::Result<()> {
    // A runtime of its own, so that the federation can be taken down
    let fed_runtime = tokio::runtime::Runtime::new()?;
    let client_runtime = tokio::runtime::Runtime::new()?;

    let fed = fed_runtime.block_on(async { fixtures().new_fed_not_degraded().await });

    client_runtime.block_on(async {
        let client = fed.new_client().await;

        issue_ecash(&client, Amount::from_sats(10_000)).await?;

        let balance = client.get_balance_for_btc(Account::Primary).await?;

        fed_runtime.shutdown_background();

        assert_matches!(
            timeout(
                Duration::from_secs(60),
                client
                    .get_first_module::<MintClientModule>()?
                    .remove_spent_notes(),
            )
            .await,
            Ok(Err(RemoveSpentNotesError::Offline))
        );
        assert_eq!(client.get_balance_for_btc(Account::Primary).await?, balance);

        Ok(())
    })
}
