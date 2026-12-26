use std::sync::Mutex;

use fedimint_core::core::OperationId;
use fedimint_core::runtime::Duration;
use fedimint_core::util::BoxStream;
use fedimint_core::{BitcoinHash, TransactionId};

use super::{TxSubmissionStates, TxSubmissionStatesSM, await_tx_decision};

fn tx_update(state: TxSubmissionStates) -> TxSubmissionStatesSM {
    TxSubmissionStatesSM {
        operation_id: OperationId([1; 32]),
        state,
    }
}

/// Serves one prepared update stream per subscription, in order, and counts
/// the subscriptions.
struct Subscriptions(Mutex<Vec<Vec<TxSubmissionStatesSM>>>);

impl Subscriptions {
    fn new(streams: Vec<Vec<TxSubmissionStatesSM>>) -> Self {
        Self(Mutex::new(streams.into_iter().rev().collect()))
    }

    fn subscribe(&self) -> BoxStream<'static, TxSubmissionStatesSM> {
        let updates = self
            .0
            .lock()
            .expect("Not poisoned")
            .pop()
            .expect("No more subscriptions were expected");

        Box::pin(futures::stream::iter(updates))
    }

    fn remaining(&self) -> usize {
        self.0.lock().expect("Not poisoned").len()
    }
}

/// A stream that ends before the transaction is decided, as a lagging update
/// stream does, is replaced by a new subscription, which sees the decision.
#[tokio::test(start_paused = true)]
async fn tx_decision_survives_an_ended_update_stream() {
    let txid = TransactionId::from_byte_array([42; 32]);
    let other_txid = TransactionId::from_byte_array([7; 32]);

    for (decision, expected) in [
        (TxSubmissionStates::Accepted(txid), Ok(())),
        (
            TxSubmissionStates::Rejected(txid, "rejected".to_string()),
            Err("rejected".to_string()),
        ),
    ] {
        let subscriptions = Subscriptions::new(vec![
            vec![tx_update(TxSubmissionStates::Accepted(other_txid))],
            vec![
                tx_update(TxSubmissionStates::Accepted(other_txid)),
                tx_update(decision),
            ],
        ]);

        let decision = fedimint_core::runtime::timeout(
            Duration::from_secs(10),
            await_tx_decision(|| std::future::ready(subscriptions.subscribe()), txid),
        )
        .await
        .expect("The decision should be found after subscribing again");

        assert_eq!(decision, expected);
        assert_eq!(subscriptions.remaining(), 0);
    }
}
