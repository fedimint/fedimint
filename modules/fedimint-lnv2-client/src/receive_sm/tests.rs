use std::sync::Mutex;

use fedimint_client_module::transaction::{TxSubmissionStates, TxSubmissionStatesSM};
use fedimint_core::core::OperationId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::runtime::Duration;
use fedimint_core::util::BoxStream;
use fedimint_core::{BitcoinHash, OutPoint, OutPointRange, TransactionId};

use super::{ReceiveSMState, await_tx_decision};

/// A structural mirror of [`ReceiveSMState`], pinning the persisted
/// variant order: the first four variants are the enum as encoded by
/// clients from before the claim transaction was watched for rejection
/// (with `ClaimingLegacy` under its original name), and the appended
/// variants are what current clients persist. The derive assigns variant
/// indices in declaration order, so any reorder or insertion in
/// [`ReceiveSMState`] breaks this test instead of corrupting the decoding
/// of existing databases.
#[derive(Encodable)]
enum MirrorReceiveSMState {
    Pending,
    Claiming(Vec<OutPoint>),
    Expired,
    Uneconomical,
    ClaimingCurrent { change: OutPointRange },
    Claimed { change: OutPointRange },
    Failed,
}

#[test]
fn pins_receive_state_variant_encoding() {
    let txid = TransactionId::from_byte_array([42; 32]);

    let out_points = vec![OutPoint { txid, out_idx: 7 }];

    let change = OutPointRange::new_single(txid, 3).expect("Valid index");

    let cases = [
        (MirrorReceiveSMState::Pending, ReceiveSMState::Pending),
        (
            MirrorReceiveSMState::Claiming(out_points.clone()),
            ReceiveSMState::ClaimingLegacy(out_points),
        ),
        (MirrorReceiveSMState::Expired, ReceiveSMState::Expired),
        (
            MirrorReceiveSMState::Uneconomical,
            ReceiveSMState::Uneconomical,
        ),
        (
            MirrorReceiveSMState::ClaimingCurrent { change },
            ReceiveSMState::Claiming { change },
        ),
        (
            MirrorReceiveSMState::Claimed { change },
            ReceiveSMState::Claimed { change },
        ),
        (MirrorReceiveSMState::Failed, ReceiveSMState::Failed),
    ];

    for (mirror, expected) in cases {
        let decoded = ReceiveSMState::consensus_decode_whole(
            &mirror.consensus_encode_to_vec(),
            &ModuleDecoderRegistry::default(),
        )
        .expect("Pinned state should decode");

        assert_eq!(decoded, expected);
    }
}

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

/// A stream that ends before the claim is decided, as a lagging update stream
/// does, is replaced by a new subscription, which sees the decision.
#[tokio::test(start_paused = true)]
async fn claim_decision_survives_an_ended_update_stream() {
    let claim_txid = TransactionId::from_byte_array([42; 32]);
    let other_txid = TransactionId::from_byte_array([7; 32]);

    for (decision, expected) in [
        (TxSubmissionStates::Accepted(claim_txid), Ok(())),
        (
            TxSubmissionStates::Rejected(claim_txid, "rejected".to_string()),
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
            await_tx_decision(|| std::future::ready(subscriptions.subscribe()), claim_txid),
        )
        .await
        .expect("The decision should be found after subscribing again");

        assert_eq!(decision, expected);
        assert_eq!(subscriptions.remaining(), 0);
    }
}
