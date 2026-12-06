use aleph_bft::DataProvider as _;
use fedimint_core::encoding::Decodable;
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::runtime::{self, Duration};
use fedimint_core::session_outcome::ConsensusItem;
use fedimint_core::transaction::{Transaction, TransactionSignature};
use tokio::sync::watch;

use super::{DataProvider, UnitData, UnorderedBatches};

fn transaction(nonce: u8) -> ConsensusItem {
    ConsensusItem::Transaction(Transaction {
        inputs: vec![],
        outputs: vec![],
        nonce: [nonce; 8],
        signatures: TransactionSignature::NaiveMultisig(vec![]),
    })
}

fn batch_items(data: Option<UnitData>) -> Vec<ConsensusItem> {
    match data {
        Some(UnitData::Batch(bytes)) => {
            Vec::<ConsensusItem>::consensus_decode_whole(&bytes, &ModuleRegistry::default())
                .expect("We encoded the batch ourselves")
        }
        other => panic!("Expected a batch, got {other:?}"),
    }
}

/// A transaction that wakes an idle provider is recorded as proposed just like
/// one drained right away, so submitting it again before its batch is ordered
/// does not propose it a second time.
#[tokio::test]
async fn a_transaction_that_wakes_the_provider_is_not_proposed_twice() {
    let (item_sender, item_receiver) = async_channel::unbounded();
    let (_signature_sender, signature_receiver) = watch::channel(None);
    let (timestamp_sender, _timestamp_receiver) = async_channel::unbounded();
    let unordered_batches = UnorderedBatches::default();

    let mut provider = DataProvider::new(
        item_receiver,
        signature_receiver,
        timestamp_sender,
        false,
        unordered_batches.clone(),
    );

    // The mempool is empty, so the provider waits idle until the transaction
    // arrives and wakes it.
    let get_data = runtime::spawn("get_data", async move {
        let data = provider.get_data().await;
        (provider, data)
    });
    runtime::sleep(Duration::from_millis(100)).await;
    item_sender.send(transaction(1)).await.unwrap();
    let (mut provider, data) = get_data.await.unwrap();

    assert_eq!(batch_items(data), vec![transaction(1)]);

    // The client resubmits the transaction before its batch is ordered, together
    // with a new one.
    item_sender.send(transaction(1)).await.unwrap();
    item_sender.send(transaction(2)).await.unwrap();

    assert_eq!(batch_items(provider.get_data().await), vec![transaction(2)]);
}
