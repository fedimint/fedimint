use std::collections::BTreeSet;
use std::future::pending;
use std::time::Instant;

use fedimint_core::TransactionId;
use fedimint_core::config::ALEPH_BFT_UNIT_BYTE_LIMIT;
use fedimint_core::encoding::Encodable;
use fedimint_core::secp256k1::schnorr;
use fedimint_core::session_outcome::ConsensusItem;
use tokio::sync::watch;

use crate::LOG_CONSENSUS;
use crate::consensus::engine::ScheduledShutdown;

#[derive(
    Clone, Debug, PartialEq, Eq, Hash, parity_scale_codec::Encode, parity_scale_codec::Decode,
)]
pub enum UnitData {
    Batch(Vec<u8>),
    Signature([u8; 64]),
}

impl UnitData {
    // in order to bound the RAM consumption of a session we have to bound an
    // individual units size, hence the size of its attached unit data in memory
    pub fn is_valid(&self) -> bool {
        match self {
            UnitData::Signature(..) => true,
            UnitData::Batch(bytes) => bytes.len() <= ALEPH_BFT_UNIT_BYTE_LIMIT,
        }
    }
}

pub struct DataProvider {
    mempool_item_receiver: async_channel::Receiver<ConsensusItem>,
    signature_receiver: watch::Receiver<Option<schnorr::Signature>>,
    submitted_transactions: BTreeSet<TransactionId>,
    leftover_item: Option<ConsensusItem>,
    timestamp_sender: async_channel::Sender<Instant>,
    is_recovery: bool,
    shutdown_receiver: watch::Receiver<Option<ScheduledShutdown>>,
    session_index: u64,
}

impl DataProvider {
    pub fn new(
        mempool_item_receiver: async_channel::Receiver<ConsensusItem>,
        signature_receiver: watch::Receiver<Option<schnorr::Signature>>,
        timestamp_sender: async_channel::Sender<Instant>,
        is_recovery: bool,
        shutdown_receiver: watch::Receiver<Option<ScheduledShutdown>>,
        session_index: u64,
    ) -> Self {
        Self {
            mempool_item_receiver,
            signature_receiver,
            submitted_transactions: BTreeSet::new(),
            leftover_item: None,
            timestamp_sender,
            is_recovery,
            shutdown_receiver,
            session_index,
        }
    }

    /// Whether we shut down once this session completes, which requires the
    /// federation to keep creating units until it does.
    fn is_shutdown_due(&self) -> bool {
        self.shutdown_receiver
            .borrow()
            .is_some_and(|scheduled| scheduled.session <= self.session_index)
    }
}

#[async_trait::async_trait]
impl aleph_bft::DataProvider<UnitData> for DataProvider {
    // Aleph BFT races this future against the DAG holding unordered data and
    // packs a unit without data if the latter wins, so this must be cancel safe:
    // every await point either loses nothing or completes immediately.
    async fn get_data(&mut self) -> Option<UnitData> {
        loop {
            // we only attach our signature as no more items can be ordered in this session
            if let Some(signature) = *self.signature_receiver.borrow() {
                return Some(UnitData::Signature(signature.serialize()));
            }

            // the length of a vector is encoded in at most 9 bytes
            let mut n_bytes = 9;
            let mut items = Vec::new();

            if let Some(item) = self.leftover_item.take() {
                let n_bytes_item = item.consensus_encode_to_vec().len();

                if n_bytes_item + n_bytes <= ALEPH_BFT_UNIT_BYTE_LIMIT {
                    n_bytes += n_bytes_item;
                    items.push(item);
                } else {
                    tracing::warn!(target: LOG_CONSENSUS, ?item, "Consensus item length is over BYTE_LIMIT");
                }
            }

            // we only drain the items which are available right away in order to not
            // delay the creation of our next unit
            while let Ok(item) = self.mempool_item_receiver.try_recv() {
                if let ConsensusItem::Transaction(transaction) = &item
                    && !self.submitted_transactions.insert(transaction.tx_hash())
                {
                    continue;
                }

                let n_bytes_item = item.consensus_encode_to_vec().len();

                if n_bytes + n_bytes_item <= ALEPH_BFT_UNIT_BYTE_LIMIT {
                    n_bytes += n_bytes_item;
                    items.push(item);
                } else {
                    self.leftover_item = Some(item);
                    break;
                }
            }

            // While a shutdown is due we attach a batch even if it is empty, since data
            // which has not been ordered yet makes every peer create units, so the
            // federation completes the session instead of going quiescent before it.
            if !items.is_empty() || self.is_shutdown_due() {
                if !self.is_recovery {
                    // The channel is unbounded, hence this completes immediately. Submission
                    // timestamps are no longer needed after the consumer exits.
                    let _ = self.timestamp_sender.send(Instant::now()).await;
                }

                let bytes = items.consensus_encode_to_vec();

                assert!(bytes.len() <= ALEPH_BFT_UNIT_BYTE_LIMIT);

                return Some(UnitData::Batch(bytes));
            }

            // We have nothing to order ourselves, so we park until an item is
            // submitted to us, a shutdown is scheduled or the session ends.
            // Meanwhile Aleph BFT keeps creating units without data for as long
            // as any unit in its DAG carries data which has not been ordered
            // yet, hence an idle federation creates no units.
            tokio::select! {
                item = self.mempool_item_receiver.recv() => {
                    match item {
                        Ok(item) => self.leftover_item = Some(item),
                        // the sender is dropped as the server shuts down, in which case
                        // we park instead of spinning on the closed channel
                        Err(..) => pending::<()>().await,
                    }
                }
                changed = self.signature_receiver.changed() => {
                    if changed.is_err() {
                        pending::<()>().await;
                    }
                }
                changed = self.shutdown_receiver.changed() => {
                    if changed.is_err() {
                        pending::<()>().await;
                    }
                }
            }
        }
    }
}
