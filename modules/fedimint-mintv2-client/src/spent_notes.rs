//! Finding and dropping notes that somebody else has already spent.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;

use bitcoin_hashes::hash160;
use fedimint_core::Amount;
use fedimint_core::core::Account;
use fedimint_core::db::{DatabaseTransaction, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::Encodable;
use fedimint_core::runtime::timeout;
use fedimint_core::secp256k1::Keypair;
use fedimint_mintv2_common::RecoveryItem;
use futures::{StreamExt, pin_mut};
use serde::Serialize;
use thiserror::Error;

use crate::api::MintV2ModuleApi;
use crate::client_db::{
    RecoveryStateKey, SpendableNoteKey, SpendableNotePrefix, SpentNotesCursorKey,
};
use crate::{
    MAX_SLICE_TIMEOUT, MintClientModule, MintClientStateMachines, SpentNotesRemovedEvent,
    recovery_items,
};

/// How long the scan waits for the next slice before it reports the client as
/// offline. Leaves a slow connection time for several attempts, whose timeouts
/// grow up to [`MAX_SLICE_TIMEOUT`].
const SLICE_STALL_TIMEOUT: Duration = Duration::from_secs(120);

/// What [`MintClientModule::remove_spent_notes`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SpentNotes {
    /// The amount removed from each account that held spent notes.
    pub removed: BTreeMap<Account, Amount>,
    /// The amount of spent notes that are not in the balance yet because their
    /// issuance is still being completed, as right after a recovery. If this is
    /// not zero, run the removal again once the client's state machines are
    /// done.
    pub still_issuing: Amount,
}

/// A failure to look for spent notes.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum RemoveSpentNotesError {
    /// The federation did not serve its recovery history in time.
    #[error("The client could not download the federation's recovery history")]
    Offline,
    /// The recovery has yet to work out which notes this client owns.
    #[error("The recovery of this client has not finished yet")]
    RecoveryInProgress,
}

impl MintClientModule {
    /// Remove the notes that are already spent from the balance of every
    /// account.
    ///
    /// A client restored from its seed gets back all of its notes that are
    /// unspent at that time, including e-cash it had sent but nobody had
    /// claimed. Once that is claimed the notes are worthless, yet they still
    /// count towards the balance, and the federation rejects every transaction
    /// that includes one of them. The same happens if two clients share a seed.
    ///
    /// This looks for the client's notes in the history of spent notes the
    /// federation keeps for recoveries. All of the history is downloaded and
    /// compared locally, so no request reveals which notes the client holds.
    /// Every call continues where the last one stopped, except that a call made
    /// while notes are still being issued is repeated in full by the next one.
    /// The first starts at the end of the client's recovery, or at the
    /// beginning of the history if the client was not recovered.
    ///
    /// Unclaimed e-cash stays in the balance since nothing distinguishes it
    /// from a note that was never sent. The scan never runs on its own, so call
    /// this again to find notes spent later.
    ///
    /// # Cancel safety
    ///
    /// Every slice of the history is committed on its own, together with the
    /// removal of the notes found in it. What a call that is dropped or fails
    /// removed until then is only reported by its [`SpentNotesRemovedEvent`]s.
    pub async fn remove_spent_notes(&self) -> Result<SpentNotes, RemoveSpentNotesError> {
        let start = self.spent_notes_cursor().await?;

        // The order matters: a note whose issuance starts after its state is
        // read below is issued, and hence spent, only after `end`. So the scan
        // knows of every note that a spend before `end` can refer to.
        let module_api = self.client_ctx.module_api();
        let end = timeout(MAX_SLICE_TIMEOUT, module_api.fetch_recovery_count())
            .await
            .map_err(|_| RemoveSpentNotesError::Offline)?
            .map_err(|_| RemoveSpentNotesError::Offline)?;

        let mut scan = self.spent_notes_scan(start).await;
        let mut spent_notes = SpentNotes::default();

        let recovery_items = recovery_items(module_api, start, end);

        pin_mut!(recovery_items);

        while scan.next_index < end {
            let items = timeout(SLICE_STALL_TIMEOUT, recovery_items.next())
                .await
                .ok()
                .flatten()
                .ok_or(RemoveSpentNotesError::Offline)?;

            let spent = scan.process(&items);

            let removed = self
                .client_ctx
                .module_db()
                .autocommit(
                    |dbtx, _| {
                        Box::pin(self.remove_spent_notes_dbtx(dbtx, spent.clone(), scan.cursor()))
                    },
                    Some(100),
                )
                .await
                .expect("Failed to commit dbtx after 100 retries");

            for (account, amount) in removed {
                *spent_notes.removed.entry(account).or_default() += amount;
            }
        }

        spent_notes.still_issuing = scan.still_issuing;

        Ok(spent_notes)
    }

    /// The index of the first recovery item not checked for spends yet.
    async fn spent_notes_cursor(&self) -> Result<u64, RemoveSpentNotesError> {
        let mut dbtx = self.client_ctx.module_db().begin_transaction_nc().await;

        let recovered = match dbtx.get_value(&RecoveryStateKey).await {
            Some(state) if state.next_index < state.total_items => {
                return Err(RemoveSpentNotesError::RecoveryInProgress);
            }
            // The recovery already dropped the notes spent up to here
            Some(state) => state.total_items,
            None => 0,
        };

        Ok(dbtx
            .get_value(&SpentNotesCursorKey)
            .await
            .unwrap_or(recovered))
    }

    async fn spent_notes_scan(&self, start: u64) -> SpentNotesScan {
        // Read before the notes in the wallet, so that a note which moves
        // there in between is not missed.
        let issuing = self
            .client_ctx
            .get_own_active_states()
            .await
            .into_iter()
            .filter_map(|(state, _)| match state {
                MintClientStateMachines::Output(state) => Some(state.common.issuance_requests),
                _ => None,
            })
            .flatten()
            .map(|request| (nonce_hash(&request.keypair), request.denomination.amount()))
            .collect::<BTreeMap<_, _>>();

        let mut dbtx = self.client_ctx.module_db().begin_transaction_nc().await;
        let mut held = BTreeMap::new();

        for account in Account::ALL {
            let notes = dbtx
                .find_by_prefix(&SpendableNotePrefix(account))
                .await
                .map(|(key, ())| (nonce_hash(&key.1.keypair), key))
                .collect::<Vec<_>>()
                .await;

            held.extend(notes);
        }

        SpentNotesScan {
            held,
            keep_cursor: !issuing.is_empty(),
            issuing,
            next_index: start,
            still_issuing: Amount::ZERO,
        }
    }

    pub(crate) async fn remove_spent_notes_dbtx(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        spent: Vec<SpendableNoteKey>,
        cursor: Option<u64>,
    ) -> Result<BTreeMap<Account, Amount>, Infallible> {
        let mut removed: BTreeMap<Account, Amount> = BTreeMap::new();

        for key in spent {
            // Gone if the user spent the note since the scan read it
            if dbtx.remove_entry(&key).await.is_some() {
                *removed.entry(key.0).or_default() += key.1.amount();
            }
        }

        for (&account, &amount) in &removed {
            self.client_ctx
                .log_event(dbtx, SpentNotesRemovedEvent { account, amount })
                .await;
        }

        // A concurrent call may have gone further already
        if let Some(cursor) = cursor {
            let current = dbtx.get_value(&SpentNotesCursorKey).await.unwrap_or(0);

            dbtx.insert_entry(&SpentNotesCursorKey, &cursor.max(current))
                .await;
        }

        if !removed.is_empty() {
            let sender = self.balance_update_sender.clone();
            dbtx.on_commit(move || sender.send_replace(()));
        }

        Ok(removed)
    }
}

/// Matches the federation's spent notes against the ones of this client.
struct SpentNotesScan {
    /// The notes in the wallet
    held: BTreeMap<hash160::Hash, SpendableNoteKey>,
    /// The notes an output state machine is yet to add to the wallet
    issuing: BTreeMap<hash160::Hash, Amount>,
    /// Next item index to process
    next_index: u64,
    /// Whether any note was in `issuing` when the scan started
    keep_cursor: bool,
    /// Total amount of the spent notes in `issuing`
    still_issuing: Amount,
}

impl SpentNotesScan {
    /// Process the items that follow `next_index` and return the notes in the
    /// wallet that they spend.
    fn process(&mut self, items: &[RecoveryItem]) -> Vec<SpendableNoteKey> {
        let mut spent = Vec::new();

        for item in items {
            // An output is of no use here, its hash is of the blinded nonce
            if let RecoveryItem::Input { nonce_hash } = item {
                if let Some(key) = self.held.remove(nonce_hash) {
                    spent.push(key);
                } else if let Some(amount) = self.issuing.remove(nonce_hash) {
                    self.still_issuing += amount;
                }
            }

            self.next_index += 1;
        }

        spent
    }

    /// Where the next scan has to start, or `None` if that must not change.
    ///
    /// The spend of a note that is yet to be added to the wallet would never be
    /// found again if the cursor moved past it. The cursor is requested from
    /// the guardians, so stopping right at such a spend would tell them
    /// which note is ours. Hence it does not move at all while any note is
    /// being issued, whether or not one of them turns out to be spent.
    fn cursor(&self) -> Option<u64> {
        (!self.keep_cursor).then_some(self.next_index)
    }
}

/// The hash by which the federation records the spend of a note.
fn nonce_hash(keypair: &Keypair) -> hash160::Hash {
    keypair.public_key().consensus_hash()
}

#[cfg(test)]
mod tests;
