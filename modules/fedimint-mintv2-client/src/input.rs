use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;

use fedimint_client::DynGlobalClientContext;
use fedimint_client::transaction::{ClientInput, ClientInputBundle};
use fedimint_client_module::error::{AddStateMachinesError, TransactionSubmitError};
use fedimint_client_module::module::OutPointRange;
use fedimint_client_module::sm::{ClientSMDatabaseTransaction, State, StateTransition};
use fedimint_core::core::OperationId;
use fedimint_core::db::{
    AutocommitError, Database, DatabaseTransaction, IDatabaseTransactionOpsCoreTyped,
};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::Amounts;
use fedimint_core::runtime::sleep;
use fedimint_core::task::{MaybeSend, MaybeSync};
use fedimint_core::util::{BoxFuture, FmtCompact as _};
use fedimint_core::{Amount, TransactionId};
use fedimint_mintv2_common::MintInput;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::client_db::RefundAttemptKey;
use crate::{MintClientContext, MintClientStateMachines, RecoveredAmount, SpendableNote};

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct InputStateMachine {
    pub common: InputSMCommon,
    pub state: InputSMState,
}

// This layout is persisted in both active and inactive executor records.
#[derive(Debug, Clone, Eq, Hash, PartialEq, Decodable, Encodable)]
pub struct InputSMCommon {
    pub operation_id: OperationId,
    pub txid: TransactionId,
    pub spendable_notes: Vec<SpendableNote>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub enum InputSMState {
    Pending,
    Success,
    /// Legacy refund submission. Previously terminal; historical inactive
    /// instances are not automatically reactivated by this change.
    Refunding(OutPointRange),
    // Append variants: the first three discriminants and payloads are persisted.
    RefundingBundle,
    RefundingSingle,
    /// The refund was accepted AND its output notes were stored.
    Refunded(OutPointRange),
    /// A singleton refund was rejected. This is not successful recovery, and
    /// resubmitting an unchanged spent/invalid note cannot repair it.
    RefundRejected,
    /// Recovery is delegated to independent singleton state machines. A local
    /// construction failure for one note must not prevent recovering the
    /// others.
    RefundingPerNote,
    /// The refund consumed its inputs but stored no usable output notes. Keep
    /// the range for diagnosis; retrying the original inputs would double
    /// spend.
    RefundOutputFailed(OutPointRange),
    /// The refund would issue no notes. No transaction was submitted and the
    /// original notes are retained in the common state.
    RefundSkippedNoOutputs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum RefundOutcome {
    Rejected,
    Refunded(OutPointRange),
    OutputFailed(OutPointRange),
    SkippedNoOutputs,
}

#[derive(Debug, Error)]
enum RefundBuildError {
    #[error(transparent)]
    Submit(#[from] TransactionSubmitError),
    #[error("refund would issue no outputs")]
    NoOutputs,
}

impl State for InputStateMachine {
    type ModuleContext = MintClientContext;

    fn transitions(
        &self,
        context: &Self::ModuleContext,
        global_context: &DynGlobalClientContext,
    ) -> Vec<StateTransition<Self>> {
        let gc = global_context.clone();
        let context = context.clone();

        match &self.state {
            InputSMState::Pending => vec![StateTransition::new(
                Self::await_pending_transaction(gc, self.common.txid),
                move |_dbtx, result, mut old_state: Self| {
                    Box::pin(async move {
                        old_state.state = if result.is_ok() {
                            InputSMState::Success
                        } else if !old_state.common.spendable_notes.is_empty() {
                            InputSMState::RefundingBundle
                        } else {
                            InputSMState::RefundRejected
                        };
                        old_state
                    })
                },
            )],
            InputSMState::Refunding(range) => vec![StateTransition::new(
                Self::await_refund(context, gc.clone(), self.common.operation_id, *range),
                move |dbtx, result, old_state| {
                    Box::pin(Self::transition_refund(gc.clone(), dbtx, result, old_state))
                },
            )],
            InputSMState::RefundingBundle | InputSMState::RefundingSingle => {
                let common = self.common.clone();
                // Distinguish a singleton child from its parent's bundle attempt.
                let single = matches!(self.state, InputSMState::RefundingSingle);
                let trigger_gc = gc.clone();
                vec![StateTransition::new(
                    async move {
                        match Self::submit_refund(&context, &common, single).await {
                            Some(range) => {
                                Self::await_refund(context, trigger_gc, common.operation_id, range)
                                    .await
                            }
                            None => RefundOutcome::SkippedNoOutputs,
                        }
                    },
                    move |dbtx, result, old_state| {
                        Box::pin(Self::transition_refund(gc.clone(), dbtx, result, old_state))
                    },
                )]
            }
            InputSMState::Success
            | InputSMState::Refunded(_)
            | InputSMState::RefundRejected
            | InputSMState::RefundingPerNote
            | InputSMState::RefundOutputFailed(_)
            | InputSMState::RefundSkippedNoOutputs => vec![],
        }
    }

    fn operation_id(&self) -> OperationId {
        self.common.operation_id
    }
}

/// What became of the notes of a rejected transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recovery {
    /// The refund of at least one note is still running.
    Pending,
    /// What was refunded, or `None` if that cannot be told.
    Settled(Option<RefundTotals>),
}

/// The sums over all accepted refund transactions of a recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RefundTotals {
    face_value: Amount,
    /// The value of the notes the transactions issued and of the notes of this
    /// wallet that they spent along with the refunded ones. `None` if another
    /// module issued the notes.
    issued_and_funded: Option<(Amount, Amount)>,
}

impl RefundTotals {
    const ZERO: Self = Self {
        face_value: Amount::ZERO,
        issued_and_funded: Some((Amount::ZERO, Amount::ZERO)),
    };

    /// The net amount is only worked out here, from the totals. A single refund
    /// can cost more than it adds.
    pub(crate) fn recovered_amount(self) -> RecoveredAmount {
        RecoveredAmount {
            face_value: self.face_value,
            net_amount: self
                .issued_and_funded
                .and_then(|(issued, funded)| issued.checked_sub(funded)),
        }
    }
}

impl Recovery {
    /// Read the recovery of `notes`, which were inputs of the rejected `txid`,
    /// off the state machines of the operation.
    ///
    /// Both lists have to be from the same database transaction. A state
    /// machine that moves on in between could be in neither.
    pub(crate) fn from_states(
        txid: TransactionId,
        notes: &[SpendableNote],
        active: &[MintClientStateMachines],
        inactive: &[MintClientStateMachines],
    ) -> Self {
        let own_states = |states: &[MintClientStateMachines]| {
            states
                .iter()
                .filter_map(|state| match state {
                    MintClientStateMachines::Input(sm)
                        if sm.common.txid == txid && sm.common.spendable_notes == notes =>
                    {
                        Some(sm.state.clone())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let past_states = own_states(inactive);

        for state in &past_states {
            match state {
                InputSMState::Refunded(range) => {
                    let face_value = notes.iter().map(SpendableNote::amount).sum();
                    return Self::Settled(Some(RefundTotals {
                        face_value,
                        issued_and_funded: issued_and_funded(*range, active, inactive),
                    }));
                }
                InputSMState::RefundRejected | InputSMState::RefundSkippedNoOutputs => {
                    return Self::Settled(Some(RefundTotals::ZERO));
                }
                // The notes are consumed, but only some of the new ones may
                // have made it into the wallet.
                InputSMState::RefundOutputFailed(_) => return Self::Settled(None),
                InputSMState::RefundingPerNote => {
                    return notes
                        .iter()
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .map(|note| {
                            Self::from_states(txid, std::slice::from_ref(note), active, inactive)
                        })
                        .fold(Self::Settled(Some(RefundTotals::ZERO)), Self::and);
                }
                InputSMState::Pending
                | InputSMState::Success
                | InputSMState::Refunding(_)
                | InputSMState::RefundingBundle
                | InputSMState::RefundingSingle => {}
            }
        }

        // This used to be a final state, so nothing will ever follow it.
        if own_states(active).is_empty()
            && past_states
                .iter()
                .any(|state| matches!(state, InputSMState::Refunding(_)))
        {
            return Self::Settled(None);
        }

        Self::Pending
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Settled(a), Self::Settled(b)) => Self::Settled(a.zip(b).map(|(a, b)| {
                RefundTotals {
                    face_value: a.face_value + b.face_value,
                    issued_and_funded: a
                        .issued_and_funded
                        .zip(b.issued_and_funded)
                        .map(|(a, b)| (a.0 + b.0, a.1 + b.1)),
                }
            })),
            _ => Self::Pending,
        }
    }
}

/// The value of the notes that an accepted refund transaction issued, and of
/// the notes of this wallet that it spent along with the refunded ones. `None`
/// if the notes were issued by another module.
fn issued_and_funded(
    range: OutPointRange,
    active: &[MintClientStateMachines],
    inactive: &[MintClientStateMachines],
) -> Option<(Amount, Amount)> {
    // A state machine is listed once for every state it was in
    let mut issued = HashSet::new();
    let mut funded = HashSet::new();

    for state in active.iter().chain(inactive) {
        match state {
            MintClientStateMachines::Output(sm)
                if sm.common.range.map(|r| r.txid()) == Some(range.txid()) =>
            {
                issued.extend(&sm.common.issuance_requests);
            }
            MintClientStateMachines::Input(sm) if sm.common.txid == range.txid() => {
                funded.extend(&sm.common.spendable_notes);
            }
            _ => {}
        }
    }

    if issued.len() != range.count() {
        return None;
    }

    let issued = issued
        .into_iter()
        .map(|request| request.denomination.amount())
        .sum::<Amount>();
    let funded = funded.into_iter().map(SpendableNote::amount).sum();

    Some((issued, funded))
}

impl InputStateMachine {
    async fn await_pending_transaction(
        global_context: DynGlobalClientContext,
        txid: TransactionId,
    ) -> Result<(), String> {
        global_context.await_tx_accepted(txid).await
    }

    async fn submit_refund(
        context: &MintClientContext,
        common: &InputSMCommon,
        single: bool,
    ) -> Option<OutPointRange> {
        // A transaction can contain multiple input bundles from this module.
        // Hash the full immutable common state, not just the transaction ID.
        let key = RefundAttemptKey(OperationId::from_encodable(&(common.clone(), single)));
        loop {
            let result = record_refund(context.client_ctx.module_db(), &key, |dbtx| {
                let context = context.clone();
                let common = common.clone();
                Box::pin(async move {
                    let inputs = common
                        .spendable_notes
                        .iter()
                        .map(|note| ClientInput::<MintInput> {
                            input: MintInput::new_v0(note.note()),
                            keys: vec![note.keypair],
                            amounts: Amounts::new_custom(context.amount_unit, note.amount()),
                        })
                        .collect();
                    context
                        .client_ctx
                        .claim_inputs(
                            dbtx,
                            ClientInputBundle::new_no_sm(inputs),
                            common.operation_id,
                        )
                        .await
                })
            })
            .await;
            match result {
                Ok(range) => return Some(range),
                Err(AutocommitError::ClosureError {
                    error: RefundBuildError::NoOutputs,
                    ..
                }) => return None,
                Err(error) => {
                    // claim_inputs can remove funding notes before failing. It
                    // MUST own this rollback boundary, not use the executor's
                    // infallible transition transaction. No submission or
                    // idempotency record survives a failed construction.
                    warn!(
                        operation_id = ?common.operation_id,
                        error = %error.fmt_compact(),
                        "Refund construction failed; retaining notes for retry"
                    );
                    sleep(Duration::from_secs(60)).await;
                }
            }
        }
    }

    async fn await_refund(
        context: MintClientContext,
        global_context: DynGlobalClientContext,
        operation_id: OperationId,
        range: OutPointRange,
    ) -> RefundOutcome {
        await_refund_outcome(
            range,
            global_context.await_tx_accepted(range.txid()),
            context.client_ctx.await_primary_module_outputs_for_unit(
                operation_id,
                context.amount_unit,
                range.into_iter().collect(),
            ),
        )
        .await
    }

    fn singleton_refunds(&self) -> Vec<Self> {
        // Duplicate notes in an external bundle must not create duplicate
        // executor states. Each distinct note gets at most one final attempt.
        let mut seen = HashSet::new();
        self.common
            .spendable_notes
            .iter()
            .filter(|note| seen.insert((*note).clone()))
            .map(|note| Self {
                common: InputSMCommon {
                    spendable_notes: vec![note.clone()],
                    ..self.common.clone()
                },
                state: InputSMState::RefundingSingle,
            })
            .collect()
    }

    async fn transition_refund(
        global_context: DynGlobalClientContext,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        outcome: RefundOutcome,
        old_state: InputStateMachine,
    ) -> InputStateMachine {
        let (new_state, children) = old_state.refund_result(outcome);
        for child in children {
            match global_context
                .add_state_machine(dbtx, MintClientStateMachines::Input(child))
                .await
            {
                // Overlapping bundles in the same transaction can delegate the
                // same singleton. The existing child already owns its recovery.
                Ok(()) | Err(AddStateMachinesError::StateAlreadyExists) => {}
                Err(error) => panic!("Cannot add singleton refund state machine: {error}"),
            }
        }
        new_state
    }

    fn refund_result(mut self, outcome: RefundOutcome) -> (Self, Vec<Self>) {
        let mut children = vec![];
        self.state = match outcome {
            RefundOutcome::Refunded(range) => InputSMState::Refunded(range),
            RefundOutcome::OutputFailed(range) => InputSMState::RefundOutputFailed(range),
            RefundOutcome::SkippedNoOutputs => InputSMState::RefundSkippedNoOutputs,
            RefundOutcome::Rejected
                if self.common.spendable_notes.len() > 1
                    && !matches!(self.state, InputSMState::RefundingSingle) =>
            {
                children = self.singleton_refunds();
                InputSMState::RefundingPerNote
            }
            RefundOutcome::Rejected => InputSMState::RefundRejected,
        };
        (self, children)
    }
}

/// Own the rollback boundary and commit the idempotency record with submission.
/// A canceled/restarted trigger can safely call this again before its executor
/// transition commits.
async fn record_refund<F>(
    database: &Database,
    key: &RefundAttemptKey,
    claim: F,
) -> Result<OutPointRange, AutocommitError<RefundBuildError>>
where
    F: for<'a, 'b> Fn(
            &'a mut DatabaseTransaction<'b>,
        ) -> BoxFuture<'a, Result<OutPointRange, TransactionSubmitError>>
        + MaybeSend
        + MaybeSync,
{
    database
        .autocommit(
            |dbtx, _| {
                let claim = &claim;
                Box::pin(async move {
                    if let Some(range) = dbtx.get_value(key).await {
                        return Ok(range);
                    }
                    let range = claim(dbtx).await?;
                    // Acceptance with no outputs consumes the original notes
                    // without returning any. Roll back the entire submission,
                    // including any funding-note changes.
                    if range.count() == 0 {
                        return Err(RefundBuildError::NoOutputs);
                    }
                    dbtx.insert_new_entry(key, &range).await;
                    Ok(range)
                })
            },
            Some(100),
        )
        .await
}

async fn await_refund_outcome(
    range: OutPointRange,
    accepted: impl Future<Output = Result<(), String>>,
    outputs: impl Future<Output = Result<(), TransactionSubmitError>>,
) -> RefundOutcome {
    if accepted.await.is_err() {
        RefundOutcome::Rejected
    } else if range.count() != 0 && outputs.await.is_ok() {
        RefundOutcome::Refunded(range)
    } else {
        RefundOutcome::OutputFailed(range)
    }
}

#[cfg(test)]
mod tests;
