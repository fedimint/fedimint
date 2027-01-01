use std::slice;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use bitcoin_hashes::Hash;
use fedimint_client_module::error::TransactionSubmitError;
use fedimint_core::core::{Account, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::secp256k1::{Keypair, SECP256K1, SecretKey};
use fedimint_core::{Amount, IdxRange, OutPointRange, TransactionId};
use fedimint_mintv2_common::Denomination;

use super::{
    InputSMCommon, InputSMState, InputStateMachine, Recovery, RefundOutcome, RefundTotals,
    await_refund_outcome, record_refund,
};
use crate::client_db::{RefundAttemptKey, SpendableNoteKey};
use crate::issuance::NoteIssuanceRequest;
use crate::output::{MintOutputStateMachine, OutputSMCommon, OutputSMState};
use crate::{FinalReceiveOperationState, MintClientStateMachines, RecoveredAmount, SpendableNote};

fn note(seed: u8) -> SpendableNote {
    SpendableNote {
        denomination: Denomination(10),
        keypair: Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[seed; 32]).unwrap()),
        signature: tbs::Signature(bls12_381::G1Affine::generator()),
    }
}

fn input(notes: Vec<SpendableNote>) -> InputStateMachine {
    InputStateMachine {
        common: InputSMCommon {
            operation_id: OperationId([1; 32]),
            txid: TransactionId::from_byte_array([2; 32]),
            spendable_notes: notes,
        },
        state: InputSMState::RefundingBundle,
    }
}

fn range() -> OutPointRange {
    OutPointRange::new(
        TransactionId::from_byte_array([3; 32]),
        IdxRange::from(0..1),
    )
}

// Frozen pre-fix layouts: these fixtures cover the payload embedded in both
// active and inactive executor records, including nonempty recovery material.
#[derive(Encodable)]
struct OldInputStateMachine {
    common: OldInputSMCommon,
    state: OldInputSMState,
}

#[derive(Encodable)]
struct OldInputSMCommon {
    operation_id: OperationId,
    txid: TransactionId,
    spendable_notes: Vec<SpendableNote>,
}

#[derive(Encodable)]
enum OldInputSMState {
    Pending,
    Success,
    Refunding(OutPointRange),
}

#[test]
fn previous_input_states_decode_unchanged() {
    for (old_state, state) in [
        (OldInputSMState::Pending, InputSMState::Pending),
        (OldInputSMState::Success, InputSMState::Success),
        (
            OldInputSMState::Refunding(range()),
            InputSMState::Refunding(range()),
        ),
    ] {
        let mut expected = input(vec![note(1), note(2)]);
        expected.state = state;
        let old = OldInputStateMachine {
            common: OldInputSMCommon {
                operation_id: expected.common.operation_id,
                txid: expected.common.txid,
                spendable_notes: expected.common.spendable_notes.clone(),
            },
            state: old_state,
        };
        let bytes = old.consensus_encode_to_vec();
        let decoded =
            InputStateMachine::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default())
                .unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.consensus_encode_to_vec(), bytes);
    }
}

#[test]
fn mixed_bundle_recovers_live_notes_without_retrying_spent_notes() {
    let original = input(vec![note(1), note(2)]);
    let (parent, children) = original.refund_result(RefundOutcome::Rejected);
    assert_eq!(parent.state, InputSMState::RefundingPerNote);
    assert_eq!(children.len(), 2);

    // Model the federation rejecting the already-spent singleton and accepting
    // the live singleton. Neither result can construct another refund.
    let (spent, retries) = children[0].clone().refund_result(RefundOutcome::Rejected);
    assert_eq!(spent.state, InputSMState::RefundRejected);
    assert!(retries.is_empty());
    assert_eq!(spent.common.spendable_notes, vec![note(1)]);
    let (live, retries) = children[1]
        .clone()
        .refund_result(RefundOutcome::Refunded(range()));
    assert_eq!(live.state, InputSMState::Refunded(range()));
    assert!(retries.is_empty());
}

#[test]
fn invalid_singleton_is_not_resubmitted() {
    let (state, retries) = input(vec![note(1)]).refund_result(RefundOutcome::Rejected);
    assert_eq!(state.state, InputSMState::RefundRejected);
    assert!(retries.is_empty());
    assert_eq!(state.common.spendable_notes, vec![note(1)]);
}

#[test]
fn duplicate_notes_spawn_one_child_and_refund_attempts_are_bounded() {
    let (parent, children) =
        input(vec![note(1), note(1), note(2)]).refund_result(RefundOutcome::Rejected);
    assert_eq!(parent.state, InputSMState::RefundingPerNote);
    assert_eq!(children.len(), 2);
    for child in children {
        let (_, retries) = child.refund_result(RefundOutcome::Rejected);
        assert!(retries.is_empty());
    }
}

#[tokio::test]
async fn accepted_refund_waits_for_output_storage() {
    let (send, receive) = tokio::sync::oneshot::channel::<()>();
    let outcome = await_refund_outcome(range(), async { Ok(()) }, async {
        receive.await.unwrap();
        Ok(())
    });
    tokio::pin!(outcome);
    assert!(futures::poll!(&mut outcome).is_pending());
    send.send(()).unwrap();
    assert_eq!(outcome.await, RefundOutcome::Refunded(range()));
}

#[tokio::test]
async fn rejected_refund_does_not_wait_for_nonexistent_outputs() {
    assert_eq!(
        await_refund_outcome(range(), async { Err("spent".to_owned()) }, async {
            panic!("Rejected transaction has no outputs")
        },)
        .await,
        RefundOutcome::Rejected
    );
}

#[tokio::test]
async fn failed_issuance_never_retries_consumed_inputs() {
    let outcome = await_refund_outcome(range(), async { Ok(()) }, async {
        Err(TransactionSubmitError::TransactionTooLarge { size: 2, max: 1 })
    })
    .await;
    let (state, retries) = input(vec![note(1), note(2)]).refund_result(outcome);
    assert_eq!(state.state, InputSMState::RefundOutputFailed(range()));
    assert!(retries.is_empty());
}

#[tokio::test]
async fn accepted_legacy_refund_without_outputs_is_not_reported_as_refunded() {
    let empty_range = OutPointRange::new(range().txid(), IdxRange::from(0..0));
    let outcome = await_refund_outcome(empty_range, async { Ok(()) }, async { Ok(()) }).await;
    let (state, retries) = input(vec![note(1)]).refund_result(outcome);
    assert_eq!(state.state, InputSMState::RefundOutputFailed(empty_range));
    assert!(retries.is_empty());
}

#[tokio::test]
async fn construction_failure_rolls_back_and_restart_reuses_submission() {
    let db = Database::new(MemDatabase::new(), ModuleDecoderRegistry::default());
    let funding_note = SpendableNoteKey(Account::Primary, note(1).into());
    let key = RefundAttemptKey(OperationId([42; 32]));
    let mut dbtx = db.begin_transaction().await;
    dbtx.insert_new_entry(&funding_note, &()).await;
    dbtx.commit_tx().await;

    let result = record_refund(&db, &key, |dbtx| {
        let funding_note = funding_note.clone();
        Box::pin(async move {
            // Simulate primary-module funding selection mutating the database
            // before a later transaction finalization failure.
            dbtx.remove_entry(&funding_note).await.unwrap();
            Err(TransactionSubmitError::TransactionTooLarge { size: 2, max: 1 })
        })
    })
    .await;
    assert!(result.is_err());
    let mut dbtx = db.begin_transaction_nc().await;
    assert!(dbtx.get_value(&funding_note).await.is_some());
    assert!(dbtx.get_value(&key).await.is_none());
    drop(dbtx);

    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let calls = calls.clone();
        assert_eq!(
            record_refund(&db, &key, |dbtx| {
                let calls = calls.clone();
                let funding_note = funding_note.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    dbtx.remove_entry(&funding_note).await.unwrap();
                    Ok(range())
                })
            })
            .await
            .unwrap(),
            range()
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        db.begin_transaction_nc()
            .await
            .get_value(&funding_note)
            .await
            .is_none()
    );
}

fn in_state(notes: Vec<SpendableNote>, state: InputSMState) -> MintClientStateMachines {
    MintClientStateMachines::Input(InputStateMachine {
        state,
        ..input(notes)
    })
}

fn issued(range: OutPointRange, denomination: Denomination) -> MintClientStateMachines {
    let seed = denomination.0;
    MintClientStateMachines::Output(MintOutputStateMachine {
        common: OutputSMCommon {
            operation_id: OperationId([1; 32]),
            range: Some(range),
            issuance_requests: vec![NoteIssuanceRequest {
                denomination,
                tweak: [seed; 16],
                keypair: note(seed).keypair,
                blinding_key: tbs::BlindingKey(bls12_381::Scalar::from(u64::from(seed))),
            }],
        },
        state: OutputSMState::Success,
    })
}

fn recovery(
    notes: &[SpendableNote],
    active: &[MintClientStateMachines],
    inactive: &[MintClientStateMachines],
) -> Poll<Option<RecoveredAmount>> {
    let txid = TransactionId::from_byte_array([2; 32]);
    match Recovery::from_states(txid, notes, active, inactive) {
        Recovery::Pending => Poll::Pending,
        Recovery::Settled(totals) => Poll::Ready(totals.map(RefundTotals::recovered_amount)),
    }
}

fn settled(face_value: Amount, net_amount: Option<Amount>) -> Poll<Option<RecoveredAmount>> {
    Poll::Ready(Some(RecoveredAmount {
        face_value,
        net_amount,
    }))
}

#[test]
fn recovery_is_pending_until_every_note_has_settled() {
    let bundle = [note(1), note(2)];
    let refunding = in_state(bundle.to_vec(), InputSMState::RefundingBundle);

    assert_eq!(
        recovery(&bundle, slice::from_ref(&refunding), &[]),
        Poll::Pending
    );

    // Neither the parent nor the first child tells the amount
    let mut inactive = vec![
        refunding,
        in_state(bundle.to_vec(), InputSMState::RefundingPerNote),
        in_state(vec![note(1)], InputSMState::RefundingSingle),
        in_state(vec![note(1)], InputSMState::Refunded(range())),
        issued(range(), Denomination(9)),
    ];
    let active = in_state(vec![note(2)], InputSMState::RefundingSingle);
    assert_eq!(recovery(&bundle, &[active], &inactive), Poll::Pending);

    let expected = settled(note(1).amount(), Some(Denomination(9).amount()));
    inactive.push(in_state(vec![note(2)], InputSMState::RefundRejected));
    assert_eq!(recovery(&bundle, &[], &inactive), expected);

    // The same note counts only once
    let repeated = [note(1), note(1), note(2)];
    inactive.push(in_state(repeated.to_vec(), InputSMState::RefundingPerNote));
    assert_eq!(recovery(&repeated, &[], &inactive), expected);
}

#[test]
fn recovery_ignores_other_inputs_of_the_transaction() {
    // The wallet's own notes that helped to fund the transaction
    let own = in_state(vec![note(3)], InputSMState::Refunded(range()));
    let received = in_state(vec![note(1)], InputSMState::RefundRejected);

    assert_eq!(
        recovery(&[note(1)], &[], slice::from_ref(&own)),
        Poll::Pending
    );
    assert_eq!(
        recovery(&[note(1)], &[], &[own, received]),
        settled(Amount::ZERO, Some(Amount::ZERO))
    );
}

#[test]
fn net_amount_leaves_out_other_notes_of_the_wallet() {
    let refunded = in_state(vec![note(1)], InputSMState::Refunded(range()));
    // The refund spent a note of the wallet too, which is listed once for each
    // state its state machine was in
    let own = |state| {
        MintClientStateMachines::Input(InputStateMachine {
            common: InputSMCommon {
                txid: range().txid(),
                ..input(vec![note(3)]).common
            },
            state,
        })
    };
    let states = |issued_note| {
        vec![
            refunded.clone(),
            own(InputSMState::Pending),
            own(InputSMState::Success),
            issued(range(), issued_note),
        ]
    };
    let face_value = note(1).amount();

    assert_eq!(
        recovery(&[note(1)], &[], &states(Denomination(11))),
        settled(
            face_value,
            Some(Denomination(11).amount() - note(3).amount())
        )
    );
    // The wallet has less than before
    assert_eq!(
        recovery(&[note(1)], &[], &states(Denomination(9))),
        settled(face_value, None)
    );
    // The new notes are not known to this module
    assert_eq!(
        recovery(&[note(1)], &[], &[refunded]),
        settled(face_value, None)
    );
}

#[test]
fn net_amount_is_known_if_only_one_of_the_refunds_costs_more_than_it_adds() {
    let bundle = [note(1), note(2)];
    let other_range = OutPointRange::new(
        TransactionId::from_byte_array([4; 32]),
        IdxRange::from(0..1),
    );
    let own = MintClientStateMachines::Input(InputStateMachine {
        common: InputSMCommon {
            txid: other_range.txid(),
            ..input(vec![note(3)]).common
        },
        state: InputSMState::Success,
    });
    let states = [
        in_state(bundle.to_vec(), InputSMState::RefundingPerNote),
        in_state(vec![note(1)], InputSMState::Refunded(range())),
        issued(range(), Denomination(10)),
        // This one spends a note of 1024 msat of the wallet and issues 512 msat
        in_state(vec![note(2)], InputSMState::Refunded(other_range)),
        own,
        issued(other_range, Denomination(9)),
    ];

    assert_eq!(
        recovery(&bundle, &[], &states),
        settled(
            note(1).amount() + note(2).amount(),
            Some(Denomination(9).amount())
        )
    );
}

#[test]
fn recovery_does_not_report_an_unknown_amount_as_zero() {
    let bundle = [note(1), note(2)];
    let output_failed = [
        in_state(bundle.to_vec(), InputSMState::RefundingPerNote),
        in_state(vec![note(1)], InputSMState::RefundOutputFailed(range())),
        in_state(vec![note(2)], InputSMState::RefundRejected),
    ];
    assert_eq!(recovery(&bundle, &[], &output_failed), Poll::Ready(None));

    // Older versions stopped tracking the refund once it was submitted
    let legacy = in_state(bundle.to_vec(), InputSMState::Refunding(range()));
    assert_eq!(
        recovery(&bundle, &[], slice::from_ref(&legacy)),
        Poll::Ready(None)
    );
    assert_eq!(recovery(&bundle, &[legacy], &[]), Poll::Pending);
}

#[test]
fn outcomes_cached_without_the_recovered_amount_are_rebuilt() {
    // An outcome that fails to decode is rebuilt from the state machines
    assert!(serde_json::from_str::<FinalReceiveOperationState>("\"Rejected\"").is_err());
    assert_eq!(
        serde_json::from_str::<FinalReceiveOperationState>("\"Success\"").unwrap(),
        FinalReceiveOperationState::Success
    );
}

#[test]
fn unknown_recovery_is_serialized_differently_from_zero() {
    for (recovered, json) in [
        (None, serde_json::json!({"Rejected": {"recovered": null}})),
        (
            Some(RecoveredAmount::ZERO),
            serde_json::json!({"Rejected": {"recovered": {"face_value": 0, "net_amount": 0}}}),
        ),
    ] {
        let state = FinalReceiveOperationState::Rejected { recovered };
        assert_eq!(serde_json::to_value(&state).unwrap(), json);
    }
}
