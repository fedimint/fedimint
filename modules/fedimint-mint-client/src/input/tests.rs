use std::collections::VecDeque;
use std::sync::Mutex;

use bls12_381::G1Affine;
use fedimint_api_client::api::{DynGlobalApi, DynModuleApi};
use fedimint_client_module::error::{
    ClientModuleError, InsufficientBalanceError, TransactionSubmitError,
};
use fedimint_client_module::module::OutPointRange;
use fedimint_client_module::sm::ClientSMDatabaseTransaction;
use fedimint_client_module::transaction::TxSubmissionStatesSM;
use fedimint_client_module::{
    AddStateMachinesResult, DynGlobalClientContext, IGlobalClientContext,
    InstancelessDynClientInputBundle, InstancelessDynClientOutputBundle,
};
use fedimint_core::config::ClientConfig;
use fedimint_core::core::{Account, ModuleInstanceId, ModuleKind, OperationId};
use fedimint_core::db::Database;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::module::ApiVersion;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::secp256k1::{Keypair, SECP256K1, rand};
use fedimint_core::util::BoxStream;
use fedimint_core::{
    Amount, BitcoinHash as _, IdxRange, TransactionId, apply, async_trait_maybe_send,
};
use fedimint_eventlog::{EventKind, EventPersistence};
use tbs::Signature;

use super::{
    MintInputCommon, MintInputStateMachine, MintInputStateRefundedBundle,
    MintInputStateRefundedPerNote, MintInputStates,
};
use crate::SpendableNote;

type ClaimResult = Result<OutPointRange, TransactionSubmitError>;

/// Answers every claim with the next of these results
#[derive(Debug)]
struct FakeClaims(Mutex<VecDeque<ClaimResult>>);

#[apply(async_trait_maybe_send!)]
impl IGlobalClientContext for FakeClaims {
    async fn claim_inputs_dyn(
        &self,
        _dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        _inputs: InstancelessDynClientInputBundle,
    ) -> ClaimResult {
        self.0
            .lock()
            .expect("Not poisoned")
            .pop_front()
            .expect("No more claims expected")
    }

    async fn account(&self, _dbtx: &mut ClientSMDatabaseTransaction<'_, '_>) -> Account {
        unimplemented!()
    }

    fn module_api(&self) -> DynModuleApi {
        unimplemented!()
    }

    async fn client_config(&self) -> ClientConfig {
        unimplemented!()
    }

    fn api(&self) -> &DynGlobalApi {
        unimplemented!()
    }

    fn decoders(&self) -> &ModuleDecoderRegistry {
        unimplemented!()
    }

    async fn fund_output_dyn(
        &self,
        _dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        _outputs: InstancelessDynClientOutputBundle,
    ) -> ClaimResult {
        unimplemented!()
    }

    async fn add_state_machine_dyn(
        &self,
        _dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        _sm: Box<fedimint_core::maybe_add_send_sync!(dyn fedimint_client_module::sm::IState)>,
    ) -> AddStateMachinesResult {
        unimplemented!()
    }

    async fn log_event_json(
        &self,
        _dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        _kind: EventKind,
        _module: Option<(ModuleKind, ModuleInstanceId)>,
        _payload: serde_json::Value,
        _persist: EventPersistence,
    ) {
        unimplemented!()
    }

    async fn log_event_json_no_dbtx(
        &self,
        _kind: EventKind,
        _module_kind: Option<ModuleKind>,
        _payload: serde_json::Value,
        _persist: EventPersistence,
    ) {
        unimplemented!()
    }

    async fn transaction_update_stream(&self) -> BoxStream<TxSubmissionStatesSM> {
        unimplemented!()
    }

    async fn core_api_version(&self) -> ApiVersion {
        unimplemented!()
    }
}

fn out_point_range(txid: u8) -> OutPointRange {
    OutPointRange::new(
        TransactionId::from_byte_array([txid; 32]),
        IdxRange::from(0..1),
    )
}

/// Refunds a bundle of one note per claim result. Returns the state before and
/// after, and whether the transition was aborted.
async fn refund_per_note(
    claims: Vec<ClaimResult>,
) -> (MintInputStateMachine, MintInputStateMachine, bool) {
    let note = SpendableNote {
        signature: Signature(G1Affine::generator()),
        spend_key: Keypair::new(SECP256K1, &mut rand::thread_rng()),
    };
    let old_state = MintInputStateMachine {
        common: MintInputCommon {
            operation_id: OperationId::new_random(),
            out_point_range: out_point_range(0),
        },
        state: MintInputStates::RefundedBundle(MintInputStateRefundedBundle {
            refund_txid: TransactionId::from_byte_array([0; 32]),
            spendable_notes: vec![(Amount::from_sats(1), note); claims.len()],
        }),
    };

    let db = Database::new(MemDatabase::new(), ModuleDecoderRegistry::default());
    let mut dbtx = db.begin_transaction_nc().await;
    let mut dbtx = ClientSMDatabaseTransaction::new(&mut dbtx, 0);

    let new_state = MintInputStateRefundedBundle::refund(
        &mut dbtx,
        old_state.clone(),
        DynGlobalClientContext::from(FakeClaims(Mutex::new(claims.into()))),
    )
    .await;

    (old_state, new_state, dbtx.abort_reason().is_some())
}

#[tokio::test]
async fn a_note_below_the_refund_fee_does_not_hold_up_the_others() {
    let (_, new_state, aborted) = refund_per_note(vec![
        Ok(out_point_range(1)),
        Err(TransactionSubmitError::InsufficientFunds(
            InsufficientBalanceError {
                requested_amount: Amount::from_msats(1),
                total_amount: Amount::ZERO,
            },
        )),
        Ok(out_point_range(2)),
    ])
    .await;

    assert!(!aborted);
    assert_eq!(
        new_state.state,
        MintInputStates::RefundedPerNote(MintInputStateRefundedPerNote {
            refund_txids: vec![out_point_range(1).txid(), out_point_range(2).txid()],
        })
    );
}

#[tokio::test]
async fn a_note_whose_refund_failed_is_not_given_up() {
    let (old_state, new_state, aborted) = refund_per_note(vec![
        Ok(out_point_range(1)),
        Err(TransactionSubmitError::PrimaryModule(
            ClientModuleError::other("Failed"),
        )),
    ])
    .await;

    assert!(aborted);
    assert_eq!(new_state, old_state);
}
