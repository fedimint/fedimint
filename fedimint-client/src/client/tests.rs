use std::collections::BTreeMap;
use std::future::{Future, pending};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use bitcoin::key::Secp256k1;
use fedimint_api_client::api::global_api::with_request_hook::ApiRequestHook;
use fedimint_api_client::api::{ApiVersionSet, DynGlobalApi};
use fedimint_client_module::OperationId;
use fedimint_client_module::error::{
    ClientModuleError, OperationNotFoundError, TransactionSubmitError,
};
use fedimint_client_module::meta::LegacyMetaSource;
use fedimint_client_module::module::recovery::RecoveryProgress;
use fedimint_client_module::module::{ClientModuleRegistry, FinalClientIface};
use fedimint_client_module::transaction::TransactionBuilder;
use fedimint_connectors::ConnectorRegistry;
use fedimint_core::config::{
    ClientConfig, ClientModuleConfig, GlobalClientConfig, ModuleInitRegistry,
};
use fedimint_core::core::{Account, ModuleInstanceId, ModuleKind};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped as _};
use fedimint_core::encoding::DynRawFallback;
use fedimint_core::module::registry::{ModuleDecoderRegistry, ModuleRegistry};
use fedimint_core::module::{
    AmountUnit, Amounts, ApiVersion, CoreConsensusVersion, ModuleConsensusVersion, MultiApiVersion,
    SupportedApiVersionsSummary, SupportedCoreApiVersions, SupportedModuleApiVersions,
};
use fedimint_core::runtime::timeout;
use fedimint_core::task::TaskGroup;
use fedimint_core::{Amount, NumPeers, PeerId};
use fedimint_derive_secret::DerivableSecret;
use futures::task::noop_waker_ref;
use futures::{StreamExt as _, poll};
use tokio::select;
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::yield_now;

use super::{Client, ModuleRecoveryFactory, ModuleRecoveryFuture, RecoveryStatus};
use crate::ClientHandle;
use crate::db::{
    CachedApiVersionSet, CachedApiVersionSetKey, ClientModuleRecovery, PeerLastApiVersionsSummary,
    PeerLastApiVersionsSummaryKey,
};
use crate::error::RecoveryError;
use crate::meta::MetaService;
use crate::oplog::OperationLog;
use crate::sm::executor::Executor;
use crate::sm::notifier::Notifier;

const FAILING_MODULE_INSTANCE_ID: ModuleInstanceId = 1;
const RECOVERING_MODULE_INSTANCE_ID: ModuleInstanceId = 2;
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// The failure the failing module's recovery reports. A type of its own, so
/// the assertions can tell it apart from any failure the client produces.
#[derive(Debug, thiserror::Error)]
#[error("module recovery went wrong")]
struct RecoveryFailure;

/// Whether `error` is the [`RecoveryFailure`] the failing module reported.
fn is_recovery_failure(error: &ClientModuleError) -> bool {
    matches!(error, ClientModuleError::Other(source) if source.is::<RecoveryFailure>())
}

struct ModuleRecoveries {
    task: Pin<Box<dyn Future<Output = ()>>>,
    status_receiver: watch::Receiver<BTreeMap<ModuleInstanceId, RecoveryStatus>>,
}

/// A recovery whose only attempt is `recovery`, for tests that never retry it.
fn single_attempt(
    recovery: ModuleRecoveryFuture,
    progress_receiver: watch::Receiver<RecoveryProgress>,
) -> ModuleRecoveryFactory {
    let mut attempt = Some((recovery, progress_receiver));
    Box::new(move |_progress: RecoveryProgress| {
        attempt.take().expect("Recovery must not be retried")
    })
}

fn run_module_recoveries() -> ModuleRecoveries {
    let initial_progress = RecoveryProgress {
        complete: 0,
        total: 10,
    };

    let module_recoveries: BTreeMap<ModuleInstanceId, ModuleRecoveryFuture> = [
        (
            FAILING_MODULE_INSTANCE_ID,
            Box::pin(async { Err(ClientModuleError::other(RecoveryFailure)) })
                as ModuleRecoveryFuture,
        ),
        (
            RECOVERING_MODULE_INSTANCE_ID,
            Box::pin(async { Ok(None) }) as ModuleRecoveryFuture,
        ),
    ]
    .into_iter()
    .collect();

    let (progress_senders, module_recovery_progress_receivers): (Vec<_>, BTreeMap<_, _>) =
        module_recoveries
            .keys()
            .map(|module_instance_id| {
                let (progress_sender, progress_receiver) = watch::channel(initial_progress);
                (progress_sender, (*module_instance_id, progress_receiver))
            })
            .unzip();

    let module_kinds = module_recoveries
        .keys()
        .map(|module_instance_id| (*module_instance_id, ModuleKind::from_static_str("test")))
        .collect();
    let (recovery_sender, recovery_receiver) = watch::channel(
        module_recoveries
            .keys()
            .map(|module_instance_id| {
                (
                    *module_instance_id,
                    RecoveryStatus::InProgress(initial_progress),
                )
            })
            .collect(),
    );
    let (log_ordering_wakeup_tx, _log_ordering_wakeup_rx) = watch::channel(());
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());

    let task = Box::pin(async move {
        // Keep the progress streams open while the failed recovery is parked.
        let _progress_senders = progress_senders;
        Client::run_module_recoveries_task(
            db,
            log_ordering_wakeup_tx,
            recovery_sender,
            module_recoveries
                .into_iter()
                .map(|(module_instance_id, recovery)| {
                    let progress_receiver =
                        module_recovery_progress_receivers[&module_instance_id].clone();
                    (
                        module_instance_id,
                        single_attempt(recovery, progress_receiver),
                    )
                })
                .collect(),
            module_kinds,
            TaskGroup::new().make_handle(),
        )
        .await;
    });

    ModuleRecoveries {
        task,
        status_receiver: recovery_receiver,
    }
}

async fn client_for_recovery_test(
    status_receiver: watch::Receiver<BTreeMap<ModuleInstanceId, RecoveryStatus>>,
    module_kinds: BTreeMap<ModuleInstanceId, ModuleKind>,
) -> Client {
    let modules = module_kinds
        .into_iter()
        .map(|(module_instance_id, kind)| {
            (
                module_instance_id,
                ClientModuleConfig {
                    kind,
                    version: ModuleConsensusVersion::new(0, 0),
                    config: DynRawFallback::Raw {
                        module_instance_id,
                        raw: Vec::new(),
                    },
                },
            )
        })
        .collect();
    let config = ClientConfig {
        global: GlobalClientConfig {
            api_endpoints: BTreeMap::new(),
            broadcast_public_keys: None,
            consensus_version: CoreConsensusVersion::new(0, 0),
            meta: BTreeMap::new(),
        },
        modules,
    };
    let federation_id = config.calculate_federation_id();
    let connectors = ConnectorRegistry::build_from_testing_defaults()
        .bind()
        .await;
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());
    let task_group = TaskGroup::new();
    let (log_ordering_wakeup_tx, _log_ordering_wakeup_rx) = watch::channel(());
    let executor = Executor::builder().build(
        db.clone(),
        Notifier::new(),
        task_group.clone(),
        log_ordering_wakeup_tx.clone(),
    );
    let (_log_event_added_tx, log_event_added_rx) = watch::channel(());
    let (log_event_added_transient_tx, _log_event_added_transient_rx) = broadcast::channel(1);
    let request_hook: ApiRequestHook = Arc::new(|api| api);

    Client {
        final_client: FinalClientIface::default(),
        config: tokio::sync::RwLock::new(config),
        api_secret: None,
        decoders: ModuleDecoderRegistry::default(),
        connectors: connectors.clone(),
        db: db.clone(),
        federation_id,
        federation_config_meta: BTreeMap::new(),
        primary_modules: BTreeMap::new(),
        modules: ClientModuleRegistry::default(),
        module_inits: ModuleInitRegistry::new(),
        executor,
        api: DynGlobalApi::new(connectors, BTreeMap::new(), None),
        root_secret: DerivableSecret::new_root(&[0; 32], &[0; 32]),
        operation_log: OperationLog::new(db),
        secp_ctx: Secp256k1::new(),
        meta_service: MetaService::new(LegacyMetaSource::default()),
        task_group,
        client_span: Client::make_client_span(federation_id),
        client_recovery_status_receiver: status_receiver,
        log_ordering_wakeup_tx,
        log_event_added_rx,
        log_event_added_transient_tx,
        request_hook,
        iroh_enable_dht: false,
        iroh_enable_next: false,
        user_bitcoind_rpc: None,
        user_bitcoind_rpc_no_chain_id: None,
    }
}

fn recovery_module_kinds() -> BTreeMap<ModuleInstanceId, ModuleKind> {
    [
        (
            FAILING_MODULE_INSTANCE_ID,
            ModuleKind::from_static_str("failing"),
        ),
        (
            RECOVERING_MODULE_INSTANCE_ID,
            ModuleKind::from_static_str("recovering"),
        ),
    ]
    .into_iter()
    .collect()
}

/// The recovery of a single module, driven entirely by the test.
///
/// [`Self::module_progress_sender`] is the module's own progress channel, the
/// one handed to a module as `ClientModuleRecoverArgs::progress_tx`. Sending on
/// it directly is exactly what a module bypassing `update_recovery_progress`
/// does, so it is how a test forges a progress the sanctioned API would drop.
struct SingleModuleRecovery {
    task: Pin<Box<dyn Future<Output = ()>>>,
    db: Database,
    module_progress_sender: watch::Sender<RecoveryProgress>,
    status_receiver: watch::Receiver<BTreeMap<ModuleInstanceId, RecoveryStatus>>,
}

fn run_single_module_recovery(
    initial_progress: RecoveryProgress,
    recovery: ModuleRecoveryFuture,
) -> SingleModuleRecovery {
    let (module_progress_sender, module_progress_receiver) = watch::channel(initial_progress);
    let (recovery_sender, status_receiver) = watch::channel(
        [(
            FAILING_MODULE_INSTANCE_ID,
            RecoveryStatus::InProgress(initial_progress),
        )]
        .into_iter()
        .collect(),
    );
    let (log_ordering_wakeup_tx, _log_ordering_wakeup_rx) = watch::channel(());
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());

    let task = Box::pin(Client::run_module_recoveries_task(
        db.clone(),
        log_ordering_wakeup_tx,
        recovery_sender,
        [(
            FAILING_MODULE_INSTANCE_ID,
            single_attempt(recovery, module_progress_receiver),
        )]
        .into_iter()
        .collect(),
        [(
            FAILING_MODULE_INSTANCE_ID,
            ModuleKind::from_static_str("failing"),
        )]
        .into_iter()
        .collect(),
        TaskGroup::new().make_handle(),
    ));

    SingleModuleRecovery {
        task,
        db,
        module_progress_sender,
        status_receiver,
    }
}

/// Poll the recovery task until it has consumed everything available to it.
///
/// The task is never spawned, so the test owns every interleaving: once the
/// task has no more work it stays pending however often it is polled, which
/// makes this a deterministic alternative to waiting for a while.
async fn drive_recovery_task(task: &mut Pin<Box<dyn Future<Output = ()>>>) {
    /// Comfortably above the handful of polls a single update needs to travel
    /// through the merged streams, the database and back out on the status
    /// channel. Polling a task with nothing left to do is free, so erring high
    /// costs nothing.
    const POLLS: usize = 16;

    for _ in 0..POLLS {
        assert!(
            poll!(task.as_mut()).is_pending(),
            "Recovery task must not finish"
        );
        yield_now().await;
    }
}

/// [`RecoveryProgress`] isn't `PartialEq`, so compare it as a tuple.
fn progress_tuple(progress: RecoveryProgress) -> (u32, u32) {
    (progress.complete, progress.total)
}

/// The progress a module's status reports, whichever state it is in.
fn status_progress_tuple(
    statuses: &watch::Receiver<BTreeMap<ModuleInstanceId, RecoveryStatus>>,
    module_instance_id: ModuleInstanceId,
) -> (u32, u32) {
    progress_tuple(statuses.borrow()[&module_instance_id].progress())
}

async fn persisted_recovery_progress(db: &Database) -> Option<RecoveryProgress> {
    db.begin_transaction_nc()
        .await
        .get_value(&ClientModuleRecovery {
            module_instance_id: FAILING_MODULE_INSTANCE_ID,
        })
        .await
        .map(|state| state.progress)
}

/// Asserts that `err` is the terminal failure of `module_instance_id`,
/// carrying the error the module's recovery failed with.
fn assert_module_recovery_failed(err: &RecoveryError, module_instance_id: ModuleInstanceId) {
    match err {
        RecoveryError::Failed {
            module_instance_id: failed,
            source,
        } => {
            assert_eq!(*failed, module_instance_id, "{err:?}");
            assert!(is_recovery_failure(source), "{source:?}");
        }
        other => panic!("Expected a failed module recovery, got {other:?}"),
    }
}

#[tokio::test]
async fn forged_done_recovery_progress_does_not_mask_a_later_failure() {
    // `ClientModuleRecoverArgs::progress_tx` is public, so a module can report a
    // "done" progress the sanctioned `update_recovery_progress` would drop. Such
    // a progress must never be treated as a completed recovery: only the
    // module's recovery future returning `Ok` completes one. Otherwise a failure
    // arriving later could no longer retract the success already reported, and,
    // worse, the persisted done state would make the next client startup skip
    // the recovery altogether.
    let (release_failure, failure_released) = oneshot::channel::<()>();
    let SingleModuleRecovery {
        mut task,
        db,
        module_progress_sender,
        status_receiver,
    } = run_single_module_recovery(
        RecoveryProgress {
            complete: 0,
            total: 10,
        },
        Box::pin(async move {
            // Keep the failure unobservable until the test releases it, so the
            // forged progress is all the recovery task has to go on.
            failure_released
                .await
                .expect("Release channel must stay open");
            Err(ClientModuleError::other(RecoveryFailure))
        }) as ModuleRecoveryFuture,
    );
    let client = client_for_recovery_test(status_receiver.clone(), recovery_module_kinds()).await;

    // Positive control: the seeded progress has to make it all the way through
    // the task first, otherwise the assertions below would also hold for a
    // forged progress that was simply never delivered.
    drive_recovery_task(&mut task).await;
    assert_eq!(
        persisted_recovery_progress(&db).await.map(progress_tuple),
        Some((0, 10)),
        "The seeded progress must reach the recovery task"
    );

    module_progress_sender.send_replace(RecoveryProgress {
        complete: 10,
        total: 10,
    });
    drive_recovery_task(&mut task).await;

    assert_eq!(
        status_progress_tuple(&status_receiver, FAILING_MODULE_INSTANCE_ID),
        (0, 10),
        "A forged done progress must not be broadcast as a completed recovery"
    );
    assert_eq!(
        persisted_recovery_progress(&db).await.map(progress_tuple),
        Some((0, 10)),
        "A forged done progress must not be persisted, or reopening the client would skip the recovery"
    );
    let mut wait_for_all_recoveries = Box::pin(client.wait_for_all_recoveries());
    assert!(
        poll!(wait_for_all_recoveries.as_mut()).is_pending(),
        "A forged done progress must not complete the wait for all recoveries"
    );

    release_failure
        .send(())
        .expect("Recovery future must be waiting for the release");
    let error = timeout(WAIT_TIMEOUT, async {
        select! {
            () = &mut task => panic!("Recovery task must not finish"),
            result = wait_for_all_recoveries => result,
        }
    })
    .await
    .expect("Waiting on a failed module recovery must not block forever")
    .expect_err("A failure after a forged done progress must still be reported as an error");

    assert_module_recovery_failed(&error, FAILING_MODULE_INSTANCE_ID);
}

#[tokio::test]
async fn module_reported_none_recovery_progress_is_only_rejected_when_it_regresses() {
    let SingleModuleRecovery {
        mut task,
        db,
        module_progress_sender,
        status_receiver,
    } = run_single_module_recovery(
        RecoveryProgress::none(),
        Box::pin(pending()) as ModuleRecoveryFuture,
    );

    // A module's progress channel starts at the progress the client seeded it
    // with, so the first update every recovery reports is that seeded value.
    // Rejecting a "none" here would break normal startup.
    drive_recovery_task(&mut task).await;

    // Rejecting is inseparable from warning about a misbehaving module, so
    // seeing the seeded progress persisted covers both.
    assert_eq!(
        persisted_recovery_progress(&db).await.map(progress_tuple),
        Some(progress_tuple(RecoveryProgress::none())),
        "The client-seeded initial none progress must be accepted"
    );

    module_progress_sender.send_replace(RecoveryProgress {
        complete: 3,
        total: 10,
    });
    drive_recovery_task(&mut task).await;

    // Regressing back to "none" would throw away progress already made and
    // persisted, so it is rejected however the module reported it.
    module_progress_sender.send_replace(RecoveryProgress::none());
    drive_recovery_task(&mut task).await;

    assert_eq!(
        status_progress_tuple(&status_receiver, FAILING_MODULE_INSTANCE_ID),
        (3, 10)
    );
    assert_eq!(
        persisted_recovery_progress(&db).await.map(progress_tuple),
        Some((3, 10)),
        "Progress must stay persisted"
    );
}

#[tokio::test]
async fn wait_for_all_recoveries_reports_success_once_every_module_completed() {
    let complete_progress = RecoveryProgress {
        complete: 10,
        total: 10,
    };
    let module_kinds = recovery_module_kinds();
    // Kept alive so the wait has to succeed on the statuses themselves, rather
    // than because the channel is closed.
    let (_status_sender, status_receiver) = watch::channel(
        module_kinds
            .keys()
            .map(|module_instance_id| {
                (
                    *module_instance_id,
                    RecoveryStatus::InProgress(complete_progress),
                )
            })
            .collect(),
    );
    let client = client_for_recovery_test(status_receiver, module_kinds).await;

    timeout(WAIT_TIMEOUT, client.wait_for_all_recoveries())
        .await
        .expect("Completed recoveries must not block the wait")
        .expect("Completed recoveries must be reported as a success");
}

#[tokio::test]
async fn wait_for_all_recoveries_reports_success_without_any_recovering_module() {
    // Kept alive for the same reason as above: nothing is recovering, so the
    // wait has to succeed right away instead of waiting for an update that is
    // never coming.
    let (_status_sender, status_receiver) = watch::channel(BTreeMap::new());
    let client = client_for_recovery_test(status_receiver, recovery_module_kinds()).await;

    timeout(WAIT_TIMEOUT, client.wait_for_all_recoveries())
        .await
        .expect("A client without recoveries must not block the wait")
        .expect("A client without recoveries must be reported as a success");
}

#[tokio::test]
async fn wait_for_all_recoveries_reports_failed_module_recovery() {
    let ModuleRecoveries {
        task,
        status_receiver,
    } = run_module_recoveries();
    let client = client_for_recovery_test(status_receiver, recovery_module_kinds()).await;

    let result = timeout(WAIT_TIMEOUT, async {
        select! {
            () = task => panic!("Recovery task must not finish"),
            result = client.wait_for_all_recoveries() => result,
        }
    })
    .await
    .expect("Waiting on a failed module recovery must not block forever");
    let error = result.expect_err("Failed module recovery must be reported as an error");

    assert_module_recovery_failed(&error, FAILING_MODULE_INSTANCE_ID);
    // Reporting the failure doesn't finish the recovery: the failed module's
    // progress stays pending, which is what the progress-based observers keep
    // reporting.
    assert!(
        client.has_pending_recoveries(),
        "A failed module recovery must keep being reported as pending"
    );

    // A failed module must not silently vanish from the progress stream either:
    // it keeps being reported with the last progress it made.
    let (module_instance_id, progress) = Box::pin(client.subscribe_to_recovery_progress())
        .next()
        .await
        .expect("The progress stream must yield the current progress of every module");
    assert_eq!(module_instance_id, FAILING_MODULE_INSTANCE_ID);
    assert_eq!(
        progress_tuple(progress),
        (0, 10),
        "A failed module must keep being reported with its last progress"
    );
}

#[tokio::test]
async fn wait_for_all_recoveries_reports_a_recovery_task_that_went_away() {
    // The sender lives in the recovery task, so dropping it is what a client
    // shutting down mid-recovery looks like to a waiter. No outcome can be
    // reported anymore, which has to surface as an error rather than a hang or a
    // module failure nobody reported.
    let in_progress = RecoveryProgress {
        complete: 0,
        total: 10,
    };
    let (status_sender, status_receiver) = watch::channel(
        [(
            FAILING_MODULE_INSTANCE_ID,
            RecoveryStatus::InProgress(in_progress),
        )]
        .into_iter()
        .collect(),
    );
    let client = client_for_recovery_test(status_receiver, recovery_module_kinds()).await;

    drop(status_sender);

    let error = timeout(WAIT_TIMEOUT, client.wait_for_all_recoveries())
        .await
        .expect("A recovery task that went away must not block the wait forever")
        .expect_err("An unfinished recovery whose task went away must be reported as an error");

    assert!(
        matches!(error, RecoveryError::ClientStopped),
        "A closed status channel must not be reported as a module failure: {error:?}"
    );
}

#[tokio::test]
async fn wait_for_module_kind_recovery_reports_matching_failure() {
    let ModuleRecoveries {
        task,
        status_receiver,
    } = run_module_recoveries();
    let module_kinds = recovery_module_kinds();
    let failing_kind = module_kinds[&FAILING_MODULE_INSTANCE_ID].clone();
    let client = client_for_recovery_test(status_receiver, module_kinds).await;

    let result = timeout(WAIT_TIMEOUT, async {
        select! {
            () = task => panic!("Recovery task must not finish"),
            result = client.wait_for_module_kind_recovery(failing_kind) => result,
        }
    })
    .await
    .expect("Waiting on a failed module recovery must not block forever");

    result.expect_err("Failure of the requested module kind must be reported");
}

#[tokio::test]
async fn wait_for_module_kind_recovery_ignores_unrelated_failure() {
    let ModuleRecoveries {
        task,
        status_receiver,
    } = run_module_recoveries();
    let module_kinds = recovery_module_kinds();
    let recovering_kind = module_kinds[&RECOVERING_MODULE_INSTANCE_ID].clone();
    let client = client_for_recovery_test(status_receiver, module_kinds).await;

    let result = timeout(WAIT_TIMEOUT, async {
        select! {
            () = task => panic!("Recovery task must not finish"),
            result = client.wait_for_module_kind_recovery(recovering_kind) => result,
        }
    })
    .await
    .expect("Waiting on a completed module recovery must not block forever");

    result.expect("Failure of an unrelated module kind must not fail the wait");
}

#[tokio::test]
async fn recovery_failure_wins_if_completion_is_also_observable() {
    // A single module can no longer be done and failed at the same time, but two
    // modules still can, and a wait covering both has to report the failure
    // rather than the completion it could just as well observe.
    let (_status_sender, status_receiver) = watch::channel(
        [
            (
                FAILING_MODULE_INSTANCE_ID,
                RecoveryStatus::Failed {
                    last_progress: RecoveryProgress {
                        complete: 0,
                        total: 10,
                    },
                    error: Arc::new(ClientModuleError::other(RecoveryFailure)),
                    retry: Arc::default(),
                },
            ),
            (
                RECOVERING_MODULE_INSTANCE_ID,
                RecoveryStatus::InProgress(RecoveryProgress {
                    complete: 10,
                    total: 10,
                }),
            ),
        ]
        .into_iter()
        .collect(),
    );
    let client = client_for_recovery_test(status_receiver, recovery_module_kinds()).await;

    let error = timeout(WAIT_TIMEOUT, client.wait_for_all_recoveries())
        .await
        .expect("Recovery outcome must be determinate")
        .expect_err("A recovery failure must take precedence over a completed recovery");

    assert_module_recovery_failed(&error, FAILING_MODULE_INSTANCE_ID);
}

#[tokio::test]
async fn failed_status_is_not_overwritten_by_late_module_progress() {
    // Progress and completion are merged without any ordering between them, so a
    // module's progress update can still arrive after its recovery already
    // failed. Applying it would replace the recorded failure with an in-progress
    // status, and a waiter subscribing afterwards would block forever again,
    // which is the very hang a determinate failure exists to prevent.
    let initial_progress = RecoveryProgress {
        complete: 0,
        total: 10,
    };
    let (release_failure, failure_released) = oneshot::channel::<()>();
    let SingleModuleRecovery {
        mut task,
        db,
        module_progress_sender,
        status_receiver,
    } = run_single_module_recovery(
        initial_progress,
        Box::pin(async move {
            // Held back so the seeded progress is processed first, which makes
            // the update below the late one.
            failure_released
                .await
                .expect("Release channel must stay open");
            Err(ClientModuleError::other(RecoveryFailure))
        }) as ModuleRecoveryFuture,
    );

    // Positive control: an update of this module does reach the recovery task
    // through this very channel, so the assertions below can't hold merely
    // because the late update was never delivered.
    drive_recovery_task(&mut task).await;
    assert_eq!(
        persisted_recovery_progress(&db).await.map(progress_tuple),
        Some(progress_tuple(initial_progress)),
        "The seeded progress must reach the recovery task"
    );

    release_failure
        .send(())
        .expect("Recovery future must be waiting for the release");
    drive_recovery_task(&mut task).await;
    assert!(
        matches!(
            status_receiver.borrow()[&FAILING_MODULE_INSTANCE_ID],
            RecoveryStatus::Failed { .. }
        ),
        "The failed recovery must be recorded before the late update is delivered"
    );

    module_progress_sender.send_replace(RecoveryProgress {
        complete: 5,
        total: 10,
    });
    drive_recovery_task(&mut task).await;

    match &status_receiver.borrow()[&FAILING_MODULE_INSTANCE_ID] {
        RecoveryStatus::Failed {
            last_progress,
            error,
            ..
        } => {
            assert_eq!(
                progress_tuple(*last_progress),
                progress_tuple(initial_progress),
                "A late progress update must not advance a failed recovery"
            );
            assert!(is_recovery_failure(error), "{error:?}");
        }
        RecoveryStatus::InProgress(_) => {
            panic!("A late progress update must not erase a recorded recovery failure")
        }
    }
    assert_eq!(
        persisted_recovery_progress(&db).await.map(progress_tuple),
        Some(progress_tuple(initial_progress)),
        "A late progress update of a failed module must not be persisted"
    );

    // Subscribing only now is what makes this determinate: a waiter that missed
    // the failure as it happened still has to learn about it from the status.
    let client = client_for_recovery_test(status_receiver, recovery_module_kinds()).await;
    let error = timeout(WAIT_TIMEOUT, async {
        select! {
            () = &mut task => panic!("Recovery task must not finish"),
            result = client.wait_for_all_recoveries() => result,
        }
    })
    .await
    .expect("A late waiter on a failed module recovery must not block forever")
    .expect_err("A late waiter must still be told about the failed module recovery");

    assert_module_recovery_failed(&error, FAILING_MODULE_INSTANCE_ID);
}

#[tokio::test]
async fn wait_for_module_kind_recovery_reports_failure_despite_other_kind_failing() {
    // Two modules of different kinds fail, one after the other. A single-slot
    // signal would let the second failure overwrite the first, so a waiter
    // asking about the first kind would neither observe a matching failure nor
    // see its progress become done, and would block forever. Keeping a status
    // per module keeps the per-kind wait determinate, even for a waiter that
    // subscribes only after both updates happened.
    const OTHER_FAILING_MODULE_INSTANCE_ID: ModuleInstanceId = 3;

    let in_progress = RecoveryProgress {
        complete: 0,
        total: 10,
    };
    let (status_sender, _status_receiver) =
        watch::channel::<BTreeMap<ModuleInstanceId, RecoveryStatus>>(
            [
                (
                    FAILING_MODULE_INSTANCE_ID,
                    RecoveryStatus::InProgress(in_progress),
                ),
                (
                    OTHER_FAILING_MODULE_INSTANCE_ID,
                    RecoveryStatus::InProgress(in_progress),
                ),
            ]
            .into_iter()
            .collect(),
        );

    status_sender.send_modify(|statuses| {
        statuses.insert(
            FAILING_MODULE_INSTANCE_ID,
            RecoveryStatus::Failed {
                last_progress: in_progress,
                error: Arc::new(ClientModuleError::other(RecoveryFailure)),
                retry: Arc::default(),
            },
        );
    });
    // The failure of the requested kind is now the value a waiter would have had
    // to be listening for, and this update of an unrelated module is what
    // replaces it as the latest one sent.
    status_sender.send_modify(|statuses| {
        statuses.insert(
            OTHER_FAILING_MODULE_INSTANCE_ID,
            RecoveryStatus::Failed {
                last_progress: in_progress,
                error: Arc::new(ClientModuleError::other("other module recovery went wrong")),
                retry: Arc::default(),
            },
        );
    });

    let failing_kind = ModuleKind::from_static_str("failing");
    let module_kinds = [
        (FAILING_MODULE_INSTANCE_ID, failing_kind.clone()),
        (
            OTHER_FAILING_MODULE_INSTANCE_ID,
            ModuleKind::from_static_str("other"),
        ),
    ]
    .into_iter()
    .collect();
    // Subscribing only now: everything this waiter can go on is the shared map.
    let client = client_for_recovery_test(status_sender.subscribe(), module_kinds).await;

    let error = timeout(
        WAIT_TIMEOUT,
        client.wait_for_module_kind_recovery(failing_kind),
    )
    .await
    .expect("Waiting on a failed module recovery must not block forever")
    .expect_err("Failure of the requested kind must be reported despite an unrelated failure");

    assert_module_recovery_failed(&error, FAILING_MODULE_INSTANCE_ID);
}

/// The last [`ClientHandle`] may get dropped on a thread without a tokio
/// runtime context, e.g. while unwinding from a panic on a plain thread. The
/// drop impl must fall back to a non-blocking shutdown instead of panicking,
/// which during unwind would abort the process.
///
/// <https://github.com/fedimint/fedimint/issues/9053>
#[tokio::test]
async fn client_handle_drop_outside_runtime_does_not_panic() {
    let (_status_sender, status_receiver) = watch::channel(BTreeMap::new());
    let client = client_for_recovery_test(status_receiver, BTreeMap::new()).await;
    let handle = ClientHandle::new(Arc::new(client));

    std::thread::spawn(move || drop(handle))
        .join()
        .expect("Dropping a ClientHandle outside a runtime must not panic");
}

/// A client with no modules and an empty database, enough to exercise the
/// lookups that only read the operation log.
async fn client_for_lookup_test() -> Client {
    let (_status_sender, status_receiver) = watch::channel(BTreeMap::new());
    client_for_recovery_test(status_receiver, BTreeMap::new()).await
}

#[tokio::test]
async fn operation_fees_of_a_missing_operation_are_reported_as_not_found() {
    let client = client_for_lookup_test().await;
    let operation_id = OperationId::new_random();

    let err = client
        .get_operation_fees(operation_id)
        .await
        .expect_err("An operation that was never started has no fees");

    assert_eq!(err.operation_id, operation_id);
}

#[tokio::test]
async fn visualizing_a_missing_operation_is_reported_as_not_found() {
    let client = client_for_lookup_test().await;
    let operation_id = OperationId::new_random();

    // `OperationVisData` is not `Debug`, so `expect_err` is not available here.
    let Err(err) = client.get_operations_vis(Some(operation_id), None).await else {
        panic!("An operation that was never started cannot be visualized");
    };
    let err: OperationNotFoundError = err;

    assert_eq!(err.operation_id, operation_id);
}

#[tokio::test]
async fn quoting_a_fee_without_a_primary_module_is_typed() {
    use fedimint_client_module::error::TransactionSubmitError;
    use fedimint_client_module::transaction::FeeQuoteRequest;
    use fedimint_core::module::{AmountUnit, Amounts};

    let client = client_for_lookup_test().await;

    let err = client
        .fee_quote(
            OperationId::new_random(),
            FeeQuoteRequest {
                input_amount: Amounts::ZERO,
                output_amount: Amounts::new_bitcoin(fedimint_core::Amount::from_sats(1)),
                input_fee: Amounts::ZERO,
                output_fee: Amounts::ZERO,
                account: Account::Primary,
            },
        )
        .await
        .expect_err("A client without a primary module cannot balance a transaction");

    assert!(
        matches!(
            err,
            TransactionSubmitError::NoPrimaryModule {
                unit: AmountUnit::BITCOIN
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn an_unknown_module_instance_is_reported_as_such() {
    use fedimint_client_module::error::ModuleLookupError;

    let client = client_for_lookup_test().await;

    let err = client
        .get_module_client_dyn(7)
        .expect_err("A client without modules has no instance 7");

    assert!(
        matches!(err, ModuleLookupError::UnknownInstance { instance_id: 7 }),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_balance_without_a_primary_module_is_reported_as_such() {
    use fedimint_client_module::error::ModuleLookupError;
    use fedimint_core::module::AmountUnit;

    let client = client_for_lookup_test().await;

    let err = client
        .get_balance_for_unit(AmountUnit::BITCOIN, Account::Primary)
        .await
        .expect_err("A client without a primary module has no balance");

    assert!(
        matches!(
            err,
            ModuleLookupError::NoPrimaryModule {
                unit: AmountUnit::BITCOIN
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn loading_a_client_secret_that_was_never_stored_is_typed() {
    use crate::error::ClientSecretError;

    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());

    let err = Client::load_decodable_client_secret::<[u8; 64]>(&db)
        .await
        .expect_err("Nothing was ever stored");

    assert!(matches!(err, ClientSecretError::NotPresent), "{err:?}");
}

#[tokio::test]
async fn storing_a_second_client_secret_is_typed() {
    use crate::error::ClientSecretError;

    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());

    Client::store_encodable_client_secret(&db, [0u8; 64])
        .await
        .expect("The first secret must be stored");
    let err = Client::store_encodable_client_secret(&db, [1u8; 64])
        .await
        .expect_err("A stored secret must not be overwritten");

    assert!(matches!(err, ClientSecretError::AlreadyExists), "{err:?}");
}

#[tokio::test]
async fn transaction_builder_get_balance_empty_succeeds() {
    let client = client_for_lookup_test().await;
    let builder = TransactionBuilder::new(Account::Primary);
    let (in_amounts, out_amounts) = client
        .transaction_builder_get_balance(&builder)
        .expect("Empty builder must have valid balance");
    assert_eq!(in_amounts, Amounts::ZERO);
    assert_eq!(out_amounts, Amounts::ZERO);
}

fn amounts(unit: AmountUnit, msats: u64) -> Amounts {
    Amounts::new_custom(unit, Amount::from_msats(msats))
}

/// Each case overflows at exactly one addition. Item amounts and fees use
/// distinct units where needed, so ignoring that single overflow would let the
/// later additions succeed and the case would no longer report an error.
#[test]
fn accumulate_transaction_balance_overflow_fails() {
    let amount_unit = AmountUnit::BITCOIN;
    let fee_unit = AmountUnit::new_custom(1);

    let max = amounts(amount_unit, u64::MAX);
    let one = amounts(amount_unit, 1);
    let max_fee = amounts(fee_unit, u64::MAX);
    let one_fee = amounts(fee_unit, 1);

    type Items<'a> = Vec<(&'a Amounts, Amounts)>;
    let cases: Vec<(&str, Items<'_>, Items<'_>)> = vec![
        (
            "input totals",
            vec![(&max, Amounts::ZERO), (&one, Amounts::ZERO)],
            vec![],
        ),
        (
            "output totals",
            vec![],
            vec![(&max, Amounts::ZERO), (&one, Amounts::ZERO)],
        ),
        (
            "accumulated input fees",
            vec![(&one, max_fee.clone()), (&one, one_fee.clone())],
            vec![],
        ),
        (
            "accumulated output fees",
            vec![],
            vec![(&one, max_fee.clone()), (&one, one_fee.clone())],
        ),
        ("output plus fees", vec![], vec![(&max, one.clone())]),
    ];

    for (name, inputs, outputs) in cases {
        let result = super::accumulate_transaction_balance(inputs, outputs);
        assert!(
            matches!(result, Err(TransactionSubmitError::AmountOverflow)),
            "Overflow in {name} must fail: {result:?}"
        );
    }
}

#[test]
fn accumulate_transaction_balance_maximum_valid_amounts_succeed() {
    let input_unit = AmountUnit::BITCOIN;
    let output_unit = AmountUnit::new_custom(1);
    let fee_unit = AmountUnit::new_custom(2);

    let input_a = amounts(input_unit, u64::MAX - 1);
    let input_b = amounts(input_unit, 1);
    let output = amounts(output_unit, u64::MAX);

    let (in_amounts, out_amounts) = super::accumulate_transaction_balance(
        [
            (&input_a, amounts(fee_unit, u64::MAX - 1)),
            (&input_b, Amounts::ZERO),
        ],
        [(&output, amounts(fee_unit, 1))],
    )
    .expect("Totals of exactly u64::MAX must not overflow");

    assert_eq!(in_amounts, amounts(input_unit, u64::MAX));
    assert_eq!(
        out_amounts,
        amounts(output_unit, u64::MAX)
            .checked_add(&amounts(fee_unit, u64::MAX))
            .expect("Distinct units cannot overflow")
    );
}

fn api_versions_summary(module_instances: &[ModuleInstanceId]) -> SupportedApiVersionsSummary {
    SupportedApiVersionsSummary {
        core: SupportedCoreApiVersions {
            core_consensus: CoreConsensusVersion::new(0, 0),
            api: MultiApiVersion::try_from_iter([ApiVersion { major: 0, minor: 0 }])
                .expect("Valid api versions"),
        },
        modules: module_instances
            .iter()
            .map(|instance_id| {
                (
                    *instance_id,
                    SupportedModuleApiVersions::from_raw((0, 0), (0, 0), &[(0, 0)]),
                )
            })
            .collect(),
    }
}

#[test]
fn heal_cached_api_version_set_adds_missing_module() {
    let client_versions = api_versions_summary(&[1, 2]);
    let peer_versions = BTreeMap::from([(PeerId::from(0), api_versions_summary(&[1, 2]))]);
    let cached = ApiVersionSet {
        core: ApiVersion { major: 0, minor: 0 },
        modules: BTreeMap::new(),
    };

    let healed = Client::heal_cached_api_version_set(&client_versions, &cached, &peer_versions)
        .expect("Cache lacks supported modules");
    assert_eq!(
        healed.modules.keys().copied().collect::<Vec<_>>(),
        vec![1, 2]
    );

    assert!(
        Client::heal_cached_api_version_set(&client_versions, &healed, &peer_versions).is_none(),
        "A cache covering every supported module is left alone"
    );
    assert!(
        Client::heal_cached_api_version_set(&client_versions, &cached, &BTreeMap::new()).is_none(),
        "Without stored peer summaries the cache is left alone"
    );
}

#[tokio::test]
async fn cached_api_version_set_is_healed_on_load_without_a_write() {
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());
    let mut dbtx = db.begin_transaction().await;
    dbtx.insert_entry(
        &CachedApiVersionSetKey,
        &CachedApiVersionSet(ApiVersionSet {
            core: ApiVersion { major: 0, minor: 0 },
            modules: BTreeMap::new(),
        }),
    )
    .await;
    dbtx.insert_entry(
        &PeerLastApiVersionsSummaryKey(PeerId::from(0)),
        &PeerLastApiVersionsSummary(api_versions_summary(&[1, 2])),
    )
    .await;
    dbtx.commit_tx().await;

    // No peer is reachable here, so only the stored summary can add them.
    let loaded =
        Client::load_cached_api_version_set(&db, &api_versions_summary(&[1, 2]), NumPeers::from(1))
            .await
            .expect("A cache is stored");
    assert_eq!(
        loaded.modules.keys().copied().collect::<Vec<_>>(),
        vec![1, 2]
    );

    let stored = db
        .begin_transaction_nc()
        .await
        .get_value(&CachedApiVersionSetKey)
        .await
        .expect("The cache is still stored");
    assert!(
        stored.0.modules.is_empty(),
        "The repair stays in memory, so it can't write over a newer refresh"
    );
}

#[test]
fn heal_cached_api_version_set_keeps_cached_entries() {
    let client_versions = api_versions_summary(&[1, 2, 3]);
    let peer_versions = BTreeMap::from([(PeerId::from(0), api_versions_summary(&[1, 2, 3]))]);
    let cached_module_version = ApiVersion { major: 0, minor: 7 };
    let cached = ApiVersionSet {
        core: ApiVersion { major: 0, minor: 0 },
        modules: BTreeMap::from([(3, cached_module_version)]),
    };

    let healed = Client::heal_cached_api_version_set(&client_versions, &cached, &peer_versions)
        .expect("Cache lacks supported modules");
    assert_eq!(
        healed.modules.keys().copied().collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(healed.modules.get(&3), Some(&cached_module_version));
}

/// The failure of one numbered attempt, so an old error can't pass as new.
#[derive(Debug, thiserror::Error)]
#[error("recovery attempt {0} failed")]
struct AttemptFailure(usize);

fn attempt_number(error: &ClientModuleError) -> usize {
    match error {
        ClientModuleError::Other(source) => {
            source
                .downcast_ref::<AttemptFailure>()
                .expect("Failure must come from a test attempt")
                .0
        }
        other => panic!("Unexpected module error: {other:?}"),
    }
}

struct Attempt {
    resumed_from: (u32, u32),
    progress: watch::Sender<RecoveryProgress>,
    outcome: Option<oneshot::Sender<Result<(), ClientModuleError>>>,
}

/// Recoveries that can be started any number of times, the test deciding the
/// progress and outcome of each attempt. Attempts are numbered from 1.
#[derive(Clone, Default)]
struct RecoverySource(Arc<Mutex<BTreeMap<ModuleInstanceId, Vec<Attempt>>>>);

impl RecoverySource {
    fn factory(&self, id: ModuleInstanceId) -> ModuleRecoveryFactory {
        let source = self.clone();
        Box::new(move |resume_from: RecoveryProgress| {
            let (progress, progress_receiver) = watch::channel(resume_from);
            let (outcome, outcome_receiver) = oneshot::channel();
            source
                .0
                .lock()
                .expect("Not poisoned")
                .entry(id)
                .or_default()
                .push(Attempt {
                    resumed_from: progress_tuple(resume_from),
                    progress,
                    outcome: Some(outcome),
                });
            let recovery = Box::pin(async move {
                outcome_receiver
                    .await
                    .expect("Outcome sender must stay alive")
                    .map(|()| None)
            }) as ModuleRecoveryFuture;
            (recovery, progress_receiver)
        })
    }

    fn with<T>(
        &self,
        id: ModuleInstanceId,
        attempt: usize,
        f: impl FnOnce(&mut Attempt) -> T,
    ) -> T {
        f(&mut self
            .0
            .lock()
            .expect("Not poisoned")
            .get_mut(&id)
            .expect("Started")[attempt - 1])
    }

    fn starts(&self, id: ModuleInstanceId) -> usize {
        self.0
            .lock()
            .expect("Not poisoned")
            .get(&id)
            .map_or(0, Vec::len)
    }

    fn report(&self, id: ModuleInstanceId, attempt: usize, complete: u32) {
        self.with(id, attempt, |a| {
            a.progress.send_replace(RecoveryProgress {
                complete,
                total: 10,
            });
        });
    }

    fn finish(&self, id: ModuleInstanceId, attempt: usize, result: Result<(), ClientModuleError>) {
        let outcome = self
            .with(id, attempt, |a| a.outcome.take())
            .expect("Finished once");
        outcome.send(result).expect("Attempt must still be running");
    }
}

struct RetryRig {
    task: Pin<Box<dyn Future<Output = ()>>>,
    /// Shares its task group with the recovery task, as a real client does.
    client: Arc<Client>,
    db: Database,
    source: RecoverySource,
    status: watch::Receiver<BTreeMap<ModuleInstanceId, RecoveryStatus>>,
}

/// Starts the recovery task with the first attempt of every module running.
async fn retry_rig(ids: &[ModuleInstanceId]) -> RetryRig {
    let initial = RecoveryProgress {
        complete: 0,
        total: 10,
    };
    let (sender, status) = watch::channel(
        ids.iter()
            .map(|id| (*id, RecoveryStatus::InProgress(initial)))
            .collect(),
    );
    let client = Arc::new(client_for_recovery_test(status.clone(), recovery_module_kinds()).await);
    let db = Database::new(MemDatabase::new(), ModuleRegistry::default());
    let source = RecoverySource::default();
    let (wakeup, _) = watch::channel(());
    let mut task: Pin<Box<dyn Future<Output = ()>>> = Box::pin(Client::run_module_recoveries_task(
        db.clone(),
        wakeup,
        sender,
        ids.iter().map(|id| (*id, source.factory(*id))).collect(),
        ids.iter()
            .map(|id| (*id, recovery_module_kinds()[id].clone()))
            .collect(),
        client.task_group.make_handle(),
    ));
    drive_recovery_task(&mut task).await;
    RetryRig {
        task,
        client,
        db,
        source,
        status,
    }
}

/// Awaits `future` while running the recovery task, which may finish meanwhile.
async fn drive_until<T>(
    task: &mut Pin<Box<dyn Future<Output = ()>>>,
    future: impl Future<Output = T>,
) -> T {
    let mut future = Box::pin(future);
    timeout(WAIT_TIMEOUT, async {
        select! {
            // The call must be made before the task gets to run again.
            biased;
            result = &mut future => result,
            () = task => future.await,
        }
    })
    .await
    .expect("Must not block forever")
}

impl RetryRig {
    /// The number of the attempt whose failure the module's status shows.
    fn failure(&self, id: ModuleInstanceId) -> Option<usize> {
        match &self.status.borrow()[&id] {
            RecoveryStatus::Failed { error, .. } => Some(attempt_number(error)),
            RecoveryStatus::InProgress(_) => None,
        }
    }

    /// Stops at the very poll in which the failure becomes visible.
    async fn fail(&mut self, id: ModuleInstanceId, attempt: usize) {
        let error = ClientModuleError::other(AttemptFailure(attempt));
        self.source.finish(id, attempt, Err(error));
        timeout(WAIT_TIMEOUT, async {
            while self.failure(id) != Some(attempt) {
                assert!(poll!(self.task.as_mut()).is_pending(), "Task finished");
                yield_now().await;
            }
        })
        .await
        .expect("The failure must be published");
    }

    async fn drive(&mut self) {
        drive_recovery_task(&mut self.task).await;
    }

    async fn retry(&mut self) {
        drive_until(&mut self.task, self.client.retry_failed_recoveries())
            .await
            .expect("Retry must be accepted");
    }

    async fn persisted(&self, id: ModuleInstanceId) -> Option<(u32, u32)> {
        self.db
            .begin_transaction_nc()
            .await
            .get_value(&ClientModuleRecovery {
                module_instance_id: id,
            })
            .await
            .map(|state| progress_tuple(state.progress))
    }

    async fn assert_waiter_sees_failure(&self, id: ModuleInstanceId, attempt: usize) {
        assert!(self.client.has_pending_recoveries());
        let error = timeout(WAIT_TIMEOUT, self.client.wait_for_all_recoveries())
            .await
            .expect("A failure must not block the wait")
            .expect_err("The failure must be reported");
        match error {
            RecoveryError::Failed {
                module_instance_id,
                source,
            } => {
                assert_eq!(module_instance_id, id);
                assert_eq!(attempt_number(&source), attempt);
            }
            other => panic!("Expected a failed module recovery, got {other:?}"),
        }
    }
}

const ONE: ModuleInstanceId = FAILING_MODULE_INSTANCE_ID;
const TWO: ModuleInstanceId = RECOVERING_MODULE_INSTANCE_ID;

#[tokio::test]
async fn retried_recovery_can_succeed() {
    let mut rig = retry_rig(&[ONE]).await;
    rig.fail(ONE, 1).await;
    rig.drive().await;
    assert_eq!(rig.source.starts(ONE), 1, "No retry without a request");
    rig.assert_waiter_sees_failure(ONE, 1).await;
    assert_ne!(rig.persisted(ONE).await, Some((10, 10)));

    rig.retry().await;
    let mut wait = Box::pin(rig.client.wait_for_all_recoveries());
    assert!(
        poll!(wait.as_mut()).is_pending(),
        "Old error or early success"
    );
    drive_recovery_task(&mut rig.task).await;
    assert!(poll!(wait.as_mut()).is_pending());
    assert_eq!(rig.source.starts(ONE), 2);

    rig.source.finish(ONE, 2, Ok(()));
    drive_until(&mut rig.task, wait)
        .await
        .expect("The retry succeeded");
    assert!(!rig.client.has_pending_recoveries());
    assert_eq!(rig.persisted(ONE).await, Some((10, 10)));
    assert_eq!(rig.source.starts(ONE), 2);
}

#[tokio::test]
async fn each_failed_retry_reports_its_own_error_and_parks_again() {
    let mut rig = retry_rig(&[ONE]).await;
    rig.fail(ONE, 1).await;
    rig.retry().await;
    rig.drive().await;
    rig.fail(ONE, 2).await;
    rig.drive().await;

    rig.assert_waiter_sees_failure(ONE, 2).await;
    assert_eq!(rig.source.starts(ONE), 2);
    assert_ne!(rig.persisted(ONE).await, Some((10, 10)));

    rig.retry().await;
    rig.drive().await;
    assert_eq!(rig.source.starts(ONE), 3);
}

#[tokio::test]
async fn duplicate_requests_start_one_attempt_even_if_one_resolves_late() {
    let mut rig = retry_rig(&[ONE]).await;
    rig.fail(ONE, 1).await;

    // Both requests are made once the failure shows, before the task runs.
    let mut first = Box::pin(rig.client.retry_failed_recoveries());
    let mut duplicate = Box::pin(rig.client.retry_failed_recoveries());
    let first_poll = poll!(first.as_mut());
    let duplicate_poll = poll!(duplicate.as_mut());
    assert!(first_poll.is_pending(), "Acknowledged before the task ran");
    assert!(
        duplicate_poll.is_pending(),
        "Acknowledged before the task ran"
    );
    drive_until(&mut rig.task, first)
        .await
        .expect("Retry must be accepted");
    drive_recovery_task(&mut rig.task).await;
    assert_eq!(rig.source.starts(ONE), 2);

    let error = ClientModuleError::other(AttemptFailure(2));
    rig.source.finish(ONE, 2, Err(error));
    drive_recovery_task(&mut rig.task).await;
    drive_until(&mut rig.task, duplicate)
        .await
        .expect("A duplicate request succeeds");
    drive_recovery_task(&mut rig.task).await;
    assert_eq!(rig.source.starts(ONE), 2);
    assert_eq!(rig.failure(ONE), Some(2));
}

/// Requests a retry from inside the wake-up, so before the recovery task that
/// is publishing the failure gets to wait for the request.
struct RetryOnWake(Arc<Client>);

impl Wake for RetryOnWake {
    fn wake(self: Arc<Self>) {
        let request = pin!(self.0.retry_failed_recoveries());
        let _ = request.poll(&mut Context::from_waker(noop_waker_ref()));
    }
}

#[tokio::test]
async fn request_made_as_the_failure_appears_is_not_lost() {
    let mut rig = retry_rig(&[ONE]).await;
    let mut status = rig.status.clone();
    status.mark_unchanged();
    let waker = Waker::from(Arc::new(RetryOnWake(rig.client.clone())));
    let mut changed = pin!(status.changed());
    assert!(
        changed
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    let error = ClientModuleError::other(AttemptFailure(1));
    rig.source.finish(ONE, 1, Err(error));
    rig.drive().await;
    assert_eq!(rig.source.starts(ONE), 2);
}

#[tokio::test]
async fn retry_survives_its_caller_being_dropped() {
    let mut rig = retry_rig(&[ONE]).await;
    rig.fail(ONE, 1).await;
    {
        let mut call = pin!(rig.client.retry_failed_recoveries());
        assert!(poll!(call.as_mut()).is_pending());
    }
    rig.drive().await;
    assert_eq!(rig.source.starts(ONE), 2);
    assert_eq!(rig.failure(ONE), None);
}

#[tokio::test]
async fn retry_leaves_running_and_completed_modules_alone() {
    for other_completed in [false, true] {
        let mut rig = retry_rig(&[ONE, TWO]).await;
        rig.source.report(TWO, 1, 4);
        rig.drive().await;
        if other_completed {
            rig.source.finish(TWO, 1, Ok(()));
            rig.drive().await;
        }
        let expected = if other_completed { (10, 10) } else { (4, 10) };
        rig.fail(ONE, 1).await;

        rig.retry().await;
        rig.drive().await;

        assert_eq!(rig.source.starts(ONE), 2);
        assert_eq!(rig.source.starts(TWO), 1);
        assert_eq!(rig.failure(TWO), None);
        assert_eq!(status_progress_tuple(&rig.status, TWO), expected);
        assert_eq!(rig.persisted(TWO).await, Some(expected));
    }
}

#[tokio::test]
async fn one_request_retries_every_failed_module() {
    let mut rig = retry_rig(&[ONE, TWO]).await;
    rig.fail(ONE, 1).await;
    rig.fail(TWO, 1).await;

    rig.retry().await;
    assert_eq!((rig.failure(ONE), rig.failure(TWO)), (None, None));
    rig.drive().await;
    assert_eq!((rig.source.starts(ONE), rig.source.starts(TWO)), (2, 2));
}

#[tokio::test]
async fn retry_without_a_failure_does_nothing() {
    let mut rig = retry_rig(&[ONE]).await;

    timeout(WAIT_TIMEOUT, rig.client.retry_failed_recoveries())
        .await
        .expect("Nothing to wait for")
        .expect("Nothing to retry is a success");
    rig.drive().await;

    assert_eq!(rig.source.starts(ONE), 1);
    assert_eq!(rig.failure(ONE), None);
    assert_eq!(status_progress_tuple(&rig.status, ONE), (0, 10));
}

#[tokio::test]
async fn retry_resumes_from_saved_progress_and_ignores_stale_updates() {
    let mut rig = retry_rig(&[ONE]).await;
    rig.source.report(ONE, 1, 3);
    rig.drive().await;
    rig.fail(ONE, 1).await;
    rig.drive().await;
    assert_eq!(status_progress_tuple(&rig.status, ONE), (3, 10));
    assert_eq!(rig.persisted(ONE).await, Some((3, 10)));

    rig.retry().await;
    rig.drive().await;
    assert_eq!(rig.source.with(ONE, 2, |a| a.resumed_from), (3, 10));
    assert_eq!(status_progress_tuple(&rig.status, ONE), (3, 10));
    assert_eq!(rig.persisted(ONE).await, Some((3, 10)));

    rig.source.report(ONE, 2, 5);
    rig.drive().await;
    rig.source.report(ONE, 1, 9);
    rig.drive().await;
    assert_eq!(status_progress_tuple(&rig.status, ONE), (5, 10));
    assert_eq!(rig.persisted(ONE).await, Some((5, 10)));

    // A done progress is no completion; only the attempt returning `Ok` is.
    rig.source.report(ONE, 2, 10);
    rig.drive().await;
    rig.fail(ONE, 2).await;
    rig.drive().await;
    rig.assert_waiter_sees_failure(ONE, 2).await;
    assert_eq!(status_progress_tuple(&rig.status, ONE), (5, 10));
    assert_eq!(rig.persisted(ONE).await, Some((5, 10)));
    rig.retry().await;
    rig.drive().await;
    assert_eq!(rig.source.starts(ONE), 3);
}

#[tokio::test]
async fn shutdown_releases_a_parked_recovery() {
    let mut rig = retry_rig(&[ONE]).await;
    rig.fail(ONE, 1).await;
    rig.drive().await;
    let persisted = rig.persisted(ONE).await;

    rig.client.task_group.shutdown();
    timeout(WAIT_TIMEOUT, &mut rig.task)
        .await
        .expect("A parked recovery must not hold up shutdown");

    assert_eq!(rig.source.starts(ONE), 1);
    assert_eq!(rig.persisted(ONE).await, persisted);
}

#[tokio::test]
async fn shutdown_lets_a_running_recovery_finish() {
    let mut rig = retry_rig(&[ONE, TWO]).await;
    rig.fail(ONE, 1).await;

    rig.client.task_group.shutdown();
    rig.drive().await;
    // Panics if the running attempt was cancelled.
    rig.source.finish(TWO, 1, Ok(()));
    timeout(WAIT_TIMEOUT, &mut rig.task)
        .await
        .expect("The task must finish with the last recovery");

    assert_eq!(rig.persisted(TWO).await, Some((10, 10)));
    assert_eq!((rig.source.starts(ONE), rig.source.starts(TWO)), (1, 1));
}

/// `ClientStopped` is our own choice; the issue thread doesn't say.
#[tokio::test]
async fn retry_on_a_stopping_or_stopped_client_is_an_error() {
    for task_is_gone in [false, true] {
        let mut rig = retry_rig(&[ONE]).await;
        rig.fail(ONE, 1).await;

        let result = if task_is_gone {
            drop(rig.task);
            timeout(WAIT_TIMEOUT, rig.client.retry_failed_recoveries())
                .await
                .expect("Must not block forever")
        } else {
            rig.client.task_group.shutdown();
            drive_until(&mut rig.task, rig.client.retry_failed_recoveries()).await
        };

        assert!(
            matches!(result, Err(RecoveryError::ClientStopped)),
            "task gone: {task_is_gone}, got {result:?}"
        );
        assert_eq!(rig.source.starts(ONE), 1);
    }
}
