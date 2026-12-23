use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fedimint_api_client::api::global_api::with_request_hook::DynIRawFederationApi;
use fedimint_api_client::api::{DynModuleApi, IRawFederationApi, ServerResult};
use fedimint_client::secret::{PlainRootSecretStrategy, RootSecretStrategy};
use fedimint_client::{Client, ClientHandleArc, RootSecret};
use fedimint_connectors::{DynGuaridianConnection, PeerStatus};
use fedimint_core::PeerId;
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::endpoint_constants::{AWAIT_TRANSACTION_ENDPOINT, SUBMIT_TRANSACTION_ENDPOINT};
use fedimint_core::module::{ApiRequestErased, SerdeModuleEncoding};
use fedimint_core::transaction::{TransactionError, TransactionSubmissionOutcome};
use fedimint_dummy_client::DummyClientInit;
use fedimint_lnv2_client::LightningClientInit;
use futures::stream::BoxStream;
use serde_json::Value;
use tokio::sync::watch;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClaimRequests {
    Forward,
    RejectSubmission,
    HoldAcceptance,
}

/// A client with a controllable transaction API for the claim under test.
pub async fn client_with_claim_requests(
    template: &ClientHandleArc,
) -> anyhow::Result<(ClientHandleArc, watch::Sender<ClaimRequests>)> {
    let (control, requests) = watch::channel(ClaimRequests::Forward);
    let mut builder = Client::builder()
        .await
        .with_api_request_hook(Arc::new(move |inner| {
            Box::new(ControlledTransactionApi {
                inner,
                requests: requests.clone(),
            })
        }));
    builder.with_module(DummyClientInit);
    builder.with_module(LightningClientInit::default());

    let client = builder
        .preview_with_existing_config(template.endpoints().clone(), template.config().await, None)
        .await
        .join(
            MemDatabase::new().into(),
            RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(&[42; 64])),
        )
        .await?;
    Ok((Arc::new(client), control))
}

#[derive(Debug)]
struct ControlledTransactionApi {
    inner: DynIRawFederationApi,
    requests: watch::Receiver<ClaimRequests>,
}

#[async_trait::async_trait]
impl IRawFederationApi for ControlledTransactionApi {
    fn all_peers(&self) -> &BTreeSet<PeerId> {
        self.inner.all_peers()
    }

    fn self_peer(&self) -> Option<PeerId> {
        self.inner.self_peer()
    }

    fn with_module(&self, id: ModuleInstanceId) -> DynModuleApi {
        self.inner.with_module(id)
    }

    async fn request_raw(
        &self,
        peer_id: PeerId,
        method: &str,
        params: &ApiRequestErased,
    ) -> ServerResult<Value> {
        if method == SUBMIT_TRANSACTION_ENDPOINT
            && *self.requests.borrow() == ClaimRequests::RejectSubmission
        {
            let rejection =
                TransactionSubmissionOutcome(Err(TransactionError::InvalidWitnessLength));
            return Ok(serde_json::to_value(SerdeModuleEncoding::from(&rejection))
                .expect("Transaction submission outcomes serialize"));
        }
        if method == AWAIT_TRANSACTION_ENDPOINT {
            self.requests
                .clone()
                .wait_for(|requests| *requests != ClaimRequests::HoldAcceptance)
                .await
                .expect("Test owns the claim request control");
        }
        self.inner.request_raw(peer_id, method, params).await
    }

    fn connection_status_stream(&self) -> BoxStream<'static, BTreeMap<PeerId, PeerStatus>> {
        self.inner.connection_status_stream()
    }

    async fn wait_for_initialized_connections(&self) {
        self.inner.wait_for_initialized_connections().await;
    }

    async fn get_peer_connection(&self, peer_id: PeerId) -> ServerResult<DynGuaridianConnection> {
        self.inner.get_peer_connection(peer_id).await
    }
}
