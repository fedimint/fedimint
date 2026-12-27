#![deny(clippy::pedantic)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::return_self_not_must_use)]

use std::collections::BTreeMap;
use std::time::Duration;

use api::{DynGlobalApi, FederationApiExt as _};
use fedimint_connectors::ConnectorRegistry;
use fedimint_connectors::error::ServerError;
use fedimint_core::PeerId;
use fedimint_core::config::{ClientConfig, FederationId, PeerUrl};
use fedimint_core::endpoint_constants::CLIENT_CONFIG_ENDPOINT;
use fedimint_core::envs::is_running_in_test_env;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::ApiRequestErased;
use fedimint_core::util::backoff_util;
use fedimint_logging::LOG_CLIENT_NET;
use futures::stream::{FuturesUnordered, StreamExt as _};
use tracing::debug;

use crate::api::{ClientConfigDownloadError, FederationError};

pub mod api;
pub mod metrics;
/// Client query system
pub mod query;
#[cfg(all(test, not(target_family = "wasm")))]
mod tests;

/// Retry config downloads without making test fixtures wait through production
/// backoffs. Only delays change: both policies allow fourteen retries.
fn client_config_download_backoff() -> backoff_util::FibonacciBackoff {
    if is_running_in_test_env!() {
        backoff_util::custom_backoff(
            std::time::Duration::from_millis(20),
            std::time::Duration::from_millis(100),
            Some(14),
        )
    } else {
        backoff_util::aggressive_backoff()
    }
}

/// How long a client config download may take in all, mostly because someone is
/// waiting for it. It also ends the wait for a guardian that accepts the
/// connection and then never answers.
///
/// All the retries together can take longer than this, so when no listed
/// guardian works, the error can be [`ClientConfigDownloadError::Timeout`]
/// rather than what each guardian answered.
const CLIENT_CONFIG_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Tries to download the [`ClientConfig`], retrying each step up to fourteen
/// times after the initial attempt, and gives up after 30 seconds in all.
pub async fn download_from_invite_code(
    endpoints: &ConnectorRegistry,
    invite: &InviteCode,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    download_from_invite_code_within(endpoints, invite, CLIENT_CONFIG_DOWNLOAD_TIMEOUT).await
}

async fn download_from_invite_code_within(
    endpoints: &ConnectorRegistry,
    invite: &InviteCode,
    limit: Duration,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    debug!(
        target: LOG_CLIENT_NET,
        %invite,
        peers = ?invite.peers(),
        "Downloading client config via invite code"
    );

    let federation_id = invite.federation_id();
    let api_secret = invite.api_secret();
    let api_from_invite =
        DynGlobalApi::new(endpoints.clone(), invite.peers(), api_secret.as_deref());

    let download = fedimint_core::util::retry(
        "Downloading client config",
        client_config_download_backoff(),
        || async {
            // The guardian URLs come from a single guardian and the federation id
            // does not cover all of a URL, so every try asks for them again.
            let api_endpoints = match download_api_endpoints(
                &api_from_invite,
                federation_id,
                client_config_download_backoff,
            )
            .await
            {
                Ok(api_endpoints) => api_endpoints,
                // Every listed guardian has used up its own retries.
                Err(err) => return Ok(Err(err.into())),
            };
            try_download_agreed_client_config(
                endpoints,
                api_endpoints,
                federation_id,
                api_secret.as_deref(),
            )
            .await
            .map(Ok)
        },
    );

    fedimint_core::runtime::timeout(limit, download)
        .await
        .map_err(|_| ClientConfigDownloadError::Timeout(limit))?
        .flatten()
}

/// Tries to download the [`ClientConfig`] only once.
pub async fn try_download_client_config(
    endpoints: &ConnectorRegistry,
    api_from_invite: &DynGlobalApi,
    federation_id: FederationId,
    api_secret: Option<String>,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    let no_retries = || backoff_util::custom_backoff(Duration::ZERO, Duration::ZERO, Some(0));
    let api_endpoints = download_api_endpoints(api_from_invite, federation_id, no_retries).await?;
    try_download_agreed_client_config(
        endpoints,
        api_endpoints,
        federation_id,
        api_secret.as_deref(),
    )
    .await
}

/// Gets the guardian URLs of the federation from the first guardian in the
/// invite that has them.
///
/// Any one of them is enough, since the federation id commits to the URLs. Each
/// is asked and retried on its own: one that is down often fails faster than a
/// working one answers, and must not cut that one short.
async fn download_api_endpoints(
    api_from_invite: &DynGlobalApi,
    federation_id: FederationId,
    backoff: fn() -> backoff_util::FibonacciBackoff,
) -> Result<BTreeMap<PeerId, PeerUrl>, FederationError> {
    let mut requests = api_from_invite
        .all_peers()
        .iter()
        .map(|&peer| async move {
            let result = fedimint_core::util::retry(
                format!("Downloading client config from guardian {peer}"),
                backoff(),
                || async {
                    let config = api_from_invite
                        .request_single_peer::<ClientConfig>(
                            CLIENT_CONFIG_ENDPOINT.to_owned(),
                            ApiRequestErased::default(),
                            peer,
                        )
                        .await?;
                    if config.global.calculate_federation_id() != federation_id {
                        return Err(ServerError::ConditionFailed(
                            "FederationId in invite code does not match client config".to_string(),
                        ));
                    }
                    Ok(config.global.api_endpoints)
                },
            )
            .await;
            (peer, result)
        })
        .collect::<FuturesUnordered<_>>();

    let mut peer_errors = BTreeMap::new();
    while let Some((peer, result)) = requests.next().await {
        match result {
            Ok(api_endpoints) => return Ok(api_endpoints),
            Err(err) => {
                peer_errors.insert(peer, err);
            }
        }
    }
    Err(FederationError::peer_errors(
        CLIENT_CONFIG_ENDPOINT,
        ApiRequestErased::default().params,
        peer_errors,
    ))
}

/// Tries to download the [`ClientConfig`] agreed by the guardians at
/// `api_endpoints`, only once.
async fn try_download_agreed_client_config(
    endpoints: &ConnectorRegistry,
    api_endpoints: BTreeMap<PeerId, PeerUrl>,
    federation_id: FederationId,
    api_secret: Option<&str>,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    // TODO: use new download approach based on guardian PKs
    let api_endpoints = api_endpoints
        .into_iter()
        .map(|(peer, url)| (peer, url.url))
        .collect();

    debug!(target: LOG_CLIENT_NET, "Verifying client config with all peers");

    let api_full = DynGlobalApi::new(endpoints.clone(), api_endpoints, api_secret);
    let client_config = api_full
        .request_current_consensus::<ClientConfig>(
            CLIENT_CONFIG_ENDPOINT.to_owned(),
            ApiRequestErased::default(),
        )
        .await?;

    let found = client_config.calculate_federation_id();
    if found != federation_id {
        return Err(ClientConfigDownloadError::FederationIdMismatch {
            expected: federation_id,
            found,
        });
    }

    Ok((client_config, api_full))
}
