use std::future::ready;

use bitcoin::{Address, Amount};
use fedimint_api_client::api::{
    FederationApiExt, FederationError, FederationGeneralError, FederationResult,
    IModuleFederationApi,
};
use fedimint_api_client::query::{FilterMapThreshold, ThresholdAgreement};
use fedimint_core::envs::BitcoinRpcConfig;
use fedimint_core::module::{ApiAuth, ApiRequestErased, ModuleConsensusVersion};
use fedimint_core::task::{MaybeSend, MaybeSync};
use fedimint_core::{NumPeersExt, PeerId, apply, async_trait_maybe_send};
use fedimint_wallet_common::endpoint_constants::{
    ACTIVATE_CONSENSUS_VERSION_VOTING_ENDPOINT, BITCOIN_KIND_ENDPOINT, BITCOIN_RPC_CONFIG_ENDPOINT,
    BLOCK_COUNT_ENDPOINT, BLOCK_COUNT_LOCAL_ENDPOINT, MODULE_CONSENSUS_VERSION_ENDPOINT,
    PEG_OUT_FEES_ENDPOINT, RECOVERY_COUNT_ENDPOINT, RECOVERY_SLICE_ENDPOINT,
    UTXO_CONFIRMED_ENDPOINT, WALLET_SUMMARY_ENDPOINT, WALLET_SUMMARY_WITH_MATURITY_ENDPOINT,
};
use fedimint_wallet_common::{PegOutFees, RecoveryItem, WalletSummary};

#[apply(async_trait_maybe_send!)]
pub trait WalletFederationApi {
    async fn module_consensus_version(&self) -> FederationResult<ModuleConsensusVersion>;

    async fn fetch_consensus_block_count(&self) -> FederationResult<u64>;

    async fn fetch_peg_out_fees(
        &self,
        address: &Address,
        amount: Amount,
    ) -> FederationResult<Option<PegOutFees>>;

    async fn fetch_bitcoin_rpc_kind(&self, peer_id: PeerId) -> FederationResult<String>;

    async fn fetch_bitcoin_rpc_config(&self, auth: ApiAuth) -> FederationResult<BitcoinRpcConfig>;

    async fn fetch_wallet_summary(&self) -> FederationResult<WalletSummary>;

    async fn fetch_block_count_local(&self) -> FederationResult<u32>;

    async fn is_utxo_confirmed(&self, outpoint: bitcoin::OutPoint) -> FederationResult<bool>;

    async fn activate_consensus_version_voting(&self, auth: ApiAuth) -> FederationResult<()>;

    /// Returns the total number of recovery items stored on the federation
    async fn fetch_recovery_count(&self) -> FederationResult<u64>;

    /// Fetches recovery items in the range `[start, end)` via consensus.
    ///
    /// Retries each peer with backoff until a threshold of peers agree, so a
    /// transient transport failure on one peer (on top of a peer that is
    /// already offline) does not abort the whole recovery.
    async fn fetch_recovery_slice(&self, start: u64, end: u64) -> Vec<RecoveryItem>;
}

#[apply(async_trait_maybe_send!)]
impl<T: ?Sized> WalletFederationApi for T
where
    T: IModuleFederationApi + MaybeSend + MaybeSync + 'static,
{
    async fn module_consensus_version(&self) -> FederationResult<ModuleConsensusVersion> {
        let response = self
            .request_current_consensus(
                MODULE_CONSENSUS_VERSION_ENDPOINT.to_string(),
                ApiRequestErased::default(),
            )
            .await;

        if let Err(e) = &response
            && e.any_peer_error_method_not_found()
        {
            return Ok(ModuleConsensusVersion::new(2, 0));
        }

        response
    }

    async fn is_utxo_confirmed(&self, outpoint: bitcoin::OutPoint) -> FederationResult<bool> {
        let res = self
            .request_current_consensus(
                UTXO_CONFIRMED_ENDPOINT.to_string(),
                ApiRequestErased::new(outpoint),
            )
            .await;

        if let Err(e) = &res
            && e.any_peer_error_method_not_found()
        {
            return Ok(false);
        }

        res
    }

    async fn fetch_consensus_block_count(&self) -> FederationResult<u64> {
        self.request_current_consensus(
            BLOCK_COUNT_ENDPOINT.to_string(),
            ApiRequestErased::default(),
        )
        .await
    }

    async fn fetch_block_count_local(&self) -> FederationResult<u32> {
        let filter_map = |_peer: PeerId, block_count: Option<u32>| ready(Ok(block_count));

        let block_count_responses = self
            .request_with_strategy(
                FilterMapThreshold::<Option<u32>, Option<u32>>::new(
                    filter_map,
                    self.all_peers().to_num_peers().threshold().into(),
                ),
                BLOCK_COUNT_LOCAL_ENDPOINT.to_string(),
                ApiRequestErased::default(),
            )
            .await?;

        let mut response: Vec<u32> = block_count_responses.into_values().flatten().collect();

        if response.is_empty() {
            return Err(FederationError::general(
                BLOCK_COUNT_LOCAL_ENDPOINT.to_string(),
                ApiRequestErased::default(),
                FederationGeneralError::ThresholdFailed {
                    message: "No valid block counts received".to_string(),
                },
            ));
        }

        response.sort_unstable();
        let final_block_count = response[response.len() / 2];

        Ok(final_block_count)
    }

    async fn fetch_peg_out_fees(
        &self,
        address: &Address,
        amount: Amount,
    ) -> FederationResult<Option<PegOutFees>> {
        let params = ApiRequestErased::new((address, amount.to_sat()));

        // Deliberately not `request_current_consensus`. The quote is a pure
        // function of the ordered consensus log, so peers in sync always agree;
        // one that has fallen behind never converges, and `ThresholdConsensus`
        // would re-request it forever while logging nothing at all.
        let quotes = match self
            .request_with_strategy(
                ThresholdAgreement::new(self.all_peers().to_num_peers()),
                PEG_OUT_FEES_ENDPOINT.to_string(),
                params.clone(),
            )
            .await?
        {
            Ok(fees) => return Ok(fees),
            Err(quotes) => quotes,
        };

        let detail = quotes
            .iter()
            .map(|(peer, quote)| match quote {
                Some(fees) => format!(
                    "peer {peer}: {} sats/kvb, weight {}",
                    fees.fee_rate.sats_per_kvb, fees.total_weight
                ),
                None => format!("peer {peer}: no quote"),
            })
            .collect::<Vec<_>>()
            .join("; ");

        Err(FederationError::general(
            PEG_OUT_FEES_ENDPOINT.to_string(),
            params,
            FederationGeneralError::ThresholdFailed {
                message: format!(
                    "Guardians disagree on peg-out fees ({detail}). The quote is consensus \
                     state, so a guardian returning a different value has diverged - most \
                     often because its Bitcoin backend is lagging. The same rate validates \
                     the peg-out, so it cannot be accepted until the federation agrees."
                ),
            },
        ))
    }

    async fn fetch_bitcoin_rpc_kind(&self, peer_id: PeerId) -> FederationResult<String> {
        self.request_single_peer_federation(
            BITCOIN_KIND_ENDPOINT.to_string(),
            ApiRequestErased::default(),
            peer_id,
        )
        .await
    }

    async fn fetch_bitcoin_rpc_config(&self, auth: ApiAuth) -> FederationResult<BitcoinRpcConfig> {
        self.request_admin(
            BITCOIN_RPC_CONFIG_ENDPOINT,
            ApiRequestErased::default(),
            auth,
        )
        .await
    }

    async fn fetch_wallet_summary(&self) -> FederationResult<WalletSummary> {
        // Only the activated rule can make an owned coinbase ineligible. All
        // guardians support the detailed endpoint by then, even for a client
        // that stayed connected throughout the rolling upgrade.
        let endpoint = if self.module_consensus_version().await?
            >= fedimint_wallet_common::COINBASE_MATURITY_MODULE_CONSENSUS_VERSION
        {
            WALLET_SUMMARY_WITH_MATURITY_ENDPOINT
        } else {
            WALLET_SUMMARY_ENDPOINT
        };
        self.request_current_consensus(endpoint.to_string(), ApiRequestErased::default())
            .await
    }

    async fn activate_consensus_version_voting(&self, auth: ApiAuth) -> FederationResult<()> {
        self.request_admin(
            ACTIVATE_CONSENSUS_VERSION_VOTING_ENDPOINT,
            ApiRequestErased::default(),
            auth,
        )
        .await
    }

    async fn fetch_recovery_count(&self) -> FederationResult<u64> {
        self.request_current_consensus::<u64>(
            RECOVERY_COUNT_ENDPOINT.to_string(),
            ApiRequestErased::default(),
        )
        .await
    }

    async fn fetch_recovery_slice(&self, start: u64, end: u64) -> Vec<RecoveryItem> {
        self.request_current_consensus_retry::<Vec<RecoveryItem>>(
            RECOVERY_SLICE_ENDPOINT.to_string(),
            ApiRequestErased::new((start, end)),
        )
        .await
    }
}
