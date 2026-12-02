pub const CONSENSUS_BLOCK_COUNT_ENDPOINT: &str = "consensus_block_count";
pub const CONSENSUS_FEERATE_ENDPOINT: &str = "consensus_feerate";
pub const FEDERATION_WALLET_ENDPOINT: &str = "federation_wallet";
pub const RECEIVE_FEE_ENDPOINT: &str = "receive_fee";
pub const SEND_FEE_ENDPOINT: &str = "send_fee";
pub const TRANSACTION_ID_ENDPOINT: &str = "transaction_id";
pub const OUTPUT_INFO_SLICE_ENDPOINT: &str = "output_info_slice";
pub const PENDING_TRANSACTION_CHAIN_ENDPOINT: &str = "pending_transaction_chain";
pub const TRANSACTION_CHAIN_ENDPOINT: &str = "transaction_chain";
pub const PENDING_OUTPUTS_ENDPOINT: &str = "pending_outputs";
pub const FROST_FINALIZATION_STATS_ENDPOINT: &str = "frost_finalization_stats";

/// Maximum page size for output information.
pub const OUTPUT_INFO_SLICE_SIZE: u64 = 1_000;
