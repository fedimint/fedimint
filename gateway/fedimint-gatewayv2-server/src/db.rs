use bitcoin::hashes::sha256;
use fedimint_core::config::{ClientConfig, FederationId};
use fedimint_core::core::OperationId;
use fedimint_core::db::{Database, DatabaseTransaction, IDatabaseTransactionOpsCoreTyped as _};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::{Amount, OutPoint, impl_db_lookup, impl_db_record};
use fedimint_eventlog::EventLogId;
use fedimint_lnv2_common::LightningInvoice;
use fedimint_lnv2_common::contracts::{IncomingContract, OutgoingContract};

/// Database key prefixes for the gateway's metadata database, mirroring the
/// picomint gateway daemon's schema.
///
/// The gateway persists only what it cannot reconstruct from the wire: the
/// single root entropy, the set of joined federations (their `ClientConfig`),
/// the in-flight LNv2 contracts, the LDK-event idempotency set and the
/// per-federation event-log trailer cursor, and — behind
/// [`DbKeyPrefix::ClientDatabase`] — the namespaced per-federation client
/// databases. Everything else (the gateway identity keypair, the
/// per-federation client secrets) is derived from the root entropy.
///
/// There are no migrations: `gatewaydv2` is a fresh, cloud-only binary, so the
/// schema starts unversioned.
#[repr(u8)]
#[derive(Clone, Debug)]
enum DbKeyPrefix {
    /// The BIP39 root entropy, written once on first boot. Drives the gateway
    /// identity keypair and every per-federation client secret.
    RootEntropy = 0x00,
    /// Prefix under which each federation's isolated client database lives.
    ClientDatabase = 0x01,
    /// `FederationId -> ClientConfig` for every joined federation.
    ClientConfig = 0x02,
    // 0x03 held the set of disabled federations, before removing a federation
    // replaced disabling it; it stays reserved so no old row is misread.
    /// `OperationId -> OutgoingContractRow` for outgoing (send) contracts the
    /// gateway is paying. Keyed by the operation derived from the contract
    /// id, so every contract a sender submits is its own row with its own
    /// events, and a contract is funded once: the forfeit signature is over
    /// the contract, not its funding, so a second funding is refused rather
    /// than paid or forfeited. Resolved through [`DbKeyPrefix::PaymentHash`]
    /// by the LDK `PaymentSuccessful`/`PaymentFailed` handlers to finalize
    /// external sends, and by the receive trailer to finalize direct swaps.
    OutgoingContract = 0x04,
    /// `OperationId -> IncomingContractRow` for registered incoming (receive)
    /// contracts. Keyed by `OperationId::from_encodable(payment_hash)`. Looked
    /// up by the LDK `PaymentClaimable` handler and by `verify`.
    IncomingContract = 0x05,
    /// Set of LDK-event `payment_hash`es already processed by the event loop.
    /// Written atomically with the handler's work, so presence implies the
    /// handler ran to completion and it is safe to skip re-processing.
    ProcessedLdkEvent = 0x06,
    /// `FederationId -> EventLogId`: the cursor for that federation's receive
    /// trailer. Advanced past each dispatched event; a crashed trailer just
    /// re-dispatches idempotently from the persisted cursor on restart.
    TrailerCursor = 0x07,
    /// `sha256::Hash -> OperationId`: the one payment attempt an invoice's
    /// hash ever gets at this gateway, the outgoing contract whose settlement
    /// pays it. Written when the attempt is kicked off, never removed, so a
    /// later funding of the same invoice is refunded on arrival and a hash
    /// never has two payments in flight. LDK events and receive outcomes,
    /// which carry the hash, resolve their outgoing contract through it.
    PaymentHash = 0x08,
}

/// Raw key prefix of a federation's client database within the gateway
/// database. Exposed separately so the LDK event loop can span the gateway
/// and client namespaces with one write transaction (via
/// `DatabaseTransaction::to_ref_with_prefix`).
pub fn client_db_prefix(federation_id: &FederationId) -> Vec<u8> {
    let mut prefix = vec![DbKeyPrefix::ClientDatabase as u8];
    prefix.append(&mut federation_id.consensus_encode_to_vec());
    prefix
}

/// Returns the isolated, prefix-namespaced database for a federation's client.
pub fn get_client_database(db: &Database, federation_id: &FederationId) -> Database {
    db.with_prefix(client_db_prefix(federation_id))
}

/// The BIP39 root entropy, written once on first boot.
#[derive(Clone, Debug, Encodable, Decodable)]
pub struct RootEntropyKey;

impl_db_record!(
    key = RootEntropyKey,
    value = Vec<u8>,
    db_prefix = DbKeyPrefix::RootEntropy,
);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct ClientConfigKey(pub FederationId);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct ClientConfigKeyPrefix;

impl_db_record!(
    key = ClientConfigKey,
    value = ClientConfig,
    db_prefix = DbKeyPrefix::ClientConfig,
);

impl_db_lookup!(key = ClientConfigKey, query_prefix = ClientConfigKeyPrefix);

/// Row describing an outgoing (send) contract the gateway is paying.
#[derive(Debug, Clone, Eq, PartialEq, Encodable, Decodable)]
pub struct OutgoingContractRow {
    pub federation_id: FederationId,
    pub contract: OutgoingContract,
    pub outpoint: OutPoint,
    pub invoice: LightningInvoice,
}

#[derive(Debug, Encodable, Decodable)]
pub struct OutgoingContractKey(pub OperationId);

#[derive(Debug, Encodable, Decodable)]
pub struct OutgoingContractKeyPrefix;

impl_db_record!(
    key = OutgoingContractKey,
    value = OutgoingContractRow,
    db_prefix = DbKeyPrefix::OutgoingContract,
);

impl_db_lookup!(
    key = OutgoingContractKey,
    query_prefix = OutgoingContractKeyPrefix
);

#[derive(Debug, Encodable, Decodable)]
pub struct PaymentHashKey(pub sha256::Hash);

impl_db_record!(
    key = PaymentHashKey,
    value = OperationId,
    db_prefix = DbKeyPrefix::PaymentHash,
);

/// The outgoing contract whose settlement pays the invoice with
/// `payment_hash`, with its operation, or none when the gateway holds no
/// attempt for it, as for a payment the operator made through the CLI.
pub async fn outgoing_contract<Cap: Send>(
    dbtx: &mut DatabaseTransaction<'_, Cap>,
    payment_hash: sha256::Hash,
) -> Option<(OperationId, OutgoingContractRow)> {
    let operation_id = dbtx.get_value(&PaymentHashKey(payment_hash)).await?;

    dbtx.get_value(&OutgoingContractKey(operation_id))
        .await
        .map(|row| (operation_id, row))
}

/// Row describing a registered incoming (receive) contract and the invoice the
/// gateway issued for it.
#[derive(Debug, Clone, Encodable, Decodable)]
pub struct IncomingContractRow {
    pub federation_id: FederationId,
    pub contract: IncomingContract,
    pub invoice: LightningInvoice,
    /// The invoice amount — the contract amount plus the gateway's receive
    /// fee. This is what an inbound HTLC must pay and the claimable amount
    /// asserted when settling it on the lightning node.
    pub amount: Amount,
}

#[derive(Debug, Encodable, Decodable)]
pub struct IncomingContractKey(pub OperationId);

#[derive(Debug, Encodable, Decodable)]
pub struct IncomingContractKeyPrefix;

impl_db_record!(
    key = IncomingContractKey,
    value = IncomingContractRow,
    db_prefix = DbKeyPrefix::IncomingContract,
);

impl_db_lookup!(
    key = IncomingContractKey,
    query_prefix = IncomingContractKeyPrefix
);

#[derive(Debug, Encodable, Decodable)]
pub struct ProcessedLdkEventKey(pub [u8; 32]);

impl_db_record!(
    key = ProcessedLdkEventKey,
    value = (),
    db_prefix = DbKeyPrefix::ProcessedLdkEvent,
);

#[derive(Debug, Encodable, Decodable)]
pub struct TrailerCursorKey(pub FederationId);

impl_db_record!(
    key = TrailerCursorKey,
    value = EventLogId,
    db_prefix = DbKeyPrefix::TrailerCursor,
);
