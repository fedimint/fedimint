use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::impl_db_record;
use fedimint_core::secp256k1::PublicKey;
use fedimint_core::util::SafeUrl;
use strum::EnumIter;

#[repr(u8)]
#[derive(Clone, EnumIter, Debug)]
pub enum DbKeyPrefix {
    Gateway = 0x41,
    /// Cursor of clients that only looked for lnurl receives in the stream, it
    /// may have passed contracts of receives that are still pending
    LegacyIncomingContractStreamIndex = 0x42,
    IncomingContractStreamIndex = 0x43,
    /// Prefixes between 0xb0..=0xcf shall all be considered allocated for
    /// historical and future external use
    ExternalReservedStart = 0xb0,
    /// Prefixes between 0xd0..=0xff shall all be considered allocated for
    /// historical and future internal use
    CoreInternalReservedStart = 0xd0,
    CoreInternalReservedEnd = 0xff,
}

#[derive(Debug, Encodable, Decodable)]
pub struct GatewayKey(pub PublicKey);

impl_db_record!(
    key = GatewayKey,
    value = SafeUrl,
    db_prefix = DbKeyPrefix::Gateway,
);

#[derive(Debug, Encodable, Decodable)]
pub struct LegacyIncomingContractStreamIndexKey;

impl_db_record!(
    key = LegacyIncomingContractStreamIndexKey,
    value = u64,
    db_prefix = DbKeyPrefix::LegacyIncomingContractStreamIndex
);

#[derive(Debug, Encodable, Decodable)]
pub struct IncomingContractStreamIndexKey;

impl_db_record!(
    key = IncomingContractStreamIndexKey,
    value = u64,
    db_prefix = DbKeyPrefix::IncomingContractStreamIndex
);
