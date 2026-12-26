use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::{BitcoinHash, OutPoint, OutPointRange, TransactionId};

use super::ReceiveSMState;

/// A structural mirror of [`ReceiveSMState`], pinning the persisted
/// variant order: the first four variants are the enum as encoded by
/// clients from before the claim transaction was watched for rejection
/// (with `ClaimingLegacy` under its original name), and the appended
/// variants are what current clients persist. The derive assigns variant
/// indices in declaration order, so any reorder or insertion in
/// [`ReceiveSMState`] breaks this test instead of corrupting the decoding
/// of existing databases.
#[derive(Encodable)]
enum MirrorReceiveSMState {
    Pending,
    Claiming(Vec<OutPoint>),
    Expired,
    Uneconomical,
    ClaimingCurrent { change: OutPointRange },
    Claimed { change: OutPointRange },
    Failed,
}

#[test]
fn pins_receive_state_variant_encoding() {
    let txid = TransactionId::from_byte_array([42; 32]);

    let out_points = vec![OutPoint { txid, out_idx: 7 }];

    let change = OutPointRange::new_single(txid, 3).expect("Valid index");

    let cases = [
        (MirrorReceiveSMState::Pending, ReceiveSMState::Pending),
        (
            MirrorReceiveSMState::Claiming(out_points.clone()),
            ReceiveSMState::ClaimingLegacy(out_points),
        ),
        (MirrorReceiveSMState::Expired, ReceiveSMState::Expired),
        (
            MirrorReceiveSMState::Uneconomical,
            ReceiveSMState::Uneconomical,
        ),
        (
            MirrorReceiveSMState::ClaimingCurrent { change },
            ReceiveSMState::Claiming { change },
        ),
        (
            MirrorReceiveSMState::Claimed { change },
            ReceiveSMState::Claimed { change },
        ),
        (MirrorReceiveSMState::Failed, ReceiveSMState::Failed),
    ];

    for (mirror, expected) in cases {
        let decoded = ReceiveSMState::consensus_decode_whole(
            &mirror.consensus_encode_to_vec(),
            &ModuleDecoderRegistry::default(),
        )
        .expect("Pinned state should decode");

        assert_eq!(decoded, expected);
    }
}
