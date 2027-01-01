use bitcoin_hashes::Hash;
use fedimint_core::TransactionId;
use fedimint_core::core::OperationId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;

use super::{ReceiveSMCommon, ReceiveSMState, ReceiveStateMachine};

// Frozen layout of the states before the recovery was added
#[derive(Encodable)]
struct OldReceiveStateMachine {
    common: OldReceiveSMCommon,
    state: OldReceiveSMState,
}

#[derive(Encodable)]
struct OldReceiveSMCommon {
    operation_id: OperationId,
    txid: TransactionId,
}

#[derive(Encodable)]
enum OldReceiveSMState {
    Pending,
    Success,
    Rejected(String),
}

#[test]
fn previous_receive_states_decode_unchanged() {
    let operation_id = OperationId([1; 32]);
    let txid = TransactionId::from_byte_array([2; 32]);

    for (old_state, state) in [
        (OldReceiveSMState::Pending, ReceiveSMState::Pending),
        (OldReceiveSMState::Success, ReceiveSMState::Success),
        (
            OldReceiveSMState::Rejected("spent".to_string()),
            ReceiveSMState::Rejected("spent".to_string()),
        ),
    ] {
        let expected = ReceiveStateMachine {
            common: ReceiveSMCommon { operation_id, txid },
            state,
        };
        let bytes = OldReceiveStateMachine {
            common: OldReceiveSMCommon { operation_id, txid },
            state: old_state,
        }
        .consensus_encode_to_vec();
        let decoded =
            ReceiveStateMachine::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default())
                .unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.consensus_encode_to_vec(), bytes);
    }
}
