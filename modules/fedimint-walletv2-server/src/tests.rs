use fedimint_walletv2_common::WalletConsensusItem;

use super::feerate_proposal;

#[test]
fn feerate_is_only_proposed_while_it_differs_from_the_recorded_vote() {
    // nothing recorded yet, so we propose our vote
    assert_eq!(
        feerate_proposal(None, Some(2000)),
        Some(WalletConsensusItem::Feerate(Some(2000)))
    );

    // once it is recorded we stay silent while the source is unchanged
    assert_eq!(feerate_proposal(Some(Some(2000)), Some(2000)), None);

    // a changed fee rate is proposed again
    assert_eq!(
        feerate_proposal(Some(Some(2000)), Some(3000)),
        Some(WalletConsensusItem::Feerate(Some(3000)))
    );

    // losing the source retracts the recorded vote
    assert_eq!(
        feerate_proposal(Some(Some(2000)), None),
        Some(WalletConsensusItem::Feerate(None))
    );

    // once the retraction is recorded we stay silent again, which tells a
    // recorded retraction apart from a vote that was never recorded
    assert_eq!(feerate_proposal(Some(None), None), None);
    assert_eq!(
        feerate_proposal(None, None),
        Some(WalletConsensusItem::Feerate(None))
    );
}
