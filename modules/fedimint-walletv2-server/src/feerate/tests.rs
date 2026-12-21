use super::{FeeRates, NumPeers};

#[test]
fn missing_votes_do_not_change_the_consensus_rank() {
    for total in 1..=32 {
        let peers = NumPeers::from(total);
        for present in 0..=total {
            let mut votes: Vec<_> = (1..=present as u64).rev().collect();
            let expected = (present >= peers.threshold()).then_some(peers.threshold() as u64);
            let rates = FeeRates::from_votes(peers, &mut votes);
            assert_eq!(rates.as_ref().map(|rates| rates.consensus), expected);
            if let Some(rates) = rates {
                let supporting_votes = votes
                    .iter()
                    .filter(|&&vote| vote >= rates.consensus)
                    .count();
                assert_eq!(rates.enough_votes(0), supporting_votes > peers.max_evil());
            }
        }
    }
}

#[test]
fn tied_votes_or_the_stack_floor_can_support_a_quote() {
    let peers = NumPeers::from(4);
    let tied = FeeRates::from_votes(peers, &mut [10, 20, 20]).unwrap();
    assert!(tied.enough_votes(0));

    let untied = FeeRates::from_votes(peers, &mut [10, 20, 30]).unwrap();
    assert!(!untied.enough_votes(29));
    assert!(untied.enough_votes(30));

    assert!(FeeRates::from_votes(peers, &mut [10, 20]).is_none());
}
