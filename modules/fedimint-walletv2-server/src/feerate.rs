use fedimint_core::NumPeers;

#[cfg(test)]
mod tests;

pub(super) struct FeeRates {
    pub(super) consensus: u64,
    supported: u64,
}

impl FeeRates {
    pub(super) fn from_votes(peers: NumPeers, votes: &mut [u64]) -> Option<Self> {
        assert!(votes.len() <= peers.total());
        votes.sort_unstable();
        assert!(votes.first() <= votes.last());

        // Keep the historical rank for transaction validation.
        let consensus = *votes.get(peers.threshold() - 1)?;
        // The threshold is at least one_honest(), so there are enough votes to
        // count from the high end. Unlike the consensus rank, this rank moves
        // down when votes are missing and includes at least one honest voter.
        let supported = votes[votes.len() - peers.one_honest()];
        Some(Self {
            consensus,
            supported,
        })
    }

    pub(super) fn enough_votes(&self, floor: u64) -> bool {
        self.consensus.max(floor) <= self.supported.max(floor)
    }
}
