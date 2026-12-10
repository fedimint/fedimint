use std::collections::BTreeMap;
use std::iter::once;

use anyhow::{Context, bail, ensure};
use bls12_381::{G2Projective, Scalar};
use fedimint_core::bitcoin::hashes::sha256;
use fedimint_core::config::{DkgMessageG2, P2PMessage};
use fedimint_core::encoding::Encodable as _;
use fedimint_core::net::{DynP2PConnections, Recipient};
use fedimint_core::{NumPeers, PeerId};
use fedimint_server_core::config::{eval_poly_g2, g2, scalar};
use group::Curve;
use group::ff::Field;
use rand::rngs::OsRng;
use tracing::trace;

use super::receive_from_peer_with_progress;

// Implementation of the classic Pedersen DKG for G2. One run generates any
// number of independent keys, so callers that need many keys, such as one per
// mint denomination, pay for the three message rounds only once.

struct DkgG2 {
    num_peers: NumPeers,
    identity: PeerId,
    /// One secret polynomial per key.
    polynomials: Vec<Vec<Scalar>>,
    hash_commitments: BTreeMap<PeerId, sha256::Hash>,
    /// Each peer's polynomial commitments of all keys, concatenated as they
    /// are sent: key `k`'s commitment is the `k`-th run of `threshold` points.
    commitments: BTreeMap<PeerId, Vec<G2Projective>>,
    /// The shares each peer sent us, one per key.
    sk_shares: BTreeMap<PeerId, Vec<Scalar>>,
}

impl DkgG2 {
    fn new(num_peers: NumPeers, identity: PeerId, keys: usize) -> Self {
        let polynomials = (0..keys)
            .map(|_| {
                (0..num_peers.threshold())
                    .map(|_| Scalar::random(&mut OsRng))
                    .collect::<Vec<Scalar>>()
            })
            .collect::<Vec<Vec<Scalar>>>();

        let commitments = polynomials
            .iter()
            .flatten()
            .map(g2)
            .collect::<Vec<G2Projective>>();

        DkgG2 {
            num_peers,
            identity,
            polynomials,
            hash_commitments: once((identity, commitments.consensus_hash_sha256())).collect(),
            commitments: once((identity, commitments)).collect(),
            sk_shares: BTreeMap::new(),
        }
    }

    fn keys(&self) -> usize {
        self.polynomials.len()
    }

    /// The polynomial commitment of key `key` that `peer` sent us.
    fn commitment(&self, peer: PeerId, key: usize) -> &[G2Projective] {
        let threshold = self.num_peers.threshold();
        &self.commitments[&peer][key * threshold..(key + 1) * threshold]
    }

    fn initial_message(&self) -> DkgMessageG2 {
        DkgMessageG2::Hash(self.hash_commitments[&self.identity])
    }

    /// Checks the share `s` of key `key` that `peer` sent us against its
    /// polynomial commitment.
    fn is_valid_share(&self, peer: PeerId, key: usize, s: Scalar) -> bool {
        eval_poly_g2(self.commitment(peer, key), &self.identity) == g2(&s).to_affine()
    }

    /// Runs a single step of the DKG algorithm
    fn step(&mut self, peer: PeerId, msg: DkgMessageG2) -> anyhow::Result<DkgStepG2> {
        trace!(?peer, ?msg, "Running DKG G2 step");
        match msg {
            DkgMessageG2::Hash(hash) => {
                ensure!(
                    self.hash_commitments.insert(peer, hash).is_none(),
                    "DKG G2: peer {peer} sent us two hash commitments."
                );

                if self.hash_commitments.len() == self.num_peers.total() {
                    return Ok(DkgStepG2::Broadcast(DkgMessageG2::Commitment(
                        self.commitments[&self.identity].clone(),
                    )));
                }
            }
            DkgMessageG2::Commitment(commitments) => {
                ensure!(
                    commitments.len() == self.keys() * self.num_peers.threshold(),
                    "DKG G2: peer {peer} sent {} commitment points instead of {} for {} keys \
                     of degree {}.",
                    commitments.len(),
                    self.keys() * self.num_peers.threshold(),
                    self.keys(),
                    self.num_peers.threshold() - 1
                );

                ensure!(
                    *self.hash_commitments.get(&peer).with_context(|| format!(
                        "DKG G2: hash commitment not found for peer {peer}"
                    ))? == commitments.consensus_hash_sha256(),
                    "DKG G2: polynomial commitments from peer {peer} do not match their hash."
                );

                ensure!(
                    self.commitments.insert(peer, commitments).is_none(),
                    "DKG G2: peer {peer} sent us two commitments."
                );

                // Once everyone has send their commitments, send out the key shares...

                if self.commitments.len() == self.num_peers.total() {
                    let mut messages = vec![];

                    for peer in self.num_peers.peer_ids() {
                        let shares = self
                            .polynomials
                            .iter()
                            .map(|polynomial| eval_poly_scalar(polynomial, &scalar(&peer)))
                            .collect::<Vec<Scalar>>();

                        if peer == self.identity {
                            self.sk_shares.insert(self.identity, shares);
                        } else {
                            messages.push((peer, DkgMessageG2::Share(shares)));
                        }
                    }

                    return Ok(DkgStepG2::Messages(messages));
                }
            }
            DkgMessageG2::Share(shares) => {
                ensure!(
                    self.commitments.contains_key(&peer),
                    "DKG G2: polynomial commitment not found for peer {peer}."
                );

                ensure!(
                    shares.len() == self.keys(),
                    "DKG G2: peer {peer} sent shares for {} keys instead of {}.",
                    shares.len(),
                    self.keys()
                );

                ensure!(
                    self.sk_shares.insert(peer, shares).is_none(),
                    "Peer {peer} sent us two sk shares."
                );

                if self.sk_shares.len() == self.num_peers.total() {
                    return (0..self.keys())
                        .map(|key| self.finish_key(key))
                        .collect::<anyhow::Result<Vec<_>>>()
                        .map(DkgStepG2::Result);
                }
            }
        }

        Ok(DkgStepG2::Messages(vec![]))
    }

    /// Combines all peers' shares and commitments of key `key` into our
    /// secret key share and the public key polynomial.
    fn finish_key(&self, key: usize) -> anyhow::Result<(Vec<G2Projective>, Scalar)> {
        let sks = self.sk_shares.values().map(|shares| shares[key]).sum();

        let pks: Vec<G2Projective> = (0..self.num_peers.threshold())
            .map(|i| {
                self.commitments
                    .values()
                    .map(|commitments| commitments[key * self.num_peers.threshold() + i])
                    .reduce(|a, b| a + b)
                    .expect("DKG G2: polynomial commitments are empty.")
            })
            .collect();

        // We only ever use the sum of the shares, so checking the sum against
        // the summed commitments verifies everything the result depends on,
        // at the cost of checking a single share. Invalid shares whose errors
        // cancel out go undetected. That leaves our key share exactly as
        // honest shares would, and no step uses individual shares or blames a
        // dealer: this DKG has no complaint phase and aborts on a failed
        // check. Only on failure do we check each share, to name the peers
        // that sent invalid ones.
        if eval_poly_g2(&pks, &self.identity) != g2(&sks).to_affine() {
            let invalid = self
                .sk_shares
                .iter()
                .filter(|(peer, shares)| !self.is_valid_share(**peer, key, shares[key]))
                .map(|(peer, _)| peer.to_string())
                .collect::<Vec<String>>()
                .join(", ");

            bail!("DKG G2: shares from peers {invalid} are invalid.");
        }

        Ok((pks, sks))
    }
}

/// Runs the DKG G2 algorithm with our peers, generating `keys` independent
/// keys. We do not handle any unexpected messages and all peers are expected
/// to be cooperative.
pub async fn run_dkg_g2(
    num_peers: NumPeers,
    identity: PeerId,
    connections: &DynP2PConnections<P2PMessage>,
    keys: usize,
) -> anyhow::Result<Vec<(Vec<G2Projective>, Scalar)>> {
    let mut dkg = DkgG2::new(num_peers, identity, keys);

    connections.send(
        Recipient::Everyone,
        P2PMessage::DkgG2(dkg.initial_message()),
    );

    loop {
        for peer in num_peers.peer_ids().filter(|p| *p != identity) {
            let message = receive_from_peer_with_progress(connections, peer, "DKG G2")
                .await
                .context("Unexpected shutdown of p2p connections during dkg g2")?;

            let message = match message {
                P2PMessage::DkgG2(message) => message,
                _ => bail!("Received unexpected message during DKG G2: {message:?}"),
            };

            match dkg.step(peer, message)? {
                DkgStepG2::Broadcast(message) => {
                    connections.send(Recipient::Everyone, P2PMessage::DkgG2(message));
                }
                DkgStepG2::Messages(messages) => {
                    for (peer, message) in messages {
                        connections.send(Recipient::Peer(peer), P2PMessage::DkgG2(message));
                    }
                }
                DkgStepG2::Result(result) => {
                    return Ok(result);
                }
            }
        }
    }
}

fn eval_poly_scalar(coefficients: &[Scalar], x: &Scalar) -> Scalar {
    coefficients
        .iter()
        .copied()
        .rev()
        .reduce(|acc, coefficient| acc * x + coefficient)
        .expect("We have at least one coefficient")
}

enum DkgStepG2 {
    Broadcast(DkgMessageG2),
    Messages(Vec<(PeerId, DkgMessageG2)>),
    Result(Vec<(Vec<G2Projective>, Scalar)>),
}

#[cfg(test)]
mod tests;
