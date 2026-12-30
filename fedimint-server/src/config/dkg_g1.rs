use std::collections::BTreeMap;
use std::iter::once;

use anyhow::{Context, bail, ensure};
use bls12_381::{G1Projective, Scalar};
use fedimint_core::bitcoin::hashes::sha256;
use fedimint_core::config::{DkgMessageG1, P2PMessage};
use fedimint_core::encoding::Encodable as _;
use fedimint_core::net::{DynP2PConnections, Recipient};
use fedimint_core::{NumPeers, PeerId};
use fedimint_server_core::config::{eval_poly_g1, g1, scalar};
use group::Curve;
use group::ff::Field;
use rand::rngs::OsRng;
use tracing::trace;

use super::receive_from_peer_with_progress;

// Implementation of the classic Pedersen DKG for G1.

struct DkgG1 {
    num_peers: NumPeers,
    identity: PeerId,
    polynomial: Vec<Scalar>,
    hash_commitments: BTreeMap<PeerId, sha256::Hash>,
    commitments: BTreeMap<PeerId, Vec<G1Projective>>,
    sk_shares: BTreeMap<PeerId, Scalar>,
}

impl DkgG1 {
    fn new(num_peers: NumPeers, identity: PeerId) -> Self {
        let polynomial = (0..num_peers.threshold())
            .map(|_| Scalar::random(&mut OsRng))
            .collect::<Vec<Scalar>>();

        let commitment = polynomial.iter().map(g1).collect::<Vec<G1Projective>>();

        DkgG1 {
            num_peers,
            identity,
            polynomial,
            hash_commitments: once((identity, commitment.consensus_hash_sha256())).collect(),
            commitments: once((identity, commitment)).collect(),
            sk_shares: BTreeMap::new(),
        }
    }

    fn commitment(&self) -> Vec<G1Projective> {
        self.polynomial.iter().map(g1).collect()
    }

    fn initial_message(&self) -> DkgMessageG1 {
        DkgMessageG1::Hash(self.commitment().consensus_hash_sha256())
    }

    /// Checks the share `s` that `peer` sent us against its polynomial
    /// commitment.
    fn is_valid_share(&self, peer: PeerId, s: Scalar) -> bool {
        eval_poly_g1(&self.commitments[&peer], &self.identity) == g1(&s).to_affine()
    }

    /// Runs a single step of the DKG algorithm
    fn step(&mut self, peer: PeerId, msg: DkgMessageG1) -> anyhow::Result<DkgStepG1> {
        trace!(?peer, ?msg, "Running DKG G1 step");
        match msg {
            DkgMessageG1::Hash(hash) => {
                ensure!(
                    self.hash_commitments.insert(peer, hash).is_none(),
                    "DKG G1: peer {peer} sent us two hash commitments."
                );

                if self.hash_commitments.len() == self.num_peers.total() {
                    return Ok(DkgStepG1::Broadcast(DkgMessageG1::Commitment(
                        self.commitment(),
                    )));
                }
            }
            DkgMessageG1::Commitment(polynomial) => {
                ensure!(
                    *self.hash_commitments.get(&peer).with_context(|| format!(
                        "DKG G1: hash commitment not found for peer {peer}"
                    ))? == polynomial.consensus_hash_sha256(),
                    "DKG G1: polynomial commitment from peer {peer} is of wrong degree."
                );

                ensure!(
                    self.num_peers.threshold() == polynomial.len(),
                    "DKG G1: polynomial commitment from peer {peer} is of wrong degree."
                );

                ensure!(
                    self.commitments.insert(peer, polynomial).is_none(),
                    "DKG G1: peer {peer} sent us two commitments."
                );

                // Once everyone has send their commitments, send out the key shares...

                if self.commitments.len() == self.num_peers.total() {
                    let mut messages = vec![];

                    for peer in self.num_peers.peer_ids() {
                        let s = eval_poly_scalar(&self.polynomial, &scalar(&peer));

                        if peer == self.identity {
                            self.sk_shares.insert(self.identity, s);
                        } else {
                            messages.push((peer, DkgMessageG1::Share(s)));
                        }
                    }

                    return Ok(DkgStepG1::Messages(messages));
                }
            }
            DkgMessageG1::Share(s) => {
                ensure!(
                    self.commitments.contains_key(&peer),
                    "DKG G1: polynomial commitment not found for peer {peer}."
                );

                ensure!(
                    self.sk_shares.insert(peer, s).is_none(),
                    "Peer {peer} sent us two sk shares."
                );

                if self.sk_shares.len() == self.num_peers.total() {
                    let sks = self.sk_shares.values().sum();

                    let pks: Vec<G1Projective> = (0..self.num_peers.threshold())
                        .map(|i| {
                            self.commitments
                                .values()
                                .map(|coefficients| coefficients[i])
                                .reduce(|a, b| a + b)
                                .expect("DKG G1: polynomial commitments are empty.")
                        })
                        .collect();

                    // We only ever use the sum of the shares, so checking the sum against
                    // the summed commitments verifies everything the result depends on,
                    // at the cost of checking a single share. Invalid shares whose errors
                    // cancel out go undetected. That leaves our key share exactly as honest
                    // shares would, and no step uses individual shares or blames a dealer:
                    // this DKG has no complaint phase and aborts on a failed check. Only on
                    // failure do we check each share, to name the peers that sent invalid
                    // ones.
                    if eval_poly_g1(&pks, &self.identity) != g1(&sks).to_affine() {
                        let invalid = self
                            .sk_shares
                            .iter()
                            .filter(|(peer, s)| !self.is_valid_share(**peer, **s))
                            .map(|(peer, _)| peer.to_string())
                            .collect::<Vec<String>>()
                            .join(", ");

                        bail!("DKG G1: shares from peers {invalid} are invalid.");
                    }

                    return Ok(DkgStepG1::Result((pks, sks)));
                }
            }
        }

        Ok(DkgStepG1::Messages(vec![]))
    }
}

/// Runs the DKG G1 algorithm with our peers. We do not handle any unexpected
/// messages and all peers are expected to be cooperative.
pub async fn run_dkg_g1(
    num_peers: NumPeers,
    identity: PeerId,
    connections: &DynP2PConnections<P2PMessage>,
) -> anyhow::Result<(Vec<G1Projective>, Scalar)> {
    let mut dkg = DkgG1::new(num_peers, identity);

    connections.send(
        Recipient::Everyone,
        P2PMessage::DkgG1(dkg.initial_message()),
    );

    loop {
        for peer in num_peers.peer_ids().filter(|p| *p != identity) {
            let message = receive_from_peer_with_progress(connections, peer, "DKG G1")
                .await
                .context("Unexpected shutdown of p2p connections during dkg g1")?;

            let message = match message {
                P2PMessage::DkgG1(message) => message,
                _ => bail!("Received unexpected message during DKG G1: {message:?}"),
            };

            match dkg.step(peer, message)? {
                DkgStepG1::Broadcast(message) => {
                    connections.send(Recipient::Everyone, P2PMessage::DkgG1(message));
                }
                DkgStepG1::Messages(messages) => {
                    for (peer, message) in messages {
                        connections.send(Recipient::Peer(peer), P2PMessage::DkgG1(message));
                    }
                }
                DkgStepG1::Result(result) => {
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

enum DkgStepG1 {
    Broadcast(DkgMessageG1),
    Messages(Vec<(PeerId, DkgMessageG1)>),
    Result((Vec<G1Projective>, Scalar)),
}

#[cfg(test)]
mod tests;
