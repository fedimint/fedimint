use std::collections::{BTreeMap, VecDeque};

use bls12_381::Scalar;
use fedimint_core::config::DkgMessageG2;
use fedimint_core::{NumPeersExt, PeerId};
use fedimint_server_core::config::{eval_poly_g2, g2};
use group::Curve;
use group::ff::Field;

use super::{DkgG2, DkgOutputG2, DkgStepG2};

const NUM_PEERS: u16 = 7;

/// Runs a full DKG between `NUM_PEERS` peers in memory. `tamper` is called with
/// `(sender, receiver, message)` for every message and may modify it. Returns
/// the error of the first peer that fails.
fn run_dkg(
    count: usize,
    mut tamper: impl FnMut(PeerId, PeerId, &mut DkgMessageG2),
) -> anyhow::Result<BTreeMap<PeerId, DkgOutputG2>> {
    let peers = (0..NUM_PEERS).map(PeerId::from).collect::<Vec<PeerId>>();

    let mut dkgs = peers
        .iter()
        .map(|peer| (*peer, DkgG2::new(peers.to_num_peers(), *peer, count)))
        .collect::<BTreeMap<PeerId, DkgG2>>();

    let mut steps = dkgs
        .iter()
        .map(|(peer, dkg)| (*peer, DkgStepG2::Broadcast(DkgMessageG2::Hash(hash_of(dkg)))))
        .collect::<VecDeque<(PeerId, DkgStepG2)>>();

    let mut keys = BTreeMap::new();

    while keys.len() < peers.len() {
        match steps.pop_front().expect("The DKG must not stall") {
            (send_peer, DkgStepG2::Broadcast(message)) => {
                for receive_peer in peers.iter().filter(|p| **p != send_peer) {
                    let mut message = message.clone();
                    tamper(send_peer, *receive_peer, &mut message);

                    let step = dkgs
                        .get_mut(receive_peer)
                        .expect("Peer exists")
                        .step(send_peer, message)?;

                    steps.push_back((*receive_peer, step));
                }
            }
            (send_peer, DkgStepG2::Messages(messages)) => {
                for (receive_peer, mut message) in messages {
                    tamper(send_peer, receive_peer, &mut message);

                    let step = dkgs
                        .get_mut(&receive_peer)
                        .expect("Peer exists")
                        .step(send_peer, message)?;

                    steps.push_back((receive_peer, step));
                }
            }
            (send_peer, DkgStepG2::Result(step_keys)) => {
                keys.insert(send_peer, step_keys);
            }
        }
    }

    assert!(steps.is_empty());

    Ok(keys)
}

fn hash_of(dkg: &DkgG2) -> fedimint_core::bitcoin::hashes::sha256::Hash {
    match dkg.initial_message() {
        DkgMessageG2::Hash(hash) => hash,
        _ => panic!("The initial message is a hash"),
    }
}

fn assert_consistent(keys: BTreeMap<PeerId, DkgOutputG2>, count: usize) {
    assert_eq!(keys.len(), usize::from(NUM_PEERS));

    for (peer, outputs) in &keys {
        assert_eq!(outputs.len(), count);

        for (poly_g2, sks) in outputs {
            assert_eq!(poly_g2.len(), 5);
            assert_eq!(eval_poly_g2(poly_g2, peer), g2(sks).to_affine());
        }
    }

    // All peers agree on the public polynomials, which differ between keys
    let reference = &keys[&PeerId::from(0)];

    for outputs in keys.values() {
        for (key, (poly_g2, _)) in outputs.iter().enumerate() {
            assert_eq!(poly_g2, &reference[key].0);
        }
    }

    for key in 1..count {
        assert_ne!(reference[key].0, reference[key - 1].0);
    }
}

#[test_log::test]
fn test_dkg_g2() {
    assert_consistent(run_dkg(1, |_, _, _| {}).expect("DKG succeeds"), 1);
}

#[test_log::test]
fn test_dkg_g2_batch() {
    assert_consistent(run_dkg(42, |_, _, _| {}).expect("DKG succeeds"), 42);
}

#[test_log::test]
fn test_dkg_g2_invalid_share_names_culprit() {
    let culprit = PeerId::from(2);
    let victim = PeerId::from(4);

    let err = run_dkg(3, |from, to, message| {
        if let DkgMessageG2::Share(shares) = message {
            if from == culprit && to == victim {
                shares[1] += Scalar::one();
            }
        }
    })
    .expect_err("The invalid share must be detected");

    let err = err.to_string();
    assert!(err.contains("key 1"), "{err}");
    assert!(err.contains(&culprit.to_string()), "{err}");
    assert!(err.contains("invalid"), "{err}");
}

/// Two peers sending offsetting invalid shares go unnoticed by the aggregated
/// check, which is fine since the resulting key share is the same as if they
/// had sent valid ones.
#[test_log::test]
fn test_dkg_g2_offsetting_shares_yield_valid_keys() {
    let victim = PeerId::from(0);
    let delta = Scalar::from(42);

    let keys = run_dkg(2, |from, to, message| {
        if let DkgMessageG2::Share(shares) = message {
            if to == victim && from == PeerId::from(1) {
                shares[0] += delta;
            }
            if to == victim && from == PeerId::from(2) {
                shares[0] -= delta;
            }
        }
    })
    .expect("The aggregate is valid");

    assert_consistent(keys, 2);
}

#[test_log::test]
fn test_dkg_g2_rejects_wrong_commitment() {
    // Does not match the hash
    run_dkg(2, |from, _, message| {
        if let DkgMessageG2::Commitment(commitment) = message {
            if from == PeerId::from(3) {
                commitment[0][0] += g2(&Scalar::one());
            }
        }
    })
    .expect_err("A commitment not matching its hash must be rejected");

    // Wrong number of keys
    run_dkg(2, |from, _, message| {
        if let DkgMessageG2::Commitment(commitment) = message {
            if from == PeerId::from(3) {
                commitment.pop();
            }
        }
    })
    .expect_err("A commitment for the wrong number of keys must be rejected");

    // Wrong degree
    run_dkg(2, |from, _, message| {
        if let DkgMessageG2::Commitment(commitment) = message {
            if from == PeerId::from(3) {
                commitment[1].pop();
            }
        }
    })
    .expect_err("A commitment of the wrong degree must be rejected");
}

#[test_log::test]
fn test_dkg_g2_rejects_wrong_number_of_shares() {
    run_dkg(2, |from, _, message| {
        if let DkgMessageG2::Share(shares) = message {
            if from == PeerId::from(3) {
                shares.pop();
            }
        }
    })
    .expect_err("A wrong number of shares must be rejected");
}
