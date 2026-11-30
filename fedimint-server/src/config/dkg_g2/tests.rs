use std::collections::{BTreeMap, VecDeque};

use bls12_381::{G2Projective, Scalar};
use fedimint_core::config::DkgMessageG2;
use fedimint_core::{NumPeersExt, PeerId};
use fedimint_server_core::config::{eval_poly_g2, g2};
use group::Curve;

use super::{DkgG2, DkgStepG2};

/// Runs a DKG among 7 peers. `tamper` may rewrite each message one peer sends
/// to another. Returns each peer's result, or the error that stopped it.
fn run_dkg(
    tamper: impl Fn(PeerId, PeerId, DkgMessageG2) -> DkgMessageG2,
) -> BTreeMap<PeerId, anyhow::Result<(Vec<G2Projective>, Scalar)>> {
    let peers = (0..7_u16).map(PeerId::from).collect::<Vec<PeerId>>();

    let mut dkgs = peers
        .iter()
        .map(|peer| (*peer, DkgG2::new(peers.to_num_peers(), *peer)))
        .collect::<BTreeMap<PeerId, DkgG2>>();

    let mut steps = dkgs
        .iter()
        .map(|(peer, dkg)| (*peer, DkgStepG2::Broadcast(dkg.initial_message())))
        .collect::<VecDeque<(PeerId, DkgStepG2)>>();

    let mut results = BTreeMap::new();

    while let Some((send_peer, step)) = steps.pop_front() {
        let messages = match step {
            DkgStepG2::Broadcast(message) => peers
                .iter()
                .filter(|p| **p != send_peer)
                .map(|p| (*p, message.clone()))
                .collect(),
            DkgStepG2::Messages(messages) => messages,
            DkgStepG2::Result(keys) => {
                results.insert(send_peer, Ok(keys));
                continue;
            }
        };

        for (receive_peer, message) in messages {
            if results.contains_key(&receive_peer) {
                continue;
            }

            let message = tamper(send_peer, receive_peer, message);

            match dkgs
                .get_mut(&receive_peer)
                .unwrap()
                .step(send_peer, message)
            {
                Ok(step) => steps.push_back((receive_peer, step)),
                Err(err) => {
                    results.insert(receive_peer, Err(err));
                }
            }
        }
    }

    results
}

#[test_log::test]
fn test_dkg_g2() {
    let results = run_dkg(|_, _, message| message);

    assert_eq!(results.len(), 7);

    let mut polys = vec![];

    for (peer, result) in results {
        let (poly_g2, sks) = result.unwrap();

        assert_eq!(poly_g2.len(), 5);
        assert_eq!(eval_poly_g2(&poly_g2, &peer), g2(&sks).to_affine());

        polys.push(poly_g2);
    }

    assert!(
        polys.windows(2).all(|w| w[0] == w[1]),
        "all peers agree on the public key polynomial"
    );
}

#[test_log::test]
fn test_dkg_g2_rejects_invalid_share() {
    let (cheater, victim) = (PeerId::from(5), PeerId::from(2));

    let results = run_dkg(|send_peer, receive_peer, message| match message {
        DkgMessageG2::Share(s) if (send_peer, receive_peer) == (cheater, victim) => {
            DkgMessageG2::Share(s + Scalar::one())
        }
        message => message,
    });

    assert_eq!(results.len(), 7, "every peer finished or failed");

    for (peer, result) in results {
        if peer == victim {
            let err = result.expect_err("the victim must reject the invalid share");
            assert_eq!(
                err.to_string(),
                format!("DKG G2: shares from peers {cheater} are invalid.")
            );
        } else {
            result.expect("the other peers received valid shares");
        }
    }
}

#[test_log::test]
fn test_dkg_g2_accepts_invalid_shares_that_cancel_out() {
    // Two peers can shift their shares to one victim by opposite amounts. The
    // victim only uses the sum of its shares, which is unchanged, so its key
    // share still matches the federation's public key polynomial.
    let victim = PeerId::from(2);

    let results = run_dkg(|send_peer, receive_peer, message| match message {
        DkgMessageG2::Share(s) if receive_peer == victim && send_peer == PeerId::from(4) => {
            DkgMessageG2::Share(s + Scalar::one())
        }
        DkgMessageG2::Share(s) if receive_peer == victim && send_peer == PeerId::from(5) => {
            DkgMessageG2::Share(s - Scalar::one())
        }
        message => message,
    });

    let (poly_g2, sks) = results[&victim]
        .as_ref()
        .expect("the sum of the shares is valid");

    assert_eq!(eval_poly_g2(poly_g2, &victim), g2(sks).to_affine());
}
