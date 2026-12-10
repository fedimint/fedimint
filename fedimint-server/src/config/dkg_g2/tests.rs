use std::collections::{BTreeMap, VecDeque};

use bls12_381::{G2Projective, Scalar};
use fedimint_core::config::DkgMessageG2;
use fedimint_core::{NumPeersExt, PeerId};
use fedimint_server_core::config::{eval_poly_g2, g2};
use group::Curve;

use super::{DkgG2, DkgStepG2};

/// Each key's public polynomial and our secret key share.
type Keys = Vec<(Vec<G2Projective>, Scalar)>;

/// Generates `keys` keys in one DKG run among 7 peers. `tamper` may rewrite
/// each message one peer sends to another. Returns each peer's keys, or the
/// error that stopped it.
fn run_dkg(
    keys: usize,
    tamper: impl Fn(PeerId, PeerId, DkgMessageG2) -> DkgMessageG2,
) -> BTreeMap<PeerId, anyhow::Result<Keys>> {
    let peers = (0..7_u16).map(PeerId::from).collect::<Vec<PeerId>>();

    let mut dkgs = peers
        .iter()
        .map(|peer| (*peer, DkgG2::new(peers.to_num_peers(), *peer, keys)))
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

/// Adds `delta` to the share of key `key` in a share message.
fn shift_share(message: DkgMessageG2, key: usize, delta: Scalar) -> DkgMessageG2 {
    match message {
        DkgMessageG2::Share(mut shares) => {
            shares[key] += delta;
            DkgMessageG2::Share(shares)
        }
        message => message,
    }
}

#[test_log::test]
fn test_dkg_g2() {
    let results = run_dkg(3, |_, _, message| message);

    assert_eq!(results.len(), 7);

    let mut all_keys = vec![];

    for (peer, result) in results {
        let keys = result.unwrap();

        assert_eq!(keys.len(), 3);

        for (poly_g2, sks) in &keys {
            assert_eq!(poly_g2.len(), 5);
            assert_eq!(eval_poly_g2(poly_g2, &peer), g2(sks).to_affine());
        }

        all_keys.push(keys.into_iter().map(|(poly, _)| poly).collect::<Vec<_>>());
    }

    assert!(
        all_keys.windows(2).all(|w| w[0] == w[1]),
        "all peers agree on every public key polynomial"
    );

    let public_keys = &all_keys[0];
    assert!(
        public_keys[0][0] != public_keys[1][0]
            && public_keys[1][0] != public_keys[2][0]
            && public_keys[0][0] != public_keys[2][0],
        "the keys are independent"
    );
}

#[test_log::test]
fn test_dkg_g2_rejects_invalid_share() {
    let (cheater, victim) = (PeerId::from(5), PeerId::from(2));

    // Only the last key's share is invalid, so a check that looks at one key
    // only, or at the wrong key, misses it.
    let results = run_dkg(3, |send_peer, receive_peer, message| {
        if (send_peer, receive_peer) == (cheater, victim) {
            shift_share(message, 2, Scalar::one())
        } else {
            message
        }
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
fn test_dkg_g2_rejects_wrong_number_of_shares() {
    let (cheater, victim) = (PeerId::from(5), PeerId::from(2));

    let results = run_dkg(3, |send_peer, receive_peer, message| match message {
        DkgMessageG2::Share(mut shares) if (send_peer, receive_peer) == (cheater, victim) => {
            shares.pop();
            DkgMessageG2::Share(shares)
        }
        message => message,
    });

    let err = results[&victim]
        .as_ref()
        .expect_err("the victim must reject the short share message");
    assert_eq!(
        err.to_string(),
        format!("DKG G2: peer {cheater} sent shares for 2 keys instead of 3.")
    );
}

#[test_log::test]
fn test_dkg_g2_accepts_invalid_shares_that_cancel_out() {
    // Two peers can shift their shares to one victim by opposite amounts. The
    // victim only uses the sum of its shares, which is unchanged, so its key
    // share still matches the federation's public key polynomial.
    let victim = PeerId::from(2);

    let results = run_dkg(1, |send_peer, receive_peer, message| {
        match (send_peer.to_usize(), receive_peer == victim) {
            (4, true) => shift_share(message, 0, Scalar::one()),
            (5, true) => shift_share(message, 0, -Scalar::one()),
            _ => message,
        }
    });

    let keys = results[&victim]
        .as_ref()
        .expect("the sum of the shares is valid");

    assert_eq!(
        eval_poly_g2(&keys[0].0, &victim),
        g2(&keys[0].1).to_affine()
    );
}

#[test_log::test]
fn test_dkg_g2_rejects_commitment_of_wrong_size() {
    let (cheater, victim) = (PeerId::from(5), PeerId::from(2));

    let results = run_dkg(3, |send_peer, receive_peer, message| match message {
        DkgMessageG2::Commitment(mut commitments)
            if (send_peer, receive_peer) == (cheater, victim) =>
        {
            commitments.pop();
            DkgMessageG2::Commitment(commitments)
        }
        message => message,
    });

    let err = results[&victim]
        .as_ref()
        .expect_err("the victim must reject the short commitment");
    assert_eq!(
        err.to_string(),
        format!(
            "DKG G2: peer {cheater} sent 14 commitment points instead of 15 for 3 keys of degree 4."
        )
    );
}
