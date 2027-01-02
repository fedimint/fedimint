//! Tests against the BIP 445 test vectors, vendored from
//! <https://github.com/bitcoin/bips> (bip-0445/python/vectors) at commit
//! 8e79e1e8bf09f8e67cc480b8c54df01f9ee24667.
//!
//! The nonce generation, deterministic signing and threshold info vectors are
//! not applicable: we generate nonces from the operating system RNG instead of
//! the spec's derivation, deterministic signing is deliberately unsupported
//! and key material is validated by the DKG. The sign and verify error vectors
//! test caller-contract violations that our typed API either cannot represent
//! or documents as caller responsibility; in particular the spec validates the
//! participant bound from the explicit `n` of its session context, which our
//! API does not carry, so the `n = 129` groups contribute no cases here and
//! the bound is covered by the unit tests instead.

use std::collections::BTreeMap;

use secp256k1::{PublicKey, Scalar, SecretKey};
use serde_json::Value;

use crate::{
    AggregatePublicKey, PublicKeyShare, PublicNonce, SecretKeyShare, SecretNonce, SignatureShare,
    Tweak, TweakContext, aggregate, aggregate_nonce_halves, derive_pk_share, is_valid_signing_set,
    serialize_ids, serialize_point, sign_share, verify, verify_signature_share,
};

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("The value is a string")).expect("The value is hex")
}

fn message(value: &Value) -> Option<[u8; 32]> {
    bytes(value).try_into().ok()
}

fn point(value: &Value) -> PublicKey {
    PublicKey::from_slice(&bytes(value)).expect("The value is a compressed point")
}

fn public_nonce(value: &Value) -> Option<PublicNonce> {
    let bytes = bytes(value);

    Some(PublicNonce(
        PublicKey::from_slice(&bytes[..33]).ok()?,
        PublicKey::from_slice(&bytes[33..]).ok()?,
    ))
}

fn aggnonce_halves(value: &Value) -> (Option<PublicKey>, Option<PublicKey>) {
    let bytes = bytes(value);

    let parse = |half: &[u8]| {
        (half != [0; 33]).then(|| {
            PublicKey::from_slice(half).expect("The aggregate nonce half is a compressed point")
        })
    };

    (parse(&bytes[..33]), parse(&bytes[33..]))
}

fn indices(value: &Value) -> Vec<usize> {
    value
        .as_array()
        .expect("The value is an array")
        .iter()
        .map(|index| index.as_u64().expect("The index is an integer") as usize)
        .collect()
}

fn ids(value: &Value) -> Vec<u64> {
    value
        .as_array()
        .expect("The value is an array")
        .iter()
        .map(|id| id.as_u64().expect("The id is an integer"))
        .collect()
}

fn nonce_map(ids: &[u64], indices: &[usize], pubnonces: &[Value]) -> BTreeMap<u64, PublicNonce> {
    ids.iter()
        .zip(indices)
        .map(|(id, index)| {
            let nonce = public_nonce(&pubnonces[*index]).expect("The public nonce is valid");

            (*id, nonce)
        })
        .collect()
}

/// The tweaks of a test case, or `None` if one of them is outside the scalar
/// field, which the type system rejects before any algorithm can run.
fn tweaks(group: &Value, test: &Value) -> Option<Vec<Tweak>> {
    indices(&test["tweak_indices"])
        .into_iter()
        .zip(test["is_xonly"].as_array().expect("There are tweak modes"))
        .map(|(index, is_xonly)| {
            let tweak: [u8; 32] = bytes(&group["tweaks"][index])
                .try_into()
                .expect("The tweak is 32 bytes");

            let scalar = Scalar::from_be_bytes(tweak).ok()?;

            if is_xonly.as_bool().expect("The tweak mode is a boolean") {
                Some(Tweak::XOnly(scalar))
            } else {
                Some(Tweak::Plain(scalar))
            }
        })
        .collect()
}

fn secret_nonce(value: &Value) -> SecretNonce {
    let bytes = bytes(value);

    SecretNonce(
        SecretKey::from_slice(&bytes[..32]).expect("The first secret nonce is valid"),
        SecretKey::from_slice(&bytes[32..]).expect("The second secret nonce is valid"),
    )
}

fn index(value: &Value) -> usize {
    value.as_u64().expect("The index is an integer") as usize
}

fn serialized_aggnonce(nonces: &BTreeMap<u64, PublicNonce>) -> Vec<u8> {
    let halves = aggregate_nonce_halves(nonces);

    [serialize_point(&halves.0), serialize_point(&halves.1)].concat()
}

#[test]
fn test_sign_verify_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/sign_verify_vectors.json"))
        .expect("The vector file is valid json");

    let mut signed = 0;

    for group in vectors["test_groups"]
        .as_array()
        .expect("There are test groups")
    {
        let agg_pk = AggregatePublicKey(point(&group["thresh_pk"]));
        let pubshares = group["pubshares"].as_array().expect("There are pubshares");
        let pubnonces = group["pubnonces"].as_array().expect("There are pubnonces");
        let secshares = group["secshares"].as_array().expect("There are secshares");
        let secnonces = group["secnonces"].as_array().expect("There are secnonces");

        for test in group["valid_tests"]
            .as_array()
            .expect("There are valid tests")
        {
            let Some(msg) = message(&test["msg"]) else {
                continue; // our api signs 32-byte messages only
            };

            let ids = ids(&test["ids"]);
            let nonces = nonce_map(&ids, &indices(&test["pubnonce_indices"]), pubnonces);

            assert_eq!(
                serialized_aggnonce(&nonces),
                bytes(&test["aggnonce"]),
                "aggregated nonce mismatch"
            );

            let my_id = test["signer_id"].as_u64().expect("The id is an integer");

            let nonce = secret_nonce(&secnonces[index(&test["secnonce_index"])]);

            let sks = SecretKeyShare(
                SecretKey::from_slice(&bytes(&secshares[index(&test["secshare_index"])]))
                    .expect("The secret share is valid"),
            );

            let share = sign_share(msg, &sks, nonce, &nonces, my_id, &agg_pk, &[]);

            assert_eq!(
                share.0.secret_bytes().to_vec(),
                bytes(&test["expected"]),
                "partial signature mismatch"
            );

            signed += 1;

            // The spec allows signing without the public share list; the
            // signer's public share then follows from its secret share.
            let pks = if test["pubshare_indices"].is_null() {
                derive_pk_share(&sks)
            } else {
                let position = ids
                    .iter()
                    .position(|id| *id == my_id)
                    .expect("The id is present");

                PublicKeyShare(point(
                    &pubshares[indices(&test["pubshare_indices"])[position]],
                ))
            };

            assert!(verify_signature_share(
                msg,
                my_id,
                &pks,
                &share,
                &nonces,
                &agg_pk,
                &[]
            ));
        }

        for test in group["verify_fail_tests"]
            .as_array()
            .expect("There are fail tests")
        {
            let Some(msg) = message(&test["msg"]) else {
                continue;
            };

            // A partial signature outside the scalar field is rejected by the
            // type system before verification can run.
            let Ok(psig) = SecretKey::from_slice(&bytes(&test["psig"])) else {
                continue;
            };

            let ids = ids(&test["ids"]);
            let pubshare_indices = indices(&test["pubshare_indices"]);
            let nonces = nonce_map(&ids, &indices(&test["pubnonce_indices"]), pubnonces);

            let signer_index = test["signer_index"]
                .as_u64()
                .expect("The index is an integer") as usize;

            let pks = PublicKeyShare(point(&pubshares[pubshare_indices[signer_index]]));

            assert!(!verify_signature_share(
                msg,
                ids[signer_index],
                &pks,
                &SignatureShare(psig),
                &nonces,
                &agg_pk,
                &[]
            ));
        }
    }

    assert!(signed > 0, "no sign vectors were exercised");
}

#[test]
fn test_nonce_agg_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/nonce_agg_vectors.json"))
        .expect("The vector file is valid json");

    let pubnonces = vectors["pubnonces"]
        .as_array()
        .expect("There are pubnonces");

    for test in vectors["valid_tests"]
        .as_array()
        .expect("There are valid tests")
    {
        let indices = indices(&test["pubnonce_indices"]);

        let nonces: BTreeMap<u64, PublicNonce> = indices
            .iter()
            .enumerate()
            .map(|(id, index)| {
                let nonce = public_nonce(&pubnonces[*index]).expect("The public nonce is valid");

                (id as u64, nonce)
            })
            .collect();

        assert_eq!(serialized_aggnonce(&nonces), bytes(&test["expected"]));
    }

    for test in vectors["error_tests"]
        .as_array()
        .expect("There are error tests")
    {
        let indices = indices(&test["pubnonce_indices"]);

        // Nonces are only aggregated for a valid signing set, which is never
        // empty.
        if indices.is_empty() {
            assert!(!is_valid_signing_set(&BTreeMap::new()));

            continue;
        }

        let signer_index = test["error"]["signer_index"]
            .as_u64()
            .expect("The index is an integer") as usize;

        // An invalid public nonce is rejected by the type system at decoding.
        assert!(public_nonce(&pubnonces[indices[signer_index]]).is_none());
    }
}

#[test]
fn test_sig_agg_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/sig_agg_vectors.json"))
        .expect("The vector file is valid json");

    let mut aggregated = 0;

    for group in vectors["test_groups"]
        .as_array()
        .expect("There are test groups")
    {
        let agg_pk = AggregatePublicKey(point(&group["thresh_pk"]));

        for test in group["valid_tests"]
            .as_array()
            .expect("There are valid tests")
        {
            let Some(msg) = message(&test["msg"]) else {
                continue;
            };

            let tweaks = tweaks(group, test).expect("The tweaks are valid");

            let psigs = test["psigs"]
                .as_array()
                .expect("There are partial signatures")
                .iter()
                .map(|psig| {
                    SignatureShare(SecretKey::from_slice(&bytes(psig)).expect("The psig is valid"))
                });

            let signature = aggregate(
                &msg,
                &serialize_ids(ids(&test["ids"]).into_iter()),
                &aggnonce_halves(&test["aggnonce"]),
                psigs,
                &TweakContext::new(&agg_pk, &tweaks).expect("The tweaked key is valid"),
            );

            assert_eq!(
                signature.as_ref().to_vec(),
                bytes(&test["expected"]),
                "signature mismatch"
            );

            assert!(verify(msg, &signature, &agg_pk, &tweaks));

            aggregated += 1;
        }
    }

    assert!(aggregated > 0, "no sig agg vectors were exercised");
}

#[test]
fn test_tweak_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/tweak_vectors.json"))
        .expect("The vector file is valid json");

    let mut signed = 0;

    for group in vectors["test_groups"]
        .as_array()
        .expect("There are test groups")
    {
        let agg_pk = AggregatePublicKey(point(&group["thresh_pk"]));
        let pubshares = group["pubshares"].as_array().expect("There are pubshares");
        let pubnonces = group["pubnonces"].as_array().expect("There are pubnonces");
        let secshares = group["secshares"].as_array().expect("There are secshares");
        let secnonces = group["secnonces"].as_array().expect("There are secnonces");

        for test in group["valid_tests"]
            .as_array()
            .expect("There are valid tests")
        {
            let msg = message(&test["msg"]).expect("The message is 32 bytes");
            let tweaks = tweaks(group, test).expect("The tweaks are valid");
            let ids = ids(&test["ids"]);
            let nonces = nonce_map(&ids, &indices(&test["pubnonce_indices"]), pubnonces);
            let signer_id = test["signer_id"].as_u64().expect("The id is an integer");

            let sks = SecretKeyShare(
                SecretKey::from_slice(&bytes(&secshares[index(&test["secshare_index"])]))
                    .expect("The secret share is valid"),
            );

            let share = sign_share(
                msg,
                &sks,
                secret_nonce(&secnonces[index(&test["secnonce_index"])]),
                &nonces,
                signer_id,
                &agg_pk,
                &tweaks,
            );

            assert_eq!(
                share.0.secret_bytes().to_vec(),
                bytes(&test["expected"]),
                "partial signature mismatch"
            );

            let position = ids
                .iter()
                .position(|id| *id == signer_id)
                .expect("The id is present");

            let pks = PublicKeyShare(point(
                &pubshares[indices(&test["pubshare_indices"])[position]],
            ));

            assert!(verify_signature_share(
                msg, signer_id, &pks, &share, &nonces, &agg_pk, &tweaks
            ));

            signed += 1;
        }

        for test in group["error_tests"]
            .as_array()
            .expect("There are error tests")
        {
            // A tweak without a mode cannot be represented.
            if indices(&test["tweak_indices"]).len()
                != test["is_xonly"]
                    .as_array()
                    .expect("There are tweak modes")
                    .len()
            {
                continue;
            }

            assert!(
                tweaks(group, test)
                    .and_then(|tweaks| TweakContext::new(&agg_pk, &tweaks))
                    .is_none()
            );
        }
    }

    assert!(signed > 0, "no tweak vectors were exercised");
}
