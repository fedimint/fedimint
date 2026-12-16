use std::collections::BTreeMap;
use std::fs;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, SECP256K1};
use fedimint_core::PeerId;
use fedimint_core::config::FederationId;
use fedimint_server::config::ServerConfig;
use fedimint_server::config::io::{read_server_config, write_server_config};
use fedimint_server::core::ServerModuleInitRegistry;
use fedimint_testing_core::config::local_config_gen_params;

use super::{ClosureEvent, FederationKeys, GuardianSignature, GuardianSigner, StatementContent};

const STATEMENT: &str = r#"{
  "version": 1,
  "closed_at": 1767225600,
  "issued_at": 1767312000,
  "donations": [
    {
      "recipient": "Example Foundation",
      "recipient_url": "https://example.org",
      "amount_sat": 1250000,
      "txid": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
      "receipt_url": "https://example.org/receipt"
    }
  ],
  "message": "Thank you for using this federation.",
  "a_future_field": true
}"#;

struct Federation {
    /// Each guardian's server config, read back from its data directory
    servers: BTreeMap<PeerId, ServerConfig>,
    /// The client config as a guardian writes it to `client.json`
    client_json: String,
}

/// Generates a federation of `n` guardians and round-trips its configs
/// through the on-disk format the tool reads.
fn federation(n: u16) -> Federation {
    let registry = ServerModuleInitRegistry::new();
    let peers = (0..n).map(PeerId::from).collect::<Vec<_>>();
    let params = local_config_gen_params(&peers, 10_000, false, &registry).expect("config params");
    let configs = ServerConfig::trusted_dealer_gen(&params, &registry, "0.14.0");

    let dir = tempfile::tempdir().expect("temp dir");
    let mut servers = BTreeMap::new();
    for (peer_id, cfg) in configs {
        let data_dir = dir.path().join(peer_id.to_string());
        fs::create_dir(&data_dir).expect("data dir");
        write_server_config(&cfg, &data_dir, &registry, None).expect("write config");
        servers.insert(peer_id, read_server_config(&data_dir).expect("read config"));
    }
    let client_json =
        fs::read_to_string(dir.path().join("0").join("client.json")).expect("client config");

    Federation {
        servers,
        client_json,
    }
}

fn statement() -> StatementContent {
    StatementContent::parse(STATEMENT.to_owned()).expect("valid statement")
}

fn sign(federation: &Federation, peer: u16, content: &StatementContent) -> GuardianSignature {
    GuardianSigner::from_server_config(&federation.servers[&PeerId::from(peer)])
        .expect("signer")
        .sign(content)
}

fn keys(federation: &Federation) -> FederationKeys {
    FederationKeys::from_client_config_json(&federation.client_json).expect("client config")
}

fn guardian_tag(signature: &GuardianSignature) -> Vec<String> {
    vec![
        "guardian".to_owned(),
        signature.peer_id.to_string(),
        signature.signature.to_string(),
    ]
}

/// Event with the given guardian tags, built by hand rather than by
/// `assemble`
fn event_with_tags(keys: &FederationKeys, guardian_tags: Vec<Vec<String>>) -> ClosureEvent {
    let mut tags = vec![vec!["d".to_owned(), keys.federation_id().to_string()]];
    tags.extend(guardian_tags);
    ClosureEvent {
        kind: 38174,
        created_at: 1_767_312_000,
        tags,
        content: STATEMENT.to_owned(),
    }
}

#[test]
fn signature_follows_the_documented_message() {
    let federation = federation(1);
    let keys = keys(&federation);
    let signature = sign(&federation, 0, &statement());

    // msg = SHA256("fedimint-closure-statement" || federation_id || content),
    // with the federation id bytes taken from its hex form as in the `d` tag
    let federation_id_bytes =
        hex::decode(keys.federation_id().to_string()).expect("federation id is hex");
    let mut preimage = b"fedimint-closure-statement".to_vec();
    preimage.extend(&federation_id_bytes);
    preimage.extend(STATEMENT.as_bytes());
    let message = Message::from_digest(sha256::Hash::hash(&preimage).to_byte_array());

    let public_key = federation.servers[&PeerId::from(0)]
        .consensus
        .broadcast_public_keys[&PeerId::from(0)];
    SECP256K1
        .verify_schnorr(
            &signature.signature,
            &message,
            &public_key.x_only_public_key().0,
        )
        .expect("signature over the documented message");
}

#[test]
fn three_of_four_meets_threshold_and_two_does_not() {
    let federation = federation(4);
    let keys = keys(&federation);
    let content = statement();
    let signatures = [0, 2, 3].map(|peer| sign(&federation, peer, &content));

    let event =
        ClosureEvent::assemble(&keys, &content, &signatures, 1_767_312_000).expect("assemble");
    let verification = event.verify(&keys).expect("verify");
    assert_eq!(
        verification.signers,
        [0, 2, 3].map(PeerId::from).into_iter().collect()
    );
    assert!(verification.rejected.is_empty());
    assert_eq!((verification.threshold(), verification.total()), (3, 4));
    assert!(verification.meets_threshold());
    assert_eq!(
        event.tags.first(),
        Some(&vec!["d".to_owned(), keys.federation_id().to_string()])
    );
    assert_eq!(event.content, STATEMENT);

    let event =
        ClosureEvent::assemble(&keys, &content, &signatures[..2], 1_767_312_000).expect("assemble");
    assert!(!event.verify(&keys).expect("verify").meets_threshold());
}

#[test]
fn duplicate_wrong_and_unknown_guardian_tags_are_dropped() {
    let federation = federation(4);
    let keys = keys(&federation);
    let content = statement();
    let sig0 = sign(&federation, 0, &content);
    let sig1 = sign(&federation, 1, &content);

    // Peer 1's signature claimed for peer 2, and for a peer that doesn't exist
    let misattributed = GuardianSignature {
        peer_id: PeerId::from(2),
        ..sig1
    };
    let unknown = GuardianSignature {
        peer_id: PeerId::from(7),
        ..sig1
    };
    let event = event_with_tags(
        &keys,
        vec![
            guardian_tag(&sig0),
            guardian_tag(&sig0),
            guardian_tag(&misattributed),
            guardian_tag(&unknown),
            vec!["guardian".to_owned(), "1".to_owned(), "not-hex".to_owned()],
            guardian_tag(&sig1),
        ],
    );

    let verification = event.verify(&keys).expect("verify");
    assert_eq!(
        verification.signers,
        [0, 1].map(PeerId::from).into_iter().collect()
    );
    assert_eq!(
        verification
            .rejected
            .iter()
            .map(|rejected| rejected.reason)
            .collect::<Vec<_>>(),
        [
            "duplicate peer id",
            "invalid signature",
            "unknown peer id",
            "signature is not a 64-byte hex string"
        ]
    );
    assert!(!verification.meets_threshold());

    assert!(ClosureEvent::assemble(&keys, &content, &[sig0, sig0], 0).is_err());
    assert!(ClosureEvent::assemble(&keys, &content, &[misattributed], 0).is_err());
}

#[test]
fn signature_covers_the_exact_bytes_and_the_federation() {
    let federation = federation(4);
    let keys = keys(&federation);
    let signature = sign(&federation, 0, &statement());

    // Same JSON, different bytes
    let mut event = event_with_tags(&keys, vec![guardian_tag(&signature)]);
    event.content.push('\n');
    assert!(event.verify(&keys).expect("verify").signers.is_empty());

    // Same statement and key, another federation id
    let other_keys = FederationKeys {
        federation_id: FederationId::dummy(),
        ..keys.clone()
    };
    let event = event_with_tags(&other_keys, vec![guardian_tag(&signature)]);
    assert!(
        event
            .verify(&other_keys)
            .expect("verify")
            .signers
            .is_empty()
    );
}

#[test]
fn event_must_be_for_this_federation_and_kind() {
    let federation = federation(1);
    let keys = keys(&federation);
    let signature = guardian_tag(&sign(&federation, 0, &statement()));

    let other = FederationKeys {
        federation_id: FederationId::dummy(),
        ..keys.clone()
    };
    assert!(
        event_with_tags(&other, vec![signature.clone()])
            .verify(&keys)
            .is_err()
    );

    let mut event = event_with_tags(&keys, vec![signature.clone()]);
    event.kind = 38173;
    assert!(event.verify(&keys).is_err());

    let mut event = event_with_tags(&keys, vec![signature]);
    event.tags.push(event.tags[0].clone());
    assert!(event.verify(&keys).is_err());
}

#[test]
fn statement_validation() {
    let content = statement();
    assert_eq!(content.statement().donations[0].amount_sat, 1_250_000);
    assert_eq!(content.statement().successor, None);

    let minimal = r#"{"version":1,"closed_at":1,"issued_at":2}"#;
    assert!(StatementContent::parse(minimal.to_owned()).is_ok());

    for invalid in [
        r#"{"version":2,"closed_at":1,"issued_at":2}"#,
        r#"{"closed_at":1,"issued_at":2}"#,
        r#"{"version":1,"issued_at":2}"#,
        r#"{"version":1,"closed_at":1,"issued_at":2,"successor":"not an invite code"}"#,
        r#"{"version":1,"closed_at":1,"issued_at":2,"donations":[{"recipient":"x","amount_sat":1}]}"#,
        "[]",
    ] {
        assert!(
            StatementContent::parse(invalid.to_owned()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn client_config_from_cli_output() {
    let federation = federation(1);
    let flat: serde_json::Value =
        serde_json::from_str(&federation.client_json).expect("client config");
    let nested = serde_json::json!({ "global": flat, "modules": {} });
    let from_nested =
        FederationKeys::from_client_config_json(&nested.to_string()).expect("nested config");
    assert_eq!(
        from_nested.federation_id(),
        keys(&federation).federation_id()
    );
    assert_eq!(
        from_nested.federation_id(),
        federation.servers[&PeerId::from(0)].calculate_federation_id()
    );
}

#[test]
fn client_config_must_have_one_distinct_key_per_guardian() {
    let federation = federation(4);
    let config: serde_json::Value =
        serde_json::from_str(&federation.client_json).expect("client config");
    let keys_of = |edit: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut config = config.clone();
        edit(
            config["broadcast_public_keys"]
                .as_object_mut()
                .expect("broadcast keys"),
        );
        FederationKeys::from_client_config_json(&config.to_string())
    };

    assert!(keys_of(&|_| {}).is_ok());
    // Only peer 0's key left: would otherwise turn 1 signature into 1 of 1
    assert!(
        keys_of(&|keys| {
            keys.retain(|peer, _| peer == "0");
        })
        .is_err()
    );
    // Peer 1 reusing peer 0's key: would otherwise count one signer twice
    assert!(
        keys_of(&|keys| {
            let key0 = keys["0"].clone();
            keys.insert("1".to_owned(), key0);
        })
        .is_err()
    );
}
