//! Signing and verification of federation closure statements.
//!
//! A closure statement is a Nostr event (kind [`CLOSURE_STATEMENT_KIND`]) in
//! which the guardians of a shut down federation record where its members
//! moved and which leftover funds were donated. Each guardian signs the
//! statement with its broadcast key, so anyone holding the federation's client
//! config can check it. The format is specified in
//! `docs/closure_statement.md`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, bail, ensure};
use bitcoin::Txid;
use bitcoin::hashes::{Hash, HashEngine, sha256};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, SECP256K1, schnorr};
use fedimint_core::config::{FederationId, GlobalClientConfig};
use fedimint_core::invite_code::InviteCode;
use fedimint_core::util::SafeUrl;
use fedimint_core::{NumPeers, PeerId};
use fedimint_server::config::ServerConfig;
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// Nostr event kind of a closure statement
pub const CLOSURE_STATEMENT_KIND: u16 = 38174;

/// Prefix that separates closure statement signatures from every other use of
/// the guardians' broadcast keys
const SIGNATURE_TAG: &[u8] = b"fedimint-closure-statement";

/// The only statement version this tool understands
const STATEMENT_VERSION: u64 = 1;

const ALT_TEXT: &str = "Fedimint federation closure statement";

/// Contents of a closure statement (version 1)
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClosureStatement {
    pub closed_at: u64,
    pub issued_at: u64,
    pub successor: Option<InviteCode>,
    #[serde(default)]
    pub donations: Vec<Donation>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Donation {
    pub recipient: String,
    pub recipient_url: Option<SafeUrl>,
    pub amount_sat: u64,
    pub txid: Txid,
    pub receipt_url: Option<SafeUrl>,
}

/// A statement in the exact form the guardians sign it.
///
/// Guardians sign the raw bytes, never a re-serialization, so the raw text is
/// kept next to the parsed statement it was validated as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementContent {
    raw: String,
    statement: ClosureStatement,
}

impl StatementContent {
    pub fn parse(raw: String) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        struct Versioned {
            version: u64,
        }

        let Versioned { version } =
            serde_json::from_str(&raw).context("Statement is not a JSON object with a version")?;
        ensure!(
            version == STATEMENT_VERSION,
            "Unsupported statement version {version}, expected {STATEMENT_VERSION}"
        );
        let statement = serde_json::from_str(&raw).context("Invalid closure statement")?;

        Ok(Self { raw, statement })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn statement(&self) -> &ClosureStatement {
        &self.statement
    }

    /// The message a guardian signs for this statement in `federation_id`
    fn signing_message(&self, federation_id: FederationId) -> Message {
        let mut engine = sha256::Hash::engine();
        engine.input(SIGNATURE_TAG);
        engine.input(&federation_id.0.to_byte_array());
        engine.input(self.raw.as_bytes());
        Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
    }
}

/// One guardian's signature over a statement, as printed by `sign`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianSignature {
    pub peer_id: PeerId,
    pub signature: schnorr::Signature,
}

/// A guardian's broadcast key, taken from its server config
pub struct GuardianSigner {
    federation_id: FederationId,
    peer_id: PeerId,
    keypair: Keypair,
}

impl GuardianSigner {
    pub fn from_server_config(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let keypair = cfg.private.broadcast_secret_key.keypair(SECP256K1);
        ensure!(
            cfg.consensus.broadcast_public_keys.get(&cfg.local.identity)
                == Some(&keypair.public_key()),
            "Broadcast secret key does not match this guardian's public key in the consensus config"
        );

        Ok(Self {
            federation_id: cfg.calculate_federation_id(),
            peer_id: cfg.local.identity,
            keypair,
        })
    }

    pub fn sign(&self, content: &StatementContent) -> GuardianSignature {
        GuardianSignature {
            peer_id: self.peer_id,
            signature: SECP256K1
                .sign_schnorr(&content.signing_message(self.federation_id), &self.keypair),
        }
    }
}

/// What a verifier needs from the federation's client config
#[derive(Debug, Clone)]
pub struct FederationKeys {
    federation_id: FederationId,
    broadcast_public_keys: BTreeMap<PeerId, PublicKey>,
}

impl FederationKeys {
    /// Reads the client config JSON a guardian writes to `client.json`, or the
    /// one `fedimint-cli config` prints
    pub fn from_client_config_json(json: &str) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum ClientConfigJson {
            Nested { global: GlobalClientConfig },
            Flat(GlobalClientConfig),
        }

        let (ClientConfigJson::Nested { global } | ClientConfigJson::Flat(global)) =
            serde_json::from_str(json).context("Invalid client config")?;
        Self::from_client_config(&global)
    }

    pub fn from_client_config(global: &GlobalClientConfig) -> anyhow::Result<Self> {
        let broadcast_public_keys = global
            .broadcast_public_keys
            .clone()
            .context("Client config has no broadcast public keys (federation older than 0.4)")?;
        ensure!(
            !broadcast_public_keys.is_empty(),
            "Client config has no guardians"
        );
        // The federation id commits to the API endpoints, not to these keys,
        // so check the keys describe the same guardians: a missing key would
        // lower the threshold, a repeated key would count one signer twice.
        ensure!(
            broadcast_public_keys.keys().eq(global.api_endpoints.keys()),
            "Client config has broadcast public keys for other peers than its API endpoints"
        );
        let x_only_keys = broadcast_public_keys
            .values()
            .map(|key| key.x_only_public_key().0)
            .collect::<BTreeSet<_>>();
        ensure!(
            x_only_keys.len() == broadcast_public_keys.len(),
            "Client config uses the same broadcast public key for more than one peer"
        );

        Ok(Self {
            federation_id: global.calculate_federation_id(),
            broadcast_public_keys,
        })
    }

    pub fn federation_id(&self) -> FederationId {
        self.federation_id
    }

    fn num_peers(&self) -> NumPeers {
        // Non-empty and one key per guardian, checked in `from_client_config`
        NumPeers::from(self.broadcast_public_keys.len())
    }

    fn check(
        &self,
        content: &StatementContent,
        signature: &GuardianSignature,
    ) -> Result<(), &'static str> {
        let public_key = self
            .broadcast_public_keys
            .get(&signature.peer_id)
            .ok_or("unknown peer id")?;
        SECP256K1
            .verify_schnorr(
                &signature.signature,
                &content.signing_message(self.federation_id),
                &public_key.x_only_public_key().0,
            )
            .map_err(|_| "invalid signature")
    }
}

/// A closure statement Nostr event.
///
/// Built by [`ClosureEvent::assemble`] without the Nostr `id`, `pubkey` and
/// `sig`, which the publisher's Nostr client adds. When parsing a published
/// event these fields are ignored: only the guardian signatures matter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureEvent {
    pub kind: u16,
    pub created_at: u64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

impl ClosureEvent {
    /// Builds an unsigned event carrying all `signatures`, refusing invalid or
    /// duplicate ones.
    pub fn assemble(
        keys: &FederationKeys,
        content: &StatementContent,
        signatures: &[GuardianSignature],
        created_at: u64,
    ) -> anyhow::Result<Self> {
        let mut by_peer = BTreeMap::new();
        for signature in signatures {
            if let Err(reason) = keys.check(content, signature) {
                bail!("Signature of peer {}: {reason}", signature.peer_id);
            }
            ensure!(
                by_peer
                    .insert(signature.peer_id, signature.signature)
                    .is_none(),
                "More than one signature of peer {}",
                signature.peer_id
            );
        }

        let mut tags = vec![vec!["d".to_owned(), keys.federation_id.to_string()]];
        tags.extend(by_peer.into_iter().map(|(peer_id, signature)| {
            vec![
                "guardian".to_owned(),
                peer_id.to_string(),
                signature.to_string(),
            ]
        }));
        tags.push(vec!["alt".to_owned(), ALT_TEXT.to_owned()]);

        Ok(Self {
            kind: CLOSURE_STATEMENT_KIND,
            created_at,
            tags,
            content: content.as_str().to_owned(),
        })
    }

    /// Checks the event against the federation's keys and reports which
    /// guardians signed it.
    pub fn verify(&self, keys: &FederationKeys) -> anyhow::Result<Verification> {
        ensure!(
            self.kind == CLOSURE_STATEMENT_KIND,
            "Event kind is {}, expected {CLOSURE_STATEMENT_KIND}",
            self.kind
        );

        let mut d_tags = self.tags_named("d");
        let (Some(d_tag), None) = (d_tags.next(), d_tags.next()) else {
            bail!("Event must have exactly one d tag");
        };
        let federation_id: FederationId = d_tag
            .get(1)
            .context("d tag has no value")?
            .parse()
            .context("d tag is not a federation id")?;
        ensure!(
            federation_id == keys.federation_id,
            "Event is for federation {federation_id}, the client config is for {}",
            keys.federation_id
        );

        let content = StatementContent::parse(self.content.clone())?;

        let mut signers = BTreeSet::new();
        let mut rejected = Vec::new();
        for tag in self.tags_named("guardian") {
            let result = parse_guardian_tag(tag).and_then(|signature| {
                keys.check(&content, &signature)?;
                if signers.insert(signature.peer_id) {
                    Ok(())
                } else {
                    Err("duplicate peer id")
                }
            });
            if let Err(reason) = result {
                rejected.push(RejectedTag {
                    tag: tag.to_vec(),
                    reason,
                });
            }
        }

        Ok(Verification {
            federation_id,
            content,
            signers,
            rejected,
            num_peers: keys.num_peers(),
        })
    }

    fn tags_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [String]> + 'a {
        self.tags
            .iter()
            .filter(move |tag| tag.first().map(String::as_str) == Some(name))
            .map(Vec::as_slice)
    }
}

fn parse_guardian_tag(tag: &[String]) -> Result<GuardianSignature, &'static str> {
    let [_, peer_id, signature, ..] = tag else {
        return Err("guardian tag needs a peer id and a signature");
    };
    Ok(GuardianSignature {
        peer_id: peer_id.parse().map_err(|_| "peer id is not a number")?,
        signature: signature
            .parse()
            .map_err(|_| "signature is not a 64-byte hex string")?,
    })
}

/// Result of checking a closure statement event
#[derive(Debug)]
pub struct Verification {
    pub federation_id: FederationId,
    pub content: StatementContent,
    /// Guardians whose signature is valid
    pub signers: BTreeSet<PeerId>,
    /// Guardian tags that were dropped
    pub rejected: Vec<RejectedTag>,
    num_peers: NumPeers,
}

impl Verification {
    pub fn total(&self) -> usize {
        self.num_peers.total()
    }

    /// Number of guardians the federation needed to run, see
    /// [`NumPeers::threshold`]
    pub fn threshold(&self) -> usize {
        self.num_peers.threshold()
    }

    pub fn meets_threshold(&self) -> bool {
        self.signers.len() >= self.threshold()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RejectedTag {
    pub tag: Vec<String>,
    pub reason: &'static str,
}
