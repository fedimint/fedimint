use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use clap::{Parser, Subcommand};
use fedimint_closure_statement_tool::{
    ClosureEvent, FederationKeys, GuardianSignature, GuardianSigner, StatementContent,
};
use fedimint_server::config::io::read_server_config;
use serde_json::json;

/// Sign and verify a federation closure statement (Nostr kind 38174).
///
/// See docs/closure_statement.md for the format.
#[derive(Debug, Parser)]
#[command(version)]
struct Opts {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign a statement with this guardian's broadcast key and print the
    /// signature
    Sign {
        /// Guardian data directory, or an extracted config backup, holding
        /// the server config files
        #[arg(long = "cfg")]
        config: PathBuf,
        /// Statement JSON file; every guardian must sign the same file
        #[arg(long)]
        statement: PathBuf,
    },
    /// Check guardian signatures and print an unsigned Nostr event carrying
    /// all of them, ready to be signed and published by any Nostr client
    Event {
        /// The federation's client config JSON
        #[arg(long)]
        client_config: PathBuf,
        /// Statement JSON file the guardians signed
        #[arg(long)]
        statement: PathBuf,
        /// Output of `sign`, once per guardian
        #[arg(long = "signature", required = true)]
        signatures: Vec<PathBuf>,
    },
    /// Check the guardian signatures of a closure statement event
    Verify {
        /// The federation's client config JSON
        #[arg(long)]
        client_config: PathBuf,
        /// Nostr event JSON
        #[arg(long)]
        event: PathBuf,
    },
}

fn read_federation_keys(path: &Path) -> anyhow::Result<FederationKeys> {
    FederationKeys::from_client_config_json(&read(path)?)
        .with_context(|| format!("Reading {}", path.display()))
}

fn read_statement(path: &Path) -> anyhow::Result<StatementContent> {
    StatementContent::parse(read(path)?)
}

fn read(path: &Path) -> anyhow::Result<String> {
    fs::read_to_string(path).with_context(|| format!("Reading {}", path.display()))
}

fn print_json(value: &impl serde::Serialize) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn main() -> anyhow::Result<()> {
    match Opts::parse().command {
        Command::Sign { config, statement } => {
            let content = read_statement(&statement)?;
            let cfg = read_server_config(&config).context("Reading server config")?;
            print_json(&GuardianSigner::from_server_config(&cfg)?.sign(&content))
        }
        Command::Event {
            client_config,
            statement,
            signatures,
        } => {
            let keys = read_federation_keys(&client_config)?;
            let content = read_statement(&statement)?;
            let signatures = signatures
                .iter()
                .map(|path| {
                    serde_json::from_str::<GuardianSignature>(&read(path)?)
                        .with_context(|| format!("{} is not a signature", path.display()))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let created_at = fedimint_core::time::duration_since_epoch().as_secs();
            print_json(&ClosureEvent::assemble(
                &keys,
                &content,
                &signatures,
                created_at,
            )?)
        }
        Command::Verify {
            client_config,
            event,
        } => {
            let keys = read_federation_keys(&client_config)?;
            let event: ClosureEvent = serde_json::from_str(&read(&event)?)
                .with_context(|| format!("{} is not a Nostr event", event.display()))?;
            let verification = event.verify(&keys)?;
            print_json(&json!({
                "federation_id": verification.federation_id,
                "signers": verification.signers,
                "rejected": verification.rejected,
                "threshold": verification.threshold(),
                "total": verification.total(),
                "meets_threshold": verification.meets_threshold(),
            }))?;
            ensure!(
                !verification.signers.is_empty(),
                "No valid guardian signature"
            );
            Ok(())
        }
    }
}
